//! The packet processing dataplane, as a tokio task.
//!
//! What waits for it or comes from it has a limit, as others decide how many packets they send us. Those who
//! pass packets from the underlay to it should [wait][Tx::send] when it is busy, so that the system or the
//! DERP server drops packets, which is cheaper. The dataplane itself never waits for those who receive from
//! it, as they may wait for it: what they have no space for is dropped, and [counted][DataPlane::dropped].
//!
//! It takes packets from overlays only while the underlays that [wait][Backpressure::Wait] have room for
//! them, though, so that a faster overlay waits instead of having its packets encrypted and then dropped.
//! Packets from underlays go on meanwhile. An underlay without room that has taken nothing for `STALLED`, nor
//! told of [progress](queue::Progress) with what it took, is passed over until it does or has room again, so
//! that one that is stuck does not hold up the others. One that is only slow is waited for: it is not stuck, and
//! what it can't take would be dropped.

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    convert::Infallible,
    ops::DerefMut,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
};

use tokio::sync::{Mutex, watch};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{
    InboundLater, InboundResult, OutboundLater,
    arrivals::{self, Lane, Taken},
    departures::{self, Departures},
    express, queue,
    queue::{Dropped, RoomFreed},
    underlay_router,
    work::{self, Work},
};
pub use crate::{
    arrivals::Arrivals,
    queue::{Rx, Space, Tx, Unsent},
};

/// How many bytes of packets can wait in each queue with traffic. For comparison, 1024 packets can wait in
/// those of wireguard-go.
const TRAFFIC_LIMIT: u32 = 4 << 20;

/// How many bytes of packets can wait in the queue from the overlays, behind its express side. Less than
/// [`TRAFFIC_LIMIT`]: where sealing is the limit, as on Linux, what floods one peer fills it, and a peer's packets
/// that don't go ahead (UDP: a call, a game, DNS) wait behind it. At 1 MiB they waited about 1 ms on Linux
/// beside a flood, and 11 ms on a Mac, against 3.3 and 19 ms at 4 MiB, with as much throughput (#44).
const FROM_OVERLAY_LIMIT: u32 = 1 << 20;

/// The same for disco and STUN packets. These are small, and nobody needs an answer that comes late.
const CONTROL_LIMIT: u32 = 256 << 10;

/// How much room each underlay needs before packets are taken from overlays: more than a batch of them.
const ROOM: u32 = TRAFFIC_LIMIT / 8;

/// How long an underlay without room may take nothing before it is passed over. It counts across steps, and
/// starts again whenever it takes something.
const STALLED: std::time::Duration = std::time::Duration::from_millis(50);

/// How many bytes of packets may be sealed or opened at a time, in each direction: a dozen chunks, for as
/// many cores. They reach the queues only once done, so an underlay that is waited for needs room for them as
/// well as [`ROOM`]. More would make that room harder to find than the queue's whole limit allows, and would
/// lengthen the queue, which is ping.
const IN_FLIGHT_LIMIT: usize = ROOM as usize;

/// How often to look whether underlays have room again, while they have none.
const RECHECK: std::time::Duration = std::time::Duration::from_millis(1);

/// How many bytes of packets can wait in each queue of an overlay that is waited for, see
/// [`DataPlane::new_overlay_queues`]. What waits there is ping, so only enough that its reader always finds a
/// batch while the inbound task makes the next.
const WAITED_OVERLAY_LIMIT: u32 = 1 << 20;

/// What a queue of an overlay that is waited for needs free before the inbound task takes more from its lanes.
/// The packets taken are then no more than the room that all of them have: so none is dropped for lack of it.
const OVERLAY_ROOM: u32 = WAITED_OVERLAY_LIMIT / 4;

// NOTE(npry): this used to have unique types for each queue, but the names got confusing due to
// having to think about the cartesian product of PacketType x QueueDirection x Network
// (this is a "sender handle for receive packets on the overlay", vs. "receive handle for sender
// packets on the overlay", etc.). It wasn't always clear to distinguish what referred to the
// channel direction (sender/receiver) and what referred to the actual traffic kind (packets
// received _from_ the underlay are different from packets sent _to_ the underlay). So now we name
// the packet type here (to/from overlay/underlay) and use separate helper types to make the channel
// directions easier to name.

/// Packet batches sent to an overlay.
pub type ToOverlay = Vec<PacketMut>;
/// Packet batches received from an overlay.
pub type FromOverlay = (OverlayTransportId, Vec<PacketMut>);

/// Packet batches sent to an underlay.
pub type ToUnderlay = (DynEndpoint, Vec<PacketMut>);
/// Packet batches received from an underlay.
pub type FromUnderlay = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);

/// A batch of disco packets received from an underlay transport.
pub type DiscoBatch = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);
/// A batch of stun packets received from an underlay transport, and when they were read: their round trip is
/// measured, and they may wait in queues after that.
pub type StunBatch = (
    UnderlayTransportId,
    DynEndpoint,
    Vec<PacketMut>,
    std::time::Instant,
);

/// Hashset where membership indicates that a peer has had activity recently and we should run
/// path discovery.
pub type ActivePeers = Arc<HashSet<PeerId>>;

/// The peers whose last handshake found no way to them, see [`crate::DataPlane::waiting_for_a_way`]: traffic waits
/// for a way to them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitingForAWay(pub Arc<HashSet<PeerId>>);

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    out_state: Mutex<OutState>,
    in_state: Mutex<InState>,

    transports_changed: tokio::sync::Notify,
    /// Woken when a received batch may have brought the next timer event nearer, for the outbound task
    /// that waits for it.
    events_changed: tokio::sync::Notify,

    // These are the senders handed out in new_*_transport, just held here so we can clone them, we
    // never send to them.
    arrivals: Arrivals,
    overlay_up: Tx<FromOverlay>,
    /// What the outbound task sends by without the lock.
    departures: Departures,
    /// The dataplane's flows, which the outbound task notes without its lock.
    flows: Arc<std::sync::Mutex<crate::flows::Flows>>,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,

    /// What the queues to all underlay transports dropped, those that are gone included.
    to_underlay_dropped: Arc<Dropped>,
    /// The same for overlay transports.
    to_overlay_dropped: Arc<Dropped>,
    from_underlay_dropped: Arc<Dropped>,
    /// Wakes the inbound task, while it is held, when an overlay that is waited for frees room.
    overlay_room_freed: Arc<RoomFreed>,
}

/// The packets that the dataplane dropped since it started because a queue was full: those whose
/// receiver took them too slowly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedPackets {
    /// Packets for peers, encrypted, that the underlays (UDP, DERP) didn't take in time, or took and then
    /// couldn't send in time.
    pub to_underlay: u64,
    /// Packets from peers, decrypted, that the overlays (netstack, packet tunnel) didn't take in time.
    pub to_overlay: u64,
    /// Packets from peers, still encrypted, that the dataplane didn't take in time: those beyond a peer's share
    /// of what may wait to be opened, and others beyond what may wait for the dataplane.
    pub from_underlay: u64,
    /// Disco packets from peers.
    pub disco: u64,
    /// STUN answers.
    pub stun: u64,
    /// Packets for peers that had no WireGuard session yet, or no way to the peer: beyond the few that wait for
    /// its handshake or a way, and those when the handshake failed or no way came in time.
    pub without_session: u64,
    /// Datagrams that the system dropped in a direct UDP socket's receive buffer, before they were read: as
    /// when the dataplane was behind and the socket's reader waited for it. Only Linux tells: elsewhere this
    /// stays 0. A datagram that the system had joined with others (GRO) counts as one.
    pub in_socket: u64,
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, Overlay>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, Tx<ToUnderlay>>,
    /// The underlays that are waited for, see [`Backpressure::Wait`].
    waited_for: HashSet<UnderlayTransportId>,

    /// Send handle for disco packets received from underlays.
    disco_out: Tx<DiscoBatch>,
    /// Send handle for stun packets received from underlays.
    stun_out: Tx<StunBatch>,

    /// Send handle for peer activity changes.
    peer_activity_out: watch::Sender<ActivePeers>,
    /// [`crate::DataPlane::health_version`], for who waits for it to change.
    health_out: watch::Sender<u64>,
    /// [`crate::DataPlane::waiting_for_a_way`], for who watches it.
    waiting_out: watch::Sender<WaitingForAWay>,
    /// The [`crate::DataPlane::waiting_for_a_way_version`] that `waiting_out` has.
    published_waiting: u64,

    /// The timer event that the outbound task waits for, as it last read it.
    sleeping_until: Option<std::time::Instant>,

    /// The tunnel's sessions version that the receiving tasks' table and the outbound task's snapshot were last
    /// made from.
    published_sessions: Option<u64>,
    /// The health version that `health_out` has.
    published_health: u64,
}

impl CoreState {
    /// Gives the receiving tasks the sessions that may receive, if they began or ended since the last time, and tells
    /// who waits for it that a peer's health changed. Cheap if nothing did: called after anything that may change them.
    fn publish(&mut self, arrivals: &Arrivals, departures: &Departures) {
        let version = self.sync.wireguard.sessions_version();
        let now = std::time::Instant::now();
        let changed = self.published_sessions != Some(version);
        if changed {
            arrivals.shared.publish(self.sync.wireguard.recv_keys());
            self.published_sessions = Some(version);
        }
        departures.publish_peers(&self.sync, now, changed);

        let health = self.sync.health_version();
        if self.published_health != health {
            self.health_out.send_replace(health);
            self.published_health = health;
        }

        let waiting = self.sync.waiting_for_a_way_version();
        if self.published_waiting != waiting {
            let peers = self.sync.waiting_for_a_way().collect();
            self.waiting_out
                .send_replace(WaitingForAWay(Arc::new(peers)));
            self.published_waiting = waiting;
        }
    }

    /// Publishes the routes and the underlays to the outbound task anew.
    fn publish_routes(&self, departures: &Departures) {
        departures.publish_routes(departures::Routes {
            overlay: self.sync.or_out.clone(),
            underlay: self.sync.ur_out.clone(),
            transports: self.underlay_transports.clone(),
            waited_for: self
                .underlay_transports
                .iter()
                .filter(|(id, _)| self.waited_for.contains(id))
                .map(|(id, tx)| (*id, tx.clone()))
                .collect(),
        });
    }

    /// Wakes the outbound task if a timer event is now due sooner than the one it waits for. Called with the
    /// lock held, so that the outbound task cannot pass a timer meanwhile.
    fn wake_if_sooner(&self, events_changed: &tokio::sync::Notify) {
        let sooner = match (self.sync.next_event(), self.sleeping_until) {
            (Some(next), Some(until)) => next < until,
            (next, until) => next.is_some() && until.is_none(),
        };
        if sooner {
            events_changed.notify_one();
        }
    }
}

/// The most chunks that the inbound task takes from one lane in a round.
const CHUNKS_PER_ROUND: usize = 8;

/// What the task that takes packets from overlays holds while it waits.
struct OutState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: Rx<FromOverlay>,
    /// For each underlay that is waited for and has no [`ROOM`]: since when it has taken nothing, how many
    /// batches it had taken by then, and whether it was said in the log that it is passed over.
    full_since: HashMap<UnderlayTransportId, Stalled>,
    /// Data for peers being sealed, in the order that it goes out for each peer.
    sealing: PerPeer<Sealing>,
    /// Woken as chunks on other workers are done.
    done: work::Done,
    /// The next timer event, as it was when the lock was last held.
    next_event: Option<std::time::Instant>,
    /// The peers sent to without the lock, with when first and last, for what follows sending; see
    /// [`crate::DataPlane::sent_later`].
    notes: HashMap<ts_tunnel::PeerId, (std::time::Instant, std::time::Instant)>,
    /// Since when `notes` waits.
    notes_since: Option<std::time::Instant>,
}

/// How long what follows sending may wait for the lock, at most: the timers that it sets are for seconds.
const NOTES_DUE: std::time::Duration = std::time::Duration::from_millis(20);

/// An underlay that has no room, as far as it has taken nothing since; see [`OutState::full_since`].
struct Stalled {
    since: tokio::time::Instant,
    taken: u64,
    logged: bool,
}

/// What the task that takes packets from underlays holds while it waits.
struct InState {
    /// What isn't data of a session that the receiving tasks know: handshakes, disco, STUN and the like.
    from_underlay: Rx<FromUnderlay>,
    /// The lanes that have something waiting, in no order.
    busy: Vec<Arc<Lane>>,
    /// The queues of overlays that are waited for which had no room when last looked at, by overlay and
    /// number.
    full_since: HashMap<(OverlayTransportId, usize), Stalled>,
    /// Whether the last step found a queue of an overlay that is waited for without room: then it takes nothing
    /// from the lanes, and looks again when one of them frees room, or at the time given, when one would be
    /// passed over.
    held: Option<tokio::time::Instant>,
}

/// An overlay's queues, of which each packet goes to one by its flow.
struct Overlay {
    queues: Vec<Tx<ToOverlay>>,
    /// Whether the inbound task waits for room in them, see [`DataPlane::new_overlay_queues`].
    waited_for: bool,
}

impl Overlay {
    /// Sends each packet to its flow's queue, or drops it if that has no room or is gone. Counted either way.
    fn send_or_drop(&self, packets: Vec<PacketMut>, dropped: &Dropped) {
        if let [queue] = &self.queues[..] {
            let n = packets.len();
            if queue.send_or_drop(packets).is_err() {
                tracing::trace!("an overlay's queue is gone, packets dropped");
                dropped.count(n);
            }
            return;
        }
        let mut each: Vec<Vec<PacketMut>> = (0..self.queues.len()).map(|_| vec![]).collect();
        for packet in packets {
            each[crate::flow_queue::queue_of(packet.as_ref(), self.queues.len())].push(packet);
        }
        for (queue, packets) in self.queues.iter().zip(each) {
            let n = packets.len();
            if n > 0 && queue.send_or_drop(packets).is_err() {
                tracing::trace!("an overlay's queue is gone, packets dropped");
                dropped.count(n);
            }
        }
    }
}

/// A chunk of data for a peer, sealed or being sealed.
struct Sealing {
    to: (UnderlayTransportId, DynEndpoint),
    /// The peer's key when it was started: if the peer is gone or has another by the time it is done, it
    /// isn't sent.
    key: Option<ts_tunnel::NodePublicKey>,
    /// Whether it went ahead on the way here, and goes ahead to the underlay too.
    ahead: bool,
    work: Work<Vec<PacketMut>>,
    /// The space that its packets have in their overlay's queue, if that is to be free only once they are sent.
    from: Option<Arc<Space>>,
}

/// Work in flight, in the order that it must be passed on for each peer, and the bytes that it weighs in
/// all. One peer's chunk that isn't done holds up only that peer's.
struct PerPeer<T> {
    queues: HashMap<ts_tunnel::PeerId, VecDeque<(T, usize)>>,
    bytes: usize,
}

impl<T> Default for PerPeer<T> {
    fn default() -> Self {
        Self {
            queues: HashMap::new(),
            bytes: 0,
        }
    }
}

impl<T> PerPeer<T> {
    fn push(&mut self, peer: ts_tunnel::PeerId, item: T, bytes: usize) {
        self.bytes += bytes;
        self.queues
            .entry(peer)
            .or_default()
            .push_back((item, bytes));
    }

    /// For each peer, what is done at the front of its queue, in order.
    fn pop_done(&mut self, mut done: impl FnMut(&mut T) -> bool) -> Vec<(ts_tunnel::PeerId, T)> {
        let mut out = vec![];
        self.queues.retain(|&peer, queue| {
            while let Some((item, _)) = queue.front_mut()
                && done(item)
            {
                let (item, bytes) = queue.pop_front().expect("there is a front");
                self.bytes -= bytes;
                out.push((peer, item));
            }
            !queue.is_empty()
        });
        out
    }

    fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    fn is_full(&self) -> bool {
        self.bytes >= IN_FLIGHT_LIMIT
    }
}

/// What a batch weighs in a queue.
fn weigh(packets: &[PacketMut]) -> usize {
    packets
        .iter()
        .map(|p| p.len() + queue::PACKET_OVERHEAD)
        .sum()
}

/// Whether the dataplane waits for an underlay that has no room, or drops what doesn't fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backpressure {
    /// Overlays wait while it has no room, as long as it takes packets or tells of [progress](queue::Progress)
    /// with them, and for up to `STALLED` while it does neither. For a path that has no queue of its own to
    /// drop from, such as the direct UDP sockets.
    Wait,
    /// What doesn't fit is dropped, and nothing waits for it. For a path that may be slow without holding up
    /// the others, such as a DERP server, as in Go.
    Drop,
}

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    ///
    /// The caller must configure overlay/underlay output queues for the data plane to be useful,
    /// otherwise all it can do is drop packets.
    ///
    /// The second and third elements of the return tuple are output queues for disco and
    /// STUN messages, respectively. The fourth element represents the set of peers with recent
    /// outgoing traffic, as tracked by the dataplane.
    pub fn new(
        my_key: NodeKeyPair,
    ) -> (
        Self,
        Rx<DiscoBatch>,
        Rx<StunBatch>,
        watch::Receiver<ActivePeers>,
    ) {
        // Pings and the acknowledgements of other flows go ahead of the bulk data from the overlays.
        let (overlay_up, overlay_down) = queue::express_channel(
            Dropped::new("from overlay"),
            FROM_OVERLAY_LIMIT,
            express::LIMIT,
            Some(express::plain),
            usize::MAX,
        );
        let from_underlay_dropped = Dropped::new("from underlay");
        let (underlay_down, underlay_up) =
            queue::counted_channel(from_underlay_dropped.clone(), TRAFFIC_LIMIT);

        let (disco_tx, disco_rx) = queue::channel("disco", CONTROL_LIMIT);
        let (stun_tx, stun_rx) = queue::channel("stun", CONTROL_LIMIT);
        let arrivals = Arrivals {
            shared: arrivals::Shared::new(
                underlay_down,
                disco_tx.clone(),
                stun_tx.clone(),
                from_underlay_dropped.clone(),
            ),
        };
        let (peer_tx, peer_rx) = watch::channel(Default::default());

        let sync = crate::DataPlane::new(my_key);
        let flows = sync.flows.clone();

        let dp = Self {
            arrivals,
            departures: Default::default(),
            flows,
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),
            to_underlay_dropped: Dropped::new("to underlay"),
            to_overlay_dropped: Dropped::new("to overlay"),
            from_underlay_dropped,
            overlay_room_freed: Default::default(),

            transports_changed: tokio::sync::Notify::new(),
            events_changed: tokio::sync::Notify::new(),

            core_state: Mutex::new(CoreState {
                sync,
                stun_out: stun_tx,
                disco_out: disco_tx,
                peer_activity_out: peer_tx,
                health_out: watch::Sender::new(0),
                published_health: 0,
                waiting_out: watch::Sender::new(Default::default()),
                published_waiting: 0,
                sleeping_until: None,
                published_sessions: None,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
                waited_for: Default::default(),
            }),

            out_state: Mutex::new(OutState {
                from_overlay: overlay_down,
                full_since: HashMap::new(),
                sealing: Default::default(),
                done: Default::default(),
                next_event: None,
                notes: HashMap::new(),
                notes_since: None,
            }),
            in_state: Mutex::new(InState {
                from_underlay: underlay_up,
                busy: vec![],
                full_since: Default::default(),
                held: None,
            }),
        };

        (dp, disco_rx, stun_rx, peer_rx)
    }

    /// Allocate a new underlay transport.
    ///
    /// The channels handed back are for an underlay to receive messages from the dataplane
    /// (`ToUnderlay`) and send messages to the dataplane (`FromUnderlay`).
    pub async fn new_underlay_transport(
        &self,
        backpressure: Backpressure,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Arrivals) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        // Sealed, they go ahead of the bulk data for the underlay, too: see `step_out`.
        let (tx, rx) = queue::express_channel(
            self.to_underlay_dropped.clone(),
            TRAFFIC_LIMIT,
            express::LIMIT,
            None,
            express::SEALED_OVERTAKES,
        );

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
            if backpressure == Backpressure::Wait {
                rest.waited_for.insert(id);
            }
            rest.publish_routes(&self.departures);
        }

        self.transports_changed.notify_waiters();

        (id, rx, self.arrivals.clone())
    }

    /// Allocate a new overlay transport.
    ///
    /// The channels handed back are for an overlay to send messages to the dataplane
    /// (`FromOverlay`) and receive messages from the dataplane (`ToOverlay`).
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        let one = core::num::NonZeroUsize::MIN;
        let (id, tx, mut rx) = self.new_overlay_queues(one, Backpressure::Drop).await;
        (id, tx, rx.pop().expect("one queue"))
    }

    /// As [`Self::new_overlay_transport`], with `queues` queues to receive from, for as many readers. Each
    /// packet goes to one of them by its flow (its addresses, protocol and ports), so that a flow keeps its
    /// order; the choice is keyed with a value of this process's own.
    ///
    /// With [`Backpressure::Wait`], packets that are for them wait while a queue has no room, back to the
    /// underlays they came from, instead of being dropped, as long as it takes packets, and for up to
    /// `STALLED` (50 ms) while it takes none. One that takes nothing for longer is passed over, and what is
    /// for it dropped and counted, until it takes again; one that is dropped gets nothing more, and what is for
    /// it is counted as dropped. Handshakes, disco and STUN go on meanwhile, and so does sending. For a reader
    /// that is only ever behind for lack of CPU, such as a TUN device's.
    pub async fn new_overlay_queues(
        &self,
        queues: core::num::NonZeroUsize,
        backpressure: Backpressure,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Vec<Rx<ToOverlay>>) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let waited_for = backpressure == Backpressure::Wait;
        let limit = if waited_for {
            WAITED_OVERLAY_LIMIT
        } else {
            TRAFFIC_LIMIT
        };
        let (txs, rxs) = (0..queues.get())
            .map(|_| {
                let dropped = self.to_overlay_dropped.clone();
                if waited_for {
                    queue::waking_channel(dropped, limit, self.overlay_room_freed.clone())
                } else {
                    queue::counted_channel(dropped, limit)
                }
            })
            .unzip();

        {
            let mut rest = self.core_state.lock().await;
            let overlay = Overlay {
                queues: txs,
                waited_for,
            };
            rest.overlay_transports.insert(id, overlay);
        }

        self.transports_changed.notify_waiters();

        (id, self.overlay_up.clone(), rxs)
    }

    /// Forget an overlay transport: its receiver ends, and packets routed to it are dropped.
    pub async fn remove_overlay_transport(&self, id: OverlayTransportId) {
        self.core_state.lock().await.overlay_transports.remove(&id);
    }

    /// Send packets directly to an underlay transport by id.
    ///
    /// This is typically used to bypass the routing layer in order to directly send e.g. disco
    /// packets.
    pub async fn send_underlay(
        &self,
        underlay_transport_id: UnderlayTransportId,
        ep: DynEndpoint,
        buf: Vec<PacketMut>,
    ) -> bool {
        let state = self.core_state.lock().await;
        let Some(transport) = state.underlay_transports.get(&underlay_transport_id) else {
            return false;
        };

        transport.send_or_drop((ep, buf)).is_ok()
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    ///
    /// Each direction has a task of its own, so that neither waits for the other: packets from overlays
    /// here, and those from underlays on a task that this one starts, and stops when it is dropped.
    pub async fn run(self: Arc<Self>) -> Infallible {
        let mut inbound = tokio::spawn({
            let dp = self.clone();
            async move { dp.run_inbound().await }
        });
        let _stop = AbortOnDrop(inbound.abort_handle());
        tokio::select! {
            result = &mut inbound => match result {
                Ok(never) => match never {},
                Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                // Only `_stop` and a runtime that shuts down cancel it. The latter drops this task, too, but may
                // still be polling it on another worker.
                Err(_cancelled) => core::future::pending().await,
            },
            never = self.run_outbound() => match never {},
        }
    }

    async fn run_outbound(&self) -> Infallible {
        loop {
            self.step_out().await;
        }
    }

    async fn run_inbound(&self) -> Infallible {
        loop {
            self.step_in().await;
        }
    }

    /// One step for packets from overlays, and for timer events.
    ///
    /// It waits without the lock on the state that callers change, so that they can add and remove
    /// transports at any time; `transports_changed` ends the wait when the underlays that are waited for
    /// change. Packets for peers with a live session are routed and given their nonces from a snapshot, without
    /// the lock: see the `departures` module. The lock is taken, if it is free, for what follows sending, and
    /// waited for only for the rest: packets that go the slow way, timer events, changes, and what follows
    /// sending once it has waited [`NOTES_DUE`]. Sealing happens without it: here, or for larger batches on
    /// other workers, see the `work` module; and so does passing on what was sealed.
    #[tracing::instrument(skip_all, level = "trace")]
    async fn step_out(&self) {
        enum Woken {
            /// And whether they went ahead.
            Packets(Vec<PacketMut>, bool),
            Event,
            Done,
            Other,
        }

        let mut out_state = self.out_state.lock().await;
        // For the underlays that are waited for: a change of them ends the wait.
        let snapshot = self.departures.load();
        let next_event = out_state.next_event;
        let notes_due = out_state.notes_since.map(|since| since + NOTES_DUE);

        let OutState {
            from_overlay,
            full_since,
            sealing,
            done,
            ..
        } = &mut *out_state;
        let waited_for = &snapshot.routes.waited_for;
        // What is already being sealed counts as waiting, too.
        let sealing_full = sealing.is_full();
        let working = !sealing.is_empty();
        // An underlay that is waited for needs room for what is being sealed, too, which may all be for it.
        let room = ROOM.saturating_add(u32::try_from(sealing.bytes).unwrap_or(u32::MAX));

        let overlay_down = async {
            if sealing_full {
                return core::future::pending().await;
            }
            // It looks now and then, rather than being woken as an underlay takes each batch: that would run
            // this task on the underlay's thread, by turns with it, instead of beside it. What it found stays
            // for the next step, as another branch may end this one first.
            loop {
                let now = tokio::time::Instant::now();
                let mut waiting = false;
                for (id, tx) in waited_for {
                    if tx.has_room(room) {
                        full_since.remove(id);
                        continue;
                    }
                    let taken = tx.taken();
                    let stalled = full_since.entry(*id).or_insert(Stalled {
                        since: now,
                        taken,
                        logged: false,
                    });
                    // Slow, not stuck: it is waited for again from now on.
                    if stalled.taken != taken {
                        if stalled.logged {
                            tracing::debug!(underlay_id = ?id, "underlay takes packets again");
                        }
                        *stalled = Stalled {
                            since: now,
                            taken,
                            logged: false,
                        };
                    }
                    if now < stalled.since + STALLED {
                        waiting = true;
                    } else if !stalled.logged {
                        stalled.logged = true;
                        tracing::debug!(underlay_id = ?id, "underlay takes no packets, passing it over");
                    }
                }
                if !waiting {
                    break;
                }
                tokio::time::sleep(RECHECK).await;
            }
            from_overlay.recv_with_space().await
        };

        // The space of the packets taken, if it is to be free only once they are sent.
        let mut from = None;
        let woken = tokio::select! {
            packets = overlay_down => {
                let ((_overlay_id, packets), space) = packets.expect("the dataplane holds a sender");
                let ahead = space.went_ahead();
                if space.is_until_sent() {
                    from = Some(Arc::new(space));
                }
                tracing::trace!(n_overlay_pkts = packets.len());
                Woken::Packets(packets, ahead)
            }
            _ = done.notified(), if working => Woken::Done,
            _ = self.transports_changed.notified() => {
                tracing::trace!("transports changed");
                Woken::Other
            }
            _ = self.events_changed.notified() => Woken::Other,
            _ = option_sleep_until(next_event.map(Into::into)) => {
                tracing::trace!("event");
                Woken::Event
            }
            _ = option_sleep_until(notes_due.map(Into::into)) => Woken::Other,
        };

        // Without the lock: the flows, the routes, and the nonces of peers with a live session. By the snapshot
        // as it is now: peers or routes may have changed during the wait.
        let snapshot = self.departures.load();
        let now = std::time::Instant::now();
        let mut fast = departures::Fast::default();
        let event = matches!(woken, Woken::Event);
        let quick = matches!(woken, Woken::Packets(..) | Woken::Done);
        let mut ahead = false;
        if let Woken::Packets(packets, went_ahead) = woken {
            ahead = went_ahead;
            crate::DataPlane::note_flows(&self.flows, &packets, now);
            fast = if self.departures.slow_only.load(Relaxed) {
                departures::Fast {
                    slow: packets,
                    ..Default::default()
                }
            } else {
                snapshot.send(packets, now)
            };
            self.departures
                .sent_fast
                .fetch_add(fast.sealing.len(), Relaxed);
            for peer in core::mem::take(&mut fast.sent) {
                let (_, last) = out_state.notes.entry(peer).or_insert((now, now));
                *last = now;
            }
            out_state.notes_since.get_or_insert(now);
        }
        let notes_due = out_state
            .notes_since
            .is_some_and(|since| now >= since + NOTES_DUE);

        let core = if quick && fast.slow.is_empty() && !notes_due {
            self.core_state.try_lock().ok()
        } else {
            Some(self.core_state.lock().await)
        };
        // What went ahead goes ahead to the underlay, too, once sealed.
        let mut to_seal: Vec<(crate::Sealing, Option<ts_tunnel::NodePublicKey>, bool)> = fast
            .sealing
            .into_iter()
            .map(|(job, key)| (job, Some(key), ahead))
            .collect();
        if let Some(mut core) = core {
            let active_peer_count = core.sync.active_peers.len();

            // What follows the data sent without the lock: the timer that waits for an answer, and the
            // handshakes that are due.
            out_state.notes_since = None;
            let handshakes = core.sync.sent_later(out_state.notes.drain());
            write_to_underlay(&core.underlay_transports, handshakes).await;

            if event {
                let to_peers = core.sync.process_events();
                write_to_underlay(&core.underlay_transports, to_peers).await;
            }
            if !fast.slow.is_empty() {
                let OutboundLater {
                    to_peers,
                    loopback,
                    sealing,
                } = core.sync.route_outbound_later(fast.slow);
                write_to_underlay(&core.underlay_transports, to_peers).await;
                write_to_overlay(&core, loopback, &self.to_overlay_dropped).await;
                self.departures.sent_slow.fetch_add(sealing.len(), Relaxed);
                to_seal.extend(sealing.into_iter().map(|job| {
                    let key = core.sync.wireguard.peer_key(job.0);
                    (job, key, false)
                }));
            }

            // Sending, and the timers, may have ended sessions.
            core.publish(&self.arrivals, &self.departures);
            let next_event = core.sync.next_event();
            core.sleeping_until = next_event;
            out_state.next_event = next_event;
            publish_active_peers(&core, active_peer_count, event);
        }

        // The crypto, without the lock.
        if !to_seal.is_empty() {
            let OutState { sealing, done, .. } = &mut *out_state;
            let jobs = to_seal
                .into_iter()
                .map(|((peer, to, job), key, ahead)| ((peer, to, key, ahead), job));
            for ((peer, to, key, ahead), work, bytes) in work::start(jobs, weigh, done) {
                let from = from.clone();
                let sealing_job = Sealing {
                    to,
                    key,
                    ahead,
                    work,
                    from,
                };
                sealing.push(peer, sealing_job, bytes);
            }
        }

        // What is done goes on, in order for each peer, and together where it goes the same way: one batch
        // to an underlay is one GSO train. Only for a peer that the latest snapshot has with the same key.
        let latest = self.departures.load();
        let mut sealed: underlay_router::outbound::Result = HashMap::new();
        let mut sealed_ahead: underlay_router::outbound::Result = HashMap::new();
        let mut spaces: HashMap<UnderlayTransportId, Vec<Arc<Space>>> = HashMap::new();
        for (peer, sealing) in out_state.sealing.pop_done(|s| s.work.is_done()) {
            let Some(packets) = sealing.work.take() else {
                continue;
            };
            if !latest.peers.still_sealing_for(peer, sealing.key) {
                tracing::trace!(
                    ?peer,
                    n_packets = packets.len(),
                    "peer gone or rekeyed, dropping sealed data"
                );
                continue;
            }
            // Only an underlay that is waited for: others, such as a slow relay, mustn't hold up what goes elsewhere.
            if let Some(space) = sealing.from
                && latest
                    .routes
                    .waited_for
                    .iter()
                    .any(|(id, _)| *id == sealing.to.0)
            {
                let spaces = spaces.entry(sealing.to.0).or_default();
                if !spaces.last().is_some_and(|last| Arc::ptr_eq(last, &space)) {
                    spaces.push(space);
                }
            }
            let sealed = if sealing.ahead {
                &mut sealed_ahead
            } else {
                &mut sealed
            };
            match sealed.entry(sealing.to) {
                Entry::Vacant(entry) => {
                    entry.insert(packets);
                }
                Entry::Occupied(mut entry) => entry.get_mut().extend(packets),
            }
        }
        for (tid, endpoint, packets) in sealed_ahead
            .into_iter()
            .map(|((tid, endpoint), packets)| (tid, endpoint, packets))
        {
            if let Some(queue) = latest.routes.transports.get(&tid)
                && queue.send_ahead_or_drop((endpoint, packets)).is_err()
            {
                tracing::debug!(underlay_id = ?tid, "underlay transport is gone, packets dropped");
            }
        }
        if !sealed.is_empty() {
            write_to_underlay_with(&latest.routes.transports, sealed, &spaces).await;
        }
    }

    /// One step for packets from underlays: those that the receiving tasks left in lanes, and the rest from
    /// the queue. See the `arrivals` module.
    #[tracing::instrument(skip_all, level = "trace")]
    async fn step_in(&self) {
        let shared = &self.arrivals.shared;
        let mut in_state = self.in_state.lock().await;
        // While an overlay that is waited for has no room, the lanes wait, and the rest goes on.
        let held = in_state.held;
        let received = tokio::select! {
            packets = in_state.from_underlay.recv() => {
                let (id, ep, packets) = packets.expect("the dataplane holds a sender");
                tracing::trace!(underlay_id = ?id, from_ep = ?ep, n_underlay_pkts = packets.len());
                Some((id, ep, packets))
            }
            _ = shared.wake.notified(), if held.is_none() => None,
            _ = self.overlay_room_freed.wait(), if held.is_some() => None,
            _ = tokio::time::sleep_until(held.unwrap_or_else(tokio::time::Instant::now)), if held.is_some() => None,
        };
        let mut lanes = shared.take_ready();

        let mut core = self.core_state.lock().await;
        let active_peer_count = core.sync.active_peers.len();

        if let Some((underlay_id, ep, packets)) = received {
            let mut later = core.sync.process_inbound_later(underlay_id, &ep, packets);
            let jobs = core::mem::take(&mut later.received.opening);
            // Handshakes, disco and STUN go on at once; the data, once it is opened.
            let result = core.sync.finish_inbound(later, []);
            core.publish(&self.arrivals, &self.departures);
            deliver_inbound(
                &core,
                (underlay_id, ep.clone()),
                result,
                &self.to_overlay_dropped,
            )
            .await;
            core.wake_if_sooner(&self.events_changed);
            // Data for sessions that the receiving tasks didn't know of yet: behind what its peer has waiting.
            for (peer, job) in jobs {
                let lane = shared.lane(peer);
                shared.push(&lane, (underlay_id, ep.clone()), job);
            }
            lanes.extend(shared.take_ready());
        }
        in_state.busy.extend(lanes);
        // Answering a handshake makes its peer active.
        publish_active_peers(&core, active_peer_count, false);
        let mut room = overlay_room(&core.overlay_transports, &mut in_state.full_since);
        if room.is_err() {
            // Room freed from now on wakes it, so look once more: some may have been just before.
            self.overlay_room_freed.want();
            room = overlay_room(&core.overlay_transports, &mut in_state.full_since);
        }
        drop(core);
        in_state.held = room.err();
        if let Some(until) = in_state.held {
            shared.hold(until);
        }
        let room = room.unwrap_or(0);

        // Opened, here or elsewhere, in each lane's order, and grouped by where it came from: one batch to an
        // overlay is one write to the TUN, within which its segments can be joined. A few chunks from each lane
        // in a round, so that one that is refilled as fast as it is opened doesn't keep the others waiting, nor
        // what was taken from it; what is left waits for the next round, which follows at once.
        let mut opened: Vec<(arrivals::Origin, Vec<_>)> = vec![];
        let mut in_hand = arrivals::InHand::new(shared);
        let mut more = false;
        // No more than the overlays that are waited for have room for: nothing taken is dropped for lack of it.
        // What a lane counts is a little more than what it opens to.
        let mut taken = 0;
        let held = in_state.held.is_some();
        // Where the room ran out: the first lane that got none of it goes first next round, and those before it
        // go last, so that a lane at the front that is always full can't take all of it every round.
        let mut kept = 0;
        let mut first_without_room = None;
        in_state.busy.retain(|lane| {
            if held {
                return true;
            }
            let here = kept;
            kept += 1;
            for round in 0..CHUNKS_PER_ROUND {
                // The first of all always, so that a chunk larger than the room can't hold up the lanes for good.
                let left = if taken == 0 {
                    usize::MAX
                } else {
                    room.saturating_sub(taken)
                };
                match lane.take(shared, left) {
                    Taken::Opened(from, work, bytes) => {
                        in_hand.add(lane, bytes);
                        taken += bytes;
                        let Some(work) = work else {
                            continue;
                        };
                        let peer = lane.peer();
                        match opened.iter_mut().find(|(origin, _)| *origin == from) {
                            Some((_, works)) => works.push((peer, work)),
                            None => opened.push((from, vec![(peer, work)])),
                        }
                    }
                    Taken::Wait => return true,
                    Taken::Empty => {
                        kept -= 1;
                        return false;
                    }
                    Taken::NoRoom => {
                        if round == 0 {
                            first_without_room.get_or_insert(here);
                        }
                        more = true;
                        return true;
                    }
                }
            }
            more = true;
            true
        });
        if let Some(first) = first_without_room {
            in_state.busy.rotate_left(first);
        }

        if !opened.is_empty() {
            let mut core = self.core_state.lock().await;
            let active_peer_count = core.sync.active_peers.len();
            for (from, works) in opened {
                let later = InboundLater {
                    received: Default::default(),
                    disco: vec![],
                    stun: vec![],
                };
                // The tunnel drops what was opened for a session that has gone meanwhile, and what the replay
                // window has seen.
                let result = core.sync.finish_inbound(later, works);
                deliver_inbound(&core, from, result, &self.to_overlay_dropped).await;
            }

            // A handshake or data may have set a timer sooner than the one that the outbound task waits for,
            // or found a session expired.
            core.wake_if_sooner(&self.events_changed);
            core.publish(&self.arrivals, &self.departures);
            publish_active_peers(&core, active_peer_count, false);
        }
        // Passed on: its room is free. Also if this is cut off before.
        drop(in_hand);
        if more {
            shared.wake.notify_one();
        }
    }

    /// How many batches for a peer this dataplane sent without the lock, and how many with it, so far. For
    /// tests.
    #[doc(hidden)]
    pub fn sent_fast_and_slow(&self) -> (usize, usize) {
        (
            self.departures.sent_fast.load(Relaxed),
            self.departures.sent_slow.load(Relaxed),
        )
    }

    /// Sends all packets the slow way, under the lock, while `on`. For tests.
    #[doc(hidden)]
    pub fn send_slow_only(&self, on: bool) {
        self.departures.slow_only.store(on, Relaxed);
    }

    /// How many chunks of crypto all dataplanes in the process ran on other workers so far. For tests.
    #[doc(hidden)]
    pub fn chunks_run_elsewhere() -> usize {
        work::RUN_ELSEWHERE.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// How many bytes wait in the receiving tasks' lanes, or were taken from them and not passed on yet. For
    /// tests.
    #[doc(hidden)]
    pub fn bytes_in_lanes(&self) -> usize {
        self.arrivals.shared.bytes()
    }

    /// How many sessions the receiving tasks know of: those that may receive, as last published. For tests.
    #[doc(hidden)]
    pub fn sessions_known(&self) -> usize {
        self.arrivals.shared.sessions_known()
    }

    /// The packets dropped so far because a queue was full.
    pub async fn dropped(&self) -> DroppedPackets {
        let core = self.core_state.lock().await;
        DroppedPackets {
            to_underlay: self.to_underlay_dropped.packets(),
            to_overlay: self.to_overlay_dropped.packets(),
            from_underlay: self.from_underlay_dropped.packets(),
            disco: core.disco_out.dropped(),
            stun: core.stun_out.dropped(),
            without_session: core.sync.wireguard.dropped_without_session(),
            in_socket: self.arrivals.in_socket(),
        }
    }

    /// How many times the peers' table of the packet path was made anew: for tests, and to see how often
    /// changes take the lock for that.
    pub fn tables_made(&self) -> usize {
        self.departures
            .peer_tables
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many times the routes of the packet path were published anew, as [`Self::tables_made`].
    pub fn routes_published(&self) -> usize {
        self.departures
            .route_tables
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A number that changes with [`crate::DataPlane::health_version`].
    pub async fn health_changes(&self) -> watch::Receiver<u64> {
        self.core_state.lock().await.health_out.subscribe()
    }

    /// The peers whose handshake waits for a way to them, as [`crate::DataPlane::waiting_for_a_way`] changes.
    pub async fn waiting_for_a_way(&self) -> watch::Receiver<WaitingForAWay> {
        self.core_state.lock().await.waiting_out.subscribe()
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    ///
    /// Primarily intended for mutating the routing tables.
    ///
    /// The returned value is a mutex guard, so limit how long it's held. Used to change anything, it publishes
    /// the routes and peers to the packet path again when dropped.
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> {
        Inner {
            core: self.core_state.lock().await,
            changed: false,
            events_changed: &self.events_changed,
            arrivals: &self.arrivals,
            departures: &self.departures,
        }
    }
}

/// The synchronous dataplane, locked. Dropped, it publishes the sessions to the receiving tasks if peers went
/// or have new keys, the routes and peers to the outbound task if it was changed, and wakes the outbound task if
/// a change set a sooner timer.
struct Inner<'a> {
    core: tokio::sync::MutexGuard<'a, CoreState>,
    /// Whether it was used to change anything: only then are the routes and peers published again, which takes
    /// the lock longer on a large tailnet.
    changed: bool,
    events_changed: &'a tokio::sync::Notify,
    arrivals: &'a Arrivals,
    departures: &'a Departures,
}

impl core::ops::Deref for Inner<'_> {
    type Target = crate::DataPlane;

    fn deref(&self) -> &Self::Target {
        &self.core.sync
    }
}

impl DerefMut for Inner<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.changed = true;
        &mut self.core.sync
    }
}

impl Drop for Inner<'_> {
    fn drop(&mut self) {
        if self.changed {
            self.core.sync.peers_or_routes_changed();
        }
        // The peers' table again only if WireGuard's sessions or peers changed, which its version tells.
        self.core.publish(self.arrivals, self.departures);
        // The routes again only if they are not those published: a change to another field publishes nothing.
        if self.changed
            && !self
                .departures
                .has_routes(&self.core.sync.or_out, &self.core.sync.ur_out)
        {
            self.core.publish_routes(self.departures);
        }
        self.core.wake_if_sooner(self.events_changed);
    }
}

/// Stops a task when it is dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Tells who watches the peers with recent traffic, if they changed.
///
/// To avoid cloning the active peer map repeatedly to compare it against the last state, it compares the
/// length before and after processing packets. It can only grow unless a GC ran (in process_events), so in
/// all other cases no length change means no change at all.
fn publish_active_peers(core: &CoreState, count_before: usize, possible_gc: bool) {
    if !possible_gc && core.sync.active_peers.len() == count_before {
        return;
    }
    // only consider membership in the map for whether the peer should be considered active, time-based
    // expiration is only enforced by gc.
    let new_active_peers = core
        .sync
        .active_peers
        .keys()
        .copied()
        .collect::<HashSet<_>>();

    core.peer_activity_out.send_if_modified(|cur| {
        if &new_active_peers == cur.as_ref() {
            tracing::trace!("no active peers change");
            return false;
        }

        tracing::trace!("active peers updated");

        *cur = Arc::new(new_active_peers);
        true
    });
}

/// Passes on what came of a received batch.
async fn deliver_inbound(
    core: &CoreState,
    (underlay_id, ep): (UnderlayTransportId, DynEndpoint),
    result: InboundResult,
    dropped: &Dropped,
) {
    let InboundResult {
        to_local,
        mut to_peers,
        to_source,
        disco,
        stun,
    } = result;

    if !to_source.is_empty() {
        to_peers
            .entry((underlay_id, ep.clone()))
            .or_default()
            .extend(to_source);
    }

    if !disco.is_empty()
        && core
            .disco_out
            .send_or_drop((underlay_id, ep.clone(), disco))
            .is_err()
    {
        tracing::warn!("disco packets dropped: no receiver");
    }

    let read = std::time::Instant::now();
    if !stun.is_empty()
        && core
            .stun_out
            .send_or_drop((underlay_id, ep, stun, read))
            .is_err()
    {
        tracing::warn!("stun packets dropped: no receiver");
    }

    write_to_underlay(&core.underlay_transports, to_peers).await;
    write_to_overlay(core, to_local, dropped).await;
}

/// How many bytes the inbound task may take from its lanes now: as many as the fullest queue of the overlays
/// that are waited for has room for; or, if one of them has less than [`OVERLAY_ROOM`] and takes packets, or
/// took some within [`STALLED`], when the first such would be passed over. One that takes none for longer is
/// passed over until it takes again, as the outbound task does with underlays; one that is gone, too.
fn overlay_room(
    overlays: &HashMap<OverlayTransportId, Overlay>,
    full_since: &mut HashMap<(OverlayTransportId, usize), Stalled>,
) -> Result<usize, tokio::time::Instant> {
    if !full_since.is_empty() {
        full_since.retain(|(id, _), _| overlays.contains_key(id));
    }
    let now = tokio::time::Instant::now();
    let mut room = usize::MAX;
    let mut waiting: Option<tokio::time::Instant> = None;
    for (id, overlay) in overlays.iter().filter(|(_, overlay)| overlay.waited_for) {
        for (i, queue) in overlay.queues.iter().enumerate() {
            if queue.is_closed() {
                full_since.remove(&(*id, i));
                continue;
            }
            if queue.has_room(OVERLAY_ROOM) {
                full_since.remove(&(*id, i));
                room = room.min(queue.room());
                continue;
            }
            let taken = queue.taken();
            let stalled = full_since.entry((*id, i)).or_insert(Stalled {
                since: now,
                taken,
                logged: false,
            });
            // Slow, not stuck: it is waited for again from now on.
            if stalled.taken != taken {
                if stalled.logged {
                    tracing::debug!(overlay_id = ?id, queue = i, "overlay's queue takes packets again");
                }
                *stalled = Stalled {
                    since: now,
                    taken,
                    logged: false,
                };
            }
            let passed_over = stalled.since + STALLED;
            if now < passed_over {
                waiting = Some(waiting.map_or(passed_over, |at| at.min(passed_over)));
            } else if !stalled.logged {
                stalled.logged = true;
                tracing::debug!(overlay_id = ?id, queue = i, "overlay's queue takes no packets, passing it over");
            }
        }
    }
    match waiting {
        Some(at) => Err(at),
        None => Ok(room),
    }
}

async fn write_to_overlay(
    slf: &CoreState,
    packets: HashMap<OverlayTransportId, Vec<PacketMut>>,
    dropped: &Dropped,
) {
    for (id, packets) in packets {
        if let Some(overlay) = slf.overlay_transports.get(&id) {
            tracing::trace!(overlay_id = ?id, n_packets = packets.len(), "overlay packets");
            overlay.send_or_drop(packets, dropped);
        }
    }
}

async fn write_to_underlay(
    transports: &HashMap<UnderlayTransportId, Tx<ToUnderlay>>,
    packets: underlay_router::outbound::Result,
) {
    write_to_underlay_with(transports, packets, &HashMap::new()).await;
}

/// As [`write_to_underlay`], and what goes to an underlay keeps its `spaces` in earlier queues until it is sent.
async fn write_to_underlay_with(
    transports: &HashMap<UnderlayTransportId, Tx<ToUnderlay>>,
    packets: underlay_router::outbound::Result,
    spaces: &HashMap<UnderlayTransportId, Vec<Arc<Space>>>,
) {
    for ((tid, endpoint), packets) in packets {
        tracing::trace!(underlay_id = ?tid, ?endpoint, n_packets = packets.len(), "underlay data packets");

        if let Some(queue) = transports.get(&tid)
            && queue
                .send_or_drop_with(
                    (endpoint, packets),
                    spaces.get(&tid).cloned().unwrap_or_default(),
                )
                .is_err()
        {
            tracing::debug!(underlay_id = ?tid, "underlay transport is gone, packets dropped");
        }
    }
}

async fn option_sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}

#[cfg(test)]
mod per_peer_tests {
    use super::*;

    /// What is done goes on in order for each peer, and one peer's chunk that isn't done holds up only that
    /// peer's.
    #[test]
    fn one_peer_waits_alone() {
        let (a, b) = (ts_tunnel::PeerId(1), ts_tunnel::PeerId(2));
        let mut queues = PerPeer::default();
        // (name, done)
        queues.push(a, ("a1", false), 10);
        queues.push(b, ("b1", true), 10);
        queues.push(a, ("a2", true), 10);
        queues.push(b, ("b2", true), 10);
        let names = |done: Vec<(ts_tunnel::PeerId, (&'static str, bool))>| {
            let mut names: Vec<_> = done.into_iter().map(|(_, (name, _))| name).collect();
            names.sort();
            names
        };

        assert_eq!(names(queues.pop_done(|(_, done)| *done)), ["b1", "b2"]);
        assert_eq!(queues.bytes, 20);
        assert_eq!(
            names(queues.pop_done(|(_, done)| *done)),
            Vec::<&str>::new()
        );

        let done = queues.pop_done(|(name, done)| *done || *name == "a1");
        assert_eq!(
            done.iter().map(|(_, (n, _))| *n).collect::<Vec<_>>(),
            ["a1", "a2"]
        );
        assert!(queues.is_empty());
        assert_eq!(queues.bytes, 0);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use ts_tunnel::NodeKeyPair;

    use super::*;

    /// A look through `inner()` publishes nothing again: on a large tailnet that would hold the lock for long.
    /// A change publishes what it changed, and only that: the routes, or the peers' table.
    #[tokio::test]
    async fn only_a_change_publishes_the_tables_again() {
        let (dp, ..) = DataPlane::new(NodeKeyPair::random());
        // The first look publishes the sessions that there are at first.
        drop(dp.inner().await);
        let published = || (dp.tables_made(), dp.routes_published());
        let (peers, routes) = published();
        assert!(dp.inner().await.own_addresses().is_empty());
        assert_eq!(published(), (peers, routes), "only looked");

        dp.inner().await.or_out.swap(Default::default());
        assert_eq!(published(), (peers, routes + 1), "new routes");

        dp.inner().await.peer_api = vec![ep().as_udp().unwrap()];
        let same = dp.inner().await.ur_out.table.clone();
        dp.inner().await.ur_out.table = same;
        assert_eq!(
            published(),
            (peers, routes + 1),
            "nothing that is published"
        );

        dp.inner()
            .await
            .wireguard
            .upsert_peer(ts_tunnel::PeerConfig::new(
                ts_tunnel::PeerId(1),
                NodeKeyPair::random().public,
                [0; 32],
            ));
        assert_eq!(published(), (peers + 1, routes + 1), "a new peer");
    }

    /// The size watch of a peer that has gone is dropped once its path discoverer has let it go, from the routes and
    /// from what was published to the outbound task, though that held one too (#69).
    #[tokio::test]
    async fn a_watch_let_go_of_leaves_the_published_routes() {
        let (dp, ..) = DataPlane::new(NodeKeyPair::random());
        let (gone, stays) = (PeerId(1), PeerId(2));
        let route = (UnderlayTransportId::from(5), ep());
        let now = Instant::now();
        let (holder, stays_holder) = {
            let mut inner = dp.inner().await;
            (inner.size_watch(gone, now), inner.size_watch(stays, now))
        };
        {
            let mut inner = dp.inner().await;
            inner.set_underlay_routes([(gone, route.clone()), (stays, route.clone())].into());
        }
        drop(holder);
        for _ in 0..2 {
            dp.inner()
                .await
                .set_underlay_routes([(stays, route.clone())].into());
        }
        let in_routes = dp
            .inner()
            .await
            .ur_out
            .watch
            .keys()
            .copied()
            .collect::<Vec<_>>();
        let published = dp.departures.load().routes.underlay.watch.clone();
        assert_eq!(in_routes, [stays]);
        assert_eq!(published.keys().copied().collect::<Vec<_>>(), [stays]);
        assert!(
            core::ptr::eq(&*published[&stays], &*stays_holder),
            "the one held stays the same"
        );
    }

    fn packet() -> PacketMut {
        PacketMut::from(&[0u8; 1200][..])
    }

    fn ep() -> DynEndpoint {
        DynEndpoint::udp("192.0.2.1:41641".parse().unwrap())
    }

    /// A flood from an overlay that the dataplane doesn't keep up with: a packet that doesn't go ahead, sent
    /// after it, waits behind no more than [`FROM_OVERLAY_LIMIT`] of it, and the rest is dropped.
    #[tokio::test]
    async fn a_flood_from_an_overlay_queues_at_most_a_mebibyte() {
        let (dp, ..) = DataPlane::new(NodeKeyPair::random());
        let (overlay, up, _down) = dp.new_overlay_transport().await;
        let mut queued = 0;
        while up.dropped() == 0 {
            up.send_or_drop((overlay, vec![packet()])).unwrap();
            queued += 1200;
        }
        queued -= 1200;
        assert!(
            queued <= 1 << 20,
            "{queued} bytes wait ahead of the next packet"
        );
        assert!(queued >= (1 << 20) * 3 / 4, "only {queued} bytes fit");
    }

    /// Fills an underlay's queue until it has no [`ROOM`].
    async fn fill(dp: &DataPlane, id: UnderlayTransportId) {
        let queue = dp.core_state.lock().await.underlay_transports[&id].clone();
        while queue.has_room(ROOM) {
            queue.send_or_drop((ep(), vec![packet(); 64])).unwrap();
        }
    }

    /// Runs the dataplane until it has taken what waits from overlays, and says how long that took.
    async fn until_taken(dp: &DataPlane, up: &Tx<FromOverlay>) -> Duration {
        let start = tokio::time::Instant::now();
        while !up.has_room(FROM_OVERLAY_LIMIT) {
            dp.step_out().await;
        }
        start.elapsed()
    }

    /// An underlay that takes nothing, such as a socket on an interface that is gone, holds up packets from
    /// overlays once, for [`STALLED`], and then no more.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_underlay_is_passed_over() {
        let (dp, _disco, _stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let (stuck, _rx, _) = dp.new_underlay_transport(Backpressure::Wait).await;
        let (overlay, up, _down) = dp.new_overlay_transport().await;
        fill(&dp, stuck).await;

        for waits in [STALLED, Duration::ZERO] {
            up.send((overlay, vec![packet()])).await.unwrap();
            let took = until_taken(&dp, &up).await;
            assert!(took >= waits && took < waits + 2 * RECHECK, "{took:?}");
        }
    }

    /// Packets from underlays go on while those from overlays are held up, as by a large batch being sealed
    /// on a machine with no cores to spare: each direction has a task of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn packets_from_underlays_do_not_wait_for_those_from_overlays() {
        let (dp, _disco, mut stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let dp = Arc::new(dp);
        let (underlay, _rx, from_net) = dp.new_underlay_transport(Backpressure::Wait).await;

        let busy = dp.out_state.lock().await;
        let run = tokio::spawn(dp.clone().run());
        let mut answer = [0u8; 20];
        answer[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let answer = PacketMut::from(&answer[..]);
        from_net.send((underlay, ep(), vec![answer])).await.unwrap();

        let (_, _, got, _) = tokio::time::timeout(Duration::from_secs(5), stun.recv())
            .await
            .expect("the STUN answer goes on while packets from overlays wait")
            .unwrap();
        assert_eq!(got.len(), 1);
        drop(busy);
        run.abort();
    }

    /// A runtime that shuts down may cancel the inbound task while another worker still polls `run`, which is no
    /// error: it waits to be dropped, too.
    #[test]
    fn a_runtime_that_shuts_down_is_no_panic() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (dp, _disco, _stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let mut run = core::pin::pin!(Arc::new(dp).run());
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        {
            let _on = runtime.enter();
            assert!(run.as_mut().poll(&mut cx).is_pending());
        }

        // It waits until its tasks are cancelled.
        drop(runtime);
        assert!(run.as_mut().poll(&mut cx).is_pending());
    }

    /// A change that sets a timer sooner than the one that the outbound task sleeps until wakes it, compared
    /// with what it sleeps until now: it may have passed the timer it waited for when the change began.
    #[tokio::test]
    async fn a_sooner_timer_wakes_the_outbound_task() {
        let (dp, _disco, _stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let woken = || tokio::time::timeout(Duration::ZERO, dp.events_changed.notified());
        let soon = std::time::Instant::now() + Duration::from_secs(3600);
        dp.core_state.lock().await.sleeping_until = Some(soon);
        {
            // The peers' GC, 10 s from now.
            let mut inner = dp.inner().await;
            inner
                .active_peers
                .insert(PeerId(1), std::time::Instant::now());
            drop(inner.process_outbound(vec![]));
        }
        woken()
            .await
            .expect("a timer in 10 s wakes a task sleeping for an hour");

        dp.core_state.lock().await.sleeping_until = Some(std::time::Instant::now());
        drop(dp.inner().await);
        assert!(woken().await.is_err(), "a later timer wakes nobody");
    }

    /// Packets that keep arriving from the network must not restart the wait for a stuck underlay.
    #[tokio::test(start_paused = true)]
    async fn arrivals_do_not_restart_the_wait() {
        let (dp, _disco, _stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let (stuck, _rx, _) = dp.new_underlay_transport(Backpressure::Wait).await;
        let (busy, _rx2, from_net) = dp.new_underlay_transport(Backpressure::Wait).await;
        let (overlay, up, _down) = dp.new_overlay_transport().await;
        fill(&dp, stuck).await;
        up.send((overlay, vec![packet()])).await.unwrap();

        let arrivals = async {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                from_net.send((busy, ep(), vec![packet()])).await.unwrap();
            }
        };
        let taken = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                _ = arrivals => unreachable!(),
                took = until_taken(&dp, &up) => took,
            }
        });
        let took = taken.await.expect("still not taken after 10 s");
        assert!(took < STALLED + 2 * RECHECK, "{took:?}");
    }

    /// How long 20 batches from an overlay, 5 ms apart, wait in all, while an underlay that is alive but slow, as a DERP
    /// server can be, has room for 10 ms in every 50.
    async fn waits_beside_a_slow_underlay(backpressure: Backpressure) -> Duration {
        let (dp, _disco, _stun, _peers) = DataPlane::new(NodeKeyPair::random());
        let (slow, mut rx, _) = dp.new_underlay_transport(backpressure).await;
        let (overlay, up, _down) = dp.new_overlay_transport().await;
        let queue = dp.core_state.lock().await.underlay_transports[&slow].clone();
        // It takes a while to send what it has, and then gets more.
        let busy = async {
            loop {
                while queue.has_room(ROOM) {
                    queue.send_or_drop((ep(), vec![packet(); 64])).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                while !queue.has_room(ROOM) {
                    rx.recv().await;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let batches = async {
            let mut waited = Duration::ZERO;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                up.send((overlay, vec![packet()])).await.unwrap();
                waited += until_taken(&dp, &up).await;
            }
            waited
        };
        tokio::select! {
            _ = busy => unreachable!(),
            waited = batches => waited,
        }
    }

    /// A slow DERP server mustn't hold up the packets for other peers: nothing waits for an underlay that
    /// [drops][Backpressure::Drop]. One that is waited for holds them up for most of the time.
    #[tokio::test(start_paused = true)]
    async fn a_slow_underlay_that_drops_holds_up_nothing() {
        assert_eq!(
            waits_beside_a_slow_underlay(Backpressure::Drop).await,
            Duration::ZERO
        );
        let waited = waits_beside_a_slow_underlay(Backpressure::Wait).await;
        eprintln!("20 batches beside a slow underlay that is waited for: {waited:?}");
        assert!(waited >= Duration::from_millis(200), "{waited:?}");
    }
}
