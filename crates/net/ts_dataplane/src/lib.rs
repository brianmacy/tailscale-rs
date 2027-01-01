#![doc = include_str!("../README.md")]

extern crate ts_disco_protocol as disco;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use ts_bart::RoutingTable;
use ts_packet::PacketMut;
use ts_packetfilter::{FilterExt, IpProto};
use ts_time::{Handle, Scheduler, TimeRange};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{Endpoint, NodeKeyPair, NodePublicKey, Source};

use crate::flows::{Grounds, Known};

#[cfg(feature = "async_tokio")]
mod arrivals;
#[cfg(feature = "async_tokio")]
pub mod async_tokio;
#[cfg(feature = "async_tokio")]
mod departures;
#[cfg(feature = "async_tokio")]
mod express;
mod fit;
#[cfg(feature = "async_tokio")]
mod flow_queue;
mod flows;
#[cfg(test)]
mod fuzz_test;
mod group;
mod header;
pub mod overlay_router;
mod packet_ident;
#[cfg(feature = "async_tokio")]
pub mod queue;
mod size_watch;
pub mod underlay_router;
#[cfg(feature = "async_tokio")]
mod work;

pub use fit::SMALL_PATH_INNER;
pub use packet_ident::{GeneveHeader, PacketIdent, PacketType};
pub use size_watch::{HeldSizeWatch, SizeWatch};

/// Duration without traffic after which to remove a peer from the active map.
const PEER_EXPIRATION: Duration = Duration::from_secs(45);

/// A data plane subsystem that can be the subject of timer events.
pub enum Subsystem {
    /// The wireguard component.
    Wireguard,

    /// Peer activity garbage collection.
    PeerGc,

    /// Answering handshakes that came before their peers were known.
    EarlyHandshakes,

    /// Sending the handshakes that found no way to their peers once there is one, or forgetting them.
    Unrouted,
}

/// The last handshake initiation to a peer that found no way to it, see [`DataPlane::waiting_for_a_way`].
struct Unrouted {
    /// When it was sent: it is sent again once there is a way only until the tunnel would repeat it anyway.
    at: Instant,
    packet: PacketMut,
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    /// Wireguard encryption/decryption.
    pub wireguard: Endpoint,

    /// Outbound overlay router.
    pub or_out: overlay_router::outbound::Router,
    /// Outbound underlay router.
    pub ur_out: underlay_router::outbound::Router,

    /// Inbound source filter. [`DataPlane::set_source_filter`] sets it, here and for the flows.
    src_filter_in: Arc<ts_bart::Table<PeerId>>,
    /// Inbound overlay router.
    pub or_in: overlay_router::inbound::Router,

    /// The packet filter. Set it with [`DataPlane::set_packet_filter`].
    pub packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,

    /// The peers whose packets the rules may let in; `None` for all. Set it with [`DataPlane::set_heard_peers`].
    heard_peers: Option<HashSet<PeerId>>,

    /// The flows this node sent or the rules let in, whose later packets the packet filter lets in. Behind
    /// a lock of its own, as the outbound task notes what it sends without the dataplane's.
    flows: Arc<Mutex<flows::Flows>>,

    /// This node's peer API, at each of its own addresses. New TCP connections to it get in
    /// whatever the rules say, as in Go's `tstun`: the API decides itself who may use what.
    pub peer_api: Vec<SocketAddr>,

    /// How often the path of a peer with a session changed, for [`DataPlane::health_version`].
    path_changes: u64,

    /// Per-peer timestamps of last outgoing data packets.
    ///
    /// Used to determine whether we should be running path discovery for this peer.
    pub active_peers: HashMap<PeerId, Instant>,

    /// Events queued for future processing.
    pub events: Scheduler<Subsystem>,

    /// Next event for the wireguard subsystem.
    pub wg_next: Option<Handle<Subsystem>>,

    /// Next event for the peer gc subsystem.
    pub peer_gc_next: Option<Handle<Subsystem>>,

    /// Set while early handshakes are to be answered, see [`DataPlane::peers_or_routes_changed`].
    early_next: Option<Handle<Subsystem>>,

    /// The way that each handshake kept by [`Endpoint::early_sources`] came: where it is answered while there is no
    /// route to its peer. At most as many as are kept, and those just answered or forgotten.
    early_ways: HashMap<NodePublicKey, Way>,
    /// For each peer whose last handshake initiation found no way: that initiation, see
    /// [`DataPlane::waiting_for_a_way`].
    unrouted: HashMap<PeerId, Unrouted>,
    /// When [`Subsystem::Unrouted`] is due, while there are any.
    unrouted_next: Option<Handle<Subsystem>>,
    /// Goes up when the peers in `unrouted` change.
    unrouted_changes: u64,
    /// The tunnel's [`ts_tunnel::Endpoint::held_version`] when [`Subsystem::Unrouted`] was last scheduled.
    scheduled_held: u64,
}

/// An underlay, and an address on it.
type Way = (UnderlayTransportId, DynEndpoint);

impl DataPlane {
    /// Creates a new data plane for a wireguard node key.
    pub fn new(my_key: NodeKeyPair) -> Self {
        DataPlane {
            wireguard: Endpoint::new(my_key),
            or_out: Default::default(),
            ur_out: Default::default(),
            src_filter_in: Default::default(),
            or_in: Default::default(),
            events: Default::default(),
            packet_filter: Arc::new(ts_packetfilter::DropAllFilter),
            heard_peers: None,
            flows: Default::default(),
            peer_api: Vec::new(),
            path_changes: 0,
            active_peers: Default::default(),
            wg_next: None,
            peer_gc_next: None,
            early_next: None,
            early_ways: HashMap::new(),
            unrouted: HashMap::new(),
            unrouted_next: None,
            scheduled_held: 0,
            unrouted_changes: 0,
        }
    }

    /// Remove padding from `packets`.
    ///
    /// Packets which do not superficially match the structure of an IPv4 or IPv6 packet are
    /// removed from `packets`.
    fn unpad_packets(packets: &mut Vec<PacketMut>) {
        packets.retain_mut(|packet| {
            if let Some(sz) = packet.get_ip_len() {
                packet.resize(sz);
                true
            } else {
                false
            }
        });
    }

    /// Puts in new rules. They are asked again about the flows that peers opened under the old ones, so that what they
    /// refuse does not go on.
    pub fn set_packet_filter(&mut self, filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>) {
        self.packet_filter = filter;
        self.flows().rules_changed();
    }

    /// Puts in a new source filter. As with new rules, the flows that peers opened go to the rules again.
    pub fn set_source_filter(&mut self, filter: Arc<ts_bart::Table<PeerId>>) {
        self.flows().set_sources(filter.clone());
        self.src_filter_in = filter;
    }

    /// Hears only these peers from now on, or all with `None`: whatever the rules say, nothing gets in from another but
    /// replies to what this node sent. As with new rules, the flows that peers opened go to the rules again.
    pub fn set_heard_peers(&mut self, peers: Option<HashSet<PeerId>>) {
        self.heard_peers = peers;
        self.flows().rules_changed();
    }

    /// Sets this node's own addresses in the tailnet. What it sends from any other is forwarded, as by an exit node, and
    /// may belong to what a peer opened, so a connection from there counts as opened from there only if its first SYN
    /// was seen.
    pub fn set_own_addresses(&mut self, addresses: Vec<IpAddr>) {
        self.flows().set_own(addresses);
    }

    /// This node's own addresses, from [`Self::set_own_addresses`].
    pub fn own_addresses(&self) -> Vec<IpAddr> {
        self.flows().own().to_vec()
    }

    /// Sets the way to each peer.
    pub fn set_underlay_routes(
        &mut self,
        routes: HashMap<PeerId, (ts_transport::UnderlayTransportId, DynEndpoint)>,
    ) {
        let is_news = self.wireguard.peer_health(Instant::now()).any(|(id, ..)| {
            let id = PeerId(id.0);
            self.ur_out.table.get(&id) != routes.get(&id)
        });
        self.path_changes += u64::from(is_news);
        self.ur_out.set_table(routes);
        self.note_ways();
    }

    /// A hold on the size watch of `peer`, for its path discoverer: made at `now` if there is none (#69).
    pub fn size_watch(&mut self, peer: PeerId, now: Instant) -> HeldSizeWatch {
        self.ur_out
            .watch
            .entry(peer)
            .or_insert_with(|| Arc::new(SizeWatch::new(now)))
            .hold()
    }

    /// Sets the peers whose path takes small packets only, with the largest packet in the tunnel for each
    /// (brianmacy/tailscale-rs#69). A change for a peer with a session counts as a change of its health.
    pub fn set_small_paths(&mut self, small: HashMap<PeerId, u16>) {
        let is_news = self.wireguard.peer_health(Instant::now()).any(|(id, ..)| {
            let id = PeerId(id.0);
            self.ur_out.small.contains_key(&id) != small.contains_key(&id)
        });
        self.path_changes += u64::from(is_news);
        self.ur_out.set_small(small);
    }

    /// Tells the tunnel which peers have a way, a route: data for those without one waits there, unsealed, until
    /// [`Self::send_unrouted`] sends it, rather than being sealed for nowhere (brianmacy/tailscale-rs#63).
    fn note_ways(&mut self) {
        let table = &self.ur_out.table;
        self.wireguard
            .set_ways(|id| table.contains_key(&PeerId(id.0)));
    }

    /// To be called after changing the peers of [`Self::wireguard`] or the routes to them.
    ///
    /// A handshake may have come before this node knew the peer that sent it. If the peer is there now,
    /// [`Self::process_events`] is due at once, and answers it: over the route to the peer, or, if there is none
    /// yet, where the handshake came from, as one that comes now would be.
    ///
    /// A handshake that found no way to its peer is sent as soon as there is one, see [`Self::waiting_for_a_way`].
    pub fn peers_or_routes_changed(&mut self) {
        self.note_ways();
        if self.early_next.is_none() && !self.answerable_early_peers().is_empty() {
            let now = TimeRange::new_around(Instant::now(), Duration::ZERO);
            self.early_next = Some(self.events.add(now, Subsystem::EarlyHandshakes));
        }
        self.schedule_unrouted();
    }

    /// The peers whose last handshake initiation found no way to them: traffic for them waits, and the initiation is
    /// sent once there is a way (brianmacy/tailscale-rs#65). Each goes when that is done, when the tunnel has given
    /// up on or replaced that initiation, or when it is older than [`ts_tunnel::HANDSHAKE_RETRY_TIMEOUT`].
    ///
    /// So are the peers whose data waits for a way, with a session that could seal it: as one whose handshake was
    /// answered where it came from before there was a route (#63).
    pub fn waiting_for_a_way(&self) -> impl Iterator<Item = PeerId> + '_ {
        let held = self.wireguard.held().map(|(id, _)| PeerId(id.0));
        let held = held.filter(|peer| !self.unrouted.contains_key(peer));
        self.unrouted.keys().copied().chain(held)
    }

    /// A number that goes up when [`Self::waiting_for_a_way`] changes. Cheap to ask.
    pub fn waiting_for_a_way_version(&self) -> u64 {
        self.unrouted_changes + self.wireguard.held_version()
    }

    /// Whether there is a way to `peer`.
    fn has_way(&self, peer: &PeerId) -> bool {
        self.ur_out.table.contains_key(peer) || self.ur_out.handshake_retries.contains_key(peer)
    }

    /// Routes what goes to peers. Without a way to a peer, its packets are dropped, but its last handshake
    /// initiation is kept for when there is one; one that goes out replaces it.
    fn route_to_peers(
        &mut self,
        batches: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> underlay_router::outbound::Result {
        let now = Instant::now();
        let mut routed = Vec::new();
        let mut kept = false;
        for (peer, packets) in batches {
            let initiation = packets
                .iter()
                .rev()
                .find(|packet| ts_tunnel::is_handshake_initiation(packet.as_ref()));
            if self.has_way(&peer) {
                if initiation.is_some() && self.unrouted.remove(&peer).is_some() {
                    self.unrouted_changes += 1;
                }
                routed.push((peer, packets));
                continue;
            }
            tracing::debug!(
                peer_id = %peer,
                n_packets = packets.len(),
                handshake = initiation.is_some(),
                "no way to the peer yet, dropping its packets"
            );
            if let Some(packet) = initiation {
                let packet = packet.clone();
                if self
                    .unrouted
                    .insert(peer, Unrouted { at: now, packet })
                    .is_none()
                {
                    self.unrouted_changes += 1;
                }
                kept = true;
            }
        }
        if kept {
            self.schedule_unrouted();
        }
        self.ur_out.route(routed)
    }

    /// Schedules [`Subsystem::Unrouted`]: at once if there is a way to a peer now, or else when the first kept
    /// initiation gets too old.
    fn schedule_unrouted(&mut self) {
        let now = Instant::now();
        let routes = &self.ur_out.table;
        let mut held = self.wireguard.held();
        let due = if self.unrouted.keys().any(|peer| self.has_way(peer))
            || held.any(|(id, _)| routes.contains_key(&PeerId(id.0)))
        {
            Some(now)
        } else {
            let kept = self.unrouted.values().map(|kept| kept.at);
            let first = kept
                .chain(self.wireguard.held().map(|(_, since)| since))
                .min();
            first.map(|at| at + ts_tunnel::HANDSHAKE_RETRY_TIMEOUT)
        };
        self.scheduled_held = self.wireguard.held_version();
        self.unrouted_next = due.map(|at| {
            let at = TimeRange::new_around(at.max(now), Duration::ZERO);
            self.events.add(at, Subsystem::Unrouted)
        });
    }

    /// Sends the kept initiations to the peers that have a way now, and forgets those that are too old or no longer
    /// waited for. The same message, not a new initiation: it never got out, and the tunnel still waits for its answer.
    ///
    /// The same for data that waits for a way, see [`Self::note_ways`]: it goes, sealed now, after the initiation.
    fn send_unrouted(&mut self, now: Instant, to_peers: &mut HashMap<PeerId, Vec<PacketMut>>) {
        let held: Vec<ts_tunnel::PeerId> = self.wireguard.held().map(|(id, _)| id).collect();
        let mut released = Vec::with_capacity(held.len());
        for id in held {
            for (id, packets) in self.wireguard.release_held(id, now).to_peers {
                self.active_peers.insert(PeerId(id.0), now);
                released.push((PeerId(id.0), packets));
            }
        }
        let before = self.unrouted.len();
        for (peer, kept) in core::mem::take(&mut self.unrouted) {
            let awaited = self
                .wireguard
                .awaits_answer_to(ts_tunnel::PeerId(peer.0), kept.packet.as_ref());
            if !awaited || now >= kept.at + ts_tunnel::HANDSHAKE_RETRY_TIMEOUT {
                tracing::debug!(peer_id = %peer, awaited, "a handshake that found no way to the peer is forgotten");
                continue;
            }
            if !self.has_way(&peer) {
                self.unrouted.insert(peer, kept);
                continue;
            }
            tracing::debug!(peer_id = %peer, "there is a way to the peer now: sending the handshake that found none");
            self.active_peers.insert(peer, now);
            to_peers.entry(peer).or_default().push(kept.packet);
        }
        for (peer, packets) in released {
            to_peers.entry(peer).or_default().extend(packets);
        }
        if self.unrouted.len() != before {
            self.unrouted_changes += 1;
        }
        self.schedule_unrouted();
    }

    /// The peers whose early handshake can be answered now, with the way that it came for those without a route.
    fn answerable_early_peers(&self) -> Vec<(ts_tunnel::PeerId, Option<Way>)> {
        let routes = &self.ur_out.table;
        self.wireguard
            .early_peers()
            .filter_map(|id| {
                if routes.contains_key(&PeerId(id.0)) {
                    return Some((id, None));
                }
                let way = self.early_ways.get(&self.wireguard.peer_key(id)?)?;
                Some((id, Some(way.clone())))
            })
            .collect()
    }

    /// Notes the way that the handshakes kept from `from` came, after a batch from there with a handshake.
    fn note_early_ways(&mut self, from: Source, underlay: UnderlayTransportId, ep: &DynEndpoint) {
        let kept: HashMap<NodePublicKey, Source> = self
            .wireguard
            .early_sources()
            .map(|(key, source)| (*key, source))
            .collect();
        self.early_ways.retain(|key, _| kept.contains_key(key));
        for (key, source) in kept {
            if source == from {
                self.early_ways.insert(key, (underlay, ep.clone()));
            }
        }
    }

    /// A number that goes up when [`ts_tunnel::Endpoint::health_version`] does, or when the way changes to a peer that
    /// has a session or a handshake.
    pub fn health_version(&self) -> u64 {
        self.wireguard.health_version() + self.path_changes
    }

    fn flows(&self) -> MutexGuard<'_, flows::Flows> {
        lock(&self.flows)
    }

    /// Notes the flows that the packets open or keep open, so that their answers are let in.
    fn note_flows(flows: &Mutex<flows::Flows>, packets: &[PacketMut], now: Instant) {
        let mut flows = lock(flows);
        for packet in packets {
            if let Some(header) = header::Header::of(packet.as_ref()) {
                flows.sent(&header, now);
            }
        }
    }

    /// Whether data sealed for `peer` while it had `key` may still go out: not if the peer is gone or has
    /// another key since, as nothing negotiated with the old key may survive.
    pub fn still_sealing_for(
        &self,
        peer: ts_tunnel::PeerId,
        key: Option<ts_tunnel::NodePublicKey>,
    ) -> bool {
        key.is_some() && self.wireguard.peer_key(peer) == key
    }

    /// Processes packets originating from the local device, sealed at once.
    pub fn process_outbound(&mut self, packets: Vec<PacketMut>) -> OutboundResult {
        let OutboundLater {
            mut to_peers,
            loopback,
            sealing,
        } = self.process_outbound_later(packets);
        for (_, to, job) in sealing {
            to_peers.entry(to).or_default().extend(job.seal());
        }
        OutboundResult { to_peers, loopback }
    }

    /// Processes packets originating from the local device. The data for peers comes back unsealed,
    /// with where it goes, to be sealed by the caller, perhaps on other threads. For each peer, the
    /// jobs are in the order of their nonces, and should be sent in that order.
    #[tracing::instrument(skip_all, level = "trace", fields(n_packets = packets.len()))]
    pub fn process_outbound_later(&mut self, packets: Vec<PacketMut>) -> OutboundLater {
        Self::note_flows(&self.flows, &packets, Instant::now());
        self.route_outbound_later(packets)
    }

    /// As [`Self::process_outbound_later`], for packets whose flows are noted already.
    fn route_outbound_later(&mut self, packets: Vec<PacketMut>) -> OutboundLater {
        let overlay_router::outbound::Result {
            to_wireguard,
            loopback,
        } = self.or_out.route(packets);

        let now = Instant::now();

        let to_wireguard = to_wireguard
            .into_iter()
            .map(|(id, mut packets)| {
                self.active_peers.insert(id, now);
                if fit::fit(&mut packets, self.ur_out.small_for(&id))
                    && let Some(watch) = self.ur_out.watch.get(&id)
                {
                    watch.large_out(now);
                }
                (ts_tunnel::PeerId(id.0), packets)
            })
            .collect::<Vec<_>>();

        let sent = self.wireguard.send_later(Instant::now(), to_wireguard);
        let (to_peers, sealing) = self.send_result(sent);
        self.ensure_events(now);

        OutboundLater {
            to_peers,
            loopback,
            sealing,
        }
    }

    /// What follows data that was sent without the dataplane, with nonces from a snapshot: for each peer,
    /// when it was sent first and last. See [`ts_tunnel::Endpoint::sent_later`]. The handshakes that this
    /// starts come back.
    #[cfg(feature = "async_tokio")]
    fn sent_later(
        &mut self,
        notes: impl IntoIterator<Item = (ts_tunnel::PeerId, (Instant, Instant))>,
    ) -> underlay_router::outbound::Result {
        let now = Instant::now();
        let mut to_peers = underlay_router::outbound::Result::new();
        for (peer, (first, last)) in notes {
            let active = self.active_peers.entry(PeerId(peer.0)).or_insert(last);
            *active = (*active).max(last);
            let sent = self.wireguard.sent_later(peer, (first, last), now);
            let (handshakes, sealing) = self.send_result(sent);
            debug_assert!(sealing.is_empty(), "no data waits");
            for (to, packets) in handshakes {
                to_peers.entry(to).or_default().extend(packets);
            }
        }
        self.ensure_events(now);
        to_peers
    }

    /// Where what the tunnel sends goes: the packets that are ready, and the data to seal.
    fn send_result(
        &mut self,
        sent: ts_tunnel::SendResult,
    ) -> (underlay_router::outbound::Result, Vec<Sealing>) {
        let ts_tunnel::SendResult {
            to_peers: encrypted,
            sealing,
        } = sent;

        let to_peers = self.route_to_peers(encrypted.into_iter().map(|(k, v)| (PeerId(k.0), v)));
        // Data goes only where the peer's route is: handshakes alone are sent twice.
        let sealing = sealing
            .into_iter()
            .filter_map(|(peer, job)| {
                let to = self.ur_out.table.get(&PeerId(peer.0)).cloned();
                if to.is_none() {
                    tracing::trace!(?peer, "no route to peer, dropping");
                }
                Some((peer, to?, job))
            })
            .collect();
        (to_peers, sealing)
    }

    /// Processes packets received from elsewhere, which all came from the given address, opened at
    /// once.
    pub fn process_inbound(
        &mut self,
        underlay: UnderlayTransportId,
        from: &DynEndpoint,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        let mut later = self.process_inbound_later(underlay, from, packets);
        let opened = core::mem::take(&mut later.received.opening)
            .into_iter()
            .map(|(peer, job)| (peer, job.open()));
        self.finish_inbound(later, opened)
    }

    /// Processes packets received from elsewhere, which all came from the given address, as far as
    /// can be done without opening them: data for live sessions comes back in
    /// [`InboundLater::received`]'s `opening`, to be opened by the caller, perhaps on other threads,
    /// and passed to [`Self::finish_inbound`]. Batches must be finished in the order that they were
    /// received.
    pub fn process_inbound_later(
        &mut self,
        underlay: UnderlayTransportId,
        from: &DynEndpoint,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundLater {
        // Nearly all are WireGuard's: they stay where they are, in the vector they came in, and only the
        // others are taken out.
        let mut wireguard: Vec<PacketMut> = packets.into_iter().collect();
        let (mut disco, mut stun) = (vec![], vec![]);
        for pkt in wireguard.extract_if(.., |pkt| {
            !matches!(
                PacketIdent::identify(pkt.as_ref()).ty,
                PacketType::Wireguard | PacketType::Unknown
            )
        }) {
            match PacketIdent::identify(pkt.as_ref()).ty {
                PacketType::Disco => disco.push(pkt),
                _ => stun.push(pkt),
            }
        }

        let ep = from;
        let from = from
            .as_udp()
            .map(Source::Udp)
            .or_else(|| from.as_derp().map(Source::Derp))
            .unwrap_or(Source::Other);

        // A handshake from a key that is no peer's yet is kept: so is the way it came.
        let initiation = wireguard.iter().any(|packet| packet.first() == Some(&1));
        let received = self.wireguard.recv_later(Instant::now(), from, wireguard);
        if initiation {
            self.note_early_ways(from, underlay, ep);
        }
        InboundLater {
            received,
            disco,
            stun,
        }
    }

    /// Lets through what was opened of a batch from [`Self::process_inbound_later`], and does the
    /// rest: the sessions' checks, the filters, the flows and the routes. Nothing that the packets
    /// say counts before this.
    pub fn finish_inbound(
        &mut self,
        later: InboundLater,
        opened: impl IntoIterator<Item = (ts_tunnel::PeerId, ts_tunnel::Opened)>,
    ) -> InboundResult {
        let InboundLater {
            mut received,
            disco,
            stun,
        } = later;
        self.wireguard.commit(Instant::now(), opened, &mut received);
        let ts_tunnel::RecvResult {
            to_local,
            to_peers,
            mut to_source,
            opening: _,
        } = received;
        let now = Instant::now();

        let mut flows = lock(&self.flows);
        let peer_api = &self.peer_api;
        let heard_peers = self.heard_peers.as_ref();
        let to_local = to_local
            .into_iter()
            .filter_map(
                |(peer_id, mut packets)| -> Option<(ts_tunnel::PeerId, Vec<PacketMut>)> {
                    Self::unpad_packets(&mut packets);
                    if let Some(watch) = self.ur_out.watch.get(&PeerId(peer_id.0)) {
                        watch.came_in();
                    }
                    if let Some(limit) = self.ur_out.small.get(&PeerId(peer_id.0)) {
                        for packet in &mut packets {
                            fit::clamp_mss(packet, usize::from(*limit));
                        }
                    }
                    if packets.is_empty() {
                        None
                    } else {
                        Some((peer_id, packets))
                    }
                },
            )
            .map(
                |(peer_id, mut packets)| -> (ts_tunnel::PeerId, Vec<PacketMut>) {
                    let _span = tracing::trace_span!(
                        "src_filter_inbound",
                        peer_id = ?peer_id,
                        n_packet = packets.len(),
                    )
                    .entered();

                    packets.retain(|packet| {
                        let Some(src) = packet.get_src_addr() else {
                            tracing::trace!("does not look like ip packet");
                            return false;
                        };
                        let verdict = if let Some(allowed_peer) = self.src_filter_in.lookup(src) {
                            *allowed_peer == PeerId(peer_id.0)
                        } else {
                            tracing::trace!(remote_ip = %src, "unknown peer address");
                            false
                        };
                        tracing::trace!(?src, verdict);
                        verdict
                    });

                    (peer_id, packets)
                },
            )
            .map(|(peer_id, mut v)| {
                let _span =
                    tracing::trace_span!("packet_filter_inbound", n_packet = v.len()).entered();
                let heard = heard_peers.is_none_or(|heard| heard.contains(&PeerId(peer_id.0)));

                v.retain(|pkt| {
                    let Some(header) = header::Header::of(pkt.as_ref()) else {
                        tracing::trace!("not a whole ip packet");
                        return false;
                    };
                    // No peer has a reason to send there, and the replies below skip the rules.
                    if flows::goes_nowhere(header.dst) {
                        tracing::trace!("to a multicast or link-local address");
                        return false;
                    }
                    // Replies to what this node sent get in whatever the rules say.
                    let known = flows.known(&header, now, peer_id);
                    if let Known::LetIn(grounds) = known {
                        tracing::trace!(?grounds, "of a known flow");
                        flows.let_in(&header, now, grounds, peer_id);
                        return true;
                    }
                    let verdict = if !heard {
                        tracing::trace!("from a peer that is not heard");
                        false
                    } else if is_for_peer_api(&header, peer_api) {
                        // Go lets every peer through and leaves it to the peer API. Here the rules
                        // decide: the port itself, or as Go's exit node does for its DNS proxy,
                        // "the internet" on port 53.
                        let tcp = |dst, port| ts_packetfilter::PacketInfo {
                            ip_proto: IpProto::TCP,
                            port,
                            src: header.src,
                            dst,
                        };
                        let to = [
                            tcp(header.dst, header.dst_port()),
                            tcp(internet(header.src), 53),
                        ];
                        let verdict = to
                            .iter()
                            .any(|info| self.packet_filter.can_access(info, []));
                        tracing::trace!(verdict, "a connection to the peer API");
                        verdict
                    } else {
                        let info = ts_packetfilter::PacketInfo {
                            ip_proto: IpProto::new(header.proto.into()),
                            port: header.dst_port(),
                            src: header.src,
                            dst: header.dst,
                        };

                        // TODO(npry): wire in nodecaps
                        let caps = [];
                        let verdict = self.packet_filter.can_access(&info, caps);

                        tracing::trace!(?info, ?caps, verdict);

                        verdict
                    };
                    let grounds = match (verdict, known) {
                        (true, _) => Grounds::Rules,
                        (false, Known::Unsure) => Grounds::Reply,
                        (false, _) => return false,
                    };
                    flows.let_in(&header, now, grounds, peer_id);
                    true
                });

                v
            });

        let now = Instant::now();

        let to_peers = to_peers
            .into_iter()
            .map(|(k, v)| (ts_transport::PeerId(k.0), v))
            .inspect(|(id, _)| {
                self.active_peers.insert(*id, now);
            });

        // Usually one peer's: its vector is routed as it is, rather than a new one grown from it.
        let mut to_local: Vec<Vec<PacketMut>> = to_local.collect();
        drop(flows);
        let to_local = if to_local.len() == 1 {
            to_local.pop().unwrap_or_default()
        } else {
            let mut all = Vec::with_capacity(to_local.iter().map(Vec::len).sum());
            all.extend(to_local.into_iter().flatten());
            all
        };
        let to_local = self.or_in.route(to_local);
        // A peer may be known before the way to it is: it gets its answer where it sent from. Not a handshake that the
        // node starts for one that it refused: whoever has seen a peer's can send it again from anywhere. That one is
        // kept until there is a way (#74).
        let routes = &self.ur_out.table;
        let to_peers: Vec<_> = to_peers
            .filter_map(|(id, packets)| {
                if routes.contains_key(&id) {
                    return Some((id, packets));
                }
                tracing::debug!(peer_id = %id, "no route to the peer yet, answering where it sent from");
                let (initiations, answers) = split_initiations(packets);
                to_source.extend(answers);
                (!initiations.is_empty()).then_some((id, initiations))
            })
            .collect();
        let to_peers = self.route_to_peers(to_peers);

        self.ensure_events(now);

        InboundResult {
            to_local,
            to_peers,
            to_source,
            disco,
            stun,
        }
    }

    /// Return the next time at which [`DataPlane::process_events`] must be called.
    ///
    /// [`DataPlane::process_outbound`], [`DataPlane::process_inbound`] and
    /// [`DataPlane::process_events`] may all update the next event time. Callers should prefer
    /// calling `next_event` as needed to get a correct result, rather than store the returned
    /// value.
    pub fn next_event(&self) -> Option<Instant> {
        self.events.next_dispatch()
    }

    /// Process all queued events that are due for processing.
    ///
    /// Must be called at least as often as dictated by [`DataPlane::next_event`] for the
    /// data plane to function correctly. It is harmless to call it more frequently.
    pub fn process_events(&mut self) -> underlay_router::outbound::Result {
        let mut to_peers = HashMap::new();
        // Answers to early handshakes of peers without a route, where they came from.
        let mut back = underlay_router::outbound::Result::new();
        let now = Instant::now();
        let mut should_gc = false;

        for event in self.events.dispatch(now) {
            match event {
                Subsystem::Wireguard => {
                    let res = self.wireguard.dispatch_events(now);
                    for (id, packets) in res.to_peers {
                        let id = PeerId(id.0);
                        self.active_peers.insert(id, now);
                        to_peers.entry(id).or_insert_with(Vec::new).extend(packets);
                    }
                }
                Subsystem::PeerGc => should_gc = true,
                Subsystem::EarlyHandshakes => {
                    self.early_next = None;
                    for (peer, way) in self.answerable_early_peers() {
                        for (id, packets) in self.wireguard.answer_early(peer, now).to_peers {
                            let id = PeerId(id.0);
                            self.active_peers.insert(id, now);
                            match &way {
                                None => to_peers.entry(id).or_insert_with(Vec::new).extend(packets),
                                Some(way) => {
                                    let (initiations, answers) = split_initiations(packets);
                                    if !answers.is_empty() {
                                        back.entry(way.clone()).or_default().extend(answers);
                                    }
                                    if !initiations.is_empty() {
                                        to_peers
                                            .entry(id)
                                            .or_insert_with(Vec::new)
                                            .extend(initiations);
                                    }
                                }
                            }
                        }
                    }
                    let kept: Vec<NodePublicKey> = self
                        .wireguard
                        .early_sources()
                        .map(|(key, _)| *key)
                        .collect();
                    self.early_ways.retain(|key, _| kept.contains(key));
                }
                Subsystem::Unrouted => {
                    self.unrouted_next = None;
                    self.send_unrouted(now, &mut to_peers);
                }
            }
        }

        if should_gc {
            let _span =
                tracing::trace_span!("peer gc", n_active_peers_pre = self.active_peers.len())
                    .entered();

            self.active_peers.retain(|id, &mut last_traffic| {
                let elapsed = now - last_traffic;
                let keep = elapsed < PEER_EXPIRATION;

                if !keep {
                    tracing::trace!(peer_id = %id, ?elapsed, "peer expired");
                }

                keep
            });

            tracing::trace!(n_active_peers_post = self.active_peers.len());

            // remove so ensure_peer_gc sees there's no pending event and reschedules it
            self.peer_gc_next = None;
        }

        let mut to_peers = self.route_to_peers(to_peers);
        for (way, packets) in back {
            to_peers.entry(way).or_default().extend(packets);
        }
        self.ensure_events(now);

        to_peers
    }

    fn ensure_events(&mut self, now: Instant) {
        // Data began or stopped to wait for a way: it goes when one comes, or is dropped in time.
        if self.wireguard.held_version() != self.scheduled_held {
            self.schedule_unrouted();
        }
        self.ensure_wg();
        self.ensure_peer_gc(now);
    }

    fn ensure_wg(&mut self) {
        self.wg_next = self
            .wireguard
            .next_event()
            .map(|tr| self.events.add(tr, Subsystem::Wireguard));
    }

    fn ensure_peer_gc(&mut self, now: Instant) {
        if self.active_peers.is_empty() {
            self.peer_gc_next = None;
        } else if self.peer_gc_next.is_none() {
            self.peer_gc_next = Some(self.events.add(
                TimeRange::new_around(now + Duration::from_secs(10), Duration::from_millis(2500)),
                Subsystem::PeerGc,
            ));
        }
    }
}

/// Data to seal, with its peer and where it goes.
pub type Sealing = (
    ts_tunnel::PeerId,
    (ts_transport::UnderlayTransportId, DynEndpoint),
    ts_tunnel::SealJob,
);

/// Takes a lock that a panic may have left: what it guards stays whole between calls.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What [`DataPlane::process_outbound_later`] leaves to the caller.
pub struct OutboundLater {
    /// Packets ready to go: handshakes and keepalives.
    pub to_peers: underlay_router::outbound::Result,
    /// Packets for this node itself.
    pub loopback: overlay_router::inbound::Result,
    /// Data to seal, with its peer and where it goes; in the order of its nonces for each peer.
    pub sealing: Vec<Sealing>,
}

/// A received batch that [`DataPlane::process_inbound_later`] took as far as it could without
/// opening it.
pub struct InboundLater {
    /// What the tunnel made of it so far; its `opening` is for the caller.
    pub received: ts_tunnel::RecvResult,
    /// Disco packets.
    pub disco: Vec<PacketMut>,
    /// STUN packets.
    pub stun: Vec<PacketMut>,
}

/// The result of processing outbound packets.
pub struct OutboundResult {
    /// Packets to be sent into underlay transports for transmission.
    pub to_peers: underlay_router::outbound::Result,

    /// Packets to be looped back and delivered to overlay transports.
    pub loopback: overlay_router::inbound::Result,
}

/// The handshake initiations among `packets`, and the rest.
fn split_initiations(packets: Vec<PacketMut>) -> (Vec<PacketMut>, Vec<PacketMut>) {
    let is_initiation = |packet: &PacketMut| ts_tunnel::is_handshake_initiation(packet.as_ref());
    packets.into_iter().partition(is_initiation)
}

/// The result of processing inbound packets.
pub struct InboundResult {
    /// Decrypted packets to be delivered to overlay transports.
    pub to_local: overlay_router::inbound::Result,
    /// Encrypted packets to be sent to wireguard peers by the underlay.
    pub to_peers: underlay_router::outbound::Result,

    /// Packets to be sent back by the underlay to the address that the processed ones came from.
    pub to_source: Vec<PacketMut>,

    /// Encrypted disco packets to be handled externally.
    pub disco: Vec<PacketMut>,

    /// STUN packets to be handled externally.
    pub stun: Vec<PacketMut>,
}

/// Go's probe for "the internet" (`offersExitNodeOrAppConnectorAndPeerHasAutogroupInternet`), in
/// the family of `src`: `0.0.0.0`, or `2000::`.
fn internet(src: IpAddr) -> IpAddr {
    match src {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).into(),
    }
}

/// Whether `packet` is a TCP segment to this node's peer API. Not only the first: the rules are asked again about an open
/// connection when they change.
fn is_for_peer_api(packet: &header::Header, peer_api: &[SocketAddr]) -> bool {
    match packet.transport {
        header::Transport::Tcp { dst_port, .. } => {
            peer_api.contains(&SocketAddr::new(packet.dst, dst_port))
        }
        _ => false,
    }
}

#[cfg(test)]
mod peer_api_tests {
    use std::net::IpAddr;

    use super::*;
    use crate::header::{Header, Transport};

    const ME: [u8; 4] = [100, 64, 0, 1];
    const FAR: [u8; 4] = [203, 0, 113, 80];

    fn syn(dst: [u8; 4], dst_port: u16) -> Header {
        Header {
            src: IpAddr::from([100, 64, 0, 2]),
            dst: IpAddr::from(dst),
            proto: 6,
            transport: Transport::Tcp {
                src_port: 40000,
                dst_port,
                first_syn: true,
            },
            fragment: None,
        }
    }

    #[test]
    fn the_rest_of_a_connection_to_the_peer_api_is_for_it_too() {
        let peer_api = [SocketAddr::from((ME, 5252))];
        let rest = Header {
            transport: Transport::Tcp {
                src_port: 40000,
                dst_port: 5252,
                first_syn: false,
            },
            ..syn(ME, 5252)
        };
        assert!(is_for_peer_api(&rest, &peer_api));
    }

    #[test]
    fn only_connections_to_our_own_peer_api_get_in() {
        let peer_api = [SocketAddr::from((ME, 5252))];
        assert!(is_for_peer_api(&syn(ME, 5252), &peer_api));
        assert!(!is_for_peer_api(&syn(ME, 22), &peer_api));
        // The same port anywhere else, through an exit node, is up to the rules.
        assert!(!is_for_peer_api(&syn(FAR, 5252), &peer_api));
        assert!(!is_for_peer_api(&syn(ME, 5252), &[]));
        let udp = Header {
            transport: Transport::Datagram {
                src_port: 40000,
                dst_port: 5252,
            },
            proto: 17,
            ..syn(ME, 5252)
        };
        assert!(!is_for_peer_api(&udp, &peer_api));
    }
}
