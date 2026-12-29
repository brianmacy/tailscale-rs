//! Packets from underlays, taken on the task that reads them, without the dataplane's lock.
//!
//! How fast a socket is read decides how much the system drops, so between two reads that task does only what
//! is cheap: it looks up each batch's session in a table that the dataplane publishes when sessions begin,
//! puts its data in that peer's lane, in order, and gives it to the crypto workers. It waits for nobody: not
//! for the dataplane's lock, the other direction, or another peer. A lane takes up to [`LANE_LIMIT`], and all
//! lanes together up to [`LANES_LIMIT`], beyond the [`LANE_BASE`] that each lane always has; of a batch, what fits goes in, and the rest of it is dropped and
//! counted. The other peers' packets go on. Disco and STUN go to their own
//! queues. The rest, such as handshakes and data for sessions that the table doesn't have yet, goes to the
//! dataplane's queue. Each queue drops what doesn't fit, so a flood of one kind crowds out none of the others.
//!
//! The dataplane's inbound task opens what waits in the lanes, lets through what was opened in each lane's
//! order, under its lock, and passes it on. It opens a chunk itself only if no other waits for it: when several
//! do, in one lane or in several, the others go to other workers. Until it has passed on what it took from a
//! lane, that still counts in the lane. The session's replay window and whether it still exists are
//! checked there, as the table may be older than the sessions.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};
use ts_tunnel::{OpenJob, Opened, PeerId, RecvKey};

use crate::{
    async_tokio::{DiscoBatch, FromUnderlay, StunBatch},
    packet_ident::{PacketIdent, PacketType},
    queue::{Closed, Dropped, Tx},
    work::{self, Work},
};

/// The most bytes of packets that may wait in one peer's lane to be opened and let through. One peer that is
/// slow, or sends faster than the rest of the path takes, fills only its own lane. It holds one large read
/// from a socket, up to 2 MiB from one sender, and what comes while that is opened, so that a short delay of
/// the inbound task is a wait, not loss, which costs TCP far more. More would only add ping: a lane drains as
/// fast as the cores open it.
pub(crate) const LANE_LIMIT: usize = 4 << 20;

/// The most bytes that may wait in all lanes together, so that many peers can't take all memory. Each lane
/// may always have [`LANE_BASE`], whatever the others have: a few peers that are slow, or that send too
/// much on purpose, fill what the lanes share, but don't take all the room of the others.
pub(crate) const LANES_LIMIT: usize = 16 << 20;

/// What a lane may always have, see [`LANES_LIMIT`].
pub(crate) const LANE_BASE: usize = 128 << 10;

/// What a lane may have before a receiving task that [waits][Arrivals::receive_waiting] waits for room in it.
/// It holds one large read from a socket, up to 2 MiB with GRO, with 128 bytes more for each packet: with less, the
/// reader stands with the rest in hand, and the socket overflows meanwhile. At 512 KiB, 17 % of a UDP flood was
/// lost there on a machine whose cores were busy. What comes beyond it waits in the system's socket, as in Go. It is
/// less than [`LANE_LIMIT`], for those that drop, as the slabs that a socket receives into, see `ts_packet::Slabs`,
/// should not all be held by what waits here.
pub(crate) const WAITING_LANE: usize = (2 << 20) + (256 << 10);

/// The longest that a receiving task waits for room in a lane while none is freed: then the inbound task is
/// stuck, and what doesn't fit is dropped. As long as room is freed, it waits, as the socket's reader does in
/// Go: handshakes and disco behind the batch in the socket wait as long. A round of the inbound task frees its
/// room only once it is passed on, which takes far less on a loaded machine. While an overlay without room holds
/// the lanes, it counts from when that would be passed over, see [`Shared::hold`]: one that takes a little at a time
/// is waited for, and one that takes nothing is passed over after `STALLED`, and the lanes drain then.
pub(crate) const HELD_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// Where a batch came from.
pub(crate) type Origin = (UnderlayTransportId, DynEndpoint);

/// What the receiving tasks and the dataplane share.
pub(crate) struct Shared {
    /// The sessions that may receive, by receiver id. Swapped whole when sessions begin.
    sessions: RwLock<Arc<HashMap<u32, Session>>>,
    /// Lanes that have something waiting and that the inbound task doesn't know of yet.
    ready: Mutex<Vec<Arc<Lane>>>,
    /// Wakes the inbound task: a lane has something new, or a chunk on another worker is done.
    pub(crate) wake: work::Done,
    /// The dataplane's queue, for what isn't data of a session in the table, nor disco or STUN.
    control: Tx<FromUnderlay>,
    /// Disco and STUN go to their own queues at once, so that what fills the dataplane's queue, such as a
    /// stranger's flood of data for no session, doesn't crowd them out.
    disco: Tx<DiscoBatch>,
    stun: Tx<StunBatch>,
    /// What lanes dropped; shared with what the queue drops.
    dropped: Arc<Dropped>,
    /// The bytes in all lanes, see [`LANES_LIMIT`].
    bytes: AtomicUsize,
    /// How many chunks wait for the inbound task to open them.
    waiting: AtomicUsize,
    /// Wakes the receiving tasks that wait for room in a lane.
    room: tokio::sync::Notify,
    /// How many receiving tasks wait for room in a lane.
    room_waiters: AtomicUsize,
    /// When the overlay would be passed over that held up the lanes last, because it is waited for and had no room.
    /// It moves on whenever that overlay takes something. It stays once the lanes go on: what the inbound task takes
    /// from them then frees their room only a moment later.
    held: Mutex<Option<tokio::time::Instant>>,
    /// What the system dropped in the receiving sockets' buffers, as the underlays count it.
    in_socket: AtomicU64,
}

/// A session that may receive, and its peer's lane.
#[derive(Clone)]
struct Session {
    peer: PeerId,
    key: RecvKey,
    lane: Arc<Lane>,
}

/// The data of one peer, waiting to be opened or let through, in the order that it came.
pub(crate) struct Lane {
    peer: PeerId,
    queue: Mutex<LaneQueue>,
}

#[derive(Default)]
struct LaneQueue {
    chunks: VecDeque<(Chunk, usize)>,
    /// The bytes of the chunks, and of those taken that the inbound task didn't pass on yet.
    bytes: usize,
    /// Whether the inbound task knows of this lane: it is in [`Shared::ready`] or the task's own list.
    listed: bool,
}

/// A chunk of a peer's data.
pub(crate) struct Chunk {
    from: Origin,
    work: ChunkWork,
}

enum ChunkWork {
    /// To be opened by the inbound task, when it comes to it: on a machine with no cores to spare, or for a
    /// batch too small to hand to another worker.
    Waiting(OpenJob),
    /// Opened or being opened on another worker.
    Started(Work<Opened>),
}

/// What a lane gave the inbound task.
pub(crate) enum Taken {
    /// Opened, with where it came from; `None` if opening it failed. It counts in the lane with the bytes
    /// given until [`Shared::release`]d.
    Opened(Origin, Option<Opened>, usize),
    /// The lane has nothing more that is done; it stays on the inbound task's list.
    Wait,
    /// The lane is empty; the next that comes lists it again.
    Empty,
    /// The first chunk weighs more than the room given; it stays on the inbound task's list.
    NoRoom,
}

impl Lane {
    fn new(peer: PeerId) -> Arc<Self> {
        Arc::new(Self {
            peer,
            queue: Default::default(),
        })
    }

    /// The peer whose data this is.
    pub(crate) fn peer(&self) -> PeerId {
        self.peer
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, LaneQueue> {
        // Nothing panics while holding it, and a queue of chunks has no invariant that a panic could break.
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the first chunk if it weighs no more than `room`, opening it here if it waits for that; or says why
    /// there is none.
    pub(crate) fn take(&self, shared: &Shared, room: usize) -> Taken {
        let (chunk, bytes) = {
            let mut queue = self.queue();
            let ready = match queue.chunks.front_mut() {
                None => {
                    queue.listed = false;
                    return Taken::Empty;
                }
                Some((_, bytes)) if *bytes > room => return Taken::NoRoom,
                Some((chunk, _)) => match &mut chunk.work {
                    ChunkWork::Waiting(_) => true,
                    ChunkWork::Started(work) => work.is_done(),
                },
            };
            if !ready {
                return Taken::Wait;
            }
            queue.chunks.pop_front().expect("there is a front")
        };
        let opened = match chunk.work {
            ChunkWork::Waiting(job) => {
                shared.waiting.fetch_sub(1, Ordering::Relaxed);
                Some(job.open())
            }
            ChunkWork::Started(work) => work.take(),
        };
        Taken::Opened(chunk.from, opened, bytes)
    }
}

/// What [`Shared::queue`] did with a batch.
enum Queued {
    /// In the lane; the inbound task must hear of the lane.
    Listed(Arc<Lane>),
    /// In the lane, which the inbound task knows of.
    Known,
    /// Dropped: the lane is full.
    Dropped,
}

impl Shared {
    pub(crate) fn new(
        control: Tx<FromUnderlay>,
        disco: Tx<DiscoBatch>,
        stun: Tx<StunBatch>,
        dropped: Arc<Dropped>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sessions: Default::default(),
            ready: Default::default(),
            wake: Default::default(),
            control,
            disco,
            stun,
            dropped,
            bytes: Default::default(),
            waiting: Default::default(),
            room: Default::default(),
            room_waiters: Default::default(),
            held: Default::default(),
            in_socket: Default::default(),
        })
    }

    /// Says that the inbound task takes nothing from the lanes until the time given at the latest, unless the overlay
    /// that it waits for takes something meanwhile.
    pub(crate) fn hold(&self, until: tokio::time::Instant) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(until);
    }

    /// Until when a receiving task waits for room that would otherwise wait until `deadline`.
    fn wait_until(&self, deadline: tokio::time::Instant) -> tokio::time::Instant {
        let held = *self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.map_or(deadline, |until| deadline.max(until + HELD_WAIT))
    }

    fn wake_waiters(&self) {
        // With the fence in `Waiter::new`: room freed in all lanes (`bytes`, Relaxed) and then a load of the
        // count here, against an increase of the count and then a load of `bytes` there. Without both fences,
        // each load could be done before the other side's change, and the one who waits would miss this and
        // drop after `HELD_WAIT`. A lane's own bytes need none: its mutex orders them.
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.room_waiters.load(Ordering::Relaxed) > 0 {
            self.room.notify_waiters();
        }
    }

    /// Frees the room in `lane` of what the inbound task took and passed on.
    pub(crate) fn release(&self, lane: &Lane, bytes: usize) {
        lane.queue().bytes -= bytes;
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        self.wake_waiters();
    }

    /// The bytes in all lanes, those taken and not passed on yet included. For tests.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    /// How many sessions the table has.
    pub(crate) fn sessions_known(&self) -> usize {
        self.sessions().len()
    }

    fn sessions(&self) -> Arc<HashMap<u32, Session>> {
        self.sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Publishes the sessions that may receive, as the tunnel has them now. Each peer keeps its lane.
    pub(crate) fn publish(&self, keys: impl Iterator<Item = (PeerId, RecvKey)>) {
        let old = self.sessions();
        let mut lanes: HashMap<PeerId, Arc<Lane>> = old
            .values()
            .map(|session| (session.peer, session.lane.clone()))
            .collect();
        let sessions = keys
            .map(|(peer, key)| {
                let lane = lanes.entry(peer).or_insert_with(|| Lane::new(peer)).clone();
                (key.receiver_id(), Session { peer, key, lane })
            })
            .collect();
        *self
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(sessions);
    }

    /// The lane of a peer, made if it has none: for data that the table didn't have.
    pub(crate) fn lane(&self, peer: PeerId) -> Arc<Lane> {
        self.sessions()
            .values()
            .find(|session| session.peer == peer)
            .map(|session| session.lane.clone())
            .unwrap_or_else(|| Lane::new(peer))
    }

    /// Lanes with something new that the inbound task doesn't know of yet.
    pub(crate) fn take_ready(&self) -> Vec<Arc<Lane>> {
        core::mem::take(&mut *self.ready.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts a peer's data in its lane, unless that is full, and starts opening it where there are cores to
    /// spare. The inbound task is woken either way: by the lane, or by the work done.
    pub(crate) fn push(&self, lane: &Arc<Lane>, from: Origin, job: OpenJob) {
        let rest = self.push_or_keep(lane, from, job, false);
        debug_assert!(rest.is_none(), "only kept for those who wait");
    }

    /// As [`Self::push`], but if `wait`, what doesn't fit in [`WAITING_LANE`] is handed back instead of
    /// dropped.
    fn push_or_keep(
        &self,
        lane: &Arc<Lane>,
        from: Origin,
        job: OpenJob,
        wait: bool,
    ) -> Option<OpenJob> {
        let (queued, rest) = self.queue(lane, from, job, wait);
        match queued {
            Queued::Listed(lane) => {
                self.ready
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(lane);
                self.wake.notify_one();
            }
            Queued::Known => self.wake.notify_one(),
            Queued::Dropped => {}
        }
        rest
    }

    fn queue(
        &self,
        lane: &Arc<Lane>,
        from: Origin,
        mut job: OpenJob,
        wait: bool,
    ) -> (Queued, Option<OpenJob>) {
        let mut queue = lane.queue();
        // What fits, in order; the rest of the batch is dropped, or handed back to one who waits. Two receiving
        // tasks may both see the same room in all lanes, and take a batch more than the limit together; no more.
        let shared_room = LANES_LIMIT.saturating_sub(self.bytes.load(Ordering::Relaxed));
        let mut room = (LANE_LIMIT.saturating_sub(queue.bytes))
            .min(shared_room.max(LANE_BASE.saturating_sub(queue.bytes)));
        if wait {
            room = room.min(WAITING_LANE.saturating_sub(queue.bytes));
        }
        let (fit, bytes) = fitting(job.packets(), room);
        let mut rest = None;
        if fit < job.len() {
            let left = job.split_off(fit);
            if wait {
                rest = Some(left);
            } else {
                tracing::trace!(peer = ?lane.peer, n_packets = left.len(), "lane full, dropping");
                self.dropped.add(left.len());
            }
            if fit == 0 {
                return (Queued::Dropped, rest);
            }
        }
        queue.bytes += bytes;
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        // All but the last chunk go to other workers. The inbound task opens the last itself once it comes to
        // it, as it would wait for it anyway, and then the batch goes on whole; but only if no other chunk
        // waits for it, or it would open them one after the other on one core.
        // A thread outside tokio can't hand work to its workers: then the inbound task opens it all.
        let spare = work::cores_to_spare() && tokio::runtime::Handle::try_current().is_ok();
        let mut chunks = if spare {
            work::chunks(job, weigh)
        } else {
            vec![(job, bytes)]
        };
        let (last, last_bytes) = chunks.pop().expect("a job has a chunk");
        let last = if spare && self.waiting.load(Ordering::Relaxed) > 0 {
            ChunkWork::Started(work::run_elsewhere(last, &self.wake))
        } else {
            self.waiting.fetch_add(1, Ordering::Relaxed);
            ChunkWork::Waiting(last)
        };
        for (job, bytes) in chunks {
            let chunk = Chunk {
                from: from.clone(),
                work: ChunkWork::Started(work::run_elsewhere(job, &self.wake)),
            };
            queue.chunks.push_back((chunk, bytes));
        }
        queue
            .chunks
            .push_back((Chunk { from, work: last }, last_bytes));
        let queued = if core::mem::replace(&mut queue.listed, true) {
            Queued::Known
        } else {
            Queued::Listed(lane.clone())
        };
        (queued, rest)
    }
}

/// What the inbound task took from lanes in a round, which still counts in them until it is passed on. Dropped,
/// it frees that room: also when the round is cut off, as when the task is stopped, so that no lane shrinks
/// for good.
pub(crate) struct InHand<'a> {
    shared: &'a Shared,
    lanes: Vec<(Arc<Lane>, usize)>,
}

impl<'a> InHand<'a> {
    pub(crate) fn new(shared: &'a Shared) -> Self {
        Self {
            shared,
            lanes: vec![],
        }
    }

    /// Notes `bytes` taken from `lane`.
    pub(crate) fn add(&mut self, lane: &Arc<Lane>, bytes: usize) {
        match self.lanes.last_mut() {
            Some((last, sum)) if Arc::ptr_eq(last, lane) => *sum += bytes,
            _ => self.lanes.push((lane.clone(), bytes)),
        }
    }
}

impl Drop for InHand<'_> {
    fn drop(&mut self) {
        for (lane, bytes) in self.lanes.drain(..) {
            self.shared.release(&lane, bytes);
        }
    }
}

/// Where an underlay hands over the packets that it received. Cloned for each task that receives.
#[derive(Clone)]
pub struct Arrivals {
    pub(crate) shared: Arc<Shared>,
}

impl Arrivals {
    /// Counts datagrams that the system dropped in a socket's receive buffer before they were read, as an
    /// underlay learns of them: see [`DroppedPackets::in_socket`][crate::async_tokio::DroppedPackets].
    pub fn dropped_in_socket(&self, datagrams: u64) {
        self.shared
            .in_socket
            .fetch_add(datagrams, Ordering::Relaxed);
    }

    /// What [`Self::dropped_in_socket`] counted so far.
    pub(crate) fn in_socket(&self) -> u64 {
        self.shared.in_socket.load(Ordering::Relaxed)
    }

    /// Hands over a batch of packets received from an address. It never waits: what there is no room for is
    /// dropped and [counted][crate::async_tokio::DataPlane::dropped]. Fails only once the dataplane is gone.
    pub fn receive(&self, batch: FromUnderlay) -> Result<(), Closed> {
        let (from, data) = self.sort(batch)?;
        for (lane, job) in data {
            self.shared.push(&lane, from.clone(), job);
        }
        Ok(())
    }

    /// As [`Self::receive`], but data for which its lane has no room waits for it, as long as room is freed
    /// at least every 50 ms, or an overlay that holds up the lanes takes packets that often; only what doesn't fit
    /// after a wait that long is dropped. A lane has room for 2.25 MiB then, one large read. The handshakes, disco
    /// and STUN of the batch go on first. So when the cores that open packets, or an overlay that is waited for (see
    /// [`DataPlane::new_overlay_queues`][crate::async_tokio::DataPlane::new_overlay_queues]), are behind, the
    /// socket's reader waits, and the system's buffer takes what comes meanwhile, rather than packets that were
    /// read being dropped. One peer that sends more than the cores open holds up the others behind it in the
    /// socket, as in Go.
    pub async fn receive_waiting(&self, batch: FromUnderlay) -> Result<(), Closed> {
        let (from, data) = self.sort(batch)?;
        let shared = &self.shared;
        for (lane, job) in data {
            let mut job = job;
            let mut deadline = None;
            loop {
                let before = job.len();
                // Listening before looking, so that room freed in between isn't missed.
                let room = shared.room.notified();
                let mut room = core::pin::pin!(room);
                room.as_mut().enable();
                let _waiter = Waiter::new(&shared.room_waiters);
                let Some(rest) = shared.push_or_keep(&lane, from.clone(), job, true) else {
                    break;
                };
                // Slow, not stuck: as long as some fit each time, it goes on waiting.
                let now = tokio::time::Instant::now();
                if rest.len() < before {
                    deadline = None;
                }
                let until = shared.wait_until(*deadline.get_or_insert(now + HELD_WAIT));
                if now >= until {
                    tracing::trace!(n_packets = rest.len(), "lane still full, dropping");
                    shared.dropped.add(rest.len());
                    break;
                }
                // Woken or not, it looks once more: this task may itself have been kept from running.
                tokio::time::timeout_at(until, room).await.ok();
                job = rest;
            }
        }
        Ok(())
    }

    /// Sends a batch's handshakes, disco and STUN on to their queues, and hands back its data for sessions in
    /// the table, by lane, with where it came from.
    fn sort(&self, (id, ep, packets): FromUnderlay) -> Result<Sorted, Closed> {
        if self.shared.control.is_closed() {
            return Err(Closed);
        }
        let sessions = self.shared.sessions();
        let receiver = |packet: &PacketMut| ts_tunnel::data_receiver(packet.as_ref());
        let session = |packet: &PacketMut| receiver(packet).and_then(|id| sessions.get(&id));
        // Usually all data of one session: then it goes on in the vector it came in.
        let first_id = packets.first().and_then(receiver);
        if let Some(first) = first_id.and_then(|id| sessions.get(&id))
            && packets[1..]
                .iter()
                .all(|packet| receiver(packet) == first_id)
        {
            let job = first.key.open_job(packets);
            return Ok(((id, ep), vec![(first.lane.clone(), job)]));
        }

        let (mut control, mut disco, mut stun) = (vec![], vec![], vec![]);
        let mut data: HashMap<u32, (Session, Vec<PacketMut>)> = HashMap::new();
        for packet in packets {
            if let Some(s) = session(&packet) {
                data.entry(s.key.receiver_id())
                    .or_insert_with(|| (s.clone(), vec![]))
                    .1
                    .push(packet);
                continue;
            }
            match PacketIdent::identify(packet.as_ref()).ty {
                PacketType::Disco => disco.push(packet),
                PacketType::StunBinding => stun.push(packet),
                _ => control.push(packet),
            }
        }
        // Nobody may be listening for these: then they are dropped, as by the dataplane.
        if !disco.is_empty()
            && self
                .shared
                .disco
                .send_or_drop((id, ep.clone(), disco))
                .is_err()
        {
            tracing::warn!("disco packets dropped: no receiver");
        }
        if !stun.is_empty()
            && self
                .shared
                .stun
                .send_or_drop((id, ep.clone(), stun, std::time::Instant::now()))
                .is_err()
        {
            tracing::warn!("stun packets dropped: no receiver");
        }
        if !control.is_empty() {
            self.shared
                .control
                .send_or_drop((id, ep.clone(), control))?;
        }
        let data = data
            .into_values()
            .map(|(session, packets)| (session.lane, session.key.open_job(packets)))
            .collect();
        Ok(((id, ep), data))
    }

    /// As [`Self::receive`], for those who send to a queue. It doesn't wait for room, but uses up some of the
    /// task's budget, so that a task that only receives and hands over lets the others run.
    pub async fn send(&self, batch: FromUnderlay) -> Result<(), Closed> {
        let result = self.receive(batch);
        tokio::task::coop::consume_budget().await;
        result
    }
}

/// A batch's data for sessions in the table, by lane, and where it came from.
type Sorted = (Origin, Vec<(Arc<Lane>, OpenJob)>);

/// Counts a receiving task that waits for room in a lane, for as long as it lives.
struct Waiter<'a>(&'a AtomicUsize);

impl<'a> Waiter<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        // With the fence in `Shared::wake_waiters`, which this pairs with: one who frees room either sees this
        // one, or is seen by it when it looks at the room. Both are needed.
        core::sync::atomic::fence(Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How many of the packets, from the first, fit in `room`, and what they weigh.
fn fitting(packets: &[PacketMut], room: usize) -> (usize, usize) {
    let mut bytes = 0;
    for (i, packet) in packets.iter().enumerate() {
        let more = packet.len() + crate::queue::PACKET_OVERHEAD;
        if bytes + more > room {
            return (i, bytes);
        }
        bytes += more;
    }
    (packets.len(), bytes)
}

/// What a batch weighs in a lane.
fn weigh(packets: &[PacketMut]) -> usize {
    packets
        .iter()
        .map(|p| p.len() + crate::queue::PACKET_OVERHEAD)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue;

    /// What the inbound task took and didn't pass on is freed when its round is cut off, as when its task is
    /// stopped, and doesn't shrink the lane for good.
    #[test]
    fn what_was_taken_is_freed_also_when_a_round_is_cut_off() {
        let (control, _control) = queue::channel("control", 1 << 20);
        let (disco, _disco) = queue::channel("disco", 1 << 20);
        let (stun, _stun) = queue::channel("stun", 1 << 20);
        let shared = Shared::new(control, disco, stun, Dropped::new("lanes"));
        let lane = Lane::new(PeerId(1));
        // As if a chunk of 1000 bytes had been in the lane, and was taken.
        lane.queue().bytes += 1000;
        shared.bytes.fetch_add(1000, Ordering::Relaxed);

        let round = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut in_hand = InHand::new(&shared);
            in_hand.add(&lane, 1000);
            panic!("the round is cut off");
        }));
        assert!(round.is_err());
        assert_eq!(lane.queue().bytes, 0);
        assert_eq!(shared.bytes(), 0);
    }
}
