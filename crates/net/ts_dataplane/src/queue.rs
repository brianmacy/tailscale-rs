//! Queues for packet batches, with a limit for the memory that the waiting packets take.
//!
//! Others decide how many packets come, and how large they are, so a limit for the number of batches would
//! not say much. At the limit, the sender can either [wait][Tx::send] or [drop][Tx::send_or_drop] the batch.
//!
//! A queue can have a second, small one beside it, for the few small packets that shouldn't wait behind bulk
//! data, as pings and the acknowledgements of other flows: see [`express_channel`].

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use ts_packet::PacketMut;

/// What a packet takes in addition to its content, roughly.
pub(crate) const PACKET_OVERHEAD: usize = 128;

/// The least time between two lines in the log about dropped packets.
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The most bytes that the express side may give in a row while batches wait in the main queue: then one of those
/// is due. So a flood of small packets, as one peer's pings or acknowledgements, can't hold up everybody's data.
pub const EXPRESS_TURN: usize = 64 * 1024;

/// Something that can wait in a queue.
pub trait Batch {
    /// The packets in it.
    fn packets(&self) -> &[PacketMut];

    /// Takes the packets for which `ahead` holds out of the batch, in their order, as a batch of their own for
    /// the same destination. `None` if this kind of batch can't be split.
    fn split_off(&mut self, _ahead: fn(&[u8]) -> bool) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
}

impl Batch for Vec<PacketMut> {
    fn packets(&self) -> &[PacketMut] {
        self
    }
}

impl<A: Clone> Batch for (A, Vec<PacketMut>) {
    fn packets(&self) -> &[PacketMut] {
        &self.1
    }

    fn split_off(&mut self, ahead: fn(&[u8]) -> bool) -> Option<Self> {
        let (taken, rest) = core::mem::take(&mut self.1)
            .into_iter()
            .partition(|packet| ahead(packet.as_ref()));
        self.1 = rest;
        Some((self.0.clone(), taken))
    }
}

impl<A, B> Batch for (A, B, Vec<PacketMut>) {
    fn packets(&self) -> &[PacketMut] {
        &self.2
    }
}

impl<A, B, C> Batch for (A, B, Vec<PacketMut>, C) {
    fn packets(&self) -> &[PacketMut] {
        &self.2
    }
}

/// The space of a batch in the queue. It is free again when this is dropped.
#[derive(Debug)]
pub struct Space {
    permit: Option<OwnedSemaphorePermit>,
    wake: Option<Arc<RoomFreed>>,
    /// In a queue with an express side, the count of packets in the main queue, and those of this batch.
    behind: Option<(Arc<AtomicUsize>, usize)>,
    /// Whether the batch went on the express side.
    ahead: bool,
    /// The limit that the batch counts in until it is sent, and since when; see [`Tx::until_sent`].
    until_sent: Option<(Arc<UntilSent>, Instant)>,
    /// The space that the batch, or what it was made of, still has in earlier queues.
    _earlier: Vec<Arc<Space>>,
}

impl Space {
    /// Whether the batch went ahead, on the express side of its queue.
    pub fn went_ahead(&self) -> bool {
        self.ahead
    }

    /// Whether the batch counts until it has been sent, see [`Tx::until_sent`].
    pub(crate) fn is_until_sent(&self) -> bool {
        self.until_sent.is_some()
    }
}

impl Drop for Space {
    fn drop(&mut self) {
        if let Some((limit, since)) = &self.until_sent
            && let Some(permit) = self.permit.take()
        {
            limit.sent(permit, since.elapsed());
        }
        drop(self.permit.take());
        if let Some(wake) = &self.wake {
            wake.freed();
        }
    }
}

/// How much a sender may have on its way until it is sent: what is sent in a given time. So the limit follows what the
/// way out takes, which is a matter of the machine and of what else it does.
#[derive(Debug, Clone, Copy)]
pub struct Unsent {
    /// How long a batch may take until it is sent.
    pub time: Duration,
    /// The least and the most bytes that the limit can be. It begins with the least, and no batch counts for more.
    pub bytes: (u32, u32),
}

/// The limit of a sender made by [`Tx::until_sent`].
#[derive(Debug)]
struct UntilSent {
    space: Arc<Semaphore>,
    may: Unsent,
    state: Mutex<UntilSentState>,
}

#[derive(Debug)]
struct UntilSentState {
    limit: usize,
    /// By how much the limit was lowered while that much wasn't free: it goes as batches are sent.
    owed: usize,
    /// The batches sent since the limit was last looked at, how long they took in all, and whether the sender had used
    /// up the limit.
    batches: u32,
    took: Duration,
    was_full: bool,
}

impl UntilSent {
    /// How many batches are sent before the limit is looked at again.
    const LOOK: u32 = 16;

    /// A batch was sent, `took` after the sender had space for it.
    fn sent(&self, mut permit: OwnedSemaphorePermit, took: Duration) {
        // Nobody panics while holding it.
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.batches += 1;
        state.took += took;
        state.was_full |= self.space.available_permits() < self.may.bytes.0 as usize / 2;
        if state.batches == Self::LOOK {
            self.look(&mut state);
        }
        let gone = state.owed.min(permit.num_permits());
        if let Some(gone) = permit.split(gone) {
            state.owed -= gone.num_permits();
            gone.forget();
        }
    }

    fn look(&self, state: &mut UntilSentState) {
        let took = (state.took / state.batches).max(Duration::from_micros(1));
        let fitting = state.limit as f64 * self.may.time.as_secs_f64() / took.as_secs_f64();
        // In steps, as one look may see an exception.
        let (least, most) = (self.may.bytes.0 as usize, self.may.bytes.1 as usize);
        let new = (fitting as usize)
            .clamp(state.limit / 2, state.limit + state.limit / 4)
            .clamp(least, most);
        if new < state.limit {
            state.owed += state.limit - new;
            state.limit = new;
        } else if state.was_full {
            let more = new - state.limit;
            let owed = state.owed.min(more);
            state.owed -= owed;
            self.space.add_permits(more - owed);
            state.limit = new;
        }
        (state.batches, state.took, state.was_full) = (0, Duration::ZERO, false);
    }
}

/// Wakes a task that waits for room in the queues that share this, see [`waking_channel`], when one of them
/// frees some. It costs the receivers nothing while nobody waits.
#[derive(Debug, Default)]
pub struct RoomFreed {
    notify: Notify,
    wanted: AtomicBool,
}

impl RoomFreed {
    /// The next room freed in one of the queues wakes [`Self::wait`]: say so before looking at their room
    /// for the last time, so that room freed in between isn't missed.
    pub fn want(&self) {
        self.wanted.store(true, Ordering::SeqCst);
        // With the fence in `freed`: a store here and a load of the room after it, against a change of the
        // room and a load of `wanted` there. Without both fences, each load could be done before the other
        // side's store, and both miss it. Looking at the room is an `Acquire` load in Tokio, which a `SeqCst`
        // store alone doesn't keep behind it; arm64 may do it first.
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    /// Waits until room is freed after [`Self::want`], or was since the last wait.
    pub async fn wait(&self) {
        self.notify.notified().await;
    }

    fn freed(&self) {
        // With the fence in `want`, which this pairs with: either it sees the room freed before, or this sees
        // that it is wanted. Both are needed.
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.wanted.load(Ordering::Relaxed) && self.wanted.swap(false, Ordering::SeqCst) {
            self.notify.notify_one();
        }
    }
}

/// The other end of the queue is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

impl core::fmt::Display for Closed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("nobody receives from the queue")
    }
}

impl core::error::Error for Closed {}

/// Creates a queue in which packets can take up to `limit` bytes. The name is for the log.
///
/// A batch that is larger than that has to wait until the queue is empty.
pub fn channel<T: Batch>(name: &'static str, limit: u32) -> (Tx<T>, Rx<T>) {
    counted_channel(Dropped::new(name), limit)
}

/// As [`channel`], but what it drops counts in `dropped`, which other queues may share.
pub fn counted_channel<T: Batch>(dropped: Arc<Dropped>, limit: u32) -> (Tx<T>, Rx<T>) {
    channel_with(dropped, limit, None)
}

/// As [`counted_channel`], and room freed in it wakes a task that waits for it on `wake`.
pub fn waking_channel<T: Batch>(
    dropped: Arc<Dropped>,
    limit: u32,
    wake: Arc<RoomFreed>,
) -> (Tx<T>, Rx<T>) {
    channel_with(dropped, limit, Some(wake))
}

fn channel_with<T: Batch>(
    dropped: Arc<Dropped>,
    limit: u32,
    wake: Option<Arc<RoomFreed>>,
) -> (Tx<T>, Rx<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let space = Arc::new(Semaphore::new(limit as usize));
    let taken = Arc::new(AtomicU64::new(0));
    let tx = Tx {
        tx,
        space,
        limit,
        dropped: dropped.clone(),
        taken: taken.clone(),
        wake,
        express: None,
        until_sent: None,
    };
    let rx = Rx {
        rx,
        dropped,
        taken,
        express: None,
        express_run: 0,
    };
    (tx, rx)
}

/// The express side of a queue.
struct Express<T> {
    tx: Tx<T>,
    ahead: Option<Ahead>,
    /// The packets that wait in the main queue, which those on the express side would overtake.
    behind: Arc<AtomicUsize>,
    /// The most that they may overtake: with more waiting, all keep their order.
    overtakes: usize,
}

/// Picks the packets that go ahead: only those that may overtake the others of their own flow, as pings and
/// acknowledgements without data may.
pub type Ahead = fn(&[u8]) -> bool;

/// As [`counted_channel`], with a second queue of `express_limit` bytes beside it, which the receiver takes from
/// first: for the packets of each batch that `ahead` picks, and for batches sent with
/// [`Tx::send_ahead_or_drop`]. They go there only while it has room for them, and while at most `overtakes`
/// packets wait in the main queue; otherwise they keep their place. So they are never dropped for lack of room
/// on the express side, and never overtake more packets than that.
pub fn express_channel<T: Batch>(
    dropped: Arc<Dropped>,
    limit: u32,
    express_limit: u32,
    ahead: Option<Ahead>,
    overtakes: usize,
) -> (Tx<T>, Rx<T>) {
    let (mut tx, mut rx) = counted_channel(dropped.clone(), limit);
    let (express_tx, express_rx) = counted_channel(dropped, express_limit);
    tx.express = Some(Arc::new(Express {
        tx: express_tx,
        ahead,
        behind: Default::default(),
        overtakes,
    }));
    rx.express = Some(Box::new(express_rx));
    (tx, rx)
}

/// The packets that were dropped because a queue was full.
#[derive(Debug)]
pub struct Dropped {
    name: &'static str,
    packets: AtomicU64,
    logged: Mutex<Option<Instant>>,
}

impl Dropped {
    /// A count that starts at zero. The name is for the log.
    pub fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            packets: AtomicU64::new(0),
            logged: Mutex::new(None),
        })
    }

    /// How many packets were dropped so far.
    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }

    /// Counts `packets` more, without a word in the log: for those dropped because nobody receives them, which
    /// says nothing about the queue.
    pub fn count(&self, packets: usize) {
        self.packets.fetch_add(packets as u64, Ordering::Relaxed);
    }

    /// Counts `packets` more, and says so in the log now and then.
    pub fn add(&self, packets: usize) {
        let packets = packets as u64;
        let dropped = self.packets.fetch_add(packets, Ordering::Relaxed) + packets;
        let mut logged = self.logged.lock().unwrap();
        if logged.is_none_or(|at| at.elapsed() >= LOG_INTERVAL) {
            *logged = Some(Instant::now());
            tracing::warn!(
                queue = self.name,
                dropped,
                "queue is full, dropping packets"
            );
        }
    }
}

/// The end of a queue where batches go in.
pub struct Tx<T> {
    /// Without a limit of its own, as a batch needs space before it gets there.
    tx: mpsc::UnboundedSender<(T, Space)>,
    space: Arc<Semaphore>,
    limit: u32,
    dropped: Arc<Dropped>,
    /// How many batches the receiver took so far.
    taken: Arc<AtomicU64>,
    wake: Option<Arc<RoomFreed>>,
    express: Option<Arc<Express<T>>>,
    /// See [`Tx::until_sent`].
    until_sent: Option<Arc<UntilSent>>,
}

impl<T> Clone for Tx<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            space: self.space.clone(),
            limit: self.limit,
            dropped: self.dropped.clone(),
            taken: self.taken.clone(),
            wake: self.wake.clone(),
            express: self.express.clone(),
            until_sent: self.until_sent.clone(),
        }
    }
}

impl<T: Batch> Tx<T> {
    /// A sender to the same queue that has a limit of its own, for all that it sent and that hasn't left the node: a
    /// batch counts until an underlay that is waited for has sent it, not only until the dataplane has taken it.
    ///
    /// For a sender that has better places to keep what waits, such as the netstack: what is beyond that waits in the
    /// buffer of its connection, where it is in nobody else's way.
    pub fn until_sent(self, may: Unsent) -> Self {
        let least = may.bytes.0;
        let space = Arc::new(Semaphore::new(least as usize));
        let state = UntilSentState {
            limit: least as usize,
            owed: 0,
            batches: 0,
            took: Duration::ZERO,
            was_full: false,
        };
        Self {
            space: space.clone(),
            limit: least,
            until_sent: Some(Arc::new(UntilSent {
                space,
                may,
                state: Mutex::new(state),
            })),
            ..self
        }
    }

    fn size(&self, batch: &T) -> u32 {
        let sizes = batch.packets().iter().map(|p| p.len() + PACKET_OVERHEAD);
        let size = sizes.sum::<usize>();
        u32::try_from(size).unwrap_or(u32::MAX).min(self.limit)
    }

    fn space(&self, permit: OwnedSemaphorePermit, earlier: Vec<Arc<Space>>) -> Space {
        Space {
            permit: Some(permit),
            wake: self.wake.clone(),
            behind: None,
            ahead: false,
            until_sent: self.until_sent.clone().map(|limit| (limit, Instant::now())),
            _earlier: earlier,
        }
    }

    /// Room on the express side for `bytes` of packets, if there is one, it has that room, and they would
    /// overtake no more than they may.
    fn room_ahead(&self, bytes: usize) -> Option<(&Tx<T>, Space)> {
        let express = self.express.as_ref()?;
        if express.behind.load(Ordering::Relaxed) > express.overtakes {
            return None;
        }
        let size = u32::try_from(bytes).unwrap_or(u32::MAX);
        let permit = express.tx.space.clone().try_acquire_many_owned(size).ok()?;
        let mut space = express.tx.space(permit, Vec::new());
        space.ahead = true;
        Some((&express.tx, space))
    }

    /// Sends the packets of `batch` that the express side picks there, if it has room, and returns the rest, or
    /// `None` if nothing is left.
    fn send_ahead(&self, mut batch: T) -> Result<Option<T>, Closed> {
        let Some(ahead) = self.express.as_ref().and_then(|express| express.ahead) else {
            return Ok(Some(batch));
        };
        let picked = batch.packets().iter().filter(|p| ahead(p.as_ref()));
        let (count, bytes) =
            picked.fold((0, 0), |(n, b), p| (n + 1, b + p.len() + PACKET_OVERHEAD));
        if count == 0 {
            return Ok(Some(batch));
        }
        let Some((express, space)) = self.room_ahead(bytes) else {
            return Ok(Some(batch));
        };
        if count == batch.packets().len() {
            express.tx.send((batch, space)).map_err(|_| Closed)?;
            return Ok(None);
        }
        let Some(picked) = batch.split_off(ahead) else {
            return Ok(Some(batch));
        };
        express.tx.send((picked, space)).map_err(|_| Closed)?;
        Ok(Some(batch))
    }

    /// As [`Self::send_or_drop`], but the whole batch goes on the express side, if there is one and it has
    /// room: for packets that came from an express side before, as when they have been sealed since.
    pub fn send_ahead_or_drop(&self, batch: T) -> Result<(), Closed> {
        let bytes = batch.packets().iter().map(|p| p.len() + PACKET_OVERHEAD);
        match self.room_ahead(bytes.sum()) {
            Some((express, space)) => express.tx.send((batch, space)).map_err(|_| Closed),
            None => self.send_or_drop(batch),
        }
    }

    /// Puts a batch that has its space into the main queue.
    fn send_with(&self, batch: T, mut space: Space) -> Result<(), Closed> {
        if let Some(express) = &self.express {
            let packets = batch.packets().len();
            express.behind.fetch_add(packets, Ordering::Relaxed);
            space.behind = Some((express.behind.clone(), packets));
        }
        self.tx.send((batch, space)).map_err(|_| Closed)
    }

    /// Sends a batch, and waits for space first if there is none.
    pub async fn send(&self, batch: T) -> Result<(), Closed> {
        let Some(batch) = self.send_ahead(batch)? else {
            return Ok(());
        };
        let size = self.size(&batch);
        let space = self.space.clone().acquire_many_owned(size);
        // The space of what still waits is free when the receiver is gone, so this ends then, too.
        let space = self.space(space.await.map_err(|_| Closed)?, Vec::new());
        self.send_with(batch, space)
    }

    /// As [`Self::send`], but waits for space for no longer than `wait`: then it drops the batch, and counts
    /// it as [`Self::send_or_drop`] does. For a sender that has other work, which a receiver that takes
    /// nothing for so long mustn't hold up.
    pub async fn send_within(&self, batch: T, wait: std::time::Duration) -> Result<(), Closed> {
        let Some(batch) = self.send_ahead(batch)? else {
            return Ok(());
        };
        let size = self.size(&batch);
        let space = self.space.clone().acquire_many_owned(size);
        match tokio::time::timeout(wait, space).await {
            Ok(permit) => {
                let space = self.space(permit.map_err(|_| Closed)?, Vec::new());
                self.send_with(batch, space)
            }
            Err(_) => {
                self.dropped.add(batch.packets().len());
                Ok(())
            }
        }
    }

    /// Whether the receiver is gone.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// How many bytes of packets would fit now.
    pub fn room(&self) -> usize {
        self.space.available_permits()
    }

    /// Whether `bytes` of packets would fit now.
    pub fn has_room(&self, bytes: u32) -> bool {
        self.space.available_permits() >= bytes.min(self.limit) as usize
    }

    /// How many batches the receiver took so far, and how often it told of [progress](Progress) with one:
    /// whether it gets on, while the queue has no room.
    pub fn taken(&self) -> u64 {
        self.taken.load(Ordering::Relaxed)
    }

    /// How many packets this queue, and those that share its count, dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped.packets()
    }

    /// Sends a batch, or drops it if there is no space. The log and [`Self::dropped`] have a count of these.
    pub fn send_or_drop(&self, batch: T) -> Result<(), Closed> {
        self.send_or_drop_with(batch, Vec::new())
    }

    /// As [`Self::send_or_drop`], and the batch keeps its space in `earlier` queues until its space here is free.
    pub(crate) fn send_or_drop_with(
        &self,
        batch: T,
        earlier: Vec<Arc<Space>>,
    ) -> Result<(), Closed> {
        if self.tx.is_closed() {
            return Err(Closed);
        }
        let Some(batch) = self.send_ahead(batch)? else {
            return Ok(());
        };
        let size = self.size(&batch);
        match self.space.clone().try_acquire_many_owned(size) {
            Ok(permit) => {
                let space = self.space(permit, earlier);
                self.send_with(batch, space)
            }
            Err(_) => {
                self.dropped.add(batch.packets().len());
                Ok(())
            }
        }
    }
}

/// What a receiver tells while it passes on a batch that takes long, such as one for a slow link: that it gets on,
/// and so is not stuck, though it takes no more batches meanwhile.
#[derive(Debug, Clone)]
pub struct Progress(Arc<AtomicU64>);

impl Progress {
    /// Some more of what was taken went on.
    pub fn made(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// The end of a queue where batches come out.
pub struct Rx<T> {
    rx: mpsc::UnboundedReceiver<(T, Space)>,
    dropped: Arc<Dropped>,
    taken: Arc<AtomicU64>,
    /// The express side.
    express: Option<Box<Rx<T>>>,
    /// The bytes that the express side gave since the main queue last did, while that had batches waiting.
    express_run: usize,
}

impl<T> Rx<T> {
    /// The queue's count of dropped packets, for those that the receiver took and then couldn't pass on.
    pub fn dropped(&self) -> Arc<Dropped> {
        self.dropped.clone()
    }

    /// How the receiver tells that it gets on with a batch that it takes long to pass on.
    pub fn progress(&self) -> Progress {
        Progress(self.taken.clone())
    }

    /// Receives the next batch, or `None` if all senders are gone.
    pub async fn recv(&mut self) -> Option<T> {
        self.recv_with_space().await.map(|(batch, _)| batch)
    }

    /// As [`Self::recv`], but the batch still counts until its space is dropped.
    ///
    /// This is for those who put it into a queue of their own.
    pub async fn recv_with_space(&mut self) -> Option<(T, Space)> {
        let from_main = |(batch, mut space): (T, Space)| {
            if let Some((behind, packets)) = space.behind.take() {
                behind.fetch_sub(packets, Ordering::Relaxed);
            }
            (batch, space)
        };
        let batch = match &mut self.express {
            // The main queue's turn, after the express side gave its share.
            Some(_) if self.express_run >= EXPRESS_TURN && !self.rx.is_empty() => {
                self.express_run = 0;
                self.rx.recv().await.map(from_main)
            }
            // Both end together, as they have the same senders; what is left on the express side comes first.
            Some(express) => tokio::select! {
                biased;
                Some(batch) = express.rx.recv() => {
                    // Only what overtakes counts.
                    if self.rx.is_empty() {
                        self.express_run = 0;
                    } else {
                        let bytes = batch.1.permit.as_ref().map_or(0, |permit| permit.num_permits());
                        self.express_run += bytes;
                    }
                    Some(batch)
                }
                batch = self.rx.recv() => {
                    self.express_run = 0;
                    batch.map(from_main)
                }
            },
            None => self.rx.recv().await,
        };
        if batch.is_some() {
            self.taken.fetch_add(1, Ordering::Relaxed);
        }
        batch
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;

    const SOON: Duration = Duration::from_millis(50);

    /// A batch of packets that take this many bytes each.
    fn batch(packets: usize, size: usize) -> Vec<PacketMut> {
        let packet = PacketMut::from(&vec![0; size - PACKET_OVERHEAD][..]);
        vec![packet; packets]
    }

    fn count<T>(rx: &mut Rx<T>) -> usize {
        core::iter::from_fn(|| rx.rx.try_recv().ok()).count()
    }

    /// Small packets for the express side.
    fn small(packet: &[u8]) -> bool {
        packet.len() < 100
    }

    /// A batch with packets of these lengths, numbered by their first byte, for one destination.
    fn mixed(lengths: &[(u8, usize)]) -> ((), Vec<PacketMut>) {
        let packets = lengths.iter().map(|&(n, len)| {
            let mut bytes = vec![0; len];
            bytes[0] = n;
            PacketMut::from(&bytes[..])
        });
        ((), packets.collect())
    }

    /// What comes out of `rx` now, by the packets' numbers, batch by batch.
    async fn numbers(rx: &mut Rx<((), Vec<PacketMut>)>) -> Vec<Vec<u8>> {
        let mut got = vec![];
        while let Ok(Some((_, batch))) = timeout(SOON, rx.recv()).await {
            got.push(batch.iter().map(|p| p.as_ref()[0]).collect());
        }
        got
    }

    /// Small packets go ahead of what waits, and the others keep their order.
    #[tokio::test]
    async fn small_packets_go_ahead() {
        let (tx, mut rx) = express_channel(
            Dropped::new("test"),
            100_000,
            10_000,
            Some(small),
            usize::MAX,
        );
        tx.send(mixed(&[(1, 1000), (2, 1000)])).await.unwrap();
        tx.send(mixed(&[(3, 1000), (4, 50), (5, 1000), (6, 60)]))
            .await
            .unwrap();
        tx.send_or_drop(mixed(&[(7, 50)])).unwrap();
        assert_eq!(
            numbers(&mut rx).await,
            [vec![4, 6], vec![7], vec![1, 2], vec![3, 5]]
        );
        assert_eq!(tx.dropped(), 0);

        // The same, sent as a plain queue does it: in order.
        let (tx, mut rx) = counted_channel(Dropped::new("test"), 100_000);
        tx.send(mixed(&[(1, 1000), (2, 1000)])).await.unwrap();
        tx.send_or_drop(mixed(&[(7, 50)])).unwrap();
        assert_eq!(numbers(&mut rx).await, [vec![1, 2], vec![7]]);
    }

    /// A flood on the express side holds up the main queue for no more than its turn: data still moves.
    #[tokio::test]
    async fn a_flood_of_small_packets_lets_data_through() {
        let (tx, mut rx) = express_channel(
            Dropped::new("test"),
            1_000_000,
            1_000_000,
            Some(small),
            usize::MAX,
        );
        tx.send(mixed(&[(1, 1000)])).await.unwrap();
        tx.send(mixed(&[(2, 1000)])).await.unwrap();
        // Far more than a turn of small packets, which would all go first.
        let flood = 4 * EXPRESS_TURN / 50;
        for _ in 0..flood {
            tx.send_or_drop(mixed(&[(0, 50)])).unwrap();
        }
        let mut small_before = vec![];
        let mut seen = 0;
        while let Ok(Some((_, batch))) = timeout(SOON, rx.recv()).await {
            match batch[0].as_ref()[0] {
                0 => seen += 1,
                n => small_before.push((n, seen)),
            }
        }
        assert_eq!(seen, flood);
        let turn = EXPRESS_TURN.div_ceil(50 + PACKET_OVERHEAD);
        let [(1, first), (2, second)] = small_before[..] else {
            panic!("{small_before:?}");
        };
        assert!(
            first <= turn,
            "{first} small batches went before the first data"
        );
        assert!(
            second - first <= turn + 1,
            "{second} small batches before the second"
        );
    }

    /// A batch sent ahead goes ahead whole, whatever its packets, and says so when it comes out.
    #[tokio::test]
    async fn a_batch_sent_ahead_goes_ahead() {
        let (tx, mut rx) = express_channel(Dropped::new("test"), 100_000, 10_000, None, usize::MAX);
        tx.send(mixed(&[(1, 1000), (2, 50)])).await.unwrap();
        tx.send_ahead_or_drop(mixed(&[(3, 1000), (4, 60)])).unwrap();
        let mut got = vec![];
        while let Ok(Some((batch, space))) = timeout(SOON, rx.recv_with_space()).await {
            got.push((batch.1[0].as_ref()[0], space.went_ahead()));
        }
        assert_eq!(got, [(3, true), (1, false)]);

        // Without an express side, it keeps its place.
        let (tx, mut rx) = counted_channel(Dropped::new("test"), 100_000);
        tx.send(mixed(&[(1, 1000)])).await.unwrap();
        tx.send_ahead_or_drop(mixed(&[(3, 50)])).unwrap();
        assert_eq!(numbers(&mut rx).await, [vec![1], vec![3]]);
    }

    /// When the express side is full, small packets keep their place, rather than being dropped; and once more
    /// than `overtakes` packets wait, too.
    #[tokio::test]
    async fn small_packets_keep_their_place_when_they_cant_go_ahead() {
        let room = 2 * (50 + PACKET_OVERHEAD);
        let (tx, mut rx) = express_channel(
            Dropped::new("test"),
            100_000,
            u32::try_from(room).unwrap(),
            Some(small),
            3,
        );
        tx.send(mixed(&[(1, 50), (2, 50), (3, 1000)]))
            .await
            .unwrap();
        tx.send(mixed(&[(4, 50), (5, 1000)])).await.unwrap();
        assert_eq!(numbers(&mut rx).await, [vec![1, 2], vec![3], vec![4, 5]]);
        assert_eq!(tx.dropped(), 0);

        tx.send(mixed(&[(1, 1000), (2, 1000), (3, 1000)]))
            .await
            .unwrap();
        tx.send(mixed(&[(4, 50)])).await.unwrap();
        tx.send(mixed(&[(5, 1000)])).await.unwrap();
        // Four wait now: this one overtakes none.
        tx.send(mixed(&[(6, 50)])).await.unwrap();
        assert_eq!(
            numbers(&mut rx).await,
            [vec![4], vec![1, 2, 3], vec![5], vec![6]]
        );
        // All were taken, so the count of what waits is back at 0.
        tx.send(mixed(&[(1, 1000)])).await.unwrap();
        tx.send(mixed(&[(2, 50)])).await.unwrap();
        assert_eq!(numbers(&mut rx).await, [vec![2], vec![1]]);
    }

    /// The receiver ends once all senders are gone, after what was left on both sides.
    #[tokio::test]
    async fn both_sides_end_together() {
        let (tx, mut rx) = express_channel(
            Dropped::new("test"),
            100_000,
            10_000,
            Some(small),
            usize::MAX,
        );
        tx.send(mixed(&[(1, 1000), (2, 50)])).await.unwrap();
        drop(tx);
        let mut got = vec![];
        while let Some((_, batch)) = rx.recv().await {
            got.push(batch[0].as_ref()[0]);
        }
        assert_eq!(got, [2, 1]);
    }

    #[tokio::test]
    async fn what_has_no_space_is_dropped() {
        let (tx, mut rx) = channel("test", 10_000);
        for _ in 0..100 {
            tx.send_or_drop(batch(2, 1000)).unwrap();
        }
        assert_eq!(count(&mut rx), 5);
        assert_eq!(tx.dropped.packets.load(Ordering::Relaxed), 190);

        // Its space is free again, and small packets are not for free.
        for _ in 0..100 {
            tx.send_or_drop(batch(1, PACKET_OVERHEAD)).unwrap();
        }
        assert_eq!(count(&mut rx), 10_000 / PACKET_OVERHEAD);
    }

    /// Queues can share one count, and it says whether a batch fits.
    #[tokio::test]
    async fn queues_share_their_count() {
        let dropped = Dropped::new("test");
        let (one, _rx1) = counted_channel(dropped.clone(), 10_000);
        let (other, _rx2) = counted_channel(dropped.clone(), 10_000);
        assert!(one.has_room(10_000));
        one.send_or_drop(batch(5, 1000)).unwrap();
        assert!(one.has_room(5000) && !one.has_room(5001));
        one.send_or_drop(batch(6, 1000)).unwrap();
        other.send_or_drop(batch(10, 1000)).unwrap();
        other.send_or_drop(batch(1, 1000)).unwrap();
        assert_eq!(
            (dropped.packets(), one.dropped(), other.dropped()),
            (7, 7, 7)
        );
    }

    /// A sender that waits within a limit gets its batch in once there is room, and else drops it.
    #[tokio::test(start_paused = true)]
    async fn who_waits_within_a_limit_drops_after_it() {
        let (tx, mut rx) = channel("test", 10_000);
        tx.send_or_drop(batch(10, 1000)).unwrap();
        let start = tokio::time::Instant::now();
        tx.send_within(batch(3, 1000), SOON).await.unwrap();
        assert_eq!(
            (start.elapsed(), tx.dropped(), count(&mut rx)),
            (SOON, 3, 1)
        );

        let sender = tokio::spawn(async move {
            tx.send_within(batch(3, 1000), SOON).await.unwrap();
            tx
        });
        tokio::time::sleep(SOON / 2).await;
        let tx = sender.await.unwrap();
        assert_eq!((tx.dropped(), count(&mut rx)), (3, 1));
    }

    /// The limit until sent follows how long that takes: it grows while batches are sent in less than the time given and
    /// the sender has used it up, and falls while they take longer, in both cases to what is sent in that time.
    #[tokio::test]
    async fn the_limit_until_sent_follows_the_time() {
        const TIME: Duration = Duration::from_millis(10);
        let (tx, _rx) = channel::<Vec<PacketMut>>("test", 1);
        let tx = tx.until_sent(Unsent {
            time: TIME,
            bytes: (4000, 100_000),
        });
        let limit = tx.until_sent.clone().unwrap();
        // Bytes sent per millisecond, by a sender that has as much under way as it may, or only a little.
        let run = |rate: usize, is_busy: bool| {
            for _ in 0..1000 {
                let mut permits = vec![];
                while let Ok(permit) = tx.space.clone().try_acquire_many_owned(1000) {
                    permits.push(permit);
                    if !is_busy {
                        break;
                    }
                }
                let under_way = permits.len() * 1000;
                let took = Duration::from_micros((under_way * 1000 / rate) as u64);
                let last = permits.pop().unwrap();
                limit.sent(last, took);
                drop(permits);
            }
            let state = limit.state.lock().unwrap();
            assert_eq!(tx.space.available_permits(), state.limit - state.owed);
            state.limit
        };
        let near = |limit: usize, want: usize| {
            assert!(
                (want * 8 / 10..=want * 12 / 10).contains(&limit),
                "{limit} for {want}"
            );
        };
        assert_eq!(run(2000, false), 4000, "not used up");
        near(run(2000, true), 20_000);
        near(run(5000, true), 50_000);
        near(run(1000, true), 10_000);
        assert_eq!(run(100, true), 4000);
        assert_eq!(run(100_000, true), 100_000);
    }

    /// A sender's own limit holds until what became of its batches has left the last queue. It takes no room from the
    /// queue's other senders, nor they from it.
    #[tokio::test]
    async fn a_batch_can_count_until_it_is_sent() {
        let (other, mut first) = channel("first", 10_000);
        let tx = other.clone().until_sent(Unsent {
            time: Duration::from_secs(60),
            bytes: (3000, 3000),
        });
        let (second_tx, mut second) = channel("second", 10_000);
        tx.send_or_drop(batch(2, 1000)).unwrap();
        assert!(other.has_room(10_000) && !tx.has_room(2000));

        let (packets, space) = first.recv_with_space().await.unwrap();
        assert!(space.is_until_sent());
        let space = Arc::new(space);
        second_tx
            .send_or_drop_with(packets, vec![space.clone()])
            .unwrap();
        drop(space);
        assert!(!tx.has_room(2000));
        let (_, sending) = second.recv_with_space().await.unwrap();
        assert!(!tx.has_room(2000));
        drop(sending);
        assert!(tx.has_room(3000));

        other.send_or_drop(batch(10, 1000)).unwrap();
        assert!(tx.has_room(3000));
        assert!(!first.recv_with_space().await.unwrap().1.is_until_sent());
    }

    #[tokio::test]
    async fn who_waits_loses_nothing() {
        let (tx, mut rx) = channel("test", 10_000);
        let sender = tokio::spawn(async move {
            for _ in 0..100 {
                tx.send(batch(1, 1000)).await.unwrap();
            }
        });
        tokio::time::sleep(SOON).await;
        assert!(!sender.is_finished());
        assert_eq!(rx.rx.len(), 10);

        for _ in 0..100 {
            assert!(timeout(SOON, rx.recv()).await.unwrap().is_some());
        }
        assert!(timeout(SOON, rx.recv()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_batch_counts_until_its_space_is_dropped() {
        let (tx, mut rx) = channel("test", 1000);
        tx.send(batch(1, 1000)).await.unwrap();
        let (_, space) = rx.recv_with_space().await.unwrap();
        assert!(timeout(SOON, tx.send(batch(1, 1000))).await.is_err());
        drop(space);
        timeout(SOON, tx.send(batch(1, 1000)))
            .await
            .expect("there is no space")
            .unwrap();
    }

    #[tokio::test]
    async fn a_huge_batch_waits_until_the_queue_is_empty() {
        let (tx, mut rx) = channel("test", 10_000);
        tx.send(batch(1, 1000)).await.unwrap();
        assert!(timeout(SOON, tx.send(batch(1, 50_000))).await.is_err());
        rx.recv().await.unwrap();
        timeout(SOON, tx.send(batch(1, 50_000)))
            .await
            .expect("it never fits")
            .unwrap();
    }

    #[tokio::test]
    async fn the_sender_hears_that_nobody_receives() {
        let (tx, rx) = channel("test", 10_000);
        tx.send(batch(10, 1000)).await.unwrap();
        let waiting = tokio::spawn({
            let tx = tx.clone();
            async move { tx.send(batch(1, 1000)).await }
        });
        tokio::time::sleep(SOON).await;
        drop(rx);
        let result = timeout(SOON, waiting).await.expect("it waits forever");
        assert_eq!(result.unwrap(), Err(Closed));
        assert_eq!(tx.send_or_drop(batch(1, 1000)), Err(Closed));
    }
}
