//! Queues for packet batches, with a limit for the memory that the waiting packets take.
//!
//! Others decide how many packets come, and how large they are, so a limit for the number of batches would
//! not say much. At the limit, the sender can either [wait][Tx::send] or [drop][Tx::send_or_drop] the batch.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use ts_packet::PacketMut;

/// What a packet takes in addition to its content, roughly.
pub(crate) const PACKET_OVERHEAD: usize = 128;

/// The least time between two lines in the log about dropped packets.
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Something that can wait in a queue.
pub trait Batch {
    /// The packets in it.
    fn packets(&self) -> &[PacketMut];
}

impl Batch for Vec<PacketMut> {
    fn packets(&self) -> &[PacketMut] {
        self
    }
}

impl<A> Batch for (A, Vec<PacketMut>) {
    fn packets(&self) -> &[PacketMut] {
        &self.1
    }
}

impl<A, B> Batch for (A, B, Vec<PacketMut>) {
    fn packets(&self) -> &[PacketMut] {
        &self.2
    }
}

/// The space of a batch in the queue. It is free again when this is dropped.
#[derive(Debug)]
pub struct Space {
    permit: Option<OwnedSemaphorePermit>,
    wake: Option<Arc<RoomFreed>>,
    /// The limit that the batch counts in until it is sent, and since when; see [`Tx::until_sent`].
    until_sent: Option<(Arc<UntilSent>, Instant)>,
    /// The space that the batch, or what it was made of, still has in earlier queues.
    _earlier: Vec<Arc<Space>>,
}

impl Space {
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
        until_sent: None,
    };
    (tx, Rx { rx, dropped, taken })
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
            until_sent: self.until_sent.clone().map(|limit| (limit, Instant::now())),
            _earlier: earlier,
        }
    }

    /// Sends a batch, and waits for space first if there is none.
    pub async fn send(&self, batch: T) -> Result<(), Closed> {
        let size = self.size(&batch);
        let space = self.space.clone().acquire_many_owned(size);
        // The space of what still waits is free when the receiver is gone, so this ends then, too.
        let space = self.space(space.await.map_err(|_| Closed)?, Vec::new());
        self.tx.send((batch, space)).map_err(|_| Closed)
    }

    /// As [`Self::send`], but waits for space for no longer than `wait`: then it drops the batch, and counts
    /// it as [`Self::send_or_drop`] does. For a sender that has other work, which a receiver that takes
    /// nothing for so long mustn't hold up.
    pub async fn send_within(&self, batch: T, wait: std::time::Duration) -> Result<(), Closed> {
        let size = self.size(&batch);
        let space = self.space.clone().acquire_many_owned(size);
        match tokio::time::timeout(wait, space).await {
            Ok(permit) => {
                let space = self.space(permit.map_err(|_| Closed)?, Vec::new());
                self.tx.send((batch, space)).map_err(|_| Closed)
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

    /// How many batches the receiver took so far: whether it takes any, while the queue has no room.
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
        let size = self.size(&batch);
        match self.space.clone().try_acquire_many_owned(size) {
            Ok(permit) => {
                let space = self.space(permit, earlier);
                self.tx.send((batch, space)).map_err(|_| Closed)
            }
            Err(_) => {
                self.dropped.add(batch.packets().len());
                Ok(())
            }
        }
    }
}

/// The end of a queue where batches come out.
pub struct Rx<T> {
    rx: mpsc::UnboundedReceiver<(T, Space)>,
    dropped: Arc<Dropped>,
    taken: Arc<AtomicU64>,
}

impl<T> Rx<T> {
    /// The queue's count of dropped packets, for those that the receiver took and then couldn't pass on.
    pub fn dropped(&self) -> Arc<Dropped> {
        self.dropped.clone()
    }

    /// Receives the next batch, or `None` if all senders are gone.
    pub async fn recv(&mut self) -> Option<T> {
        self.recv_with_space().await.map(|(batch, _)| batch)
    }

    /// As [`Self::recv`], but the batch still counts until its space is dropped.
    ///
    /// This is for those who put it into a queue of their own.
    pub async fn recv_with_space(&mut self) -> Option<(T, Space)> {
        let batch = self.rx.recv().await;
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
