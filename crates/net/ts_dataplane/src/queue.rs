//! Queues for packet batches, with a limit for the memory that the waiting packets take.
//!
//! Others decide how many packets come, and how large they are, so a limit for the number of batches would
//! not say much. At the limit, the sender can either [wait][Tx::send] or [drop][Tx::send_or_drop] the batch.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use ts_packet::PacketMut;

/// What a packet takes in addition to its content, roughly.
const PACKET_OVERHEAD: usize = 128;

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
    _permit: OwnedSemaphorePermit,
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
    let (tx, rx) = mpsc::unbounded_channel();
    let space = Arc::new(Semaphore::new(limit as usize));
    let tx = Tx {
        tx,
        space,
        limit,
        dropped: Arc::new(Dropped {
            name,
            packets: AtomicU64::new(0),
            logged: Mutex::new(None),
        }),
    };
    (tx, Rx { rx })
}

/// The packets that were dropped because a queue was full.
struct Dropped {
    name: &'static str,
    packets: AtomicU64,
    logged: Mutex<Option<Instant>>,
}

impl Dropped {
    fn add(&self, packets: usize) {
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
}

impl<T> Clone for Tx<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            space: self.space.clone(),
            limit: self.limit,
            dropped: self.dropped.clone(),
        }
    }
}

impl<T: Batch> Tx<T> {
    fn size(&self, batch: &T) -> u32 {
        let sizes = batch.packets().iter().map(|p| p.len() + PACKET_OVERHEAD);
        let size = sizes.sum::<usize>();
        u32::try_from(size).unwrap_or(u32::MAX).min(self.limit)
    }

    /// Sends a batch, and waits for space first if there is none.
    pub async fn send(&self, batch: T) -> Result<(), Closed> {
        let size = self.size(&batch);
        let space = self.space.clone().acquire_many_owned(size);
        // The space of what still waits is free when the receiver is gone, so this ends then, too.
        let _permit = space.await.map_err(|_| Closed)?;
        let space = Space { _permit };
        self.tx.send((batch, space)).map_err(|_| Closed)
    }

    /// Sends a batch, or drops it if there is no space. The log has a count of these.
    pub fn send_or_drop(&self, batch: T) -> Result<(), Closed> {
        if self.tx.is_closed() {
            return Err(Closed);
        }
        let size = self.size(&batch);
        match self.space.clone().try_acquire_many_owned(size) {
            Ok(_permit) => {
                let space = Space { _permit };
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
}

impl<T> Rx<T> {
    /// Receives the next batch, or `None` if all senders are gone.
    pub async fn recv(&mut self) -> Option<T> {
        self.recv_with_space().await.map(|(batch, _)| batch)
    }

    /// As [`Self::recv`], but the batch still counts until its space is dropped.
    ///
    /// This is for those who put it into a queue of their own.
    pub async fn recv_with_space(&mut self) -> Option<(T, Space)> {
        self.rx.recv().await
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
