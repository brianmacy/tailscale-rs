//! Sealing and opening, here or on other threads.
//!
//! Crypto is most of the work per packet. One batch of a few dozen packets is not worth sending to another
//! thread, and on a machine with two cores or fewer there is nobody to send it to: then it is done here, as
//! before. A larger batch is cut into chunks, one peer's included, as one fast peer is the usual case. All but
//! the last chunk go to tokio's other workers, and the last is done here meanwhile. The caller keeps the
//! chunks in order and passes each on once it, and every one before it, is done.

use std::sync::OnceLock;

use tokio::task::JoinHandle;
use ts_packet::PacketMut;

/// Packets in a chunk. A chunk takes about 30 µs to seal on a laptop core, against a few µs to hand it to
/// another worker.
pub const CHUNK: usize = 32;

/// Work that can be cut in chunks and done on any thread.
pub trait Job: Send + 'static {
    /// What it makes.
    type Out: Send + 'static;

    /// How many packets it has.
    fn len(&self) -> usize;
    /// Splits off the packets from `at` on as a job of their own, which comes after this one.
    fn split_off(&mut self, at: usize) -> Self;
    /// Does it.
    fn run(self) -> Out<Self>;
    /// The packets, to weigh it.
    fn packets(&self) -> &[PacketMut];
}

type Out<J> = <J as Job>::Out;

impl Job for ts_tunnel::SealJob {
    type Out = Vec<PacketMut>;

    fn len(&self) -> usize {
        self.packets().len()
    }
    fn split_off(&mut self, at: usize) -> Self {
        ts_tunnel::SealJob::split_off(self, at)
    }
    fn run(self) -> Self::Out {
        self.seal()
    }
    fn packets(&self) -> &[PacketMut] {
        ts_tunnel::SealJob::packets(self)
    }
}

impl Job for ts_tunnel::OpenJob {
    type Out = ts_tunnel::Opened;

    fn len(&self) -> usize {
        ts_tunnel::OpenJob::len(self)
    }
    fn split_off(&mut self, at: usize) -> Self {
        ts_tunnel::OpenJob::split_off(self, at)
    }
    fn run(self) -> Self::Out {
        self.open()
    }
    fn packets(&self) -> &[PacketMut] {
        ts_tunnel::OpenJob::packets(self)
    }
}

/// Whether there are cores to spare for crypto beside the thread that routes the packets, and the one that
/// sends and receives them.
fn cores_to_spare() -> bool {
    static SPARE: OnceLock<bool> = OnceLock::new();
    *SPARE.get_or_init(|| std::thread::available_parallelism().is_ok_and(|n| n.get() > 2))
}

/// A chunk of work, done or under way.
pub enum Work<T> {
    /// Done; `None` if it failed.
    Done(Option<T>),
    /// Under way on another worker.
    Running(JoinHandle<T>),
}

impl<T: Send + 'static> Work<T> {
    /// Whether it is done.
    pub fn is_done(&self) -> bool {
        match self {
            Self::Done(_) => true,
            Self::Running(handle) => handle.is_finished(),
        }
    }

    /// Waits until it is done. It can be dropped while waiting.
    pub async fn wait(&mut self) {
        if let Self::Running(handle) = self {
            let result = handle.await;
            if let Err(error) = &result {
                tracing::error!(%error, "a crypto job failed, its packets are dropped");
            }
            *self = Self::Done(result.ok());
        }
    }

    /// What it made, once it is done.
    pub async fn take(mut self) -> Option<T> {
        self.wait().await;
        match self {
            Self::Done(out) => out,
            Self::Running(_) => unreachable!("waited for"),
        }
    }
}

/// Starts `job`: cut in chunks of [`CHUNK`] packets if it is larger and there are cores to spare, all but the
/// last on other workers and the last here. The chunks come back in order, each with the bytes it weighs.
pub fn start<J: Job>(
    mut job: J,
    weigh: impl Fn(&[PacketMut]) -> usize,
) -> Vec<(Work<Out<J>>, usize)> {
    if job.len() <= CHUNK || !cores_to_spare() {
        let bytes = weigh(job.packets());
        return vec![(Work::Done(Some(job.run())), bytes)];
    }
    let mut chunks = vec![];
    while job.len() > CHUNK {
        let rest = job.split_off(CHUNK);
        chunks.push(job);
        job = rest;
    }
    let mut works: Vec<_> = chunks
        .into_iter()
        .map(|chunk| {
            let bytes = weigh(chunk.packets());
            (
                Work::Running(tokio::spawn(async move { chunk.run() })),
                bytes,
            )
        })
        .collect();
    let bytes = weigh(job.packets());
    works.push((Work::Done(Some(job.run())), bytes));
    works
}
