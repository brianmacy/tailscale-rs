//! Buffers that grow with what a connection needs, and give memory back. The original's have a fixed size.
//!
//! How much a buffer may hold and how much memory it has are two things. The first is its limit, by which the window is
//! offered to the remote. Memory is taken when data comes that needs it, and given back when that is long gone. So a
//! connection that is idle keeps none, and still takes whatever fits the window it once offered.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{Duration, Instant, SocketBuffer, TcpSeqNumber};

/// The least memory that a buffer takes.
const LEAST: usize = 4096;

/// Buffers of [`LEAST`] octets may take all the memory, larger ones leave this part of it. So connections still work when
/// others have taken what they can get.
const SPARE_PART: usize = 8;

/// If less than this part of the memory is free, an empty buffer gives back what it has at once.
const SCARCE_PART: usize = 4;

/// How often a connection looks for memory that it doesn't need anymore.
const REVIEW: Duration = Duration::from_secs(10);

/// How long a measured round trip counts. After that, the path may be another one.
const ROUND_TRIP_COUNTS: Duration = Duration::from_secs(10);

/// How long a write waits before it asks for memory again.
pub(super) const RETRY: Duration = Duration::from_millis(100);

/// The memory that the buffers of any number of sockets may take together. Clones share it.
#[derive(Debug, Clone)]
pub struct BufferMemory(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    limit: usize,
    free: AtomicUsize,
    dropped: AtomicUsize,
}

impl BufferMemory {
    /// Create one with `limit` octets.
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Shared {
            limit,
            free: AtomicUsize::new(limit),
            dropped: AtomicUsize::new(0),
        }))
    }

    /// Return how many octets the buffers may take.
    pub fn limit(&self) -> usize {
        self.0.limit
    }

    /// Return how many octets the buffers have now.
    pub fn used(&self) -> usize {
        self.0.limit - self.free()
    }

    /// Return how many segments were dropped because there was no memory for their data. The remote sends them again.
    pub fn dropped(&self) -> usize {
        self.0.dropped.load(Ordering::Relaxed)
    }

    fn free(&self) -> usize {
        self.0.free.load(Ordering::Relaxed)
    }

    fn is_scarce(&self) -> bool {
        self.free() < self.0.limit / SCARCE_PART
    }

    /// The largest size that a buffer of `size` octets may get. As much as it has then must stay free, apart from what is
    /// for the smallest ones. So the more is taken, the less one buffer gets.
    fn share(&self, size: usize) -> usize {
        ((self.free() + size).saturating_sub(self.0.limit / SPARE_PART) / 2).max(LEAST)
    }

    fn take(&self, size: usize, new_size: usize) -> bool {
        let more = new_size - size;
        let stays = match new_size {
            ..=LEAST => 0,
            _ => new_size + self.0.limit / SPARE_PART,
        };
        self.0
            .free
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                free.checked_sub(more).filter(|rest| *rest >= stays)
            })
            .is_ok()
    }

    fn give_back(&self, size: usize) {
        self.0.free.fetch_add(size, Ordering::Relaxed);
    }
}

/// One of a socket's buffers.
#[derive(Debug, Default)]
struct Usage {
    /// How much of the shared memory it has.
    taken: usize,
    /// The most that was in it since the last review.
    peak: usize,
}

impl Usage {
    /// Makes room for `needed` octets in all, of which `used` are there. Whatever comes next fits too, up to `limit`.
    fn reserve(
        &mut self,
        memory: &BufferMemory,
        buffer: &mut SocketBuffer<'_>,
        (used, needed, limit): (usize, usize, usize),
    ) -> bool {
        if needed > buffer.capacity() {
            let ample = needed.next_power_of_two().max(LEAST).min(limit.max(needed));
            let Some(size) = [ample, needed]
                .into_iter()
                .find(|size| memory.take(self.taken, *size))
            else {
                return false;
            };
            self.taken = size;
            buffer.resize(size, used);
        }
        self.peak = self.peak.max(needed);
        true
    }

    /// Gives back what wasn't needed since the last review. `used` octets are in the buffer.
    fn review(&mut self, memory: &BufferMemory, buffer: &mut SocketBuffer<'_>, used: usize) {
        let size = match self.peak.max(used) {
            0 => 0,
            peak => peak.next_power_of_two().max(LEAST),
        };
        if size <= self.taken / 2 {
            buffer.resize(size, used);
            memory.give_back(self.taken - size);
            self.taken = size;
        }
        self.peak = used;
    }

    /// Gives back all of an empty buffer.
    fn release(&mut self, memory: &BufferMemory, buffer: &mut SocketBuffer<'_>) {
        if self.taken > 0 {
            buffer.resize(0, 0);
            memory.give_back(self.taken);
            *self = Self::default();
        }
    }
}

/// How fast data arrives.
#[derive(Debug)]
struct Arrival {
    /// When the current round began, and what the application had read by then.
    round: (Instant, TcpSeqNumber),
    /// What it read in the round before.
    last_read: u64,
    /// When the window was last looked at, and where it ended.
    window: (Instant, TcpSeqNumber),
    /// The shortest time in which as much as a window arrived. If the window is what limits the remote, that is the
    /// round trip.
    window_time: Option<Duration>,
    /// Octets per second when the limit last grew by `window_time`.
    speed: u64,
}

/// The buffers of a socket, how far they may grow, and what they have.
#[derive(Debug)]
pub(super) struct Buffers {
    first_limit: usize,
    rx_max: usize,
    tx_max: usize,
    /// How much the receive buffer may hold now.
    rx_limit: usize,
    memory: BufferMemory,
    rx: Usage,
    tx: Usage,
    arrival: Option<Arrival>,
    /// Whether a buffer was used since the last review, up to where the application had read then, and when the next
    /// one is.
    used: bool,
    read: Option<TcpSeqNumber>,
    review_at: Option<Instant>,
}

impl Buffers {
    pub(super) fn new(first_limit: usize, rx_max: usize, tx_max: usize, memory: BufferMemory) -> Self {
        Self {
            first_limit,
            rx_max: rx_max.max(first_limit),
            tx_max: tx_max.max(first_limit),
            rx_limit: first_limit,
            memory,
            rx: Usage::default(),
            tx: Usage::default(),
            arrival: None,
            used: false,
            read: None,
            review_at: None,
        }
    }

    pub(super) fn rx_max(&self) -> usize {
        self.rx_max
    }

    pub(super) fn rx_limit(&self) -> usize {
        self.rx_limit
    }

    /// How much the transmit buffer may hold: what the congestion window lets be under way, and as much again for the
    /// application to refill meanwhile.
    pub(super) fn tx_limit(&self, congestion_window: usize) -> usize {
        congestion_window
            .saturating_mul(2)
            .clamp(self.first_limit, self.tx_max)
    }

    /// Makes room for received data that ends `needed` octets into the buffer. If there is no memory, that is counted.
    pub(super) fn reserve_rx(
        &mut self,
        buffer: &mut SocketBuffer<'_>,
        used: usize,
        needed: usize,
    ) -> bool {
        self.used = true;
        let sizes = (used, needed, self.rx_limit);
        let reserved = self.rx.reserve(&self.memory, buffer, sizes);
        if !reserved {
            self.memory.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
        reserved
    }

    /// Makes room for data to send, as much as there is memory for. Returns whether any more fits.
    pub(super) fn reserve_tx(
        &mut self,
        buffer: &mut SocketBuffer<'_>,
        needed: usize,
        limit: usize,
    ) -> bool {
        self.used = true;
        let used = buffer.len();
        let needed = needed.min(limit);
        let mut size = needed;
        while !self.tx.reserve(&self.memory, buffer, (used, size, limit)) {
            size /= 2;
            if size <= buffer.capacity().max(LEAST - 1) {
                break;
            }
        }
        self.tx.peak = self.tx.peak.max(needed.min(buffer.capacity()));
        !buffer.is_full()
    }

    /// Raises the limit of the receive buffer to what the application reads in two round trips, or more if it reads
    /// faster and faster, as in slow start. That is what Linux and gVisor do.
    ///
    /// `next` is where the application reads next, `received` what comes next, and `window_end` where the window ends.
    /// `measured` is the round trip, and when it was measured.
    pub(super) fn on_received(
        &mut self,
        now: Instant,
        (next, received, window_end): (TcpSeqNumber, TcpSeqNumber, TcpSeqNumber),
        measured: Option<(Duration, Instant)>,
        mss: usize,
    ) {
        let arrival = self.arrival.get_or_insert(Arrival {
            round: (now, next),
            last_read: 0,
            window: (now, window_end),
            window_time: None,
            speed: 0,
        });
        if received >= arrival.window.1 {
            let time = (now - arrival.window.0).max(Duration::from_millis(1));
            arrival.window_time = Some(arrival.window_time.map_or(time, |last| last.min(time)));
            arrival.window = (now, window_end);
        }
        let measured = measured.filter(|(_, at)| now < *at + ROUND_TRIP_COUNTS);
        let Some(round_trip) = measured.map(|(time, _)| time).or(arrival.window_time) else {
            return;
        };
        let elapsed = now - arrival.round.0;
        let is_over = elapsed >= round_trip;
        // What it has read already is enough to raise the limit before the round is over.
        if !is_over && measured.is_none() {
            return;
        }

        let read = (next - arrival.round.1) as u64;
        let speed = read * 1_000_000 / elapsed.max(round_trip).total_micros().max(1);
        let read = (speed * round_trip.total_micros()).div_ceil(1_000_000);
        let last_read = arrival.last_read;
        if is_over {
            arrival.last_read = read;
            arrival.round = (now, next);
        }

        let mut limit = 2 * read + 16 * mss as u64;
        if last_read > 0 && read > last_read {
            limit += (2 * read).min(2 * read * (read - last_read) / last_read);
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX).min(self.rx_max);
        if limit <= self.rx_limit {
            return;
        }
        let limit = limit.min(self.memory.share(self.rx.taken));
        if limit <= self.rx_limit {
            return;
        }
        // Without the round trip, a window that isn't what limits the remote looks like one that is. But then a larger
        // one makes nothing faster, and is the last.
        if measured.is_none() {
            if speed < arrival.speed + arrival.speed / 4 {
                return;
            }
            arrival.speed = speed;
        }
        self.rx_limit = limit;
    }

    /// Gives back memory that isn't needed anymore, now and then, or at once if it's scarce. So does the limit go back
    /// if the application reads nothing, whatever arrives. It reads at `next`, and `rx_used` octets of the receive buffer
    /// are in use.
    pub(super) fn review(
        &mut self,
        now: Instant,
        next: TcpSeqNumber,
        rx_buffer: &mut SocketBuffer<'_>,
        rx_used: usize,
        tx_buffer: &mut SocketBuffer<'_>,
    ) {
        if self.memory.is_scarce() {
            if rx_used == 0 {
                self.rx.release(&self.memory, rx_buffer);
            }
            if tx_buffer.is_empty() {
                self.tx.release(&self.memory, tx_buffer);
            }
        }
        match self.review_at {
            None if self.used => self.review_at = Some(now + REVIEW),
            Some(at) if now >= at => {
                let has_read = self.read.replace(next) != Some(next);
                if !has_read {
                    self.rx_limit = self.first_limit;
                    self.arrival = None;
                }
                self.rx.review(&self.memory, rx_buffer, rx_used);
                self.tx.review(&self.memory, tx_buffer, tx_buffer.len());
                // The one after the last use sees what is left of it.
                self.review_at = (self.used || has_read).then_some(now + REVIEW);
                self.used = false;
            }
            _ => {}
        }
    }

    /// When the next review is.
    pub(super) fn review_at(&self, now: Instant) -> Option<Instant> {
        self.review_at.or(self.used.then_some(now + REVIEW))
    }

    /// Gives back all but what the application hasn't read yet, as the connection has ended.
    pub(super) fn on_end(&mut self, rx_buffer: &mut SocketBuffer<'_>, tx_buffer: &mut SocketBuffer<'_>) {
        self.rx.peak = 0;
        self.tx.peak = 0;
        tx_buffer.clear();
        self.rx.review(&self.memory, rx_buffer, rx_buffer.len());
        self.tx.review(&self.memory, tx_buffer, 0);
    }

    /// Gives everything back, for another connection.
    pub(super) fn reset(&mut self, rx_buffer: &mut SocketBuffer<'_>, tx_buffer: &mut SocketBuffer<'_>) {
        self.rx.release(&self.memory, rx_buffer);
        self.tx.release(&self.memory, tx_buffer);
        self.rx_limit = self.first_limit;
        self.arrival = None;
        self.used = false;
        self.read = None;
        self.review_at = None;
    }
}

impl Drop for Buffers {
    fn drop(&mut self) {
        self.memory.give_back(self.rx.taken + self.tx.taken);
    }
}
