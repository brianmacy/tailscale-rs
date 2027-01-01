//! Buffers that grow with what a connection needs, and give memory back. The original's have a fixed size.
//!
//! How much a buffer may hold and how much memory it has are two things. The first is its limit, by which the window is
//! offered to the remote. Memory is taken when data comes that needs it, and given back when that is long gone. So a
//! connection that is idle keeps none, and still takes whatever fits the window it once offered.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::{
    mem,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use spin::Mutex;

use super::{Duration, Instant, IpAddress, SocketBuffer, TcpSeqNumber, ranges, resends};

/// The least memory that a buffer takes.
const LEAST: usize = 4096;

/// Buffers from [`LARGE`] on leave this part of the memory to smaller ones. Those leave less of it the smaller they are,
/// down to half, and the ones of [`LEAST`] octets may take all. So a new connection still works, and mostly well,
/// when others have taken what they can get.
const SPARE_PART: usize = 8;

/// See [`SPARE_PART`].
const LARGE: usize = 128 * 1024;

/// If less than this part of the memory is free, an empty buffer gives back what it has at once.
const SCARCE_PART: usize = 4;

/// By this part of the memory less must be free before all sockets are asked for theirs again. That is less than what lies
/// between [`SCARCE_PART`] and a small buffer that gets none.
const SCARCER_PART: usize = 32;

/// How often a connection looks for memory that it doesn't need anymore.
const REVIEW: Duration = Duration::from_secs(10);

/// How long a measured round trip counts. After that, the path may be another one.
const ROUND_TRIP_COUNTS: Duration = Duration::from_secs(10);

/// A remote with a shorter round trip is near: the first limit already lets hundreds of Mbit/s through, so what is beyond
/// it mostly waits in queues, on both machines, and everything else with it.
const NEAR: Duration = Duration::from_millis(1);

/// How many round trips in a row, on one connection, must be shorter than [`NEAR`] before the remote counts as near
/// for all of its connections. One could be an odd one.
const NEAR_SAMPLES: u8 = 4;

/// A remote isn't near any more when all round trips were at least this long for [`FAR_FOR`], as when its path is another
/// one now. Queues that the first limit can fill are shorter.
const FAR: Duration = Duration::from_millis(10);

/// See [`FAR`].
const FAR_FOR: Duration = Duration::from_secs(10);

/// The memory that the buffers of any number of sockets may take together. Clones share it.
#[derive(Debug, Clone)]
pub struct BufferMemory(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    limit: usize,
    free: AtomicUsize,
    dropped: AtomicUsize,
    returns: AtomicUsize,
    /// The remotes that have connections. Only locked to look one up, when a connection begins.
    peers: Mutex<BTreeMap<IpAddress, Weak<Peer>>>,
}

/// A remote, by its address.
#[derive(Debug, Default)]
struct Peer {
    /// How much the buffers of all connections with it have.
    used: AtomicUsize,
    /// Whether it is [`NEAR`], as any of them found out, [`NEAR_SAMPLES`] times in a row. One that begins when the
    /// queues are full can't tell.
    near: AtomicBool,
}

impl BufferMemory {
    /// Create one with `limit` octets.
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Shared {
            limit,
            free: AtomicUsize::new(limit),
            dropped: AtomicUsize::new(0),
            returns: AtomicUsize::new(0),
            peers: Mutex::default(),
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

    /// Whether so much less is free than `before` that sockets have to be asked again to give back empty buffers. As long
    /// as it isn't scarce for any peer, they may keep them.
    pub(crate) fn is_scarcer(&self, before: usize) -> bool {
        let (free, limit) = (self.free(), self.limit());
        // If one peer has all that is taken, this is its room.
        let least_room = free.saturating_sub(limit - free);
        least_room < limit / SCARCE_PART && before.min(limit) - free.min(before) >= limit / SCARCER_PART
    }

    /// Return a number that changes whenever a buffer gives memory back. After that, a write that found none may find
    /// some: see [`Socket::waits_for_memory`](super::Socket::waits_for_memory).
    pub fn returns(&self) -> usize {
        self.0.returns.load(Ordering::Relaxed)
    }

    pub(crate) fn free(&self) -> usize {
        self.0.free.load(Ordering::Relaxed)
    }

    fn peer(&self, address: IpAddress) -> Arc<Peer> {
        let mut peers = self.0.peers.lock();
        if let Some(peer) = peers.get(&address).and_then(Weak::upgrade) {
            return peer;
        }
        peers.retain(|_, peer| peer.strong_count() > 0);
        let peer = Arc::default();
        peers.insert(address, Arc::downgrade(&peer));
        peer
    }
}

/// A connection's access to the memory.
///
/// The connections with one peer may have as much as they leave free, so half of all if there is no other peer. Without
/// that, one with many connections that nobody reads from could leave nothing for the others.
#[derive(Debug)]
struct Account {
    memory: BufferMemory,
    /// None before the remote is known.
    peer: Option<Arc<Peer>>,
}

impl Account {
    /// How much is free, less what the peer has.
    fn room(&self) -> usize {
        self.memory.free().saturating_sub(self.peer_used())
    }

    fn peer_used(&self) -> usize {
        self.peer
            .as_ref()
            .map_or(0, |peer| peer.used.load(Ordering::Relaxed))
    }

    /// By how much taking one octet changes the room.
    fn weight(&self) -> usize {
        if self.peer.is_some() { 2 } else { 1 }
    }

    fn is_scarce(&self) -> bool {
        self.room() < self.memory.limit() / SCARCE_PART
    }

    /// The largest size that a buffer of `size` octets may get. As much as it has then must stay free, apart from what is
    /// for the smallest ones. So the more is taken, the less one buffer gets.
    fn share(&self, size: usize) -> usize {
        let weight = self.weight();
        let room = (self.room() + weight * size).saturating_sub(self.memory.limit() / SPARE_PART);
        (room / (weight + 1)).max(LEAST)
    }

    fn take(&self, size: usize, new_size: usize) -> bool {
        let more = new_size - size;
        let spare = self.memory.limit() / SPARE_PART;
        let stays = match new_size {
            ..=LEAST => 0,
            _ => {
                let by_size = spare / (LARGE / LEAST) * (new_size.min(LARGE) / LEAST);
                new_size + spare / 2 + by_size / 2
            }
        };
        let peer_used = self.peer_used();
        let peer_will_use = if self.peer.is_some() {
            peer_used + more
        } else {
            0
        };
        let shared = &self.memory.0;
        let is_taken = shared
            .free
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                free.checked_sub(more)
                    .filter(|rest| *rest >= peer_will_use + stays)
            })
            .is_ok();
        if is_taken && let Some(peer) = &self.peer {
            peer.used.fetch_add(more, Ordering::Relaxed);
        }
        is_taken
    }

    /// Raises what is `taken` to `needed` octets, in whole [`LEAST`]s. Returns whether there is enough.
    fn raise(&self, taken: &mut usize, needed: usize) -> bool {
        let needed = needed.next_multiple_of(LEAST);
        if needed > *taken {
            if !self.take(*taken, needed) {
                return false;
            }
            *taken = needed;
        }
        true
    }

    fn give_back(&self, size: usize) {
        if let Some(peer) = &self.peer {
            peer.used.fetch_sub(size, Ordering::Relaxed);
        }
        self.memory.0.free.fetch_add(size, Ordering::Relaxed);
        if size > 0 {
            self.memory.0.returns.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Sets the remote. The connection has `taken` octets by now.
    fn set_peer(&mut self, address: IpAddress, taken: usize) {
        let peer = self.memory.peer(address);
        peer.used.fetch_add(taken, Ordering::Relaxed);
        if let Some(last) = self.peer.replace(peer) {
            last.used.fetch_sub(taken, Ordering::Relaxed);
        }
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
        memory: &Account,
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
    fn review(&mut self, memory: &Account, buffer: &mut SocketBuffer<'_>, used: usize) {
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
    fn release(&mut self, memory: &Account, buffer: &mut SocketBuffer<'_>) {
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
    /// When the window was last looked at, and where it ended for the remote.
    window: (Instant, TcpSeqNumber),
    /// The shortest time until something came from beyond that end. If the window is what limits the remote, that is the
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
    memory: Account,
    rx: Usage,
    tx: Usage,
    /// How much of the memory is for the ranges that arrived out of order.
    ranges_taken: usize,
    /// How much of it is for the notes on what was sent again.
    resends_taken: usize,
    arrival: Option<Arrival>,
    /// Whether a buffer was used since the last review, up to where the application had read then, and when the next
    /// one is.
    used: bool,
    read: Option<TcpSeqNumber>,
    review_at: Option<Instant>,
    /// Since when all round trips of this connection were [`FAR`].
    far_since: Option<Instant>,
    /// How many round trips in a row were shorter than [`NEAR`].
    near_samples: u8,
}

impl Buffers {
    pub(super) fn new(
        first_limit: usize,
        rx_max: usize,
        tx_max: usize,
        memory: BufferMemory,
    ) -> Self {
        Self {
            first_limit,
            rx_max: rx_max.max(first_limit),
            tx_max: tx_max.max(first_limit),
            rx_limit: first_limit,
            memory: Account { memory, peer: None },
            rx: Usage::default(),
            tx: Usage::default(),
            ranges_taken: 0,
            resends_taken: 0,
            arrival: None,
            used: false,
            read: None,
            review_at: None,
            far_since: None,
            near_samples: 0,
        }
    }

    /// Learns from a round trip, or from something that takes at least one, whether the remote is near.
    pub(super) fn on_round_trip(&mut self, now: Instant, time: Duration) {
        let Some(peer) = &self.memory.peer else {
            return;
        };
        self.near_samples = if time < NEAR {
            self.near_samples.saturating_add(1)
        } else {
            0
        };
        if time < FAR {
            self.far_since = None;
            if self.near_samples >= NEAR_SAMPLES {
                peer.near.store(true, Ordering::Relaxed);
            }
        } else if now >= *self.far_since.get_or_insert(now) + FAR_FOR {
            peer.near.store(false, Ordering::Relaxed);
        }
    }

    fn is_near(&self) -> bool {
        let peer = self.memory.peer.as_ref();
        peer.is_some_and(|peer| peer.near.load(Ordering::Relaxed))
    }

    /// Says who the remote is, whose connections share what one peer may have.
    pub(super) fn set_peer(&mut self, address: IpAddress) {
        let taken = self.rx.taken + self.tx.taken + self.ranges_taken + self.resends_taken;
        self.memory.set_peer(address, taken);
    }

    pub(super) fn rx_max(&self) -> usize {
        self.rx_max
    }

    pub(super) fn tx_max(&self) -> usize {
        self.tx_max
    }

    /// Takes memory for `count` ranges, both ways together. The least that there may be always have some, so only what
    /// is beyond those counts. Returns whether there is enough.
    pub(super) fn reserve_ranges(&mut self, count: usize) -> bool {
        let needed = count.saturating_sub(2 * ranges::LEAST) * ranges::RANGE_SIZE;
        self.memory.raise(&mut self.ranges_taken, needed)
    }

    /// Takes memory for the notes on `count` segments that were sent again. The first ones always have some. Returns
    /// whether there is enough.
    pub(super) fn reserve_resends(&mut self, count: usize) -> bool {
        let needed = count.saturating_sub(ranges::LEAST) * resends::SEGMENT_SIZE;
        self.memory.raise(&mut self.resends_taken, needed)
    }

    /// Gives back the memory for those notes, as there are none.
    pub(super) fn release_resends(&mut self) {
        if self.resends_taken > 0 {
            self.memory.give_back(mem::take(&mut self.resends_taken));
        }
    }

    /// Gives back the memory for ranges, as there are none.
    pub(super) fn release_ranges(&mut self) {
        // Mostly there were none, and the memory is shared with other threads.
        if self.ranges_taken > 0 {
            self.memory.give_back(mem::take(&mut self.ranges_taken));
        }
    }

    pub(super) fn rx_limit(&self) -> usize {
        self.rx_limit
    }

    /// How much the transmit buffer may hold: what the congestion window lets be under way, and as much again for the
    /// application to refill meanwhile. To a remote that is near it doesn't grow.
    pub(super) fn tx_limit(&self, congestion_window: usize) -> usize {
        if self.is_near() {
            return self.first_limit;
        }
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
            self.memory.memory.0.dropped.fetch_add(1, Ordering::Relaxed);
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
    /// faster and faster, as in slow start. That is what Linux and gVisor do. From a remote that is near it doesn't.
    ///
    /// `next` is where the application reads next, `received` what comes next, and `offered` where the window ends that
    /// the remote was told of.
    /// `measured` is the round trip, and when it was measured.
    pub(super) fn on_received(
        &mut self,
        now: Instant,
        (next, received, offered): (TcpSeqNumber, TcpSeqNumber, TcpSeqNumber),
        measured: Option<(Duration, Instant)>,
        mss: usize,
    ) {
        let arrival = self.arrival.get_or_insert(Arrival {
            round: (now, next),
            last_read: 0,
            window: (now, offered),
            window_time: None,
            speed: 0,
        });
        // What lies beyond was sent after the remote was told of more, and that took a round trip. The rest may have been
        // under way already.
        if received > arrival.window.1 {
            let window_took = now - arrival.window.0;
            let time = window_took.max(Duration::from_millis(1));
            arrival.window_time = Some(arrival.window_time.map_or(time, |last| last.min(time)));
            arrival.window = (now, offered);
            self.on_round_trip(now, window_took);
        }
        let near = self.is_near();
        let Some(arrival) = &mut self.arrival else {
            return;
        };
        if near {
            self.rx_limit = self.first_limit;
            // What is read meanwhile says nothing of the rounds to come, once it is far.
            arrival.round = (now, next);
            arrival.last_read = 0;
            return;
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

        // Not `next - arrival.round.1`, which panics when the distance is 2 GiB or more. A round that long is
        // wrong anyway, and its limit is no more than `rx_max` and the share of memory.
        let read = u64::from(next.0.wrapping_sub(arrival.round.1.0) as u32);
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
        let limit = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(self.rx_max);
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
    pub(super) fn on_end(
        &mut self,
        rx_buffer: &mut SocketBuffer<'_>,
        tx_buffer: &mut SocketBuffer<'_>,
    ) {
        self.rx.peak = 0;
        self.tx.peak = 0;
        tx_buffer.clear();
        self.rx.review(&self.memory, rx_buffer, rx_buffer.len());
        self.tx.review(&self.memory, tx_buffer, 0);
        self.release_ranges();
        self.release_resends();
    }

    /// Gives everything back, for another connection.
    pub(super) fn reset(
        &mut self,
        rx_buffer: &mut SocketBuffer<'_>,
        tx_buffer: &mut SocketBuffer<'_>,
    ) {
        self.rx.release(&self.memory, rx_buffer);
        self.tx.release(&self.memory, tx_buffer);
        self.release_ranges();
        self.release_resends();
        self.far_since = None;
        self.near_samples = 0;
        self.rx_limit = self.first_limit;
        self.arrival = None;
        self.used = false;
        self.read = None;
        self.review_at = None;
    }
}

impl Drop for Buffers {
    fn drop(&mut self) {
        let taken = self.rx.taken + self.tx.taken + self.ranges_taken + self.resends_taken;
        self.memory.give_back(taken);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A remote that was near for gigabytes and is far now is no reason to panic.
    #[test]
    fn much_data_from_a_near_remote_that_is_far_now() {
        let at = Instant::from_millis;
        let mut buffers = Buffers::new(65_536, 1 << 22, 1 << 22, BufferMemory::new(1 << 24));
        buffers.set_peer(IpAddress::v4(100, 64, 0, 1));
        let place = |octets: u32| TcpSeqNumber(octets as i32);
        let received = |b: &mut Buffers, ms, read: u32| {
            b.on_received(
                at(ms),
                (place(read), place(read) + 1000, place(read) + 65_536),
                None,
                1200,
            );
        };
        for _ in 0..NEAR_SAMPLES {
            buffers.on_round_trip(at(0), Duration::from_micros(500)); // near
        }
        received(&mut buffers, 1, 0);
        received(&mut buffers, 2, 70_000); // beyond the window: `window_time` is set
        buffers.on_round_trip(at(20_000), Duration::from_millis(20));
        buffers.on_round_trip(at(31_000), Duration::from_millis(20)); // far for 10 s
        received(&mut buffers, 31_001, 3 << 30); // 3 GiB read since the round began
        assert!(buffers.rx_limit() <= 1 << 22);
    }

    /// What was read while the remote was near isn't counted in the first round once it is far.
    #[test]
    fn what_was_read_while_near_does_not_raise_the_limit_later() {
        let at = Instant::from_millis;
        let mut buffers = Buffers::new(65_536, 1 << 22, 1 << 22, BufferMemory::new(1 << 24));
        buffers.set_peer(IpAddress::v4(100, 64, 0, 1));
        let place = |octets: u32| TcpSeqNumber(octets as i32);
        let received = |b: &mut Buffers, ms, read: u32, measured| {
            b.on_received(
                at(ms),
                (place(read), place(read) + 1000, place(read) + 65_536),
                measured,
                1200,
            );
        };
        for _ in 0..NEAR_SAMPLES {
            buffers.on_round_trip(at(0), Duration::from_micros(500)); // near
        }
        received(&mut buffers, 1, 0, None);
        received(&mut buffers, 2, 1 << 30, None); // 1 GiB read while near
        buffers.on_round_trip(at(20_000), Duration::from_millis(20));
        buffers.on_round_trip(at(31_000), Duration::from_millis(20)); // far for 10 s
        let measured = Some((Duration::from_millis(20), at(31_000)));
        received(&mut buffers, 31_001, (1 << 30) + 100_000, measured);
        // 100 kB in 31 s is slow: the limit stays where it began.
        assert_eq!(buffers.rx_limit(), 65_536);
    }

    /// One short round trip doesn't make a remote near for all its connections; a few in a row on one do.
    #[test]
    fn a_remote_is_near_after_a_few_short_round_trips_in_a_row() {
        let at = Instant::from_millis;
        let memory = BufferMemory::new(1 << 24);
        let peer = IpAddress::v4(100, 64, 0, 1);
        let mut one = Buffers::new(65_536, 1 << 22, 1 << 22, memory.clone());
        one.set_peer(peer);
        let mut other = Buffers::new(65_536, 1 << 22, 1 << 22, memory);
        other.set_peer(peer);
        let short = Duration::from_micros(500);
        one.on_round_trip(at(0), short);
        assert_eq!(other.tx_limit(1 << 20), 1 << 21, "one is no reason");
        // Another in between starts the count again.
        for _ in 1..NEAR_SAMPLES {
            one.on_round_trip(at(1), Duration::from_millis(2));
            one.on_round_trip(at(1), short);
        }
        assert_eq!(other.tx_limit(1 << 20), 1 << 21);
        for _ in 0..NEAR_SAMPLES {
            one.on_round_trip(at(2), short);
        }
        assert_eq!(other.tx_limit(1 << 20), 65_536);
    }
}
