//! Signs, for the path discoverer, that the direct path to a peer may have stopped taking full packets
//! (brianmacy/tailscale-rs#69). It asks the path about its size once a minute, so it learns of a path that turns
//! small under open connections only from these: large packets went out to the peer and nothing came back since, or
//! large packets keep going out while nothing has proven for a while that they arrive. What the peer's packets carry
//! is never looked at, only their lengths.
//!
//! The batch's own time is used, with no clock read. The sending side writes at most every [`MARK_EVERY`] per peer,
//! and the receiving side only while a mark is set, so that the tasks don't share a written cache line per batch.

use std::{
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// How often, at most, the sending side notes that large packets go out to a peer.
const MARK_EVERY: Duration = Duration::from_millis(100);

/// What the dataplane notes for one peer. Times are milliseconds since `epoch`, plus one, so that 0 means none.
#[derive(Debug)]
pub struct SizeWatch {
    epoch: Instant,
    /// When a large packet first went out after the last packet that came in from the peer.
    unanswered: AtomicU64,
    /// When the sending side last noted large packets going out.
    large: AtomicU64,
    /// How many [`HeldSizeWatch`]es there are of it.
    holders: AtomicUsize,
}

/// A path discoverer's hold on a peer's watch: while there is one, the watch stays in the routes, though the peer has
/// no route. Dropped, as when the discoverer stops, with a word or without, it lets go. The routes and the copies
/// of them published to the sending tasks hold the watch too, but they don't count.
#[derive(Debug)]
pub struct HeldSizeWatch(Arc<SizeWatch>);

impl Deref for HeldSizeWatch {
    type Target = SizeWatch;

    fn deref(&self) -> &SizeWatch {
        &self.0
    }
}

impl Drop for HeldSizeWatch {
    fn drop(&mut self) {
        self.0.holders.fetch_sub(1, Relaxed);
    }
}

/// A watch is its own: two are the same only if they are one, so that a new one republishes the routes.
impl PartialEq for SizeWatch {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl SizeWatch {
    /// A watch with no marks, whose times count from `now`.
    pub fn new(now: Instant) -> Self {
        SizeWatch {
            epoch: now,
            unanswered: AtomicU64::new(0),
            large: AtomicU64::new(0),
            holders: AtomicUsize::new(0),
        }
    }

    /// A hold on this watch, for a path discoverer.
    pub fn hold(self: &Arc<Self>) -> HeldSizeWatch {
        self.holders.fetch_add(1, Relaxed);
        HeldSizeWatch(self.clone())
    }

    /// Whether a path discoverer holds it.
    pub fn is_held(&self) -> bool {
        self.holders.load(Relaxed) > 0
    }

    fn at(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX - 1)
            + 1
    }

    fn since(&self, mark: u64, now: Instant) -> Option<Duration> {
        (mark != 0).then(|| Duration::from_millis(self.at(now).saturating_sub(mark)))
    }

    /// Notes that packets larger than a small path takes went out to the peer at `now`, the batch's time.
    pub fn large_out(&self, now: Instant) {
        let at = self.at(now);
        let large = self.large.load(Relaxed);
        if large != 0 && at.saturating_sub(large) < MARK_EVERY.as_millis() as u64 {
            return;
        }
        self.large.store(at, Relaxed);
        if self.unanswered.load(Relaxed) == 0 {
            self.unanswered.store(at, Relaxed);
        }
    }

    /// Notes that something came in from the peer.
    pub fn came_in(&self) {
        if self.unanswered.load(Relaxed) != 0 {
            self.unanswered.store(0, Relaxed);
        }
    }

    /// How long ago large packets went out to the peer with nothing coming back since, if they did.
    pub fn unanswered_for(&self, now: Instant) -> Option<Duration> {
        self.since(self.unanswered.load(Relaxed), now)
    }

    /// How long ago large packets were last noted going out to the peer, if ever.
    pub fn large_ago(&self, now: Instant) -> Option<Duration> {
        self.since(self.large.load(Relaxed), now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_what_goes_out_unanswered_and_what_comes_in_clears_it() {
        let start = Instant::now();
        let watch = SizeWatch::new(start);
        assert_eq!(watch.unanswered_for(start), None);
        assert_eq!(watch.large_ago(start), None);

        let sent = start + Duration::from_secs(1);
        watch.large_out(sent);
        let later = sent + Duration::from_millis(1500);
        assert_eq!(
            watch.unanswered_for(later),
            Some(Duration::from_millis(1500))
        );
        // A later batch doesn't move the mark: it says since when nothing came back.
        watch.large_out(sent + Duration::from_millis(500));
        assert_eq!(
            watch.unanswered_for(later),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(watch.large_ago(later), Some(Duration::from_millis(1000)));

        watch.came_in();
        assert_eq!(watch.unanswered_for(later), None);
        assert_eq!(watch.large_ago(later), Some(Duration::from_millis(1000)));
    }

    #[test]
    fn notes_at_most_every_tenth_of_a_second() {
        let start = Instant::now();
        let watch = SizeWatch::new(start);
        watch.large_out(start);
        watch.came_in();
        watch.large_out(start + Duration::from_millis(50));
        assert_eq!(
            watch.unanswered_for(start + Duration::from_millis(60)),
            None
        );
        watch.large_out(start + Duration::from_millis(100));
        assert!(
            watch
                .unanswered_for(start + Duration::from_millis(100))
                .is_some()
        );
    }
}
