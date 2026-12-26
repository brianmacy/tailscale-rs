//! Spreads what is sent over the round trip.
//!
//! One ACK can open much of the window: when a recovery ends, when the application has more to send after a pause, or
//! when the ACKs before it were lost. All of that at once would overflow a router with a short queue. So a small burst
//! goes at once, and the rest twice as fast as the window goes in a round trip. While each ACK is for a few segments,
//! nothing waits: twice as much may go at once, as in slow start.

use crate::time::{Duration, Instant};

/// How many segments may always go at once: as many as when a connection begins (RFC 6928).
const MIN_BURST: usize = 10;

/// How much may go at once at most, unless [`MIN_BURST`] is more. In between it is what goes in 1 ms, below which timers
/// aren't exact.
const MAX_BURST: usize = 64 * 1024;

/// How fast data may go.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pace {
    /// In octets per second.
    rate: u64,
    burst: u64,
}

impl Pace {
    /// None if there is no limit: without congestion control, or if the whole window is no more than a burst.
    pub(super) fn new(window: usize, round_trip: Duration, mss: usize) -> Option<Self> {
        if window == usize::MAX || window <= MIN_BURST * mss {
            return None;
        }
        let rate = 2 * window as u64 * 1_000_000 / round_trip.total_micros().max(1);
        let burst = (rate / 1000).min(MAX_BURST as u64);
        Some(Self {
            rate: rate.max(1),
            burst: burst.max((MIN_BURST * mss) as u64),
        })
    }
}

/// How much may go now.
#[derive(Debug, Default)]
pub(super) struct Pacer {
    /// What was left when something was last sent, and when that was. The last segment may be more than was left.
    last: Option<(i64, Instant)>,
}

impl Pacer {
    fn left(&self, now: Instant, pace: Pace) -> i64 {
        let burst = pace.burst as i64;
        let Some((left, at)) = self.last else {
            return burst;
        };
        let more = pace.rate.saturating_mul((now - at).total_micros()) / 1_000_000;
        left.saturating_add(more as i64).min(burst)
    }

    /// Until when nothing may go, if that is so. By then half a burst may.
    pub(super) fn waits_until(&self, now: Instant, pace: Pace) -> Option<Instant> {
        let left = self.left(now, pace);
        if left > 0 {
            return None;
        }
        let lacks = (pace.burst / 2) as i64 - left;
        let micros = (lacks as u64 * 1_000_000).div_ceil(pace.rate);
        Some(now + Duration::from_micros(micros.max(1)))
    }

    /// Lets twice as much go as was `delivered`, but no more than a burst.
    pub(super) fn on_ack(&mut self, now: Instant, delivered: usize, pace: Pace) {
        let left = self.left(now, pace).saturating_add(2 * delivered as i64);
        self.last = Some((left.min(pace.burst as i64), now));
    }

    pub(super) fn on_send(&mut self, now: Instant, len: usize, pace: Pace) {
        self.last = Some((self.left(now, pace) - len as i64, now));
    }
}

#[cfg(test)]
mod test {
    use super::*;

    /// On a very slow path too, half a burst may go when it says so.
    #[test]
    fn it_goes_on_when_it_says() {
        for round_trip in [1, 100, 60_000] {
            let pace = Pace::new(20_000, Duration::from_millis(round_trip), 1000).unwrap();
            let mut pacer = Pacer::default();
            let now = Instant::from_millis(5);
            pacer.on_send(now, pace.burst as usize + 999, pace);
            let at = pacer.waits_until(now, pace).expect("the burst is gone");
            assert!(at - now <= Duration::from_millis(round_trip), "{}", at - now);
            assert!(pacer.waits_until(at, pace).is_none());
            assert!(pacer.left(at, pace) >= pace.burst as i64 / 2);
        }
    }

    #[test]
    fn a_small_window_is_not_paced() {
        assert!(Pace::new(10_000, Duration::from_millis(100), 1000).is_none());
    }
}
