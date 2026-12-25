//! Ends slow start before it overflows a queue, by which up to a whole window would be lost.
//!
//! It takes both signs that HyStart (RFC 9406 and its predecessor) knows. While the window is far smaller than the path,
//! each round trip has a short burst of ACKs and then a pause. Once they come without a pause for half a round trip, the
//! next doubling would fill the path, so the window grows slower. When the round trip gets longer as well, the path is
//! full, and slow start is over. A round trip that only varies doesn't end it.

use core::ops::ControlFlow;

use crate::time::{Duration, Instant};

/// How many round trips are measured in a round, all at its beginning.
const SAMPLES: usize = 8;

/// The round trip is longer if it is by an eighth, and by no less than this.
const MIN_LONGER: Duration = Duration::from_millis(4);

/// ACKs come without a pause if none is longer than this part of a round trip.
const PAUSE_DIVISOR: u32 = 8;

/// How much slower the window grows once the path is half full.
const CAREFUL_DIVISOR: usize = 4;

/// What had been sent after a segment, and when it was sent.
type Timed = [Option<(usize, Instant)>; SAMPLES];

#[derive(Debug, Default)]
pub(super) struct HyStart {
    /// How many octets were sent and acknowledged.
    sent: usize,
    acked: usize,
    /// A round ends when so much is acknowledged.
    round_end: usize,
    /// The first segments sent in this round, which are acknowledged in the next.
    timed: Timed,
    started: usize,
    /// Those of the last round, and how many of them are acknowledged.
    measuring: Timed,
    measured: usize,
    /// The shortest round trip in this round and of all.
    shortest: Option<Duration>,
    shortest_ever: Option<Duration>,
    /// Since when ACKs come without a pause, and when the last one came.
    acks: Option<(Instant, Instant)>,
}

impl HyStart {
    pub(super) fn on_send(&mut self, now: Instant, len: usize) {
        self.sent += len;
        if len > 0 && self.started < SAMPLES {
            self.timed[self.started] = Some((self.sent, now));
            self.started += 1;
        }
    }

    /// Returns by how much slow start may let the window grow for `len` octets that were acknowledged, or that it's over.
    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        len: usize,
        in_flight: usize,
    ) -> ControlFlow<(), usize> {
        self.acked += len;
        if in_flight == 0 {
            // A SYN counts when it's sent, but not when it's acknowledged.
            self.acked = self.sent;
        }
        while let Some(&Some((end, sent_at))) = self.measuring.get(self.measured)
            && end <= self.acked
        {
            self.measured += 1;
            let round_trip = now - sent_at;
            let shorter = |other: Option<Duration>| {
                Some(other.map_or(round_trip, |other| other.min(round_trip)))
            };
            self.shortest = shorter(self.shortest);
            self.shortest_ever = shorter(self.shortest_ever);
        }
        let (shortest, enough) = (self.shortest, self.measured == SAMPLES);
        if self.acked >= self.round_end {
            self.round_end = self.sent;
            self.measuring = core::mem::take(&mut self.timed);
            self.started = 0;
            self.measured = 0;
            self.shortest = None;
        }

        let Some(round_trip) = self.shortest_ever else {
            return ControlFlow::Continue(len);
        };
        let since = match self.acks {
            Some((since, last)) if now - last <= round_trip / PAUSE_DIVISOR => since,
            _ => now,
        };
        self.acks = Some((since, now));
        if now - since < round_trip / 2 {
            return ControlFlow::Continue(len);
        }
        let long = round_trip + (round_trip / 8).max(MIN_LONGER);
        if enough && shortest.is_some_and(|it| it >= long) {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(len / CAREFUL_DIVISOR)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const LEN: usize = 1000;

    /// Sends `count` segments at once in each of some rounds. Their ACKs come `gap` µs apart, the first after what
    /// `round_trip` says for the round, in ms. Returns what the last ACK of each round led to.
    fn rounds(
        count: usize,
        gap: i64,
        round_trip: fn(i64) -> i64,
    ) -> alloc::vec::Vec<ControlFlow<(), usize>> {
        let mut hystart = HyStart::default();
        let mut start = 0;
        (0..6)
            .map(|round| {
                for _ in 0..count {
                    hystart.on_send(Instant::from_micros(start), LEN);
                }
                start += round_trip(round) * 1000;
                let mut last = ControlFlow::Continue(0);
                for i in 0..count {
                    let now = Instant::from_micros(start + i as i64 * gap);
                    last = hystart.on_ack(now, LEN, (count - 1 - i) * LEN);
                }
                last
            })
            .collect()
    }

    #[test]
    fn a_short_burst_lets_the_window_grow() {
        assert_eq!(rounds(20, 500, |_| 40), [ControlFlow::Continue(LEN); 6]);
    }

    #[test]
    fn a_round_trip_that_varies_does_not_end_slow_start() {
        let varies = |round| 40 + 20 * (round % 2);
        assert_eq!(rounds(20, 500, varies), [ControlFlow::Continue(LEN); 6]);
    }

    #[test]
    fn acks_without_a_pause_slow_it_down() {
        let careful = ControlFlow::Continue(LEN / CAREFUL_DIVISOR);
        assert_eq!(rounds(60, 500, |_| 40), [careful; 6]);
    }

    #[test]
    fn a_longer_round_trip_on_top_ends_it() {
        let ends = rounds(60, 500, |round| if round < 3 { 40 } else { 50 });
        assert!(ends[..3].iter().all(|it| it.is_continue()));
        assert_eq!(ends[3], ControlFlow::Break(()));
    }
}
