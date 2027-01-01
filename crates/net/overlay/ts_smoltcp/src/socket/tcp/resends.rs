//! What was sent again while recovering from a loss, and what of it was lost once more.
//!
//! With a large window that can be thousands of segments, so an ACK looks only at those that it tells something new
//! about: each segment is found once when it arrives or is lost, however many there are.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{LOST_AFTER, ranges};
use crate::wire::TcpSeqNumber;

/// The memory that a segment takes at most, more or less, while it is noted: in a queue that may be half empty, and in
/// each of the others that it is in then.
pub(super) const SEGMENT_SIZE: usize = 128;

/// A segment that was sent again. Its place is relative to [`Resends::base`].
#[derive(Debug)]
struct Segment {
    start: usize,
    end: usize,
    /// The end of what had been sent by then.
    sent_to: TcpSeqNumber,
    arrived: bool,
}

#[derive(Debug)]
pub(super) struct Resends {
    base: TcpSeqNumber,
    /// In the order they were sent, from the first on of which nothing is known yet.
    segments: VecDeque<Segment>,
    /// How many there were before those. A segment's number is its place among all that were sent again.
    done: usize,
    /// The start and number of those that haven't arrived.
    awaited: BTreeSet<(usize, usize)>,
    /// The number and length of the last ones that have arrived, by number: no more than it takes to say that what was
    /// sent before them is lost.
    latest: VecDeque<(usize, usize)>,
    latest_len: usize,
    /// What was lost once more, as the start and end of each piece.
    lost: BTreeMap<usize, usize>,
    lost_len: usize,
    /// For how many there was memory so far.
    room: usize,
}

impl Resends {
    /// Nothing before `base` is sent again.
    pub fn new(base: TcpSeqNumber) -> Self {
        Self {
            base,
            segments: VecDeque::new(),
            done: 0,
            awaited: BTreeSet::new(),
            latest: VecDeque::new(),
            latest_len: 0,
            lost: BTreeMap::new(),
            lost_len: 0,
            room: ranges::LEAST,
        }
    }

    /// Notes that a segment is sent again. Without memory for one more, it isn't noted: if it is lost once more, the
    /// retransmission timer finds that.
    pub fn on_send(
        &mut self,
        start: TcpSeqNumber,
        end: TcpSeqNumber,
        sent_to: TcpSeqNumber,
        has_memory: bool,
    ) {
        let (start, end) = (self.place(start), self.place(end));
        self.remove_lost(start, end);
        if !has_memory {
            return;
        }
        self.room = self.room.max(self.count() + 1);
        self.awaited
            .insert((start, self.done + self.segments.len()));
        self.segments.push_back(Segment {
            start,
            end,
            sent_to,
            arrived: false,
        });
    }

    /// Learns what has arrived: all before `ack_number`, and all in `ranges`. Finds what was lost once more, which is
    /// what was sent again before [`LOST_AFTER`] segments that have arrived. For new data that is so if it had been
    /// sent up to `lost_before` at most. Returns whether there is any.
    pub fn on_ack(
        &mut self,
        ack_number: TcpSeqNumber,
        ranges: &[Option<(TcpSeqNumber, TcpSeqNumber)>],
        lost_before: Option<TcpSeqNumber>,
        mss: usize,
    ) -> bool {
        let enough = LOST_AFTER * mss;
        let acked = self.place(ack_number);
        self.on_arrival(0, acked, enough);
        for &(start, end) in ranges.iter().flatten() {
            self.on_arrival(self.place(start), self.place(end), enough);
        }

        // Enough has arrived of what was sent after those with a lower number. What is lost comes before what isn't, in
        // the order sent.
        let lost_to = match self.latest.front() {
            Some(&(number, _)) if self.latest_len >= enough => number,
            _ => 0,
        };
        let mut found = false;
        while let Some(segment) = self.segments.front() {
            let is_lost =
                self.done < lost_to || lost_before.is_some_and(|it| segment.sent_to <= it);
            if !segment.arrived && !is_lost {
                break;
            }
            if !segment.arrived {
                let (start, end) = (segment.start, segment.end);
                self.awaited.remove(&(start, self.done));
                // Not what the ACK has of it: nothing would take that away again.
                self.add_lost(start.max(acked), end);
                found = true;
            }
            self.segments.pop_front();
            self.done += 1;
        }
        found
    }

    /// How many segments and pieces are noted.
    pub fn count(&self) -> usize {
        self.segments.len() + self.latest.len() + self.lost.len()
    }

    /// The first piece that was lost once more.
    pub fn first_lost(&self) -> Option<(TcpSeqNumber, TcpSeqNumber)> {
        let (&start, &end) = self.lost.first_key_value()?;
        Some((self.base + start, self.base + end))
    }

    /// How much was lost once more, and isn't sent again yet.
    pub fn lost_len(&self) -> usize {
        self.lost_len
    }

    /// The remote chooses the numbers in its ACKs, so they can be before `base`.
    fn place(&self, number: TcpSeqNumber) -> usize {
        number.max(self.base) - self.base
    }

    fn on_arrival(&mut self, start: usize, end: usize, enough: usize) {
        if start >= end {
            return;
        }
        let mut from = (start, 0);
        while let Some(&(start, number)) = self.awaited.range(from..(end, 0)).next() {
            from = (start, number + 1);
            let segment = &mut self.segments[number - self.done];
            if segment.end > end {
                continue;
            }
            segment.arrived = true;
            let len = segment.end - segment.start;
            self.awaited.remove(&(start, number));

            let at = self.latest.partition_point(|&(it, _)| it < number);
            self.latest.insert(at, (number, len));
            self.latest_len += len;
            while let Some(&(_, len)) = self.latest.front()
                && self.latest_len - len >= enough
            {
                self.latest.pop_front();
                self.latest_len -= len;
            }
        }
        self.remove_lost(start, end);
    }

    /// Adds what of it isn't there yet.
    fn add_lost(&mut self, mut start: usize, end: usize) {
        while start < end {
            if let Some((_, &known_to)) = self.lost.range(..=start).next_back()
                && known_to > start
            {
                start = known_to;
                continue;
            }
            let next = self.lost.range(start..end).next();
            let to = next.map_or(end, |(&next, _)| next);
            self.lost.insert(start, to);
            self.lost_len += to - start;
            start = to;
        }
    }

    fn remove_lost(&mut self, start: usize, end: usize) {
        while let Some((&from, &to)) = self.lost.range(..end).next_back()
            && to > start
        {
            // The remote could have it cut to pieces of one octet. Without memory for them, it goes again as a whole.
            if from < start && end < to && self.count() >= self.room {
                break;
            }
            self.lost.remove(&from);
            self.lost_len -= to - from;
            // What sticks out on either side stays.
            for (from, to) in [(from, start), (end, to)] {
                if from < to {
                    self.lost.insert(from, to);
                    self.lost_len += to - from;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, ops::Range, time::Instant, vec::Vec};

    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    const MSS: usize = 10;
    /// Close to where the numbers wrap.
    const BASE: TcpSeqNumber = TcpSeqNumber(i32::MAX - 500);

    /// The same by the rules' own words, looking at all segments each time.
    #[derive(Default)]
    struct Simple {
        /// Each with how much had been sent, and whether it has arrived.
        sent: Vec<(Range<usize>, usize, bool)>,
        lost: BTreeSet<usize>,
    }

    impl Simple {
        fn on_ack(&mut self, arrived: &[Range<usize>], lost_before: usize) {
            for range in arrived {
                self.lost.retain(|it| !range.contains(it));
                for (segment, _, has_arrived) in &mut self.sent {
                    *has_arrived |= range.start <= segment.start && segment.end <= range.end;
                }
            }
            let mut arrived_later = 0;
            let mut still = vec![];
            for (segment, sent_to, has_arrived) in self.sent.drain(..).rev() {
                if has_arrived {
                    arrived_later += segment.len();
                } else if arrived_later >= LOST_AFTER * MSS || sent_to <= lost_before {
                    // Not what the ACK has of it.
                    let acked = arrived.first().map_or(0, |range| range.end);
                    self.lost.extend(segment.start.max(acked)..segment.end);
                    continue;
                }
                still.push((segment, sent_to, has_arrived));
            }
            still.reverse();
            self.sent = still;
        }
    }

    /// It finds the same as looking at everything does, whatever arrives, and in whatever order.
    #[test]
    fn it_finds_what_a_look_at_everything_finds() {
        let mut found = 0;
        for seed in 0..300 {
            let mut rng = StdRng::seed_from_u64(seed);
            let (mut fast, mut simple) = (Resends::new(BASE), Simple::default());
            let (mut next, mut sent_to, mut ack, mut lost_before) = (0, 1000, 0, 0);
            for _ in 0..400 {
                for _ in 0..rng.random_range(0..4) {
                    // What was lost once more goes first, as in the socket.
                    let first = fast
                        .first_lost()
                        .map(|(start, end)| (start - BASE)..(end - BASE));
                    let segment = match first {
                        Some(lost) => lost.start..lost.end.min(lost.start + MSS),
                        None => next..next + rng.random_range(1..=MSS),
                    };
                    next = next.max(segment.end);
                    sent_to = sent_to.max(next) + rng.random_range(0..20);
                    fast.on_send(BASE + segment.start, BASE + segment.end, BASE + sent_to, true);
                    simple.lost.retain(|it| !segment.contains(it));
                    simple.sent.push((segment, sent_to, false));
                }
                if rng.random_bool(0.2) {
                    ack = rng.random_range(ack..=next);
                }
                if rng.random_bool(0.1) {
                    lost_before = rng.random_range(lost_before..=sent_to);
                }
                let ranges: [Range<usize>; 3] = core::array::from_fn(|_| {
                    let start = rng.random_range(ack..=next);
                    start..start + rng.random_range(0..40)
                });
                let lost = simple.lost.clone();
                simple.on_ack(&[&[0..ack][..], &ranges].concat(), lost_before);
                let ranges = ranges.map(|it| Some((BASE + it.start, BASE + it.end)));
                let any = fast.on_ack(BASE + ack, &ranges, Some(BASE + lost_before), MSS);
                assert_eq!(any, !simple.lost.is_subset(&lost), "seed {seed}");
                let pieces = fast.lost.iter().flat_map(|(&start, &end)| start..end);
                assert_eq!(pieces.collect::<BTreeSet<_>>(), simple.lost, "seed {seed}");
                assert_eq!(fast.lost_len(), simple.lost.len(), "seed {seed}");
                found += usize::from(any);
            }
        }
        assert!(found > 1000, "{found} losses");
    }

    /// A remote can put any numbers in its ranges.
    #[test]
    fn ranges_that_make_no_sense_do_nothing() {
        let mut resends = Resends::new(BASE);
        resends.on_send(BASE + 10, BASE + 20, BASE + 100, true);
        let ranges = [
            (BASE - 50, BASE - 10),
            (BASE + 40, BASE + 5),
            (BASE - 5, BASE + 15),
        ];
        assert!(!resends.on_ack(BASE - 1, &ranges.map(Some), None, MSS));
        assert_eq!(resends.awaited.len(), 1);
    }

    /// What the ACK has of a segment that was lost once more isn't noted as lost: it would never go.
    #[test]
    fn what_is_acked_of_a_segment_lost_again_is_not_lost() {
        let mut resends = Resends::new(BASE);
        for i in 0..4 {
            resends.on_send(BASE + i * MSS, BASE + (i + 1) * MSS, BASE + 4 * MSS, true);
        }
        // The three later ones arrived, and 4 octets of the first.
        assert!(resends.on_ack(BASE + 4, &[Some((BASE + MSS, BASE + 4 * MSS))], None, MSS));
        assert_eq!(resends.first_lost(), Some((BASE + 4, BASE + MSS)));
        assert_eq!(resends.lost_len(), MSS - 4);
        resends.on_send(BASE + 4, BASE + MSS, BASE + 4 * MSS, true);
        assert_eq!((resends.first_lost(), resends.lost_len()), (None, 0));
    }

    /// A remote that reports single octets of what was lost once more doesn't get a piece noted for each.
    #[test]
    fn a_lost_segment_is_not_cut_to_ever_more_pieces() {
        const LEN: usize = 1000;
        let mut resends = Resends::new(BASE);
        resends.on_send(BASE, BASE + LEN, BASE + LEN, true);
        assert!(resends.on_ack(BASE, &[], Some(BASE + LEN), LEN));
        for i in (1..LEN).step_by(2) {
            resends.on_ack(BASE, &[Some((BASE + i, BASE + i + 1))], None, LEN);
        }
        assert_eq!(resends.count(), ranges::LEAST);
        // What is left goes again.
        assert!(resends.lost_len() >= LEN / 2);
        resends.on_ack(BASE + LEN, &[], None, LEN);
        assert_eq!((resends.count(), resends.lost_len()), (0, 0));
    }

    /// An ACK takes no longer with many segments under way: a look at each of them for each ACK would take minutes.
    #[test]
    fn many_segments_dont_make_an_ack_slower() {
        const SEGMENTS: usize = 100_000;
        let mut resends = Resends::new(BASE);
        let start = Instant::now();
        for i in 0..SEGMENTS {
            resends.on_send(BASE + i * MSS, BASE + (i + 1) * MSS, BASE + SEGMENTS * MSS, true);
        }
        // Every other one is lost once more, and sent again.
        for i in (1..SEGMENTS).step_by(2) {
            let range = (BASE + i * MSS, BASE + (i + 1) * MSS);
            resends.on_ack(BASE, &[Some(range)], None, MSS);
        }
        assert!(resends.lost_len() > (SEGMENTS / 2 - 10) * MSS);
        while let Some((start, end)) = resends.first_lost() {
            resends.on_send(start, end, BASE + SEGMENTS * MSS, true);
        }
        for i in 0..SEGMENTS {
            resends.on_ack(BASE + (i + 1) * MSS, &[], None, MSS);
        }
        assert!(resends.segments.is_empty());
        let took = start.elapsed();
        assert!(took.as_secs() < 5, "{took:?}");
    }
}
