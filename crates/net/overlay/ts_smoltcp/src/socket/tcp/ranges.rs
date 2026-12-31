//! What has arrived of a stream beyond the first gap, on either side: what a socket received out of order, and what the
//! remote says it did.
//!
//! With a large window that can be thousands of ranges, so nothing here looks at all of them for one packet. As long as
//! nothing is missing, there are none, and they take no memory.

use alloc::collections::BTreeMap;

use super::LOST_AFTER;

/// How many ranges there may be at least, however small the buffer is.
pub(super) const LEAST: usize = 32;

/// The memory that a range takes at most, more or less: two numbers in a tree whose nodes are at least half full.
pub(super) const RANGE_SIZE: usize = 48;

/// There are as many ranges as allowed, and one more would be needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TooManyRanges;

/// Ranges of octets that don't touch each other. Offsets count from the first octet that isn't dealt with yet, which
/// [`Self::advance`] moves on.
#[derive(Debug, Default)]
pub(super) struct Ranges {
    /// The place of offset 0. Places stay the same while the stream moves on.
    base: u64,
    /// The end of each range, by its start.
    ends: BTreeMap<u64, u64>,
    /// How many octets are in them.
    len: u64,
    /// A place, and how many octets are in ranges before it.
    mark: u64,
    len_before_mark: u64,
}

impl Ranges {
    /// How many there may be for a buffer: enough if every other segment is missing.
    pub fn limit(buffer: usize, mss: usize) -> usize {
        (buffer / (2 * mss)).max(LEAST)
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// How many ranges there are.
    pub fn count(&self) -> usize {
        self.ends.len()
    }

    /// How many octets are in them.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn clear(&mut self) {
        self.ends.clear();
        self.len = 0;
        self.len_before_mark = 0;
    }

    /// The end of the last one, or 0 if there is none.
    pub fn end(&self) -> usize {
        self.last_first()
            .next()
            .map_or(0, |(_, end)| self.offset(end))
    }

    /// Adds a range. Returns an error, and changes nothing, if that takes one more than `limit`. One at offset 0 never
    /// does if [`Self::take_front`] follows each time.
    pub fn add(&mut self, offset: usize, len: usize, limit: usize) -> Result<(), TooManyRanges> {
        if len == 0 {
            return Ok(());
        }
        let (mut start, mut end) = (self.base + offset as u64, self.base + (offset + len) as u64);
        // Those that it touches become one with it.
        let first = self.ends.range(..=start).next_back();
        let first = first.filter(|(_, last)| **last >= start);
        let from = first.map_or(start, |(first, _)| *first);
        if self.ends.range(from..=end).next().is_none() {
            if offset > 0 && self.count() >= limit {
                return Err(TooManyRanges);
            }
        } else {
            while let Some((&next, &next_end)) = self.ends.range(from..=end).next() {
                self.remove(next, next_end);
                (start, end) = (start.min(next), end.max(next_end));
            }
        }
        self.insert(start, end);
        Ok(())
    }

    /// Adds a range as [`Self::add`] does, and then takes the one at offset 0 as [`Self::take_front`] does.
    pub fn add_then_take_front(
        &mut self,
        offset: usize,
        len: usize,
        limit: usize,
    ) -> Result<usize, TooManyRanges> {
        // In order, and before all ranges: nothing has to be kept.
        let end = self.base + len as u64;
        if offset == 0 && self.ends.keys().next().is_none_or(|first| *first > end) {
            self.advance(len);
            return Ok(len);
        }
        self.add(offset, len, limit)?;
        Ok(self.take_front())
    }

    /// Removes the range at offset 0, if there is one, and moves on by its length, which it returns.
    pub fn take_front(&mut self) -> usize {
        let len = self.front();
        self.advance(len);
        len
    }

    /// The length of the range at offset 0.
    pub fn front(&self) -> usize {
        self.ends.get(&self.base).map_or(0, |end| self.offset(*end))
    }

    /// Moves on by `len` octets, gaps included.
    pub fn advance(&mut self, len: usize) {
        let base = self.base + len as u64;
        while let Some((&start, &end)) = self.ends.first_key_value()
            && start < base
        {
            self.remove(start, end);
            if end > base {
                self.insert(base, end);
            }
        }
        self.base = base;
        self.mark = self.mark.max(base);
    }

    /// The range that `offset` is in or at the end of, or else the first, and those before it. The ones before the first
    /// are the last.
    pub fn from(&self, offset: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
        let place = self.base + offset as u64;
        let found = self.ends.range(..=place).next_back();
        let first = found
            .filter(|(_, end)| **end >= place)
            .or_else(|| self.ends.first_key_value())
            .map_or(place, |(start, _)| *start);
        let before = self.ends.range(..=first).rev();
        let after = self.ends.range(first + 1..).rev();
        before
            .chain(after)
            .map(|(start, end)| (self.offset(*start), self.offset(*end)))
    }

    /// How many octets are in ranges from `offset` on. It looks at each of those.
    pub fn len_after(&self, offset: usize) -> usize {
        let place = self.base + offset as u64;
        self.last_first()
            .take_while(|(_, end)| *end > place)
            .map(|(start, end)| (end - start.max(place)) as usize)
            .sum()
    }

    /// The place from which on `len` octets are in ranges, more than 0, or else that from which on there are
    /// [`LOST_AFTER`] ranges, whichever is later, and the start of the range that it is in. It looks at no more ranges
    /// than those, so many tiny ones cost no more.
    pub fn before_last(&self, len: usize) -> Option<(usize, usize)> {
        let mut rest = len as u64;
        for (nth, (start, end)) in (1..).zip(self.last_first()) {
            if rest <= end - start {
                return Some((self.offset(end - rest), self.offset(start)));
            }
            if nth == LOST_AFTER {
                return Some((self.offset(start), self.offset(start)));
            }
            rest -= end - start;
        }
        None
    }

    /// The first gap from `offset` on, with its end if a range follows.
    pub fn gap_from(&self, offset: usize) -> (usize, Option<usize>) {
        let place = self.base + offset as u64;
        let within = self.ends.range(..=place).next_back();
        let start = within.map_or(place, |(_, end)| (*end).max(place));
        let next = self.ends.range(start..).next();
        (self.offset(start), next.map(|(next, _)| self.offset(*next)))
    }

    /// Sets the mark for [`Self::len_from_mark`]. It looks at the ranges between the last one and this.
    pub fn set_mark(&mut self, offset: usize) {
        let mark = self.base + offset as u64;
        let (from, to) = (self.mark.min(mark), self.mark.max(mark));
        let between = self
            .ends
            .range(..to)
            .rev()
            .take_while(|(_, end)| **end > from)
            .map(|(start, end)| to.min(*end) - from.max(*start))
            .sum::<u64>();
        if mark >= self.mark {
            self.len_before_mark += between;
        } else {
            self.len_before_mark -= between;
        }
        self.mark = mark;
    }

    /// How many octets are in ranges from the mark on.
    pub fn len_from_mark(&self) -> usize {
        (self.len - self.len_before_mark) as usize
    }

    fn last_first(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ends.iter().rev().map(|(start, end)| (*start, *end))
    }

    fn offset(&self, place: u64) -> usize {
        (place - self.base) as usize
    }

    fn insert(&mut self, start: u64, end: u64) {
        self.ends.insert(start, end);
        self.len += end - start;
        self.len_before_mark += self.before_mark(start, end);
    }

    fn remove(&mut self, start: u64, end: u64) {
        self.ends.remove(&start);
        self.len -= end - start;
        self.len_before_mark -= self.before_mark(start, end);
    }

    fn before_mark(&self, start: u64, end: u64) -> u64 {
        end.min(self.mark).saturating_sub(start)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
        collections::BTreeSet,
        time::Instant,
        vec::Vec,
    };

    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    std::thread_local! {
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    }

    /// The system's allocator, which counts what each thread asks it for.
    struct Counting;

    // SAFETY: it only passes on what it's asked for.
    #[expect(unsafe_code, reason = "an allocator can't be written without")]
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCATIONS.set(ALLOCATIONS.get() + 1);
            // SAFETY: the caller keeps to what `alloc` needs.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` is from the call above, with this layout.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// What arrives in order, as nearly all does, takes no memory, also while something later is there.
    #[test]
    fn what_is_in_order_allocates_nothing() {
        let mut ranges = Ranges::default();
        let arrive = |ranges: &mut Ranges| {
            let before = ALLOCATIONS.get();
            for _ in 0..100 {
                assert_eq!(ranges.add_then_take_front(0, 10, 0), Ok(10));
            }
            ALLOCATIONS.get() - before
        };
        assert_eq!(arrive(&mut ranges), 0);
        ranges.add(5000, 10, LEAST).unwrap();
        assert_eq!(arrive(&mut ranges), 0);
        assert_eq!(ranges.from(0).collect::<Vec<_>>(), [(4000, 4010)]);
    }

    /// The ranges of a set of octets.
    fn ranges(octets: &BTreeSet<usize>) -> Vec<(usize, usize)> {
        let mut ranges: Vec<(usize, usize)> = vec![];
        for &octet in octets {
            match ranges.last_mut() {
                Some((_, end)) if *end == octet => *end += 1,
                _ => ranges.push((octet, octet + 1)),
            }
        }
        ranges
    }

    /// It says the same as a set of all octets does, whatever is added in whatever order.
    #[test]
    fn it_says_what_a_look_at_everything_says() {
        const LIMIT: usize = 8;
        let mut refused = 0;
        for seed in 0..200 {
            let mut rng = StdRng::seed_from_u64(seed);
            let (mut fast, mut simple) = (Ranges::default(), BTreeSet::new());
            let mut mark = 0_usize;
            for _ in 0..200 {
                let near = if rng.random() { 150 } else { 3 };
                let (offset, len) = (rng.random_range(0..near), rng.random_range(0..12));
                let with = &simple | &(offset..offset + len).collect();
                let is_more = ranges(&with).len() > ranges(&simple).len();
                if is_more && offset > 0 && ranges(&simple).len() >= LIMIT {
                    assert_eq!(fast.add(offset, len, LIMIT), Err(TooManyRanges));
                    refused += 1;
                } else {
                    let taken = if rng.random() {
                        let front = (0..).take_while(|it| with.contains(it)).count();
                        let taken = fast.add_then_take_front(offset, len, LIMIT);
                        assert_eq!(taken, Ok(front), "seed {seed}");
                        front
                    } else {
                        assert_eq!(fast.add(offset, len, LIMIT), Ok(()));
                        0
                    };
                    simple = with.iter().filter_map(|it| it.checked_sub(taken)).collect();
                    mark = mark.saturating_sub(taken);
                }
                let moved = match rng.random_range(0..10) {
                    0 => {
                        let len = rng.random_range(0..40);
                        fast.advance(len);
                        len
                    }
                    1..5 => {
                        let front = (0..).take_while(|it| simple.contains(it)).count();
                        assert_eq!(fast.front(), front);
                        assert_eq!(fast.take_front(), front);
                        front
                    }
                    5 => {
                        mark = rng.random_range(0..170);
                        fast.set_mark(mark);
                        0
                    }
                    _ => 0,
                };
                simple = simple.iter().filter_map(|it| it.checked_sub(moved)).collect();
                mark = mark.saturating_sub(moved);

                let all = ranges(&simple);
                let mut found: Vec<_> = fast.from(0).collect();
                found.sort();
                assert_eq!(found, all, "seed {seed}");
                assert_eq!((fast.count(), fast.len()), (all.len(), simple.len()));
                assert_eq!(fast.is_empty(), all.is_empty());
                assert_eq!(fast.end(), all.last().map_or(0, |it| it.1));
                assert_eq!(fast.len_from_mark(), simple.range(mark..).count());

                let at = rng.random_range(0..170);
                assert_eq!(fast.len_after(at), simple.range(at..).count());
                let gap = (at..).find(|it| !simple.contains(it)).unwrap();
                assert_eq!(
                    fast.gap_from(at),
                    (gap, simple.range(gap..).next().copied())
                );
                let place = simple.iter().rev().nth(at / 4).copied();
                // That many ranges are enough, however small they are.
                let third = all.iter().rev().nth(LOST_AFTER - 1).map(|it| it.0);
                let place = place.max(third);
                let start = |place| all.iter().rev().find(|it| it.0 <= place).unwrap().0;
                assert_eq!(
                    fast.before_last(at / 4 + 1),
                    place.map(|place| (place, start(place)))
                );
                let first = all.iter().position(|it| it.0 <= at && at <= it.1);
                let around = (0..all.len())
                    .map(|i| all[(first.unwrap_or(0) + all.len() - i) % all.len()])
                    .collect::<Vec<_>>();
                assert_eq!(fast.from(at).collect::<Vec<_>>(), around);
            }
        }
        assert!(refused > 100, "{refused}");
    }

    /// What is lost is found from the last ranges, not from all of them, also if each has one octet (#74).
    #[test]
    fn many_small_ranges_need_no_look_at_each() {
        const RANGES: usize = 3912;
        let mut ranges = Ranges::default();
        for i in 0..RANGES {
            ranges.add(2 * i + 1, 1, RANGES).unwrap();
        }
        let start = 2 * (RANGES - LOST_AFTER) + 1;
        assert_eq!(ranges.before_last(1608), Some((start, start)));
        assert_eq!(ranges.len_after(start), LOST_AFTER);
    }

    #[test]
    fn the_limit_is_for_every_other_segment() {
        assert_eq!(Ranges::limit(4 << 20, 1240), 1691);
        assert_eq!(Ranges::limit(65535, 1460), LEAST);
    }

    /// A packet takes no longer with many ranges: a look at each of them for each packet would take minutes.
    #[test]
    fn many_ranges_dont_make_a_packet_slower() {
        const RANGES: usize = 100_000;
        let mut ranges = Ranges::default();
        let start = Instant::now();
        for i in 0..RANGES {
            ranges.add(20 * i + 10, 10, RANGES).unwrap();
            assert_eq!(ranges.before_last(5).map(|it| it.1), Some(20 * i + 10));
            assert_eq!(ranges.len_from_mark(), ranges.len());
            assert_eq!(ranges.from(20 * i + 10).take(3).count(), 3.min(i + 1));
        }
        for i in 0..RANGES {
            ranges.set_mark(20);
            assert_eq!(ranges.gap_from(0), (0, Some(10)));
            assert_eq!(ranges.len_from_mark(), 10 * (RANGES - i - 1));
            ranges.advance(20);
        }
        assert!(ranges.is_empty());
        let took = start.elapsed();
        assert!(took.as_secs() < 5, "{took:?}");
    }
}
