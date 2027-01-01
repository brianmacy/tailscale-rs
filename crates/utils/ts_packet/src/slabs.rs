//! Large buffers that packets are slices of, used again once their packets are gone.

use alloc::vec::Vec;

use bytes::BytesMut;

use crate::PacketMut;

/// Slabs that packets are cut from, so that a packet costs no allocation of its own. A slab is used again once
/// none of its packets is left. A packet's capacity ends where it does, and what its room in front held is
/// zeroed before it is part of the packet, so a packet shows nothing of one that was in the slab before: a
/// slab never mixes up one peer's bytes with another's.
///
/// It has at most a few slabs ([`Self::new`]'s `keep`). A packet that is held keeps its whole slab, so while
/// every slab still has a packet in it, there is no room ([`Self::room`] is `None`), and a packet is given a
/// buffer of its own ([`Self::packet`]), which [`Self::missed`] counts. So the memory that slabs take is at
/// most `keep` times their size, however few bytes the packets that are held have.
#[derive(Debug)]
pub struct Slabs {
    /// How large each slab is.
    size: usize,
    /// The most slabs it has at once.
    keep: usize,
    /// What is left of the slab being cut: initialized, and as long as its capacity.
    current: Option<BytesMut>,
    /// The other slabs, whose packets may still be about, each an empty piece of its slab.
    spent: Vec<BytesMut>,
    /// How many slabs it made.
    made: usize,
    /// How many packets had a buffer of their own, as every slab was in use.
    missed: usize,
}

impl Default for Slabs {
    /// Slabs for packets the size of a tunnel's: 256 KiB, about 200 of 1280 bytes each, of which it has 4.
    fn default() -> Self {
        Self::new(256 << 10, 4)
    }
}

impl Slabs {
    /// Slabs of `size` bytes, at most `keep` (at least one) at once.
    pub fn new(size: usize, keep: usize) -> Self {
        let keep = keep.max(1);
        Self {
            size,
            keep,
            current: None,
            spent: Vec::with_capacity(keep),
            made: 0,
            missed: 0,
        }
    }

    /// How many slabs it made, the first included.
    pub fn made(&self) -> usize {
        self.made
    }

    /// How many packets [`Self::packet`] gave a buffer of their own, as every slab was in use.
    pub fn missed(&self) -> usize {
        self.missed
    }

    /// At least `n` bytes (no more than a slab) at the start of the current slab, or of another one that is
    /// free; `None` while every slab has a packet in it. What it gives is initialized: cut packets from its
    /// front with [`BytesMut::split_to`], and leave the rest.
    pub fn room(&mut self, n: usize) -> Option<&mut BytesMut> {
        self.room_for(n, 1).map(|(slab, _)| slab)
    }

    /// Room for as many units of `unit` bytes as are left in the current slab, at least one and at most
    /// `most`, and how many; a slab that is free, or a new one, only when not even one is left. `None` while
    /// every slab has a packet in it.
    ///
    /// It doesn't take another slab while the current one has room for one unit, so that a little at a time
    /// doesn't use up a slab each time.
    pub fn room_for(&mut self, unit: usize, most: usize) -> Option<(&mut BytesMut, usize)> {
        assert!(unit <= self.size, "{unit} bytes don't fit in a slab");
        // Fewer than asked for are left: from the front again, if none of its packets is left.
        if let Some(slab) = &mut self.current
            && slab.len() < most.max(1) * unit
        {
            let left = slab.len();
            slab.clear();
            let size = if slab.try_reclaim(self.size) {
                self.size
            } else {
                left
            };
            // SAFETY: the whole buffer was initialized when it was made, and nothing since has made any of it
            // uninitialized; and it has room for `size`: all of the slab if it was reclaimed, otherwise what
            // it had.
            unsafe { slab.set_len(size) };
        }
        if self.current.as_ref().is_none_or(|slab| slab.len() < unit) {
            // It may be free already, if its packets were quick.
            self.spent.extend(self.current.take());
            self.current = Some(self.reclaim()?);
        }
        let slab = self.current.as_mut().expect("just made");
        // Of units without a byte, there is room for all.
        let n = slab.len().checked_div(unit).unwrap_or(most);
        let n = n.clamp(1, most.max(1));
        Some((slab, n))
    }

    /// An empty packet cut from a slab, with `head` bytes of room in front and `capacity` bytes for itself.
    /// Larger than a slab, or while every slab is in use, it gets a buffer of its own.
    pub fn packet(&mut self, head: usize, capacity: usize) -> PacketMut {
        let len = head + capacity;
        let Some(slab) = (len <= self.size).then(|| self.room(len)).flatten() else {
            self.missed += 1;
            return PacketMut::with_room(head, capacity);
        };
        let mut contents = slab.split_to(len);
        let head = contents.split_to(head);
        contents.clear();
        PacketMut { head, contents }
    }

    /// A slab that no packet uses any more, or a new one if it has fewer than it may.
    fn reclaim(&mut self) -> Option<BytesMut> {
        for i in 0..self.spent.len() {
            let mut slab = core::mem::take(&mut self.spent[i]);
            slab.clear();
            if slab.try_reclaim(self.size) {
                self.spent.swap_remove(i);
                // SAFETY: the whole buffer was initialized when it was made, and nothing since has made any of
                // it uninitialized, so its first `size` bytes are initialized.
                unsafe { slab.set_len(self.size) };
                return Some(slab);
            }
            self.spent[i] = slab;
        }
        if self.spent.len() >= self.keep {
            return None;
        }
        self.made += 1;
        Some(BytesMut::zeroed(self.size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Packets are cut one after another from a slab, which is used again once they are gone.
    #[test]
    fn a_slab_is_used_again_once_its_packets_are_gone() {
        let mut slabs = Slabs::new(1024, 2);
        let first = slabs.packet(16, 100);
        let second = slabs.packet(16, 100);
        assert_eq!(second.as_ptr(), first.as_ptr().wrapping_add(100 + 16));
        assert_eq!((first.headroom(), first.capacity()), (16, 100));
        let at = first.as_ptr();
        drop((first, second));

        // Past the end of the first slab: the next one is the first again.
        slabs.room(1024).unwrap();
        let again = slabs.packet(16, 100);
        assert_eq!(again.as_ptr(), at);
        assert_eq!(slabs.made(), 1);
    }

    /// A packet without room for a byte is cut, and copied, like any other (brianmacy/tailscale-rs#82).
    #[test]
    fn an_empty_packet_takes_no_room() {
        let mut slabs = Slabs::new(256, 1);
        assert_eq!(slabs.packet(0, 0).capacity(), 0);
        assert_eq!(slabs.room_for(0, 3).unwrap().1, 3);
        let empty = PacketMut::with_room(0, 0);
        assert_eq!(empty.clone(), empty);
    }

    /// While a packet holds a slab, another is made, but no more than it may have: past that, a packet has a
    /// buffer of its own, until a slab is free again.
    #[test]
    fn slabs_in_use_are_not_used_again_nor_more_made() {
        let mut slabs = Slabs::new(256, 2);
        let kept = [slabs.packet(0, 200), slabs.packet(0, 200)];
        assert_ne!(kept[0].as_ptr(), kept[1].as_ptr());
        assert_eq!(slabs.made(), 2);
        let own = slabs.packet(0, 200);
        assert_eq!((slabs.made(), slabs.missed()), (2, 1));
        assert!(slabs.room(1).is_none());
        drop(own);

        let at = kept[0].as_ptr();
        drop(kept);
        assert_eq!(slabs.packet(0, 200).as_ptr(), at);
        assert_eq!((slabs.made(), slabs.missed()), (2, 1));
    }

    /// Room is asked for as many units as are left in a slab, so a few at a time fill one slab rather than
    /// each taking a slab.
    #[test]
    fn room_is_for_what_is_left() {
        let mut slabs = Slabs::new(1000, 4);
        let (slab, n) = slabs.room_for(100, 32).unwrap();
        assert_eq!(n, 10);
        let first = slab.split_to(150);
        assert_eq!(slabs.room_for(100, 32).unwrap().1, 8);
        assert_eq!(slabs.room_for(100, 3).unwrap().1, 3);
        let slab = slabs.room(1).unwrap();
        let left = slab.len();
        let second = slab.split_to(left - 99);
        // Not even one is left, and the slab is held: another slab.
        assert_eq!(slabs.room_for(100, 32).unwrap().1, 10);
        assert_eq!(slabs.made(), 2);

        // Once nothing holds a slab, it is used again from the front.
        drop((first, second));
        let (slab, _) = slabs.room_for(100, 32).unwrap();
        drop(slab.split_to(950));
        assert_eq!(slabs.room_for(100, 32).unwrap().1, 10);
        assert_eq!(slabs.made(), 2);

        // While a packet holds it, only what is left.
        let kept = slabs.packet(0, 450);
        assert_eq!(slabs.room_for(100, 32).unwrap().1, 5);
        drop(kept);
        assert_eq!(slabs.room_for(100, 32).unwrap().1, 10);
    }

    /// A packet cut where another was shows none of its bytes: not behind its end, nor in its room in front.
    #[test]
    fn a_packet_shows_nothing_of_the_one_before() {
        let mut slabs = Slabs::new(256, 1);
        let mut secret = slabs.packet(16, 100);
        secret.extend_from_slice(&[0xaa; 100]);
        secret.extend_front_from_slice(&[0xbb; 16]);
        let at = secret.as_ptr();
        drop(secret);
        slabs.room(256).unwrap();

        let mut packet = slabs.packet(16, 100);
        assert_eq!(packet.as_ptr().wrapping_sub(16), at);
        assert!(packet.is_empty());
        packet.resize(100);
        assert_eq!(packet.as_ref(), &[0; 100]);
        packet.grow_front(16);
        assert_eq!(&packet[..16], &[0; 16]);
    }

    /// A packet larger than a slab gets a buffer of its own.
    #[test]
    fn a_large_packet_has_its_own_buffer() {
        let mut slabs = Slabs::new(64, 1);
        let packet = slabs.packet(16, 100);
        assert_eq!(packet.capacity(), 100);
        assert_eq!(slabs.made(), 0);
    }
}
