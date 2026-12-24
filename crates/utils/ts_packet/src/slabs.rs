//! Large buffers that packets are slices of, used again once their packets are gone.

use alloc::vec::Vec;

use bytes::BytesMut;

use crate::PacketMut;

/// Slabs that packets are cut from, so that a packet costs no allocation of its own. A slab is used again once
/// none of its packets is left. A packet's capacity ends where it does, and what its room in front held is
/// zeroed before it is part of the packet, so a packet shows nothing of one that was in the slab before: a
/// slab never mixes up one peer's bytes with another's.
///
/// It keeps a few slabs whose packets may still be about; while all of them are in use, it makes more, and
/// counts them ([`Self::made`]).
#[derive(Debug)]
pub struct Slabs {
    /// How large each slab is.
    size: usize,
    /// How many slabs it keeps for when their packets are gone.
    keep: usize,
    /// What is left of the slab being cut: initialized, and as long as its capacity.
    current: Option<BytesMut>,
    /// Slabs whose packets may still be about, oldest first, each an empty piece of its slab.
    spent: Vec<BytesMut>,
    /// How many slabs it made.
    made: usize,
}

impl Default for Slabs {
    /// Slabs for packets the size of a tunnel's: 256 KiB, about 200 of 1280 bytes each, of which it keeps 4.
    fn default() -> Self {
        Self::new(256 << 10, 4)
    }
}

impl Slabs {
    /// Slabs of `size` bytes, of which it keeps `keep`.
    pub fn new(size: usize, keep: usize) -> Self {
        Self {
            size,
            keep,
            current: None,
            // It never holds more, so it never grows.
            spent: Vec::with_capacity(keep + 1),
            made: 0,
        }
    }

    /// How many slabs it made, the first included.
    pub fn made(&self) -> usize {
        self.made
    }

    /// At least `n` bytes (no more than a slab) at the start of the current slab, or of another one. What it
    /// gives is initialized: cut packets from its front with [`BytesMut::split_to`], and leave the rest.
    pub fn room(&mut self, n: usize) -> &mut BytesMut {
        assert!(n <= self.size, "{n} bytes don't fit in a slab");
        if self.current.as_ref().is_none_or(|slab| slab.len() < n) {
            // It may be free already, if its packets were quick.
            self.spent.extend(self.current.take());
            self.current = Some(self.reclaim());
        }
        self.current.as_mut().expect("just made")
    }

    /// An empty packet cut from a slab, with `head` bytes of room in front and `capacity` bytes for itself.
    /// Larger than a slab, it gets a buffer of its own.
    pub fn packet(&mut self, head: usize, capacity: usize) -> PacketMut {
        if head + capacity > self.size {
            return PacketMut::with_room(head, capacity);
        }
        let mut contents = self.room(head + capacity).split_to(head + capacity);
        let head = contents.split_to(head);
        contents.clear();
        PacketMut { head, contents }
    }

    /// A slab that no packet uses any more, or a new one.
    fn reclaim(&mut self) -> BytesMut {
        for i in 0..self.spent.len() {
            let mut slab = core::mem::take(&mut self.spent[i]);
            slab.clear();
            if slab.try_reclaim(self.size) {
                self.spent.swap_remove(i);
                // SAFETY: the whole buffer was initialized when it was made, and nothing since has made any of
                // it uninitialized, so its first `size` bytes are initialized.
                unsafe { slab.set_len(self.size) };
                return slab;
            }
            self.spent[i] = slab;
        }
        if self.spent.len() >= self.keep {
            // Its packets keep it until they are gone.
            self.spent.remove(0);
        }
        self.made += 1;
        BytesMut::zeroed(self.size)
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
        slabs.room(1024);
        let again = slabs.packet(16, 100);
        assert_eq!(again.as_ptr(), at);
        assert_eq!(slabs.made(), 1);
    }

    /// While a packet holds a slab, another is made, and kept no longer than needed.
    #[test]
    fn a_slab_in_use_is_not_used_again() {
        let mut slabs = Slabs::new(256, 1);
        let kept = slabs.packet(0, 200);
        let next = slabs.packet(0, 200);
        assert_ne!(next.as_ptr(), kept.as_ptr());
        assert_eq!(slabs.made(), 2);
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
        slabs.room(256);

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
