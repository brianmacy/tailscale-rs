#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::{
    fmt::{self, LowerHex, UpperHex},
    net::IpAddr,
    ops::{Deref, DerefMut, Index, IndexMut},
    slice::{Iter, IterMut, SliceIndex},
};

use bytes::{Buf, BufMut, Bytes, BytesMut, buf::UninitSlice};

mod slabs;

pub use slabs::Slabs;
use ts_util::fmt::{AsHexExt, HexCase, hex_fmt};

/// An immutable, contiguous sequence of bytes, specialized for networking applications.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Packet {
    contents: Bytes,
}

impl Packet {
    /// The empty packet.
    pub const EMPTY: Packet = Packet {
        contents: Bytes::from_static(&[]),
    };

    /// Returns `true` if this [`Packet`] has a length of 0.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![]);
    /// assert!(pkt.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.contents.is_empty()
    }

    /// Returns an iterator over the bytes in this [`Packet`]. The iterator yields all bytes in
    /// order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![0xAA, 0xBB, 0xCC]);
    /// let mut iter = pkt.iter();
    /// assert_eq!(iter.next(), Some(&0xAA));
    /// assert_eq!(iter.next(), Some(&0xBB));
    /// assert_eq!(iter.next(), Some(&0xCC));
    /// assert_eq!(iter.next(), None);
    /// ```
    pub fn iter(&'_ self) -> Iter<'_, u8> {
        self.contents.iter()
    }

    /// Returns the number of bytes contained in this [`Packet`].
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::Packet;
    /// let pkt = Packet::from(vec![1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// ```
    pub fn len(&self) -> usize {
        self.contents.len()
    }
}

impl fmt::Debug for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:X}")
    }
}

impl AsRef<[u8]> for Packet {
    fn as_ref(&self) -> &[u8] {
        self.contents.as_ref()
    }
}

impl Buf for Packet {
    fn remaining(&self) -> usize {
        self.contents.remaining()
    }

    fn chunk(&self) -> &[u8] {
        &self.contents
    }

    fn advance(&mut self, cnt: usize) {
        self.contents.advance(cnt);
    }
}

impl From<&[u8]> for Packet {
    fn from(value: &[u8]) -> Self {
        Self {
            contents: Bytes::from(value.to_owned()),
        }
    }
}
impl From<Bytes> for Packet {
    fn from(value: Bytes) -> Self {
        Self { contents: value }
    }
}

impl From<BytesMut> for Packet {
    fn from(value: BytesMut) -> Self {
        Self {
            contents: value.freeze(),
        }
    }
}

impl From<PacketMut> for Packet {
    fn from(value: PacketMut) -> Self {
        value.freeze()
    }
}

impl From<Vec<u8>> for Packet {
    fn from(value: Vec<u8>) -> Self {
        Self {
            contents: value.into(),
        }
    }
}

impl<T> Index<T> for Packet
where
    // This instance is provided by implicit deref to [u8] on Bytes
    [u8]: Index<T>,
{
    type Output = <[u8] as Index<T>>::Output;

    fn index(&self, index: T) -> &Self::Output {
        self.contents.index(index)
    }
}

impl LowerHex for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            self.iter()
                .hex(HexCase::Lower)
                .flatten()
                .collect::<String>()
        )
    }
}

impl UpperHex for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            self.iter()
                .hex(HexCase::Upper)
                .flatten()
                .collect::<String>()
        )
    }
}

/// How much room [`PacketMut::for_tunnel`] leaves in front of a packet: for a WireGuard header (16 bytes), and
/// what an embedder may read in front of it, such as a TUN device's virtio header (10 bytes).
pub const HEAD_ROOM: usize = 64;

/// How much room [`PacketMut::for_tunnel`] leaves behind a packet: for padding to 16 bytes and the
/// WireGuard tag (16 bytes).
pub const TAIL_ROOM: usize = 32;

/// A mutable, contiguous, growable sequence of bytes, specialized for networking applications.
///
/// A packet may have room in front, in the same buffer, so that a header can be put in front of it without
/// moving it: see [`PacketMut::with_room`]. What [`PacketMut::truncate_front`] takes off becomes room too.
pub struct PacketMut {
    /// Room in front of the packet: the bytes just before `contents` in the same buffer, while they are
    /// contiguous. Never part of the packet until [`PacketMut::grow_front`] zeroes and takes them.
    head: BytesMut,
    /// The backing buffer for this packet; effectively a pointer, length, and capacity of a
    /// contiguous slice of memory. Supports dynamic resizing/reallocation when necessary.
    contents: BytesMut,
}

impl Clone for PacketMut {
    /// A copy with the same room in front and behind, cut as [`Self::for_tunnel`] cuts packets.
    fn clone(&self) -> Self {
        let mut packet = Self::cut(self.headroom(), self.contents.capacity());
        packet.extend_from_slice(&self.contents);
        packet
    }
}

#[cfg(feature = "std")]
std::thread_local! {
    /// Where this thread cuts packets for the tunnel from: one for each thread, so that none waits for a lock.
    static SLABS: core::cell::RefCell<Slabs> = core::cell::RefCell::new(Slabs::default());
}

impl PartialEq for PacketMut {
    fn eq(&self, other: &Self) -> bool {
        self.contents == other.contents
    }
}

impl Eq for PacketMut {}

impl PartialOrd for PacketMut {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PacketMut {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.contents.cmp(&other.contents)
    }
}

impl PacketMut {
    /// Constructs a new [PacketMut] and allocates an underlying buffer of the given `size` on the
    /// heap. The newly-allocated underlying buffer is filled with zero bytes (`0u8`).
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::new(5);
    /// assert_eq!(pkt.len(), 5);
    /// assert_eq!(pkt.as_ref(), &[0, 0, 0, 0, 0]);
    /// pkt[4] = 42;
    /// assert_eq!(pkt.as_ref(), &[0, 0, 0, 0, 42]);
    /// ```
    pub fn new(size: usize) -> Self {
        BytesMut::zeroed(size).into()
    }

    /// An empty packet with room for `head` bytes in front and `capacity` bytes, all in one buffer.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_room(16, 8);
    /// pkt.extend_from_slice(b"data");
    /// let at = pkt.as_ref().as_ptr();
    /// pkt.extend_front_from_slice(b"head");
    /// assert_eq!(pkt.as_ref(), b"headdata");
    /// // The packet was not moved: the header went into the room in front of it.
    /// assert_eq!(unsafe { at.sub(4) }, pkt.as_ref().as_ptr());
    /// assert_eq!(pkt.headroom(), 12);
    /// ```
    ///
    /// It costs two allocations: the buffer, and its count of owners when it is split.
    /// [`Self::for_tunnel`] costs none.
    pub fn with_room(head: usize, capacity: usize) -> Self {
        let mut buf = BytesMut::with_capacity(head + capacity);
        buf.resize(head, 0);
        let contents = buf.split_off(head);
        Self {
            head: buf,
            contents,
        }
    }

    /// An empty packet for up to `len` bytes, with [`HEAD_ROOM`] in front and [`TAIL_ROOM`] behind, so that
    /// WireGuard seals it without moving or growing it.
    ///
    /// With the `std` feature, it is cut from slabs that this thread keeps ([`Slabs`]), and costs no
    /// allocation once the packets cut before are gone; it shows nothing of what was there before.
    pub fn for_tunnel(len: usize) -> Self {
        Self::cut(HEAD_ROOM, len + TAIL_ROOM)
    }

    /// An empty packet with room for `head` bytes in front and `capacity` bytes: from this thread's slabs
    /// with `std`, otherwise from [`Self::with_room`].
    fn cut(head: usize, capacity: usize) -> Self {
        #[cfg(feature = "std")]
        {
            SLABS.with_borrow_mut(|slabs| slabs.packet(head, capacity))
        }
        #[cfg(not(feature = "std"))]
        {
            Self::with_room(head, capacity)
        }
    }

    /// A copy of `bytes`, in a packet made with [`Self::for_tunnel`]: for bytes that come from a buffer
    /// that is not ours.
    pub fn copy_for_tunnel(bytes: &[u8]) -> Self {
        let mut packet = Self::for_tunnel(bytes.len());
        packet.extend_from_slice(bytes);
        packet
    }

    /// How many bytes can be put in front of the packet without moving it.
    pub fn headroom(&self) -> usize {
        if self.head_touches_contents() {
            self.head.len()
        } else {
            0
        }
    }

    /// Whether `head` ends where the packet starts, in the same buffer.
    fn head_touches_contents(&self) -> bool {
        !self.head.is_empty()
            && self.head.as_ptr().wrapping_add(self.head.len()) == self.contents.as_ptr()
    }

    /// Constructs a new [PacketMut] with at least the specified capacity. The packet will be able
    /// to hold at least `size` bytes without reallocating.
    ///
    /// Note that the packet will have at least the given *capacity*, but will have a *length* of
    /// zero until bytes are added to it.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(5);
    /// assert_eq!(pkt.len(), 0);
    /// assert_eq!(pkt.capacity(), 5);
    /// ```
    pub fn with_capacity(size: usize) -> Self {
        BytesMut::with_capacity(size).into()
    }

    /// Returns the number of contiguous bytes the underlying buffer can hold without reallocating.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// assert_eq!(pkt.len(), 0);
    /// assert_eq!(pkt.capacity(), 3);
    /// ```
    pub fn capacity(&self) -> usize {
        self.contents.capacity()
    }

    /// Appends the given bytes to the end of this [`PacketMut`]. The underlying buffer is
    /// resized if it does not have enough capacity.
    ///
    /// # Examples
    /// Extending within the underlying buffer's capacity increases the length, but not the
    /// capacity:
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// pkt.extend_from_slice(&[1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// assert_eq!(pkt.capacity(), 3);
    /// ```
    ///
    /// Extending *beyond* the backing buffer's capacity triggers a reallocation, changing both the
    /// length and the capacity:
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::with_capacity(3);
    /// pkt.extend_from_slice(&[1, 2, 3, 4]);
    /// assert_eq!(pkt.len(), 4);
    /// assert_eq!(pkt.capacity(), 8);
    /// ```
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        self.contents.extend_from_slice(slice);
    }

    /// Add zero bytes to, or remove excess bytes from, the end of the packet to make its length
    /// exactly `len`.
    pub fn resize(&mut self, len: usize) {
        self.contents.resize(len, 0);
    }

    /// Add the given number of zero bytes to the back of this packet. The underlying buffer is
    /// resized if it does not have enough capacity.
    pub fn grow_back(&mut self, len: usize) {
        self.contents.resize(self.contents.len() + len, 0);
    }

    /// Add the given number of zero bytes to the front of this `[PacketMut]`. With enough
    /// [room in front](Self::headroom), the packet does not move; otherwise it is moved, and the
    /// underlying buffer is resized if it does not have enough capacity.
    pub fn grow_front(&mut self, len: usize) {
        if len == 0 {
            return;
        }
        if self.headroom() >= len {
            let mut front = self.head.split_off(self.head.len() - len);
            front.fill(0);
            // Contiguous, so this only moves the start.
            front.unsplit(core::mem::take(&mut self.contents));
            self.contents = front;
            return;
        }
        // What room there is, if any, is too small or apart from the packet: let its buffer go.
        self.head = BytesMut::new();
        let existing_len = self.contents.len();
        self.contents.resize(existing_len + len, 0);
        self.contents.copy_within(..existing_len, len);
        self.contents[..len].fill(0);
    }

    /// Prepends the given bytes to this [`PacketMut`]. The underlying buffer is resized if it
    /// does not have enough capacity.
    pub fn extend_front_from_slice(&mut self, slice: &[u8]) {
        self.grow_front(slice.len());
        self.contents[..slice.len()].copy_from_slice(slice);
    }

    /// Returns a reference to an element or subslice depending on the type of index.
    ///
    /// If given a position, returns a reference to the element at that position or None if out of bounds.
    /// If given a range, returns the subslice corresponding to that range, or None if out of bounds.
    pub fn get<I>(&self, index: I) -> Option<&<I as SliceIndex<[u8]>>::Output>
    where
        I: SliceIndex<[u8]>,
    {
        self.contents.get(index)
    }

    /// Returns a mutable reference to an element or subslice depending on the type of index.
    ///
    /// If given a position, returns a reference to the element at that position or None if out of bounds.
    /// If given a range, returns the subslice corresponding to that range, or None if out of bounds.
    pub fn get_mut<I>(&mut self, index: I) -> Option<&mut <I as SliceIndex<[u8]>>::Output>
    where
        I: SliceIndex<[u8]>,
    {
        self.contents.get_mut(index)
    }

    /// Converts `self` into an immutable [`Packet`]. This is a zero-cost type conversion simply to
    /// indicate the returned packet won't be mutated anymore, allowing the packet to be cheaply
    /// cloned and moved between execution contexts (threads/async tasks).
    ///
    /// # Examples
    ///  ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt_mut = PacketMut::with_capacity(4);
    /// pkt_mut.extend_from_slice(b"hello world");
    /// let pkt1 = pkt_mut.freeze();
    /// let pkt2 = pkt1.clone();
    /// assert_eq!(pkt1, pkt2);
    /// let th = std::thread::spawn(move || {
    ///     assert_eq!(&pkt1[..], b"hello world");
    /// });
    /// assert_eq!(&pkt2[..], b"hello world");
    /// th.join().unwrap();
    /// ```
    pub fn freeze(self) -> Packet {
        Packet {
            contents: self.contents.freeze(),
        }
    }

    /// Returns `true` if this [`PacketMut`] has a length of 0.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[]);
    /// assert!(pkt.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns an iterator over the bytes in this [`PacketMut`]. The iterator yields all bytes in
    /// order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[0xAA, 0xBB, 0xCC]);
    /// let mut iter = pkt.iter();
    /// assert_eq!(iter.next(), Some(&0xAA));
    /// assert_eq!(iter.next(), Some(&0xBB));
    /// assert_eq!(iter.next(), Some(&0xCC));
    /// assert_eq!(iter.next(), None);
    /// ```
    pub fn iter(&'_ self) -> Iter<'_, u8> {
        self.contents.iter()
    }

    /// Returns an iterator over the bytes in this [`PacketMut`] that allows modifying each value.
    /// The iterator yields all bytes in order from start to end.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[0xAA, 0xBB, 0xCC]);
    /// for byte in pkt.iter_mut() {
    ///     *byte += 1;
    /// }
    /// assert_eq!(pkt.as_ref(), &[0xAB, 0xBC, 0xCD]);
    /// ```
    pub fn iter_mut(&'_ mut self) -> IterMut<'_, u8> {
        self.contents.iter_mut()
    }

    /// Returns the number of bytes contained in this [`PacketMut`].
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let pkt = PacketMut::from(&[1, 2, 3]);
    /// assert_eq!(pkt.len(), 3);
    /// ```
    pub fn len(&self) -> usize {
        self.contents.len()
    }

    /// Removes the last `count` bytes from the end of this [`PacketMut`], leaving
    /// `self.len() - count` bytes in the packet. Existing capacity is preserved and the backing
    /// buffer is not changed.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// pkt.truncate(3);
    /// assert_eq!(pkt, PacketMut::from(&[1, 2, 3]));
    /// ```
    pub fn truncate(&mut self, count: usize) {
        self.contents.truncate(count);
    }

    /// Removes the first `count` bytes from the front of this [`PacketMut`], leaving
    /// `self.len() - count` bytes in the packet. Existing capacity is preserved and the backing
    /// buffer is not changed.
    ///
    /// # Panics
    ///
    /// Panics if `at > self.len()`.
    ///
    /// # Examples
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// pkt.truncate_front(2);
    /// assert_eq!(pkt, PacketMut::from(&[3, 4, 5]));
    /// ```
    pub fn truncate_front(&mut self, count: usize) {
        let gone = self.contents.split_to(count);
        if self.head_touches_contents_of(&gone) {
            self.head.unsplit(gone);
        } else {
            self.head = gone;
        }
    }

    /// Whether `head` ends where `next` starts, in the same buffer.
    fn head_touches_contents_of(&self, next: &BytesMut) -> bool {
        !self.head.is_empty() && self.head.as_ptr().wrapping_add(self.head.len()) == next.as_ptr()
    }

    /// Splits the [`PacketMut`] into two at the given index.
    ///
    /// After the call, `self` will contain the bytes `[0, at)`, and the returned [`PacketMut`]
    /// will contain the bytes `[at, capacity)`. Existing capacity is preserved, the backing buffer
    /// is not changed, and both `self` and the returned [`PacketMut`] share the same backing
    /// buffer.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`.
    ///
    /// # Complexity
    ///
    /// O(1). Indices are adjusted and reference counts are updated, but none of the backing
    /// buffer is traversed or cloned.
    ///
    /// # Examples
    ///
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt1 = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// let pkt2 = pkt1.split_off(2);
    /// assert_eq!(pkt1, PacketMut::from(&[1, 2]));
    /// assert_eq!(pkt2, PacketMut::from(&[3, 4, 5]));
    /// ```
    pub fn split_off(&mut self, at: usize) -> PacketMut {
        self.contents.split_off(at).into()
    }

    /// Splits the [`PacketMut`] into two at the given index.
    ///
    /// After the call, `self` will contain the bytes `[at, len)`, and the returned [`PacketMut`]
    /// will contain the bytes `[0, at)`. Existing capacity is preserved, the backing buffer
    /// is not changed, and both `self` and the returned [`PacketMut`] share the same backing
    /// buffer.
    ///
    /// # Panics
    ///
    /// Panics if `at > len`.
    ///
    /// # Complexity
    ///
    /// O(1). Indices are adjusted and reference counts are updated, but none of the backing
    /// buffer is traversed or cloned.
    ///
    /// # Examples
    ///
    /// ```
    /// # use ts_packet::PacketMut;
    /// let mut pkt1 = PacketMut::from(&[1, 2, 3, 4, 5]);
    /// let pkt2 = pkt1.split_to(2);
    /// assert_eq!(pkt1, PacketMut::from(&[3, 4, 5]));
    /// assert_eq!(pkt2, PacketMut::from(&[1, 2]));
    /// ```
    pub fn split_to(&mut self, at: usize) -> PacketMut {
        // The room in front goes with the front.
        Self {
            head: core::mem::take(&mut self.head),
            contents: self.contents.split_to(at),
        }
    }

    fn get_ip_family(&self) -> Option<u8> {
        match self.get(0)? >> 4 {
            4 => Some(4),
            6 => Some(6),
            _ => None,
        }
    }

    /// Returns the bytes at idx..idx+4 interpreted as a network-endian IPv4 address.
    fn ipv4_at(&self, idx: usize) -> Option<IpAddr> {
        let octets: [u8; 4] = self.get(idx..idx + 4)?.try_into().unwrap();
        Some(IpAddr::from(octets))
    }

    /// Returns the bytes at idx..idx+16 interpreted as a network-endian IPv6 address.
    fn ipv6_at(&self, idx: usize) -> Option<IpAddr> {
        let octets: [u8; 16] = self.get(idx..idx + 16)?.try_into().unwrap();
        Some(IpAddr::from(octets))
    }

    /// Returns the source IP address of the packet.
    ///
    /// Returns None if the packet structure doesn't match an IPv4 or IPv6 datagram.
    pub fn get_src_addr(&self) -> Option<IpAddr> {
        match self.get_ip_family() {
            Some(4) => self.ipv4_at(12),
            Some(6) => self.ipv6_at(8),
            _ => None,
        }
    }

    /// Returns the destination IP address of the packet.
    ///
    /// Returns None if the packet structure doesn't match an IPv4 or IPv6 datagram.
    pub fn get_dst_addr(&self) -> Option<IpAddr> {
        match self.get_ip_family() {
            Some(4) => self.ipv4_at(16),
            Some(6) => self.ipv6_at(24),
            _ => None,
        }
    }

    /// Returns the IP datagram length, including both IP header and payload, as reported by the
    /// IP header's length field.
    ///
    /// The returned value may be smaller than [`PacketMut::len`], but will never be greater.
    ///
    /// Returns `None` if the packet's structure doesn't match an IPv4 or IPv6 datagram, or the
    /// length reported by the header is greater than [`PacketMut::len`].
    pub fn get_ip_len(&self) -> Option<usize> {
        let len = match self.get_ip_family() {
            Some(4) => {
                let len = u16::from_be_bytes(self.get(2..4)?.try_into().unwrap());
                len as usize
            }
            Some(6) => {
                let len = u16::from_be_bytes(self.get(4..6)?.try_into().unwrap());
                // v6 length field only includes extension headers and payload, not the fixed base
                // IP header.
                len as usize + 40
            }
            _ => return None,
        };
        if len <= self.len() { Some(len) } else { None }
    }
}

impl fmt::Debug for PacketMut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:X}")
    }
}

impl AsMut<[u8]> for PacketMut {
    fn as_mut(&mut self) -> &mut [u8] {
        self.contents.as_mut()
    }
}

impl AsRef<[u8]> for PacketMut {
    fn as_ref(&self) -> &[u8] {
        self.contents.as_ref()
    }
}

impl Deref for Packet {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.contents
    }
}

impl Deref for PacketMut {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.contents
    }
}

impl DerefMut for PacketMut {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.contents
    }
}

// SAFETY: the underlying buf ptr is on the heap, hence stable. This is only valid because
// PacketMut's DerefMut::Target is [u8], meaning that the underlying ptr can't be modified through
// the `deref_mut`ed ref, and `split_to` (which does modify the heap pointer) takes `&mut self`,
// which is called out by StableDeref docs as being unrestricted other than for DerefMut and Drop.
unsafe impl stable_deref_trait::StableDeref for PacketMut {}

// SAFETY: the underlying buf ptr is on the heap, hence stable. While the underlying Bytes does also
// provide split_to, Packet does not, so the pointer can't be modified. But even if it did, this
// wouldn't cause issues for StableDeref since Packet only implements Deref, and in that case the
// restriction is that the pointer can't change through &Self (split_to takes &mut self).
unsafe impl stable_deref_trait::StableDeref for Packet {}

// SAFETY: cloning the underlying bytes just increments a refcount.
unsafe impl yoke::CloneableCart for Packet {}

impl Buf for PacketMut {
    fn remaining(&self) -> usize {
        self.contents.remaining()
    }

    fn chunk(&self) -> &[u8] {
        &self.contents
    }

    fn advance(&mut self, cnt: usize) {
        self.truncate_front(cnt)
    }
}

unsafe impl BufMut for PacketMut {
    fn remaining_mut(&self) -> usize {
        self.contents.remaining_mut()
    }

    unsafe fn advance_mut(&mut self, cnt: usize) {
        unsafe {
            self.contents.advance_mut(cnt);
        }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        self.contents.chunk_mut()
    }
}

impl aead::Buffer for PacketMut {
    fn extend_from_slice(&mut self, other: &[u8]) -> aead::Result<()> {
        self.contents.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.truncate(len);
    }
}

impl crypto_box::aead::Buffer for PacketMut {
    fn extend_from_slice(&mut self, other: &[u8]) -> crypto_box::aead::Result<()> {
        self.contents.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.truncate(len);
    }
}

impl From<&[u8]> for PacketMut {
    fn from(value: &[u8]) -> Self {
        BytesMut::from(value).into()
    }
}

impl<const N: usize> From<&[u8; N]> for PacketMut {
    fn from(value: &[u8; N]) -> Self {
        BytesMut::from(value.as_ref()).into()
    }
}

impl From<Vec<u8>> for PacketMut {
    fn from(value: Vec<u8>) -> Self {
        BytesMut::from(value.as_slice()).into()
    }
}

impl From<BytesMut> for PacketMut {
    fn from(value: BytesMut) -> Self {
        Self {
            head: BytesMut::new(),
            contents: value,
        }
    }
}

impl<T> Index<T> for PacketMut
where
    // This instance is provided by implicit deref to [u8] on BytesMut
    [u8]: Index<T>,
{
    type Output = <[u8] as Index<T>>::Output;

    fn index(&self, index: T) -> &Self::Output {
        self.contents.index(index)
    }
}

impl<T> IndexMut<T> for PacketMut
where
    [u8]: IndexMut<T>,
{
    fn index_mut(&mut self, index: T) -> &mut Self::Output {
        self.contents.index_mut(index)
    }
}

impl LowerHex for PacketMut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex_fmt(self.iter(), HexCase::Lower, f)
    }
}

impl UpperHex for PacketMut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex_fmt(self.iter(), HexCase::Upper, f)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use core::fmt::Write;

    use ts_util::fmt::{AsHexExt, HexCase};

    use super::*;

    /// What WireGuard does to a packet as it seals it: a header in front, padding and a tag behind. With the
    /// room of [`PacketMut::for_tunnel`], the packet neither moves nor grows its buffer.
    #[test]
    fn a_packet_for_the_tunnel_is_sealed_where_it_is() {
        let mut packet = PacketMut::for_tunnel(1281);
        packet.extend_from_slice(&[7; 1281]);
        let (start, end) = (packet.as_ptr(), packet.as_ptr().wrapping_add(1281));
        let capacity = packet.capacity();

        packet.grow_back(15);
        packet.extend_from_slice(&[0xee; 16]);
        packet.extend_front_from_slice(&[0xaa; 16]);

        assert_eq!(packet.as_ptr(), start.wrapping_sub(16));
        assert_eq!(packet.as_ptr().wrapping_add(16 + 1281), end);
        assert_eq!(packet.len(), 16 + 1281 + 15 + 16);
        assert_eq!(packet.capacity(), capacity + 16);
        assert_eq!(&packet[..16], &[0xaa; 16]);
        assert_eq!(&packet[16..16 + 1281], &[7; 1281]);
    }

    /// A header taken off, as on arrival, leaves room for the next one, and what it held is never seen again.
    #[test]
    fn what_is_taken_off_the_front_is_room_and_reads_as_zeros() {
        let mut packet = PacketMut::with_room(0, 64);
        packet.extend_from_slice(b"secret header");
        packet.extend_from_slice(b"payload");
        packet.truncate_front(13);
        assert_eq!(packet.as_ref(), b"payload");
        assert_eq!(packet.headroom(), 13);

        let at = packet.as_ptr();
        packet.grow_front(6);
        assert_eq!(packet.as_ptr(), at.wrapping_sub(6));
        assert_eq!(packet.as_ref(), b"\0\0\0\0\0\0payload");
        assert_eq!(packet.headroom(), 7);
    }

    /// Without room, or with too little, a header still goes in front: the packet moves, as before.
    #[test]
    fn a_packet_without_room_moves() {
        for mut packet in [PacketMut::from(b"payload"), PacketMut::with_room(4, 7)] {
            packet.truncate(0);
            packet.extend_from_slice(b"payload");
            packet.extend_front_from_slice(b"header:");
            assert_eq!(packet.as_ref(), b"header:payload");
        }
    }

    /// A packet that grows past its buffer moves to another, and its room in front is gone.
    #[test]
    fn room_in_front_goes_when_the_packet_moves() {
        let mut packet = PacketMut::with_room(16, 4);
        packet.extend_from_slice(b"four");
        packet.extend_from_slice(b" more than fits");
        assert_eq!(packet.headroom(), 0);
        packet.extend_front_from_slice(b"> ");
        assert_eq!(packet.as_ref(), b"> four more than fits");
    }

    /// The room in front of a packet goes with its front half when it is split.
    #[test]
    fn the_front_keeps_the_room() {
        let mut back = PacketMut::with_room(16, 8);
        back.extend_from_slice(b"frontbck");
        let front = back.split_to(5);
        assert_eq!((front.as_ref(), front.headroom()), (&b"front"[..], 16));
        assert_eq!((back.as_ref(), back.headroom()), (&b"bck"[..], 0));
    }

    /// Room and equality: two packets with the same bytes are equal, whatever room they have.
    #[test]
    fn room_is_not_part_of_the_packet() {
        let mut roomy = PacketMut::for_tunnel(3);
        roomy.extend_from_slice(&[1, 2, 3]);
        assert_eq!(roomy, PacketMut::from(&[1, 2, 3]));
        assert_eq!(roomy.clone(), roomy);
    }

    /// What is left to read is what the packet holds, not the room to write more.
    #[test]
    fn what_remains_to_read_is_the_contents() {
        let mut packet = PacketMut::from(&[1, 2, 3, 4]);
        assert_eq!(Buf::remaining(&packet), 4);
        assert_eq!(packet.get_u16(), 0x0102);
        assert_eq!(Buf::remaining(&packet), 2);
        assert_eq!(packet.copy_to_bytes(2).as_ref(), &[3, 4]);
        assert!(!packet.has_remaining());
    }

    /// Simple byte sequence for testing hexdumps, etc.
    const BYTE_SEQUENCE_1: &[u8] = &[
        0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F, 0x10, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ];

    /// Resembles a 5-byte DERP KeepAlive frame; the 4-byte length field doesn't include the type/
    /// length fields themselves, so is zero.
    const BYTE_SEQUENCE_2: &[u8] = &[0x06, 0x00, 0x00, 0x00, 0x00];

    #[test]
    fn test_packet_mut_hexdump() {
        let pkt = PacketMut::from(BYTE_SEQUENCE_1);

        let mut buf = String::new();
        write!(
            buf,
            "{}",
            pkt.iter()
                .hexdump(HexCase::Lower)
                .flatten()
                .collect::<String>()
        )
        .unwrap();
        assert_eq!(
            buf,
            "00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 aa bb cc dd ee ff                                .......\n"
        );

        buf.clear();
        write!(
            buf,
            "{}",
            pkt.iter()
                .hexdump(HexCase::Upper)
                .flatten()
                .collect::<String>()
        )
        .unwrap();
        assert_eq!(
            buf,
            "00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 AA BB CC DD EE FF                                .......\n"
        );
    }

    #[test]
    fn test_packet_mut_iter() {
        let pkt = PacketMut::from(BYTE_SEQUENCE_1);
        for (idx, byte) in pkt.iter().enumerate() {
            assert_eq!(
                *byte, BYTE_SEQUENCE_1[idx],
                "packet and original bytes should have identical values in same order"
            );
        }
    }

    #[test]
    fn test_packet_mut_iter_mut() {
        let mut pkt1 = PacketMut::from(BYTE_SEQUENCE_1);
        let pkt2 = PacketMut::from(BYTE_SEQUENCE_1);
        for byte in pkt1.iter_mut() {
            *byte = byte.wrapping_sub(0xFF);
        }

        for (idx, byte) in pkt1.iter().enumerate() {
            assert_eq!(
                *byte,
                BYTE_SEQUENCE_1[idx].wrapping_sub(0xFF),
                "pkt1 and original bytes should have values offset by 0xFF"
            );
            assert_eq!(
                pkt2[idx], BYTE_SEQUENCE_1[idx],
                "pkt2 and original bytes should have identical values in same order"
            );
            assert_eq!(
                pkt1[idx],
                pkt2[idx].wrapping_sub(0xFF),
                "pkt1 and pkt2 should have values offset by 0xFF"
            );
        }
    }

    #[test]
    fn test_packet_mut_prepend() {
        let mut pkt = PacketMut::from(BYTE_SEQUENCE_1);
        pkt.grow_front(5);
        assert_eq!(pkt.len(), BYTE_SEQUENCE_1.len() + 5);
        assert_eq!(pkt[..5], [0; 5]);
        assert_eq!(&pkt[5..], BYTE_SEQUENCE_1);

        let mut pkt = PacketMut::from(BYTE_SEQUENCE_1);
        pkt.extend_front_from_slice(BYTE_SEQUENCE_2);
        assert_eq!(pkt.len(), BYTE_SEQUENCE_1.len() + BYTE_SEQUENCE_2.len());
        assert_eq!(&pkt[..BYTE_SEQUENCE_2.len()], BYTE_SEQUENCE_2);
        assert_eq!(&pkt[BYTE_SEQUENCE_2.len()..], BYTE_SEQUENCE_1);
    }
}
