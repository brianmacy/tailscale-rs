//! What packets for the tunnel cost, counted: with `std`, no allocation once a slab is there.
#![cfg(feature = "std")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ts_packet::{HEAD_ROOM, PacketMut, TAIL_ROOM};

/// Counts the allocations made on each thread.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn count() {
    let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: passes everything on to the system's allocator, and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The allocations that `f` makes on this thread.
fn allocations(f: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    f();
    ALLOCATIONS.with(Cell::get) - before
}

/// Packets made, filled, given a header and a tag in their room, cut short at the front as opening does,
/// cloned and dropped, over and over: once the first slab is there, none of it allocates, the count of a
/// buffer's owners included.
#[test]
fn packets_for_the_tunnel_cost_no_allocation() {
    let round = || {
        let mut packets: Vec<PacketMut> = Vec::with_capacity(66);
        for i in 0..64 {
            let mut packet = PacketMut::for_tunnel(1280);
            packet.extend_from_slice(&[i as u8; 1280]);
            packet.grow_front(16);
            packet.grow_back(16);
            packet.truncate_front(16);
            packets.push(packet);
        }
        packets.push(PacketMut::copy_for_tunnel(&[7; 100]));
        let copy = packets[3].clone();
        assert_eq!(copy.as_ref(), packets[3].as_ref());
        packets.push(copy);
        packets
    };
    // Until there are slabs enough for a round while the last one's are freed: two.
    for _ in 0..4 {
        drop(round());
    }
    // The vector is the one allocation of a round.
    let counts: Vec<usize> = (0..8).map(|_| allocations(|| drop(round()))).collect();
    assert_eq!(counts, [1; 8]);
}

/// A clone has the room of the packet, so that it is sealed in place too.
#[test]
fn a_clone_has_room() {
    let mut packet = PacketMut::for_tunnel(100);
    packet.extend_from_slice(&[1; 100]);
    let mut copy = packet.clone();
    assert_eq!(copy.headroom(), HEAD_ROOM);
    assert_eq!(copy.capacity(), 100 + TAIL_ROOM);
    let at = copy.as_ptr();
    copy.grow_front(16);
    assert_eq!(copy.as_ptr(), at.wrapping_sub(16));
}
