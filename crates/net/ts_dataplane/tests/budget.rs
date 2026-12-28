//! What the dataplane costs a batch on its way through, counted: allocations, and whether a packet's bytes
//! were moved. A batch costs a few allocations in each direction, the same whatever its size: none per packet.

#![cfg(feature = "async_tokio")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ts_dataplane::DataPlane;
use ts_packet::Slabs;
use ts_transport::DynEndpoint;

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
fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATIONS.with(Cell::get);
    let out = f();
    (out, ALLOCATIONS.with(Cell::get) - before)
}

mod common;
use common::*;

/// Sends a batch of `n` from A to B, checks that it arrives whole and that no packet moved on the way, and
/// says how many allocations each side made.
fn through(a: &mut DataPlane, b: &mut DataPlane, from_a: &DynEndpoint, n: u16) -> (usize, usize) {
    let mut slabs = Slabs::new(256 << 10, 4);
    let packets: Vec<_> = (0..n).map(|i| packet(&mut slabs, i)).collect();
    let made: Vec<_> = packets.iter().map(|p| p.as_ptr() as usize).collect();

    let (sent, sending) = allocations(|| a.process_outbound(packets).to_peers);
    let sent: Vec<_> = sent.into_values().flatten().collect();
    assert_eq!(sent.len(), n as usize);
    let mut received = Slabs::new(32 * 65535, 4);
    for (packet, at) in sent.iter().zip(&made) {
        assert_eq!(packet.as_ptr() as usize, at - 16, "moved on the way out");
    }

    let sent = as_received(&mut received, sent);
    let arrived: Vec<_> = sent.iter().map(|p| p.as_ptr() as usize).collect();
    let (received, receiving) = allocations(|| b.process_inbound(0.into(), from_a, sent).to_local);
    let received: Vec<_> = received.into_values().flatten().collect();
    assert_eq!(received.len(), n as usize);
    for (i, (packet, at)) in received.iter().zip(&arrived).enumerate() {
        assert_eq!(packet.as_ptr() as usize, at + 16, "moved on the way in");
        assert_eq!(&packet[28..30], (i as u16).to_be_bytes());
    }
    (sending, receiving)
}

/// The most allocations that a batch may cost on its way out, whatever its size: the routers' maps and
/// vectors, the tunnel's, and a map that grows once in a while.
const OUT: usize = 10;

/// The same on its way in.
const IN: usize = 11;

#[test]
fn a_batch_costs_no_allocation_per_packet() {
    let (mut a, mut b, from_a) = connected();
    let counts: Vec<_> = [16, 64, 250, 1000]
        .into_iter()
        .map(|n| through(&mut a, &mut b, &from_a, n))
        .collect();
    eprintln!("allocations (out, in) for 16, 64, 250 and 1000 packets: {counts:?}");
    assert!(
        counts.iter().all(|&(out, inb)| out <= OUT && inb <= IN),
        "{counts:?}"
    );
}

/// The largest packet that an embedder sends: the tunnel's MTU, or a common Ethernet one.
const MTU: usize = 1500;

/// A packet from `PacketSender::buffer(len)`, filled to `len`, is padded and sealed where it is, at no
/// allocation of its own, for every length up to the MTU.
#[test]
fn a_buffer_of_any_size_is_sealed_where_it_is() {
    let (mut a, _b, _) = connected();
    let mut slabs = Slabs::default();
    let lens: Vec<usize> = (30..=MTU).collect();
    let packets: Vec<_> = lens.iter().map(|&len| sized(&mut slabs, 0, len)).collect();
    let made: Vec<_> = packets.iter().map(|p| p.as_ptr() as usize).collect();

    let (sent, allocated) = allocations(|| a.process_outbound(packets).to_peers);
    let sent: Vec<_> = sent.into_values().flatten().collect();
    assert_eq!(sent.len(), lens.len());
    for ((packet, at), len) in sent.iter().zip(&made).zip(&lens) {
        assert_eq!(packet.as_ptr() as usize, at - 16, "{len} bytes moved");
        assert_eq!(
            packet.len(),
            16 + len.next_multiple_of(16) + 16,
            "{len} bytes"
        );
    }
    assert!(allocated <= OUT, "{allocated}");
}
