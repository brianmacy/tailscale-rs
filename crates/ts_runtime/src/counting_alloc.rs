//! Counts allocations, for tests that hold a path to its budget: see [`allocations`], and for the speed gate,
//! which counts those of every thread: see [`all_allocations`]. The gate copies this file into the commit that it
//! compares against.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// The allocations of every thread, and the bytes that they asked for.
static ALL: AtomicUsize = AtomicUsize::new(0);
static ALL_BYTES: AtomicUsize = AtomicUsize::new(0);

fn count(bytes: usize) {
    let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
    ALL.fetch_add(1, Ordering::Relaxed);
    ALL_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

// SAFETY: passes everything on to the system's allocator, and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: as the caller promised.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: as the caller promised.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The allocations made on this thread so far. Take the difference around what is measured, on a
/// current-thread runtime, so that it all runs here.
pub fn allocations() -> usize {
    ALLOCATIONS.with(Cell::get)
}

/// The allocations of every thread so far, and the bytes that they asked for: a reallocation counts as one, of
/// its new size. Unlike [`allocations`], this sees what other threads do, so take it while nothing else runs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn all_allocations() -> (usize, usize) {
    (
        ALL.load(Ordering::Relaxed),
        ALL_BYTES.load(Ordering::Relaxed),
    )
}
