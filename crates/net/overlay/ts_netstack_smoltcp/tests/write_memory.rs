//! How much memory a write takes for the copy of its data.
#![cfg(feature = "tokio")]

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::Cell,
    net::SocketAddr,
};
use std::{alloc::System, io::Write};

use ts_netstack_smoltcp::{
    netcore::{HasChannel, NetstackControl},
    netsock::CreateSocket,
};

std::thread_local! {
    /// The largest piece of memory that this thread asked for.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

/// The system's allocator, which notes how much is asked for at once.
struct Noting;

// SAFETY: everything is passed on to the system's allocator as it is.
unsafe impl GlobalAlloc for Noting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.set(LARGEST.get().max(layout.size()));
        // SAFETY: the caller keeps to the same rules.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as above, and `ptr` is from the system's allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Noting = Noting;

/// A program that writes a large buffer doesn't need that much memory again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_blocking_write_is_not_copied_at_once() {
    const SIZE: usize = 16 << 20;
    let (near_at, far_at): (SocketAddr, SocketAddr) = (
        "100.64.0.1:1000".parse().unwrap(),
        "100.64.0.2:80".parse().unwrap(),
    );
    let (near, far) = ts_netstack_smoltcp::piped_pair(Default::default());
    let (near_channel, far_channel) = (near.command_channel(), far.command_channel());
    near.spawn_tokio();
    far.spawn_tokio();
    near_channel.set_ips([near_at.ip()]).await.unwrap();
    far_channel.set_ips([far_at.ip()]).await.unwrap();
    let listener = far_channel.tcp_listen(far_at).await.unwrap();
    let (writer, reader) =
        tokio::join!(near_channel.tcp_connect(near_at, far_at), listener.accept());
    let (mut writer, reader) = (writer.unwrap(), reader.unwrap());

    let data: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
    let write = tokio::task::spawn_blocking(move || {
        LARGEST.set(0);
        writer.write_all(&data).unwrap();
        (LARGEST.get(), data)
    });
    let mut received = Vec::new();
    while received.len() < SIZE {
        received.extend(reader.recv_bytes().await.unwrap());
    }
    let (largest, data) = write.await.unwrap();
    assert!(received == data, "other data arrived");
    assert!(largest <= 512 << 10, "{largest} bytes at once");
}
