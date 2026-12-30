//! What a packet costs in CPU time on its way from one node's packet tunnel to another's over a direct UDP path on
//! this machine, both nodes in this process: the speed gate's measurement (#35, `.github/workflows/speed-gate.yml`).
//! CPU time, user and system, counts what the work costs and not how long anything waited, so it stays steadier than
//! a rate on a machine that others share; it says nothing of pings, which the bench of each tag measures.
//!
//! It also counts the allocations of every thread per packet, and the bytes that they ask for, which don't depend
//! on the machine: a change that copies each packet into a buffer of its own shows there at once, where a time
//! limit would need a cost far above the noise of a shared machine.
//!
//! The gate copies this file and `counting_alloc.rs` into the commit it compares against, so it uses only what has
//! long been there.
//! `TS_GATE_PACKETS` sets how many packets go, by default 1,000,000. Run it in release mode:
//!
//! `cargo test --release -p ts_runtime --lib -- --ignored --nocapture cpu_per_packet`

use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use ts_keys::NodeState;
use ts_packet::PacketMut;

use crate::{
    NewPacketTunnel, Runtime,
    path_discoverer::{PeerPath, PeerPaths},
    test_node::{Relay, TestNode, free_port},
};

/// The size of each IP packet: Tailscale's MTU.
const PACKET: usize = 1280;
/// How many packets are handed to the tunnel at a time.
const BATCH: usize = 64;
/// How long nothing has to arrive before the receiver counts the flood as over.
const QUIET: Duration = Duration::from_millis(500);

/// An IPv4 UDP packet of [`PACKET`] bytes, with a valid header checksum and no UDP checksum.
fn packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; PACKET];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(PACKET as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = p[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&4000u16.to_be_bytes());
    p[22..24].copy_from_slice(&5000u16.to_be_bytes());
    p[24..26].copy_from_slice(&((PACKET - 20) as u16).to_be_bytes());
    p
}

/// The CPU time that this process has used so far, user and system.
pub(crate) fn cpu_time() -> Duration {
    let mut usage = core::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `getrusage` fills in the struct that it is given, which lives until it returns.
    let status = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(status, 0, "getrusage: {}", std::io::Error::last_os_error());
    // SAFETY: it succeeded, so the struct is filled in.
    let usage = unsafe { usage.assume_init() };
    let time = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    time(usage.ru_utime) + time(usage.ru_stime)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the speed gate's measurement; run it in release mode"]
async fn cpu_per_packet() {
    let packets: usize = std::env::var("TS_GATE_PACKETS").map_or(1_000_000, |n| {
        n.parse().expect("TS_GATE_PACKETS is a number")
    });
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let (a_id, a_up, _a_down) = a.runtime.ask(NewPacketTunnel).await.unwrap();
    let (_, _b_up, mut b_down) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let template = packet(a.address(), b.address());
    // With room in front for the tunnel's header, as an embedder's packets have (`PacketSender::buffer`): one
    // without it would be moved where it is sealed, and a copy on the way that makes room would cost less than none.
    let batch = move |n: usize| {
        (0..n)
            .map(|_| PacketMut::copy_for_tunnel(&template))
            .collect::<Vec<_>>()
    };

    // Until the peers have found their direct path, and packets arrive over it.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        a_up.send((a_id, batch(1))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut arrived = false;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(1), b_down.recv()).await
        {
            arrived = true;
        }
        let paths = a.runtime.ask(PeerPaths).await.unwrap();
        if arrived && paths.iter().any(|(_, p)| matches!(p, PeerPath::Direct(_))) {
            break;
        }
        assert!(Instant::now() < deadline, "no direct path: {paths:?}");
    }
    while let Ok(Some(_)) = tokio::time::timeout(QUIET, b_down.recv()).await {}

    let (cpu, started) = (cpu_time(), Instant::now());
    let allocated = crate::counting_alloc::all_allocations();
    let sender = tokio::spawn(async move {
        let mut sent = 0;
        while sent < packets {
            let n = BATCH.min(packets - sent);
            a_up.send((a_id, batch(n))).await.unwrap();
            sent += n;
        }
    });
    let mut received = 0;
    while let Ok(Some(arrived)) = tokio::time::timeout(QUIET, b_down.recv()).await {
        received += arrived.len();
    }
    sender.await.unwrap();
    let (allocations, bytes) = crate::counting_alloc::all_allocations();
    let (allocations, bytes) = (allocations - allocated.0, bytes - allocated.1);
    // The quiet time at the end costs next to nothing, but it is no part of the flood.
    let (cpu, took) = (cpu_time() - cpu, started.elapsed().saturating_sub(QUIET));
    assert!(
        received > packets / 2,
        "only {received} of {packets} packets arrived"
    );
    println!(
        "cpu_ns_per_packet={:.1} allocations_per_packet={:.3} allocated_bytes_per_packet={:.1} \
         received={received} sent={packets} cpu={cpu:?} took={took:?}",
        cpu.as_nanos() as f64 / received as f64,
        allocations as f64 / received as f64,
        bytes as f64 / received as f64,
    );
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
