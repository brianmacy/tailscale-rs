//! How long a peer's packets wait beside a flood to another peer (#44): node A pings node C every 10 ms through
//! its packet tunnel, first while nothing else happens, then while the same tunnel floods node B as fast as it
//! takes packets. Both go through the same reader of the tunnel and the same socket, so what the pings wait for
//! there is what a sparse flow waits behind a download. It pings twice: with UDP to C's echo, as a game, a call or
//! DNS sends, which waits with the bulk data, and with ICMP, which goes ahead of it (`express::plain` in
//! ts_dataplane). C answers both from its own packet tunnel. B counts what arrives, which is the throughput beside
//! them. A measurement, to run in release mode:
//!
//! `cargo test --release -p ts_runtime --lib -- --ignored --nocapture pings_beside_a_flood`
//!
//! Through DERP, each node reaches the server over a link of 50 Mbit/s, 10 ms one way, with its own DERP client,
//! and the flood and the pings share that client's queue and connection.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::json;
use ts_keys::NodeState;
use ts_packet::PacketMut;

use crate::{
    NewPacketTunnel, Runtime,
    direct::{DirectActor, OnlyFrom},
    path_discoverer::{PeerPath, PeerPaths},
    slow_link::{Slow, SlowDerp},
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

/// How long each phase pings.
const PHASE: Duration = Duration::from_secs(5);
/// How often a ping goes.
const EVERY: Duration = Duration::from_millis(10);
/// How long a ping may take before it counts as lost.
const LOST: Duration = Duration::from_secs(1);
/// The size of the flood's packets: Tailscale's MTU.
const FLOOD_PACKET: usize = 1280;
/// How many of them are handed to the tunnel at a time.
const BATCH: usize = 64;
/// The port that pings come from, on A.
const PING_PORT: u16 = 5555;
/// IP's numbers for ICMP and UDP.
const ICMP: u8 = 1;
const UDP: u8 = 17;

/// The internet checksum of `data`.
fn checksum(data: &[u8]) -> u16 {
    let sum = data
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

/// An IPv4 header of `len` bytes in all, for `protocol`, with its checksum.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = protocol;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p
}

/// An ICMP echo request from `src` to `dst` with `payload`.
fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = ipv4(src, dst, ICMP, 28 + payload.len());
    p[20] = 8;
    p[24..26].copy_from_slice(&1u16.to_be_bytes());
    p[28..].copy_from_slice(payload);
    let sum = checksum(&p[20..]);
    p[22..24].copy_from_slice(&sum.to_be_bytes());
    p
}

/// The answer to a UDP packet for [`ECHO_PORT`] or an ICMP echo request, as an echo gives it, or `None`.
fn answer(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 28 || packet[0] != 0x45 {
        return None;
    }
    let mut p = packet.to_vec();
    // Swapping the addresses keeps the header's checksum.
    p[12..20].copy_from_slice(&[&packet[16..20], &packet[12..16]].concat());
    match packet[9] {
        UDP if packet[22..24] == ECHO_PORT.to_be_bytes() => {
            p[20..24].copy_from_slice(&[&packet[22..24], &packet[20..22]].concat());
        }
        ICMP if packet[20] == 8 => {
            p[20] = 0;
            p[22..24].fill(0);
            let sum = checksum(&p[20..]);
            p[22..24].copy_from_slice(&sum.to_be_bytes());
        }
        _ => return None,
    }
    Some(p)
}

/// An IPv4 UDP packet from `src` to `dst`'s `port`, with `payload` and a valid header checksum, and no UDP
/// checksum, of at least `size` bytes.
fn udp(src: Ipv4Addr, dst: Ipv4Addr, port: u16, payload: &[u8], size: usize) -> Vec<u8> {
    let len = size.max(28 + payload.len());
    let mut p = ipv4(src, dst, UDP, len);
    p[20..22].copy_from_slice(&PING_PORT.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
    p[28..28 + payload.len()].copy_from_slice(payload);
    p
}

/// The median, the 99th percentile and how many were lost.
fn spread(mut times: Vec<Duration>) -> (Duration, Duration, usize) {
    times.sort();
    let lost = times.iter().filter(|t| **t >= LOST).count();
    (times[times.len() / 2], times[times.len() * 99 / 100], lost)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn pings_beside_a_flood() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let c = TestNode::start(3, NodeState::generate(), free_port().await, &relay).await;
    measure(&a, &b, &c, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn pings_beside_a_flood_through_derp() {
    let derp = SlowDerp::default();
    let link = Slow {
        rate: 50_000_000 / 8,
        one_way: Duration::from_millis(10),
        // As much as a router holds: 50 ms at the rate.
        queue: 50_000_000 / 8 / 20,
    };
    let nobody: SocketAddr = ([192, 0, 2, 1], 9).into();
    let mut nodes = vec![];
    for id in 1..=3 {
        let node = TestNode::start_alone(id, NodeState::generate(), free_port().await).await;
        derp.connect(&node, link).await;
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(nobody), true)
            .await
            .unwrap();
        nodes.push(node);
    }
    measure(&nodes[0], &nodes[1], &nodes[2], false).await;
    println!("the DERP links lost {}", derp.lost());
}

/// Pings C from A, without and beside a flood from A to B, over `direct` paths or else through DERP.
async fn measure(a: &TestNode, b: &TestNode, c: &TestNode, direct: bool) {
    a.send(&json!({
        "Node": a.describe(),
        "Peers": [b.describe(), c.describe()],
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
    }));
    b.knows(a);
    c.knows(a);
    let (a_id, a_up, mut a_down) = a.runtime.ask(NewPacketTunnel).await.unwrap();
    let (_, _b_up, mut b_down) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let (c_id, c_up, mut c_down) = c.runtime.ask(NewPacketTunnel).await.unwrap();
    // B takes what comes, as a receiver does, and counts it.
    let arrived = Arc::new(AtomicU64::new(0));
    let drain = tokio::spawn({
        let arrived = arrived.clone();
        async move {
            while let Some(packets) = b_down.recv().await {
                arrived.fetch_add(packets.len() as u64, Ordering::Relaxed);
            }
        }
    });
    let echo = tokio::spawn(async move {
        while let Some(packets) = c_down.recv().await {
            let answers = packets
                .iter()
                .filter_map(|p| answer(p.as_ref()))
                .map(|p| PacketMut::from(&p[..]))
                .collect::<Vec<_>>();
            if !answers.is_empty() && c_up.send((c_id, answers)).await.is_err() {
                return;
            }
        }
    });

    let flood = udp(a.address(), b.address(), 9, &[], FLOOD_PACKET);
    let batch = move || {
        (0..BATCH)
            .map(|_| PacketMut::from(&flood[..]))
            .collect::<Vec<_>>()
    };
    let ping = |protocol: u8, seq: u32| {
        let packet = if protocol == ICMP {
            icmp_echo(a.address(), c.address(), &seq.to_be_bytes())
        } else {
            udp(a.address(), c.address(), ECHO_PORT, &seq.to_be_bytes(), 0)
        };
        PacketMut::from(&packet[..])
    };

    // Until both peers have a direct path, and C's echo answers.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        a_up.send((a_id, batch()[..1].to_vec())).await.unwrap();
        a_up.send((a_id, vec![ping(UDP, 0), ping(ICMP, 0)]))
            .await
            .unwrap();
        let answered = tokio::time::timeout(Duration::from_millis(100), a_down.recv())
            .await
            .is_ok_and(|packets| packets.is_some());
        let paths = a.runtime.ask(PeerPaths).await.unwrap();
        let directs = paths
            .iter()
            .filter(|(_, path)| matches!(path, PeerPath::Direct(_)))
            .count();
        if answered && directs == if direct { 2 } else { 0 } {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not the paths asked for: {paths:?}"
        );
    }
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), a_down.recv()).await {}

    let mut seq = 0;
    let mut pings = async |protocol: u8, seq: &mut u32| {
        let end = Instant::now() + PHASE;
        let mut times = vec![];
        while Instant::now() < end {
            *seq += 1;
            let sent = Instant::now();
            a_up.send((a_id, vec![ping(protocol, *seq)])).await.unwrap();
            let want = seq.to_be_bytes();
            let answer = tokio::time::timeout(LOST, async {
                loop {
                    let packets = a_down.recv().await.unwrap();
                    if packets.iter().any(|p| {
                        let p = p.as_ref();
                        p.get(9) == Some(&protocol) && p.get(28..32) == Some(&want[..])
                    }) {
                        return;
                    }
                }
            });
            times.push(match answer.await {
                Ok(()) => sent.elapsed(),
                Err(_) => LOST,
            });
            tokio::time::sleep_until((sent + EVERY).into()).await;
        }
        times
    };

    let quiet_udp = pings(UDP, &mut seq).await;
    let quiet_icmp = pings(ICMP, &mut seq).await;
    let stop = Arc::new(AtomicBool::new(false));
    let flooder = {
        let (stop, a_up) = (stop.clone(), a_up.clone());
        tokio::spawn(async move {
            let mut sent = 0usize;
            while !stop.load(Ordering::Relaxed) {
                a_up.send((a_id, batch())).await.unwrap();
                sent += BATCH;
            }
            sent
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = Instant::now();
    let before = arrived.load(Ordering::Relaxed);
    let busy_udp = pings(UDP, &mut seq).await;
    let busy_icmp = pings(ICMP, &mut seq).await;
    let took = started.elapsed();
    let got = arrived.load(Ordering::Relaxed) - before;
    stop.store(true, Ordering::Relaxed);
    let flooded = flooder.await.unwrap();

    for (what, times) in [
        ("UDP pings to another peer without a flood", quiet_udp),
        ("ICMP pings to another peer without a flood", quiet_icmp),
        ("UDP pings to another peer beside a flood", busy_udp),
        ("ICMP pings to another peer beside a flood", busy_icmp),
    ] {
        let n = times.len();
        let (median, p99, lost) = spread(times);
        println!("{what}: {n}, lost {lost}, median {median:?}, p99 {p99:?}");
    }
    println!(
        "the flood handed the tunnel {:.0} packets/s, and B got {:.0} packets/s, {:.0} Mbit/s",
        flooded as f64 / (took + Duration::from_millis(500)).as_secs_f64(),
        got as f64 / took.as_secs_f64(),
        got as f64 * FLOOD_PACKET as f64 * 8.0 / took.as_secs_f64() / 1e6,
    );
    drain.abort();
    echo.abort();
    for node in [a, b, c] {
        Runtime::stop(&node.runtime).await;
    }
}
