//! How fast packets go from one node's packet tunnel to another's over a direct UDP path on this
//! machine: encryption, the dataplane and the UDP sockets together. A measurement, not a check, so
//! it is ignored; run it with
//! `cargo test --release -p ts_runtime --lib throughput -- --ignored --nocapture`.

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

/// How long the measurement runs, after the direct path is up.
const MEASURE: Duration = Duration::from_secs(5);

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn throughput() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let (a_id, a_up, _a_down) = a.runtime.ask(NewPacketTunnel).await.unwrap();
    let (_, _b_up, mut b_down) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let template = packet(a.address(), b.address());
    let batch = move || {
        (0..BATCH)
            .map(|_| {
                let mut p = PacketMut::new(0);
                p.extend_from_slice(&template);
                p
            })
            .collect::<Vec<_>>()
    };

    // Until the peers have found their direct path.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        a_up.send((a_id, vec![batch().remove(0)])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(1), b_down.recv()).await
        {
        }
        let paths = a.runtime.ask(PeerPaths).await.unwrap();
        if paths.iter().any(|(_, p)| matches!(p, PeerPath::Direct(_))) {
            break;
        }
        assert!(Instant::now() < deadline, "no direct path: {paths:?}");
    }

    let sender = tokio::spawn(async move {
        let start = Instant::now();
        let mut sent = 0usize;
        while start.elapsed() < MEASURE {
            a_up.send((a_id, batch())).await.unwrap();
            sent += BATCH;
        }
        sent
    });
    let start = Instant::now();
    let mut received = 0usize;
    let mut bytes = 0usize;
    // A little longer than the sender, for what is still on its way.
    while start.elapsed() < MEASURE + Duration::from_millis(200) {
        match tokio::time::timeout(Duration::from_millis(200), b_down.recv()).await {
            Ok(Some(packets)) => {
                received += packets.len();
                bytes += packets.iter().map(|p| p.as_ref().len()).sum::<usize>();
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    let sent = sender.await.unwrap();
    let secs = MEASURE.as_secs_f64();
    println!(
        "throughput: {:.2} Gbit/s received, {:.0} kpkt/s; sent {sent}, received {received} ({:.1}% lost)",
        bytes as f64 * 8.0 / secs / 1e9,
        received as f64 / secs / 1e3,
        100.0 * (sent.saturating_sub(received)) as f64 / sent as f64,
    );

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
