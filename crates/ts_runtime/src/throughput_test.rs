//! How fast packets go from one node's packet tunnel to another's over a direct UDP path on this
//! machine: encryption, the dataplane and the UDP sockets together. The measurements are ignored; run them
//! with `cargo test --release -p ts_runtime --lib throughput -- --ignored --nocapture`. One check is not.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use ts_keys::NodeState;
use ts_netstack_smoltcp::CreateSocket;
use ts_packet::PacketMut;

use crate::{
    GetChannel, NewPacketTunnel, Runtime,
    dataplane::{DroppedPackets, GetDataplane},
    path_discoverer::{PeerPath, PeerPaths},
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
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

/// What [`flood`] counted.
struct Flood {
    sent: usize,
    received: usize,
    bytes: usize,
    /// What the sender's dataplane dropped for its underlays.
    dropped: u64,
    /// What the receiver's dataplane dropped for its packet tunnel.
    dropped_on_arrival: u64,
    /// What the receiver's dataplane dropped as it came from its underlays.
    dropped_from_underlay: u64,
}

/// Hands packets from one node's packet tunnel to another's as fast as the tunnel takes them, for `time`,
/// over a direct UDP path on this machine.
async fn flood(time: Duration) -> Flood {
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

    // Until the peers have found their direct path, and packets arrive over it: there is a session.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        a_up.send((a_id, vec![batch().remove(0)])).await.unwrap();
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
    let before = a.runtime.ask(DroppedPackets).await.unwrap().0.to_underlay;
    let before_arrival = b.runtime.ask(DroppedPackets).await.unwrap().0;

    let sender = tokio::spawn(async move {
        let start = Instant::now();
        let mut sent = 0usize;
        while start.elapsed() < time {
            a_up.send((a_id, batch())).await.unwrap();
            sent += BATCH;
        }
        sent
    });
    let start = Instant::now();
    let (mut received, mut bytes) = (0, 0);
    // A little longer than the sender, for what is still on its way.
    while start.elapsed() < time + Duration::from_millis(200) {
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
    let dropped = a.runtime.ask(DroppedPackets).await.unwrap().0.to_underlay - before;
    let arrival = b.runtime.ask(DroppedPackets).await.unwrap().0;
    let dropped_on_arrival = arrival.to_overlay - before_arrival.to_overlay;
    let dropped_from_underlay = arrival.from_underlay - before_arrival.from_underlay;

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
    Flood {
        sent,
        received,
        bytes,
        dropped,
        dropped_on_arrival,
        dropped_from_underlay,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn throughput() {
    report(flood(MEASURE).await);
}

/// As [`throughput`], with logs kept at info, as the apps keep them. Run it on its own (`--exact`): it sets
/// the process's subscriber.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn throughput_logging_at_info() {
    let logs = tracing_subscriber::fmt()
        .with_writer(std::io::sink)
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(logs).expect("run on its own, with --exact");
    report(flood(MEASURE).await);
}

fn report(
    Flood {
        sent,
        received,
        bytes,
        dropped,
        dropped_on_arrival,
        dropped_from_underlay,
    }: Flood,
) {
    let secs = MEASURE.as_secs_f64();
    println!(
        "throughput: {:.2} Gbit/s received, {:.0} kpkt/s; sent {sent}, received {received} ({:.1}% lost); \
         dropped by the sender {dropped}, by the receiver {dropped_on_arrival} to overlay and \
         {dropped_from_underlay} from underlay",
        bytes as f64 * 8.0 / secs / 1e9,
        received as f64 / secs / 1e3,
        100.0 * (sent.saturating_sub(received)) as f64 / sent as f64,
    );
}

/// A tunnel that gets packets faster than the UDP socket sends them has to wait, rather than have them
/// encrypted and then dropped: three in four were, on a Mac.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_waits_rather_than_being_dropped() {
    let Flood { sent, dropped, .. } = flood(Duration::from_secs(1)).await;
    // A little: a busy runner may hold up the socket longer than the dataplane waits for an underlay that
    // takes nothing (`STALLED`, 50 ms), and such a pause costs a few batches by design. The faults this is for
    // lost 25 % and 75 %. That the loss doesn't last after a pause is `stall.rs`'s test.
    assert!(
        dropped as usize <= sent / 20,
        "{dropped} of {sent} packets dropped"
    );
}

/// How long a transfer may move nothing before it counts as stuck.
const STALL: Duration = Duration::from_secs(2);

/// What a node knows of its peers' paths, and what its dataplane holds and has dropped: for a transfer that is
/// stuck.
async fn where_it_stands(node: &TestNode) -> String {
    let dataplane = node.runtime.ask(GetDataplane).await.unwrap();
    let paths = node.runtime.ask(PeerPaths).await.unwrap();
    format!(
        "paths {paths:?}; waiting for a way {:?}; sessions known {}; bytes in lanes {}; dropped {:?}",
        *dataplane.waiting_for_a_way().await.borrow(),
        dataplane.sessions_known(),
        dataplane.bytes_in_lanes(),
        dataplane.dropped().await,
    )
}

/// How fast one TCP connection between two nodes' netstacks goes over a direct UDP path on this machine, and
/// what the dataplane drops meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn tcp_throughput() {
    const PORT: u16 = 5001;
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let (channel,) = b.runtime.ask(GetChannel).await.unwrap();
    let listener = channel
        .tcp_listen((b.address(), PORT).into())
        .await
        .unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let receiver = tokio::spawn({
        let received = received.clone();
        async move {
            let mut stream = listener.accept().await.unwrap();
            let mut buf = vec![0; 1 << 16];
            let (mut bytes, mut start) = (0usize, None);
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                start.get_or_insert_with(Instant::now);
                bytes += n;
                received.store(bytes, Ordering::Relaxed);
            }
            (bytes, start.unwrap().elapsed())
        }
    });

    // Until the peers have found their direct path, which the pings start.
    let echo = b.echo().await;
    let ping = a.bind(ECHO_PORT).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        ping.send_to((b.address(), ECHO_PORT).into(), b"ping")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let paths = a.runtime.ask(PeerPaths).await.unwrap();
        if paths.iter().any(|(_, p)| matches!(p, PeerPath::Direct(_))) {
            break;
        }
        assert!(Instant::now() < deadline, "no direct path: {paths:?}");
    }
    echo.abort();
    let mut stream = a
        .tcp_connect(40000, (b.address(), PORT).into())
        .await
        .unwrap();
    let before = (
        a.runtime.ask(DroppedPackets).await.unwrap().0,
        b.runtime.ask(DroppedPackets).await.unwrap().0,
    );

    let chunk = vec![7u8; 1 << 16];
    let start = Instant::now();
    let mut written = 0;
    while start.elapsed() < MEASURE {
        // A transfer that moves nothing for that long is a fault, not a slow figure: say where it stands.
        if timeout(STALL, stream.write_all(&chunk)).await.is_err() {
            let received = received.load(Ordering::Relaxed);
            panic!(
                "the transfer moved nothing for {STALL:?}, {:?} after it began: {written} bytes written, \
                 {received} received\nsender: {}\nreceiver: {}",
                start.elapsed(),
                where_it_stands(&a).await,
                where_it_stands(&b).await,
            );
        }
        written += chunk.len();
    }
    stream.shutdown().await.unwrap();
    let (bytes, took) = receiver.await.unwrap();
    let dropped = |before: u64, after: u64| after - before;
    let (a_after, b_after) = (
        a.runtime.ask(DroppedPackets).await.unwrap().0,
        b.runtime.ask(DroppedPackets).await.unwrap().0,
    );
    println!(
        "tcp throughput: {:.2} Gbit/s; dropped by the sender: {} to underlay, by the receiver: {} to overlay \
         and {} from underlay",
        bytes as f64 * 8.0 / took.as_secs_f64() / 1e9,
        dropped(before.0.to_underlay, a_after.to_underlay),
        dropped(before.1.to_overlay, b_after.to_overlay),
        dropped(before.1.from_underlay, b_after.from_underlay),
    );

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Packets for a peer without a session yet are dropped, but for a few that wait for the handshake, and
/// that is counted.
#[tokio::test]
async fn what_has_no_session_yet_is_counted() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let (a_id, a_up, _a_down) = a.runtime.ask(NewPacketTunnel).await.unwrap();
    let template = packet(a.address(), b.address());
    let burst = || {
        (0..64)
            .map(|_| PacketMut::from(&template[..]))
            .collect::<Vec<_>>()
    };

    // Until the dataplane knows the peer: before, it has no route for them.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a_up.send((a_id, burst())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let dropped = a.runtime.ask(DroppedPackets).await.unwrap().0;
        if dropped.without_session > 0 {
            // A burst fills the queue, and the rest is dropped.
            assert!(dropped.without_session >= 32, "{dropped:?}");
            break;
        }
        assert!(Instant::now() < deadline, "nothing counted");
    }
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
