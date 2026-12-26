//! A node that a peer floods faster than it takes the packets still hears the others: what the system would drop
//! in its full socket, whatever it is, the node drops itself, and only data.
//!
//! On macOS only. On Linux, with both nodes in one process, the node's reader runs out of CPU before its tunnel
//! holds it up, and the system drops what it can't read, with this change or without: the socket's buffer is
//! 416 KiB there without `CAP_NET_ADMIN`, and the flood fills it at once. That it is half full is told on Linux, too,
//! which `udp`'s tests check.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::net::UdpSocket;
use ts_keys::NodeState;
use ts_packet::PacketMut;

use crate::{
    NewPacketTunnel, Runtime,
    dataplane::DroppedPackets,
    flood_test::{ONE_FLOOD, answers},
    path_discoverer::{PeerPath, PeerPaths},
    test_node::{Relay, TestNode, free_port},
    throughput_test::packet,
};

/// How many pings the other peer sends during the flood.
const PINGS: usize = 20;

/// The longest the answers may take, in the middle: so long as A's socket is kept from filling up. When it did, they
/// took 145 to 195 ms on a laptop, close to the 200 ms after which a ping counts as lost, and some were. Now they
/// take about 70 ms.
const ANSWERED_WITHIN: Duration = Duration::from_millis(120);

/// B floods A over their direct path, and A's packet tunnel is read slowly, so that A's reader waits for room and
/// its socket fills. Another peer's pings to that socket are all answered meanwhile, and not much later than
/// without the flood: the data that doesn't fit is dropped by A, rather than whatever comes by the system.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_get_through_a_flood() {
    let _one = ONE_FLOOD.lock().await;
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    // C is A's peer, but doesn't know of A: its pings come from a socket of the test, with its keys.
    let c = TestNode::start(3, NodeState::generate(), free_port().await, &relay).await;
    let other_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ports = json!({"First": 0, "Last": u16::MAX});
    a.send(&json!({
        "Node": a.describe(),
        "Peers": [b.describe(), c.describe()],
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": ports}]}],
    }));
    b.knows(&a);
    let (_, _a_up, mut a_down) = a.runtime.ask(NewPacketTunnel).await.unwrap();
    let (b_id, b_up, _b_down) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let template = packet(b.address(), a.address());
    let to_a = move || PacketMut::from(&template[..]);

    // Until B's packets arrive over the direct path.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        b_up.send((b_id, vec![to_a()])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut arrived = false;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(1), a_down.recv()).await
        {
            arrived = true;
        }
        let paths = b.runtime.ask(PeerPaths).await.unwrap();
        if arrived && paths.iter().any(|(_, p)| matches!(p, PeerPath::Direct(_))) {
            break;
        }
        assert!(Instant::now() < deadline, "no direct path: {paths:?}");
    }
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, a.port));
    let first = Instant::now() + Duration::from_secs(10);
    while !answers(&other_sock, node, &c.keys.disco_keys, &a.keys).await {
        assert!(Instant::now() < first, "no answer before the flood");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let flood = {
        let stop = stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let batch = (0..64).map(|_| to_a()).collect();
                b_up.send((b_id, batch)).await.unwrap();
            }
        })
    };
    // A takes a batch every 5 ms, far less than B sends.
    let reader = tokio::spawn(async move {
        while let Some(_batch) = a_down.recv().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = a.runtime.ask(DroppedPackets).await.unwrap().0;
    // How long each answer took, if it came.
    let mut took = vec![];
    for _ in 0..PINGS {
        let sent = Instant::now();
        if answers(&other_sock, node, &c.keys.disco_keys, &a.keys).await {
            took.push(sent.elapsed());
        }
    }
    let answered = took.len();
    let after = a.runtime.ask(DroppedPackets).await.unwrap().0;
    stop.store(true, Ordering::Relaxed);
    flood.await.unwrap();
    reader.abort();
    for node in [&a, &b, &c] {
        Runtime::stop(&node.runtime).await;
    }
    assert_eq!(answered, PINGS, "dropped {before:?} -> {after:?}");
    took.sort();
    let middle = took[PINGS / 2];
    assert!(middle < ANSWERED_WITHIN, "took {took:?}");
}
