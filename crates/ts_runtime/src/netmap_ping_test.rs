//! How long pings take while control sends a full netmap of 1,000 peers, against without (#36): node A pings
//! node B's echo every 10 ms over their direct path, first while nothing else happens, then while control sends A
//! a netmap with B and 999 other peers every 500 ms, one of those peers moving each time. A measurement, to run
//! in release mode:
//!
//! `cargo test --release -p ts_runtime --lib -- --ignored --nocapture pings_during_full_netmaps`

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time::timeout;
use ts_keys::{NodeKeyPair, NodeState};

use crate::test_node::{ECHO_PORT, Relay, TestNode, free_port};

/// How many peers the netmap has, B among them.
const PEERS: u32 = 1000;
/// How long each phase pings.
const PHASE: Duration = Duration::from_secs(10);
/// How often a ping goes.
const EVERY: Duration = Duration::from_millis(10);
/// How often control sends the netmap.
const NETMAPS: Duration = Duration::from_millis(500);

/// One of the other peers, as control describes it, in its `round`'s place, with the home region `home`.
fn other_peer(i: u32, key: &NodeKeyPair, round: u32, home: &Value) -> Value {
    let addresses = [
        format!("100.65.{}.{}/32", i / 256, i % 256),
        format!("fd7a:115c:a1e0::1:{i:x}/128"),
    ];
    let port = 20_000 + (i + round) % 1000;
    json!({
        "ID": 1000 + i,
        "StableID": format!("n-other-{i}"),
        "Name": format!("other{i}.example.ts.net."),
        "User": 1,
        "Cap": 152,
        "Key": key.public,
        "DiscoKey": ts_keys::DiscoKeyPair::random().public,
        "Addresses": addresses,
        "AllowedIPs": addresses,
        "HomeDERP": home,
        "Endpoints": [format!("192.0.2.{}:{port}", i % 250 + 1)],
    })
}

/// The netmap that A gets, with B and the others.
fn netmap(a: &TestNode, b: &TestNode, others: &[Value]) -> Value {
    let mut peers = vec![b.describe()];
    peers.extend_from_slice(others);
    json!({
        "Node": a.describe(),
        "Peers": peers,
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
    })
}

/// The round trips of pings from A to B every [`EVERY`] for [`PHASE`]; a ping lost counts as the longest.
async fn pings(a: &TestNode, b: &TestNode, port: u16) -> Vec<Duration> {
    let sock = a.bind(port).await;
    let remote = (b.address(), ECHO_PORT).into();
    let end = Instant::now() + PHASE;
    let mut times = vec![];
    let mut seq = 0u32;
    while Instant::now() < end {
        seq += 1;
        let sent = Instant::now();
        sock.send_to(remote, &seq.to_be_bytes()).await.unwrap();
        let answer = timeout(Duration::from_secs(1), async {
            loop {
                let (_, packet) = sock.recv_from_bytes().await.unwrap();
                if packet[..] == seq.to_be_bytes() {
                    return;
                }
            }
        });
        times.push(match answer.await {
            Ok(()) => sent.elapsed(),
            Err(_) => Duration::from_secs(1),
        });
        tokio::time::sleep_until((sent + EVERY).into()).await;
    }
    times
}

/// The median and the 99th percentile.
fn spread(mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort();
    (times[times.len() / 2], times[times.len() * 99 / 100])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn pings_during_full_netmaps() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let keys: Vec<_> = (0..PEERS - 1).map(|_| NodeKeyPair::random()).collect();
    let home = b.describe()["HomeDERP"].clone();
    let others = |round| -> Vec<Value> {
        (0..PEERS - 1)
            .map(|i| other_peer(i, &keys[i as usize], round, &home))
            .collect()
    };
    a.send(&netmap(&a, &b, &others(0)));
    b.knows(&a);
    let _echo = b.echo().await;
    // Until the path is up, and the first netmap is taken in.
    let up = pings(&a, &b, 1000).await;
    assert!(spread(up).0 < Duration::from_secs(1), "no path");

    let quiet = pings(&a, &b, 1001).await;

    let sending = async {
        let mut round = 1;
        loop {
            let started = Instant::now();
            a.send(&netmap(&a, &b, &others(round)));
            round += 1;
            tokio::time::sleep_until((started + NETMAPS).into()).await;
        }
    };
    let busy = tokio::select! {
        busy = pings(&a, &b, 1002) => busy,
        () = sending => unreachable!(),
    };

    for (what, times) in [("without netmaps", quiet), ("during full netmaps", busy)] {
        let n = times.len();
        let lost = times
            .iter()
            .filter(|t| **t >= Duration::from_secs(1))
            .count();
        let (median, p99) = spread(times);
        println!("{PEERS} peers, pings {what}: {n}, lost {lost}, median {median:?}, p99 {p99:?}");
    }
}
