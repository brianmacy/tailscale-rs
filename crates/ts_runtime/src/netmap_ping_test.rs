//! How long pings take while control sends a full netmap of 1,000 peers, against without (#36): node A pings
//! node B's echo every 10 ms over their direct path, first while nothing else happens, then while control sends A
//! a netmap with B and 999 other peers every 500 ms, one of those peers moving each time. A measurement, to run
//! in release mode:
//!
//! `cargo test --release -p ts_runtime --lib -- --ignored --nocapture pings_during_full_netmaps`
//!
//! And what path messages cost with 1,000 active peers, B among them: `pings_beside_active_peers`. The others only
//! answer disco pings, from a socket each, so it needs `ulimit -n 4096`.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use ts_dataplane::async_tokio::ActivePeers;
use ts_disco_protocol::{Packet, Ping, Pong};
use ts_keys::{DiscoKeyPair, NodeKeyPair, NodeState};
use ts_transport::PeerId;

use crate::{
    cpu_gate_test::cpu_time,
    disco::Disco,
    path_discoverer::{PeerPath, PeerPaths},
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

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

/// The peers besides B, as far as path discovery sees them: each answers disco pings on a loopback port of its own.
/// They run in a thread of their own, whose processor time is told apart.
struct Answerers {
    ports: Vec<u16>,
    /// Whether every second one is silent.
    half_silent: Arc<AtomicBool>,
    /// The processor time of their thread, in ns.
    cpu: Arc<AtomicU64>,
    /// How many pings they have answered.
    answered: Arc<AtomicU64>,
}

/// The processor time that this thread has used so far.
fn thread_cpu_ns() -> u64 {
    let mut time = core::mem::MaybeUninit::<libc::timespec>::zeroed();
    // SAFETY: `clock_gettime` fills in the struct that it is given, which lives until it returns.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, time.as_mut_ptr()) };
    assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: it succeeded, so the struct is filled in.
    let time = unsafe { time.assume_init() };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

impl Answerers {
    async fn start(keys: Vec<DiscoKeyPair>) -> Self {
        let half_silent = Arc::new(AtomicBool::new(false));
        let (cpu, answered) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let state = (half_silent.clone(), cpu.clone(), answered.clone());
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                for (i, keys) in keys.into_iter().enumerate() {
                    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
                    let sock = sock.expect("a socket for each peer: `ulimit -n 4096`");
                    tx.send(sock.local_addr().unwrap().port()).unwrap();
                    let (half_silent, _, answered) = state.clone();
                    tokio::spawn(async move {
                        let mut buf = [0; 2048];
                        loop {
                            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                            if i % 2 == 0 && half_silent.load(Ordering::Relaxed) {
                                continue;
                            }
                            let Ok(packet) = Packet::from_encrypted_bytes_mut(&mut buf[..n]) else {
                                continue;
                            };
                            let packet = packet.decrypt_in_place(&keys.private).unwrap();
                            let Some(ping) = packet.as_msg::<Ping>() else {
                                continue;
                            };
                            let pong = Disco::mk_pkt::<Pong>(
                                Pong::size(),
                                &keys,
                                packet.sender_pubkey(),
                                |pong| {
                                    pong.tx_id = ping.tx_id;
                                    pong.src = from.into();
                                },
                            );
                            sock.send_to(&pong, from).await.unwrap();
                            answered.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
                drop(tx);
                loop {
                    state.1.store(thread_cpu_ns(), Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        });
        let mut ports = vec![];
        while let Some(port) = rx.recv().await {
            ports.push(port);
        }
        Self {
            ports,
            half_silent,
            cpu,
            answered,
        }
    }
}

/// How many peers `node` reaches directly.
async fn direct_paths(node: &TestNode) -> usize {
    let paths = node.runtime.ask(PeerPaths).await.unwrap();
    let direct = paths
        .iter()
        .filter(|(_, p)| matches!(p, PeerPath::Direct(_)));
    direct.count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn pings_beside_active_peers() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let keys: Vec<_> = (1..PEERS).map(|_| DiscoKeyPair::random()).collect();
    let others = Answerers::start(keys.clone()).await;
    assert_eq!(others.ports.len(), keys.len());
    let home = b.describe()["HomeDERP"].clone();
    let peers: Vec<_> = (0..PEERS - 1)
        .map(|i| {
            let mut peer = other_peer(i, &NodeKeyPair::random(), 0, &home);
            peer["DiscoKey"] = json!(keys[i as usize].public);
            peer["Endpoints"] = json!([format!("127.0.0.1:{}", others.ports[i as usize])]);
            peer
        })
        .collect();
    a.send(&netmap(&a, &b, &peers));
    b.knows(&a);
    let _echo = b.echo().await;
    let up = pings(&a, &b, 1000).await;
    assert!(spread(up).0 < Duration::from_secs(1), "no path");

    // They are only said to be active: traffic to them would add its handshakes to what is measured.
    let env = a.env().await;
    let id = |key: &ts_keys::DiscoPublicKey| -> PeerId {
        let peers = &env
            .kv_store()
            .begin_ro_transaction(crate::peer_tracker::KV_OWNER)
            .Peers;
        let ids: Option<Vec<PeerId>> = peers
            .indexes()
            .disco_key
            .with(key, |peers| peers.map(|(id, _)| *id).collect());
        ids.unwrap()[0]
    };
    let active: ActivePeers = Arc::new(
        keys.iter()
            .map(|keys| &keys.public)
            .chain([&b.keys.disco_keys.public])
            .map(id)
            .collect(),
    );
    assert_eq!(active.len(), PEERS as usize);

    let phases: [(&str, usize); 6] = [
        ("1 active", 1),
        ("the others become active", 1000),
        ("1,000 active", 1000),
        ("1,000 active, again", 1000),
        ("half of them fall silent", 500),
        ("and answer again", 1000),
    ];
    for (i, (what, paths)) in phases.into_iter().enumerate() {
        let before = (
            cpu_time(),
            others.cpu.load(Ordering::Relaxed),
            others.answered.load(Ordering::Relaxed),
        );
        match i {
            1 => env.publish::<ActivePeers>(active.clone()).await.unwrap(),
            4 => others.half_silent.store(true, Ordering::Relaxed),
            5 => others.half_silent.store(false, Ordering::Relaxed),
            _ => {}
        }
        let times = pings(&a, &b, 1001 + i as u16).await;
        let theirs = Duration::from_nanos(others.cpu.load(Ordering::Relaxed) - before.1);
        let ours = (cpu_time() - before.0).saturating_sub(theirs);
        let answered = others.answered.load(Ordering::Relaxed) - before.2;
        let lost = times
            .iter()
            .filter(|t| **t >= Duration::from_secs(1))
            .count();
        let max = *times.iter().max().unwrap();
        let n = times.len();
        let (median, p99) = spread(times);
        let direct = direct_paths(&a).await;
        println!(
            "{what}: {n} pings, lost {lost}, median {median:?}, p99 {p99:?}, max {max:?}; processor {:.2} % of a core \
             (the others' {:.2} %), {answered} disco pings answered, {direct} direct paths, expected {paths}",
            ours.as_secs_f64() / PHASE.as_secs_f64() * 100.0,
            theirs.as_secs_f64() / PHASE.as_secs_f64() * 100.0,
        );
    }
}
