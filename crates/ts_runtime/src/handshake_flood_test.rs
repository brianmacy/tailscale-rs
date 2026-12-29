//! A new peer connects while 16 others flood the node with data (#45): its handshake must not be lost to their
//! data in our queues. The others are WireGuard endpoints of their own, each with a session and a socket, so the
//! node gets what 16 peers would send it, sealed for it. They flood from two threads, as the other floods do;
//! `TS_FLOOD_THREADS` sets another number, for a harder flood on a large machine.
//!
//! The test that runs always floods at a rate that the node reads, measured first on the machine that runs it:
//! then what the system drops in the socket's buffer doesn't decide it, and our queues do. Faster than the node
//! reads, the system drops datagrams in that buffer before they are read, handshakes among them, whatever we do
//! after the read: that flood is an ignored test, to measure a machine with:
//!
//! ```sh
//! cargo test --release -p ts_runtime --lib -- --ignored --nocapture a_new_peer_connects_during_a_full_flood
//! ```
//!
//! Another test sends from one of the peers while the node's dataplane stands still, and all of it arrives.

use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use ts_disco_protocol::{Packet, Ping, Pong};
use ts_keys::{DiscoPublicKey, NodeState};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId, Source};

use crate::{
    NewPacketTunnel,
    dataplane::{DroppedPackets, GetDataplane},
    disco::Disco,
    flood_test::{self, ONE_FLOOD},
    test_node::{Relay, TestNode, free_port},
};

/// How many peers flood.
const FLOODERS: u8 = 16;
/// How many new peers connect, one after the other, during the flood.
const NEWCOMERS: u8 = 4;
/// The node, as the peers know it.
const NODE: PeerId = PeerId(1);
/// What a peer waits for the answer to a handshake before it sends another one, as WireGuard does.
const RETRY: Duration = Duration::from_secs(5);
/// How long a handshake may take: an answer to the first message or to the one sent again, after a cookie
/// perhaps. It is one retry with room to spare for a busy machine, and far below the 1 to 8 s seen before.
const AT_MOST: Duration = Duration::from_secs(6);
/// Packets per peer that are sealed and sent at once.
const BATCH: usize = 32;
/// The port that the flood goes to on the node.
const SINK: u16 = 9;
/// How long the test measures what the node reads.
const MEASURE: Duration = Duration::from_secs(2);
/// The share of what the node reads that the test floods with, for room to spare: the node reads all of it.
const SHARE: f64 = 0.7;

/// A peer that the test plays: its keys, its socket, and its WireGuard.
struct Peer {
    id: u8,
    keys: NodeState,
    sock: UdpSocket,
    wireguard: Endpoint,
    /// The node's disco key, to answer its pings.
    node_disco: DiscoPublicKey,
}

impl Peer {
    fn new(id: u8, node: &NodeState) -> Self {
        let keys = NodeState::generate();
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut wireguard = Endpoint::new(keys.node_keys.clone());
        // The handshake that the node uses with a peer of this capability version: with `classical-fallback`,
        // the default is the classical one, which the node doesn't answer for it.
        let mut config = PeerConfig::new(NODE, node.node_keys.public, [0; 32]);
        config.hybrid = true;
        wireguard.upsert_peer(config);
        Self {
            id,
            keys,
            sock,
            wireguard,
            node_disco: node.disco_keys.public,
        }
    }

    fn address(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id)
    }

    /// The peer as control describes it to the node.
    fn describe(&self) -> Value {
        let addresses = [format!("{}/32", self.address())];
        json!({
            "ID": self.id,
            "StableID": format!("n{}", self.id),
            "Name": format!("node{}.example.ts.net.", self.id),
            "User": 1,
            "Cap": 152,
            "Key": self.keys.node_keys.public,
            "DiscoKey": self.keys.disco_keys.public,
            "Addresses": addresses,
            "AllowedIPs": addresses,
            "Endpoints": [self.sock.local_addr().unwrap().to_string()],
        })
    }

    /// `n` UDP packets of about 1,200 bytes from this peer to `to`.
    fn data(&self, to: Ipv4Addr, n: usize) -> Vec<PacketMut> {
        let len = 1200_u16;
        let mut packet = vec![0; len.into()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&self.address().octets());
        packet[16..20].copy_from_slice(&to.octets());
        let sum = !packet[..20]
            .chunks(2)
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum::<u32>();
        let sum = (sum & 0xffff) + (sum >> 16);
        packet[10..12].copy_from_slice(&(sum as u16).to_be_bytes());
        packet[20..22].copy_from_slice(&SINK.to_be_bytes());
        packet[22..24].copy_from_slice(&SINK.to_be_bytes());
        packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
        (0..n).map(|_| PacketMut::from(&packet[..])).collect()
    }

    /// Sends what WireGuard has for the node, and says how many of them begin a handshake.
    fn send(&self, node: SocketAddr, packets: Vec<PacketMut>) -> usize {
        let mut started = 0;
        for packet in packets {
            started += usize::from(packet.as_ref().first() == Some(&1));
            // This fails while the system has no room for more, which a flood is about.
            self.sock.send_to(packet.as_ref(), node).ok();
        }
        started
    }

    /// Answers a disco ping of the node, as a peer does, so that the node finds its path. Says whether `datagram` was disco, and if so, whether it was a
    /// ping that this answered.
    fn pong(&self, datagram: &mut [u8], node: SocketAddr) -> Option<bool> {
        let packet = Packet::from_encrypted_bytes_mut(datagram).ok()?;
        let Ok(packet) = packet.decrypt_in_place(&self.keys.disco_keys.private) else {
            return Some(false);
        };
        let Some(ping) = packet.as_msg::<Ping>() else {
            return Some(false);
        };
        let tx_id = ping.tx_id;
        let pong = Disco::mk_pkt::<Pong>(
            Pong::size(),
            &self.keys.disco_keys,
            &self.node_disco,
            |pong| {
                pong.tx_id = tx_id;
            },
        );
        self.sock.send_to(&pong, node).ok();
        Some(true)
    }

    /// Answers the node's pings that wait in the socket.
    fn pong_all(&self, node: SocketAddr) {
        let mut buf = [0; 2048];
        while let Ok((len, _)) = self.sock.recv_from(&mut buf) {
            self.pong(&mut buf[..len], node);
        }
    }

    /// Makes a session with the node, and says how long it took and how many handshakes it sent.
    fn handshake(
        &mut self,
        node: SocketAddr,
        to: Ipv4Addr,
        give_up: Duration,
    ) -> (Duration, usize) {
        let start = Instant::now();
        let first = self.data(to, 1);
        let mut sent = self.wireguard.send(start, [(NODE, first)]).to_peers;
        let mut started = self.send(node, sent.remove(&NODE).unwrap_or_default());
        self.sock
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut buf = [0; 2048];
        while start.elapsed() < give_up {
            let now = Instant::now();
            let due = self.wireguard.dispatch_events(now).to_peers;
            for (_, packets) in due {
                started += self.send(node, packets);
            }
            let Ok((len, from)) = self.sock.recv_from(&mut buf) else {
                continue;
            };
            if from != node || self.pong(&mut buf[..len], node).is_some() {
                continue;
            }
            // A response or a cookie.
            let kind = buf[0];
            if !matches!(kind, 2 | 3) {
                continue;
            }
            let packet = PacketMut::from(&buf[..len]);
            let answer = self.wireguard.recv(now, Source::Udp(node), [packet]);
            for (_, packets) in answer.to_peers {
                started += self.send(node, packets);
            }
            if kind == 2 {
                return (start.elapsed(), started);
            }
        }
        panic!(
            "peer {}: no session with the node after {give_up:?} and {started} handshakes",
            self.id
        );
    }
}

/// The peers that flood the node, from their threads, until it is dropped.
struct Flood {
    stop: Arc<AtomicBool>,
    sent: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<Vec<Peer>>>,
}

impl Flood {
    /// Floods `at` with the data of `flooders`, at most `rate` packets per second if there is one.
    fn start(mut flooders: Vec<Peer>, at: SocketAddr, to: Ipv4Addr, rate: Option<f64>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(AtomicU64::new(0));
        let threads = std::env::var("TS_FLOOD_THREADS").map_or(flood_test::flooders(), |threads| {
            threads.parse().expect("TS_FLOOD_THREADS is a number")
        });
        let per_thread = flooders.len().div_ceil(threads.max(1));
        let mut handles = vec![];
        while !flooders.is_empty() {
            let mut mine: Vec<_> = flooders.drain(..per_thread.min(flooders.len())).collect();
            let (stop, sent) = (stop.clone(), sent.clone());
            let rate = rate.map(|rate| rate / threads as f64);
            for peer in &mine {
                peer.sock.set_nonblocking(true).unwrap();
            }
            handles.push(std::thread::spawn(move || {
                let started = Instant::now();
                let mut mine_sent = 0_u64;
                while !stop.load(Ordering::Relaxed) {
                    for peer in &mut mine {
                        peer.pong_all(at);
                        let data = peer.data(to, BATCH);
                        let now = Instant::now();
                        let mut out = peer.wireguard.send(now, [(NODE, data)]).to_peers;
                        out.extend(peer.wireguard.dispatch_events(now).to_peers);
                        for (_, packets) in out {
                            mine_sent += packets.len() as u64;
                            sent.fetch_add(packets.len() as u64, Ordering::Relaxed);
                            peer.send(at, packets);
                        }
                    }
                    // Not ahead of the rate: what was sent is due by then.
                    if let Some(rate) = rate {
                        let due = Duration::from_secs_f64(mine_sent as f64 / rate);
                        if let Some(ahead) = due.checked_sub(started.elapsed()) {
                            std::thread::sleep(ahead);
                        }
                    }
                }
                mine
            }));
        }
        Self {
            stop,
            sent,
            threads: handles,
        }
    }

    /// Stops, and hands back the peers.
    fn stop_and_take(mut self) -> Vec<Peer> {
        self.stop.store(true, Ordering::Relaxed);
        core::mem::take(&mut self.threads)
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect()
    }

    /// What the peers sent so far.
    fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }
}

impl Drop for Flood {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

/// The node, the peers that flood with their sessions, and the newcomers, with control's word of all.
struct Setup {
    node: TestNode,
    at: SocketAddr,
    to: Ipv4Addr,
    flooders: Vec<Peer>,
    newcomers: Vec<Peer>,
    _relay: Relay,
}

async fn set_up() -> Setup {
    let relay = Relay::default();
    let us = NodeState::generate();
    let node = TestNode::start(1, us.clone(), free_port().await, &relay).await;
    let to = node.address();
    let at: SocketAddr = (Ipv4Addr::LOCALHOST, node.port).into();

    let flooders: Vec<_> = (2..2 + FLOODERS).map(|id| Peer::new(id, &us)).collect();
    let calm = Peer::new(2 + FLOODERS, &us);
    let newcomers: Vec<_> = (3 + FLOODERS..)
        .take(NEWCOMERS.into())
        .map(|id| Peer::new(id, &us))
        .collect();
    let peers: Vec<_> = flooders
        .iter()
        .chain([&calm])
        .chain(&newcomers)
        .map(Peer::describe)
        .collect();
    node.send(&json!({
        "Node": node.describe(),
        "Peers": peers,
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
    }));

    // The peers that will flood get their sessions, and then one more without a flood, for comparison.
    let (flooders, setup, calm) = tokio::task::spawn_blocking(move || {
        let mut flooders = flooders;
        let mut calm = calm;
        let setup: Vec<_> = flooders
            .iter_mut()
            .map(|peer| peer.handshake(at, to, Duration::from_secs(20)))
            .collect();
        let calm = calm.handshake(at, to, Duration::from_secs(20));
        (flooders, setup, calm)
    })
    .await
    .unwrap();
    println!("the peers that flood took {setup:?}, and one more without a flood {calm:?}");
    Setup {
        node,
        at,
        to,
        flooders,
        newcomers,
        _relay: relay,
    }
}

/// Connects the newcomers one after the other during `flood`, and says what each took, and the flood's rate.
async fn newcomers_during(
    flood: &Flood,
    newcomers: Vec<Peer>,
    at: SocketAddr,
    to: Ipv4Addr,
) -> (f64, Vec<(Duration, usize)>) {
    let started = Instant::now();
    let flooded_from = flood.sent();
    let results = tokio::task::spawn_blocking(move || {
        newcomers
            .into_iter()
            .map(|mut peer| peer.handshake(at, to, RETRY * 3))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let rate = (flood.sent() - flooded_from) as f64 / started.elapsed().as_secs_f64();
    (rate, results)
}

/// During a flood at a rate that the node reads, each newcomer gets its session with its first handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_peer_connects_during_a_flood() {
    let _one = ONE_FLOOD.lock().await;
    let Setup {
        node,
        at,
        to,
        flooders,
        newcomers,
        _relay,
    } = set_up().await;

    // What the node reads of a flood as fast as the peers send: what they sent, less what the system dropped
    // in the socket's buffer. Only Linux tells; macOS's buffer of 7 MiB took all that two threads sent, here.
    let in_socket = async || node.runtime.ask(DroppedPackets).await.unwrap().0.in_socket;
    let full = Flood::start(flooders, at, to, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (sent_from, dropped_from, started) = (full.sent(), in_socket().await, Instant::now());
    tokio::time::sleep(MEASURE).await;
    let took = started.elapsed().as_secs_f64();
    let sent = full.sent() - sent_from;
    let dropped = in_socket().await - dropped_from;
    let flooders = full.stop_and_take();
    let (sent, reads) = (
        sent as f64 / took,
        sent.saturating_sub(dropped) as f64 / took,
    );
    assert!(reads > 0.0, "the node read nothing of {sent:.0} packets/s");
    let rate = reads * SHARE;
    println!(
        "the peers sent {sent:.0} packets/s and the node read {reads:.0}: the flood is {rate:.0}"
    );

    let flood = Flood::start(flooders, at, to, Some(rate));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (rate, results) = newcomers_during(&flood, newcomers, at, to).await;
    drop(flood);
    println!(
        "during a flood of {rate:.0} packets/s from {FLOODERS} peers, newcomers took (time, \
         handshakes sent): {results:?}"
    );
    for (took, started) in results {
        assert!(
            took < AT_MOST && started == 1,
            "{took:?} and {started} handshakes"
        );
    }
}

/// During a flood as fast as the peers send, each newcomer gets its session in [`AT_MOST`], with at most two
/// handshakes. Faster than the node reads, the system drops datagrams in the socket's buffer before they are
/// read, handshakes among them; what it drops depends on the machine, so this is run by hand (see above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "faster than the node reads; the system's drops decide it: run it by hand on a machine to measure"]
async fn a_new_peer_connects_during_a_full_flood() {
    let _one = ONE_FLOOD.lock().await;
    let Setup {
        node: _node,
        at,
        to,
        flooders,
        newcomers,
        _relay,
    } = set_up().await;
    let flood = Flood::start(flooders, at, to, None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (rate, results) = newcomers_during(&flood, newcomers, at, to).await;
    drop(flood);
    println!(
        "during a flood of {rate:.0} packets/s from {FLOODERS} peers, newcomers took (time, \
         handshakes sent): {results:?}"
    );
    for (took, started) in results {
        assert!(
            took < AT_MOST && started <= 2,
            "{took:?} and {started} handshakes"
        );
    }
}

/// How many packets [`Peer::data`] makes that one large read can bring: with their WireGuard headers nearly the
/// 2 MiB that a call takes with GRO.
const ONE_READ: usize = 1_600;

/// While the dataplane stands still, for longer than the socket's reader waits for room, a peer sends what one
/// large read can bring. The reader has room for all of it in the peer's lane: it doesn't stand with what it read in
/// hand while more comes to a socket that nobody reads, and nothing is lost there or dropped by us.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_read_has_room_while_the_dataplane_stands_still() {
    let _one = ONE_FLOOD.lock().await;
    let Setup {
        node,
        at,
        to,
        mut flooders,
        _relay,
        ..
    } = set_up().await;
    let (_, _up, mut tunnel) = node.runtime.ask(NewPacketTunnel).await.unwrap();
    let dataplane = node.runtime.ask(GetDataplane).await.unwrap();
    let mut peer = flooders.remove(0);

    let held = dataplane.inner().await;
    let data = peer.data(to, ONE_READ);
    let sealed = peer.wireguard.send(Instant::now(), [(NODE, data)]).to_peers;
    let sealed: Vec<_> = sealed.into_values().flatten().collect();
    assert_eq!(sealed.len(), ONE_READ);
    // A few at a time, so that the smallest buffer that a system gives holds them until they are read.
    for some in sealed.chunks(16) {
        for packet in some {
            peer.sock.send_to(packet.as_ref(), at).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(held);

    let mut arrived = 0;
    while arrived < ONE_READ
        && let Ok(Some(packets)) = tokio::time::timeout(Duration::from_secs(2), tunnel.recv()).await
    {
        arrived += packets.len();
    }
    let dropped = node.runtime.ask(DroppedPackets).await.unwrap().0;
    assert_eq!(arrived, ONE_READ, "{dropped:?}");
}
