//! Running dataplanes: one node, A, with peers whose packets reach it as a socket's reading task would hand
//! them over.

use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    async_tokio::{Arrivals, Backpressure, DataPlane, FromOverlay, Rx, ToOverlay, ToUnderlay, Tx},
    overlay_router::{inbound, outbound},
};
use ts_packet::PacketMut;
use ts_packetfilter::{BTreeFilter, DstMatch, IpProto, Rule, SrcMatch};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

pub const PATIENCE: Duration = Duration::from_secs(5);

pub struct Node {
    pub dp: Arc<DataPlane>,
    pub key: NodeKeyPair,
    pub addr: IpNet,
    pub underlay: UnderlayTransportId,
    pub overlay_id: OverlayTransportId,
    pub up: Tx<FromOverlay>,
    pub down: Rx<ToOverlay>,
    pub arrivals: Arrivals,
}

/// A node, and what it sends to its underlay.
pub async fn node(addr: &str) -> (Node, Rx<ToUnderlay>) {
    let key = NodeKeyPair::random();
    let (dp, ..) = DataPlane::new(key.clone());
    let dp = Arc::new(dp);
    let (underlay, sent, arrivals) = dp.new_underlay_transport(Backpressure::Wait).await;
    let (overlay_id, up, down) = dp.new_overlay_transport().await;
    let node = Node {
        dp,
        key,
        addr: addr.parse().unwrap(),
        underlay,
        overlay_id,
        up,
        down,
        arrivals,
    };
    (node, sent)
}

/// Makes `peers` the peers of `node`, each with its id.
pub async fn configure(node: &Node, peers: &[(PeerId, &Node)]) {
    let mut inner = node.dp.inner().await;
    let mut out = ts_bart::Table::default();
    let mut src = ts_bart::Table::default();
    let mut inb = ts_bart::Table::default();
    for (id, peer) in peers {
        inner.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
            ts_tunnel::PeerId(id.0),
            peer.key.public,
            [0u8; 32],
        ));
        out.insert(peer.addr, outbound::RouteAction::Wireguard(*id));
        src.insert(peer.addr, *id);
        inner
            .ur_out
            .table
            .insert(*id, (node.underlay, DynEndpoint::derp(peer.key.public)));
    }
    inb.insert(node.addr, inbound::RouteAction::ToOverlay(node.overlay_id));
    inner.or_out.swap(out);
    inner.or_in.swap(inb);
    inner.set_source_filter(Arc::new(src));
    let mut filter = BTreeFilter::new();
    filter.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: peers.iter().map(|(_, peer)| peer.addr).collect(),
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec![node.addr],
            }],
        }],
    );
    inner.packet_filter = Arc::new(filter);
}

/// A UDP packet from `src` to `dst`, about 1200 bytes long, that carries `seq` first and `marker` last.
pub fn packet(src: &Node, dst: &Node, marker: u8, seq: u16) -> PacketMut {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.addr.addr(), dst.addr.addr()) else {
        unreachable!("v4");
    };
    let builder = etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64).udp(40000, 53000);
    let mut payload = [marker; 1200];
    payload[..2].copy_from_slice(&seq.to_be_bytes());
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();
    PacketMut::from(&out[..])
}

/// The marker and the sequence number of a packet made by [`packet`], as it arrives.
pub fn marked(packet: &PacketMut) -> (u8, u16) {
    let bytes = packet.as_ref();
    let payload = &bytes[bytes.len() - 1200..];
    (payload[1199], u16::from_be_bytes([payload[0], payload[1]]))
}

/// A batch of `n` from `src` to `dst`, marked, numbered from `first`.
pub fn batch(
    src: &Node,
    dst: &Node,
    marker: u8,
    first: u16,
    n: usize,
) -> (OverlayTransportId, Vec<PacketMut>) {
    (
        src.overlay_id,
        (first..)
            .take(n)
            .map(|seq| packet(src, dst, marker, seq))
            .collect(),
    )
}

/// Where a node's sent packets are kept instead of being handed over, while it is `Some`.
pub type Held = Arc<Mutex<Option<Vec<PacketMut>>>>;

/// Hands what a node sends to the node whose key its endpoint names, as a socket's reading task would, and
/// counts the packets handed over; or keeps them in `held`, while that is `Some`.
pub fn forward(
    mut sent: Rx<ToUnderlay>,
    me: ts_tunnel::NodePublicKey,
    to: Vec<(ts_tunnel::NodePublicKey, Arrivals, UnderlayTransportId)>,
    handed: Arc<AtomicUsize>,
    held: Held,
) {
    let me = DynEndpoint::derp(me);
    tokio::spawn(async move {
        while let Some((ep, packets)) = sent.recv().await {
            if let Some(held) = held.lock().unwrap().as_mut() {
                held.extend(packets);
                continue;
            }
            if let Some((_, arrivals, underlay)) =
                to.iter().find(|(key, ..)| ep == DynEndpoint::derp(*key))
            {
                let n = packets.len();
                arrivals
                    .receive((*underlay, me.clone(), packets))
                    .expect("the dataplane is there");
                handed.fetch_add(n, Ordering::Relaxed);
            }
        }
    });
}

/// Waits until `count` is at least `at_least`.
pub async fn all_read(
    count: Arc<AtomicUsize>,
    at_least: usize,
) -> Result<(), tokio::time::error::Elapsed> {
    tokio::time::timeout(PATIENCE, async move {
        while count.load(Ordering::Relaxed) < at_least {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

/// What arrives at `down` within `wait` of the last, as marker and sequence number, in order.
pub async fn arrived(down: &mut Rx<ToOverlay>, wait: Duration) -> Vec<(u8, u16)> {
    let mut got = vec![];
    while let Ok(Some(batch)) = tokio::time::timeout(wait, down.recv()).await {
        got.extend(batch.iter().map(marked));
    }
    got
}

/// How many of `got` have `marker`.
pub fn count(got: &[(u8, u16)], marker: u8) -> usize {
    got.iter().filter(|(m, _)| *m == marker).count()
}

/// Node A, at 100.64.0.1, and `n` peers, at 100.64.0.2 and on, with ids from 1, sessions up, and A running.
pub struct Star {
    pub a: Node,
    pub peers: Vec<Node>,
    /// What each peer's packets handed over to A, by peer.
    pub handed: Vec<Arc<AtomicUsize>>,
    /// Where each peer's sent packets can be held, by peer.
    pub held: Vec<Held>,
    pub a_running: tokio::task::JoinHandle<core::convert::Infallible>,
}

/// See [`Star`]. The peers' markers are `b'b'`, `b'c'` and on.
pub async fn star(n: usize) -> Star {
    let (mut a, a_sent) = node("100.64.0.1/32").await;
    let mut peers = vec![];
    let mut sents = vec![];
    for i in 0..n {
        let (peer, sent) = node(&format!("100.64.0.{}/32", i + 2)).await;
        peers.push(peer);
        sents.push(sent);
    }
    let ids: Vec<_> = (1..=n as u32).map(PeerId).collect();
    configure(
        &a,
        &ids.iter().copied().zip(peers.iter()).collect::<Vec<_>>(),
    )
    .await;
    for peer in &peers {
        configure(peer, &[(PeerId(1), &a)]).await;
    }

    let to_peers = peers
        .iter()
        .map(|peer| (peer.key.public, peer.arrivals.clone(), peer.underlay))
        .collect();
    forward(
        a_sent,
        a.key.public,
        to_peers,
        Default::default(),
        Default::default(),
    );
    let mut handed = vec![];
    let mut held = vec![];
    for (peer, sent) in peers.iter().zip(sents) {
        let (count, hold): (Arc<AtomicUsize>, Held) = Default::default();
        let to_a = vec![(a.key.public, a.arrivals.clone(), a.underlay)];
        forward(sent, peer.key.public, to_a, count.clone(), hold.clone());
        handed.push(count);
        held.push(hold);
    }
    let a_running = tokio::spawn(a.dp.clone().run());
    for peer in &peers {
        tokio::spawn(peer.dp.clone().run());
    }

    tokio::time::timeout(PATIENCE, async {
        let mut seen = vec![false; n];
        while seen.contains(&false) {
            for (i, peer) in peers.iter().enumerate() {
                if !seen[i] {
                    peer.up
                        .send(batch(peer, &a, marker(i), 0, 1))
                        .await
                        .unwrap();
                }
            }
            for (m, _) in arrived(&mut a.down, Duration::from_millis(200)).await {
                if let Some(i) = (0..n).find(|i| marker(*i) == m) {
                    seen[i] = true;
                }
            }
        }
    })
    .await
    .expect("all sessions come up");
    Star {
        a,
        peers,
        handed,
        held,
        a_running,
    }
}

/// The marker of the `i`th peer of a [`Star`].
pub fn marker(i: usize) -> u8 {
    b'b' + i as u8
}

/// Stops A's run, so that it takes nothing from its lanes.
pub async fn stop(running: tokio::task::JoinHandle<core::convert::Infallible>) {
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}

/// Keeps what is sent to `held` from now on, instead of handing it over.
pub fn hold(held: &Held) {
    *held.lock().unwrap() = Some(vec![]);
}

/// Takes what `held` has once it has at least `n` packets, and stops holding.
pub async fn take_held(held: &Held, n: usize) -> Vec<PacketMut> {
    tokio::time::timeout(PATIENCE, async {
        loop {
            {
                let mut held = held.lock().unwrap();
                if held.as_ref().is_some_and(|packets| packets.len() >= n) {
                    return held.take().unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the peer sends them")
}
