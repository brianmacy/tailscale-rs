//! Raw IP packets put into one node's overlay transport come out of the other's, through real
//! WireGuard sessions. This is the contract that an embedder's packet tunnel (a TUN device or a
//! macOS packet tunnel) relies on.

#![cfg(feature = "async_tokio")]

use std::{net::IpAddr, sync::Arc, time::Duration};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    async_tokio::{Backpressure, DataPlane, FromOverlay, Rx, ToOverlay, Tx},
    overlay_router::{inbound, outbound},
};
use ts_packet::PacketMut;
use ts_packetfilter::{BTreeFilter, DstMatch, IpProto, Rule, SrcMatch};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId};
use ts_tunnel::NodeKeyPair;

const PATIENCE: Duration = Duration::from_secs(5);

struct Node {
    overlay_id: OverlayTransportId,
    up: Tx<FromOverlay>,
    down: Rx<ToOverlay>,
}

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

/// Sets up `dp` as `me`, with one peer: `them`.
async fn configure(
    dp: &DataPlane,
    me: [IpNet; 2],
    them: [IpNet; 2],
    their_key: &NodeKeyPair,
    underlay: ts_transport::UnderlayTransportId,
) -> Node {
    let (overlay_id, up, down) = dp.new_overlay_transport().await;
    let peer = PeerId(1);
    let mut inner = dp.inner().await;
    inner.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
        ts_tunnel::PeerId(peer.0),
        their_key.public,
        [0u8; 32],
    ));

    let mut out = ts_bart::Table::default();
    let mut src = ts_bart::Table::default();
    let mut inb = ts_bart::Table::default();
    for addr in them {
        out.insert(addr, outbound::RouteAction::Wireguard(peer));
        src.insert(addr, peer);
    }
    for addr in me {
        inb.insert(addr, inbound::RouteAction::ToOverlay(overlay_id));
    }
    inner.or_out.swap(out);
    inner.or_in.swap(inb);
    inner.set_source_filter(Arc::new(src));
    inner
        .ur_out
        .table
        .insert(peer, (underlay, DynEndpoint::derp(their_key.public)));
    let mut filter = BTreeFilter::new();
    filter.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: them.to_vec(),
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: me.to_vec(),
            }],
        }],
    );
    inner.packet_filter = Arc::new(filter);

    Node {
        overlay_id,
        up,
        down,
    }
}

fn udp(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
    let builder = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            etherparse::PacketBuilder::ipv6(s.octets(), d.octets(), 64)
        }
        _ => unreachable!("one family"),
    }
    .udp(40000, 53000);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

/// Two dataplanes with an underlay of two channels between them, running, each with the other as its peer.
async fn connected() -> (Node, Node) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a, ..) = DataPlane::new(a_key.clone());
    let (b, ..) = DataPlane::new(b_key.clone());
    let (a, b) = (Arc::new(a), Arc::new(b));

    // An underlay of two channels: what A sends arrives at B, and back.
    let (a_under, mut a_sent, a_received) = a.new_underlay_transport(Backpressure::Wait).await;
    let (b_under, mut b_sent, b_received) = b.new_underlay_transport(Backpressure::Wait).await;
    let a_pub = a_key.public;
    let b_pub = b_key.public;
    tokio::spawn(async move {
        while let Some((_, packets)) = a_sent.recv().await {
            if b_received
                .send((b_under, DynEndpoint::derp(a_pub), packets))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some((_, packets)) = b_sent.recv().await {
            if a_received
                .send((a_under, DynEndpoint::derp(b_pub), packets))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let a_addrs = [net("100.64.0.1/32"), net("fd7a:115c:a1e0::1/128")];
    let b_addrs = [net("100.64.0.2/32"), net("fd7a:115c:a1e0::2/128")];
    let a_node = configure(&a, a_addrs, b_addrs, &b_key, a_under).await;
    let b_node = configure(&b, b_addrs, a_addrs, &a_key, b_under).await;

    for dp in [a.clone(), b.clone()] {
        tokio::spawn(async move { dp.run().await });
    }

    (a_node, b_node)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_packets_cross_wireguard_between_overlays() {
    let (a_node, mut b_node) = connected().await;

    for (src, dst) in [
        ("100.64.0.1", "100.64.0.2"),
        ("fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2"),
    ] {
        let sent = udp(
            src.parse().unwrap(),
            dst.parse().unwrap(),
            b"hello over the tunnel",
        );
        // The first packet starts the handshake; send until one arrives.
        let arrived = tokio::time::timeout(PATIENCE, async {
            loop {
                let mut packet = PacketMut::new(0);
                packet.extend_from_slice(&sent);
                a_node
                    .up
                    .send((a_node.overlay_id, vec![packet]))
                    .await
                    .unwrap();
                if let Ok(Some(batch)) =
                    tokio::time::timeout(Duration::from_millis(200), b_node.down.recv()).await
                {
                    return batch;
                }
            }
        })
        .await
        .expect("a packet arrives");
        assert_eq!(arrived.len(), 1);
        assert_eq!(arrived[0].as_ref(), sent.as_slice(), "{src} -> {dst}");
    }

    // A packet to an address that no peer has is dropped, not delivered anywhere.
    let mut stray = PacketMut::new(0);
    stray.extend_from_slice(&udp(
        "100.64.0.1".parse().unwrap(),
        "100.64.0.9".parse().unwrap(),
        b"nobody",
    ));
    a_node
        .up
        .send((a_node.overlay_id, vec![stray]))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), b_node.down.recv())
            .await
            .is_err()
    );
}

/// A batch larger than a crypto chunk is sealed and opened in parts, on several workers at once where there
/// are cores to spare, which finish in any order. Its packets still arrive, all of them and in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_batch_arrives_whole_and_in_order() {
    let (a_node, mut b_node) = connected().await;
    let (src, dst) = ("100.64.0.1".parse().unwrap(), "100.64.0.2".parse().unwrap());
    let packet = |i: u32| {
        let mut packet = PacketMut::new(0);
        packet.extend_from_slice(&udp(src, dst, &i.to_be_bytes()));
        packet
    };

    // Until the session is up.
    tokio::time::timeout(PATIENCE, async {
        loop {
            a_node
                .up
                .send((a_node.overlay_id, vec![packet(u32::MAX)]))
                .await
                .unwrap();
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(200), b_node.down.recv()).await
            {
                return;
            }
        }
    })
    .await
    .expect("the session comes up");
    while tokio::time::timeout(Duration::from_millis(200), b_node.down.recv())
        .await
        .is_ok()
    {}

    const N: u32 = 300;
    for round in 0..20 {
        let batch = (0..N).map(packet).collect();
        a_node.up.send((a_node.overlay_id, batch)).await.unwrap();
        let mut arrived = vec![];
        while arrived.len() < N as usize {
            let batch = tokio::time::timeout(PATIENCE, b_node.down.recv())
                .await
                .expect("the rest arrives")
                .unwrap();
            arrived.extend(batch.iter().map(|p| {
                let payload = &p.as_ref()[p.len() - 4..];
                u32::from_be_bytes(payload.try_into().unwrap())
            }));
        }
        assert_eq!(arrived, (0..N).collect::<Vec<_>>(), "round {round}");
    }
}

/// A batch cut into chunks to be sealed and opened goes on as one again, once its chunks are done: one GSO
/// train to the underlay, and one write to the overlay, within which its segments can be joined. B getting
/// one batch shows both, as each that A sent would be opened and passed on alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_in_chunks_goes_on_whole() {
    let (a_node, mut b_node) = connected().await;
    let (src, dst) = ("100.64.0.1".parse().unwrap(), "100.64.0.2".parse().unwrap());
    let packet = |i: u32| {
        let mut packet = PacketMut::new(0);
        packet.extend_from_slice(&udp(src, dst, &i.to_be_bytes()));
        packet
    };

    // Until the session is up.
    tokio::time::timeout(PATIENCE, async {
        loop {
            a_node
                .up
                .send((a_node.overlay_id, vec![packet(u32::MAX)]))
                .await
                .unwrap();
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(200), b_node.down.recv()).await
            {
                return;
            }
        }
    })
    .await
    .expect("the session comes up");
    while tokio::time::timeout(Duration::from_millis(200), b_node.down.recv())
        .await
        .is_ok()
    {}

    for round in 0..20 {
        a_node
            .up
            .send((a_node.overlay_id, (0..64).map(packet).collect()))
            .await
            .unwrap();
        let batch = tokio::time::timeout(PATIENCE, b_node.down.recv())
            .await
            .expect("it arrives")
            .unwrap();
        assert_eq!(batch.len(), 64, "round {round}");
    }
}
