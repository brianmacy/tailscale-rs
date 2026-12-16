//! Through an exit node, a reply from beyond the tailnet gets in only to a flow this node sent,
//! although the packet filter's rules name only the tailnet, as Go's filter does. Real WireGuard
//! sessions between two data planes.

use std::{net::IpAddr, sync::Arc, time::Duration};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    async_tokio::{DataPlane, FromOverlay, Rx, ToOverlay, Tx},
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

/// Sets up `dp` as `me`, with one peer: `them`, which also routes `beyond`, as an exit node does.
/// The packet filter's rules let in only UDP from `them`.
async fn configure(
    dp: &DataPlane,
    me: IpNet,
    them: IpNet,
    beyond: &[IpNet],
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
    for &addr in std::iter::once(&them).chain(beyond) {
        out.insert(addr, outbound::RouteAction::Wireguard(peer));
        src.insert(addr, peer);
    }
    let mut inb = ts_bart::Table::default();
    inb.insert(me, inbound::RouteAction::ToOverlay(overlay_id));
    inner.or_out.swap(out);
    inner.or_in.swap(inb);
    inner.src_filter_in = Arc::new(src);
    inner
        .ur_out
        .table
        .insert(peer, (underlay, DynEndpoint::derp(their_key.public)));
    let mut filter = BTreeFilter::new();
    filter.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: vec![them],
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec![me],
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

fn udp(src: IpAddr, dst: IpAddr, ports: (u16, u16)) -> PacketMut {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
        unreachable!("IPv4 only here")
    };
    let builder = etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64).udp(ports.0, ports.1);
    let mut bytes = Vec::new();
    builder.write(&mut bytes, b"payload").unwrap();
    let mut packet = PacketMut::new(0);
    packet.extend_from_slice(&bytes);
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replies_through_an_exit_node_get_in_to_flows_this_node_sent() {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a, ..) = DataPlane::new(a_key.clone());
    let (b, ..) = DataPlane::new(b_key.clone());
    let (a, b) = (Arc::new(a), Arc::new(b));
    let (a_under, mut a_sent, a_received) = a.new_underlay_transport().await;
    let (b_under, mut b_sent, b_received) = b.new_underlay_transport().await;
    let (a_pub, b_pub) = (a_key.public, b_key.public);
    tokio::spawn(async move {
        while let Some((_, packets)) = a_sent.recv().await {
            let _ = b_received
                .send((b_under, DynEndpoint::derp(a_pub), packets))
                .await;
        }
    });
    tokio::spawn(async move {
        while let Some((_, packets)) = b_sent.recv().await {
            let _ = a_received
                .send((a_under, DynEndpoint::derp(b_pub), packets))
                .await;
        }
    });

    // A uses B as its exit node.
    let (a_addr, b_addr) = (net("100.64.0.1/32"), net("100.64.0.2/32"));
    let mut a_node = configure(&a, a_addr, b_addr, &[net("0.0.0.0/0")], &b_key, a_under).await;
    let mut b_node = configure(&b, b_addr, a_addr, &[], &a_key, b_under).await;
    for dp in [a.clone(), b.clone()] {
        tokio::spawn(async move { dp.run().await });
    }
    let (me, them, far): (IpAddr, IpAddr, IpAddr) = (
        "100.64.0.1".parse().unwrap(),
        "100.64.0.2".parse().unwrap(),
        "9.9.9.9".parse().unwrap(),
    );

    // Bring the session up, without sending to 9.9.9.9.
    tokio::time::timeout(PATIENCE, async {
        loop {
            let hello = udp(me, them, (1000, 1000));
            a_node
                .up
                .send((a_node.overlay_id, vec![hello]))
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

    // B forwards a packet from beyond the tailnet that A never asked for: dropped.
    let reply = || udp(far, me, (53, 40000));
    b_node
        .up
        .send((b_node.overlay_id, vec![reply()]))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), a_node.down.recv())
            .await
            .is_err(),
        "a packet from beyond the tailnet that nobody asked for is dropped"
    );

    // A asks 9.9.9.9 from port 40000, so the reply to port 40000 now gets in.
    let query = udp(me, far, (40000, 53));
    a_node
        .up
        .send((a_node.overlay_id, vec![query]))
        .await
        .unwrap();
    b_node
        .up
        .send((b_node.overlay_id, vec![reply()]))
        .await
        .unwrap();
    let arrived = tokio::time::timeout(PATIENCE, a_node.down.recv())
        .await
        .expect("the reply arrives")
        .unwrap();
    assert_eq!(arrived[0].as_ref(), reply().as_ref());
}
