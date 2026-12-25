//! Through an exit node or a subnet router, a reply from beyond the tailnet gets in only to a flow
//! this node sent, although the packet filter's rules name only the tailnet, as Go's filter does.
//! Real WireGuard sessions between two data planes.

#![cfg(feature = "async_tokio")]

use std::{net::IpAddr, sync::Arc, time::Duration};

use etherparse::{Icmpv6Type, IpHeaders, Ipv4HeaderSlice, PacketBuilder, PacketBuilderStep};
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

/// Sets up `dp` as `me`, with one peer: `them`, which also routes `beyond`, as an exit node or a
/// subnet router does. `dp` itself takes in packets for `forwards` too, as an exit node does.
/// The packet filter's rules let in only UDP from `them`.
async fn configure(
    dp: &DataPlane,
    me: [IpNet; 2],
    them: [IpNet; 2],
    beyond: &[IpNet],
    forwards: &[IpNet],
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
    for &addr in them.iter().chain(beyond) {
        out.insert(addr, outbound::RouteAction::Wireguard(peer));
        src.insert(addr, peer);
    }
    let mut inb = ts_bart::Table::default();
    for &addr in me.iter().chain(forwards) {
        inb.insert(addr, inbound::RouteAction::ToOverlay(overlay_id));
    }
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

/// This node and its peer, in both families.
const ME: [&str; 2] = ["100.64.0.1", "fd7a:115c:a1e0::1"];
const THEM: [&str; 2] = ["100.64.0.2", "fd7a:115c:a1e0::2"];

fn addr(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Connects this node to a peer that routes `beyond`, and returns once their session is up.
async fn connect(beyond: &[IpNet]) -> (Node, Node) {
    connect_forwarding(beyond, &[]).await
}

/// As [`connect`], where this node also forwards packets for `forwards`.
async fn connect_forwarding(beyond: &[IpNet], forwards: &[IpNet]) -> (Node, Node) {
    let (_, a, b) = connect_keeping(beyond, forwards).await;
    (a, b)
}

/// As [`connect_forwarding`], also giving this node's data plane.
async fn connect_keeping(beyond: &[IpNet], forwards: &[IpNet]) -> (Arc<DataPlane>, Node, Node) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a, ..) = DataPlane::new(a_key.clone());
    let (b, ..) = DataPlane::new(b_key.clone());
    let (a, b) = (Arc::new(a), Arc::new(b));
    let (a_under, mut a_sent, a_received) = a.new_underlay_transport(Backpressure::Wait).await;
    let (b_under, mut b_sent, b_received) = b.new_underlay_transport(Backpressure::Wait).await;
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

    let (me, them) = (ME.map(|a| addr(a).into()), THEM.map(|a| addr(a).into()));
    let a_node = configure(&a, me, them, beyond, forwards, &b_key, a_under).await;
    // The peer sends there through this node, as through an exit node or subnet router.
    let mut b_node = configure(&b, them, me, forwards, &[], &a_key, b_under).await;
    for dp in [a.clone(), b] {
        tokio::spawn(async move { dp.run().await });
    }

    // Without sending to anything beyond the tailnet.
    tokio::time::timeout(PATIENCE, async {
        loop {
            a_node.send(udp(ME[0], THEM[0], (1000, 1000))).await;
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(200), b_node.down.recv()).await
            {
                return;
            }
        }
    })
    .await
    .expect("the session comes up");
    (a, a_node, b_node)
}

impl Node {
    async fn send(&self, packet: Vec<u8>) {
        let mut out = PacketMut::new(0);
        out.extend_from_slice(&packet);
        self.up.send((self.overlay_id, vec![out])).await.unwrap();
    }

    /// Sends `packet` from this node, and returns once its dataplane has handled it. The dataplane takes
    /// what comes from the overlay and from the underlay in no set order, so a reply could otherwise be
    /// handled before what it replies to. A packet to `peer` after it shows when: it arrives there.
    async fn sends(&self, peer: &mut Node, packet: Vec<u8>) {
        self.send(packet).await;
        let marker = udp(ME[0], THEM[0], (3000, 3000));
        self.send(marker.clone()).await;
        let handled = async {
            loop {
                let packets = peer.down.recv().await.unwrap();
                if packets.iter().any(|arrived| arrived.as_ref() == marker) {
                    return;
                }
            }
        };
        tokio::time::timeout(PATIENCE, handled)
            .await
            .expect("the packet after it arrives");
    }

    /// Whether `packet`, sent by `from`, gets in here.
    async fn gets(&mut self, from: &Node, packet: &[u8]) -> bool {
        from.send(packet.to_vec()).await;
        // What the rules let in follows it, so this need not wait for something that never comes.
        let last = udp(THEM[0], ME[0], (2000, 2000));
        from.send(last.clone()).await;
        let mut got = false;
        loop {
            let packets = tokio::time::timeout(PATIENCE, self.down.recv())
                .await
                .expect("what the rules let in arrives")
                .unwrap();
            for arrived in packets {
                if arrived.as_ref() == last {
                    return got;
                }
                got |= arrived.as_ref() == packet;
            }
        }
    }
}

fn ip(src: &str, dst: &str) -> PacketBuilderStep<IpHeaders> {
    match (addr(src), addr(dst)) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => PacketBuilder::ipv4(src.octets(), dst.octets(), 64),
        (IpAddr::V6(src), IpAddr::V6(dst)) => PacketBuilder::ipv6(src.octets(), dst.octets(), 64),
        _ => unreachable!("both of one family"),
    }
}

fn udp(src: &str, dst: &str, ports: (u16, u16)) -> Vec<u8> {
    let mut bytes = Vec::new();
    ip(src, dst)
        .udp(ports.0, ports.1)
        .write(&mut bytes, b"payload")
        .unwrap();
    bytes
}

/// A TCP segment from port 443 to port 50000.
fn tcp(src: &str, dst: &str, syn: bool, ack: bool) -> Vec<u8> {
    tcp_ports(src, dst, (443, 50000), syn, ack)
}

fn tcp_ports(src: &str, dst: &str, ports: (u16, u16), syn: bool, ack: bool) -> Vec<u8> {
    let mut builder = ip(src, dst).tcp(ports.0, ports.1, 1, 1000);
    if syn {
        builder = builder.syn();
    }
    if ack {
        builder = builder.ack(1);
    }
    let mut bytes = Vec::new();
    builder.write(&mut bytes, &[]).unwrap();
    bytes
}

/// A UDP packet of 1600 bytes as the two fragments that a router with a smaller MTU makes of it.
fn fragments(src: &str, dst: &str, ports: (u16, u16)) -> [Vec<u8>; 2] {
    const FIRST: usize = 1232;
    let mut whole = Vec::new();
    ip(src, dst)
        .udp(ports.0, ports.1)
        .write(&mut whole, &[7; 1600])
        .unwrap();
    let v4 = addr(src).is_ipv4();
    let (header, payload) = whole.split_at(if v4 { 20 } else { 40 });
    [(0, &payload[..FIRST]), (FIRST, &payload[FIRST..])].map(|(offset, part)| {
        let more = offset == 0;
        let mut out = header.to_vec();
        if v4 {
            out[2..4].copy_from_slice(&((20 + part.len()) as u16).to_be_bytes());
            let field = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            out[6..8].copy_from_slice(&field.to_be_bytes());
            out[10..12].fill(0);
            let sum = Ipv4HeaderSlice::from_slice(&out)
                .unwrap()
                .to_header()
                .calc_header_checksum();
            out[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            out[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
            let next = std::mem::replace(&mut out[6], 44);
            out.extend_from_slice(&[next, 0]);
            out.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 1]);
        }
        out.extend_from_slice(part);
        out
    })
}

/// Beyond the tailnet: through an exit node, and through subnet routers.
const BEYOND: [(&str, &str, usize); 4] = [
    ("0.0.0.0/0", "9.9.9.9", 0),
    ("::/0", "2620:fe::fe", 1),
    ("192.168.7.0/24", "192.168.7.20", 0),
    ("fd00:7::/64", "fd00:7::20", 1),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_in_only_as_a_reply() {
    for (route, far, family) in BEYOND {
        let (mut a, mut b) = connect(&[net(route)]).await;
        let me = ME[family];
        let reply = udp(far, me, (53, 40000));
        assert!(!a.gets(&b, &reply).await, "{route}: nobody asked for it");
        a.sends(&mut b, udp(me, far, (40000, 53))).await;
        assert!(a.gets(&b, &reply).await, "{route}: the reply");
        let other = udp(far, me, (53, 40001));
        assert!(!a.gets(&b, &other).await, "{route}: to another port");
    }
}

/// New rules end only the flows that peers opened: those this node opened go on, after a reply
/// too (brianmacy/tailscale-rs#28).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_flows_outlast_new_rules() {
    let (dp, mut a, mut b) = connect_keeping(&[], &[]).await;
    let (me, them) = (ME[0], THEM[0]);
    a.sends(&mut b, tcp_ports(me, them, (50000, 22), true, false))
        .await;
    let tcp_reply = tcp_ports(them, me, (22, 50000), false, true);
    assert!(a.gets(&b, &tcp_reply).await);
    dp.inner()
        .await
        .set_packet_filter(Arc::new(udp_from(THEM, ME)));
    assert!(a.gets(&b, &tcp_reply).await, "a TCP reply after new rules");
}

/// Rules that let UDP from `from` in at `to`, as [`configure`]'s.
fn udp_from(from: [&str; 2], to: [&str; 2]) -> BTreeFilter {
    let mut rules = BTreeFilter::new();
    rules.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: from.map(|a| addr(a).into()).to_vec(),
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: to.map(|a| addr(a).into()).to_vec(),
            }],
        }],
    );
    rules
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_in_only_on_a_connection_this_node_opened() {
    for (route, far, family) in BEYOND {
        let (mut a, mut b) = connect(&[net(route)]).await;
        let me = ME[family];
        let opens = tcp(far, me, true, false);
        assert!(!a.gets(&b, &opens).await, "{route}: a connection to us");
        let answers = tcp(far, me, true, true);
        assert!(!a.gets(&b, &answers).await, "{route}: nobody asked for it");
        a.sends(&mut b, tcp_ports(me, far, (50000, 443), true, false))
            .await;
        assert!(a.gets(&b, &answers).await, "{route}: an answer to ours");
        assert!(a.gets(&b, &tcp(far, me, false, true)).await, "{route}");
        let other = tcp_ports(far, me, (443, 50001), false, true);
        assert!(!a.gets(&b, &other).await, "{route}: another connection");
    }
}

/// Through this node as an exit node or subnet router, a peer that the rules let send nothing
/// there can't send TCP segments other than a SYN, an ICMP error, or a later fragment either
/// (brianmacy/tailscale-rs#25).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_cannot_send_through_this_node_by_the_shape_of_a_packet() {
    for (route, far, family) in BEYOND {
        let (mut a, mut b) = connect_forwarding(&[], &[net(route)]).await;
        let them = THEM[family];
        let ack = tcp_ports(them, far, (50000, 443), false, true);
        assert!(!a.gets(&b, &ack).await, "{route}: an ACK");
        let reset = tcp_ports(them, far, (50000, 443), false, false);
        assert!(!a.gets(&b, &reset).await, "{route}: a segment without SYN");
        let [_, second] = fragments(them, far, (40000, 53));
        assert!(!a.gets(&b, &second).await, "{route}: a later fragment");
        if family == 1 {
            let mut too_big = Vec::new();
            ip(them, far)
                .icmpv6(Icmpv6Type::PacketTooBig { mtu: 1280 })
                .write(&mut too_big, &udp(far, them, (443, 40000)))
                .unwrap();
            assert!(!a.gets(&b, &too_big).await, "{route}: an ICMP error");
        }
        // On a connection from beyond that this node passed on to the peer, the peer's segments get
        // through.
        a.sends(&mut b, tcp_ports(far, them, (443, 50000), true, true))
            .await;
        assert!(a.gets(&b, &ack).await, "{route}: an ACK on a connection");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fragmented_reply_gets_in_whole() {
    for (route, far, family) in BEYOND {
        let (mut a, mut b) = connect(&[net(route)]).await;
        let me = ME[family];
        let [first, second] = fragments(far, me, (53, 40000));
        assert!(!a.gets(&b, &first).await, "{route}: nobody asked for it");
        a.sends(&mut b, udp(me, far, (40000, 53))).await;
        assert!(a.gets(&b, &first).await, "{route}: the first fragment");
        assert!(a.gets(&b, &second).await, "{route}: the second fragment");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_beyond_can_say_that_a_packet_is_too_big() {
    let (mut a, mut b) = connect(&[net("::/0")]).await;
    let sent = udp(ME[1], "2620:fe::fe", (40000, 443));
    let mut too_big = Vec::new();
    ip("2001:db8::1", ME[1])
        .icmpv6(Icmpv6Type::PacketTooBig { mtu: 1280 })
        .write(&mut too_big, &sent)
        .unwrap();
    assert!(!a.gets(&b, &too_big).await, "about nothing this node sent");
    a.sends(&mut b, sent).await;
    assert!(a.gets(&b, &too_big).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_to_an_address_that_is_not_ours_is_dropped() {
    let (mut a, b) = connect(&[net("0.0.0.0/0")]).await;
    assert!(!a.gets(&b, &tcp("9.9.9.9", "100.64.0.9", false, true)).await);
}
