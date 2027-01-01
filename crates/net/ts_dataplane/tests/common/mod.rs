//! Two dataplanes with a session between them, for the tests that need them.
#![allow(dead_code, reason = "each test file uses some of them")]

pub mod nodes;

use std::{net::IpAddr, sync::Arc};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    DataPlane,
    overlay_router::{inbound, outbound},
};
use ts_packet::{HEAD_ROOM, PacketMut, Slabs, TAIL_ROOM};
use ts_packetfilter::{BTreeFilter, DstMatch, IpProto, Rule, SrcMatch};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

pub const PEER: PeerId = PeerId(1);
pub const OVERLAY: OverlayTransportId = OverlayTransportId(1);
pub const UNDERLAY: UnderlayTransportId = UnderlayTransportId(1);

pub fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

/// A dataplane as `me`, with one peer: `them`, through UNDERLAY.
pub fn node(key: NodeKeyPair, me: IpNet, them: IpNet, their_key: &NodeKeyPair) -> DataPlane {
    let mut dp = node_before_peer(key, me, them, their_key);
    dp.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
        ts_tunnel::PeerId(PEER.0),
        their_key.public,
        [0u8; 32],
    ));
    dp
}

/// The same before the tunnel knows the peer, as when control told of the peer's addresses but not yet of its key.
pub fn node_before_peer(
    key: NodeKeyPair,
    me: IpNet,
    them: IpNet,
    their_key: &NodeKeyPair,
) -> DataPlane {
    let mut dp = DataPlane::new(key);
    let (mut out, mut src, mut inb) = (
        ts_bart::Table::default(),
        ts_bart::Table::default(),
        ts_bart::Table::default(),
    );
    out.insert(them, outbound::RouteAction::Wireguard(PEER));
    src.insert(them, PEER);
    inb.insert(me, inbound::RouteAction::ToOverlay(OVERLAY));
    dp.or_out.swap(out);
    dp.or_in.swap(inb);
    dp.set_source_filter(Arc::new(src));
    dp.ur_out
        .table
        .insert(PEER, (UNDERLAY, DynEndpoint::derp(their_key.public)));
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
    dp.packet_filter = Arc::new(filter);
    dp
}

/// A UDP packet of 1280 bytes from A to B, numbered, cut from `slabs` as `PacketSender::buffer` does.
pub fn packet(slabs: &mut Slabs, i: u16) -> PacketMut {
    sized(slabs, i, 1280)
}

/// The same, of `len` bytes, at least 30.
pub fn sized(slabs: &mut Slabs, i: u16, len: usize) -> PacketMut {
    between(slabs, i, len, "100.64.0.1", "100.64.0.2")
}

/// A UDP packet of 1280 bytes from B to A, numbered.
pub fn packet_to_a(slabs: &mut Slabs, i: u16) -> PacketMut {
    between(slabs, i, 1280, "100.64.0.2", "100.64.0.1")
}

fn between(slabs: &mut Slabs, i: u16, len: usize, src: &str, dst: &str) -> PacketMut {
    let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) else {
        unreachable!()
    };
    let payload: Vec<u8> = i.to_be_bytes().into_iter().cycle().take(len - 28).collect();
    let builder = etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64).udp(40000, 53000);
    let mut packet = slabs.packet(HEAD_ROOM, builder.size(payload.len()) + TAIL_ROOM);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, &payload).unwrap();
    packet.extend_from_slice(&bytes);
    packet
}

/// What A sends to B, as B receives it.
pub fn to_b(a: &mut DataPlane, packets: Vec<PacketMut>) -> Vec<PacketMut> {
    a.process_outbound(packets)
        .to_peers
        .into_values()
        .flatten()
        .collect()
}

/// Two dataplanes with a session between them, A to B.
pub fn connected() -> (DataPlane, DataPlane, DynEndpoint) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a_net, b_net) = (net("100.64.0.1/32"), net("100.64.0.2/32"));
    let mut a = node(a_key.clone(), a_net, b_net, &b_key);
    let mut b = node(b_key.clone(), b_net, a_net, &a_key);
    let (from_a, from_b) = (
        DynEndpoint::derp(a_key.public),
        DynEndpoint::derp(b_key.public),
    );
    let mut slabs = Slabs::new(256 << 10, 4);
    for _ in 0..4 {
        let sent = to_b(&mut a, vec![packet(&mut slabs, 0)]);
        let back = b.process_inbound(0.into(), &from_a, sent);
        let answer: Vec<_> = back.to_peers.into_values().flatten().collect();
        let back = a.process_inbound(0.into(), &from_b, answer);
        if !back.to_local.is_empty() {
            break;
        }
    }
    let sent = to_b(&mut a, vec![packet(&mut slabs, 0)]);
    assert!(
        !b.process_inbound(0.into(), &from_a, sent)
            .to_local
            .is_empty(),
        "no session"
    );
    (a, b, from_a)
}

/// `sealed` as UDP receive hands it on: side by side in a slab, each a slice of it.
pub fn as_received(slabs: &mut Slabs, sealed: Vec<PacketMut>) -> Vec<PacketMut> {
    let total = sealed.iter().map(|p| p.len()).sum();
    let slab = slabs.room(total).expect("a free slab");
    let mut at = 0;
    for packet in &sealed {
        slab[at..at + packet.len()].copy_from_slice(packet);
        at += packet.len();
    }
    sealed
        .iter()
        .map(|packet| PacketMut::from(slab.split_to(packet.len())))
        .collect()
}
