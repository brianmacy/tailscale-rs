//! A handshake that finds no way to its peer, neither a path nor DERP, is kept and sent as soon as there is a way:
//! not only when the tunnel repeats it after 5 s (brianmacy/tailscale-rs#65).

mod common;

use std::{collections::HashMap, time::Instant};

use common::{PEER, UNDERLAY, net, node, packet};
use ts_dataplane::DataPlane;
use ts_packet::Slabs;
use ts_transport::{DynEndpoint, PeerId};
use ts_tunnel::NodeKeyPair;

/// Node A, which knows B but has no way to it yet, and B.
fn without_a_way() -> (DataPlane, DataPlane, DynEndpoint, DynEndpoint) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a_net, b_net) = (net("100.64.0.1/32"), net("100.64.0.2/32"));
    let mut a = node(a_key.clone(), a_net, b_net, &b_key);
    let b = node(b_key.clone(), b_net, a_net, &a_key);
    a.set_underlay_routes(HashMap::new());
    a.peers_or_routes_changed();
    let (to_b, from_a) = (
        DynEndpoint::derp(b_key.public),
        DynEndpoint::derp(a_key.public),
    );
    (a, b, to_b, from_a)
}

fn waiting(node: &DataPlane) -> Vec<PeerId> {
    node.waiting_for_a_way().collect()
}

fn learn_way(node: &mut DataPlane, to: &DynEndpoint) {
    node.set_underlay_routes(HashMap::from([(PEER, (UNDERLAY, to.clone()))]));
    node.peers_or_routes_changed();
}

/// What the node sends now of its own accord.
fn sent(node: &mut DataPlane) -> Vec<ts_packet::PacketMut> {
    if node.next_event().is_none_or(|at| at > Instant::now()) {
        return Vec::new();
    }
    node.process_events().into_values().flatten().collect()
}

#[test]
fn a_handshake_without_a_way_goes_once_there_is_one() {
    let (mut a, mut b, to_b, from_a) = without_a_way();
    let mut slabs = Slabs::new(256 << 10, 4);

    let out = a.process_outbound(vec![packet(&mut slabs, 0)]);
    assert!(out.to_peers.is_empty(), "there is no way yet");
    assert_eq!(waiting(&a), vec![PEER]);
    assert!(
        sent(&mut a).is_empty(),
        "nothing goes while there is no way"
    );

    learn_way(&mut a, &to_b);
    let handshake = sent(&mut a);
    assert_eq!(handshake.len(), 1, "the kept handshake goes at once");
    assert!(ts_tunnel::is_handshake_initiation(handshake[0].as_ref()));
    assert!(waiting(&a).is_empty());
    // Only once.
    learn_way(&mut a, &to_b);
    assert!(sent(&mut a).is_empty());

    // It is the handshake that A waits for: B's answer completes it, and the data that waited goes.
    let answer = b.process_inbound(UNDERLAY, &from_a, handshake);
    let answer: Vec<_> = answer.to_peers.into_values().flatten().collect();
    assert_eq!(answer.len(), 1, "B answers");
    let data = a.process_inbound(UNDERLAY, &to_b, answer);
    let data: Vec<_> = data.to_peers.into_values().flatten().collect();
    let got = b.process_inbound(UNDERLAY, &from_a, data);
    assert_eq!(got.to_local.len(), 1, "the data that waited arrives");
}

/// A handshake that the tunnel no longer waits for, as of a peer that is gone, isn't sent.
#[test]
fn a_handshake_no_longer_waited_for_is_forgotten() {
    let (mut a, _b, to_b, _) = without_a_way();
    let mut slabs = Slabs::new(256 << 10, 4);
    a.process_outbound(vec![packet(&mut slabs, 0)]);
    assert_eq!(waiting(&a), vec![PEER]);

    a.wireguard.remove_peer(ts_tunnel::PeerId(PEER.0));
    learn_way(&mut a, &to_b);
    assert!(sent(&mut a).is_empty());
    assert!(waiting(&a).is_empty());
}

/// With a way, nothing is kept.
#[test]
fn a_handshake_with_a_way_is_not_kept() {
    let (mut a, _b, to_b, _) = without_a_way();
    learn_way(&mut a, &to_b);
    let mut slabs = Slabs::new(256 << 10, 4);
    let out = a.process_outbound(vec![packet(&mut slabs, 0)]);
    assert_eq!(out.to_peers.values().map(Vec::len).sum::<usize>(), 1);
    assert!(waiting(&a).is_empty());
}
