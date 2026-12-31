//! A handshake may come before this node knows the peer, or the way to it: each is told by control, at a time of its
//! own. Its answer goes out as soon as both are there, and not only when the peer sends it again after 5 s (#63).

mod common;

use std::{collections::HashMap, time::Instant};

use common::{UNDERLAY, net, node, node_before_peer, packet, packet_to_a};
use ts_dataplane::DataPlane;
use ts_packet::{PacketMut, Slabs};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, PeerConfig};

const PEER: PeerId = PeerId(1);

/// A node, another that sends it a handshake, and that.
fn node_and_handshake() -> (DataPlane, NodeKeyPair, PacketMut) {
    let key = NodeKeyPair::random();
    let node = DataPlane::new(key.clone());
    let (peer_key, handshake) = handshake_to(&key);
    (node, peer_key, handshake)
}

/// Another node, and a handshake that it sends to the one with this key.
fn handshake_to(key: &NodeKeyPair) -> (NodeKeyPair, PacketMut) {
    let peer_key = NodeKeyPair::random();
    let mut peer = DataPlane::new(peer_key.clone());
    let id = ts_tunnel::PeerId(PEER.0);
    peer.wireguard
        .upsert_peer(PeerConfig::new(id, key.public, [0; 32]));
    let data = PacketMut::from(vec![0; 16]);
    let sent = peer.wireguard.send(Instant::now(), [(id, vec![data])]);
    let handshake = sent.to_peers.into_values().flatten().next().unwrap();
    (peer_key, handshake)
}

fn learn_peer(node: &mut DataPlane, key: &NodeKeyPair) {
    let config = PeerConfig::new(ts_tunnel::PeerId(PEER.0), key.public, [0; 32]);
    node.wireguard.upsert_peer(config);
    node.peers_or_routes_changed();
}

fn learn_route(node: &mut DataPlane, to: &DynEndpoint) {
    node.set_underlay_routes(HashMap::from([(PEER, (transport(), to.clone()))]));
    node.peers_or_routes_changed();
}

fn transport() -> UnderlayTransportId {
    0.into()
}

/// What the node sends now of its own accord, and where.
fn sent(node: &mut DataPlane) -> Vec<((UnderlayTransportId, DynEndpoint), usize)> {
    if node.next_event().is_none_or(|at| at > Instant::now()) {
        return vec![];
    }
    let sent = node.process_events();
    sent.into_iter()
        .map(|(way, packets)| (way, packets.len()))
        .collect()
}

#[test]
fn a_handshake_before_the_peer_is_known_is_answered_once_it_is() {
    for route_first in [false, true] {
        let (mut node, key, handshake) = node_and_handshake();
        let from = DynEndpoint::derp(key.public);
        let result = node.process_inbound(transport(), &from, [handshake]);
        assert!(result.to_peers.is_empty() && result.to_source.is_empty());

        if route_first {
            learn_route(&mut node, &from);
            assert_eq!(sent(&mut node), [], "it can't be answered yet");
            learn_peer(&mut node, &key);
        } else {
            learn_peer(&mut node, &key);
        }
        assert_eq!(
            sent(&mut node),
            [((transport(), from.clone()), 1)],
            "route first: {route_first}"
        );
        // Only once.
        learn_route(&mut node, &from);
        assert_eq!(sent(&mut node), []);
    }
}

/// A peer without a home DERP and without a direct path yet, whose handshake comes before control tells of it:
/// once it does, the answer goes back where the handshake came from, as for one that comes then, rather than
/// waiting for a route until the peer sends it again 5 s later. Only once, and over the route once there is one.
#[test]
fn an_early_handshake_without_a_route_is_answered_where_it_came_from() {
    let (mut node, key, handshake) = node_and_handshake();
    let from = DynEndpoint::udp(([192, 0, 2, 7], 41641).into());
    let result = node.process_inbound(transport(), &from, [handshake]);
    assert!(result.to_peers.is_empty() && result.to_source.is_empty());
    learn_peer(&mut node, &key);
    assert_eq!(sent(&mut node), [((transport(), from.clone()), 1)]);
    learn_peer(&mut node, &key);
    assert_eq!(sent(&mut node), [], "only once");

    // Another that comes early, and the route first: over the route.
    let (mut node, key, handshake) = node_and_handshake();
    node.process_inbound(transport(), &from, [handshake]);
    let route = DynEndpoint::udp(([192, 0, 2, 8], 41641).into());
    learn_route(&mut node, &route);
    assert_eq!(sent(&mut node), []);
    learn_peer(&mut node, &key);
    assert_eq!(sent(&mut node), [((transport(), route), 1)]);
}

#[test]
fn a_handshake_before_the_way_is_known_is_answered_where_it_came_from() {
    let (mut node, key, handshake) = node_and_handshake();
    learn_peer(&mut node, &key);
    let from = DynEndpoint::derp(key.public);
    let result = node.process_inbound(transport(), &from, [handshake]);
    assert_eq!(result.to_source.len(), 1);
}

/// A handshake that is refused as a replay, here one from before the node started, of a peer without a route: the one
/// that the node starts instead goes to the peer once there is a route, and never to where the replay came from, which
/// anyone can choose (brianmacy/tailscale-rs#74).
#[test]
fn a_replayed_handshake_has_nothing_sent_to_its_source() {
    for peer_known in [true, false] {
        let node_key = NodeKeyPair::random();
        let (key, handshake) = handshake_to(&node_key);
        // Longer than the steps of a handshake's timestamp.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut node = DataPlane::new(node_key);
        if peer_known {
            learn_peer(&mut node, &key);
        }
        let replayer = DynEndpoint::udp(([198, 51, 100, 9], 41641).into());
        let result = node.process_inbound(transport(), &replayer, [handshake]);
        assert!(result.to_peers.is_empty() && result.to_source.is_empty());
        if !peer_known {
            learn_peer(&mut node, &key);
            assert_eq!(sent(&mut node), []);
        }

        assert_eq!(node.waiting_for_a_way().collect::<Vec<_>>(), [PEER]);
        let route = DynEndpoint::udp(([192, 0, 2, 8], 41641).into());
        learn_route(&mut node, &route);
        let sent = node.process_events();
        assert_eq!(ways(&sent), [route]);
        let sent = flat(sent);
        assert_eq!(sent.len(), 1);
        assert!(ts_tunnel::is_handshake_initiation(sent[0].as_ref()));
    }
}

/// Someone on the path who sends a kept handshake again from another address doesn't get the answer: it goes
/// where the first of the two came from, and only once. A copy has the same timestamp, and only a newer one
/// takes the place of a kept handshake, which only the peer can make.
#[test]
fn a_copy_of_an_early_handshake_from_elsewhere_changes_nothing() {
    let (mut node, key, handshake) = node_and_handshake();
    let copy = PacketMut::from(handshake.as_ref());
    let from = DynEndpoint::udp(([192, 0, 2, 7], 41641).into());
    let elsewhere = DynEndpoint::udp(([198, 51, 100, 9], 41641).into());
    node.process_inbound(transport(), &from, [handshake]);
    let result = node.process_inbound(transport(), &elsewhere, [copy]);
    assert!(result.to_peers.is_empty() && result.to_source.is_empty());
    learn_peer(&mut node, &key);
    assert_eq!(sent(&mut node), [((transport(), from), 1)]);
}

/// A, which knows B but has no route to it yet, has answered B's handshake where it came from, and the session is up.
fn answered_without_a_route() -> (DataPlane, DataPlane, DynEndpoint, DynEndpoint, Slabs) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a_net, b_net) = (net("100.64.0.1/32"), net("100.64.0.2/32"));
    let mut a = node_before_peer(a_key.clone(), a_net, b_net, &b_key);
    a.set_underlay_routes(HashMap::new());
    let mut b = node(b_key.clone(), b_net, a_net, &a_key);
    let (from_b, to_a) = (
        DynEndpoint::udp(([192, 0, 2, 7], 41641).into()),
        DynEndpoint::udp(([192, 0, 2, 1], 41641).into()),
    );
    let mut slabs = Slabs::new(256 << 10, 4);

    // B's packet for A starts B's handshake, which comes before A knows B.
    let handshake = flat(
        b.process_outbound(vec![packet_to_a(&mut slabs, 0)])
            .to_peers,
    );
    assert!(
        a.process_inbound(UNDERLAY, &from_b, handshake)
            .to_source
            .is_empty()
    );
    learn_peer(&mut a, &b_key);
    assert!(a.next_event().is_some_and(|at| at <= Instant::now()));
    let answer = a.process_events();
    assert_eq!(
        ways(&answer),
        std::slice::from_ref(&from_b),
        "A answers where the handshake came from"
    );

    // The answer brings B's packet to A.
    let data = flat(b.process_inbound(UNDERLAY, &to_a, flat(answer)).to_peers);
    let got = a.process_inbound(UNDERLAY, &from_b, data);
    assert_eq!(count(&got.to_local), 1, "B's packet arrives");
    assert!(got.to_source.is_empty() && got.to_peers.is_empty());
    (a, b, from_b, to_a, slabs)
}

fn flat(sent: ts_dataplane::underlay_router::outbound::Result) -> Vec<PacketMut> {
    sent.into_values().flatten().collect()
}

fn ways(sent: &ts_dataplane::underlay_router::outbound::Result) -> Vec<DynEndpoint> {
    sent.keys().map(|(_, ep)| ep.clone()).collect()
}

fn count<K>(packets: &HashMap<K, Vec<PacketMut>>) -> usize {
    packets.values().map(Vec::len).sum()
}

/// The numbers of the packets from A that B lets through, as `common::packet` numbers them.
fn numbers(got: ts_dataplane::InboundResult) -> Vec<u16> {
    let packets = got.to_local.into_values().flatten();
    packets
        .map(|p| {
            let payload = &p.as_ref()[28..30];
            u16::from_be_bytes([payload[0], payload[1]])
        })
        .collect()
}

/// A's reply to B, with no route yet, waits rather than being sealed for nowhere: nothing goes to where B's
/// packets came from, B counts as waiting for a way, and once the route comes the reply goes, once, ahead of
/// what A sends after it. Before, it was dropped without a word, and a reply sent only once was lost (#63).
#[test]
fn data_for_a_peer_without_a_route_waits_for_one() {
    let (mut a, mut b, _from_b, to_a, mut slabs) = answered_without_a_route();

    let out = a.process_outbound(vec![packet(&mut slabs, 1)]);
    assert!(out.to_peers.is_empty(), "nothing goes without a way");
    assert_eq!(a.waiting_for_a_way().collect::<Vec<_>>(), [PEER]);
    let out = a.process_outbound(vec![packet(&mut slabs, 2)]);
    assert!(out.to_peers.is_empty());
    assert!(a.next_event().is_none_or(|at| at > Instant::now()) || a.process_events().is_empty());

    let route = DynEndpoint::udp(([192, 0, 2, 8], 41641).into());
    a.set_underlay_routes(HashMap::from([(PEER, (UNDERLAY, route.clone()))]));
    a.peers_or_routes_changed();
    assert!(
        a.next_event().is_some_and(|at| at <= Instant::now()),
        "at once"
    );
    let sent = a.process_events();
    assert_eq!(ways(&sent), [route], "over the route");
    let later = a.process_outbound(vec![packet(&mut slabs, 3)]).to_peers;
    let mut all = flat(sent);
    all.extend(flat(later));
    assert_eq!(
        numbers(b.process_inbound(UNDERLAY, &to_a, all)),
        [1, 2, 3],
        "once, in order"
    );
    assert!(a.waiting_for_a_way().next().is_none());
    assert!(
        a.next_event().is_none_or(|at| at > Instant::now()) || flat(a.process_events()).is_empty()
    );
}

/// As many wait as for a handshake, the last ones, and what doesn't fit is counted.
#[test]
fn data_that_waits_for_a_way_is_bounded_and_counted() {
    let (mut a, mut b, _from_b, to_a, mut slabs) = answered_without_a_route();
    let before = a.wireguard.dropped_without_session();
    let packets = (1..=40).map(|i| packet(&mut slabs, i)).collect();
    assert!(a.process_outbound(packets).to_peers.is_empty());
    assert_eq!(a.wireguard.dropped_without_session() - before, 8);

    let route = DynEndpoint::udp(([192, 0, 2, 8], 41641).into());
    a.set_underlay_routes(HashMap::from([(PEER, (UNDERLAY, route))]));
    a.peers_or_routes_changed();
    let got = numbers(b.process_inbound(UNDERLAY, &to_a, flat(a.process_events())));
    assert_eq!(got, (9..=40).collect::<Vec<_>>());
}
