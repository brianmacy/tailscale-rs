//! A handshake may come before this node knows the peer, or the way to it: each is told by control, at a time of its
//! own. Its answer goes out as soon as both are there, and not only when the peer sends it again after 5 s (#63).

use std::{collections::HashMap, time::Instant};

use ts_dataplane::DataPlane;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, PeerConfig};

const PEER: PeerId = PeerId(1);

/// A node, another that sends it a handshake, and that.
fn node_and_handshake() -> (DataPlane, NodeKeyPair, PacketMut) {
    let (key, peer_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let node = DataPlane::new(key.clone());
    let mut peer = DataPlane::new(peer_key.clone());
    let id = ts_tunnel::PeerId(PEER.0);
    peer.wireguard
        .upsert_peer(PeerConfig::new(id, key.public, [0; 32]));
    let data = PacketMut::from(vec![0; 16]);
    let sent = peer.wireguard.send(Instant::now(), [(id, vec![data])]);
    let handshake = sent.to_peers.into_values().flatten().next().unwrap();
    (node, peer_key, handshake)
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
