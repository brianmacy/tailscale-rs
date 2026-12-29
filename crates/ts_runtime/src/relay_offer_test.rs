//! A peer's offers of relay endpoints (#38), which the test makes as a peer that a node knows: how many handshakes
//! they start, which addresses get a bind, and that the manager wakes at a handshake's end and not after.

use std::{net::SocketAddr, time::Duration};

use serde_json::json;
use tokio::{net::UdpSocket, time::timeout};
use ts_disco_protocol::{CallMeMaybeVia, RelayEndpoint, SharedKey};
use ts_keys::{DiscoPublicKey, NodeState};
use ts_packet::PacketMut;

use crate::{
    disco::Disco,
    relay_manager::{MAX_ADDRESSES, MAX_OFFERED_HANDSHAKES, NextWake, RelayManager, sorted},
    test_node::{Relay, TestNode, free_port},
};

/// How long the node may take to answer an offer, a wait for what it does and not a bound on it.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long the server says it waits for a bind, so that the test sees handshakes end.
const BIND_LIFETIME: Duration = Duration::from_secs(5);

/// The peer as control describes it to the node.
fn describe(peer: &NodeState) -> serde_json::Value {
    let addresses = ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"];
    json!({
        "ID": 2,
        "StableID": "n2",
        "Name": "peer.example.ts.net.",
        "User": 1,
        "Cap": 152,
        "Key": peer.node_keys.public,
        "DiscoKey": peer.disco_keys.public,
        "Addresses": addresses,
        "AllowedIPs": addresses,
        "HomeDERP": 1,
        "Endpoints": [],
    })
}

/// Sends the node the peer's offer of an endpoint on a server with a new key, at `addresses`.
async fn offer(relay: &Relay, node: &TestNode, peer: &NodeState, addresses: Vec<SocketAddr>) {
    let endpoint = RelayEndpoint {
        server_disco: NodeState::generate().disco_keys.public,
        client_disco: sorted(node.keys.disco_keys.public, peer.disco_keys.public),
        lamport_id: 1,
        vni: 7,
        bind_lifetime: BIND_LIFETIME,
        steady_state_lifetime: Duration::from_secs(300),
        addresses,
    };
    let to: DiscoPublicKey = node.keys.disco_keys.public;
    let shared = SharedKey::new(&peer.disco_keys.private, &to);
    let sealed = Disco::seal::<CallMeMaybeVia>(
        CallMeMaybeVia::size_for_addresses(endpoint.addresses.len()),
        peer.disco_keys.public,
        &shared,
        |via| via.set_endpoint(&endpoint),
    );
    relay
        .deliver(
            peer.node_keys.public,
            node.keys.node_keys.public,
            vec![PacketMut::from(sealed.to_vec())],
        )
        .await;
}

/// How many datagrams `sock` gets within `wait`.
async fn count(sock: &UdpSocket, wait: Duration) -> usize {
    let mut buf = [0; 2048];
    let mut n = 0;
    while timeout(wait, sock.recv_from(&mut buf)).await.is_ok() {
        n += 1;
    }
    n
}

async fn sockets(n: usize) -> Vec<UdpSocket> {
    let mut sockets = Vec::new();
    for _ in 0..n {
        sockets.push(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    }
    sockets
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_offers_are_bounded_and_end_on_time() {
    let relay = Relay::default();
    let node = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let peer = NodeState::generate();
    // What the node sends the peer over DERP.
    let _from_node = relay.tap(peer.node_keys.public);
    node.knows_described(describe(&peer), 0..=u16::MAX);
    let env = node.env().await;
    let listen = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = listen.local_addr().unwrap();

    // Once the node knows the peer, an offer gets a bind.
    let mut bound = false;
    for _ in 0..50 {
        offer(&relay, &node, &peer, vec![at]).await;
        if count(&listen, Duration::from_millis(200)).await > 0 {
            bound = true;
            break;
        }
    }
    assert!(bound, "no bind for the peer's offer");

    // Addresses that can't be a server's, and repeated ones, get none; of the rest, the first MAX_ADDRESSES do.
    let servers = sockets(MAX_ADDRESSES + 8).await;
    let first = servers[0].local_addr().unwrap();
    let mut addresses: Vec<SocketAddr> = vec![
        ([0, 0, 0, 0], first.port()).into(),
        ([224, 0, 0, 1], first.port()).into(),
        ([255, 255, 255, 255], first.port()).into(),
        ([127, 0, 0, 1], 0).into(),
        first,
    ];
    addresses.extend(servers.iter().map(|sock| sock.local_addr().unwrap()));
    offer(&relay, &node, &peer, addresses).await;
    // The node sends each bind once, one address after the other: the offer takes its time through the relay and
    // the node's actors, so each bind is waited for. Once the last one is there, any other was sent before it,
    // and is there within a moment.
    let mut buf = [0; 2048];
    for (i, sock) in servers[..MAX_ADDRESSES].iter().enumerate() {
        let bind = timeout(PATIENCE, sock.recv_from(&mut buf)).await;
        assert!(bind.is_ok(), "no bind at address {i}");
    }
    let mut more = Vec::new();
    for sock in &servers {
        more.push(count(sock, Duration::from_millis(100)).await);
    }
    assert_eq!(more, vec![0; servers.len()], "more binds at each address");

    // Two are under way: of many more offers, only as many as make MAX_OFFERED_HANDSHAKES start.
    for _ in 0..20 {
        offer(&relay, &node, &peer, vec![at]).await;
    }
    let started = count(&listen, Duration::from_millis(500)).await;
    assert_eq!(started, MAX_OFFERED_HANDSHAKES - 2);

    // They end on time, and then the manager waits for nothing.
    tokio::time::sleep(BIND_LIFETIME + Duration::from_millis(500)).await;
    let next = env.ask::<RelayManager, _>(None, NextWake, true).await;
    assert_eq!(next.unwrap(), None, "a wake with nothing under way");

    // And a new offer is taken.
    offer(&relay, &node, &peer, vec![at]).await;
    assert_eq!(count(&listen, Duration::from_millis(500)).await, 1);
    let next = env.ask::<RelayManager, _>(None, NextWake, true).await;
    assert!(next.unwrap().is_some(), "no wake for the handshake's end");

    crate::Runtime::stop(&node.runtime).await;
}
