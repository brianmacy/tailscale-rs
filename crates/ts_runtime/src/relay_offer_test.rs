//! A peer's offers of relay endpoints (#38), which the test makes as a peer that a node knows: how many handshakes
//! they start, which addresses get a bind, which challenge is answered, and that the manager wakes at a handshake's end
//! and not after.

use std::{net::SocketAddr, time::Duration};

use kameo::{
    actor::{ActorRef, Spawn},
    mailbox,
    message::{Context, Message},
};
use serde_json::json;
use tokio::{net::UdpSocket, sync::oneshot, time::timeout};
use ts_dataplane::GeneveHeader;
use ts_disco_protocol::{
    BindUdpRelayEndpoint, BindUdpRelayEndpointAnswer, BindUdpRelayEndpointChallenge, CHALLENGE_LEN,
    CallMeMaybeVia, Packet, RelayEndpoint, SharedKey,
};
use ts_keys::{DiscoPublicKey, NodeState};
use ts_packet::PacketMut;

use crate::{
    disco::Disco,
    relay_manager::{
        MAX_ADDRESSES, MAX_OFFERED_HANDSHAKES, NextWake, OFFERS_WITHIN, RelayManager,
        RelayServerKeys, sorted,
    },
    test_node::{Relay, TestNode, free_port},
};

/// How long the node may take to answer an offer, a wait for what it does and not a bound on it.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long the server says it waits for a bind, so that the test sees handshakes end.
const BIND_LIFETIME: Duration = Duration::from_secs(5);

/// The peer as control describes it to the node.
fn describe(peer: &NodeState) -> serde_json::Value {
    describe_as(2, peer)
}

/// As [`describe`], a peer with this ID.
fn describe_as(id: u8, peer: &NodeState) -> serde_json::Value {
    let addresses = [
        format!("100.64.0.{id}/32"),
        format!("fd7a:115c:a1e0::{id}/128"),
    ];
    json!({
        "ID": id,
        "StableID": format!("n{id}"),
        "Name": format!("peer{id}.example.ts.net."),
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

/// The VNI of every offered endpoint.
const VNI: u32 = 7;

/// Sends the node the peer's offer of an endpoint on a server with a new key, at `addresses`.
async fn offer(relay: &Relay, node: &TestNode, peer: &NodeState, addresses: Vec<SocketAddr>) {
    let server = NodeState::generate().disco_keys.public;
    offer_on(relay, node, peer, server, addresses).await;
}

/// As [`offer`], on the server with the disco key `server_disco`.
async fn offer_on(
    relay: &Relay,
    node: &TestNode,
    peer: &NodeState,
    server_disco: DiscoPublicKey,
    addresses: Vec<SocketAddr>,
) {
    offer_newer(relay, node, peer, server_disco, 1, addresses).await;
}

/// As [`offer_on`], with this Lamport ID.
async fn offer_newer(
    relay: &Relay,
    node: &TestNode,
    peer: &NodeState,
    server_disco: DiscoPublicKey,
    lamport_id: u64,
    addresses: Vec<SocketAddr>,
) {
    let endpoint = RelayEndpoint {
        server_disco,
        client_disco: sorted(node.keys.disco_keys.public, peer.disco_keys.public),
        lamport_id,
        vni: VNI,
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

/// Holds up what is sent to it until it is told to begin.
struct Held;

impl kameo::Actor for Held {
    type Args = oneshot::Receiver<()>;
    type Error = std::convert::Infallible;

    async fn on_start(begin: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        begin.await.unwrap();
        Ok(Self)
    }
}

impl Message<RelayServerKeys> for Held {
    type Reply = ();

    async fn handle(&mut self, _: RelayServerKeys, _: &mut Context<Self, ()>) {}
}

/// A bind goes out only once all who take the server's messages by its key have the key: its challenge can be there at
/// once, would be dropped as a stranger's, and is not sent again (#76).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bind_waits_until_the_servers_key_is_known() {
    let relay = Relay::default();
    let node = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let peer = NodeState::generate();
    let _from_node = relay.tap(peer.node_keys.public);
    node.knows_described(describe(&peer), 0..=u16::MAX);
    let sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = sock.local_addr().unwrap();

    // Once the node knows the peer, an offer gets a bind.
    let mut bound = false;
    for _ in 0..50 {
        offer(&relay, &node, &peer, vec![at]).await;
        if count(&sock, Duration::from_millis(200)).await > 0 {
            bound = true;
            break;
        }
    }
    assert!(bound, "no bind for the peer's offer");

    // Another one that wants the keys, as the dataplane does, but whose mailbox is full.
    let (begin, begun) = oneshot::channel();
    let held = Held::spawn_with_mailbox(begun, mailbox::bounded(1));
    let env = node.env().await;
    env.subscribe::<RelayServerKeys>(&held).await.unwrap();
    while held.tell(RelayServerKeys::default()).try_send().is_ok() {}

    offer(&relay, &node, &peer, vec![at]).await;
    let early = count(&sock, Duration::from_millis(500)).await;
    assert_eq!(early, 0, "a bind before the server's key is known");
    begin.send(()).unwrap();
    let mut buf = [0; 2048];
    let bind = timeout(PATIENCE, sock.recv_from(&mut buf)).await;
    assert!(bind.is_ok(), "no bind once the server's key is known");

    crate::Runtime::stop(&node.runtime).await;
}

/// A challenge of another handshake, as one of an earlier generation that comes late, is not answered, and the
/// valid one after it still is. Go has checked this since tailscale/tailscale 3e71d675f.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_challenge_of_the_current_handshake_is_answered() {
    let relay = Relay::default();
    let node = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let peer = NodeState::generate();
    let _from_node = relay.tap(peer.node_keys.public);
    node.knows_described(describe(&peer), 0..=u16::MAX);
    let server = NodeState::generate().disco_keys;
    let sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = sock.local_addr().unwrap();
    let mut buf = [0; 2048];

    // Once the node knows the peer, an offer gets a bind.
    let mut bind = None;
    for _ in 0..50 {
        offer_on(&relay, &node, &peer, server.public, vec![at]).await;
        if let Ok(got) = timeout(Duration::from_millis(200), sock.recv_from(&mut buf)).await {
            bind = Some(got.unwrap());
            break;
        }
    }
    let (len, from) = bind.expect("a bind for the peer's offer");
    let packet = Packet::from_encrypted_bytes_mut(&mut buf[GeneveHeader::LEN..len]).unwrap();
    let packet = packet.decrypt_in_place(&server.private).unwrap();
    let generation = packet
        .as_msg::<BindUdpRelayEndpoint>()
        .expect("a bind")
        .generation
        .get();

    let shared = SharedKey::new(&server.private, &node.keys.disco_keys.public);
    let challenge = |generation: u32, challenge: [u8; CHALLENGE_LEN]| {
        let sealed = Disco::seal::<BindUdpRelayEndpointChallenge>(
            BindUdpRelayEndpointChallenge::SIZE,
            server.public,
            &shared,
            |msg| {
                msg.vni.set(VNI);
                msg.generation.set(generation);
                msg.remote_key = peer.disco_keys.public;
                msg.challenge = challenge;
            },
        );
        let header = GeneveHeader::encode(GeneveHeader::PROTO_DISCO, VNI, true);
        [&header[..], &sealed[..]].concat()
    };
    let (stale, valid) = ([1; CHALLENGE_LEN], [2; CHALLENGE_LEN]);
    let earlier = challenge(generation.wrapping_sub(1), stale);
    sock.send_to(&earlier, from).await.unwrap();
    sock.send_to(&challenge(generation, valid), from)
        .await
        .unwrap();

    // The first answer is to the valid one. Pings to the peer go through the server too.
    let answer = timeout(PATIENCE, async {
        loop {
            let (len, _) = sock.recv_from(&mut buf).await.unwrap();
            let packet = &mut buf[GeneveHeader::LEN..len];
            let packet = Packet::from_encrypted_bytes_mut(packet).unwrap();
            let Ok(packet) = packet.decrypt_in_place(&server.private) else {
                continue;
            };
            if let Some(answer) = packet.as_msg::<BindUdpRelayEndpointAnswer>() {
                return (answer.generation.get(), answer.challenge);
            }
        }
    })
    .await
    .expect("an answer to the valid challenge");
    assert_eq!(answer, (generation, valid));

    crate::Runtime::stop(&node.runtime).await;
}

/// A peer's offer that names the server and VNI of another peer's handshake, with whatever Lamport ID, neither ends that
/// handshake nor keeps it from starting (brianmacy/tailscale-rs#74).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_offer_leaves_another_peers_handshake_alone() {
    let relay = Relay::default();
    let node = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let (peer, other) = (NodeState::generate(), NodeState::generate());
    let _to_peer = relay.tap(peer.node_keys.public);
    let _to_other = relay.tap(other.node_keys.public);
    node.knows_described(describe(&peer), 0..=u16::MAX);
    node.send(&json!({"PeersChanged": [describe_as(3, &other)]}));

    // The other peer's offers reach the node first in one case, and second in the other.
    for other_first in [false, true] {
        let server = NodeState::generate().disco_keys;
        let [sock, others]: [UdpSocket; 2] = sockets(2).await.try_into().unwrap();
        let at = sock.local_addr().unwrap();
        let others_at = others.local_addr().unwrap();
        let mut buf = [0; 2048];
        let mut bind = None;
        // Until the node knows both.
        for _ in 0..50 {
            if other_first {
                offer_newer(
                    &relay,
                    &node,
                    &other,
                    server.public,
                    u64::MAX,
                    vec![others_at],
                )
                .await;
                if count(&others, Duration::from_millis(200)).await == 0 {
                    continue;
                }
            }
            offer_on(&relay, &node, &peer, server.public, vec![at]).await;
            if let Ok(got) = timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await {
                bind = Some(got.unwrap());
                break;
            }
        }
        let (len, from) = bind.expect("a bind for the peer's offer");
        let packet = Packet::from_encrypted_bytes_mut(&mut buf[GeneveHeader::LEN..len]).unwrap();
        let packet = packet.decrypt_in_place(&server.private).unwrap();
        let bind = packet.as_msg::<BindUdpRelayEndpoint>().expect("a bind");
        assert_eq!(bind.remote_key, peer.disco_keys.public);
        let generation = bind.generation.get();
        if !other_first {
            offer_newer(
                &relay,
                &node,
                &other,
                server.public,
                u64::MAX,
                vec![others_at],
            )
            .await;
            assert_eq!(count(&others, Duration::from_millis(500)).await, 1);
        }

        // The peer's handshake goes on.
        let shared = SharedKey::new(&server.private, &node.keys.disco_keys.public);
        let sealed = Disco::seal::<BindUdpRelayEndpointChallenge>(
            BindUdpRelayEndpointChallenge::SIZE,
            server.public,
            &shared,
            |msg| {
                msg.vni.set(VNI);
                msg.generation.set(generation);
                msg.remote_key = peer.disco_keys.public;
                msg.challenge = [3; CHALLENGE_LEN];
            },
        );
        let header = GeneveHeader::encode(GeneveHeader::PROTO_DISCO, VNI, true);
        let challenge = [&header[..], &sealed[..]].concat();
        sock.send_to(&challenge, from).await.unwrap();
        let answered = timeout(PATIENCE, sock.recv_from(&mut buf)).await;
        assert!(answered.is_ok(), "no answer, other first: {other_first}");
    }

    crate::Runtime::stop(&node.runtime).await;
}

/// Newer and newer offers of one endpoint, each of which takes the place of the one before, start no more handshakes
/// than others do, and once the time is up, one is taken again (brianmacy/tailscale-rs#74).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newer_offers_of_one_endpoint_are_bounded_too() {
    let relay = Relay::default();
    let node = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let peer = NodeState::generate();
    let _from_node = relay.tap(peer.node_keys.public);
    node.knows_described(describe(&peer), 0..=u16::MAX);
    let server = NodeState::generate().disco_keys.public;
    let sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = sock.local_addr().unwrap();

    // Once the node knows the peer, an offer gets a bind.
    let mut lamport_id = 0;
    let mut bound = 0;
    while bound == 0 && lamport_id < 50 {
        lamport_id += 1;
        offer_newer(&relay, &node, &peer, server, lamport_id, vec![at]).await;
        bound = count(&sock, Duration::from_millis(200)).await;
    }
    assert_eq!(bound, 1, "no bind for the peer's offer");
    for _ in 0..40 {
        lamport_id += 1;
        offer_newer(&relay, &node, &peer, server, lamport_id, vec![at]).await;
    }
    let started = bound + count(&sock, Duration::from_millis(500)).await;
    assert_eq!(started, MAX_OFFERED_HANDSHAKES);

    tokio::time::sleep(OFFERS_WITHIN).await;
    offer_newer(&relay, &node, &peer, server, lamport_id + 1, vec![at]).await;
    assert_eq!(count(&sock, Duration::from_millis(500)).await, 1);

    crate::Runtime::stop(&node.runtime).await;
}
