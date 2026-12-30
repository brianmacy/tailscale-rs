//! Tests that a ping proves an address to be a peer's only when a known peer's disco key sealed it (#67).

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use kameo::{
    actor::Spawn,
    message::{Context, Message},
};
use tokio::{net::UdpSocket, sync::mpsc};
use ts_disco_protocol::Ping;
use ts_keys::{DiscoKeyPair, NodeState};
use ts_transport::{DynEndpoint, PeerId};

use crate::{
    Env,
    dataplane::DataplaneActor,
    direct::{DirectActor, Pinged},
    disco::{Disco, SendDisco},
    peer_tracker, test_util,
};

/// How long a check waits for what should not come.
const WAIT: Duration = Duration::from_millis(500);

/// Passes on what the direct transport hears of pings.
#[derive(kameo::Actor)]
struct Recorder(mpsc::UnboundedSender<Pinged>);

impl Message<Pinged> for Recorder {
    type Reply = ();

    async fn handle(&mut self, msg: Pinged, _: &mut Context<Self, Self::Reply>) {
        // The test may be done with it.
        if self.0.send(msg).is_err() {
            tracing::debug!("nobody records pings any more");
        }
    }
}

/// A node with one peer, and a socket from which to send it disco messages: what the node hears of pings, its
/// address, our socket and the peer's keys.
async fn setup() -> (
    mpsc::UnboundedReceiver<Pinged>,
    SocketAddr,
    UdpSocket,
    DiscoKeyPair,
    NodeState,
) {
    let us = NodeState::generate();
    let env = Env::new(us.clone());
    let peer = NodeState::generate();
    let mut txn = env.kv_store().begin_transaction(peer_tracker::KV_OWNER);
    let mut node = test_util::node(1);
    node.node_key = peer.node_keys.public;
    node.disco_key = Some(peer.disco_keys.public);
    txn.Peers.insert(PeerId(1), node);
    txn.commit().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let recorder = Recorder::spawn(Recorder(tx));
    env.subscribe::<Pinged>(&recorder).await.unwrap();
    DataplaneActor::spawn(env.clone()).wait_for_startup().await;
    Disco::spawn(env.clone()).wait_for_startup().await;
    let direct = DirectActor::spawn((env.clone(), 0));
    direct.wait_for_startup().await;

    // The node's address, as our socket sees it.
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let hello = SendDisco {
        ep: DynEndpoint::udp(sock.local_addr().unwrap()),
        buf: Bytes::from_static(b"hello"),
        asks: true,
        peer: None,
    };
    direct.ask(hello).await.unwrap();
    let mut buf = [0; 64];
    let hello = test_util::arrives(&sock, sock.recv_from(&mut buf)).await;
    let (_, node) = hello.unwrap().unwrap();
    (rx, node, sock, peer.disco_keys, us)
}

/// A ping that `from` seals for the node.
fn ping(from: &DiscoKeyPair, us: &NodeState) -> Bytes {
    Disco::mk_pkt::<Ping>(
        Ping::size_with_padding(0),
        from,
        &us.disco_keys.public,
        |ping| {
            ping.tx_id = rand::random();
        },
    )
}

/// A known peer's ping proves the address that it comes from, with the peer's key: we answer there.
#[tokio::test]
async fn a_peers_ping_proves_its_address() {
    let (mut pinged, node, sock, peer, us) = setup().await;
    sock.send_to(&ping(&peer, &us), node).await.unwrap();
    let Pinged(addr, key) = tokio::time::timeout(Duration::from_secs(5), pinged.recv())
        .await
        .expect("the ping proves nothing")
        .unwrap();
    assert_eq!(addr, sock.local_addr().unwrap());
    assert_eq!(key, peer.public);
}

/// A ping that a key of nobody we know sealed proves nothing: anyone can make one.
#[tokio::test]
async fn a_ping_from_an_unknown_key_proves_nothing() {
    let (mut pinged, node, sock, _, us) = setup().await;
    sock.send_to(&ping(&DiscoKeyPair::random(), &us), node)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(WAIT, pinged.recv()).await.is_err(),
        "a stranger's ping proves its address"
    );
}
