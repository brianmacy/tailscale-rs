//! Tests that a node with a list of allowed users hears only their devices.

use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::timeout;
use ts_keys::NodeState;
use ts_netstack_smoltcp::{CreateSocket, netsock::UdpSocket};

use crate::{
    GetChannel, Runtime,
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

const PATIENCE: Duration = Duration::from_secs(30);
const ALICE: u8 = 1;
const MALLORY: u8 = 2;

fn profile(id: u8, login: &str) -> Value {
    json!({"ID": id, "LoginName": login})
}

/// Whether one packet gets an answer. The session is up, so none is lost on the way.
async fn answered(sock: &UdpSocket, peer: &TestNode) -> bool {
    let to = (peer.address(), ECHO_PORT).into();
    sock.send_to(to, b"hello").await.unwrap();
    let answer = timeout(Duration::from_millis(300), sock.recv_from_bytes());
    answer.await.is_ok()
}

/// Waits until packets are answered, or not any more.
async fn until(expected: bool, sock: &UdpSocket, peer: &TestNode, when: &str) {
    let wait = async { while answered(sock, peer).await != expected {} };
    let waited = timeout(PATIENCE, wait).await;
    assert!(waited.is_ok(), "{when}: expected an answer: {expected}");
    assert_eq!(answered(sock, peer).await, expected, "{when}");
}

/// Who is heard follows what control says of the peer and of its user. What the node asks a peer for, it gets from any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_devices_of_allowed_users_are_heard() {
    let relay = Relay::default();
    let keys = NodeState::generate;
    let allowed = ["Alice@example.com"];
    let host = TestNode::start_for_users(1, keys(), free_port().await, &relay, &allowed).await;
    let peer = TestNode::start(2, keys(), free_port().await, &relay).await;
    peer.knows(&host);
    let peer_as = |user: u8, tags: &[&str]| {
        let mut node = peer.describe();
        node["User"] = user.into();
        node["Tags"] = tags.into();
        node
    };
    let tell = |peer: Value, users: &[Value]| {
        let mut map = json!({"PeersChanged": [peer]});
        if !users.is_empty() {
            map["UserProfiles"] = users.into();
        }
        host.send(&map);
    };
    host.knows(&peer);
    host.echo().await;
    peer.echo().await;
    let (from_host, from_peer) = (host.bind(1000).await, peer.bind(1000).await);

    until(true, &from_host, &peer, "the host asks").await;
    until(false, &from_peer, &host, "nothing is known of the user").await;
    let (channel,) = peer.runtime.ask(GetChannel).await.unwrap();
    let (here, there) = ((peer.address(), 2000).into(), (host.address(), 22).into());
    let connecting = timeout(Duration::from_secs(1), channel.tcp_connect(here, there));
    assert!(connecting.await.is_err(), "not even refused");

    host.send(&json!({"UserProfiles": [profile(ALICE, "alice@EXAMPLE.com")]}));
    until(true, &from_peer, &host, "the user is allowed").await;
    let mallory = [profile(MALLORY, "mallory@example.com")];
    tell(peer_as(MALLORY, &[]), &mallory);
    until(false, &from_peer, &host, "another user has the device").await;
    assert!(answered(&from_host, &peer).await, "the host still asks");
    tell(peer_as(ALICE, &[]), &[]);
    until(true, &from_peer, &host, "the first one again").await;
    tell(peer_as(ALICE, &["tag:server"]), &[]);
    until(false, &from_peer, &host, "a tagged device").await;
    assert!(answered(&from_host, &peer).await, "the host asks it too");
    tell(peer_as(ALICE, &[]), &[]);
    until(true, &from_peer, &host, "without the tag").await;

    Runtime::stop(&host.runtime).await;
    Runtime::stop(&peer.runtime).await;
}
