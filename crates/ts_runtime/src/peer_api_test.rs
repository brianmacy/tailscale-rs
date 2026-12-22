//! Tests that peers reach a node's peer API when the rules let them reach its port or, as Go's
//! exit node asks for its DNS proxy, the internet on port 53, and nothing else beside it; and that
//! the API can ask the rules who may use it.

use std::{net::SocketAddr, time::Duration};

use tokio::time::timeout;
use ts_keys::NodeState;
use ts_netstack_smoltcp::CreateSocket;

use crate::{
    AllowsTcp, ExitNodeDnsAllows, GetChannel, PeerApiPort, Runtime,
    test_node::{Relay, TestNode, free_port},
};

const PEER_API: u16 = 5252;
const OTHER: u16 = 8080;

/// Whether `from` opens a TCP connection to `to` within a few seconds.
async fn connects(from: &TestNode, to: SocketAddr) -> bool {
    let (channel,) = from.runtime.ask(GetChannel).await.unwrap();
    let local = SocketAddr::from((from.address(), rand::random_range(49152..=u16::MAX)));
    let connect = channel.tcp_connect(local, to);
    matches!(timeout(Duration::from_secs(3), connect).await, Ok(Ok(_)))
}

/// Whether `from` gets through to `to` within 30 seconds. A refused connection comes back at once,
/// so this counts time and not tries: the node lets its peer API in only once its own addresses
/// have reached the dataplane, which on a slow machine takes a while after it starts.
async fn reaches(from: &TestNode, to: SocketAddr) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !connects(from, to).await {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// The node lets in nothing but DNS, to the internet too, so its peer API answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_peer_api_gets_past_the_rules() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    a.runtime.ask(PeerApiPort(Some(PEER_API))).await.unwrap();
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows_with_ports(&b, 53..=53);
    b.knows(&a);

    let (channel,) = a.runtime.ask(GetChannel).await.unwrap();
    let mut listeners = Vec::new();
    for port in [PEER_API, OTHER] {
        let listener = channel
            .tcp_listen((a.address(), port).into())
            .await
            .unwrap();
        listeners.push(tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                drop(stream);
            }
        }));
    }

    assert!(
        reaches(&b, (a.address(), PEER_API).into()).await,
        "the peer api is out of reach"
    );
    assert!(!connects(&b, (a.address(), OTHER).into()).await);

    // Go's exit node asks whether the peer may reach "the internet" on port 53.
    let allows = |dst: [u8; 4], port| {
        a.runtime.ask(AllowsTcp {
            src: b.address().into(),
            dst: dst.into(),
            port,
        })
    };
    assert!(allows([0, 0, 0, 0], 53).await.unwrap());
    assert!(!allows([0, 0, 0, 0], 80).await.unwrap());

    for listener in listeners {
        listener.abort();
    }
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A peer that the rules let reach neither the peer API's port nor the internet on port 53 can't
/// open a connection to it; one that may reach the port can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rules_decide_who_reaches_the_peer_api() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    a.runtime.ask(PeerApiPort(Some(PEER_API))).await.unwrap();
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows_with_ports(&b, OTHER..=OTHER);
    b.knows(&a);

    let (channel,) = a.runtime.ask(GetChannel).await.unwrap();
    let mut listeners = Vec::new();
    for port in [PEER_API, OTHER] {
        let listener = channel
            .tcp_listen((a.address(), port).into())
            .await
            .unwrap();
        listeners.push(tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                drop(stream);
            }
        }));
    }

    // Once the peers have found each other, the open port is reached and the peer API isn't.
    assert!(
        reaches(&b, (a.address(), OTHER).into()).await,
        "the open port is out of reach"
    );
    assert!(!connects(&b, (a.address(), PEER_API).into()).await);

    a.knows_with_ports(&b, PEER_API..=PEER_API);
    assert!(
        reaches(&b, (a.address(), PEER_API).into()).await,
        "the peer api is out of reach"
    );

    for listener in listeners {
        listener.abort();
    }
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// As an exit node's DNS proxy, the node refuses the names that control filters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dns_proxy_refuses_filtered_names() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let allows = async |name: &str| {
        let name = name.to_owned();
        a.runtime.ask(ExitNodeDnsAllows { name }).await.unwrap()
    };

    // A netmap without a DNS config filters nothing.
    a.knows(&b);
    let mut rounds = 0..50;
    while !allows("example.com.").await {
        assert!(rounds.next().is_some(), "still refused");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    a.send(&serde_json::json!({"DNSConfig": {"ExitNodeFilteredSet": [".ts.net"]}}));
    let mut rounds = 0..50;
    while allows("node.tailnet.ts.net.").await {
        assert!(rounds.next().is_some(), "still answered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(allows("example.com.").await);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
