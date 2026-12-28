//! Tests what a node tells of a peer that stops answering and comes back.

use std::time::{Duration, Instant};

use tokio::time::timeout;
use ts_keys::NodeState;

use crate::{
    GetPeerHealth, PeerHealth, PeerHealthChanges, PeerPath,
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

/// As WireGuard waits before it takes a silent peer for one that lost its session, and a bit.
const NO_ANSWER: Duration = Duration::from_secs(16);

/// What `node` tells of `peer`.
async fn health(node: &TestNode, peer: &TestNode) -> Option<PeerHealth> {
    let all = node.runtime.ask(GetPeerHealth).await.unwrap();
    let key = peer.keys.node_keys.public;
    all.into_iter()
        .find_map(|(of, health)| (of == key).then_some(health))
}

/// Waits, only by the changes that `node` tells of, until `is` holds for what it tells of `peer`.
async fn until(
    node: &TestNode,
    peer: &TestNode,
    limit: Duration,
    is: impl Fn(&PeerHealth) -> bool,
) -> PeerHealth {
    let mut changes = node.runtime.ask(PeerHealthChanges).await.unwrap();
    let mut last = None;
    let found = timeout(limit, async {
        loop {
            changes.borrow_and_update();
            last = health(node, peer).await;
            if let Some(health) = last.as_ref().filter(|health| is(health)) {
                return health.clone();
            }
            changes.changed().await.unwrap();
        }
    });
    match found.await {
        Ok(health) => health,
        Err(_) => panic!("still {last:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_stops_answering_and_comes_back() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    assert_eq!(health(&a, &b).await, None);
    a.knows(&b);
    b.knows(&a);
    let echo = b.echo().await;

    // One that sends all the time, whether or not there is an answer.
    let socket = a.bind(1000).await;
    let to = (b.address(), ECHO_PORT).into();
    let sender = tokio::spawn(async move {
        loop {
            socket.send_to(to, b"hello").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let direct = |health: &PeerHealth| matches!(health.path, Some(PeerPath::Direct(_)));
    let is_up =
        |health: &PeerHealth| health.last_handshake.is_some() && health.handshake_pending.is_none();
    let up = until(&a, &b, Duration::from_secs(30), |health| {
        is_up(health) && direct(health)
    });
    let up = up.await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let well = health(&a, &b).await.unwrap();
    let recent = Instant::now() - Duration::from_millis(900);
    assert!(well.last_received.unwrap() > recent, "{well:?}");
    assert!(well.last_sent.unwrap() > recent, "{well:?}");

    echo.abort();
    let (keys, port) = (b.keys.clone(), b.port);
    b.runtime.stop_gracefully().await.unwrap();
    b.runtime.wait_for_shutdown().await;
    let gone = Instant::now();
    let silent = until(&a, &b, NO_ANSWER, |health| {
        health.handshake_pending.is_some()
    });
    let silent = silent.await;
    let since = silent.unanswered_since.expect("nothing came back");
    assert!(since <= gone + Duration::from_secs(1), "{silent:?}");
    // The last packets may still be on their way when it is gone.
    assert!(silent.last_received.unwrap() <= since, "{silent:?}");
    assert!(silent.last_sent.unwrap() > since, "it still sends");
    let retried = until(&a, &b, Duration::from_secs(7), |health| {
        health
            .handshake_pending
            .is_some_and(|pending| pending.initiations >= 2)
    });
    let began = |health: &PeerHealth| health.handshake_pending.unwrap().since;
    assert_eq!(began(&retried.await), began(&silent));

    let b = TestNode::start(2, keys, port, &relay).await;
    b.knows(&a);
    let _echo = b.echo().await;
    let back = until(&a, &b, Duration::from_secs(15), |health| {
        is_up(health) && health.last_handshake > up.last_handshake
    });
    back.await;
    // The answers may take a moment more: they come and go without being told.
    let heard = timeout(Duration::from_secs(10), async {
        while health(&a, &b).await.unwrap().last_received <= silent.last_received {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    heard.await.expect("nothing from it");
    sender.abort();
}
