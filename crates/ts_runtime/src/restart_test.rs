//! Tests how long a node is cut off from a peer that restarts.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use tokio::time::timeout;
use ts_keys::NodeState;

use crate::{
    Runtime,
    dataplane::{DataplaneActor, Fail},
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

/// How long it takes until a packet of `node` is answered, if it sends ten in a second.
async fn until_answered(node: &TestNode, peer: &TestNode, limit: Duration) -> Duration {
    let sock = node.bind(1000 + rand::random::<u16>() % 1000).await;
    let to: SocketAddr = (peer.address(), ECHO_PORT).into();
    let start = Instant::now();
    while start.elapsed() < limit {
        sock.send_to(to, b"hello").await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes());
        if answer.await.is_ok() {
            return start.elapsed();
        }
    }
    panic!("no answer within {limit:?}");
}

/// Restarts the peer of a node that has a session with it.
async fn cut_off_after_restart(new_port: bool, told: bool) -> Duration {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let echo = b.echo().await;
    until_answered(&a, &b, Duration::from_secs(30)).await;
    // Until they have a direct path.
    tokio::time::sleep(Duration::from_secs(8)).await;
    until_answered(&a, &b, Duration::from_secs(1)).await;

    echo.abort();
    Runtime::stop(&b.runtime).await;
    // As with a node that starts again with its saved keys: the disco key is never saved.
    let keys = NodeState {
        disco_keys: NodeState::generate().disco_keys,
        ..b.keys.clone()
    };
    let port = if new_port { free_port().await } else { b.port };
    let b = TestNode::start(2, keys, port, &relay).await;
    b.knows(&a);
    b.echo().await;
    if told {
        a.knows(&b);
    }
    let cut_off = until_answered(&a, &b, Duration::from_secs(200)).await;
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
    cut_off
}

/// A dataplane that fails ends the node, which its application sees: the others hold the queues of the one that failed,
/// so with a new one the node would look well and hear nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_dataplane_fails_ends() {
    for fail in [Fail::Actor, Fail::Path] {
        let relay = Relay::default();
        let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
        let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
        a.knows(&b);
        b.knows(&a);
        let _echo = b.echo().await;
        until_answered(&a, &b, Duration::from_secs(30)).await;

        let env = a.env().await;
        let failed = env.ask::<DataplaneActor, _>(None, fail, true).await;
        println!("{fail:?}: {failed:?}");
        let ended = timeout(Duration::from_secs(5), a.runtime.wait_for_shutdown()).await;
        assert!(ended.is_ok(), "{fail:?}: the node goes on");
        Runtime::stop(&b.runtime).await;
    }
}

/// Ends `node`, by stopping it or only by dropping it, and checks that nothing keeps its environment.
#[cfg(not(feature = "console"))]
async fn leaves_nothing(node: TestNode, stopped: bool) {
    let left = std::sync::Arc::downgrade(&node.env().await.disco_lines);
    if stopped {
        Runtime::stop(&node.runtime).await;
    }
    drop(node);
    let gone = async {
        while left.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let gone = timeout(Duration::from_secs(20), gone).await;
    let holders = left.strong_count();
    assert!(gone.is_ok(), "stopped: {stopped}, {holders} still hold it");
}

/// A node that is stopped, or whose last handle is dropped, leaves nothing behind: all of its actors stop, also those that
/// hold a reference to themselves, and nothing keeps its environment. Not with the `console` feature: kameo's
/// registry of actors then keeps the stopped ones for minutes, with their children's arguments.
#[cfg(not(feature = "console"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bare_node_that_has_ended_leaves_nothing_behind() {
    for stopped in [true, false] {
        let node = TestNode::start_alone(1, NodeState::generate(), free_port().await).await;
        leaves_nothing(node, stopped).await;
    }
}

/// Nor does one that signed in with an auth key and has an actor for its peer.
#[cfg(not(feature = "console"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_a_peer_that_has_ended_leaves_nothing_behind() {
    for stopped in [true, false] {
        let relay = Relay::default();
        let (keys, port) = (NodeState::generate(), free_port().await);
        let a = TestNode::start_with_auth_key(1, keys, port, &relay, "for-a-test").await;
        let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
        a.knows(&b);
        b.knows(&a);
        let _echo = b.echo().await;
        until_answered(&a, &b, Duration::from_secs(30)).await;
        leaves_nothing(a, stopped).await;
        Runtime::stop(&b.runtime).await;
    }
}

/// Control tells two nodes of each other one after the other. What the first sends before the second knows it is
/// answered as soon as it does, not when the first repeats its handshake after 5 s (#63).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_hears_of_us_later_answers_at_once() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    b.echo().await;
    a.knows(&b);
    let sock = a.bind(999).await;
    for _ in 0..5 {
        sock.send_to((b.address(), ECHO_PORT).into(), b"early")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    b.knows(&a);
    let took = until_answered(&a, &b, Duration::from_secs(1)).await;
    println!("answered {took:?} after the peer heard of us");
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// The same without DERP, so that there is no way to the peer until its path is found. The peer ignores our first
/// pings, as it doesn't know us yet; they go again within a second while our traffic waits, not after 5 s, and the
/// handshake that found no way goes as soon as the path is there (brianmacy/tailscale-rs#65).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_hears_of_us_later_is_reached_soon_without_derp() {
    let a = TestNode::start_alone(1, NodeState::generate(), free_port().await).await;
    let b = TestNode::start_alone(2, NodeState::generate(), free_port().await).await;
    b.echo().await;
    a.knows(&b);
    let start = Instant::now();
    let sock = a.bind(999).await;
    sock.send_to((b.address(), ECHO_PORT).into(), b"early")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.knows(&a);
    until_answered(&a, &b, Duration::from_secs(10)).await;
    let took = start.elapsed();
    println!("answered {took:?} after the first packet");
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// The same, with a reply that B sends once, as a DNS answer: A sends until B has its packet. B answers A's
/// handshake where it came from before B has a way to A, so the session is up first: the reply waits for the path
/// rather than being dropped (#63).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_reply_reaches_a_peer_that_we_heard_of_late_without_derp() {
    let a = TestNode::start_alone(1, NodeState::generate(), free_port().await).await;
    let b = TestNode::start_alone(2, NodeState::generate(), free_port().await).await;
    let (a_sock, b_sock) = (a.bind(999).await, b.bind(ECHO_PORT).await);
    let to_b: SocketAddr = (b.address(), ECHO_PORT).into();
    a.knows(&b);
    let start = Instant::now();
    a_sock.send_to(to_b, b"early").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.knows(&a);
    let (from, _) = timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(got) = timeout(Duration::from_millis(200), b_sock.recv_from_bytes()).await {
                break got.unwrap();
            }
            a_sock.send_to(to_b, b"again").await.unwrap();
        }
    })
    .await
    .expect("A's packets reach B");
    let heard = start.elapsed();

    b_sock.send_to(from, b"reply").await.unwrap();
    let answer = timeout(Duration::from_secs(5), async {
        loop {
            let (_, payload) = a_sock.recv_from_bytes().await.unwrap();
            if payload.as_ref() == b"reply" {
                break;
            }
        }
    })
    .await;
    let took = start.elapsed() - heard;
    assert!(
        answer.is_ok(),
        "B's one reply didn't reach A in {took:?}; B heard A after {heard:?}"
    );
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A direct path stays when DERP goes away: nothing about keeping it needs DERP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_outlives_derp() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    b.echo().await;
    until_answered(&a, &b, Duration::from_secs(30)).await;
    // Until they have a direct path.
    tokio::time::sleep(Duration::from_secs(8)).await;
    until_answered(&a, &b, Duration::from_secs(1)).await;

    relay.cut();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(40) {
        let waited = until_answered(&a, &b, Duration::from_secs(5)).await;
        assert!(
            waited < Duration::from_secs(1),
            "{waited:?} without an answer, {:?} after DERP went",
            start.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A peer that goes quiet after DERP went is reached directly again when traffic comes back, each time: with no
/// traffic for longer than 45 s, the dataplane counts the peer as inactive and the search for its path stops, so the
/// next packet starts the search again, with no DERP to carry its first packets or a call-me-maybe (#33's L4: once, a
/// peer that had fallen back to DERP stayed out of reach for 3 min 44 s while DERP and control were cut off). The
/// netmap stays as it was, as when control is cut off too. This waits about four minutes, in real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_peer_is_reached_directly_after_derp_went() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    b.echo().await;
    a.echo().await;
    until_answered(&a, &b, Duration::from_secs(30)).await;
    // Until they have a direct path.
    tokio::time::sleep(Duration::from_secs(8)).await;
    until_answered(&a, &b, Duration::from_secs(1)).await;

    relay.cut();
    let cut = Instant::now();
    let mut took = vec![];
    for (quiet, from_a) in [(60, true), (60, false), (90, true)] {
        tokio::time::sleep(Duration::from_secs(quiet)).await;
        let (node, peer) = if from_a { (&a, &b) } else { (&b, &a) };
        took.push((
            cut.elapsed().as_secs(),
            until_answered(node, peer, Duration::from_secs(60)).await,
        ));
    }
    eprintln!("(seconds since DERP went, until answered) after each quiet: {took:?}");
    for (at, waited) in took {
        assert!(
            waited < Duration::from_secs(10),
            "{waited:?} without an answer, {at} s after DERP went"
        );
    }
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Once the control server says that the peer has a new disco key, the next packet starts a new handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_is_back_at_once() {
    let (same_port, new_port) = tokio::join!(
        cut_off_after_restart(false, true),
        cut_off_after_restart(true, true),
    );
    println!("same port: {same_port:?}, new port: {new_port:?}");
    assert!(same_port.max(new_port) < Duration::from_secs(5));
}

/// If the control server says nothing, it takes until the node notices that it gets no answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_is_back_without_news() {
    let cut_off = cut_off_after_restart(false, false).await;
    println!("{cut_off:?}");
    assert!(cut_off < Duration::from_secs(20));
}
