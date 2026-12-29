//! Tests a node that keeps its network map in a file: started again, it is reached before control answers, and
//! while control can't be reached.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::time::timeout;
use ts_keys::NodeState;

use crate::{
    Runtime,
    control_runner::Logout,
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

/// How long it takes until a packet of `node` is answered, if it sends ten in a second, or `None` after `limit`.
async fn answered_within(node: &TestNode, peer: &TestNode, limit: Duration) -> Option<Duration> {
    let sock = node.bind(1000 + rand::random::<u16>() % 1000).await;
    let to: SocketAddr = (peer.address(), ECHO_PORT).into();
    let start = Instant::now();
    while start.elapsed() < limit {
        sock.send_to(to, b"hello").await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes());
        if answer.await.is_ok() {
            return Some(start.elapsed());
        }
    }
    None
}

/// Waits until the file has been written after `since`.
async fn written(file: &Path, since: std::time::SystemTime) {
    let start = Instant::now();
    loop {
        let modified = std::fs::metadata(file).and_then(|meta| meta.modified());
        if modified.is_ok_and(|modified| modified >= since) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the map was not kept"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Node `a`, and node `b` that keeps its map in `file`, which lets `a` in. `b` answers on [`ECHO_PORT`].
async fn two_nodes(relay: &Relay, file: &Path) -> (TestNode, TestNode) {
    let a = TestNode::start(1, NodeState::generate(), free_port().await, relay).await;
    let b = TestNode::start_keeping(2, NodeState::generate(), free_port().await, relay, file).await;
    let since = std::time::SystemTime::now();
    a.knows(&b);
    b.knows(&a);
    b.echo().await;
    answered_within(&a, &b, Duration::from_secs(30))
        .await
        .expect("a reaches b");
    written(file, since).await;
    (a, b)
}

fn kept_file(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("netmap.json")
}

/// The exit node starts again while control can't be reached: its peers reach it by the kept map.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_started_again_is_reached_before_control_answers() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    Runtime::stop(&b.runtime).await;
    b.control.hold_sign_ins();
    let b = b.start_again(&relay, Some(&file)).await;
    b.echo().await;
    let took = answered_within(&a, &b, Duration::from_secs(30)).await;
    let took = took.expect("the kept map lets a in");
    println!("answered {took:?} after the start, with control not answering");
    assert_eq!(
        b.control.requests().streams,
        1,
        "control sent b nothing new"
    );

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Without the kept map, the same start reaches nobody until control answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_kept_map_a_node_waits_for_control() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    Runtime::stop(&b.runtime).await;
    b.control.hold_sign_ins();
    let b = b.start_again(&relay, None).await;
    b.echo().await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(5)).await, None);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A kept map whose packet filter lets nobody in lets nobody in after the start either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_map_without_a_filter_lets_nothing_in() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    let since = std::time::SystemTime::now();
    b.send(&json!({"PacketFilter": []}));
    written(&file, since).await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(2)).await, None);

    Runtime::stop(&b.runtime).await;
    b.control.hold_sign_ins();
    let b = b.start_again(&relay, Some(&file)).await;
    b.echo().await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(5)).await, None);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Signing out removes the kept map at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_out_removes_the_kept_map() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    b.runtime.ask(Logout).await.unwrap();
    assert!(!file.exists());

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
