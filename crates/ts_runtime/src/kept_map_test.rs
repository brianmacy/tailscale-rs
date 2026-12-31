//! Tests a node that keeps its network map in a file: started again, it is reached before control answers, and
//! while control can't be reached.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use jiff::SignedDuration;
use serde_json::json;
use tokio::time::timeout;
use ts_keys::NodeState;

use crate::{
    KeptMapState, Runtime,
    control_runner::{
        ControlRunner, KeptNetworkMap, LoggedOut, Logout, SetClockAhead, SetWriteDelay,
        TailnetLockStatus, UpdateMessage, WritesAsked,
    },
    test_control::Silent,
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

/// The time that a file next to `file` gets if it is written now. Linux takes it from a clock that moves only every few
/// milliseconds, so it may lie before `SystemTime::now()` of a moment ago.
fn file_time(file: &Path) -> std::time::SystemTime {
    let probe = file.with_extension("time");
    std::fs::write(&probe, "").unwrap();
    modified(&probe)
}

/// Waits until the file has been written after `since`.
async fn written(file: &Path, since: std::time::SystemTime) {
    let start = Instant::now();
    loop {
        let modified = std::fs::metadata(file).and_then(|meta| meta.modified());
        if modified.as_ref().is_ok_and(|modified| *modified >= since) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the map was not kept: changed at {modified:?}, wanted {since:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Node `a`, and node `b` that keeps its map in `file`, which lets `a` in. `b` answers on [`ECHO_PORT`].
async fn two_nodes(relay: &Relay, file: &Path) -> (TestNode, TestNode) {
    let a = TestNode::start(1, NodeState::generate(), free_port().await, relay).await;
    let b = TestNode::start_keeping(2, NodeState::generate(), free_port().await, relay, file).await;
    let since = file_time(file);
    a.knows(&b);
    // Once b has started again, it answers soon only to an address of a's that it knows, and a may use any of its own.
    b.knows_described(a.describe_with_endpoints().await, 0..=u16::MAX);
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

async fn kept_map(node: &TestNode) -> Option<KeptMapState> {
    node.runtime.ask(KeptNetworkMap).await.unwrap()
}

/// Stops `b` and starts it again from the kept map in `file`, with control not answering, until `a` reaches it.
async fn started_again_on_the_kept_map(
    a: &TestNode,
    b: TestNode,
    relay: &Relay,
    file: &Path,
) -> TestNode {
    Runtime::stop(&b.runtime).await;
    b.control.keep_silent(usize::MAX, Silent::Any);
    let b = b.start_again(relay, Some(file)).await;
    b.echo().await;
    answered_within(a, &b, Duration::from_secs(30))
        .await
        .expect("the kept map lets a in");
    b
}

/// The exit node starts again while control can't be reached: its peers reach it by the kept map.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_started_again_is_reached_before_control_answers() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    Runtime::stop(&b.runtime).await;
    b.control.keep_silent(usize::MAX, Silent::Any);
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
    let state = kept_map(&b).await.expect("b says it runs on the kept map");
    let now = jiff::Timestamp::now();
    assert!(state.heard < now && now - state.heard < SignedDuration::from_mins(1));
    assert_eq!(state.until, state.heard + SignedDuration::from_hours(24));

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Control answers the restarted node with a sign-in, as for a node removed meanwhile: what the kept map let in is
/// cut off at once, and the map is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_asked_for_ends_the_kept_map() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    // No registration is answered until a is let in. The next one after that asks for a sign-in.
    Runtime::stop(&b.runtime).await;
    b.control.keep_silent(usize::MAX, Silent::Any);
    b.control.hold_sign_ins();
    let b = b.start_again(&relay, Some(&file)).await;
    b.echo().await;
    answered_within(&a, &b, Duration::from_secs(30))
        .await
        .expect("the kept map lets a in while control is silent");
    assert!(kept_map(&b).await.is_some(), "b runs on the kept map");
    b.control.keep_silent(0, Silent::Any);

    let start = Instant::now();
    while kept_map(&b).await.is_some() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "b still runs on the kept map"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("off the kept map {:?} later", start.elapsed());
    assert_eq!(
        answered_within(&a, &b, Duration::from_secs(3)).await,
        None,
        "a is cut off"
    );
    assert!(!file.exists(), "the kept map is removed");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Control asks a node that runs on control's own map for a sign-in: the file goes too, so that a later start without
/// control doesn't let in what control no longer does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_asked_for_while_running_removes_the_kept_map() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    assert!(kept_map(&b).await.is_none(), "b runs on control's map");

    b.control.hold_sign_ins();
    b.control.end_stream();
    let start = Instant::now();
    while file.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the kept map is still there"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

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
    b.control.keep_silent(usize::MAX, Silent::Any);
    let b = b.start_again(&relay, None).await;
    b.echo().await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(5)).await, None);
    assert_eq!(kept_map(&b).await, None);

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

    let since = file_time(&file);
    b.send(&json!({"PacketFilter": []}));
    written(&file, since).await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(2)).await, None);

    Runtime::stop(&b.runtime).await;
    b.control.keep_silent(usize::MAX, Silent::Any);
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

    assert_eq!(b.runtime.ask(Logout).await.unwrap(), LoggedOut::Yes);
    assert!(!file.exists());

    // Control's stream still runs: what it sends next, a keepalive or a whole map, is not kept.
    b.send(&json!({"KeepAlive": true}));
    b.knows(&a);
    tokio::time::sleep(WRITTEN_BY).await;
    assert!(!file.exists(), "the map was kept again after the sign-out");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A sign-out that control doesn't take removes the map as well. The node carries on, and keeps a map again only
/// from control's next whole one, not from a keepalive on top of nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_failed_sign_out_only_a_whole_map_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    b.control.ask_to_wait(1, 0, "300");
    let answer = b.runtime.ask(Logout).await.unwrap();
    assert!(matches!(answer, LoggedOut::Failed(_)), "{answer:?}");
    assert!(!file.exists());
    b.send(&json!({"KeepAlive": true}));
    tokio::time::sleep(WRITTEN_BY).await;
    assert!(!file.exists(), "a keepalive was kept");

    let since = file_time(&file);
    b.knows(&a);
    written(&file, since).await;

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Longer than the kept map takes to be written in tests, for a change and for `heard` alone.
const WRITTEN_BY: Duration = Duration::from_secs(3);

/// The file's time of change.
fn modified(file: &Path) -> std::time::SystemTime {
    std::fs::metadata(file).unwrap().modified().unwrap()
}

/// A keepalive changes only when control was heard: the file is written for it seldom, not after each one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keepalive_is_written_seldom() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = modified(&file);

    b.send(&json!({"KeepAlive": true}));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(modified(&file), before, "written for a keepalive at once");
    written(&file, before + Duration::from_millis(1)).await;

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A slow disk holds up neither control's updates nor the node's answers, and a sign-out during a write leaves no
/// file: the write that was under way doesn't bring it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_write_holds_nothing_up_and_a_sign_out_wins() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    let env = b.env().await;
    let slow = env.ask::<ControlRunner, _>(None, SetWriteDelay(Duration::from_secs(2)), true);
    slow.await.unwrap();

    b.knows_with_ports(&a, 1..=100);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = Instant::now();
    kept_map(&b).await;
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "the node answered only after {:?}, once the map was written",
        start.elapsed()
    );

    assert_eq!(b.runtime.ask(Logout).await.unwrap(), LoggedOut::Yes);
    assert!(!file.exists());
    tokio::time::sleep(WRITTEN_BY).await;
    assert!(!file.exists(), "the write under way brought the file back");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A day after control was last heard, the node stops using the kept map while it runs: its peers and its packet
/// filter go, and it says so. By the wall clock: the clock that moves on is not told to anyone, as after the machine
/// slept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_map_a_day_old_is_taken_away() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    let b = started_again_on_the_kept_map(&a, b, &relay, &file).await;

    let env = b.env().await;
    let almost = SignedDuration::from_hours(24) - SignedDuration::from_mins(1);
    let ahead = env.ask::<ControlRunner, _>(None, SetClockAhead(almost), true);
    ahead.await.unwrap();
    assert!(kept_map(&b).await.is_some(), "still used a minute before");
    answered_within(&a, &b, Duration::from_secs(5))
        .await
        .expect("still reached a minute before");

    let ahead =
        env.ask::<ControlRunner, _>(None, SetClockAhead(SignedDuration::from_hours(24)), true);
    ahead.await.unwrap();
    let start = Instant::now();
    while kept_map(&b).await.is_some() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the kept map is still used"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(answered_within(&a, &b, Duration::from_secs(3)).await, None);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// Something from control that is no map, as a keepalive, doesn't replace the kept map: it stays in use, and its peers
/// still reach the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keepalive_first_leaves_the_kept_map_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    let b = started_again_on_the_kept_map(&a, b, &relay, &file).await;
    let before = kept_map(&b).await.expect("on the kept map");

    let env = b.env().await;
    let keepalive = UpdateMessage::Next(Arc::new(ts_control::StateUpdate::default()));
    env.ask::<ControlRunner, _>(None, keepalive, true)
        .await
        .unwrap();
    let after = kept_map(&b).await.expect("still on the kept map");
    assert!(after.heard > before.heard, "control was heard");
    answered_within(&a, &b, Duration::from_secs(5))
        .await
        .expect("the kept peer still reaches b");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// A write that fails, as on a full disk, is tried again seldom, not after each change; once it works again, the map is
/// kept again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_write_is_tried_again_seldom() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;
    let env = b.env().await;
    let asked = async || {
        env.ask::<ControlRunner, _>(None, WritesAsked, true)
            .await
            .unwrap()
    };
    // Where the new file is written first, a directory: each write fails.
    let new = dir.path().join("netmap.json.new");
    std::fs::create_dir(&new).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    b.knows_with_ports(&a, 1..=100);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let failed_at = asked().await;
    for ports in 101..=104 {
        b.knows_with_ports(&a, 1..=ports);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(asked().await, failed_at, "tried again after each change");

    std::fs::remove_dir(&new).unwrap();
    let since = file_time(&file);
    written(&file, since).await;

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// The Tailnet Lock chain of Go's test vectors, and its key's secret.
fn locked_chain() -> Vec<u8> {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../control_plane/ts_tka/tests/fixtures/go_vectors.json"
    ))
    .unwrap();
    let genesis = vectors["inform"][0]["genesis"].as_str().unwrap();
    let byte = |i| u8::from_str_radix(&genesis[i..i + 2], 16).unwrap();
    (0..genesis.len()).step_by(2).map(byte).collect()
}

/// With Tailnet Lock on, a peer in the kept map whose signature doesn't check is left out after the start, as it
/// is from control's map.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_peer_without_a_good_signature_is_not_reached() {
    let dir = tempfile::tempdir().unwrap();
    let file = kept_file(&dir);
    let relay = Relay::default();
    let (a, b) = two_nodes(&relay, &file).await;

    // The tailnet is locked, and a's key carries a signature that no trusted key made.
    b.control.lock_tailnet(&locked_chain(), b"secret-one");
    let mut peer = a.describe();
    peer["KeySignature"] = json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [7u8; 64],
    ));
    peer["CapMap"] = json!({"https://tailscale.com/cap/tailnet-lock": []});
    let since = file_time(&file);
    let mut node = b.describe();
    node["CapMap"] = json!({"https://tailscale.com/cap/tailnet-lock": []});
    b.send(&json!({
        "Node": node,
        "Peers": [peer],
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
        "TKAInfo": {"Head": b.control.tailnet_lock_head()},
    }));
    let left_out = async |node: &TestNode| {
        let env = node.env().await;
        let start = Instant::now();
        loop {
            let status = env.ask::<ControlRunner, _>(None, TailnetLockStatus, true);
            let status = status.await.unwrap();
            let filtered = status.filtered_peers.iter();
            // With the chain at hand: left out for its signature, not for want of a chain.
            if status.problem.is_none()
                && filtered
                    .into_iter()
                    .any(|peer| peer.node_key == a.keys.node_keys.public)
            {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "a is not left out: {status:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    left_out(&b).await;
    written(&file, since).await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(2)).await, None);

    Runtime::stop(&b.runtime).await;
    b.control.keep_silent(usize::MAX, Silent::Any);
    let b = b.start_again(&relay, Some(&file)).await;
    b.echo().await;
    assert!(kept_map(&b).await.is_some(), "b runs on the kept map");
    left_out(&b).await;
    assert_eq!(answered_within(&a, &b, Duration::from_secs(5)).await, None);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
