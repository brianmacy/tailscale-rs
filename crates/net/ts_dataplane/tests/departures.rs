//! Packets for peers sent without the dataplane's lock, and with it. See the `departures` module.

#![cfg(feature = "async_tokio")]

mod common;

use std::time::Duration;

use common::nodes::*;

/// A peer's packets arrive in the order they were sent when batches go now without the lock, now with it,
/// while others are still being sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_holds_between_the_fast_and_the_slow_way() {
    let Star { a, mut peers, .. } = star(1).await;
    let mut b = peers.remove(0);
    let (fast_before, slow_before) = a.dp.sent_fast_and_slow();

    const ROUNDS: usize = 40;
    const N: usize = 64;
    // By turns, a few batches each way.
    let slow = |round: usize| round / 3 % 2 == 1;
    for round in 0..ROUNDS {
        a.dp.send_slow_only(slow(round));
        let first = (round * N) as u16;
        a.up.send(batch(&a, &b, b'o', first, N)).await.unwrap();
    }
    a.dp.send_slow_only(false);

    let got = arrived(&mut b.down, Duration::from_millis(500)).await;
    let seqs: Vec<u16> = got
        .iter()
        .filter(|(m, _)| *m == b'o')
        .map(|(_, seq)| *seq)
        .collect();
    let want: Vec<u16> = (0..(ROUNDS * N) as u16).collect();
    assert_eq!(seqs, want, "all, in order");

    let (fast, slow_sent) = a.dp.sent_fast_and_slow();
    // The switch counts when A takes a batch, which may be after the next is queued.
    let (fast, slow_sent) = (fast - fast_before, slow_sent - slow_before);
    assert_eq!(fast + slow_sent, ROUNDS);
    assert!(fast >= ROUNDS / 4, "{fast} went without the lock");
    assert!(slow_sent >= ROUNDS / 4, "{slow_sent} went with it");
}

/// A peer that is removed gets nothing more, though it had a live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_peer_gets_nothing_more() {
    let Star { a, mut peers, .. } = star(1).await;
    let mut b = peers.remove(0);
    a.up.send(batch(&a, &b, b'o', 0, 8)).await.unwrap();
    let got = arrived(&mut b.down, Duration::from_millis(300)).await;
    assert_eq!(count(&got, b'o'), 8, "B is sent to");

    a.dp.inner()
        .await
        .wireguard
        .remove_peer(ts_tunnel::PeerId(1));
    let before = a.dp.sent_fast_and_slow();
    a.up.send(batch(&a, &b, b'r', 0, 8)).await.unwrap();
    let got = arrived(&mut b.down, Duration::from_millis(300)).await;
    assert_eq!(count(&got, b'r'), 0, "nothing after it is removed");
    assert_eq!(
        a.dp.sent_fast_and_slow(),
        before,
        "nothing was sealed for it"
    );
}
