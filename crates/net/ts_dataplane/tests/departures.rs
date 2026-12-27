//! Packets for peers sent without the dataplane's lock, and with it. See the `departures` module.

#![cfg(feature = "async_tokio")]

mod common;

use std::time::Duration;

use common::nodes::*;
use ts_dataplane::async_tokio::{Backpressure, Unsent};
use ts_transport::{DynEndpoint, PeerId};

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

/// What an overlay with a limit until sent has under way stays within it while the underlay takes nothing, wherever it
/// waits, and goes on as soon as some of it is sent. An underlay that isn't waited for doesn't hold it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overlay_can_have_a_limit_until_sent() {
    const LIMIT: u32 = 128 << 10;
    for backpressure in [Backpressure::Wait, Backpressure::Drop] {
        let Star { a, peers, .. } = star(1).await;
        let b = &peers[0];
        let (underlay, mut sent, _arrivals) = a.dp.new_underlay_transport(backpressure).await;
        a.dp.inner()
            .await
            .ur_out
            .table
            .insert(PeerId(1), (underlay, DynEndpoint::derp(b.key.public)));

        let up = a.up.clone().until_sent(Unsent {
            time: Duration::from_millis(1),
            bytes: (LIMIT, LIMIT),
        });
        let mut batches = 0;
        let send = async |n: u16| {
            let batch = batch(&a, b, b'o', n * 16, 16);
            tokio::time::timeout(Duration::from_millis(500), up.send(batch)).await
        };
        while batches < 50 && send(batches).await.is_ok() {
            batches += 1;
        }
        match backpressure {
            // 16 packets of 1228 bytes, and what each takes besides.
            Backpressure::Wait => assert_eq!(batches, 6),
            Backpressure::Drop => assert_eq!(batches, 50),
        }

        let first = sent
            .recv_with_space()
            .await
            .expect("the dataplane is there");
        assert_eq!(first.0.1.len() % 16, 0);
        drop(first);
        assert!(send(batches).await.is_ok());
    }
}
