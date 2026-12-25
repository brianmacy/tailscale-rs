//! Packets from peers are taken by the task that reads them without waiting for the dataplane: one peer whose
//! packets are held up fills only its own lane, and the others' arrive.

#![cfg(feature = "async_tokio")]

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use common::nodes::*;
use ts_transport::DynEndpoint;

/// While A takes nothing from its lanes, as if its packets from B were held up, B sends far more than its lane
/// holds. The task that reads them, here the one forwarding B's, is never held up: it hands over all of B's
/// batches, and what doesn't fit is dropped and counted. C's packets, sent after, wait in their own lane and
/// arrive once A goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_held_up_holds_up_only_its_own() {
    let Star {
        mut a,
        peers,
        handed,
        a_running,
        ..
    } = star(2).await;
    let (b, c) = (&peers[0], &peers[1]);
    stop(a_running).await;

    // About 6 MB, more than a lane holds.
    const FLOOD: usize = 80 * 64;
    let (b_before, c_before) = (
        handed[0].load(Ordering::Relaxed),
        handed[1].load(Ordering::Relaxed),
    );
    for i in 0..FLOOD / 64 {
        b.up.send(batch(b, &a, b'b', (i * 64) as u16, 64))
            .await
            .unwrap();
    }
    all_read(handed[0].clone(), b_before + FLOOD)
        .await
        .expect("all that B sent is read, though A takes none of it");
    assert!(
        a.dp.dropped().await.from_underlay > 0,
        "what doesn't fit in B's lane is dropped and counted"
    );

    c.up.send(batch(c, &a, b'c', 0, 10)).await.unwrap();
    all_read(handed[1].clone(), c_before + 10)
        .await
        .expect("C's packets are read");

    // A goes on: C's packets were not dropped for B's.
    tokio::spawn(a.dp.clone().run());
    let got = arrived(&mut a.down, Duration::from_millis(500)).await;
    assert_eq!(count(&got, b'c'), 10);
    let from_b = count(&got, b'b');
    assert!(from_b > 0 && from_b < FLOOD, "B's lane's worth: {from_b}");
}

/// One read from a socket may bring 2 MB from one sender in one batch. An empty lane takes it whole; a lane
/// with less room takes what fits of it, in order, and drops and counts only the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_read_goes_in_as_far_as_it_fits() {
    let Star {
        mut a,
        peers,
        held,
        a_running,
        ..
    } = star(1).await;
    let b = &peers[0];
    stop(a_running).await;
    let from_b = |packets| (a.underlay, DynEndpoint::derp(b.key.public), packets);

    // About 2 MB.
    const READ: usize = 1700;
    hold(&held[0]);
    for i in 0..READ / 50 {
        b.up.send(batch(b, &a, b'b', (i * 50) as u16, 50))
            .await
            .unwrap();
    }
    let read = take_held(&held[0], READ).await;
    a.arrivals.receive(from_b(read)).unwrap();
    assert_eq!(
        a.dp.dropped().await.from_underlay,
        0,
        "an empty lane takes it"
    );

    // About 3 MB more, of which the lane has room for some.
    const MORE: usize = 2500;
    hold(&held[0]);
    for i in 0..MORE / 50 {
        let first = (READ + i * 50) as u16;
        b.up.send(batch(b, &a, b'b', first, 50)).await.unwrap();
    }
    let more = take_held(&held[0], MORE).await;
    a.arrivals.receive(from_b(more)).unwrap();
    let dropped = a.dp.dropped().await.from_underlay as usize;
    assert!(dropped > 0 && dropped < MORE, "{dropped} of {MORE} dropped");

    tokio::spawn(a.dp.clone().run());
    let got = arrived(&mut a.down, Duration::from_millis(500)).await;
    let seqs: Vec<u16> = got.iter().map(|(_, seq)| *seq).collect();
    let expected: Vec<u16> = (0..(READ + MORE - dropped) as u16).collect();
    assert_eq!(seqs, expected, "the first of each read, in order");
}

/// A lane that is refilled as fast as A opens it: A still passes on what it opened, and C's packets, in another
/// lane, arrive, while B's go on coming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lane_refilled_at_once_keeps_nobody_waiting() {
    let Star {
        mut a, peers, held, ..
    } = star(2).await;
    let (b, c) = (&peers[0], &peers[1]);

    // B's packets, to be handed over again and again, a few at a time. What A saw before, it opens and then
    // drops, so they keep it as busy as new ones.
    const POOL: usize = 2000;
    hold(&held[0]);
    for i in 0..POOL / 50 {
        b.up.send(batch(b, &a, b'b', (100 + i * 50) as u16, 50))
            .await
            .unwrap();
    }
    let pool = take_held(&held[0], POOL).await;
    let stop = Arc::new(AtomicBool::new(false));
    let feeder = {
        let (stop, arrivals) = (stop.clone(), a.arrivals.clone());
        let ep = DynEndpoint::derp(b.key.public);
        let underlay = a.underlay;
        std::thread::spawn(move || {
            for few in pool.chunks(4).cycle() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let few = few.iter().map(|p| p.as_ref().into()).collect();
                arrivals.receive((underlay, ep.clone(), few)).unwrap();
            }
        })
    };

    // A takes a few chunks from a lane in a round, 8 of up to 4 packets here, and passes on what it opened
    // before the next round: so the writes of B's packets are no larger.
    const ROUND: usize = 8 * 4;
    c.up.send(batch(c, &a, b'c', 0, 10)).await.unwrap();
    let got = tokio::time::timeout(PATIENCE, async {
        let (mut got, mut largest) = (vec![], 0);
        while count(&got, b'b') < 1000 || count(&got, b'c') < 10 {
            let Some(batch) = a.down.recv().await else {
                break;
            };
            let batch: Vec<_> = batch.iter().map(marked).collect();
            largest = largest.max(count(&batch, b'b'));
            got.extend(batch);
        }
        (got, largest)
    })
    .await;
    stop.store(true, Ordering::Relaxed);
    feeder.join().unwrap();
    let (got, largest) = got.expect("B's and C's packets arrive while B's lane is refilled");
    assert_eq!(count(&got, b'c'), 10);
    assert!(largest <= ROUND, "{largest} of B's packets in one write");
}

/// The keys of a session that ended leave the table of the receiving tasks with it, also when it just expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_of_expired_sessions_go() {
    let Star { a, .. } = star(1).await;
    assert_eq!(a.dp.sessions_known(), 1);
    {
        let mut inner = a.dp.inner().await;
        inner
            .wireguard
            .dispatch_events(Instant::now() + Duration::from_secs(600));
    }
    assert_eq!(a.dp.sessions_known(), 0);
}

/// Four peers that send far more than A takes fill all the room that the lanes share. A fifth still has the base
/// that each lane always has: its few packets are not dropped. Once A takes them all, the lanes are empty again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_few_peers_can_not_take_all_the_room() {
    let Star {
        mut a,
        peers,
        handed,
        a_running,
        ..
    } = star(5).await;
    stop(a_running).await;

    // About 6 MB each, more than a lane holds: together more than all lanes do.
    const FLOOD: usize = 80 * 64;
    let before: Vec<usize> = handed.iter().map(|h| h.load(Ordering::Relaxed)).collect();
    for i in 0..FLOOD / 64 {
        for peer in &peers[..4] {
            let first = (i * 64) as u16;
            peer.up
                .send(batch(peer, &a, b'x', first, 64))
                .await
                .unwrap();
        }
    }
    for i in 0..4 {
        all_read(handed[i].clone(), before[i] + FLOOD)
            .await
            .expect("all that they sent is read");
    }
    let dropped = a.dp.dropped().await.from_underlay;
    assert!(dropped > 0, "the lanes are full");

    let fifth = &peers[4];
    fifth.up.send(batch(fifth, &a, b'f', 0, 40)).await.unwrap();
    all_read(handed[4].clone(), before[4] + 40)
        .await
        .expect("the fifth's packets are read");
    assert_eq!(
        a.dp.dropped().await.from_underlay,
        dropped,
        "the fifth's packets fit in its lane's base"
    );

    tokio::spawn(a.dp.clone().run());
    let got = arrived(&mut a.down, Duration::from_millis(500)).await;
    assert_eq!(count(&got, b'f'), 40);
    assert_eq!(a.dp.bytes_in_lanes(), 0, "all that was taken is freed");
}
