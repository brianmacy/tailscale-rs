//! An underlay that is waited for, and sends slowly but steadily, as over a slow link, takes long for each batch.
//! As long as it tells of its progress, it is waited for, and nothing is dropped: it is slow, not stuck.
//!
//! In Tokio's paused time, which moves on only when all tasks wait: on a busy machine, the underlay's task could come to
//! its turn later than the dataplane waits for it, and would then rightly be passed over (#76).

#![cfg(feature = "async_tokio")]

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::nodes::*;
use ts_dataplane::async_tokio::{Arrivals, Rx, ToUnderlay};
use ts_transport::{DynEndpoint, UnderlayTransportId};

/// How many packets A sends B: more than A's queue for its underlay holds.
const PACKETS: u16 = 4800;

/// How many packets the underlay passes on per millisecond: some 15 Mbit/s, so that the batches the dataplane
/// gives it take longer than the 50 ms after which one that gets nowhere is passed over.
const PER_MS: usize = 1;

/// Hands what A sends to B, `PER_MS` packets each millisecond, and tells the dataplane after each if `tells`.
fn forward_slowly(
    mut sent: Rx<ToUnderlay>,
    me: ts_tunnel::NodePublicKey,
    to: (Arrivals, UnderlayTransportId),
    tells: bool,
) {
    let me = DynEndpoint::derp(me);
    let progress = sent.progress();
    tokio::spawn(async move {
        while let Some((_, packets)) = sent.recv().await {
            for chunk in packets.chunks(PER_MS) {
                tokio::time::sleep(Duration::from_millis(1)).await;
                to.0.receive((to.1, me.clone(), chunk.to_vec()))
                    .expect("the dataplane is there");
                if tells {
                    progress.made();
                }
            }
        }
    });
}

/// A sends B `PACKETS` as fast as it may, through an underlay that forwards them slowly: what B got, and how
/// many A dropped for its underlay.
async fn send_through_slow_underlay(tells: bool) -> (usize, u64) {
    let (a, a_sent) = node("100.64.0.1/32").await;
    let (mut b, b_sent) = node("100.64.0.2/32").await;
    configure(&a, &[(ts_transport::PeerId(1), &b)]).await;
    configure(&b, &[(ts_transport::PeerId(1), &a)]).await;
    forward_slowly(
        a_sent,
        a.key.public,
        (b.arrivals.clone(), b.underlay),
        tells,
    );
    let to_a = vec![(a.key.public, a.arrivals.clone(), a.underlay)];
    forward(
        b_sent,
        b.key.public,
        to_a,
        Default::default(),
        Default::default(),
    );
    tokio::spawn(a.dp.clone().run());
    tokio::spawn(b.dp.clone().run());
    tokio::time::timeout(PATIENCE, async {
        loop {
            a.up.send(batch(&a, &b, 1, 0, 1)).await.unwrap();
            if !arrived(&mut b.down, Duration::from_millis(100))
                .await
                .is_empty()
            {
                return;
            }
        }
    })
    .await
    .expect("the session comes up");
    while !arrived(&mut b.down, Duration::from_millis(50))
        .await
        .is_empty()
    {}

    let batches: Vec<_> = (0..PACKETS)
        .step_by(64)
        .map(|first| batch(&a, &b, 2, first, 64))
        .collect();
    let got = Arc::new(AtomicUsize::new(0));
    let reader = {
        let got = got.clone();
        tokio::spawn(async move {
            while let Some(batch) = b.down.recv().await {
                got.fetch_add(batch.len(), Ordering::Relaxed);
            }
        })
    };
    for batch in batches {
        a.up.send(batch).await.unwrap();
    }
    // Until all that wasn't dropped arrived.
    let mut last = usize::MAX;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = got.load(Ordering::Relaxed);
        if now == last {
            break;
        }
        last = now;
    }
    reader.abort();
    (last, a.dp.dropped().await.to_underlay)
}

/// It tells of its progress: all arrive, and nothing is dropped.
#[tokio::test(start_paused = true)]
async fn a_slow_underlay_that_gets_on_is_waited_for() {
    let (got, dropped) = send_through_slow_underlay(true).await;
    assert_eq!((got, dropped), (usize::from(PACKETS), 0));
}

/// It doesn't, as before: between two batches it seems stuck, is passed over, and much is dropped.
#[tokio::test(start_paused = true)]
async fn a_slow_underlay_that_doesnt_tell_is_passed_over() {
    let (got, dropped) = send_through_slow_underlay(false).await;
    assert!(dropped > 0, "got {got}");
    assert_eq!(got + dropped as usize, usize::from(PACKETS));
}
