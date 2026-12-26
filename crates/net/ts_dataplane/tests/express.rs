//! A ping that a node sends behind bulk data goes out first, when the underlay is behind.

#![cfg(feature = "async_tokio")]

mod common;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use common::nodes::*;
use ts_dataplane::async_tokio::{Arrivals, Rx, ToUnderlay};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

/// A ping from `src` to `dst`.
fn ping(src: &Node, dst: &Node) -> PacketMut {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.addr.addr(), dst.addr.addr()) else {
        unreachable!("v4");
    };
    let builder =
        etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64).icmpv4_echo_request(1, 1);
    let payload = [0u8; 56];
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();
    PacketMut::from(&out[..])
}

/// Hands what A sends to B, as [`forward`] does, but takes nothing from A's queue while `paused`; keeps the
/// lengths of the sealed packets that it took, in order, while `noted`.
fn forward_unless_paused(
    mut sent: Rx<ToUnderlay>,
    me: ts_tunnel::NodePublicKey,
    to: (Arrivals, UnderlayTransportId),
    paused: Arc<AtomicBool>,
    noted: Arc<std::sync::Mutex<Option<Vec<usize>>>>,
) {
    let me = DynEndpoint::derp(me);
    tokio::spawn(async move {
        loop {
            while paused.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let Some((_, packets)) = sent.recv().await else {
                return;
            };
            if let Some(noted) = noted.lock().unwrap().as_mut() {
                noted.extend(packets.iter().map(|p| p.len()));
            }
            to.0.receive((to.1, me.clone(), packets))
                .expect("the dataplane is there");
        }
    });
}

/// A sends B about 2 MB, which its underlay doesn't take meanwhile, and then a ping: the ping is the first that
/// the underlay gets once it reads again, and nothing is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ping_goes_ahead_of_bulk_data() {
    const BULK: u16 = 1600;
    let (a, a_sent) = node("100.64.0.1/32").await;
    let (mut b, b_sent) = node("100.64.0.2/32").await;
    configure(&a, &[(ts_transport::PeerId(1), &b)]).await;
    configure(&b, &[(ts_transport::PeerId(1), &a)]).await;
    let paused = Arc::new(AtomicBool::new(false));
    let noted = Arc::new(std::sync::Mutex::new(None));
    forward_unless_paused(
        a_sent,
        a.key.public,
        (b.arrivals.clone(), b.underlay),
        paused.clone(),
        noted.clone(),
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

    paused.store(true, Ordering::Relaxed);
    // The forwarder may wait for a batch already, and take one more: this one.
    a.up.send(batch(&a, &b, 3, 0, 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    for first in (0..BULK).step_by(64) {
        a.up.send(batch(&a, &b, 2, first, 64)).await.unwrap();
    }
    a.up.send((a.overlay_id, vec![ping(&a, &b)])).await.unwrap();
    // Until A has sealed all of it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    *noted.lock().unwrap() = Some(vec![]);
    paused.store(false, Ordering::Relaxed);

    // B passes the ping on too: after that last one, the first, and then the bulk data in order.
    let mut got = vec![];
    while let Ok(Some(batch)) =
        tokio::time::timeout(Duration::from_millis(500), b.down.recv()).await
    {
        got.extend(batch.iter().map(|p| (p.len() > 1000).then(|| marked(p))));
    }
    let bulk = (0..BULK).map(|seq| Some((2, seq)));
    let first = [Some((3, 0)), None];
    assert_eq!(got, first.into_iter().chain(bulk).collect::<Vec<_>>());
    let lengths = noted.lock().unwrap().take().unwrap();
    let small = lengths.iter().position(|&len| len < 200);
    assert_eq!(
        small,
        Some(0),
        "the ping is first, of {} packets",
        lengths.len()
    );
    assert_eq!(a.dp.dropped().await.to_underlay, 0);
}
