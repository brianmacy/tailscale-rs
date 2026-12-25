//! A packet tunnel's reader that is behind holds up the packets for it, back to the socket they came from,
//! instead of having them dropped: as long as it takes some. One that takes nothing, or is gone, is passed over,
//! and handshakes and sending go on meanwhile.

#![cfg(feature = "async_tokio")]

mod common;

use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use common::nodes::*;
use ts_dataplane::async_tokio::{Arrivals, Backpressure, Rx, ToOverlay, ToUnderlay};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

/// A UDP packet from `src` to `dst` from port `port`, about 1200 bytes, numbered `seq`.
fn flow_packet(src: &Node, dst: &Node, port: u16, seq: u32) -> PacketMut {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.addr.addr(), dst.addr.addr()) else {
        unreachable!("v4");
    };
    let builder = etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64).udp(port, 53000);
    let mut payload = [0u8; 1200];
    payload[..4].copy_from_slice(&seq.to_be_bytes());
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();
    PacketMut::from(&out[..])
}

/// The source port and the number of a packet made by [`flow_packet`].
fn flow_of(packet: &PacketMut) -> (u16, u32) {
    let bytes = packet.as_ref();
    let port = u16::from_be_bytes([bytes[20], bytes[21]]);
    let payload = &bytes[bytes.len() - 1200..];
    (port, u32::from_be_bytes(payload[..4].try_into().unwrap()))
}

/// Hands what a node sends to `to` as a socket's reading task does when the dataplane may hold it up: each
/// batch waits while A's tunnel is behind. Counts what it handed over.
fn forward_waiting(
    mut sent: Rx<ToUnderlay>,
    me: ts_tunnel::NodePublicKey,
    to: Arrivals,
    underlay: UnderlayTransportId,
    handed: Arc<AtomicUsize>,
) {
    let me = DynEndpoint::derp(me);
    tokio::spawn(async move {
        while let Some((_, packets)) = sent.recv().await {
            let n = packets.len();
            to.receive_waiting((underlay, me.clone(), packets))
                .await
                .expect("the dataplane is there");
            handed.fetch_add(n, Ordering::Relaxed);
        }
    });
}

struct Tunnel {
    a: Node,
    b: Node,
    /// A's tunnel's receivers.
    queues: Vec<Rx<ToOverlay>>,
}

/// A with a packet tunnel of `queues` queues, with `backpressure`, and its peer B, whose packets reach A through
/// [`forward_waiting`]. The session is up.
async fn tunnel(queues: usize, backpressure: Backpressure) -> Tunnel {
    let (mut a, a_sent) = node("100.64.0.1/32").await;
    let (id, up, mut rxs) =
        a.dp.new_overlay_queues(NonZeroUsize::new(queues).unwrap(), backpressure)
            .await;
    a.overlay_id = id;
    a.up = up;
    let (b, b_sent) = node("100.64.0.2/32").await;
    configure(&a, &[(PeerId(1), &b)]).await;
    configure(&b, &[(PeerId(1), &a)]).await;
    let to_b = vec![(b.key.public, b.arrivals.clone(), b.underlay)];
    forward(
        a_sent,
        a.key.public,
        to_b,
        Default::default(),
        Default::default(),
    );
    forward_waiting(
        b_sent,
        b.key.public,
        a.arrivals.clone(),
        a.underlay,
        Default::default(),
    );
    tokio::spawn(a.dp.clone().run());
    tokio::spawn(b.dp.clone().run());

    tokio::time::timeout(PATIENCE, async {
        loop {
            b.up.send((b.overlay_id, vec![flow_packet(&b, &a, 1, 0)]))
                .await
                .unwrap();
            for rx in &mut rxs {
                if let Ok(Some(_)) =
                    tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
                {
                    return;
                }
            }
        }
    })
    .await
    .expect("the session comes up");
    // What else came meanwhile.
    for rx in &mut rxs {
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {}
    }
    Tunnel { a, b, queues: rxs }
}

/// Reads `rx` slowly, a batch and then a pause, until nothing comes for a while; returns the flows and numbers.
async fn read_slowly(rx: &mut Rx<ToOverlay>, pause: Duration) -> Vec<(u16, u32)> {
    let mut got = vec![];
    while let Ok(Some(batch)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
        got.extend(batch.iter().map(flow_of));
        tokio::time::sleep(pause).await;
    }
    got
}

/// Sends `n` packets of flow `port` from B to A, in batches of 64, waiting for room as an overlay does.
async fn send(t: &Tunnel, port: u16, first: u32, n: u32) {
    for start in (first..first + n).step_by(64) {
        let batch = (start..(start + 64).min(first + n))
            .map(|seq| flow_packet(&t.b, &t.a, port, seq))
            .collect();
        t.b.up.send((t.b.overlay_id, batch)).await.unwrap();
    }
}

/// B sends far more than all the queues on the way hold, about 12 MB, while A's tunnel is read slowly. With
/// `Wait`, nothing is dropped, and all of it arrives in order; with `Drop`, as for the netstack, the dataplane
/// drops what the tunnel has no room for, as it did for every tunnel before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_that_is_behind_loses_nothing() {
    const N: u32 = 10_000;
    for backpressure in [Backpressure::Wait, Backpressure::Drop] {
        let mut t = tunnel(1, backpressure).await;
        let before_b = t.b.dp.dropped().await;
        let sender = {
            let (b, a) = (t.b.up.clone(), t.b.overlay_id);
            let batches: Vec<Vec<PacketMut>> = (0..N)
                .step_by(64)
                .map(|start| {
                    (start..(start + 64).min(N))
                        .map(|seq| flow_packet(&t.b, &t.a, 7, seq))
                        .collect()
                })
                .collect();
            tokio::spawn(async move {
                for batch in batches {
                    b.send((a, batch)).await.unwrap();
                }
            })
        };
        let got = read_slowly(&mut t.queues[0], Duration::from_millis(1)).await;
        sender.await.unwrap();
        let a = t.a.dp.dropped().await;
        let b = t.b.dp.dropped().await;
        match backpressure {
            Backpressure::Wait => {
                assert_eq!(a.to_overlay, 0, "dropped for the tunnel");
                assert_eq!(a.from_underlay, 0, "dropped in the lanes");
                assert_eq!(
                    b.to_underlay - before_b.to_underlay,
                    0,
                    "dropped by the sender"
                );
                let expected: Vec<_> = (0..N).map(|seq| (7, seq)).collect();
                assert!(
                    got == expected,
                    "{} of {N} arrived, or out of order",
                    got.len()
                );
            }
            Backpressure::Drop => {
                assert!(
                    a.to_overlay + a.from_underlay > 0,
                    "a tunnel that drops drops what it has no room for"
                );
            }
        }
    }
}

/// The flows of `ports`, sent one packet each with all queues read, by the queue they came to.
async fn queue_of_flows(t: &mut Tunnel, ports: core::ops::Range<u16>) -> Vec<Vec<u16>> {
    for port in ports.clone() {
        send(t, port, 0, 1).await;
    }
    let mut by_queue = vec![];
    for rx in &mut t.queues {
        let mut seen = vec![];
        while let Ok(Some(batch)) =
            tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
        {
            seen.extend(batch.iter().map(|p| flow_of(p).0));
        }
        by_queue.push(seen);
    }
    assert_eq!(
        by_queue.iter().map(Vec::len).sum::<usize>(),
        ports.len(),
        "each flow's packet arrived once: {by_queue:?}"
    );
    by_queue
}

/// Sends `n` packets each of flows `one` and `other`, mixed in batches, from B to A while the caller reads; the
/// other's are numbered from `other_first`.
fn mixed(
    t: &Tunnel,
    one: u16,
    other: u16,
    n: u32,
    other_first: u32,
) -> tokio::task::JoinHandle<()> {
    let batches: Vec<Vec<PacketMut>> = (0..n)
        .step_by(32)
        .map(|first| {
            let mut batch = vec![];
            for seq in first..(first + 32).min(n) {
                batch.push(flow_packet(&t.b, &t.a, one, seq));
                batch.push(flow_packet(&t.b, &t.a, other, other_first + seq));
            }
            batch
        })
        .collect();
    let (up, id) = (t.b.up.clone(), t.b.overlay_id);
    tokio::spawn(async move {
        for batch in batches {
            up.send((id, batch)).await.unwrap();
        }
    })
}

/// Of two queues, one is never read. While it is full, the other's flows are held up too, but only for
/// `STALLED` (50 ms): then it is passed over, and what is for it is dropped and counted. After that, all of the
/// read queue's flows arrive, mixed with the unread one's. Each flow comes to one queue only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_that_is_never_read_is_passed_over() {
    let mut t = tunnel(2, Backpressure::Wait).await;
    let by_queue = queue_of_flows(&mut t, 100..132).await;
    assert!(
        by_queue.iter().all(|flows| !flows.is_empty()),
        "flows go to both queues: {by_queue:?}"
    );
    let (read, unread) = (by_queue[0][0], by_queue[1][0]);

    // More than the unread queue holds; then it takes nothing for longer than `STALLED`.
    send(&t, unread, 0, 1500).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    const EACH: u32 = 1500;
    let start = Instant::now();
    let sender = mixed(&t, read, unread, EACH, 1500);
    let got = read_slowly(&mut t.queues[0], Duration::ZERO).await;
    sender.await.unwrap();
    let took = start.elapsed();
    let expected: Vec<_> = (0..EACH).map(|seq| (read, seq)).collect();
    let (a, b) = (t.a.dp.dropped().await, t.b.dp.dropped().await);
    assert!(
        got == expected,
        "{} of {EACH} of the read queue's flow arrived, or others came; dropped by A {a:?}, by B {b:?}",
        got.len()
    );
    let dropped = t.a.dp.dropped().await.to_overlay;
    assert!(
        dropped >= u64::from(EACH),
        "what is for the unread queue is dropped and counted: {dropped}"
    );
    // 500 ms of them for the wait that ends `read_slowly`.
    assert!(took < Duration::from_secs(2), "held up for {took:?}");
}

/// A queue whose receiver is gone holds up nothing: what is for it is counted as dropped, and the other's flows
/// arrive at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_that_is_gone_holds_up_nothing() {
    let mut t = tunnel(2, Backpressure::Wait).await;
    let by_queue = queue_of_flows(&mut t, 100..132).await;
    let (read, gone) = (by_queue[0][0], by_queue[1][0]);
    drop(t.queues.pop());

    const EACH: u32 = 3000;
    let sender = mixed(&t, read, gone, EACH, 0);
    let got = read_slowly(&mut t.queues[0], Duration::ZERO).await;
    sender.await.unwrap();
    let (a, b) = (t.a.dp.dropped().await, t.b.dp.dropped().await);
    assert_eq!(
        got.len(),
        EACH as usize,
        "all of the other queue's flow arrived; dropped by A {a:?}, by B {b:?}"
    );
    let dropped = a.to_overlay;
    assert_eq!(
        dropped,
        u64::from(EACH),
        "what is for the gone queue is counted"
    );
}

/// While A's tunnel is full and not read, so that A takes nothing from its lanes and the socket's reader waits,
/// a new peer's handshake, which comes through the same socket, still gets through, and A still sends: to the
/// new peer, and to B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshakes_and_sending_go_on_while_a_tunnel_is_behind() {
    let (mut a, a_sent) = node("100.64.0.1/32").await;
    let (id, up, mut rxs) =
        a.dp.new_overlay_queues(NonZeroUsize::MIN, Backpressure::Wait)
            .await;
    a.overlay_id = id;
    a.up = up;
    let (b, b_sent) = node("100.64.0.2/32").await;
    let (c, c_sent) = node("100.64.0.3/32").await;
    configure(&a, &[(PeerId(1), &b), (PeerId(2), &c)]).await;
    configure(&b, &[(PeerId(1), &a)]).await;
    configure(&c, &[(PeerId(1), &a)]).await;
    let (to_b, to_c) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let peers = [
        (b.key.public, b.arrivals.clone(), b.underlay),
        (c.key.public, c.arrivals.clone(), c.underlay),
    ];
    // A's packets for B and C, counted by peer.
    {
        let (mut sent, me) = (a_sent, DynEndpoint::derp(a.key.public));
        let (to_b, to_c) = (to_b.clone(), to_c.clone());
        tokio::spawn(async move {
            while let Some((ep, packets)) = sent.recv().await {
                let n = packets.len();
                let i = peers
                    .iter()
                    .position(|(key, ..)| ep == DynEndpoint::derp(*key));
                let Some(i) = i else { continue };
                let (_, arrivals, underlay) = &peers[i];
                arrivals.receive((*underlay, me.clone(), packets)).unwrap();
                [&to_b, &to_c][i].fetch_add(n, Ordering::Relaxed);
            }
        });
    }
    // B's and C's packets for A through one socket, whose buffer holds 64 batches: its reader waits as the
    // dataplane says, and the senders wait for it, as B's dataplane waits for its UDP socket.
    let (socket, mut read) = tokio::sync::mpsc::channel(64);
    for (mut sent, key) in [(b_sent, b.key.public), (c_sent, c.key.public)] {
        let socket = socket.clone();
        tokio::spawn(async move {
            while let Some((_, packets)) = sent.recv().await {
                if socket
                    .send((DynEndpoint::derp(key), packets))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    {
        let (arrivals, underlay) = (a.arrivals.clone(), a.underlay);
        tokio::spawn(async move {
            while let Some((from, packets)) = read.recv().await {
                arrivals
                    .receive_waiting((underlay, from, packets))
                    .await
                    .unwrap();
            }
        });
    }
    tokio::spawn(a.dp.clone().run());
    tokio::spawn(b.dp.clone().run());
    tokio::spawn(c.dp.clone().run());

    // B's session, as `tunnel` does.
    tokio::time::timeout(PATIENCE, async {
        loop {
            b.up.send((b.overlay_id, vec![flow_packet(&b, &a, 1, 0)]))
                .await
                .unwrap();
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(100), rxs[0].recv()).await
            {
                return;
            }
        }
    })
    .await
    .expect("B's session comes up");
    let known = a.dp.sessions_known();

    // B floods A, whose tunnel is read slowly from now on: a batch every 20 ms, so that it is behind but never
    // passed over.
    let mut tunnel = rxs.pop().unwrap();
    let reader = tokio::spawn(async move {
        while tunnel.recv().await.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    // Until it is stopped: always more than the tunnel takes.
    let flood = {
        let (up, id) = (b.up.clone(), b.overlay_id);
        let batch: Vec<PacketMut> = (0..64).map(|j| flow_packet(&b, &a, 2, j)).collect();
        tokio::spawn(async move {
            loop {
                up.send((id, batch.clone())).await.unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;

    // C's first packet: a handshake with A first.
    c.up.send((c.overlay_id, vec![flow_packet(&c, &a, 3, 0)]))
        .await
        .unwrap();
    let handshake = tokio::time::timeout(PATIENCE, async {
        while a.dp.sessions_known() <= known {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        handshake.is_ok(),
        "A answered C's handshake while its tunnel was behind"
    );

    // A sends to both meanwhile.
    let (b_before, c_before) = (to_b.load(Ordering::Relaxed), to_c.load(Ordering::Relaxed));
    a.up.send((
        a.overlay_id,
        (0..10).map(|i| flow_packet(&a, &b, 4, i)).collect(),
    ))
    .await
    .unwrap();
    a.up.send((
        a.overlay_id,
        (0..10).map(|i| flow_packet(&a, &c, 4, i)).collect(),
    ))
    .await
    .unwrap();
    let sent = tokio::time::timeout(PATIENCE, async {
        while to_b.load(Ordering::Relaxed) < b_before + 10
            || to_c.load(Ordering::Relaxed) < c_before + 10
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        sent.is_ok(),
        "A sent to B and C while its tunnel was behind"
    );
    assert!(!flood.is_finished(), "the tunnel was still behind");
    assert_eq!(
        a.dp.dropped().await.to_overlay,
        0,
        "it was waited for, not passed over"
    );
    flood.abort();
    reader.abort();
}
