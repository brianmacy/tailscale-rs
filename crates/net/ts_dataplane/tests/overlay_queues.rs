//! A packet tunnel's reader that is behind holds up the packets for it, back to the socket they came from,
//! instead of having them dropped: as long as it takes some. One that takes nothing, or is gone, is passed over,
//! and handshakes and sending go on meanwhile.

#![cfg(feature = "async_tokio")]

mod common;

use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use common::nodes::*;
use ts_dataplane::async_tokio::{Arrivals, Backpressure, Rx, ToOverlay, ToUnderlay};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

/// From when on a pause of a tunnel's reader may have had it passed over: that is after 50 ms, less what a busy
/// machine takes between looking at the clock and at the queue.
const PAUSED: Duration = Duration::from_millis(40);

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
/// batch waits while A's tunnel is behind. What comes meanwhile waits in between, as on the network and in the
/// system's socket: the sender is another machine, whose own socket goes on. Counts what it handed over.
fn forward_waiting(
    mut sent: Rx<ToUnderlay>,
    me: ts_tunnel::NodePublicKey,
    to: Arrivals,
    underlay: UnderlayTransportId,
    handed: Arc<AtomicUsize>,
) {
    let me = DynEndpoint::derp(me);
    let (network, mut socket) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some((_, packets)) = sent.recv().await {
            if network.send(packets).is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(packets) = socket.recv().await {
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

/// Reads `rx` slowly, a batch and then a pause, until nothing comes for a while. Returns the flows and numbers, and
/// the longest time that nothing was taken, from `since` to the last batch.
async fn read_timed(
    rx: &mut Rx<ToOverlay>,
    pause: Duration,
    since: Instant,
) -> (Vec<(u16, u32)>, Duration) {
    let (mut got, mut last, mut longest) = (vec![], since, Duration::ZERO);
    while let Ok(Some(batch)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
        longest = longest.max(last.elapsed());
        last = Instant::now();
        got.extend(batch.iter().map(flow_of));
        tokio::time::sleep(pause).await;
    }
    (got, longest)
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
///
/// A busy machine may keep the reader itself from running for longer than `STALLED` (50 ms), and then it is rightly
/// passed over: such a round proves nothing and is run again. A loss without such a pause fails at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_that_is_behind_loses_nothing() {
    const N: u32 = 10_000;
    let mut paused = 0;
    let mut rounds = vec![Backpressure::Drop, Backpressure::Wait];
    while let Some(backpressure) = rounds.pop() {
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
        let since = Instant::now();
        let (got, longest) = read_timed(&mut t.queues[0], Duration::from_millis(1), since).await;
        sender.await.unwrap();
        let a = t.a.dp.dropped().await;
        let b = t.b.dp.dropped().await;
        match backpressure {
            Backpressure::Wait => {
                if a.to_overlay + a.from_underlay > 0 && longest >= PAUSED {
                    paused += 1;
                    assert!(paused < 10, "this machine pauses the reader every time");
                    rounds.push(backpressure);
                    continue;
                }
                assert_eq!(
                    a.to_overlay, 0,
                    "dropped for the tunnel, whose reader paused for {longest:?} at most"
                );
                assert_eq!(
                    a.from_underlay, 0,
                    "dropped in the lanes; the tunnel's reader paused for {longest:?} at most"
                );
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

/// A tunnel that takes a batch every 25 ms is slow, not stuck: the inbound task waits for more room than one batch
/// frees, so longer than 50 ms in all, and the socket's reader must wait as long, rather than drop. A round in which
/// the machine kept the tunnel's reader from running for long is run again, as above.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_that_takes_a_little_at_a_time_loses_nothing() {
    const N: u32 = 3000;
    for _ in 0..10 {
        let mut t = tunnel(1, Backpressure::Wait).await;
        let batches: Vec<Vec<PacketMut>> = (0..N)
            .step_by(64)
            .map(|start| {
                (start..(start + 64).min(N))
                    .map(|seq| flow_packet(&t.b, &t.a, 7, seq))
                    .collect()
            })
            .collect();
        let (up, id) = (t.b.up.clone(), t.b.overlay_id);
        let since = Instant::now();
        let sender = tokio::spawn(async move {
            for batch in batches {
                up.send((id, batch)).await.unwrap();
            }
        });
        let (got, longest) = read_timed(&mut t.queues[0], Duration::from_millis(25), since).await;
        sender.await.unwrap();
        let dropped = t.a.dp.dropped().await;
        if dropped.to_overlay + dropped.from_underlay > 0 && longest >= PAUSED {
            continue;
        }
        let expected: Vec<_> = (0..N).map(|seq| (7, seq)).collect();
        assert!(
            got == expected,
            "{} of {N} arrived, or out of order; dropped {dropped:?}; the reader paused for {longest:?} at most",
            got.len()
        );
        return;
    }
    panic!("this machine pauses the reader every time");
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

/// Sends as [`mixed`] does and reads all of `one`'s flow. Returns what came, how long the round took, and how many
/// packets were dropped on the way to the queues in it.
///
/// On a busy machine the reader itself may get no turn for `STALLED` (50 ms). Its queue is then rightly passed over,
/// which says nothing about the other queue, so such a round is done again, up to five times.
async fn read_mixed(
    t: &mut Tunnel,
    one: u16,
    other: u16,
    n: u32,
    other_first: u32,
) -> (Vec<(u16, u32)>, Duration, u64) {
    let mut round = 1;
    loop {
        let before = t.a.dp.dropped().await.to_overlay;
        let start = Instant::now();
        let sender = mixed(t, one, other, n, other_first);
        let (got, longest) = read_timed(&mut t.queues[0], Duration::ZERO, start).await;
        sender.await.unwrap();
        let took = start.elapsed();
        if got.len() == n as usize || longest < Duration::from_millis(50) || round == 5 {
            return (got, took, t.a.dp.dropped().await.to_overlay - before);
        }
        println!("round {round}: the reader got no turn for {longest:?}");
        round += 1;
    }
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
    let (got, took, _) = read_mixed(&mut t, read, unread, EACH, 1500).await;
    let expected: Vec<_> = (0..EACH).map(|seq| (read, seq)).collect();
    let (a, b) = (t.a.dp.dropped().await, t.b.dp.dropped().await);
    assert!(
        got == expected,
        "{} of {EACH} of the read queue's flow arrived, or others came; dropped by A {a:?}, by B {b:?}",
        got.len()
    );
    assert!(
        a.to_overlay >= u64::from(EACH),
        "what is for the unread queue is dropped and counted: {a:?}"
    );
    // 500 ms of them for the wait that ends `read_timed`.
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
    let (got, _, dropped) = read_mixed(&mut t, read, gone, EACH, 0).await;
    let (a, b) = (t.a.dp.dropped().await, t.b.dp.dropped().await);
    assert_eq!(
        got.len(),
        EACH as usize,
        "all of the other queue's flow arrived; dropped by A {a:?}, by B {b:?}"
    );
    assert_eq!(
        dropped,
        u64::from(EACH),
        "what is for the gone queue is counted"
    );
}

/// While A's tunnel is full and not read, so that A takes nothing from its lanes and the socket's reader waits,
/// a new peer's handshake, which comes through the same socket, still gets through, and A still sends: to the
/// new peer, and to B. A round in which the machine kept the tunnel's reader from running for long is run again, as
/// above (#76).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshakes_and_sending_go_on_while_a_tunnel_is_behind() {
    for _ in 0..10 {
        let (dropped, longest) = handshake_and_send_while_a_tunnel_is_behind().await;
        if dropped > 0 && longest >= PAUSED {
            continue;
        }
        assert_eq!(
            dropped, 0,
            "it was waited for, not passed over; its reader paused for {longest:?} at most"
        );
        return;
    }
    panic!("this machine pauses the reader every time");
}

/// One round of the test above. Returns what was dropped for the tunnel, and the longest time that its reader took
/// nothing.
async fn handshake_and_send_while_a_tunnel_is_behind() -> (u64, Duration) {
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
    let taken = Arc::new(Mutex::new((Instant::now(), Duration::ZERO)));
    let reader = {
        let taken = taken.clone();
        tokio::spawn(async move {
            while tunnel.recv().await.is_some() {
                {
                    let (last, longest) = &mut *taken.lock().unwrap();
                    *longest = last.elapsed().max(*longest);
                    *last = Instant::now();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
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
    let dropped = a.dp.dropped().await.to_overlay;
    let (last, longest) = *taken.lock().unwrap();
    flood.abort();
    reader.abort();
    (dropped, longest.max(last.elapsed()))
}

/// B and C both flood A, whose tunnel is read slowly but never passed over. B's lane came first, and the tunnel's
/// queue is nearly full all the time: the room that the reader frees each round must not all go to the lane at the
/// front, which C's lane would otherwise only get what B leaves of, less than a chunk of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_at_the_front_takes_not_all_the_room() {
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
    forward(
        a_sent,
        a.key.public,
        vec![
            (b.key.public, b.arrivals.clone(), b.underlay),
            (c.key.public, c.arrivals.clone(), c.underlay),
        ],
        Default::default(),
        Default::default(),
    );
    // Each through a socket of its own, so that only the lanes are shared.
    for (sent, key) in [(b_sent, b.key.public), (c_sent, c.key.public)] {
        forward_waiting(
            sent,
            key,
            a.arrivals.clone(),
            a.underlay,
            Default::default(),
        );
    }
    tokio::spawn(a.dp.clone().run());
    tokio::spawn(b.dp.clone().run());
    tokio::spawn(c.dp.clone().run());

    let mut tunnel = rxs.pop().unwrap();
    for (from, port) in [(&b, 1), (&c, 3)] {
        tokio::time::timeout(PATIENCE, async {
            loop {
                from.up
                    .send((from.overlay_id, vec![flow_packet(from, &a, port, 0)]))
                    .await
                    .unwrap();
                if let Ok(Some(batch)) =
                    tokio::time::timeout(Duration::from_millis(100), tunnel.recv()).await
                    && batch.iter().any(|packet| flow_of(packet).0 == port)
                {
                    return;
                }
            }
        })
        .await
        .expect("the session comes up");
    }
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), tunnel.recv()).await {}

    // From now on read slowly, a batch every 5 ms, counting B's and C's packets by their ports.
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let reader = {
        let counts = counts.clone();
        tokio::spawn(async move {
            while let Some(batch) = tunnel.recv().await {
                for packet in batch.iter() {
                    match flow_of(packet).0 {
                        2 => counts[0].fetch_add(1, Ordering::Relaxed),
                        9 => counts[1].fetch_add(1, Ordering::Relaxed),
                        _ => 0,
                    };
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let flood = |from: &Node, port: u16| {
        let (up, id) = (from.up.clone(), from.overlay_id);
        let batch: Vec<PacketMut> = (0..64).map(|j| flow_packet(from, &a, port, j)).collect();
        tokio::spawn(async move {
            loop {
                up.send((id, batch.clone())).await.unwrap();
            }
        })
    };
    let b_flood = flood(&b, 2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c_flood = flood(&c, 9);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let before = [0, 1].map(|i| counts[i].load(Ordering::Relaxed));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let [to_b, to_c] = [0, 1].map(|i| counts[i].load(Ordering::Relaxed) - before[i]);
    assert!(!b_flood.is_finished() && !c_flood.is_finished());
    eprintln!("in 1 s: B {to_b}, C {to_c}");
    assert!(to_b > 0, "B got nothing");
    assert!(
        to_c * 3 >= to_b,
        "C got {to_c} packets through in 1 s, B {to_b}: less than a third as many"
    );
    b_flood.abort();
    c_flood.abort();
    reader.abort();
}

/// A tunnel whose reader frees room gets packets again at once, not when the inbound task next looks: a TUN
/// device's writer takes a 1 MiB queue's last 768 KiB in under a millisecond at 10 Gbit/s, and would run dry
/// meanwhile. On a paused clock, which goes on only while every task waits: once B's flood holds the inbound
/// task back, A's queue is emptied, and the next packets must come with no time passed. They came after the
/// 1 ms that the task slept while held.
#[tokio::test(start_paused = true)]
async fn freed_room_wakes_the_way_in() {
    let mut t = tunnel(1, Backpressure::Wait).await;
    let sender = mixed(&t, 7, 8, 20_000, 0);
    // Less than the 50 ms after which a queue that takes nothing is passed over.
    tokio::time::sleep(Duration::from_millis(10)).await;
    // The clock's ticks are whole milliseconds: what else wakes in this one finds the queue still full.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    // All that is there, without Tokio's budget for a task ending it early.
    let mut emptied = 0;
    let rx = &mut t.queues[0];
    while let Ok(Some(batch)) =
        tokio::task::unconstrained(tokio::time::timeout(Duration::ZERO, rx.recv())).await
    {
        emptied += batch.len();
    }
    assert!(emptied > 500, "the queue was full: {emptied} packets");
    let freed = tokio::time::Instant::now();
    rx.recv().await.expect("more come");
    assert_eq!(freed.elapsed(), Duration::ZERO, "the next packets waited");
    sender.abort();
}

/// What [`paced`] measured.
struct Paced {
    /// Bits per second that the readers got, in all.
    rate: f64,
    /// The share of the time that the readers, on time, found nothing to take.
    starved: f64,
    /// What A dropped meanwhile, for the tunnel and in the lanes.
    dropped: (u64, u64),
}

/// A's tunnel of `queues` queues, each read by a thread of its own no faster than `rate / queues` bits per second,
/// as a TUN device's queue is written, while B sends four flows for each queue, as fast as A takes them. For
/// [`a_paced_reader_is_kept_busy`].
async fn paced(queues: usize, rate: f64) -> Paced {
    const WARM: Duration = Duration::from_millis(500);
    const WINDOW: Duration = Duration::from_secs(2);
    let mut t = tunnel(queues, Backpressure::Wait).await;
    let by_queue = queue_of_flows(&mut t, 100..228).await;
    let ports: Vec<u16> = by_queue
        .iter()
        .flat_map(|ports| {
            assert!(ports.len() >= 4, "a queue with few flows: {by_queue:?}");
            ports[..4].iter().copied()
        })
        .collect();
    let template: Vec<PacketMut> = ports
        .iter()
        .map(|&port| flow_packet(&t.b, &t.a, port, 0))
        .collect();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood = {
        let (up, id, stop) = (t.b.up.clone(), t.b.overlay_id, stop.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let batch = (0..64)
                    .map(|i| template[i % template.len()].clone())
                    .collect();
                up.send((id, batch)).await.unwrap();
            }
        })
    };
    let before = t.a.dp.dropped().await;
    let each = rate / queues as f64;
    let readers: Vec<_> = t
        .queues
        .drain(..)
        .map(|mut rx| {
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                let start = Instant::now();
                let (mut bytes, mut starved) = (0usize, Duration::ZERO);
                let mut at_warm = None;
                while start.elapsed() < WARM + WINDOW {
                    if at_warm.is_none() && start.elapsed() >= WARM {
                        at_warm = Some((bytes, starved));
                    }
                    let asked = Instant::now();
                    let got = rt.block_on(async {
                        tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
                    });
                    starved += asked.elapsed();
                    let Ok(Some(batch)) = got else {
                        break;
                    };
                    bytes += batch.iter().map(|p| p.as_ref().len()).sum::<usize>();
                    // Taking a batch as a TUN device's writer would, at `each`.
                    let due = start + Duration::from_secs_f64(bytes as f64 * 8.0 / each);
                    if let Some(early) = due.checked_duration_since(Instant::now()) {
                        std::thread::sleep(early);
                    }
                }
                let (warm_bytes, warm_starved) = at_warm.unwrap_or_default();
                (bytes - warm_bytes, starved - warm_starved)
            })
        })
        .collect();
    let mut got = (0, Duration::ZERO);
    for reader in readers {
        let (bytes, starved) = reader.join().unwrap();
        got = (got.0 + bytes, got.1 + starved);
    }
    stop.store(true, Ordering::Relaxed);
    let after = t.a.dp.dropped().await;
    flood.abort();
    Paced {
        rate: got.0 as f64 * 8.0 / WINDOW.as_secs_f64(),
        starved: got.1.as_secs_f64() / (WINDOW.as_secs_f64() * queues as f64),
        dropped: (
            after.to_overlay - before.to_overlay,
            after.from_underlay - before.from_underlay,
        ),
    }
}

/// Whether a tunnel whose readers are held back only by their own pace, as a TUN device's writers are, is kept
/// busy while the dataplane holds the peers' packets back for it: it should get its rate in full, and find
/// nothing to take only rarely. First without a pace, for what the dataplane gives here at most. Run it with
/// `cargo test --release -p ts_dataplane --test overlay_queues paced -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it in release mode"]
async fn a_paced_reader_is_kept_busy() {
    for queues in [1, 4] {
        for rate in [f64::INFINITY, 2e9, 4e9, 6e9, 8e9, 10e9] {
            let Paced {
                rate: got,
                starved,
                dropped,
            } = paced(queues, rate).await;
            println!(
                "paced: {queues} queues at {:.0} Gbit/s: got {:.2} Gbit/s ({:.0} %), starved {:.1} %, \
                 dropped {dropped:?}",
                rate / 1e9,
                got / 1e9,
                100.0 * got / rate,
                100.0 * starved,
            );
        }
    }
}
