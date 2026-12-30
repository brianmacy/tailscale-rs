//! Two whole nodes over a simulated link: the test [`Relay`] with a [`Link`], which delays, loses and reorders
//! their packets, in real time (#35). Unlike the netstack's own `tcp_links`, all of the node is on the way: the
//! runtime's clock and timers, WireGuard, the dataplane and the netstack. The cases are those that went wrong lately:
//! buffers that didn't grow over a far link, silence of two minutes, and loss while a receiver's buffer is full.
//! The seed of each link is printed; `TS_LINK_SEED` runs a case again with another.
//!
//! The slowest path that we support, 1 Mbit/s with a round trip of 1 s (#44), runs over a [`slow_link`](crate::slow_link)
//! instead, direct and through a DERP server that each node reaches over such a link (#35).

use core::time::Duration;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout},
};
use ts_keys::NodeState;
use ts_netstack_smoltcp::{CreateSocket, netsock::TcpStream};

use crate::{
    GetChannel,
    direct::{DirectActor, OnlyFrom},
    path_discoverer::{PeerPath, PeerPaths},
    slow_link::{Slow, SlowDerp, UdpLink},
    test_node::{ECHO_PORT, Link, Relay, TestNode, free_port},
};

/// Where the random numbers of a link begin: `TS_LINK_SEED`, or the case's own.
fn seed(own: u64) -> u64 {
    std::env::var("TS_LINK_SEED")
        .map_or(own, |seed| seed.parse().expect("TS_LINK_SEED is a number"))
}

/// A link of `rtt`, which loses and reorders nothing.
fn far(rtt: Duration) -> Link {
    Link {
        one_way: rtt / 2,
        loss: 0.0,
        reorder: 0.0,
        seed: seed(35),
    }
}

/// Two nodes that know each other and reach each other only over `link`: each takes datagrams from no address
/// but one that nobody sends from, as behind a firewall.
async fn pair(link: Link) -> (Relay, TestNode, TestNode) {
    let relay = Relay::with_link(link);
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let nobody: SocketAddr = ([192, 0, 2, 1], 9).into();
    for node in [&a, &b] {
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(nobody), true)
            .await
            .unwrap();
    }
    a.knows(&b);
    b.knows(&a);
    (relay, a, b)
}

/// A TCP connection from `from` to port `port` of `to`, and its other end: tried again until the peers have found
/// each other, from another port each time.
async fn connect(from: &TestNode, to: &TestNode, port: u16, first: u16) -> (TcpStream, TcpStream) {
    let (channel,) = to.runtime.ask(GetChannel).await.unwrap();
    let listener = channel
        .tcp_listen((to.address(), port).into())
        .await
        .unwrap();
    let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
    let remote = (to.address(), port).into();
    let connected = async {
        for local in first.. {
            match from.tcp_connect(local, remote).await {
                Ok(stream) => return stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
        unreachable!("ports to try are left")
    };
    let near = timeout(Duration::from_secs(30), connected)
        .await
        .expect("connects within 30 s");
    let far = timeout(Duration::from_secs(30), accepted)
        .await
        .expect("is accepted")
        .unwrap();
    (near, far)
}

/// Taken by the cases whose time counts, so that they don't run at once and slow each other down.
static TIMED: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The byte at `at` of what is sent: the receiver checks every one.
fn byte(at: usize) -> u8 {
    (at % 251) as u8
}

/// Writes `size` bytes, counting in `written` how many went.
async fn write(mut stream: TcpStream, size: usize, written: Arc<AtomicUsize>) -> TcpStream {
    let chunk = 64 << 10;
    let mut buf = vec![0; chunk];
    let mut at = 0;
    while at < size {
        let n = chunk.min(size - at);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = byte(at + i);
        }
        stream.write_all(&buf[..n]).await.unwrap();
        at += n;
        written.store(at, Ordering::Relaxed);
    }
    stream.flush().await.unwrap();
    stream
}

/// Reads `size` bytes and checks each of them.
async fn read(stream: &mut TcpStream, size: usize) {
    let mut buf = vec![0; 64 << 10];
    let mut at = 0;
    while at < size {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "the stream ended at {at} of {size} bytes");
        for (i, b) in buf[..n].iter().enumerate() {
            assert_eq!(*b, byte(at + i), "byte {}", at + i);
        }
        at += n;
    }
}

/// Sends `size` bytes from `a` to `b` over a new connection, and says how long it took from the first write.
pub(crate) async fn transfer(a: &TestNode, b: &TestNode, port: u16, size: usize) -> Duration {
    let (near, mut far) = connect(a, b, port, 2000).await;
    let started = Instant::now();
    let writing = tokio::spawn(write(near, size, Default::default()));
    read(&mut far, size).await;
    writing.await.unwrap();
    started.elapsed()
}

/// The most that a window that never grows from its first size moves per round trip, as with #32's clock, which
/// made round trips look a few µs long: then 64 MiB over 50 ms took 12 to 19 s.
const FIRST_WINDOW: usize = 64 << 10;

/// Over 50 and 100 ms, a transfer that needs buffers far larger than their first size goes at least twice as fast
/// as a window that never grows. That measures time, which depends on the machine, so the margin is wide: a
/// window that grows goes 10 times as fast or more, alone on a Mac 18 times at 100 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_far_peer_gets_buffers_that_grow() {
    const SIZE: usize = 16 << 20;
    let _alone = TIMED.lock().await;
    for rtt in [50, 100].map(Duration::from_millis) {
        let (_relay, a, b) = pair(far(rtt)).await;
        let took = transfer(&a, &b, 80, SIZE).await;
        let fixed = rtt.mul_f64((SIZE / FIRST_WINDOW) as f64);
        eprintln!(
            "{rtt:?}: {SIZE} bytes in {took:?}, {:.1} Mbit/s; a window that never grows takes {fixed:?}",
            SIZE as f64 * 8.0 / took.as_secs_f64() / 1e6
        );
        assert!(
            took < fixed / 2,
            "{rtt:?}: {took:?}, at most {:?}",
            fixed / 2
        );
    }
}

/// Over a link that loses one packet in 1,000 each way, a long transfer goes at least as fast as TCP should (#32).
/// With steady loss `p`, TCP keeps about 1.22 / sqrt(p) segments on their way, 39 here, however fast the link: so
/// say Mathis et al. (1997), and RFC 9438 of CUBIC at round trips this short. So 20 ms allow 19 Mbit/s and 50 ms
/// 7.7. Where losses fall is chance: with this seed it takes 0.1 to 0.4 of that time, with some others up to 1.4,
/// so they can fail. A window that begins anew after each loss takes 1.3 to 1.6 with this seed.
///
/// On a busy machine it takes about twice as long, and a run now and then comes to the limit: so the best of three counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_little_loss_leaves_the_speed_that_tcp_allows() {
    const SIZE: usize = 16 << 20;
    const LOSS: f64 = 0.001;
    /// What a segment carries at the tunnel's MTU of 1280: less the headers of IPv4 and TCP.
    const SEGMENT: f64 = 1240.0;
    let _alone = TIMED.lock().await;
    for rtt in [20, 50].map(Duration::from_millis) {
        let link = Link {
            loss: LOSS,
            ..far(rtt)
        };
        let expected = rtt.mul_f64(SIZE as f64 / (SEGMENT * 1.22 / LOSS.sqrt()));
        let mut best = Duration::MAX;
        for _ in 0..3 {
            let (relay, a, b) = pair(link).await;
            let took = transfer(&a, &b, 80, SIZE).await;
            let (lost, _) = relay.lost_and_reordered();
            eprintln!(
                "{rtt:?}: {SIZE} bytes in {took:?}, {:.1} Mbit/s, with {lost} packets lost; TCP should take {expected:?}",
                SIZE as f64 * 8.0 / took.as_secs_f64() / 1e6
            );
            assert!(lost > 0, "the link did what it should");
            best = best.min(took);
            if best < expected {
                break;
            }
        }
        assert!(best < expected, "{rtt:?}: {best:?}, at most {expected:?}");
    }
}

/// Over a link that loses and reorders 1 % each way, a transfer arrives whole and in order, and goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lossy_link_loses_no_data() {
    const SIZE: usize = 4 << 20;
    let link = Link {
        loss: 0.01,
        reorder: 0.01,
        ..far(Duration::from_millis(50))
    };
    let (relay, a, b) = pair(link).await;
    let took = timeout(Duration::from_secs(60), transfer(&a, &b, 80, SIZE))
        .await
        .expect("arrives within 60 s");
    let (lost, reordered) = relay.lost_and_reordered();
    eprintln!("{SIZE} bytes in {took:?}; the link lost {lost} packets and held back {reordered}");
    assert!(lost > 0 && reordered > 0, "the link did what it should");
}

/// After two minutes of silence, longer than WireGuard keeps a session before it makes a new one and than the
/// netstack waits before it asks an idle peer whether it is there, the old connection carries data again and a new
/// one connects. This waits that long, in real time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_minutes_of_silence_then_traffic() {
    let (_relay, a, b) = pair(far(Duration::from_millis(50))).await;
    let (mut near, mut far) = connect(&a, &b, 80, 2000).await;
    near.write_all(b"before").await.unwrap();
    let mut word = [0; 6];
    far.read_exact(&mut word).await.unwrap();

    tokio::time::sleep(Duration::from_secs(125)).await;

    let started = Instant::now();
    near.write_all(b"after!").await.unwrap();
    timeout(Duration::from_secs(5), far.read_exact(&mut word))
        .await
        .expect("the old connection carries data again within 5 s")
        .unwrap();
    assert_eq!(&word, b"after!");
    let again = started.elapsed();
    let took = timeout(Duration::from_secs(10), transfer(&a, &b, 81, 1 << 20))
        .await
        .expect("a new connection connects and carries 1 MiB within 10 s");
    eprintln!(
        "after the silence: {again:?} for the old connection, {took:?} for 1 MiB over a new one"
    );
}

/// The receiver reads nothing until its buffer is full and the sender waits, then the link loses the next 2
/// packets, the receiver's word that it has room again and the next one, as the receiver reads. The transfer goes
/// on at the sender's next probe of the closed window and arrives whole, rather than standing still. While the
/// window is closed, the sender probes it ever less often, as TCP does, so the more is lost then, the longer it
/// waits: with 8 lost, 10 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loss_while_the_receivers_buffer_is_full() {
    const SIZE: usize = 8 << 20;
    let (relay, a, b) = pair(far(Duration::from_millis(50))).await;
    let (near, mut far) = connect(&a, &b, 80, 2000).await;
    let _alone = TIMED.lock().await;
    let written = Arc::new(AtomicUsize::new(0));
    let writing = tokio::spawn(write(near, SIZE, written.clone()));

    // Full once nothing more is written for half a second.
    let mut last = usize::MAX;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = written.load(Ordering::Relaxed);
        if now == last {
            break;
        }
        last = now;
    }
    assert!(last < SIZE, "the sender waits for room");
    relay.lose_next(2);
    let started = Instant::now();
    timeout(Duration::from_secs(20), read(&mut far, SIZE))
        .await
        .expect("arrives within 20 s");
    let took = started.elapsed();
    writing.await.unwrap();
    let (lost, _) = relay.lost_and_reordered();
    eprintln!("{last} bytes before the buffer was full; the rest after {lost} lost, in {took:?}");
    assert_eq!(lost, 2);
    assert!(
        took < Duration::from_secs(5),
        "{took:?} to go on after the loss"
    );
}

/// The slowest path that we support (#44): 1 Mbit/s with a round trip of 1 s, and a queue as large as what the
/// path carries in a round trip. `parts` hops make up the round trip, each with as much of it.
fn slowest(parts: u32) -> Slow {
    let rate = 125_000;
    Slow {
        rate,
        one_way: Duration::from_millis(500) / parts,
        queue: rate as usize,
    }
}

/// How much [`over_the_slowest`] sends: at 1 Mbit/s, 8 s.
const SLOW_SIZE: usize = 1 << 20;

/// Sends [`SLOW_SIZE`] from `a` to `b` over a new TCP connection, and meanwhile asks `b` for an echo every
/// 250 ms. Says how long the transfer took from its first write, and how long each echo took, if it came.
async fn over_the_slowest(a: &TestNode, b: &TestNode) -> (Duration, Vec<Option<Duration>>) {
    let _alone = TIMED.lock().await;
    let _echo = b.echo().await;
    let (near, mut far) = connect(a, b, 80, 2000).await;
    let pings = Arc::new(a.bind(1000).await);
    let sent = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let took = Arc::new(Mutex::new(HashMap::<usize, Duration>::new()));
    let answers = {
        let (pings, sent, took) = (pings.clone(), sent.clone(), took.clone());
        tokio::spawn(async move {
            let mut buf = [0; 8];
            while let Ok((_, 8)) = pings.recv_from(&mut buf).await {
                let n = u64::from_be_bytes(buf) as usize;
                let at = sent.lock().unwrap()[n];
                took.lock().unwrap().insert(n, at.elapsed());
            }
        })
    };

    let started = Instant::now();
    let writing = tokio::spawn(write(near, SLOW_SIZE, Default::default()));
    let reading = read(&mut far, SLOW_SIZE);
    let echo = (b.address(), ECHO_PORT).into();
    let asking = async {
        let mut n = 0u64;
        loop {
            sent.lock().unwrap().push(Instant::now());
            pings.send_to(echo, &n.to_be_bytes()).await.unwrap();
            n += 1;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    tokio::select! {
        () = reading => {}
        never = asking => match never {},
    }
    let transfer = started.elapsed();
    writing.await.unwrap();
    // The last answers are under way for up to a round trip and the queue.
    tokio::time::sleep(Duration::from_secs(3)).await;
    answers.abort();
    let took = took.lock().unwrap();
    let echoes = (0..sent.lock().unwrap().len())
        .map(|n| took.get(&n).copied())
        .collect();
    (transfer, echoes)
}

/// The least that a transfer over the slowest path must reach, of its 1 Mbit/s. Measured on a Mac: 0.54 Mbit/s
/// direct when the link loses nothing, and 0.40 to 0.42 when TCP's slow start overshoots the queue and the link
/// drops 8 datagrams, which take a recovery of about 5 s at a round trip of 1 s; 0.65 through DERP. What this
/// catches is a path that stalls, as one did when a batch was given up after 1 s in all.
const SLOWEST_AT_LEAST: f64 = 0.35;

/// Prints and checks what [`over_the_slowest`] found: [`SLOWEST_AT_LEAST`], and the echoes fast, as they
/// wait behind no more than the queue.
fn check_the_slowest(path: &str, transfer: Duration, echoes: &[Option<Duration>], lost: u64) {
    let mbit = SLOW_SIZE as f64 * 8.0 / transfer.as_secs_f64() / 1e6;
    let mut came = echoes.iter().flatten().copied().collect::<Vec<_>>();
    came.sort();
    let median = came.get(came.len() / 2).copied();
    let worst = came.last().copied();
    let missing = echoes.len() - came.len();
    eprintln!(
        "{path} at 1 Mbit/s, 1 s round trip: {SLOW_SIZE} bytes in {transfer:?}, {mbit:.2} Mbit/s; \
         {} echoes, {missing} missing, median {median:?}, worst {worst:?}; the link lost {lost}",
        echoes.len()
    );
    assert!(mbit > SLOWEST_AT_LEAST, "{path}: {mbit:.2} Mbit/s");
    assert!(
        missing * 10 <= echoes.len(),
        "{path}: {missing} of {} echoes missing",
        echoes.len()
    );
    assert!(
        median < Some(Duration::from_millis(2500)),
        "{path}: echoes took {median:?}"
    );
}

/// A direct path at 1 Mbit/s with a round trip of 1 s: a transfer uses the link, and echoes beside it get
/// through, as nothing on the way takes the slow socket for a stuck one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_slowest_direct_path() {
    let (a, b) = (
        TestNode::start_alone(1, NodeState::generate(), free_port().await).await,
        TestNode::start_alone(2, NodeState::generate(), free_port().await).await,
    );
    let link = UdpLink::start(slowest(1), a.port, b.port).await;
    for (node, peer, from) in [(&a, &b, link.for_a), (&b, &a, link.for_b)] {
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(from), true)
            .await
            .unwrap();
        let mut described = peer.describe();
        described["Endpoints"] = serde_json::json!([from.to_string()]);
        node.knows_described(described, 0..=u16::MAX);
    }
    let (transfer, echoes) = over_the_slowest(&a, &b).await;
    check_the_slowest("direct", transfer, &echoes, link.lost());
}

/// The same through DERP, each node 250 ms from the server: the node's own DERP client, with its queue and its
/// limits, sends over a TCP connection that starts slowly and takes a round trip for each step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_slowest_path_through_derp() {
    let derp = SlowDerp::default();
    let (a, b) = (
        TestNode::start_alone(1, NodeState::generate(), free_port().await).await,
        TestNode::start_alone(2, NodeState::generate(), free_port().await).await,
    );
    let nobody: SocketAddr = ([192, 0, 2, 1], 9).into();
    for node in [&a, &b] {
        derp.connect(node, slowest(2)).await;
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(nobody), true)
            .await
            .unwrap();
    }
    a.knows(&b);
    b.knows(&a);
    let (transfer, echoes) = over_the_slowest(&a, &b).await;
    check_the_slowest("through DERP", transfer, &echoes, derp.lost());
}

/// Two nodes with a direct path between them over a [`UdpLink`] of `mtu` that is fast and near, and DERP, the
/// test's [`Relay`], if `derp` is given.
async fn direct_over_mtu(mtu: usize, derp: Option<&Relay>) -> (TestNode, TestNode, UdpLink) {
    let start = async |id| {
        let port = free_port().await;
        match derp {
            Some(relay) => TestNode::start(id, NodeState::generate(), port, relay).await,
            None => TestNode::start_alone(id, NodeState::generate(), port).await,
        }
    };
    let (a, b) = (start(1).await, start(2).await);
    let fast = Slow {
        rate: 12_500_000,
        one_way: Duration::from_millis(5),
        queue: 1 << 20,
    };
    let link = UdpLink::start_with_mtu(fast, a.port, b.port, mtu).await;
    for (node, peer, from) in [(&a, &b, link.for_a), (&b, &a, link.for_b)] {
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(from), true)
            .await
            .unwrap();
        let mut described = peer.describe();
        described["Endpoints"] = serde_json::json!([from.to_string()]);
        node.knows_described(described, 0..=u16::MAX);
    }
    (a, b, link)
}

/// Until an echo of a few bytes comes back from `b`, at most `limit`: how long it took.
pub(crate) async fn small_echo(a: &TestNode, b: &TestNode, limit: Duration) -> Option<Duration> {
    let pings = a.bind(1000).await;
    let echo = (b.address(), ECHO_PORT).into();
    let mut buf = [0; 8];
    let started = Instant::now();
    timeout(limit, async {
        loop {
            pings.send_to(echo, b"ping").await.unwrap();
            if let Ok(Ok(_)) = timeout(Duration::from_millis(250), pings.recv_from(&mut buf)).await
            {
                return started.elapsed();
            }
        }
    })
    .await
    .ok()
}

/// How long the path may take to settle once a transfer has gone: a probe round, and the size check that follows the
/// first direct pong.
const PATH_SETTLES: Duration = Duration::from_secs(10);

/// What happens over an MTU black hole between the nodes (#33's L8, row 18 of Taillight's exit-node page): a hop
/// whose MTU is 1280 to 1400 loses every larger datagram without a word. A full packet of the tunnel's MTU, 1280,
/// is 1340 bytes on the wire in WireGuard over IPv4, and the hybrid handshake's initiation 1376.
///
/// Over 1400 all of it goes, directly. Over 1300 the handshake's first try is lost and its next tries go through
/// DERP; pings fit, and a padded one as large as a full packet doesn't, but one of 1260 bytes does, so the path stays
/// direct, what goes into the tunnel is kept to 1200 bytes, and a transfer arrives over it (#69). Over 1250 not even
/// that fits, and the peer is reached through DERP. Over 1360 a full packet fits and the handshake doesn't: the
/// session comes up through DERP's retry, and then the path is direct. Without DERP, over 1300 or 1360, no session
/// comes up at all, as the handshake doesn't fit: that is printed, not checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_loses_large_datagrams_without_a_word() {
    const SIZE: usize = 1 << 20;
    for (mtu, with_derp) in [
        (1400, false),
        (1300, false),
        (1300, true),
        (1360, false),
        (1360, true),
        (1250, true),
    ] {
        let relay = Relay::default();
        let (a, b, link) = direct_over_mtu(mtu, with_derp.then_some(&relay)).await;
        let _echo = b.echo().await;
        let echo = small_echo(&a, &b, Duration::from_secs(20)).await;
        let took = match echo {
            Some(_) => timeout(Duration::from_secs(30), transfer(&a, &b, 80, SIZE))
                .await
                .ok(),
            None => None,
        };
        // The session may come up over DERP and carry the transfer there before the first probe has found the
        // direct path, or judged its size: the path is checked once it has settled, within a limit.
        let expected_direct = mtu > 1260;
        let settled = Instant::now();
        let mut paths = a.runtime.ask(PeerPaths).await.unwrap();
        let is_direct = |paths: &[(_, PeerPath)]| {
            paths
                .iter()
                .all(|(_, path)| matches!(path, PeerPath::Direct(_)))
        };
        if mtu == 1400 || with_derp {
            while is_direct(&paths) != expected_direct && settled.elapsed() < PATH_SETTLES {
                tokio::time::sleep(Duration::from_millis(100)).await;
                paths = a.runtime.ask(PeerPaths).await.unwrap();
            }
        }
        eprintln!(
            "MTU {mtu}, DERP {with_derp}: echo {echo:?}, {SIZE} bytes in {took:?}; the link lost {} datagrams; \
             paths {paths:?} after {:?} more",
            link.lost(),
            settled.elapsed()
        );
        if mtu == 1400 || with_derp {
            assert!(echo.is_some(), "MTU {mtu}, DERP {with_derp}: no echo");
            assert!(
                took.is_some(),
                "MTU {mtu}, DERP {with_derp}: {SIZE} bytes didn't arrive within 30 s"
            );
            assert_eq!(is_direct(&paths), expected_direct, "MTU {mtu}: {paths:?}");
        }
        crate::Runtime::stop(&a.runtime).await;
        crate::Runtime::stop(&b.runtime).await;
    }
}

/// A peer left for DERP, as its direct path doesn't take even the tunnel's small packets, comes back to that path once
/// DERP stops delivering to it without a word: pings over DERP go unanswered, and what still fits arrives again (#69).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_comes_back_from_derp_that_stops_delivering() {
    let relay = Relay::default();
    let (a, b, _link) = direct_over_mtu(1250, Some(&relay)).await;
    let _echo = b.echo().await;
    small_echo(&a, &b, Duration::from_secs(20))
        .await
        .expect("no echo");
    // Left for DERP once the size checks are judged, and still there a while later.
    let relayed = async || {
        let paths = a.runtime.ask(PeerPaths).await.unwrap();
        paths
            .iter()
            .all(|(_, path)| matches!(path, PeerPath::Relay(_)))
    };
    timeout(Duration::from_secs(20), async {
        while !relayed().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("not left for DERP");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        relayed().await,
        "back on the direct path while DERP delivers"
    );

    relay.cut();
    let cut = Instant::now();
    let echo = small_echo(&a, &b, Duration::from_secs(60)).await;
    let back = cut.elapsed();
    let paths = a.runtime.ask(PeerPaths).await.unwrap();
    eprintln!("DERP cut: an echo {back:?} later, {echo:?}; paths {paths:?}");
    assert!(echo.is_some(), "no echo once DERP was cut");
    assert!(
        paths
            .iter()
            .all(|(_, path)| matches!(path, PeerPath::Direct(_))),
        "{paths:?}"
    );
    crate::Runtime::stop(&a.runtime).await;
    crate::Runtime::stop(&b.runtime).await;
}

/// A path that turns small while TCP connections are open over it (#69): their segments are still of the full size,
/// as their MSS was agreed before, so they are split inside the tunnel and still arrive. A new MSS helps only new
/// connections. The large packets that go out with nothing coming back make the path in use be asked about its size
/// within a few seconds; the rest of the stall is TCP's own retransmission timer, which backs off while nothing
/// arrives. The longest stall is printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_turns_small_under_open_connections() {
    const SIZE: usize = 64 << 20;
    let relay = Relay::default();
    let (a, b, link) = direct_over_mtu(1400, Some(&relay)).await;
    let _echo = b.echo().await;
    small_echo(&a, &b, Duration::from_secs(20))
        .await
        .expect("no echo");
    let (near, mut far) = connect(&a, &b, 81, 3000).await;
    let written = Arc::new(AtomicUsize::new(0));
    let writing = tokio::spawn(write(near, SIZE, written.clone()));
    let mut read_before = 0;
    let mut buf = vec![0; 64 << 10];
    timeout(Duration::from_secs(30), async {
        while read_before < SIZE / 8 {
            let n = far.read(&mut buf).await.unwrap();
            assert!(n > 0, "the stream ended");
            read_before += n;
        }
    })
    .await
    .expect("the connection doesn't carry data before the path turns small");
    let mut changes = a.runtime.ask(crate::PeerHealthChanges).await.unwrap();
    link.set_mtu(1300);
    let small = Instant::now();
    // Told as a change of the peer's health, whose path says "small packets" then.
    let told = tokio::spawn({
        let runtime = a.runtime.clone();
        let key = b.keys.node_keys.public;
        async move {
            loop {
                changes.borrow_and_update();
                let all = runtime.ask(crate::GetPeerHealth).await.unwrap();
                let health = all
                    .into_iter()
                    .find_map(|(of, health)| (of == key).then_some(health));
                if health.is_some_and(|health| {
                    health.small_packets && matches!(health.path, Some(PeerPath::Direct(_)))
                }) {
                    return;
                }
                changes.changed().await.unwrap();
            }
        }
    });
    let mut at = read_before;
    let mut last = small;
    let mut stall = Duration::ZERO;
    timeout(Duration::from_secs(60), async {
        while at < SIZE {
            let n = far.read(&mut buf).await.unwrap();
            assert!(n > 0, "the stream ended at {at} of {SIZE} bytes");
            at += n;
            stall = stall.max(last.elapsed());
            last = Instant::now();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("the open connection stopped at {at} of {SIZE} bytes once the path turned small")
    });
    timeout(Duration::from_secs(10), writing)
        .await
        .expect("the writer doesn't finish")
        .unwrap();
    timeout(Duration::from_secs(5), told)
        .await
        .expect("the peer's health doesn't tell of the small path")
        .unwrap();
    let paths = a.runtime.ask(PeerPaths).await.unwrap();
    eprintln!(
        "{SIZE} bytes, the rest {:?} after the path turned small, the longest stall {stall:?}; the link lost {} \
         datagrams; paths {paths:?}",
        small.elapsed(),
        link.lost()
    );
    assert!(stall < Duration::from_secs(20), "{stall:?}");
    assert!(
        paths
            .iter()
            .all(|(_, path)| matches!(path, PeerPath::Direct(_))),
        "{paths:?}"
    );
    crate::Runtime::stop(&a.runtime).await;
    crate::Runtime::stop(&b.runtime).await;
}

/// A node that hears nothing from its DERP server for a while keeps the connection: after a change of its network
/// it asks the server for a sign of life, and the server answers. The test's server once didn't, so a node that
/// nobody sent anything gave its connection up 3 s after it started, and got nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_node_keeps_its_derp_connection() {
    let derp = SlowDerp::default();
    let link = Slow {
        rate: 10_000_000,
        one_way: Duration::from_millis(5),
        queue: 1 << 20,
    };
    let (a, b) = (
        TestNode::start_alone(1, NodeState::generate(), free_port().await).await,
        TestNode::start_alone(2, NodeState::generate(), free_port().await).await,
    );
    let nobody: SocketAddr = ([192, 0, 2, 1], 9).into();
    for node in [&a, &b] {
        derp.connect(node, link).await;
        let env = node.env().await;
        env.ask::<DirectActor, _>(None, OnlyFrom(nobody), true)
            .await
            .unwrap();
    }
    // Longer than a node waits for its answer.
    tokio::time::sleep(Duration::from_secs(5)).await;
    a.knows(&b);
    b.knows(&a);
    let (mut near, mut far) = connect(&a, &b, 80, 2000).await;
    near.write_all(b"after a quiet while").await.unwrap();
    let mut buf = [0; 19];
    timeout(Duration::from_secs(10), far.read_exact(&mut buf))
        .await
        .expect("arrives within 10 s")
        .unwrap();
    assert_eq!(&buf, b"after a quiet while");
}
