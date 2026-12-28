//! Two whole nodes over a simulated link: the test [`Relay`] with a [`Link`], which delays, loses and reorders
//! their packets, in real time (#35). Unlike the netstack's own `tcp_links`, all of the node is on the way: the
//! runtime's clock and timers, WireGuard, the dataplane and the netstack. The cases are those that went wrong lately:
//! buffers that didn't grow over a far link, silence of two minutes, and loss while a receiver's buffer is full.
//! The seed of each link is printed; `TS_LINK_SEED` runs a case again with another.

use core::time::Duration;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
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
    test_node::{Link, Relay, TestNode, free_port},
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
async fn transfer(a: &TestNode, b: &TestNode, port: u16, size: usize) -> Duration {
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
        let (relay, a, b) = pair(link).await;
        let took = transfer(&a, &b, 80, SIZE).await;
        let expected = rtt.mul_f64(SIZE as f64 / (SEGMENT * 1.22 / LOSS.sqrt()));
        let (lost, _) = relay.lost_and_reordered();
        eprintln!(
            "{rtt:?}: {SIZE} bytes in {took:?}, {:.1} Mbit/s, with {lost} packets lost; TCP should take {expected:?}",
            SIZE as f64 * 8.0 / took.as_secs_f64() / 1e6
        );
        assert!(lost > 0, "the link did what it should");
        assert!(took < expected, "{rtt:?}: {took:?}, at most {expected:?}");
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
