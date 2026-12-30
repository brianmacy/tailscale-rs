//! A slow, far link for tests (#44): a rate, a delay each way, and a queue in front of the rate, as at the
//! slowest hop of a path. [`UdpLink`] carries datagrams between two nodes' sockets, as a direct path does;
//! [`SlowDerp`] is a DERP server that each node reaches over a TCP connection on such a link, through the node's
//! own DERP client with its queue and limits.

use core::time::Duration;
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use futures::StreamExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    net::UdpSocket,
    sync::mpsc,
    time::Instant,
};
use ts_derp::frame::{Ping, Pong, RecvPacket, SendPacket};
use ts_keys::NodePublicKey;

use crate::{multiderp, test_derp, test_node::TestNode};

/// What the slowest hop of a path does, in each direction alike.
#[derive(Debug, Clone, Copy)]
pub struct Slow {
    /// How many bytes it passes on per second.
    pub rate: u64,
    /// How long a byte takes one way, once it has passed the rate.
    pub one_way: Duration,
    /// How many bytes may wait for the rate. What comes on top of that is lost, as at a router.
    pub queue: usize,
}

impl Slow {
    /// How long `bytes` take to pass the rate.
    fn time_for(&self, bytes: usize) -> Duration {
        Duration::from_secs_f64(bytes as f64 / self.rate as f64)
    }

    /// How many bytes are under way on a round trip at the rate.
    pub fn round_trip_bytes(&self) -> usize {
        (self.rate as f64 * 2.0 * self.one_way.as_secs_f64()) as usize
    }
}

/// The hop in one direction: when what it took so far has passed the rate.
struct Hop {
    slow: Slow,
    free_at: Instant,
}

impl Hop {
    fn new(slow: Slow) -> Self {
        Self {
            slow,
            free_at: Instant::now(),
        }
    }

    /// When `bytes` that come now have passed the rate; `None` if they don't fit into the queue and are lost.
    fn admit(&mut self, bytes: usize) -> Option<Instant> {
        let now = Instant::now();
        let start = self.free_at.max(now);
        let waiting = (start - now).as_secs_f64() * self.slow.rate as f64;
        if waiting as usize + bytes > self.slow.queue {
            return None;
        }
        self.free_at = start + self.slow.time_for(bytes);
        Some(self.free_at)
    }
}

/// Datagrams between the UDP sockets of two nodes, A and B, on the loopback, over a [`Slow`] link each way.
pub struct UdpLink {
    /// Where A sends what is for B, and from where B's datagrams come to A.
    pub for_a: SocketAddr,
    /// Where B sends what is for A, and from where A's datagrams come to B.
    pub for_b: SocketAddr,
    lost: Arc<AtomicU64>,
    /// The path's MTU, which [`Self::set_mtu`] changes.
    mtu: Arc<AtomicUsize>,
}

impl UdpLink {
    /// Between A on port `a` and B on port `b` of the loopback.
    pub async fn start(slow: Slow, a: u16, b: u16) -> Self {
        Self::start_with_mtu(slow, a, b, usize::MAX).await
    }

    /// As [`Self::start`], over a path whose MTU is `mtu`: a datagram larger on the wire, with its IP and UDP
    /// headers, is lost without a word, as where a hop's MTU is lower and the ICMP message that says so is
    /// dropped (an MTU black hole). Such datagrams count as lost.
    pub async fn start_with_mtu(slow: Slow, a: u16, b: u16, mtu: usize) -> Self {
        let side_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let side_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let lost = Arc::new(AtomicU64::new(0));
        let mtu = Arc::new(AtomicUsize::new(mtu));
        let to = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        tokio::spawn(carry_datagrams(
            slow,
            mtu.clone(),
            side_a.clone(),
            side_b.clone(),
            to(b),
            lost.clone(),
        ));
        tokio::spawn(carry_datagrams(
            slow,
            mtu.clone(),
            side_b.clone(),
            side_a.clone(),
            to(a),
            lost.clone(),
        ));
        Self {
            for_a: side_a.local_addr().unwrap(),
            for_b: side_b.local_addr().unwrap(),
            lost,
            mtu,
        }
    }

    /// Changes the path's MTU, both ways, for what comes from now on.
    pub fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu, Ordering::Relaxed);
    }

    /// How many datagrams the queue lost so far, both ways.
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }
}

/// Passes what comes to `from` on to `to`, sent from `out`, over the hop; what is larger than `mtu` on the wire
/// is lost.
async fn carry_datagrams(
    slow: Slow,
    mtu: Arc<AtomicUsize>,
    from: Arc<UdpSocket>,
    out: Arc<UdpSocket>,
    to: SocketAddr,
    lost: Arc<AtomicU64>,
) {
    let mut hop = Hop::new(slow);
    let (under_way, mut arriving) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, datagram)) = arriving.recv().await {
            tokio::time::sleep_until(at).await;
            // Lost if the node is gone, as on a link.
            out.send_to(&datagram, to).await.ok();
        }
    });
    let mut buf = vec![0; 65536];
    while let Ok(n) = from.recv(&mut buf).await {
        // The size on the wire, with the IP and UDP headers.
        if n + 28 > mtu.load(Ordering::Relaxed) {
            lost.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        match hop.admit(n + 28) {
            Some(passed) => {
                if under_way
                    .send((passed + slow.one_way, buf[..n].to_vec()))
                    .is_err()
                {
                    return;
                }
            }
            None => {
                lost.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The size of a TCP segment, and the window that TCP starts with: ten of them.
const SEGMENT: usize = 1448;
const FIRST_WINDOW: usize = 10 * SEGMENT;

/// Both ends of a byte stream over a [`Slow`] link each way, as TCP carries it. Each sends at most a window
/// ahead, which starts at ten segments and grows by what is acknowledged a round trip later, as in slow start,
/// up to what is under way on the round trip and what waits in the queue. Nothing is lost: TCP would send it
/// again, which takes about as long as the wait here.
pub fn stream(slow: Slow) -> (DuplexStream, DuplexStream) {
    // About a socket's buffer at each end.
    let (near, near_link) = tokio::io::duplex(64 << 10);
    let (far_link, far) = tokio::io::duplex(64 << 10);
    let (from_near, to_near) = tokio::io::split(near_link);
    let (from_far, to_far) = tokio::io::split(far_link);
    tokio::spawn(carry_bytes(slow, from_near, to_far));
    tokio::spawn(carry_bytes(slow, from_far, to_near));
    (near, far)
}

async fn carry_bytes(
    slow: Slow,
    mut from: ReadHalf<DuplexStream>,
    mut to: WriteHalf<DuplexStream>,
) {
    let most = slow.round_trip_bytes() + slow.queue;
    let mut hop = Hop::new(Slow {
        queue: usize::MAX,
        ..slow
    });
    let (under_way, mut arriving) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, bytes)) = arriving.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
    });
    let mut window = FIRST_WINDOW;
    let mut in_flight = 0;
    let mut acks = VecDeque::<(Instant, usize)>::new();
    let mut buf = vec![0; 16 << 10];
    loop {
        let now = Instant::now();
        while acks.front().is_some_and(|&(at, _)| at <= now) {
            let (_, acked) = acks.pop_front().expect("one is due");
            in_flight -= acked;
            window = (window + acked).min(most);
        }
        let room = window.saturating_sub(in_flight);
        if room == 0 {
            let (next, _) = *acks.front().expect("what is in flight is acknowledged");
            tokio::time::sleep_until(next).await;
            continue;
        }
        let n = match from.read(&mut buf[..room.min(SEGMENT * 8)]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let passed = hop.admit(n).expect("the queue takes all");
        let arrives = passed + slow.one_way;
        if under_way.send((arrives, buf[..n].to_vec())).is_err() {
            return;
        }
        acks.push_back((arrives + slow.one_way, n));
        in_flight += n;
    }
}

/// How many packets the server holds for a node that takes them slower than they come, as Go's
/// (`perClientSendQueueDepth`). What comes on top is lost.
const PER_NODE: usize = 32;

/// What the server sends a node: packets, with who sent them, and answers to its pings.
enum ToNodeFrame {
    Packet(NodePublicKey, Vec<u8>),
    Pong(Ping),
}

/// The way to what the server sends a node.
type ToNode = mpsc::Sender<ToNodeFrame>;

/// A DERP server that passes packets on between the nodes connected to it. Each reaches it over a [`stream`]
/// of its own, through the node's own DERP client.
#[derive(Clone, Default)]
pub struct SlowDerp {
    nodes: Arc<Mutex<HashMap<NodePublicKey, ToNode>>>,
    lost: Arc<AtomicU64>,
}

impl SlowDerp {
    /// Connects `node` over `slow`, as its region 1.
    pub async fn connect(&self, node: &TestNode, slow: Slow) {
        let key = node.keys.node_keys.public;
        let (near, far) = stream(slow);
        let (client, server) = test_derp::handshake(&node.keys.node_keys, near, far).await;
        let (mut frames, mut to_node) = server.split();
        let (tx, mut rx) = mpsc::channel::<ToNodeFrame>(PER_NODE);
        self.nodes.lock().unwrap().insert(key, tx.clone());

        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let sent = match frame {
                    ToNodeFrame::Packet(src, packet) => {
                        to_node.send(&RecvPacket { src }, &packet).await
                    }
                    ToNodeFrame::Pong(ping) => to_node.send(&Pong::from(ping), &[]).await,
                };
                if sent.is_err() {
                    return;
                }
            }
        });
        let server = self.clone();
        tokio::spawn(async move {
            while let Some(Ok(frame)) = frames.next().await {
                // A node that has heard nothing for a while after a change of its network asks for a sign of
                // life, and connects again without one, as a server that is gone would give none.
                if let Some((&ping, _)) = frame.get().as_type::<Ping>() {
                    if tx.send(ToNodeFrame::Pong(ping)).await.is_err() {
                        return;
                    }
                    continue;
                }
                let Some((send, packet)) = frame.get().as_type::<SendPacket>() else {
                    continue;
                };
                let to = server.nodes.lock().unwrap().get(&send.dest).cloned();
                let passed = to.is_some_and(|to| {
                    to.try_send(ToNodeFrame::Packet(key, packet.to_vec()))
                        .is_ok()
                });
                if !passed {
                    server.lost.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        multiderp::connect_for_test(&node.env().await, client).await;
    }

    /// How many packets the server lost so far, as their node took them too slowly or wasn't there.
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }
}
