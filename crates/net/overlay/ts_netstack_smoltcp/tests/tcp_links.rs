//! How TCP shares a link with others: how fast it is, and how much gets lost.
//!
//! The link is simulated in memory, in simulated time. So the results are the same everywhere, however busy the
//! machine is.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::collections::VecDeque;

use bytes::Bytes;
use futures_util::future::join_all;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use smoltcp::{
    phy::Medium,
    time::{Duration, Instant},
    wire::{Ipv4Packet, TcpPacket},
};
use ts_netstack_smoltcp::{
    netcore::{Config, HasChannel, Netstack, NetstackControl, Pipe, PipeDev},
    netsock::{CreateSocket, TcpStream},
};

/// What a link does to the packets of each direction.
#[derive(Debug, Clone, Copy)]
struct Link {
    /// In bits per second.
    rate: u64,
    /// There and back, without waiting in a queue.
    rtt: Duration,
    /// How many bytes wait at most to be sent. What comes while it is full is dropped.
    queue: u64,
    /// The share of packets that is lost at random, and where the random numbers begin.
    loss: f64,
    seed: u64,
}

/// One direction of a [`Link`].
struct Wire {
    link: Link,
    rng: StdRng,
    /// When all packets in the queue have been sent.
    free_at: Instant,
    under_way: VecDeque<(Instant, Bytes)>,
    /// Packets, and the bytes of data in them.
    sent: u64,
    data: u64,
    dropped: u64,
    /// The longest that a packet waited in the queue.
    longest_wait: Duration,
    /// Whether the far end is away, so that nothing arrives.
    is_down: bool,
    /// By their number, packets of which a tenth is lost.
    bad: core::ops::Range<u64>,
}

impl Wire {
    fn new(link: Link) -> Self {
        Self {
            link,
            rng: StdRng::seed_from_u64(link.seed),
            free_at: Instant::ZERO,
            under_way: VecDeque::new(),
            sent: 0,
            data: 0,
            dropped: 0,
            longest_wait: Duration::ZERO,
            is_down: false,
            bad: 0..0,
        }
    }

    fn time_for(&self, bytes: u64) -> Duration {
        Duration::from_micros(bytes * 8 * 1_000_000 / self.link.rate)
    }

    fn send(&mut self, now: Instant, packet: Bytes) {
        self.sent += 1;
        let segment = Ipv4Packet::new_checked(&packet).unwrap().payload();
        self.data += TcpPacket::new_checked(segment).unwrap().payload().len() as u64;
        let loss = if self.bad.contains(&self.sent) {
            0.1
        } else {
            self.link.loss
        };
        if self.is_down || self.rng.random_bool(loss) {
            self.dropped += 1;
            return;
        }
        self.free_at = self.free_at.max(now);
        let bytes = packet.len() as u64;
        if self.free_at - now + self.time_for(bytes) > self.time_for(self.link.queue) {
            self.dropped += 1;
            return;
        }
        self.longest_wait = self.longest_wait.max(self.free_at - now);
        self.free_at += self.time_for(bytes);
        self.under_way
            .push_back((self.free_at + self.link.rtt / 2, packet));
    }

    fn deliver(&mut self, now: Instant, to: &Pipe) {
        while self.under_way.front().is_some_and(|(at, _)| *at <= now) {
            let (_, packet) = self.under_way.pop_front().unwrap();
            to.tx.send(packet).unwrap();
        }
    }
}

/// A netstack and the wire that leads away from it.
struct End {
    stack: Netstack,
    dev: PipeDev,
    far: Pipe,
    wire: Wire,
}

impl End {
    fn new(ip: &str, link: Link, config: Config) -> Self {
        let (near, far) = Pipe::unbounded();
        let dev = PipeDev {
            pipe: near,
            medium: Medium::Ip,
            mtu: config.mtu,
        };
        let mut stack = Netstack::new(config, Instant::ZERO);
        assert!(stack.direct_set_ips([ip.parse().unwrap()]));
        Self {
            stack,
            dev,
            far,
            wire: Wire::new(link),
        }
    }

    fn poll(&mut self, now: Instant) {
        self.stack.process_cmds();
        self.stack.poll_device_io(now, &mut self.dev);
        for packet in self.far.rx.try_iter() {
            self.wire.send(now, packet);
        }
    }
}

/// A client and a server at the ends of a link.
struct Simulation {
    client: End,
    server: End,
    now: Instant,
    /// How exact the machines are. By default they are perfect.
    machine: Machine,
}

/// What real machines do to packets and timers.
#[derive(Debug, Clone, Copy, Default)]
struct Machine {
    /// How far apart the times are at which packets are taken from the network: all that came meanwhile at once.
    receives_every: Duration,
    /// A timer expires at the next multiple of this.
    tick: Duration,
}

/// The next multiple of `step`, unless that is zero.
fn round_up(at: Instant, step: Duration) -> Instant {
    match step.total_micros() {
        0 => at,
        step => Instant::from_micros((at.total_micros() as u64).next_multiple_of(step) as i64),
    }
}

type Task<T> = Pin<Box<dyn Future<Output = T>>>;

const FROM: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 32768);
const TO: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 80);

impl Simulation {
    fn new(link: Link, config: &Config) -> Self {
        let back = Link {
            seed: link.seed + 1000,
            ..link
        };
        Self {
            client: End::new("100.64.0.2", link, config.clone()),
            server: End::new("100.64.0.1", back, config.clone()),
            now: Instant::ZERO,
            machine: Machine::default(),
        }
    }

    /// Runs `task` to its end.
    fn run<T>(&mut self, mut task: Task<T>) -> T {
        self.run_for(Duration::MAX, &mut task).expect("it ended")
    }

    /// Runs `task` until it ends, but only for `limit` or as long as something is still to happen.
    fn run_for<T>(&mut self, limit: Duration, task: &mut Task<T>) -> Option<T> {
        let mut cx = Context::from_waker(Waker::noop());
        let start = self.now;
        loop {
            // Each poll lets the task do its next steps, until it has to wait for a packet.
            for _ in 0..4 {
                if let Poll::Ready(output) = task.as_mut().poll(&mut cx) {
                    return Some(output);
                }
                self.client.poll(self.now);
                self.server.poll(self.now);
            }
            let next = self.next()?.max(self.now);
            if next - start > limit {
                return None;
            }
            self.advance_to(next);
        }
    }

    fn next(&mut self) -> Option<Instant> {
        let (now, machine) = (self.now, self.machine);
        let next = [&mut self.client, &mut self.server].map(|end| {
            let arrives = end.wire.under_way.front().map(|(arrives, _)| *arrives);
            let expires = end.stack.poll_at(now);
            [
                arrives.map(|at| round_up(at, machine.receives_every)),
                expires.map(|at| {
                    if at > now {
                        round_up(at, machine.tick)
                    } else {
                        at
                    }
                }),
            ]
        });
        next.into_iter().flatten().flatten().min()
    }

    fn advance_to(&mut self, next: Instant) {
        let Self {
            client,
            server,
            now,
            ..
        } = self;
        *now = next.max(*now + Duration::from_micros(1));
        client.wire.deliver(*now, &server.far);
        server.wire.deliver(*now, &client.far);
        for end in [client, server] {
            let memory = end.stack.tcp_memory();
            assert!(memory.used <= memory.limit, "{memory:?}");
        }
    }

    /// Lets time pass.
    fn rest(&mut self, limit: Duration) {
        let end = self.now + limit;
        let mut forever: Task<()> = Box::pin(core::future::pending());
        self.run_for(limit, &mut forever);
        self.now = end;
    }
}

/// What became of the data that a client sent.
#[derive(Debug)]
struct Outcome {
    mbits: f64,
    /// Packets that the client sent, and how many of them the link dropped.
    sent: u64,
    dropped: u64,
    /// How many bytes it sent more than once, for each byte of the data.
    again: f64,
}

/// A client sends `megabytes` to a server over one connection. The time includes that to connect.
fn transfer(link: Link, megabytes: usize) -> Outcome {
    let mut simulation = Simulation::new(link, &Config::default());
    exchange(&mut simulation, megabytes * 1_000_000);

    let wire = &simulation.client.wire;
    Outcome {
        mbits: megabytes as f64 * 8_000_000.0 / simulation.now.total_micros() as f64,
        sent: wire.sent,
        dropped: wire.dropped,
        again: wire.data as f64 / (megabytes * 1_000_000) as f64 - 1.0,
    }
}

/// If a large window loses many segments, only those are sent again, and the link stays busy.
#[test]
fn only_what_a_large_window_lost_is_sent_again() {
    let link = Link {
        rate: 1_000_000_000,
        rtt: Duration::from_millis(60),
        queue: 16_000_000,
        loss: 0.0,
        seed: 1,
    };
    // As much as fits the link, and the default.
    for (window, bad) in [(8 << 20, 25_000..31_700), (4 << 20, 25_000..28_300)] {
        let mut config = Config::default();
        config.tcp.receive_buffer_max = window;
        config.tcp.send_buffer_max = window;
        let mut simulation = Simulation::new(link, &config);
        simulation.client.wire.bad = bad;
        const SIZE: usize = 60_000_000;
        exchange(&mut simulation, SIZE);
        let wire = &simulation.client.wire;
        let segment = wire.data / wire.sent;
        let again = (wire.data - SIZE as u64) / segment;
        assert!(wire.dropped > 250, "{} lost", wire.dropped);
        assert!(
            again <= wire.dropped * 3 / 2,
            "{window}: {again} sent again, {} lost",
            wire.dropped
        );
    }
}

/// The client sends `size` bytes to the server. Returns both ends of the connection.
fn exchange(simulation: &mut Simulation, size: usize) -> (TcpStream, TcpStream) {
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();

    simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let receive = async move {
            let stream = listener.accept().await.unwrap();
            let mut received = 0;
            while received < size {
                let data = stream.recv_bytes().await.unwrap();
                // Each byte tells its place, so that one in the wrong place is noticed.
                assert!(data.iter().enumerate().all(|(i, b)| *b == at(received + i)));
                received += data.len();
            }
            stream
        };
        let send = async move {
            let stream = client.tcp_connect(FROM, TO).await.unwrap();
            let mut sent = 0;
            while sent < size {
                let data: Vec<u8> = (sent..size.min(sent + 32 * 1024)).map(at).collect();
                sent += stream.send(&data).await.unwrap();
            }
            stream
        };
        futures_util::join!(receive, send)
    }))
}

/// The byte at a place in the data that is sent.
fn at(place: usize) -> u8 {
    (place % 251) as u8
}

/// A sender fits itself to a slow link whose queue is shorter than its window. One that doesn't slow down when packets
/// are lost gets 0.02 Mbit/s through at most, as 27 to 74 % of its packets are dropped, again and again.
///
/// Several packets are dropped in a round trip then. All of them are sent again in the next, so the link stays busy, and
/// nothing else is sent twice.
#[test]
fn a_sender_fits_itself_to_a_slow_link() {
    for queue in [10_000, 15_000, 20_000, 25_000, 30_000, 40_000] {
        let link = Link {
            rate: 10_000_000,
            rtt: Duration::from_millis(20),
            queue,
            loss: 0.0,
            seed: 0,
        };
        let outcome = transfer(link, 10);
        assert!(outcome.mbits > 9.0, "{queue}: {outcome:?}");
        assert!(outcome.dropped * 100 < outcome.sent, "{queue}: {outcome:?}");
        assert!(outcome.again < 0.01, "{queue}: {outcome:?}");
    }
}

/// Packets that are lost at random are sent again without waiting for a timer.
#[test]
fn lost_packets_do_not_stop_a_transfer() {
    let seeds = 1..=10;
    let count = seeds.clone().count() as f64;
    let speeds = seeds.map(|seed| {
        let link = Link {
            rate: 100_000_000,
            rtt: Duration::from_millis(20),
            queue: 1_000_000,
            loss: 0.01,
            seed,
        };
        let outcome = transfer(link, 4);
        assert!(outcome.again < 0.02, "{seed}: {outcome:?}");
        outcome.mbits
    });
    let mean = speeds.sum::<f64>() / count;
    assert!(mean > 6.0, "{mean} Mbit/s");
}

/// Where nothing is lost, the buffers grow until the link is full, and not so far that its queue overflows.
#[test]
fn a_link_without_loss_is_used_in_full() {
    for (rtt, least) in [(1, 95.0), (20, 90.0), (50, 80.0)] {
        let link = Link {
            rate: 100_000_000,
            rtt: Duration::from_millis(rtt),
            queue: 1_280_000,
            loss: 0.0,
            seed: 0,
        };
        let outcome = transfer(link, 20);
        assert!(outcome.mbits > least, "{rtt} ms: {outcome:?}");
        assert_eq!(outcome.dropped, 0);
    }
}

/// Slow start ends before it overflows a queue that holds as much as the link itself. If it only ended with that, 1.4 to
/// 3.7 % of all packets would be dropped.
#[test]
fn slow_start_ends_before_a_queue_overflows() {
    for queue in [30_000, 40_000, 50_000] {
        let link = Link {
            rate: 10_000_000,
            rtt: Duration::from_millis(40),
            queue,
            loss: 0.0,
            seed: 0,
        };
        let outcome = transfer(link, 10);
        assert!(outcome.mbits > 9.5, "{queue}: {outcome:?}");
        assert!(outcome.dropped * 200 < outcome.sent, "{queue}: {outcome:?}");
    }
}

/// Where the round trip is longer than the first timeout, the answer to the handshake is late, and not lost. The
/// connection grows as fast as slow start lets it, and sends nothing twice.
#[test]
fn a_long_round_trip_does_not_count_as_loss() {
    for rtt in [900, 1100, 2000] {
        let link = Link {
            rate: 10_000_000,
            rtt: Duration::from_millis(rtt),
            queue: 1_000_000,
            loss: 0.0,
            seed: 0,
        };
        let outcome = transfer(link, 1);
        // Two round trips to connect and for the last data, and seven that double the ten segments of the first.
        let least = 8.0 / (rtt as f64 / 1000.0 * 9.0);
        assert!(outcome.mbits > 0.95 * least, "{rtt} ms: {outcome:?}");
        assert!(outcome.again < 0.001, "{rtt} ms: {outcome:?}");
    }
}

/// Many connections that nobody reads from, on either side, share the memory for buffers. One more still works, and all
/// of it comes back once they are closed.
#[test]
fn unread_connections_share_the_memory() {
    const COUNT: u16 = 40;
    let link = Link {
        rate: 1_000_000_000,
        rtt: Duration::from_millis(10),
        queue: 10_000_000,
        loss: 0.0,
        seed: 0,
    };
    let mut config = Config::default();
    config.tcp.buffer_memory = 800_000;
    let mut simulation = Simulation::new(link, &config);
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();

    let (listener, streams) = simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let mut streams = vec![];
        for i in 0..COUNT {
            let from = SocketAddr::new(FROM.ip(), FROM.port() + i);
            let (accepted, connected) =
                futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
            streams.extend([accepted.unwrap(), connected.unwrap()]);
        }
        (listener, streams)
    }));
    let writers = streams.into_iter().map(async |stream| {
        loop {
            stream.send(&[1; 16 * 1024]).await.unwrap();
        }
    });
    let mut writers: Task<Vec<()>> = Box::pin(join_all(writers));
    assert!(
        simulation
            .run_for(Duration::from_secs(1), &mut writers)
            .is_none()
    );
    for end in [&simulation.client, &simulation.server] {
        let memory = end.stack.tcp_memory();
        assert!(memory.used > memory.limit / 4, "{memory:?}");
    }
    let client = simulation.client.stack.command_channel();
    let read = simulation.run(Box::pin(async move { client.tcp_memory().await }));
    let read = read.unwrap();
    assert_eq!(read, simulation.client.stack.tcp_memory());
    assert!(read.dropped > 0, "{read:?}");

    let client = simulation.client.stack.command_channel();
    let listener = simulation.run(Box::pin(async move {
        let from = SocketAddr::new(FROM.ip(), FROM.port() + COUNT);
        let (accepted, connected) =
            futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
        let (accepted, connected) = (accepted.unwrap(), connected.unwrap());
        for _ in 0..100 {
            connected.send(b"question").await.unwrap();
            assert_eq!(accepted.recv_bytes().await.unwrap().as_ref(), b"question");
            accepted.send(b"answer").await.unwrap();
            assert_eq!(connected.recv_bytes().await.unwrap().as_ref(), b"answer");
        }
        listener
    }));

    drop(writers);
    drop(listener);
    simulation.rest(Duration::from_secs(300));
    for end in [&simulation.client, &simulation.server] {
        assert_eq!(end.stack.tcp_memory().used, 0);
    }
}

/// Connections that end right after their last data, while the receiver has far too little memory for them. All of it
/// arrives, also if the segment that ends a connection finds none.
#[test]
fn nothing_is_missing_at_the_end_when_memory_is_scarce() {
    const COUNT: u16 = 50;
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(10),
        queue: 1_280_000,
        loss: 0.0,
        seed: 0,
    };
    let mut simulation = Simulation::new(link, &Config::default());
    let mut config = Config::default();
    config.tcp.buffer_memory = 128 * 1024;
    simulation.server = End::new("100.64.0.1", link, config);
    // Packets for many connections come at once, before any of them is read.
    simulation.machine.receives_every = Duration::from_millis(5);
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();
    let streams = simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let mut streams = vec![];
        for i in 0..COUNT {
            let from = SocketAddr::new(FROM.ip(), FROM.port() + i);
            let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
            streams.push((to.unwrap(), from.unwrap()));
        }
        streams
    }));
    let transfers = streams.into_iter().map(async |(to, from)| {
        // The first ten segments and part of another, which goes with the end.
        let size = 10 * 1220 + 600;
        let send = async {
            let data: Vec<u8> = (0..size).map(at).collect();
            assert_eq!(from.send(&data).await.unwrap(), size);
            from.shutdown().await.unwrap();
        };
        let receive = async {
            let mut received = vec![];
            loop {
                let data = to.recv_bytes().await.unwrap();
                if data.is_empty() {
                    break;
                }
                received.extend_from_slice(&data);
            }
            assert!(received.iter().enumerate().all(|(i, b)| *b == at(i)));
            size - received.len()
        };
        futures_util::join!(send, receive).1
    });
    let missing = simulation.run(Box::pin(join_all(transfers)));
    let memory = simulation.server.stack.tcp_memory();
    assert!(memory.dropped > 0, "{memory:?}");
    assert_eq!(missing, [0; COUNT as usize]);
}

/// Connections that had grown and that nobody reads from now don't keep another from being fast.
#[test]
fn stalled_connections_leave_memory_for_a_new_one() {
    const COUNT: u16 = 15;
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(50),
        queue: 1_280_000,
        loss: 0.0,
        seed: 0,
    };
    // A quarter of the defaults, so that less has to be sent.
    let mut config = Config::default();
    config.tcp.receive_buffer_max /= 4;
    config.tcp.send_buffer_max /= 4;
    config.tcp.buffer_memory /= 4;
    let mut simulation = Simulation::new(link, &config);
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();
    let (listener, accepted, connected) = simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let (mut accepted, mut connected) = (vec![], vec![]);
        for i in 1..=COUNT {
            let from = SocketAddr::new(FROM.ip(), FROM.port() + i);
            let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
            let (to, from) = (to.unwrap(), from.unwrap());
            stream(&from, &to, 2_000_000).await;
            accepted.push(to);
            connected.push(from);
        }
        (listener, accepted, connected)
    }));
    let writers = connected.into_iter().map(async |stream| {
        loop {
            stream.send(&[1; 16 * 1024]).await.unwrap();
        }
    });
    let mut writers: Task<Vec<()>> = Box::pin(join_all(writers));
    let stalled = simulation.run_for(Duration::from_secs(30), &mut writers);
    assert!(stalled.is_none());
    let memory = simulation.server.stack.tcp_memory();
    assert!(memory.used > memory.limit / 4, "{memory:?}");

    let client = simulation.client.stack.command_channel();
    let start = simulation.now;
    let streams = simulation.run(Box::pin(async move {
        let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(FROM, TO));
        let (to, from) = (to.unwrap(), from.unwrap());
        stream(&from, &to, 1_000_000).await;
        (listener, to, from)
    }));
    let mbits = 8e6 / (simulation.now - start).total_micros() as f64;
    // It would be 0.6 if it only got the 4 KiB that are always left, and 3.3 if every larger buffer had to leave as
    // much as the largest.
    assert!(mbits > 4.0, "{mbits} Mbit/s, {memory:?}");
    drop((streams, accepted, writers));
}

/// Nor does a peer with more connections than there is memory for keep another peer's from working.
#[test]
fn one_peer_leaves_memory_for_another() {
    const COUNT: u16 = 100;
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(10),
        queue: 1_280_000,
        loss: 0.0,
        seed: 0,
    };
    let mut simulation = Simulation::new(link, &Config::default());
    // Both peers are at the client's end.
    let other: SocketAddr = "100.64.0.3:1000".parse().unwrap();
    assert!(
        simulation
            .client
            .stack
            .direct_set_ips([FROM.ip(), other.ip()])
    );
    let mut config = Config::default();
    config.tcp.buffer_memory = 256 * 1024;
    simulation.server = End::new("100.64.0.1", link, config);
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();
    let (listener, accepted, connected) = simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let (mut accepted, mut connected) = (vec![], vec![]);
        for i in 0..COUNT {
            let from = SocketAddr::new(FROM.ip(), FROM.port() + i);
            let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
            accepted.push(to.unwrap());
            connected.push(from.unwrap());
        }
        (listener, accepted, connected)
    }));
    let writers = connected.into_iter().map(async |stream| {
        loop {
            stream.send(&[1; 16 * 1024]).await.unwrap();
        }
    });
    let mut writers: Task<Vec<()>> = Box::pin(join_all(writers));
    let stalled = simulation.run_for(Duration::from_secs(5), &mut writers);
    assert!(stalled.is_none());
    let memory = simulation.server.stack.tcp_memory();
    assert!(memory.dropped > 0, "{memory:?}");

    let client = simulation.client.stack.command_channel();
    let start = simulation.now;
    let mut transfer: Task<_> = Box::pin(async move {
        let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(other, TO));
        let (to, from) = (to.unwrap(), from.unwrap());
        stream(&from, &to, 1_000_000).await;
        (listener, to, from)
    });
    let streams = simulation.run_for(Duration::from_secs(60), &mut transfer);
    let mbits = 8e6 / (simulation.now - start).total_micros() as f64;
    // Without a bound for the first peer, it was none at all.
    assert!(
        streams.is_some() && mbits > 20.0,
        "{mbits} Mbit/s, {memory:?}"
    );
    drop((accepted, writers));
}

/// A write that found no memory left goes on as soon as others give theirs back, though nothing happens on its own
/// connection.
#[test]
fn a_write_without_memory_goes_on_once_there_is_some() {
    const COUNT: u16 = 40;
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(10),
        queue: 1_280_000,
        loss: 0.0,
        seed: 0,
    };
    let mut simulation = Simulation::new(link, &Config::default());
    let mut config = Config::default();
    // Too little for the smallest buffer of each connection.
    config.tcp.buffer_memory = 256 * 1024;
    simulation.server = End::new("100.64.0.1", link, config);
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();
    let (listener, mut accepted, mut connected) = simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(TO).await.unwrap();
        let (mut accepted, mut connected) = (vec![], vec![]);
        for i in 0..=COUNT {
            let from = SocketAddr::new(FROM.ip(), FROM.port() + i);
            let (to, from) = futures_util::join!(listener.accept(), client.tcp_connect(from, TO));
            accepted.push(to.unwrap());
            connected.push(from.unwrap());
        }
        (listener, accepted, connected)
    }));
    let (writer, quiet) = (accepted.pop().unwrap(), connected.pop().unwrap());

    // Nobody reads what the others get.
    let fill = connected.into_iter().map(async |stream| {
        loop {
            stream.send(&[1; 16 * 1024]).await.unwrap();
        }
    });
    let mut fill: Task<Vec<()>> = Box::pin(join_all(fill));
    let filled = simulation.run_for(Duration::from_secs(5), &mut fill);
    assert!(filled.is_none());
    let mut write: Task<_> = Box::pin(async move {
        assert_eq!(writer.send(b"hello").await.unwrap(), 5);
        writer
    });
    let written = simulation.run_for(Duration::from_secs(1), &mut write);
    let memory = simulation.server.stack.tcp_memory();
    assert!(written.is_none(), "it had memory: {memory:?}");

    let start = simulation.now;
    let mut read: Task<Vec<()>> = Box::pin(join_all(accepted.into_iter().map(async |stream| {
        loop {
            stream.recv_bytes().await.unwrap();
        }
    })));
    let mut both: Task<_> = Box::pin(async move {
        let writer = match futures_util::future::select(&mut write, &mut read).await {
            futures_util::future::Either::Left((writer, _)) => writer,
            futures_util::future::Either::Right(_) => unreachable!("they read on"),
        };
        (writer, read)
    });
    let written = simulation.run_for(Duration::from_secs(10), &mut both);
    let took = simulation.now - start;
    let memory = simulation.server.stack.tcp_memory();
    assert!(
        written.is_some() && took < link.rtt,
        "it took {took}, {memory:?}"
    );
    drop((listener, fill, quiet, written));
}

/// A connection that was busy and is idle now keeps no memory.
#[test]
fn an_idle_connection_keeps_no_memory() {
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(50),
        queue: 1_280_000,
        loss: 0.0,
        seed: 0,
    };
    let mut simulation = Simulation::new(link, &Config::default());
    let streams = exchange(&mut simulation, 20_000_000);
    let used = |end: &End| end.stack.tcp_memory().used;
    assert!(used(&simulation.client) > 1_000_000);
    simulation.rest(Duration::from_secs(31));
    assert_eq!((used(&simulation.client), used(&simulation.server)), (0, 0));
    drop(streams);
}

/// Sends `size` bytes from one end of a connection to the other.
async fn stream(from: &TcpStream, to: &TcpStream, size: usize) {
    let send = async {
        let data = vec![1; size];
        let mut sent = 0;
        while sent < size {
            sent += from.send(&data[sent..]).await.unwrap();
        }
    };
    let receive = async {
        let mut received = 0;
        while received < size {
            received += to.recv_bytes().await.unwrap().len();
        }
    };
    futures_util::join!(send, receive);
}

/// Has `from` send `size` bytes to `to`. Returns how long that took, in milliseconds.
fn message(
    simulation: &mut Simulation,
    (from, to): (TcpStream, TcpStream),
    size: usize,
) -> (f64, (TcpStream, TcpStream)) {
    let start = simulation.now;
    let streams = simulation.run(Box::pin(async move {
        stream(&from, &to, size).await;
        (from, to)
    }));
    let millis = (simulation.now - start).total_micros() as f64 / 1000.0;
    (millis, streams)
}

/// If one of the last packets of a message is lost, too little follows that would tell. It is sent again after two round
/// trips, or a quarter of one if anything follows. With the retransmission timer only, the slowest messages took 262 ms
/// on average, and all of them 37 ms.
#[test]
fn a_message_whose_end_is_lost_is_not_slow() {
    const COUNT: usize = 1000;
    let link = Link {
        rate: 100_000_000,
        rtt: Duration::from_millis(20),
        queue: 1_000_000,
        loss: 0.01,
        seed: 1,
    };
    let mut simulation = Simulation::new(link, &Config::default());
    let (to, from) = exchange(&mut simulation, 100_000);
    let mut streams = (from, to);
    let mut times = vec![];
    for _ in 0..COUNT {
        let (millis, rest) = message(&mut simulation, streams, 12_000);
        times.push(millis);
        streams = rest;
    }
    times.sort_by(f64::total_cmp);
    let mean = |times: &[f64]| times.iter().sum::<f64>() / times.len() as f64;
    let (all, slowest) = (mean(&times), mean(&times[COUNT * 98 / 100..]));
    assert!(
        all < 32.0 && slowest < 150.0,
        "{all} ms, the slowest {slowest} ms"
    );
}

/// A peer sleeps while something is under way to it, as the question of an SSH server whether it is still there. When
/// it is back and sends something, the answer takes two round trips, and not until the retransmission timer expires.
#[test]
fn a_peer_that_slept_gets_its_answer_at_once() {
    for asleep in [45, 70, 150, 600] {
        let link = Link {
            rate: 100_000_000,
            rtt: Duration::from_millis(50),
            queue: 1_000_000,
            loss: 0.0,
            seed: 0,
        };
        let mut simulation = Simulation::new(link, &Config::default());
        let (server, client) = exchange(&mut simulation, 100_000);
        simulation.rest(Duration::from_secs(1));

        simulation.server.wire.is_down = true;
        let server = simulation.run(Box::pin(async move {
            server.send(b"there?").await.unwrap();
            server
        }));
        simulation.rest(Duration::from_secs(asleep));
        simulation.server.wire.is_down = false;

        let start = simulation.now;
        let streams = simulation.run(Box::pin(async move {
            client.send(b"question").await.unwrap();
            assert_eq!(server.recv_bytes().await.unwrap().as_ref(), b"question");
            server.send(b"answer").await.unwrap();
            let mut received = vec![];
            while received.len() < b"there?answer".len() {
                received.extend_from_slice(&client.recv_bytes().await.unwrap());
            }
            assert_eq!(received, b"there?answer");
            (client, server)
        }));
        let took = simulation.now - start;
        assert!(
            took <= link.rtt * 2 + Duration::from_millis(5),
            "{asleep} s: {took}"
        );
        drop(streams);
    }
}

/// More than the first buffers under way to a remote that is near only wait in a queue, and with them all else that goes there. On
/// a longer way they are what makes it fast. A connection that begins while the queue is full knows what the others do.
#[test]
fn a_near_remote_gets_no_long_queue() {
    for (rtt, longest) in [(200, 1500), (50_000, 1_000_000)] {
        let longest = Duration::from_micros(longest);
        let link = Link {
            rate: 1_000_000_000,
            rtt: Duration::from_micros(rtt),
            queue: 50_000_000,
            loss: 0.0,
            seed: 0,
        };
        let mut simulation = Simulation::new(link, &Config::default());
        let client = simulation.client.stack.command_channel();
        let server = simulation.server.stack.command_channel();
        simulation.run(Box::pin(async move {
            let listener = server.tcp_listen(TO).await.unwrap();
            let mut busy = Vec::new();
            for port in [0, 1] {
                let from = SocketAddr::new(FROM.ip(), FROM.port() + port);
                let (from, to) =
                    futures_util::join!(client.tcp_connect(from, TO), listener.accept());
                let (from, to) = (from.unwrap(), to.unwrap());
                // The first fills the queue before the second begins.
                stream(&from, &to, 20_000_000).await;
                busy.push((from, to));
            }
            join_all(busy.iter().map(|(from, to)| stream(from, to, 40_000_000))).await;
        }));
        let wait = simulation.client.wire.longest_wait;
        assert!(
            wait <= longest,
            "round trip {rtt} µs: a packet waited {wait}"
        );
    }
}

/// Real machines take many ACKs at a time, and their timers are exact to 1 ms at best. What an ACK lets go doesn't wait
/// for such a timer, so a fast network is used in full, in both directions too.
#[test]
fn a_fast_network_does_not_wait_for_timers() {
    const SIZE: usize = 40_000_000;
    // Less than the link's queue, so that nothing is lost. From the start, as they don't grow on so short a way.
    let mut config = Config {
        tcp_buffer_size: 4_000_000,
        ..Default::default()
    };
    config.tcp.receive_buffer_max = 4_000_000;
    config.tcp.send_buffer_max = 4_000_000;
    for (receives_every, rtt) in [(50, 200), (100, 500), (250, 500), (250, 1000)] {
        let link = Link {
            rate: 10_000_000_000,
            rtt: Duration::from_micros(rtt),
            queue: 5_000_000,
            loss: 0.0,
            seed: 0,
        };
        let mut simulation = Simulation::new(link, &config);
        simulation.machine = Machine {
            receives_every: Duration::from_micros(receives_every),
            tick: Duration::from_millis(1),
        };
        // Until the buffers have grown.
        let streams = exchange(&mut simulation, 20_000_000);
        let gbits = |millis: f64| SIZE as f64 * 8.0 / millis / 1e6;
        let (millis, (client, server)) = message(&mut simulation, streams, SIZE);
        let one_way = gbits(millis);

        let start = simulation.now;
        let streams = simulation.run(Box::pin(async move {
            futures_util::join!(
                stream(&client, &server, SIZE),
                stream(&server, &client, SIZE)
            );
            (client, server)
        }));
        let both = gbits((simulation.now - start).total_micros() as f64 / 1000.0);
        // Without a pace it is 6.8 to 10 Gbit/s. When what ACKs let go waited for timers, it was 2 to 5 in most cases.
        assert!(
            one_way > 6.0 && both > 6.0,
            "ACKs every {receives_every} µs, round trip {rtt} µs: {one_way:.1} one way, {both:.1} both"
        );
        drop(streams);
    }
}
