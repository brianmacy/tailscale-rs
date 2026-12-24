//! How TCP shares a link with others: how fast it is, and how much gets lost.
//!
//! The link is simulated in memory, in simulated time. So the results are the same everywhere, however busy the
//! machine is.

use core::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::collections::VecDeque;

use bytes::Bytes;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use smoltcp::{
    phy::Medium,
    time::{Duration, Instant},
    wire::{Ipv4Packet, TcpPacket},
};
use ts_netstack_smoltcp::{
    netcore::{Config, HasChannel, Netstack, Pipe, PipeDev},
    netsock::CreateSocket,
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
        }
    }

    fn time_for(&self, bytes: u64) -> Duration {
        Duration::from_micros(bytes * 8 * 1_000_000 / self.link.rate)
    }

    fn send(&mut self, now: Instant, packet: Bytes) {
        self.sent += 1;
        let segment = Ipv4Packet::new_checked(&packet).unwrap().payload();
        self.data += TcpPacket::new_checked(segment).unwrap().payload().len() as u64;
        if self.rng.random_bool(self.link.loss) {
            self.dropped += 1;
            return;
        }
        self.free_at = self.free_at.max(now);
        let bytes = packet.len() as u64;
        if self.free_at - now + self.time_for(bytes) > self.time_for(self.link.queue) {
            self.dropped += 1;
            return;
        }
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
    fn new(ip: &str, link: Link) -> Self {
        // As in `tailscale`.
        let config = Config {
            tcp_buffer_size: 64 * 1024,
            ..Default::default()
        };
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
}

impl Simulation {
    /// Runs `task` to its end.
    fn run<T>(&mut self, mut task: Pin<Box<dyn Future<Output = T>>>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            // Each poll lets the task do its next steps, until it has to wait for a packet.
            for _ in 0..4 {
                if let Poll::Ready(output) = task.as_mut().poll(&mut cx) {
                    return output;
                }
                self.client.poll(self.now);
                self.server.poll(self.now);
            }
            self.advance();
        }
    }

    /// Goes to the next time at which something happens.
    fn advance(&mut self) {
        let Self {
            client,
            server,
            now,
        } = self;
        let next = [&mut *client, &mut *server].into_iter().flat_map(|end| {
            let arrives = end.wire.under_way.front().map(|(arrives, _)| *arrives);
            [arrives, end.stack.poll_at(*now)]
        });
        *now = next
            .flatten()
            .min()
            .expect("something is still to happen")
            .max(*now + Duration::from_micros(1));
        client.wire.deliver(*now, &server.far);
        server.wire.deliver(*now, &client.far);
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
    let mut simulation = Simulation {
        client: End::new("100.64.0.2", link),
        server: End::new(
            "100.64.0.1",
            Link {
                seed: link.seed + 1000,
                ..link
            },
        ),
        now: Instant::ZERO,
    };
    let from: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let to: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let client = simulation.client.stack.command_channel();
    let server = simulation.server.stack.command_channel();
    let size = megabytes * 1_000_000;

    simulation.run(Box::pin(async move {
        let listener = server.tcp_listen(to).await.unwrap();
        let receive = async move {
            let stream = listener.accept().await.unwrap();
            let mut received = 0;
            while received < size {
                let data = stream.recv_bytes().await.unwrap();
                // Each byte tells its place, so that one in the wrong place is noticed.
                assert!(data.iter().enumerate().all(|(i, b)| *b == at(received + i)));
                received += data.len();
            }
        };
        let send = async move {
            let stream = client.tcp_connect(from, to).await.unwrap();
            let mut sent = 0;
            while sent < size {
                let data: Vec<u8> = (sent..size.min(sent + 32 * 1024)).map(at).collect();
                sent += stream.send(&data).await.unwrap();
            }
            stream
        };
        futures_util::join!(receive, send)
    }));

    let wire = &simulation.client.wire;
    Outcome {
        mbits: size as f64 * 8.0 / simulation.now.total_micros() as f64,
        sent: wire.sent,
        dropped: wire.dropped,
        again: wire.data as f64 / size as f64 - 1.0,
    }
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

/// Where nothing is lost, only the buffers limit a connection, to 64 KiB for each round trip.
#[test]
fn a_link_without_loss_is_used_up_to_the_window() {
    for rtt in [20, 50] {
        let link = Link {
            rate: 100_000_000,
            rtt: Duration::from_millis(rtt),
            queue: 1_000_000,
            loss: 0.0,
            seed: 0,
        };
        let outcome = transfer(link, 20);
        let limit = 64.0 * 1024.0 * 8.0 / (rtt as f64 * 1000.0);
        assert!(outcome.mbits > 0.95 * limit, "{rtt} ms: {outcome:?}");
        assert_eq!(outcome.dropped, 0);
    }
}

/// Where the round trip is longer than the first timeout, the answer to the handshake is late, and not lost. The
/// connection is as fast as that allows, and sends nothing twice.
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
        let limit = 64.0 * 1024.0 * 8.0 / (rtt as f64 * 1000.0);
        assert!(outcome.mbits > 0.8 * limit, "{rtt} ms: {outcome:?}");
        assert!(outcome.again < 0.001, "{rtt} ms: {outcome:?}");
    }
}
