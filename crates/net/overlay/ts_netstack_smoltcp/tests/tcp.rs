//! Basic smoke tests for TCP sockets.

use core::{net::SocketAddr, time::Duration};

use futures_util::FutureExt;
use smoltcp::{
    phy::{ChecksumCapabilities, Medium},
    time::Instant,
    wire::{IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr},
};
use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev,
    netcore::{self, Channel, Error, HasChannel, NetstackControl, Pipe, PipeDev},
    netsock::{CreateSocket, TcpListener, TcpStream},
};

/// Creates blocking client and server netstacks connected by a [`WakingPipe`], running each
/// netstack in a separate detached thread. Returns the command channels for the netstacks as
/// `(client, server)`.
fn create_blocking_client_server(
    client_ep: SocketAddr,
    server_ep: SocketAddr,
) -> (Channel, Channel) {
    let (p1, p2) = WakingPipe::new(None);
    let dev = |pipe| WakingPipeDev {
        pipe,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };
    let mut client_stack = Netstack::new(dev(p1), Default::default());
    let mut server_stack = Netstack::new(dev(p2), Default::default());
    let (client_ch, server_ch) = (
        client_stack.command_channel(),
        server_stack.command_channel(),
    );
    std::thread::spawn(move || client_stack.run_blocking(Duration::from_millis(1)));
    std::thread::spawn(move || server_stack.run_blocking(Duration::from_millis(1)));
    client_ch.set_ips_blocking([client_ep.ip()]).unwrap();
    server_ch.set_ips_blocking([server_ep.ip()]).unwrap();
    (client_ch, server_ch)
}

/// Ensures [`TcpListener`] correctly accepts half-closed sockets.
///
/// It's possible for a peer to establish a connection, send little/no data, and close their
/// write-half of the connection by sending a `FIN` - all before the [`TcpListener`] has a chance to
/// accept the connection. When the listener goes to accept the socket, it will find it in the
/// `CLOSE_WAIT` state rather than `ESTABLISHED`. This is a "half-closed" socket; the peer's socket
/// will be in the `FIN_WAIT_2` state and unable to send more data to the listener, but can still
/// receive data. The listener's socket will be in `CLOSE_WAIT` and able to send data to the peer,
/// but doesn't expect to receive data from the peer. For more information, see
/// [RFC 9293 Section 3.6.1][9293].
///
/// [`TcpListener`]: [::tcp_netstack_smoltcp::netsock::TcpListener]
/// [9293]: https://www.rfc-editor.org/info/rfc9293/#section-3.6.1
#[test]
fn listener_accepts_half_closed_connection() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (client_ch, server_ch) = create_blocking_client_server(client_ep, server_ep);

    let listener = server_ch.tcp_listen_blocking(server_ep).unwrap();

    // Establish the connection, send a request, and half-close the client to send a `FIN` from the
    // client to the listener, all before calling accept_blocking() on the listener...
    let client = client_ch
        .tcp_connect_blocking(client_ep, server_ep)
        .unwrap();
    client.send_blocking(b"request").unwrap();
    client.shutdown_blocking().unwrap();
    std::thread::sleep(Duration::from_millis(10));

    // ...so when we call accept_blocking(), the listener accepts the socket in CLOSE_WAIT from the
    // start, and the stream can immediately be read.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(listener.accept_blocking()));
    let conn = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("accept() never returned the half-closed connection")
        .unwrap();
    let mut buf = [0; 16];
    let n = conn.recv_blocking(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"request");

    // Ensure the server can still send to the client, and the client can still receive from the
    // server...
    let mut buf = [0; 16];
    conn.send_blocking(b"response").unwrap();
    let n = client.recv_blocking(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"response");

    // ...but the client can't send to the server, since it's been shutdown (half-closed)...
    assert_eq!(
        client.send_blocking(b"half-closed!"),
        Err(Error::invalid_socket_state())
    );

    // ...and the server sees EOF from the client.
    assert_eq!(conn.recv_blocking(&mut buf).unwrap(), 0);
}

/// A netstack that the test polls, at the times the test says.
struct Polled {
    stack: netcore::Netstack,
    dev: PipeDev,
}

impl Polled {
    /// A netstack with the address of `ep` on one end of a link.
    fn new(ep: SocketAddr, pipe: Pipe) -> Self {
        let config = netcore::Config::default();
        let dev = PipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: config.mtu,
        };
        let mut stack = netcore::Netstack::new(config, Instant::ZERO);
        assert!(stack.direct_set_ips([ep.ip()]));
        Self { stack, dev }
    }

    fn poll(&mut self, seconds: i64) {
        self.stack.process_cmds();
        self.stack
            .poll_device_io(Instant::from_secs(seconds), &mut self.dev);
    }

    fn listen(&mut self, ep: SocketAddr) -> TcpListener {
        let channel = self.stack.command_channel();
        let mut listen = Box::pin(channel.tcp_listen(ep));
        assert!((&mut listen).now_or_never().is_none());
        self.poll(0);
        listen.now_or_never().expect("it listens").unwrap()
    }

    /// How many packets it sends to the other end, `far`, while polled once a second from `start`
    /// for `seconds`.
    fn sent(&mut self, far: &Pipe, start: i64, seconds: i64) -> usize {
        far.rx.try_iter().count();
        (start..start + seconds).for_each(|second| self.poll(second));
        far.rx.try_iter().count()
    }
}

/// A client and a server with a connection between them, which the listener has yet to accept.
fn connected() -> (Polled, Polled, TcpStream, TcpListener) {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (near, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, near);
    let mut server = Polled::new(server_ep, far);

    let listener = server.listen(server_ep);

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    for _ in 0..4 {
        client.poll(0);
        server.poll(0);
    }
    let stream = (&mut connect)
        .now_or_never()
        .expect("it is connected")
        .unwrap();
    drop(connect);
    (client, server, stream, listener)
}

/// Each keystroke leaves at once, even while the one before isn't acknowledged yet.
#[test]
fn small_packets_do_not_wait() {
    let (mut client, server, stream, _listener) = connected();
    for key in [b"a", b"b"] {
        let mut send = Box::pin(stream.send(key));
        assert!((&mut send).now_or_never().is_none());
        assert_eq!(client.sent(&server.dev.pipe, 0, 1), 1);
        assert_eq!(send.now_or_never().expect("it is sent"), Ok(1));
    }
}

/// Connecting to an address that never answers ends by itself, without its caller.
#[test]
fn a_connect_without_an_answer_times_out() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (pipe, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, pipe);
    // The netstack had nothing to do for long before.
    client.poll(1000);

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    assert!(client.sent(&far, 2000, 29) > 1, "it asks, and asks again");
    assert!((&mut connect).now_or_never().is_none());
    client.sent(&far, 2029, 2);
    let result = connect.now_or_never().expect("it still waits");
    assert_eq!(result.err(), Some(Error::TimedOut));
    assert_eq!(client.sent(&far, 2031, 600), 0);
    assert_eq!(client.stack.poll_delay(Instant::from_secs(2631)), None);
}

/// An idle connection lasts while the peer is there, and ends after it is gone without a word, on both sides.
#[test]
fn an_idle_connection_ends_with_its_peer() {
    const HOUR: i64 = 3600;
    let (mut client, mut server, stream, listener) = connected();
    let mut accept = Box::pin(listener.accept());
    assert!((&mut accept).now_or_never().is_none());
    server.poll(0);
    let accepted = accept.now_or_never().expect("it waits").unwrap();

    let mut read = Box::pin(stream.recv_bytes());
    let mut read_accepted = Box::pin(accepted.recv_bytes());
    assert!((&mut read).now_or_never().is_none());
    assert!((&mut read_accepted).now_or_never().is_none());
    for second in 1..2 * HOUR {
        client.poll(second);
        server.poll(second);
    }
    assert!((&mut read).now_or_never().is_none(), "the peer is there");
    assert!((&mut read_accepted).now_or_never().is_none());

    // From now on, neither gets what the other sends.
    for (end, read) in [(&mut client, read), (&mut server, read_accepted)] {
        let mut read = read;
        let quiet = |end: &mut Polled, from, seconds| {
            for second in from..from + seconds {
                end.dev.pipe.rx.try_iter().count();
                end.poll(second);
            }
        };
        quiet(end, 2 * HOUR, 10 * 60);
        assert!((&mut read).now_or_never().is_none(), "it may come back");
        quiet(end, 2 * HOUR + 10 * 60, 10 * 60);
        let result = read.now_or_never().expect("it still waits");
        assert_eq!(result.err(), Some(Error::ConnectionReset));
    }
}

/// Data that isn't acknowledged ends the connection after as long.
#[test]
fn a_peer_that_acknowledges_nothing_is_given_up() {
    let (mut client, server, stream, _listener) = connected();
    let mut send = Box::pin(stream.send(b"anyone?"));
    assert!((&mut send).now_or_never().is_none());
    let far = &server.dev.pipe;
    assert!(client.sent(far, 3600, 10 * 60) > 3, "it sends it again");
    client.sent(far, 3600 + 10 * 60, 10 * 60);
    assert_eq!(client.sent(far, 3600 + 20 * 60, 3600), 0);
}

/// A caller that gives up on connecting, as a timeout does, ends the connection: it does not go on
/// asking an address that never answers, nor keep its buffers.
#[test]
fn a_connect_given_up_ends() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (pipe, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, pipe);

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    assert!(client.sent(&far, 0, 10) > 1, "it asks, and asks again");

    drop(connect);
    client.poll(10);
    assert_eq!(client.sent(&far, 11, 600), 0);
    assert_eq!(client.stack.poll_delay(Instant::from_secs(611)), None);
}

/// A peer that goes away in the middle of the handshake does not leave its connection behind.
#[test]
fn a_handshake_not_finished_ends() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (near, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, near);
    let mut server = Polled::new(server_ep, far);
    let listener = server.listen(server_ep);
    let mut accept = Box::pin(listener.accept());
    assert!((&mut accept).now_or_never().is_none());

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    client.poll(0);

    // The client is polled no more.
    let far = &client.dev.pipe;
    assert!(server.sent(far, 0, 10) > 1, "its SYN-ACK, again and again");
    server.sent(far, 10, 120);
    assert_eq!(server.sent(far, 130, 600), 0);
    assert_eq!(server.stack.poll_delay(Instant::from_secs(730)), None);
    assert!(accept.now_or_never().is_none());
}

/// A connection dropped after its path died is given up in the end: nobody is there to acknowledge
/// its `FIN`.
#[test]
fn a_stream_dropped_on_a_dead_path_ends() {
    let (mut client, server, stream, _listener) = connected();

    // The server is polled no more.
    drop(stream);
    let far = &server.dev.pipe;
    assert!(client.sent(far, 1, 10) > 0, "its FIN, again and again");
    client.sent(far, 11, 120);
    assert_eq!(client.sent(far, 131, 600), 0);
    assert_eq!(client.stack.poll_delay(Instant::from_secs(731)), None);
}

/// A packet that asks to open a connection.
fn syn(from: (Ipv4Address, u16), to: (Ipv4Address, u16)) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: from.1,
        dst_port: to.1,
        control: TcpControl::Syn,
        seq_number: Default::default(),
        ack_number: None,
        window_len: 1024,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: from.0,
        dst_addr: to.0,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut bytes = vec![0; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut bytes), &checksums);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut bytes[ip.buffer_len()..]),
        &from.0.into(),
        &to.0.into(),
        &checksums,
    );
    bytes
}

/// A peer that starts connections and never finishes them neither fills the memory nor keeps the
/// others out, not even one whose handshake was in progress before.
#[test]
fn half_open_connections_are_limited() {
    const FLOOD: u16 = 1000;
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (near, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, near);
    let mut server = Polled::new(server_ep, far);
    let listener = server.listen(server_ep);
    let mut accept = Box::pin(listener.accept());
    assert!((&mut accept).now_or_never().is_none());

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    client.poll(0);
    server.poll(0);

    let flooder = Ipv4Address::new(100, 64, 0, 9);
    for port in 1..=FLOOD {
        let packet = syn((flooder, port), (Ipv4Address::new(100, 64, 0, 1), 80));
        client.dev.pipe.tx.send(packet.into()).unwrap();
        server.poll(0);
    }

    for _ in 0..4 {
        client.poll(0);
        server.poll(0);
    }
    let stream = accept.now_or_never().expect("it is connected").unwrap();
    assert_eq!(stream.remote_addr(), client_ep);

    // What is still half-open asks again.
    let repeated = server.sent(&client.dev.pipe, 1, 1);
    assert!((1..=128).contains(&repeated), "{repeated}");
}

/// Connections given up long ago don't count as waiting, even if the application accepts none in the
/// meantime: a new one isn't reset in their place.
#[test]
fn abandoned_connections_do_not_keep_a_new_one_out() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (near, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, near);
    let mut server = Polled::new(server_ep, far);
    let listener = server.listen(server_ep);

    let flooder = Ipv4Address::new(100, 64, 0, 9);
    for port in 1..=128 {
        let packet = syn((flooder, port), (Ipv4Address::new(100, 64, 0, 1), 80));
        client.dev.pipe.tx.send(packet.into()).unwrap();
        server.poll(0);
    }
    server.sent(&client.dev.pipe, 0, 120);
    assert_eq!(server.sent(&client.dev.pipe, 121, 300), 0, "all given up");

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    for _ in 0..4 {
        client.poll(301);
        server.poll(301);
    }
    connect
        .now_or_never()
        .expect("it is connected")
        .expect("it was reset");

    let mut accept = Box::pin(listener.accept());
    assert!((&mut accept).now_or_never().is_none());
    server.poll(301);
    let stream = accept.now_or_never().expect("it waits").unwrap();
    assert_eq!(stream.remote_addr(), client_ep);
}
