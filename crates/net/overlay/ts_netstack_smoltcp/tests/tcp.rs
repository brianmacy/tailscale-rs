//! Basic smoke tests for TCP sockets.

use core::{net::SocketAddr, time::Duration};

use futures_util::FutureExt;
use smoltcp::{phy::Medium, time::Instant};
use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev,
    netcore::{self, Channel, HasChannel, NetstackControl, Pipe, PipeDev},
    netsock::{CreateSocket, TcpListener},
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

    // Establish the connection, send a request, and drop the client to send a `FIN` from the client
    // to the listener, all before calling accept_blocking() on the listener...
    let client = client_ch
        .tcp_connect_blocking(client_ep, server_ep)
        .unwrap();
    client.send_blocking(b"request").unwrap();
    // TODO (dylan): This should be a shutdown() (or equivalent) to half-close the client socket
    //               rather than a full close with drop(), but we don't implement half-closes yet.
    //               After https://github.com/tailscale/tailscale-rs/issues/474 merges, update this
    //               test to half-close the client, send "response" from conn to client, and call
    //               client.recv_blocking() to confirm the response.
    drop(client);
    std::thread::sleep(Duration::from_millis(10));

    // ...so when we call accept_blocking(), the listener sees the socket in CLOSE_WAIT.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(listener.accept_blocking()));
    let conn = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("accept() never returned the half-closed connection")
        .unwrap();
    let mut buf = [0; 16];
    let n = conn.recv_blocking(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"request");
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
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (near, far) = Pipe::unbounded();
    let mut client = Polled::new(client_ep, near);
    let mut server = Polled::new(server_ep, far);

    let _listener = server.listen(server_ep);

    let channel = client.stack.command_channel();
    let mut connect = Box::pin(channel.tcp_connect(client_ep, server_ep));
    assert!((&mut connect).now_or_never().is_none());
    for _ in 0..4 {
        client.poll(0);
        server.poll(0);
    }
    let stream = connect.now_or_never().expect("it is connected").unwrap();

    // The server is polled no more.
    drop(stream);
    let far = &server.dev.pipe;
    assert!(client.sent(far, 1, 10) > 0, "its FIN, again and again");
    client.sent(far, 11, 120);
    assert_eq!(client.sent(far, 131, 600), 0);
    assert_eq!(client.stack.poll_delay(Instant::from_secs(731)), None);
}
