//! Sockets that have nothing to do aren't looked at, and are when they have.
//!
//! In builds with debug assertions, each poll also checks that no socket was left alone that has something to do.

use super::*;
use crate::iface::SocketHandle;
use crate::socket::{tcp, udp};
use crate::tests::TestingDevice;

const LOCAL: IpAddress = IpAddress::v4(192, 168, 1, 1);

/// One interface whose packets come back to it, so that both ends of a connection are in one set.
struct Net {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: TestingDevice,
    now: Instant,
}

impl Net {
    fn new() -> Self {
        let (iface, sockets, device) = setup(Medium::Ip);
        Net {
            iface,
            sockets,
            device,
            now: Instant::ZERO,
        }
    }

    /// Polls until nothing moves anymore, and gives how many packets were sent.
    fn run(&mut self) -> usize {
        let mut packets = 0;
        for _ in 0..1_000 {
            let result = self
                .iface
                .poll(self.now, &mut self.device, &mut self.sockets);
            packets += self.device.tx_queue.len();
            self.device.rx_queue.append(&mut self.device.tx_queue);
            if result == PollResult::None && self.device.rx_queue.is_empty() {
                return packets;
            }
        }
        panic!("the interface doesn't come to rest");
    }

    fn tcp(&mut self) -> SocketHandle {
        let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_ack_delay(None);
        self.sockets.add(socket)
    }

    /// Both ends of a new connection.
    fn connect(&mut self, client_port: u16) -> (SocketHandle, SocketHandle) {
        let (client, server) = (self.tcp(), self.tcp());
        let socket = self.sockets.get_mut::<tcp::Socket>(server);
        socket.listen(80).unwrap();
        let socket = self.sockets.get_mut::<tcp::Socket>(client);
        socket
            .connect(self.iface.context(), (LOCAL, 80), (LOCAL, client_port))
            .unwrap();
        self.run();
        for handle in [client, server] {
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            assert_eq!(state, tcp::State::Established);
        }
        (client, server)
    }
}

#[test]
fn idle_sockets_are_not_looked_at() {
    let mut net = Net::new();
    let pairs: Vec<_> = (0..300).map(|i| net.connect(10_000 + i)).collect();
    for port in 0..300 {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(20_000 + port).unwrap();
        net.sockets.add(socket);
    }
    net.run();

    let (client, server) = pairs[200];
    net.sockets.looked_at.set(0);
    for _ in 0..10 {
        let socket = net.sockets.get_mut::<tcp::Socket>(client);
        socket.send_slice(b"hello").unwrap();
        // The data and its ACK.
        assert_eq!(net.run(), 2);
        assert_eq!(net.iface.poll_at(net.now, &net.sockets), None);
        let socket = net.sockets.get_mut::<tcp::Socket>(server);
        let mut data = [0; 16];
        assert_eq!(socket.recv_slice(&mut data), Ok(5));
    }
    let looks = net.sockets.looked_at.get();
    assert!(looks <= 200, "{looks} looks at sockets for 10 segments");
}

#[test]
fn a_socket_left_alone_is_asked_at_its_time() {
    let mut net = Net::new();
    let (client, _) = net.connect(10_000);
    net.connect(10_001);
    let socket = net.sockets.get_mut::<tcp::Socket>(client);
    socket.set_keep_alive(Some(Duration::from_secs(10)));
    net.run();

    let at = net.iface.poll_at(net.now, &net.sockets).unwrap();
    assert_eq!(at, Instant::from_secs(10));
    net.now = at - Duration::from_millis(1);
    assert_eq!(net.run(), 0);
    net.now = at;
    // The keep-alive and its answer.
    assert_eq!(net.run(), 2);
    let next = net.iface.poll_at(net.now, &net.sockets);
    assert_eq!(next, Some(Instant::from_secs(20)));
}

#[test]
fn a_connection_ends_when_its_address_goes_though_it_was_idle() {
    let mut net = Net::new();
    let (client, server) = net.connect(10_000);
    net.iface.update_ip_addrs(|addrs| addrs.clear());
    net.run();
    for handle in [client, server] {
        let state = net.sockets.get::<tcp::Socket>(handle).state();
        assert_eq!(state, tcp::State::Closed);
    }
}

#[test]
fn a_removed_socket_leaves_nothing_behind_for_the_next_in_its_place() {
    let mut net = Net::new();
    let (client, server) = net.connect(10_000);
    let socket = net.sockets.get_mut::<tcp::Socket>(client);
    socket.set_keep_alive(Some(Duration::from_secs(10)));
    net.run();
    net.sockets.remove(client);
    net.sockets.remove(server);
    assert_eq!(net.iface.poll_at(net.now, &net.sockets), None);

    // The same ends again, in the other order.
    let new = net.tcp();
    assert_eq!(new, client);
    let (client, server) = net.connect(10_000);
    assert_ne!(client, new);
    let socket = net.sockets.get_mut::<tcp::Socket>(client);
    socket.send_slice(b"hello").unwrap();
    assert_eq!(net.run(), 2);
    assert_eq!(net.sockets.get::<tcp::Socket>(server).recv_queue(), 5);
}
