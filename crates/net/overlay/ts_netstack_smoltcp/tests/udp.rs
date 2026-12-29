//! Basic smoke tests for udp sockets.

use core::{net::SocketAddr, ops::Range, time::Duration};

use bytes::Bytes;
use futures_util::FutureExt;
use netcore::{Error, HasChannel, Netstack, Pipe, PipeDev, Response, udp};
use smoltcp::{phy::Medium, time::Instant, wire};
use ts_netstack_smoltcp::{
    netcore,
    netsock::{CreateSocket, UdpSocket},
};

// Rough schematic:
//
//          UDP SOCKET
//             | ^^^
// Cmd chan -> | |||.. <- Response channels (many, one per command)
//             v |||
//         ----------- smoltcp land: inside the box, things look like smoltcp expects.
//         |  STACK  | our Netstack is running in a thread in here just driving smoltcp forward.
//         |    v    |
//         |  PIPE ("net" end, driven by STACK; wrapped by PipeDev)
//         | tx |^ rx|
//         -----------
//              || <- up/down channel       |< smoltcp sees everything below it as "the network",
//              ||                          |< i.e. the thing that actually transports the packets
//           rx v| tx                       |< it emits to their addressee, with whatever meaning
//             PIPE ("phy" end,             |< that happens to have in your scenario (could be
//                   driven directly        |< switched ethernet, routing/forwarding through the
//                   by this test)          |< Internet, whatever -- it doesn't care). in this test
//                                          |< we're inspecting the packets and looping back the one
//                                          |< we know is addressed to the socket

#[test]
fn udp_by_steps() -> ts_cli_util::Result<()> {
    init_trace_panic();

    let mut stack = Netstack::new(
        netcore::Config {
            loopback: true,
            ..Default::default()
        },
        Instant::ZERO,
    );

    let channel = stack.command_channel();

    let jh = std::thread::spawn(move || {
        let _guard = tracing::info_span!("command thread").entered();

        let ep = SocketAddr::from(([127, 0, 0, 1], 1000));

        let Response::Udp(udp::Response::Bound { handle, local }) =
            channel.request_blocking(None, udp::Command::Bind { endpoint: ep })?
        else {
            unreachable!();
        };

        tracing::debug!(%handle, %local, "socket bound");
        assert_eq!(local, ep);

        channel.request_blocking(
            Some(handle),
            udp::Command::Send {
                endpoint: ep,
                buf: Bytes::copy_from_slice(b"hello"),
            },
        )?;

        let Response::Udp(udp::Response::RecvFrom {
            buf,
            remote,
            truncated,
        }) = channel.request_blocking(Some(handle), udp::Command::Recv { max_len: None })?
        else {
            unreachable!();
        };

        assert!(truncated.is_none());

        tracing::debug!(who = %remote, buf = %core::str::from_utf8(&buf)?, "packet received");

        // Default configuration has no routes, but that shouldn't impede this packet from going
        // out, since we're single-interface L3 (functionally point-to-point): we can't actually
        // make a forwarding decision, everything must just go out through the one pipe
        channel.request_blocking(
            Some(handle),
            udp::Command::Send {
                endpoint: SocketAddr::from(([1, 2, 3, 4], 53)),
                buf: Bytes::copy_from_slice(b"hello"),
            },
        )?;

        Ok(()) as ts_cli_util::Result<()>
    });

    let _guard = tracing::info_span!("netstack driver").entered();

    wait_and_process_cmd(&mut stack)?; // bind
    wait_and_process_cmd(&mut stack)?; // send

    let (net, phy) = Pipe::unbounded();
    let mut net = PipeDev {
        pipe: net,
        medium: Medium::Ip,
        mtu: 1536,
    };

    stack.poll_device_io(Instant::ZERO, &mut net); // send goes out

    let pkt = phy.rx.try_recv()?; // the sent packet
    let repr = parse_ip_repr(&pkt).unwrap();
    tracing::debug!(?repr, ?pkt, "outgoing packet");

    phy.tx.try_send(pkt)?; // loop back the send
    tracing::debug!("looped back packet");
    stack.poll_device_io(Instant::ZERO, &mut net);

    wait_and_process_cmd(&mut stack)?; // recv
    stack.poll_device_io(Instant::ZERO, &mut net);

    wait_and_process_cmd(&mut stack)?; // send to 1.2.3.4:53
    stack.poll_device_io(Instant::ZERO, &mut net);

    let pkt = phy.rx.try_recv()?; // the sent packet
    let repr = parse_ip_repr(&pkt).unwrap();
    tracing::debug!(?repr, ?pkt, "outgoing packet");

    jh.join().unwrap()?;

    Ok(())
}

#[test]
fn cancel_safety() -> ts_cli_util::Result<()> {
    init_trace_panic();

    let mut stack = Netstack::new(
        netcore::Config {
            loopback: true,
            ..Default::default()
        },
        Instant::ZERO,
    );

    let channel = stack.command_channel();
    let handle = std::thread::spawn(move || {
        let ep = SocketAddr::from(([127, 0, 0, 1], 1000));

        let Response::Udp(udp::Response::Bound { handle, .. }) = channel
            .request_blocking(None, udp::Command::Bind { endpoint: ep })
            .unwrap()
        else {
            unreachable!();
        };

        handle
    });

    wait_and_process_cmd(&mut stack)?; // bind
    let sock = handle.join().unwrap();

    // poll a request once to get it into the command channel
    {
        use core::task::{Context, Waker};

        let fut = core::pin::pin![stack.request(Some(sock), udp::Command::Recv { max_len: None })];

        let mut ctx = Context::from_waker(Waker::noop());
        assert!(fut.poll(&mut ctx).is_pending());

        // then drop it here. since we only send one packet below, if this request eats it, the
        // below request will never complete
    }

    let (net, phy) = Pipe::unbounded();
    let mut net = PipeDev {
        pipe: net,
        medium: Medium::Ip,
        mtu: 1536,
    };

    // ipv4 from 127.0.0.1:1001 to 127.0.0.1:1000 with udp payload "hi"
    phy.tx.try_send(Bytes::copy_from_slice(&[
        0x45, 0x00, 0x00, 0x1e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x2a, 0x99, 0x7f, 0x00, 0x00,
        0x01, 0x7f, 0x00, 0x00, 0x01, 0x03, 0xe9, 0x03, 0xe8, 0x00, 0x0a, 0x00, 0x00, 0x68, 0x69,
    ]))?;
    stack.poll_device_io(Instant::ZERO, &mut net);

    wait_and_process_cmd(&mut stack)?;

    let channel = stack.command_channel();
    let handle = std::thread::spawn(move || {
        let Response::Udp(resp) = channel
            .request_blocking(Some(sock), udp::Command::Recv { max_len: None })
            .unwrap()
        else {
            unreachable!();
        };

        resp
    });

    wait_and_process_cmd(&mut stack)?;
    let udp::Response::RecvFrom { remote, buf, .. } = handle.join().unwrap() else {
        unreachable!()
    };

    assert_eq!(remote, SocketAddr::from(([127, 0, 0, 1], 1001)));
    assert_eq!(buf.as_ref(), b"hi");

    Ok(())
}

fn init_trace_panic() {
    static ONCE: std::sync::Once = std::sync::Once::new();

    ONCE.call_once(|| {
        ts_cli_util::init_tracing();
        std::panic::set_hook(Box::new(tracing_panic::panic_hook));
    });
}

fn wait_and_process_cmd(stack: &mut Netstack) -> ts_cli_util::Result<()> {
    let cmd = stack.wait_for_cmd_blocking(None)?;
    stack.process_one_cmd(cmd);

    Ok(())
}

fn parse_ip_repr(overlay_ip_pkt: &[u8]) -> Option<wire::IpRepr> {
    if overlay_ip_pkt.is_empty() {
        tracing::warn!("empty ip packet");
        return None;
    }

    let version = *overlay_ip_pkt.first().unwrap();
    let version = version >> 4; // high 4 bits are the version field

    let repr: wire::IpRepr = match version {
        4 => {
            let pkt = wire::Ipv4Packet::new_checked(overlay_ip_pkt);
            let pkt = match pkt {
                Ok(pkt) => pkt,
                Err(e) => {
                    tracing::error!(err = %e, "invalid ipv4 packet");
                    return None;
                }
            };

            let repr = wire::Ipv4Repr::parse(&pkt, &Default::default()).ok()?;
            repr.into()
        }
        6 => {
            let pkt = wire::Ipv6Packet::new_checked(overlay_ip_pkt);
            let pkt = match pkt {
                Ok(pkt) => pkt,
                Err(e) => {
                    tracing::error!(err = %e, "invalid ipv6 packet");
                    return None;
                }
            };

            let repr = wire::Ipv6Repr::parse(&pkt).ok()?;
            repr.into()
        }
        _ => {
            tracing::error!(
                version,
                packet_len = overlay_ip_pkt.len(),
                "unknown ip version"
            );
            return None;
        }
    };

    Some(repr)
}

/// A caller that gives up on binding or receiving, as `select!` does, leaves no socket behind and loses no packet. The
/// next one gets all of it, even if its buffer is larger.
#[test]
fn giving_up_loses_nothing() {
    let config = netcore::Config {
        loopback: true,
        ..Default::default()
    };
    let mut stack = Netstack::new(config, Instant::ZERO);
    let channel = stack.command_channel();
    let ep = SocketAddr::from(([127, 0, 0, 1], 1000));

    let mut bind = Box::pin(channel.udp_bind(ep));
    assert!((&mut bind).now_or_never().is_none());
    stack.process_cmds();
    assert_eq!(stack.socket_count(), 1);
    drop(bind);
    stack.process_cmds();
    assert_eq!(stack.socket_count(), 0);

    let mut bind = Box::pin(channel.udp_bind(ep));
    assert!((&mut bind).now_or_never().is_none());
    stack.process_cmds();
    let socket = bind.now_or_never().expect("it answers").unwrap();
    let packets = [&b"first packet"[..], b"second"];
    let (net, phy) = Pipe::unbounded();
    let mut dev = PipeDev {
        pipe: net,
        medium: Medium::Ip,
        mtu: 1500,
    };
    for packet in packets {
        let mut send = Box::pin(socket.send_to(ep, packet));
        assert!((&mut send).now_or_never().is_none());
        stack.process_cmds();
        stack.poll_device_io(Instant::ZERO, &mut dev);
        phy.tx.send(phy.rx.recv().unwrap()).unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);
    }

    let mut buf = [0; 5];
    let mut recv = Box::pin(socket.recv_from(&mut buf));
    assert!((&mut recv).now_or_never().is_none());
    stack.process_cmds();
    drop(recv);

    for packet in packets {
        let mut buf = [0; 100];
        let mut recv = Box::pin(socket.recv_from(&mut buf));
        assert!((&mut recv).now_or_never().is_none());
        stack.process_cmds();
        let (from, len) = recv.now_or_never().expect("there is one").unwrap();
        assert_eq!((from, &buf[..len]), (ep, packet));
    }
}

const AT: ([u8; 4], u16) = ([127, 0, 0, 1], 1000);

/// A stack with a UDP socket at [`AT`], and the other end of its device.
fn with_socket(config: netcore::Config) -> (Netstack, UdpSocket, PipeDev, Pipe) {
    let config = netcore::Config {
        loopback: true,
        ..config
    };
    let mut stack = Netstack::new(config, Instant::ZERO);
    let channel = stack.command_channel();
    let mut bind = Box::pin(channel.udp_bind(AT.into()));
    assert!((&mut bind).now_or_never().is_none());
    stack.process_cmds();
    let socket = bind.now_or_never().expect("it answers").unwrap();
    let (net, phy) = Pipe::unbounded();
    let dev = PipeDev {
        pipe: net,
        medium: Medium::Ip,
        mtu: 1500,
    };
    (stack, socket, dev, phy)
}

/// A socket with it has room for three full datagrams.
fn little_room() -> netcore::Config {
    netcore::Config {
        udp_buffer_size: 4096,
        udp_message_count: 32,
        ..Default::default()
    }
}

/// The contents of the datagrams that the stack sent.
fn sent(phy: &Pipe) -> Vec<Bytes> {
    phy.rx.try_iter().map(|packet| packet.slice(28..)).collect()
}

/// Many datagrams are sent with one request, in order, even if the socket has room for few of them: the rest waits.
#[test]
fn many_are_sent_with_one_request() {
    let (mut stack, socket, mut dev, phy) = with_socket(little_room());
    let contents: Bytes = (0..40_500u32).map(|n| n as u8 ^ (n >> 8) as u8).collect();

    let mut send = Box::pin(socket.send_many(AT.into(), contents.clone(), 1000));
    assert!((&mut send).now_or_never().is_none());
    wait_and_process_cmd(&mut stack).unwrap();
    assert!((&mut send).now_or_never().is_none(), "it has no room yet");
    stack.poll_device_io(Instant::ZERO, &mut dev);
    send.now_or_never().expect("all are sent").unwrap();

    let none = stack.wait_for_cmd_blocking(Some(Duration::ZERO));
    assert!(none.is_err(), "there was a second request");
    let expected: Vec<_> = contents.chunks(1000).map(Bytes::copy_from_slice).collect();
    assert_eq!(sent(&phy), expected);
}

/// What others send on the same socket doesn't wait until all of a large batch has been sent.
#[test]
fn many_leave_room_for_others() {
    let (mut stack, socket, mut dev, phy) = with_socket(little_room());
    let mut many = Box::pin(socket.send_many(AT.into(), vec![1; 100_000].into(), 1000));
    assert!((&mut many).now_or_never().is_none());
    stack.process_cmds();
    let mut one = Box::pin(socket.send_to(AT.into(), &[2; 1000]));
    assert!((&mut one).now_or_never().is_none());
    stack.process_cmds();

    stack.poll_device_io(Instant::ZERO, &mut dev);
    many.now_or_never().expect("all are sent").unwrap();
    one.now_or_never().expect("it is sent").unwrap();
    let sent = sent(&phy);
    assert_eq!(sent.len(), 101);
    let place = sent.iter().position(|it| it[0] == 2).unwrap();
    assert!(place < 10, "it was sent after {place} others");
}

/// What can't be sent is refused, before any of it is.
#[test]
fn many_that_cannot_be_sent_are_refused() {
    let (mut stack, socket, mut dev, phy) = with_socket(Default::default());
    let v6: SocketAddr = "[::1]:1000".parse().unwrap();
    let nowhere: SocketAddr = "0.0.0.0:1000".parse().unwrap();
    for (to, len, segment, expected) in [
        (AT.into(), 100, 0, Err(Error::zero_buffer())),
        (AT.into(), 9000, 5000, Err(Error::big_packet())),
        (v6, 100, 10, Err(Error::wrong_ip_version())),
        (nowhere, 100, 10, Err(Error::unaddressable())),
        (AT.into(), 0, 10, Ok(())),
        // The segment is only a limit.
        (AT.into(), 100, 5000, Ok(())),
    ] {
        let mut send = Box::pin(socket.send_many(to, vec![0; len].into(), segment));
        let result = (&mut send).now_or_never().unwrap_or_else(|| {
            stack.process_cmds();
            send.now_or_never().expect("it is answered")
        });
        assert_eq!(result, expected, "{len} bytes by {segment} to {to}");
    }
    stack.poll_device_io(Instant::ZERO, &mut dev);
    assert_eq!(sent(&phy), [vec![0; 100]]);
}

/// A datagram that the stack would drop on its way out is refused, however much room the socket has. The longest one
/// that it can send leaves, in fragments with IPv4.
#[test]
fn what_is_too_long_to_be_sent_is_refused() {
    for (at, most) in [
        // The buffer for fragments holds 1,500 bytes.
        (SocketAddr::from(AT), 1500 - 28),
        ("[::1]:1000".parse().unwrap(), 1280 - 48),
    ] {
        let config = netcore::Config {
            loopback: true,
            ..Default::default()
        };
        let mut stack = Netstack::new(config, Instant::ZERO);
        let channel = stack.command_channel();
        let mut bind = Box::pin(channel.udp_bind(at));
        assert!((&mut bind).now_or_never().is_none());
        stack.process_cmds();
        let socket = bind.now_or_never().expect("it answers").unwrap();
        let mut dev = smoltcp::phy::Loopback::new(Medium::Ip);

        for (len, expected) in [
            (most + 1, Err(Error::big_packet())),
            (100_000, Err(Error::big_packet())),
            (most, Ok(())),
        ] {
            let data = vec![7; len];
            let mut send = Box::pin(socket.send_to(at, &data));
            assert!((&mut send).now_or_never().is_none());
            stack.process_cmds();
            let result = send.now_or_never().expect("it is answered");
            assert_eq!(result, expected, "{len} bytes to {at}");
        }
        for _ in 0..3 {
            stack.poll_device_io(Instant::ZERO, &mut dev);
        }
        let mut recv = Box::pin(socket.recv_from_bytes());
        assert!((&mut recv).now_or_never().is_none());
        stack.process_cmds();
        let (_, received) = recv.now_or_never().expect("it arrived").unwrap();
        assert_eq!(received, vec![7; most]);
    }
}

/// All that have arrived are received with one request, up to a limit, and none is lost if the caller gives up.
#[test]
fn many_are_received_with_one_request() {
    let (mut stack, socket, mut dev, phy) = with_socket(netcore::Config {
        udp_buffer_size: 1 << 16,
        ..Default::default()
    });
    let arrive = |stack: &mut Netstack, dev: &mut PipeDev, numbers: Range<u8>| {
        for n in numbers {
            let contents = vec![n; 100 * usize::from(n)];
            let mut send = Box::pin(socket.send_to(AT.into(), &contents));
            assert!((&mut send).now_or_never().is_none());
            stack.process_cmds();
        }
        stack.poll_device_io(Instant::ZERO, dev);
        for packet in phy.rx.try_iter().collect::<Vec<_>>() {
            phy.tx.send(packet).unwrap();
        }
        stack.poll_device_io(Instant::ZERO, dev);
    };
    let receive = |stack: &mut Netstack, most| {
        let mut recv = Box::pin(socket.recv_many(most));
        assert!((&mut recv).now_or_never().is_none());
        stack.process_cmds();
        recv.now_or_never().expect("there are some").unwrap()
    };
    let expected = |numbers: Range<u8>| -> Vec<(SocketAddr, Bytes)> {
        let datagram = |n| (AT.into(), vec![n; 100 * usize::from(n)].into());
        numbers.map(datagram).collect()
    };

    // It waits for the first.
    let mut recv = Box::pin(socket.recv_many(10));
    assert!((&mut recv).now_or_never().is_none());
    stack.process_cmds();
    assert!((&mut recv).now_or_never().is_none());
    arrive(&mut stack, &mut dev, 0..3);
    let received = recv.now_or_never().expect("there are some").unwrap();
    assert_eq!(received, expected(0..3));

    arrive(&mut stack, &mut dev, 0..9);
    assert_eq!(receive(&mut stack, 4), expected(0..4));
    assert_eq!(receive(&mut stack, 100), expected(4..9));

    // Given up, twice, with others after them.
    arrive(&mut stack, &mut dev, 0..6);
    for most in [6, 3] {
        let mut recv = Box::pin(socket.recv_many(most));
        assert!((&mut recv).now_or_never().is_none());
        stack.process_cmds();
        drop(recv);
    }
    arrive(&mut stack, &mut dev, 6..8);
    let mut one = Box::pin(socket.recv_from_bytes());
    assert!((&mut one).now_or_never().is_none());
    stack.process_cmds();
    let one = one.now_or_never().expect("there is one").unwrap();
    assert_eq!([one], *expected(0..1));
    assert_eq!(receive(&mut stack, 2), expected(1..3));
    assert_eq!(receive(&mut stack, 100), expected(3..6));
    assert_eq!(receive(&mut stack, 100), expected(6..8));

    let none = socket.recv_many(0).now_or_never().expect("it is refused");
    assert_eq!(none, Err(Error::zero_buffer()));
}

/// Several who receive and give up, in any order, lose none of what they got.
#[test]
fn many_who_give_up_lose_nothing() {
    let (mut stack, socket, mut dev, phy) = with_socket(Default::default());
    let arrive = |stack: &mut Netstack, dev: &mut PipeDev, numbers: Range<u8>| {
        for n in numbers {
            let mut send = Box::pin(socket.send_to(AT.into(), core::slice::from_ref(&n)));
            assert!((&mut send).now_or_never().is_none());
            stack.process_cmds();
            stack.poll_device_io(Instant::ZERO, dev);
            phy.tx.send(phy.rx.recv().unwrap()).unwrap();
            stack.poll_device_io(Instant::ZERO, dev);
        }
    };
    // Is answered, but doesn't look at the answer yet.
    let answered = |stack: &mut Netstack, most| {
        let mut recv = Box::pin(socket.recv_many(most));
        assert!((&mut recv).now_or_never().is_none());
        stack.process_cmds();
        recv
    };

    arrive(&mut stack, &mut dev, 0..3);
    let first = answered(&mut stack, 3);
    arrive(&mut stack, &mut dev, 3..4);
    let second = answered(&mut stack, 3);
    drop((first, second));

    let zero = answered(&mut stack, 1);
    let one = answered(&mut stack, 1);
    let two = answered(&mut stack, 1);
    drop(zero);
    let around = answered(&mut stack, 2);
    drop(around);
    stack.process_cmds();
    drop((one, two));

    let mut received = Vec::new();
    while received.len() < 4 {
        let recv = answered(&mut stack, 4);
        let packets = recv.now_or_never().expect("one was lost").unwrap();
        received.extend(packets.iter().map(|(_, buf)| buf[0]));
    }
    assert_eq!(received, [0, 1, 2, 3]);
}

/// Datagrams that arrive together wait for a reader that isn't the fastest. Those that find no room are counted, also
/// after their socket is gone.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_burst_of_datagrams_waits_for_its_reader() {
    use netcore::NetstackControl;

    let near = SocketAddr::from(([127, 0, 0, 1], 1000));
    let config = netcore::Config {
        loopback: true,
        ..Default::default()
    };
    let (stack, mut pipe) = ts_netstack_smoltcp::piped(config);
    let channel = stack.command_channel();
    let _stack = stack.spawn_tokio();
    // What the stack sends comes back to it, and nothing is lost on the way.
    tokio::spawn(async move {
        while let Some(packet) = pipe.rx.recv_async().await {
            pipe.tx.send_packet_async(packet).await;
        }
    });
    let socket = channel.udp_bind(near).await.unwrap();
    let sender = channel
        .udp_bind(([127, 0, 0, 1], 2000).into())
        .await
        .unwrap();

    let burst = async |count: u32| {
        for number in 0..count {
            let mut payload = [0; 1200];
            payload[..4].copy_from_slice(&number.to_be_bytes());
            sender.send_to(near, &payload).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let receive = async || {
        let mut numbers = vec![];
        while let Ok(received) =
            tokio::time::timeout(Duration::from_millis(200), socket.recv_from_bytes()).await
        {
            let (_, payload) = received.unwrap();
            numbers.push(u32::from_be_bytes(payload[..4].try_into().unwrap()));
        }
        numbers
    };

    burst(150).await;
    assert_eq!(receive().await, (0..150).collect::<Vec<_>>());
    assert_eq!(channel.dropped_datagrams().await.unwrap(), 0);

    burst(1000).await;
    let received = receive().await.len();
    assert!(received < 1000, "there is a limit");
    let missing = 1000 - received as u64;
    assert_eq!(channel.dropped_datagrams().await.unwrap(), missing);
    drop(socket);
    assert_eq!(channel.dropped_datagrams().await.unwrap(), missing);
}
