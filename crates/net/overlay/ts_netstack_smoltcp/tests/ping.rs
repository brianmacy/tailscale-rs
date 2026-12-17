//! The netstack answers pings to its own addresses.

use core::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use netcore::{Netstack, Pipe, PipeDev};
use smoltcp::{
    phy::{ChecksumCapabilities, Medium},
    time::Instant,
    wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr,
        Ipv6Packet, Ipv6Repr,
    },
};
use ts_netstack_smoltcp::netcore;

const MTU: usize = 1280;
const ME_V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const THEM_V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const ME_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
const THEM_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);
const IDENT: u16 = 0x1234;
const SEQ_NO: u16 = 7;

/// What the netstack sends when `packets` arrive.
fn answers(packets: &[Vec<u8>]) -> Vec<Bytes> {
    let config = netcore::Config {
        mtu: MTU,
        ..Default::default()
    };
    let mut stack = Netstack::new(config, Instant::ZERO);
    assert!(stack.direct_set_ips([ME_V4.into(), ME_V6.into()]));
    let (pipe, net) = Pipe::unbounded();
    let mut dev = PipeDev {
        pipe,
        medium: Medium::Ip,
        mtu: MTU,
    };
    for packet in packets {
        net.tx.send(packet.clone().into()).unwrap();
        stack.poll_device_io(Instant::ZERO, &mut dev);
    }
    net.rx.try_iter().collect()
}

fn ping_v4(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8]) -> Vec<u8> {
    let sums = ChecksumCapabilities::default();
    let echo = Icmpv4Repr::EchoRequest {
        ident: IDENT,
        seq_no: SEQ_NO,
        data,
    };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Icmp,
        payload_len: echo.buffer_len(),
        hop_limit: 64,
    };
    let mut out = vec![0; ip.buffer_len() + echo.buffer_len()];
    let mut packet = Ipv4Packet::new_unchecked(&mut out);
    ip.emit(&mut packet, &sums);
    echo.emit(
        &mut Icmpv4Packet::new_unchecked(packet.payload_mut()),
        &sums,
    );
    out
}

fn ping_v6(src: Ipv6Addr, dst: Ipv6Addr, data: &[u8]) -> Vec<u8> {
    let sums = ChecksumCapabilities::default();
    let echo = Icmpv6Repr::EchoRequest {
        ident: IDENT,
        seq_no: SEQ_NO,
        data,
    };
    let ip = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Icmpv6,
        payload_len: echo.buffer_len(),
        hop_limit: 64,
    };
    let mut out = vec![0; ip.buffer_len() + echo.buffer_len()];
    let mut packet = Ipv6Packet::new_unchecked(&mut out);
    ip.emit(&mut packet);
    let mut icmp = Icmpv6Packet::new_unchecked(packet.payload_mut());
    echo.emit(&src, &dst, &mut icmp, &sums);
    out
}

/// The sizes of a plain `ping`, of one that fills the MTU, and of one without data.
fn data(header: usize) -> [Vec<u8>; 3] {
    [56, MTU - header - 8, 0].map(|len| (0..len).map(|at| at as u8).collect())
}

#[test]
fn a_ping_is_answered_over_ipv4() {
    for data in data(20) {
        let answers = answers(&[ping_v4(THEM_V4, ME_V4, &data)]);
        let [answer] = &answers[..] else {
            panic!("{} answers to {} bytes", answers.len(), data.len());
        };
        let sums = ChecksumCapabilities::default();
        let packet = Ipv4Packet::new_checked(&answer[..]).unwrap();
        // Checks the checksums too.
        let ip = Ipv4Repr::parse(&packet, &sums).unwrap();
        assert_eq!((ip.src_addr, ip.dst_addr), (ME_V4, THEM_V4));
        let icmp = Icmpv4Packet::new_checked(packet.payload()).unwrap();
        let expected = Icmpv4Repr::EchoReply {
            ident: IDENT,
            seq_no: SEQ_NO,
            data: &data,
        };
        assert_eq!(Icmpv4Repr::parse(&icmp, &sums).unwrap(), expected);
    }
}

#[test]
fn a_ping_is_answered_over_ipv6() {
    for data in data(40) {
        let answers = answers(&[ping_v6(THEM_V6, ME_V6, &data)]);
        let [answer] = &answers[..] else {
            panic!("{} answers to {} bytes", answers.len(), data.len());
        };
        let sums = ChecksumCapabilities::default();
        let packet = Ipv6Packet::new_checked(&answer[..]).unwrap();
        let ip = Ipv6Repr::parse(&packet).unwrap();
        assert_eq!((ip.src_addr, ip.dst_addr), (ME_V6, THEM_V6));
        let icmp = Icmpv6Packet::new_checked(packet.payload()).unwrap();
        let expected = Icmpv6Repr::EchoReply {
            ident: IDENT,
            seq_no: SEQ_NO,
            data: &data,
        };
        // Checks the checksum too.
        let reply = Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &icmp, &sums).unwrap();
        assert_eq!(reply, expected);
    }
}

/// None of these may stop the netstack either, so a good ping follows each.
#[test]
fn a_ping_that_cannot_be_answered_is_ignored() {
    let mut wrong_sum = ping_v4(THEM_V4, ME_V4, b"ping");
    *wrong_sum.last_mut().unwrap() ^= 1;
    let bad = [
        ping_v4(Ipv4Addr::UNSPECIFIED, ME_V4, b"ping"),
        ping_v4(Ipv4Addr::BROADCAST, ME_V4, b"ping"),
        ping_v4(Ipv4Addr::new(224, 0, 0, 1), ME_V4, b"ping"),
        ping_v6(Ipv6Addr::UNSPECIFIED, ME_V6, b"ping"),
        ping_v6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), ME_V6, b"ping"),
        // For someone else.
        ping_v4(THEM_V4, Ipv4Addr::new(100, 64, 0, 9), b"ping"),
        ping_v6(
            THEM_V6,
            Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 9),
            b"ping",
        ),
        // Cut off.
        ping_v4(THEM_V4, ME_V4, b"ping")[..24].to_vec(),
        wrong_sum,
    ];

    let good = ping_v4(THEM_V4, ME_V4, b"good");
    for packet in bad {
        assert_eq!(
            answers(&[packet.clone(), good.clone()]).len(),
            1,
            "{packet:x?}"
        );
    }
}
