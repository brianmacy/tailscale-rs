//! Tests that a node can be pinged over the tailnet.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use tokio::time::timeout;
use ts_keys::NodeState;
use ts_netstack_smoltcp::{
    CreateSocket,
    netsock::RawSocket,
    smoltcp::{
        phy::ChecksumCapabilities,
        wire::{
            Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr,
            Ipv6Packet, Ipv6Repr,
        },
    },
};

use crate::{
    GetChannel, Runtime,
    test_node::{Relay, TestNode, free_port},
};

const DATA: &[u8] = b"ping";

fn ping_v4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let sums = ChecksumCapabilities::default();
    let echo = Icmpv4Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: DATA,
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
    let mut icmp = Icmpv4Packet::new_unchecked(packet.payload_mut());
    echo.emit(&mut icmp, &sums);
    out
}

fn ping_v6(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let sums = ChecksumCapabilities::default();
    let echo = Icmpv6Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: DATA,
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

/// Sends `ping` ten times a second, for ten seconds at most, and returns the first packet that comes
/// back.
async fn answer(sock: &RawSocket, ping: &[u8]) -> Option<Vec<u8>> {
    for _ in 0..100 {
        sock.send(ping).await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_bytes());
        if let Ok(answer) = answer.await {
            return Some(answer.unwrap().to_vec());
        }
    }
    None
}

/// The peer lets in nothing but SSH, as a rule for a server usually does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_one_open_port_can_be_pinged() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows_with_ports(&a, 22..=22);
    let (channel,) = a.runtime.ask(GetChannel).await.unwrap();

    let sock = channel.raw_open(true, IpProtocol::Icmp).await.unwrap();
    let answer_v4 = answer(&sock, &ping_v4(a.address(), b.address())).await;
    let answer_v4 = answer_v4.expect("an answer over IPv4");
    let packet = Ipv4Packet::new_checked(&answer_v4[..]).unwrap();
    assert_eq!(packet.src_addr(), b.address());
    let icmp = Icmpv4Packet::new_checked(packet.payload()).unwrap();
    let reply = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
    let expected = Icmpv4Repr::EchoReply {
        ident: 1,
        seq_no: 1,
        data: DATA,
    };
    assert_eq!(reply, expected);

    let sock = channel.raw_open(false, IpProtocol::Icmpv6).await.unwrap();
    let (src, dst) = (a.address_v6(), b.address_v6());
    let answer_v6 = answer(&sock, &ping_v6(src, dst)).await;
    let answer_v6 = answer_v6.expect("an answer over IPv6");
    let packet = Ipv6Packet::new_checked(&answer_v6[..]).unwrap();
    assert_eq!(packet.src_addr(), dst);
    let icmp = Icmpv6Packet::new_checked(packet.payload()).unwrap();
    let reply = Icmpv6Repr::parse(&dst, &src, &icmp, &ChecksumCapabilities::default()).unwrap();
    let expected = Icmpv6Repr::EchoReply {
        ident: 1,
        seq_no: 1,
        data: DATA,
    };
    assert_eq!(reply, expected);

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
