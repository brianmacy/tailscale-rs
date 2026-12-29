//! While packets keep coming, applications and other tasks get their turn.
#![cfg(feature = "tokio")]

use core::{
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use std::sync::Arc;

use smoltcp::{
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium},
    time::Instant,
    wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
};
use ts_netstack_smoltcp::{
    Netstack,
    netcore::{AsyncWakeDevice, Channel, HasChannel, NetstackControl},
    netsock::CreateSocket,
};

/// Far more packets than can come during the commands of a test, unless the stack takes them all first.
const FLOOD: usize = 1_000_000;

fn near() -> SocketAddr {
    "100.64.0.1:1000".parse().unwrap()
}

/// A datagram for [`near`].
fn datagram() -> Vec<u8> {
    const PAYLOAD: usize = 100;
    let udp = UdpRepr {
        src_port: 2000,
        dst_port: near().port(),
    };
    let ip = Ipv4Repr {
        src_addr: "100.64.0.2".parse().unwrap(),
        dst_addr: "100.64.0.1".parse().unwrap(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + PAYLOAD,
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut packet = vec![0; ip.buffer_len() + ip.payload_len];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        PAYLOAD,
        |payload| payload.fill(7),
        &checksums,
    );
    packet
}

/// A device on which a packet is always there, until it has run dry.
struct Flood {
    packet: Arc<[u8]>,
    left: Arc<AtomicUsize>,
}

impl Flood {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let left = Arc::new(AtomicUsize::new(FLOOD));
        let flood = Flood {
            packet: datagram().into(),
            left: left.clone(),
        };
        (flood, left)
    }
}

struct Received(Arc<[u8]>);

impl smoltcp::phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Sent;

impl smoltcp::phy::TxToken for Sent {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        f(&mut vec![0; len])
    }
}

impl Device for Flood {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sent;

    fn receive(&mut self, _: Instant) -> Option<(Received, Sent)> {
        let left = self.left.load(Ordering::Relaxed).checked_sub(1)?;
        self.left.store(left, Ordering::Relaxed);
        Some((Received(self.packet.clone()), Sent))
    }

    fn transmit(&mut self, _: Instant) -> Option<Sent> {
        Some(Sent)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = 1280;
        capabilities.medium = Medium::Ip;
        capabilities
    }
}

impl AsyncWakeDevice for Flood {
    fn poll_rx(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        match self.left.load(Ordering::Relaxed) {
            0 => Poll::Pending,
            _ => Poll::Ready(()),
        }
    }

    fn poll_tx(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
}

/// Uses the stack while the flood goes on: its commands are answered, and a socket gets what is for it.
async fn use_stack(channel: Channel, left: &AtomicUsize) {
    let commands = async {
        for _ in 0..3 {
            channel.set_ips([near().ip()]).await.unwrap();
            let socket = channel.udp_bind(near()).await.unwrap();
            socket.recv_from_bytes().await.unwrap();
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(20), commands);
    done.await.expect("the commands are answered");
    assert_ne!(left.load(Ordering::Relaxed), 0, "the flood was over first");
    // So that the stack rests after the test.
    left.store(0, Ordering::Relaxed);
}

/// Also on a runtime with one thread, where the application runs only if the stack lets it.
#[tokio::test]
async fn commands_are_answered_during_a_flood() {
    let (flood, left) = Flood::new();
    let stack = Netstack::new(flood, Default::default());
    let channel = stack.command_channel();
    let _stack = stack.spawn_tokio();
    use_stack(channel, &left).await;
}

#[tokio::test]
async fn a_blocking_stack_answers_commands_during_a_flood() {
    let (flood, left) = Flood::new();
    let stack = Netstack::new(flood, Default::default());
    let channel = stack.command_channel();
    let _stack = stack.spawn_threaded(Duration::from_millis(100));
    use_stack(channel, &left).await;
}
