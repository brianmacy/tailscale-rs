//! The pipe of [`ts_netstack_smoltcp::piped`] holds a bounded number of packets each way, also while nobody reads
//! what the stack sends.
#![cfg(feature = "tokio")]

use core::{net::Ipv4Addr, time::Duration};

use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr};
use ts_netstack_smoltcp::{PIPE_LIMIT, PIPE_OUT_LIMIT, netcore::NetstackControl, piped};

const ME: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const THEM: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

fn ping(seq_no: u16) -> Vec<u8> {
    let sums = smoltcp::phy::ChecksumCapabilities::default();
    let echo = Icmpv4Repr::EchoRequest {
        ident: 1,
        seq_no,
        data: &[0; 64],
    };
    let ip = Ipv4Repr {
        src_addr: THEM,
        dst_addr: ME,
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

/// A flood of pings, while whoever reads from the pipe waits for room elsewhere and reads nothing: the answers
/// that wait stay within [`PIPE_OUT_LIMIT`], what the stack can't take yet waits for the sender, which drops it, and
/// the stack answers again once the reader goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_wait_within_the_limit_while_nobody_reads() {
    let config = ts_netstack_smoltcp::netcore::Config {
        mtu: 1280,
        ..Default::default()
    };
    let (stack, mut far) = piped(config);
    let channel = ts_netstack_smoltcp::netcore::HasChannel::command_channel(&stack);
    let _stack = stack.spawn_tokio();
    channel.set_ips([ME.into()]).await.expect("addresses set");

    let mut dropped = 0;
    for seq_no in 0..(8 * PIPE_LIMIT) as u16 {
        let packet = ping(seq_no);
        if !far.tx.try_send(&packet) {
            // As the dataplane does with what is for the netstack: a moment's room, else it is dropped.
            tokio::task::yield_now().await;
            if !far.tx.try_send(&packet) {
                dropped += 1;
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let answers = far.rx.len();
    assert!(answers <= PIPE_OUT_LIMIT, "{answers} answers waited");
    assert!(answers > 0);
    assert!(dropped > 0, "the stack took every ping");

    // Read again: it answers again.
    while far.rx.recv_ready().is_some() {}
    tokio::time::sleep(Duration::from_millis(200)).await;
    while far.rx.recv_ready().is_some() {}
    assert!(far.tx.try_send(&ping(1)));
    let answer = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(packet) = far.rx.recv_async().await {
                break packet;
            }
        }
    })
    .await
    .expect("an answer once there is room");
    assert!(!answer.is_empty());
}
