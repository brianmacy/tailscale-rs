//! Tests that a node's packets go to its packet tunnel, and that a new tunnel ends the one before.

use std::{net::SocketAddr, time::Duration};

use tokio::time::timeout;
use ts_dataplane::async_tokio::{Rx, ToOverlay};
use ts_keys::NodeState;
use ts_netstack_smoltcp::netsock::UdpSocket;

use crate::{
    NewPacketTunnel, NewPacketTunnelQueues, Runtime,
    test_node::{Relay, TestNode, free_port},
};

const DATA: &[u8] = b"hello tunnel";

/// Sends to `to` until a packet arrives in `tunnel`, as the peers first have to find each other.
async fn arrives(sock: &UdpSocket, to: SocketAddr, tunnel: &mut Rx<ToOverlay>) -> Option<Vec<u8>> {
    for _ in 0..100 {
        sock.send_to(to, DATA).await.unwrap();
        if let Ok(batch) = timeout(Duration::from_millis(300), tunnel.recv()).await {
            return Some(batch?.first()?.as_ref().to_vec());
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_packet_tunnel_gets_the_packets_and_a_new_one_ends_it() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let sock = a.bind(4242).await;
    let to = (b.address(), 5353).into();

    let (_, _up, mut first) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let packet = arrives(&sock, to, &mut first).await.expect("a packet");
    assert!(packet.ends_with(DATA), "{packet:?}");

    let (_, _up, mut second) = b.runtime.ask(NewPacketTunnel).await.unwrap();
    let ended = timeout(Duration::from_secs(5), async {
        while first.recv().await.is_some() {}
    });
    assert!(ended.await.is_ok(), "the replaced tunnel has not ended");
    let packet = arrives(&sock, to, &mut second).await.expect("a packet");
    assert!(packet.ends_with(DATA), "{packet:?}");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}

/// With two queues, each flow's packets come to one of them, and flows come to both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_flow_comes_to_one_queue() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let mut socks = vec![];
    for port in 4300..4316 {
        socks.push((port, a.bind(port).await));
    }
    let to = (b.address(), 5353).into();
    let queues = core::num::NonZeroUsize::new(2).unwrap();
    let (_, _up, mut down) = b.runtime.ask(NewPacketTunnelQueues(queues)).await.unwrap();

    // Which queues each source port's packets came to, until each came three times.
    let mut seen: std::collections::HashMap<u16, Vec<usize>> = Default::default();
    for _ in 0..100 {
        for (_, sock) in &socks {
            sock.send_to(to, DATA).await.unwrap();
        }
        for (i, rx) in down.iter_mut().enumerate() {
            while let Ok(Some(batch)) = timeout(Duration::from_millis(100), rx.recv()).await {
                for packet in batch {
                    let bytes = packet.as_ref();
                    let port = u16::from_be_bytes([bytes[20], bytes[21]]);
                    seen.entry(port).or_default().push(i);
                }
            }
        }
        if seen.len() == socks.len() && seen.values().all(|queues| queues.len() >= 3) {
            break;
        }
    }
    assert_eq!(
        seen.len(),
        socks.len(),
        "every flow's packets arrived: {seen:?}"
    );
    for (port, queues) in &seen {
        assert!(
            queues.iter().all(|q| *q == queues[0]),
            "port {port} came to more than one queue: {queues:?}"
        );
    }
    let used: std::collections::HashSet<_> = seen.values().map(|queues| queues[0]).collect();
    assert_eq!(used.len(), 2, "flows came to both queues: {seen:?}");

    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
}
