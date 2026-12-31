//! Tests that the whole runtime gives a stranger no answer, so that its port can be open to everybody.
//!
//! There is one exception, as in every WireGuard: somebody who knows the node's public key and floods it with
//! handshakes gets cookies instead of nothing.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use kameo::actor::Spawn;
use serde_json::json;
use tokio::{net::UdpSocket, time::timeout};
use ts_disco_protocol::{Packet, Ping};
use ts_keys::{DiscoKeyPair, NodeState};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

use crate::{Config, Runtime, test_control::TestControl};

/// A transaction ID and a node key.
const PING_LEN: usize = 12 + 32;

/// A ping that the node can decrypt.
fn ping(from: &DiscoKeyPair, to: &NodeState) -> Vec<u8> {
    let mut buf = vec![0; Packet::size_for_message(PING_LEN)];
    Packet::init_from_bytes::<Ping>(&mut buf, |ping| ping.tx_id = [7; 12])
        .unwrap()
        .encrypt_in_place(&from.private, &to.disco_keys.public, rand::random())
        .unwrap();
    buf
}

/// The beginning of a WireGuard handshake with the node.
fn handshake(from: &NodeState, to: &NodeState, hybrid: bool) -> Vec<u8> {
    let id = PeerId(1);
    let mut endpoint = Endpoint::new(from.node_keys.clone());
    let mut config = PeerConfig::new(id, to.node_keys.public, [0; 32]);
    config.hybrid = hybrid;
    endpoint.upsert_peer(config);
    let packets = [(id, vec![PacketMut::from(&b"hello"[..])])];
    let sent = endpoint.send(Instant::now(), packets).to_peers;
    sent[&id][0].as_ref().to_vec()
}

/// Everything that a stranger could try who knows the node's keys.
fn packets(us: &NodeState) -> Vec<Vec<u8>> {
    let stranger = NodeState::generate();
    let (_, stun_request) = ts_netcheck::stun::new_txn();
    // An answer to a question that nobody has asked.
    let mut stun_response = vec![1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42];
    stun_response.extend([7; 12]);
    stun_response.extend([0, 0x20, 0, 8, 0, 1, 1, 1, 2, 2, 2, 2]);
    let mut packets = vec![
        stun_request.to_vec(),
        stun_response,
        ping(&stranger.disco_keys, us),
        handshake(&stranger, us, false),
        handshake(&stranger, us, true),
    ];
    for ty in 1..=4 {
        let mut packet = vec![ty, 0, 0, 0];
        packet.extend([ty; 60]);
        packets.push(packet);
    }
    for packet in packets.clone() {
        packets.push(packet[..packet.len() / 2].to_vec());
        // Through a relay of Tailscale's kind.
        for ty in [0x11, 0x12] {
            let header = [0, 0, 0x7a, ty, 0, 0, 1, 0];
            packets.push([&header[..], &packet].concat());
        }
    }
    packets.extend([
        vec![],
        vec![0],
        vec![0xff; 1400],
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ]);
    packets
}

async fn answers(sock: &UdpSocket, node: SocketAddr, packet: &[u8], wait: Duration) -> bool {
    sock.send_to(packet, node).await.unwrap();
    let mut buf = [0; 2048];
    timeout(wait, sock.recv_from(&mut buf)).await.is_ok()
}

#[tokio::test]
async fn a_stranger_gets_no_answer() {
    let control = TestControl::start().await;
    let us = NodeState::generate();
    let peer = NodeState::generate();
    let port = {
        let sock = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
        sock.local_addr().unwrap().port()
    };
    let runtime = Runtime::spawn(Config {
        control_config: ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        },
        auth_key: None,
        keys: us.clone(),
        udp_buffer_size: ts_netstack_smoltcp::netcore::UDP_BUFFER_SIZE,
        udp_message_count: ts_netstack_smoltcp::netcore::UDP_MESSAGE_COUNT,
        tcp: Default::default(),
        udp_port: port,
        port_mapping: false,
        allowed_users: None,
    });
    control.wait_for(|requests| requests.streams == 1).await;
    let node = |id: u8, keys: &NodeState| {
        let addresses = [
            format!("100.64.0.{id}/32"),
            format!("fd7a:115c:a1e0::{id}/128"),
        ];
        json!({
            "ID": id,
            "StableID": format!("n{id}"),
            "Name": format!("node{id}.example.ts.net."),
            "User": 1,
            "Key": keys.node_keys.public,
            "DiscoKey": keys.disco_keys.public,
            "Addresses": addresses,
            "AllowedIPs": addresses,
        })
    };
    control.send(&json!({"Node": node(1, &us), "Peers": [node(2, &peer)]}));

    // A peer gets an answer, so we would see one.
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    let from_peer = ping(&peer.disco_keys, &us);
    let mut tries = 0;
    while !answers(&sock, addr, &from_peer, Duration::from_millis(200)).await {
        tries += 1;
        assert!(tries < 50, "a peer gets no answer either");
    }

    let packets = packets(&us);
    for sock in [
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
        UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap(),
    ] {
        let addr = (sock.local_addr().unwrap().ip(), port).into();
        // One after the other, and then all at once.
        for packet in &packets {
            let wait = Duration::from_millis(20);
            assert!(!answers(&sock, addr, packet, wait).await, "{packet:02x?}");
        }
        for packet in packets.iter().cycle().take(1000) {
            let wait = Duration::ZERO;
            assert!(!answers(&sock, addr, packet, wait).await, "{packet:02x?}");
        }
        assert!(!answers(&sock, addr, &[], Duration::from_secs(1)).await);
        // It is still there.
        assert!(answers(&sock, addr, &from_peer, Duration::from_secs(1)).await);
    }
    Runtime::stop(&runtime).await;
}
