//! A device counts the packets that it drops, and tells of peers that don't answer.

use std::{net::Ipv4Addr, time::Duration};

use tailscale::{Config, Device, testing::TestControl};
use tokio::time::timeout;

/// A peer that never answers gets no session, so only a few packets for it can wait.
#[tokio::test]
async fn packets_for_a_peer_that_does_not_answer_are_counted() {
    let control = TestControl::start().await;
    let config = Config {
        control_server_url: control.url.clone(),
        udp_port: 0,
        port_mapping: false,
        ..Default::default()
    };
    let device = Device::new(&config, None).await.unwrap();
    control.wait_for(|requests| requests.streams == 1).await;

    let node = |id: u8, key: ts_keys::NodePublicKey, endpoints: &[&str]| {
        let addresses = [
            format!("100.64.0.{id}/32"),
            format!("fd7a:115c:a1e0::{id}/128"),
        ];
        serde_json::json!({
            "ID": id,
            "StableID": format!("n{id}"),
            "Name": format!("node{id}.example.ts.net."),
            "User": 1,
            "Cap": 152,
            "Key": key,
            "Addresses": addresses,
            "AllowedIPs": addresses,
            "Endpoints": endpoints,
        })
    };
    let own_key = ts_keys::NodeState::from(&config.key_state).node_keys.public;
    let peer_key = ts_keys::NodeKeyPair::random().public;
    // Nobody can have this address (RFC 5737).
    control.send(&serde_json::json!({
        "Node": node(1, own_key, &[]),
        "Peers": [node(2, peer_key, &["192.0.2.1:41641"])],
    }));

    let ip: Ipv4Addr = timeout(Duration::from_secs(10), device.ipv4_addr())
        .await
        .expect("control has sent the address")
        .unwrap();
    let socket = device.udp_bind((ip, 1000).into()).await.unwrap();
    let dropped = device.dropped_packets().await.unwrap();
    assert_eq!(
        (dropped.without_session, dropped.tcp_memory),
        (0, 0),
        "nothing was sent"
    );

    assert_eq!(device.peer_health().await.unwrap(), []);
    let changes = device.peer_health_changes().await.unwrap();

    let flood = async {
        while device.dropped_packets().await.unwrap().without_session == 0 {
            let peer = Ipv4Addr::new(100, 64, 0, 2);
            socket.send_to((peer, 1000).into(), b"hello").await.unwrap();
        }
    };
    timeout(Duration::from_secs(10), flood)
        .await
        .expect("some don't fit");

    // Its health says so, and its changes were told.
    let health = device.peer_health().await.unwrap();
    let [(key, health)] = &health[..] else {
        panic!("one peer has a handshake under way: {health:?}");
    };
    assert_eq!(*key, peer_key);
    assert!(health.handshake_pending.unwrap().initiations >= 1);
    assert_eq!((health.last_sent, health.last_received), (None, None));
    assert_eq!((health.last_handshake, health.path.as_ref()), (None, None));
    assert!(changes.has_changed().unwrap());

    device.force_shutdown(None).await;
    assert!(device.dropped_packets().await.is_err());
}
