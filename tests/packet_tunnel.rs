//! A device whose traffic goes through a packet tunnel talks to a device that uses the netstack.
//! Needs the tailnet: runs only with `TS_RS_TEST_NET` and `TS_RS_TEST_AUTHKEY` (a reusable key).

use std::{net::IpAddr, time::Duration};

use tailscale::{Config, Device};
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(30);

#[tracing_test::traced_test]
#[tokio::test]
async fn packet_tunnel_to_netstack_and_back() {
    if !ts_test_util::run_net_tests() {
        tracing::warn!("net tests disabled");
        return;
    }

    let key = ts_test_util::auth_key().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tunnel_dev = Device::new(
        &Config::default_with_key_file(dir.path().join("tunnel.json"))
            .await
            .unwrap(),
        Some(key.clone()),
    )
    .await
    .unwrap();
    let stack_dev = Device::new(
        &Config::default_with_key_file(dir.path().join("stack.json"))
            .await
            .unwrap(),
        Some(key),
    )
    .await
    .unwrap();

    let mut tunnel = tunnel_dev.packet_tunnel().await.unwrap();
    let tunnel_ip = IpAddr::from(tunnel_dev.ipv4_addr().await.unwrap());
    let stack_ip = IpAddr::from(stack_dev.ipv4_addr().await.unwrap());
    let socket = stack_dev.udp_bind((stack_ip, 4242).into()).await.unwrap();

    // Netstack to tunnel: resend until the peers have found each other.
    let packet = timeout(PATIENCE, async {
        loop {
            socket
                .send_to((tunnel_ip, 5353).into(), b"ping")
                .await
                .unwrap();
            if let Ok(Some(batch)) = timeout(Duration::from_secs(1), tunnel.receiver.recv()).await {
                return batch.into_iter().next().unwrap();
            }
        }
    })
    .await
    .expect("a packet arrives in the tunnel");
    let parsed = etherparse::SlicedPacket::from_ip(&packet).unwrap();
    let Some(etherparse::TransportSlice::Udp(udp)) = parsed.transport else {
        panic!("not UDP: {parsed:?}");
    };
    assert_eq!(udp.payload(), b"ping");
    assert_eq!(udp.destination_port(), 5353);

    // Tunnel to netstack.
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (tunnel_ip, stack_ip) else {
        unreachable!("IPv4 addresses");
    };
    let builder = etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64).udp(5353, 4242);
    let mut reply = Vec::new();
    builder.write(&mut reply, b"pong").unwrap();
    tunnel.sender.send([reply]).await.unwrap();
    let (from, payload) = timeout(PATIENCE, socket.recv_from_bytes())
        .await
        .expect("the reply arrives")
        .unwrap();
    assert_eq!(from, (tunnel_ip, 5353).into());
    assert_eq!(payload.as_ref(), b"pong");
}
