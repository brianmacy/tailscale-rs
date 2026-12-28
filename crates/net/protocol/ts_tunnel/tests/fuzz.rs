//! Fuzz target (#35) for WireGuard datagrams from anybody, read by an endpoint that has a session with the sender:
//! handshakes, cookies and data. See `ts_test_util::fuzz`.

use std::{net::SocketAddr, time::Instant};

use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId, Source};

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

const PEER: PeerId = PeerId(1);

fn addr(port: u16) -> Source {
    Source::Udp(SocketAddr::from(([192, 0, 2, 1], port)))
}

/// Two endpoints with a session from A to B, and what passed between them on the way: the seeds.
fn connected() -> (Endpoint, Endpoint, Vec<Vec<u8>>) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (mut a, mut b) = (Endpoint::new(a_key.clone()), Endpoint::new(b_key.clone()));
    a.upsert_peer(PeerConfig::new(PEER, b_key.public, [0; 32]));
    b.upsert_peer(PeerConfig::new(PEER, a_key.public, [0; 32]));
    let now = Instant::now();
    let mut seen = Vec::new();
    let mut keep = |packets: &[PacketMut]| seen.extend(packets.iter().map(|p| p.as_ref().to_vec()));

    let mut to_b = a
        .send(now, [(PEER, vec![PacketMut::from(b"first")])])
        .to_peers;
    for _ in 0..4 {
        let from_a = to_b.remove(&PEER).unwrap_or_default();
        keep(&from_a);
        let to_a = b.recv(now, addr(1), from_a).to_peers;
        let from_b = to_a.get(&PEER).cloned().unwrap_or_default();
        keep(&from_b);
        to_b = a.recv(now, addr(2), from_b).to_peers;
    }
    let mut ip = PacketMut::for_tunnel(64);
    ip.extend_from_slice(&[0x45, 0, 0, 64]);
    ip.extend_from_slice(&[1; 60]);
    let sealed = a
        .send(now, [(PEER, vec![ip, PacketMut::from(b"second")])])
        .to_peers;
    keep(&sealed.into_values().flatten().collect::<Vec<_>>());
    (a, b, seen)
}

#[test]
fn fuzz_wireguard_datagram() {
    let (_a, mut b, seeds) = connected();
    assert!(seeds.len() >= 3, "no handshake and data to start from");
    let mut now = Instant::now();
    ts_test_util::fuzz::run(
        "wireguard_datagram",
        include_str!("../fuzz/wireguard_datagram.hex"),
        &seeds,
        COUNT,
        |datagram| {
            now += std::time::Duration::from_millis(1);
            let result = b.recv(now, addr(1), [PacketMut::from(datagram)]);
            std::hint::black_box((
                result.to_local.len(),
                result.to_peers.len(),
                result.to_source.len(),
            ));
            std::hint::black_box(b.dispatch_events(now).to_peers.len());
        },
    );
}
