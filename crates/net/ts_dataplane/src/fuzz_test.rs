//! Fuzz targets (#35) for what reads a packet from outside: a datagram from the underlay, with or without a Geneve
//! header, and an IP packet from a peer or the overlay. See [`ts_test_util::fuzz`].

use crate::{
    GeneveHeader, PacketIdent, express, flow_queue, header::Header, packet_ident::Encapsulation,
};

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

/// Real packets of each kind that the readers tell apart.
fn ip_seeds() -> Vec<Vec<u8>> {
    let (a4, b4) = ([100, 64, 0, 2], [100, 64, 0, 1]);
    let (a6, b6) = (
        [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ],
        [0xfd; 16],
    );
    let mut seeds = Vec::new();
    macro_rules! add {
        ($builder:expr, $payload:expr) => {{
            let (builder, payload) = ($builder, $payload);
            let mut out = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut out, payload).expect("a packet");
            seeds.push(out);
        }};
    }
    let ipv4 = || etherparse::PacketBuilder::ipv4(a4, b4, 64);
    let ipv6 = || etherparse::PacketBuilder::ipv6(a6, b6, 64);
    add!(ipv4().udp(40000, 53), &[1; 10]);
    add!(ipv4().tcp(40000, 443, 1, 65535).syn(), &[]);
    add!(ipv4().tcp(40000, 443, 1, 65535).ack(7), &[2; 100]);
    add!(ipv4().icmpv4_echo_request(7, 1), &[3; 8]);
    add!(ipv6().udp(40000, 53), &[4; 10]);
    add!(ipv6().tcp(40000, 22, 1, 65535).syn(), &[]);
    add!(ipv6().icmpv6_echo_request(7, 1), &[5; 8]);

    // An ICMP error that quotes the start of the UDP packet above, and a v6 fragment of it.
    let quoted = seeds[0][..28].to_vec();
    let unreachable = etherparse::Icmpv4Type::DestinationUnreachable(
        etherparse::icmpv4::DestUnreachableHeader::Port,
    );
    add!(
        etherparse::PacketBuilder::ipv4(b4, a4, 64).icmpv4(unreachable),
        &quoted
    );
    let mut fragment = seeds[4].clone();
    fragment[6] = 44;
    let next = [17, 0, 0, 1, 0, 0, 0, 9];
    fragment.splice(40..40, next);
    let len = u16::from_be_bytes([fragment[4], fragment[5]]) + 8;
    fragment[4..6].copy_from_slice(&len.to_be_bytes());
    seeds.push(fragment);
    seeds
}

/// What the underlay may bring: the IP packets as WireGuard would carry them, a STUN answer, and each behind a peer
/// relay's Geneve header.
fn datagram_seeds() -> Vec<Vec<u8>> {
    let mut stun = vec![0x01, 0x01, 0, 12, 0x21, 0x12, 0xa4, 0x42];
    stun.extend_from_slice(&[7; 12]);
    stun.extend_from_slice(&[0, 0x20, 0, 8, 0, 1, 0x12, 0x34, 1, 2, 3, 4]);
    let mut wireguard = vec![4, 0, 0, 0, 1, 0, 0, 0];
    wireguard.extend_from_slice(&[0; 8]);
    wireguard.extend_from_slice(&[9; 32]);
    let mut disco = "TS💬".as_bytes().to_vec();
    disco.extend_from_slice(&[6; 32 + 24 + 18]);

    let mut seeds = vec![stun, wireguard.clone(), disco.clone()];
    for (proto, inner) in [
        (GeneveHeader::PROTO_WIREGUARD, wireguard),
        (GeneveHeader::PROTO_DISCO, disco),
    ] {
        for control in [false, true] {
            let mut relayed = GeneveHeader::encode(proto, 0xabcdef, control).to_vec();
            relayed.extend_from_slice(&inner);
            seeds.push(relayed);
        }
    }
    seeds
}

/// Everything that reads a datagram from the underlay.
fn read_datagram(datagram: &[u8]) {
    let ident = PacketIdent::identify(datagram);
    let offset = ident.encapsulation.payload_offset();
    assert!(offset <= datagram.len(), "a payload behind the end");
    if let Encapsulation::Geneve(header) = ident.encapsulation {
        assert!(header.is_acceptable_data_packet());
    }
    if let Some(header) = GeneveHeader::relayed(datagram) {
        assert!(header.is_valid() && header.opt_len() == 0);
        std::hint::black_box(header.packet_ty());
    }
    std::hint::black_box((
        PacketIdent::could_be_wireguard(datagram),
        PacketIdent::looks_like_stun(datagram),
    ));
}

/// Everything that reads an IP packet: the filter's reader, the express lane and the choice of queue.
fn read_ip(packet: &[u8]) {
    if let Some(header) = Header::of(packet) {
        std::hint::black_box(header.dst_port());
    }
    std::hint::black_box(express::plain(packet));
    for queues in [0, 1, 2, 7] {
        assert!(flow_queue::queue_of(packet, queues) < queues.max(1));
    }
}

#[test]
fn fuzz_underlay_datagram() {
    let mut seeds = datagram_seeds();
    seeds.extend(ip_seeds());
    ts_test_util::fuzz::run(
        "underlay_datagram",
        include_str!("../fuzz/underlay_datagram.hex"),
        &seeds,
        COUNT,
        read_datagram,
    );
}

#[test]
fn fuzz_ip_packet() {
    ts_test_util::fuzz::run(
        "ip_packet",
        include_str!("../fuzz/ip_packet.hex"),
        &ip_seeds(),
        COUNT,
        read_ip,
    );
}
