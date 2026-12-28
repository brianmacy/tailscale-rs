//! Fuzz targets (#35) for disco: a sealed packet from anybody, and any message that a peer seals for us, the relay
//! messages with CallMeMaybeVia's endpoint among them. See `ts_test_util::fuzz`.

extern crate std;

use alloc::vec::Vec;
use core::net::SocketAddr;

use ts_keys::{DiscoPrivateKey, Export};
use zerocopy::{FromBytes, IntoBytes};

use super::*;

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

/// The keys of the sender and of us, fixed so that the corpus can hold sealed packets.
fn keys() -> (DiscoPrivateKey, DiscoPrivateKey) {
    (
        Export::from_bytes([0x35; 32]).import(),
        Export::from_bytes([0x53; 32]).import(),
    )
}

/// A packet holding `message`, a message type and version followed by the message, sealed for us.
fn sealed(message: &[u8]) -> Vec<u8> {
    let (sender, us) = keys();
    let mut message = message.to_vec();
    message.resize(message.len().max(2), 0);
    let mut buf = Packet::vec_for_message(message.len() - 2);
    let start = buf.len() - message.len();
    buf[start..].copy_from_slice(&message);
    // SAFETY: what the type and version say is what is read.
    let packet = unsafe { Packet::from_bytes_unchecked_mut(&mut buf) }.expect("room for a message");
    packet
        .encrypt_in_place(&sender, &us.public_key(), [9; Header::NONCE_LEN])
        .expect("sealed");
    buf
}

/// Real messages of each type, as a peer or a relay server sends them: type, version, message.
fn message_seeds() -> Vec<Vec<u8>> {
    let key = |b| {
        Export::<DiscoPrivateKey>::from_bytes([b; 32])
            .import()
            .public_key()
    };
    let endpoint = RelayEndpoint {
        server_disco: key(1),
        client_disco: [key(2), key(3)],
        lamport_id: 7,
        vni: 0xabcdef,
        bind_lifetime: core::time::Duration::from_secs(30),
        steady_state_lifetime: core::time::Duration::from_secs(300),
        addresses: alloc::vec![
            SocketAddr::from(([192, 0, 2, 1], 7777)),
            SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 7778)),
        ],
    };
    let typed = |ty: MessageType, body: &[u8]| {
        let mut out = alloc::vec![ty as u8, 0];
        out.extend_from_slice(body);
        out
    };
    let mut via = alloc::vec![0; CallMeMaybeVia::size_for_addresses(2)];
    CallMeMaybeVia::mut_from_bytes(&mut via)
        .expect("room")
        .set_endpoint(&endpoint);
    let mut answer = alloc::vec![0; AllocateUdpRelayEndpointResponse::size_for_addresses(2)];
    AllocateUdpRelayEndpointResponse::mut_from_bytes(&mut answer)
        .expect("room")
        .set_endpoint(&endpoint);

    let mut ping = alloc::vec![7; 12];
    ping.extend_from_slice(key(4).as_bytes());
    let mut pong = alloc::vec![8; 12];
    pong.extend_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1, 0x1e, 0x61,
    ]);
    let call = [
        &[0; 10][..],
        &[0xff, 0xff, 192, 0, 2, 9, 0x1e, 0x62],
        &[0x20, 1, 0xd, 0xb8],
        &[0; 12],
        &[0, 9],
    ]
    .concat();
    let mut bind = alloc::vec![0, 0xab, 0xcd, 0xef, 0, 0, 0, 1];
    bind.extend_from_slice(key(5).as_bytes());
    bind.extend_from_slice(&[6; CHALLENGE_LEN]);
    let mut allocate = Vec::new();
    allocate.extend_from_slice(key(2).as_bytes());
    allocate.extend_from_slice(key(3).as_bytes());
    allocate.extend_from_slice(&[0, 0, 0, 5]);

    alloc::vec![
        typed(MessageType::Ping, &ping),
        typed(MessageType::Pong, &pong),
        typed(MessageType::CallMeMaybe, &call),
        typed(MessageType::BindUdpRelayEndpoint, &bind),
        typed(MessageType::BindUdpRelayEndpointChallenge, &bind),
        typed(MessageType::BindUdpRelayEndpointAnswer, &bind),
        typed(MessageType::CallMeMaybeVia, &via),
        typed(MessageType::AllocateUdpRelayEndpointRequest, &allocate),
        typed(MessageType::AllocateUdpRelayEndpointResponse, &answer),
    ]
}

/// Reads an opened packet as the runtime does: each type of message, and the addresses in it.
fn read(packet: &Packet<Plaintext>) {
    std::hint::black_box(alloc::format!("{packet:?}"));
    std::hint::black_box((packet.ty(), packet.version()));
    if let Some(ping) = packet.as_msg::<Ping>() {
        std::hint::black_box(alloc::format!("{ping:?}"));
    }
    if let Some(pong) = packet.as_msg::<Pong>() {
        std::hint::black_box(pong.src.addr());
    }
    if let Some(call) = packet.as_msg::<CallMeMaybe>() {
        for endpoint in &call.endpoints {
            std::hint::black_box(endpoint.addr());
        }
    }
    if let Some(via) = packet.as_msg::<CallMeMaybeVia>()
        && let Some(endpoint) = via.endpoint()
    {
        assert!(
            !endpoint.addresses.is_empty(),
            "an endpoint with no address"
        );
    }
    if let Some(answer) = packet.as_msg::<AllocateUdpRelayEndpointResponse>() {
        std::hint::black_box(answer.endpoint());
    }
    if let Some(request) = packet.as_msg::<AllocateUdpRelayEndpointRequest>() {
        std::hint::black_box(alloc::format!("{request:?}"));
    }
    for bind in [
        packet
            .as_msg::<BindUdpRelayEndpoint>()
            .map(|m| (m.vni.get(), m.generation.get())),
        packet
            .as_msg::<BindUdpRelayEndpointChallenge>()
            .map(|m| (m.vni.get(), m.generation.get())),
        packet
            .as_msg::<BindUdpRelayEndpointAnswer>()
            .map(|m| (m.vni.get(), m.generation.get())),
    ] {
        std::hint::black_box(bind);
    }
}

/// A datagram from anybody: whether it is disco, its header, and opening it.
fn receive(datagram: &[u8]) {
    let (_, us) = keys();
    let is_disco = is_disco_message(datagram);
    let mut datagram = datagram.to_vec();
    let Ok(packet) = Packet::from_encrypted_bytes_mut(&mut datagram) else {
        return;
    };
    assert!(is_disco, "opened what isn't disco");
    if let Ok(packet) = packet.decrypt_in_place(&us) {
        read(packet);
    }
}

#[test]
fn fuzz_disco_sealed() {
    let seeds: Vec<_> = message_seeds().iter().map(|m| sealed(m)).collect();
    ts_test_util::fuzz::run(
        "disco_sealed",
        include_str!("../fuzz/disco_sealed.hex"),
        &seeds,
        COUNT,
        receive,
    );
}

#[test]
fn fuzz_disco_message() {
    ts_test_util::fuzz::run(
        "disco_message",
        include_str!("../fuzz/disco_message.hex"),
        &message_seeds(),
        COUNT,
        |m| receive(&sealed(m)),
    );
}

#[test]
fn a_sealed_seed_opens() {
    for message in message_seeds() {
        let mut packet = sealed(&message);
        let (_, us) = keys();
        let opened = Packet::from_encrypted_bytes_mut(&mut packet)
            .expect("a packet")
            .decrypt_in_place(&us)
            .expect("opens");
        assert_eq!(opened.ty_raw(), Some(message[0]));
        assert!(opened.as_bytes().ends_with(&message[2..]));
    }
}
