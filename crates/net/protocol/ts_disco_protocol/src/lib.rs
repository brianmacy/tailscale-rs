#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

mod call_me_maybe;
mod endpoint;
mod error;
#[cfg(test)]
mod fuzz_test;
mod header;
mod message_type;
mod packet;
mod ping;
mod pong;
mod relay;

pub use call_me_maybe::CallMeMaybe;
pub use endpoint::Endpoint;
pub use error::Error;
pub use header::Header;
pub use message_type::MessageType;
pub use packet::{Encrypted, Packet, Plaintext, SharedKey};
pub use ping::Ping;
pub use pong::Pong;
#[cfg(feature = "alloc")]
pub use relay::RelayEndpoint;
pub use relay::{
    AllocateUdpRelayEndpointRequest, AllocateUdpRelayEndpointResponse, BindUdpRelayEndpoint,
    BindUdpRelayEndpointAnswer, BindUdpRelayEndpointChallenge, CHALLENGE_LEN, CallMeMaybeVia,
};

/// Common disco message functionality.
pub trait Message {
    /// The [`MessageType`] for this message.
    const TYPE: MessageType;
}

/// Report whether `buf` looks like a disco message.
pub fn is_disco_message(buf: &[u8]) -> bool {
    Header::from_bytes(buf).is_ok()
}

#[cfg(test)]
mod test {
    use core::{
        fmt::Debug,
        net::{Ipv6Addr, SocketAddrV6},
    };

    use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePrivateKey};
    use zerocopy::{FromBytes, IntoBytes};

    use super::*;

    fn rand_array<const N: usize>(mut rng: impl rand::Rng) -> [u8; N] {
        let mut array = [0u8; N];
        rng.fill_bytes(&mut array[..]);
        array
    }

    #[test]
    fn roundtrip_header() {
        let mut rng = rand::rng();

        let header = Header::new(DiscoPublicKey::random(), rand_array(&mut rng));
        header.validate().unwrap();

        let mut out = alloc::vec::Vec::new();
        header.write_to_io(&mut out).unwrap();

        let (parsed, rest) = Header::from_bytes(out.as_slice()).unwrap();
        assert_eq!(parsed, &header);
        assert!(rest.is_empty());
    }

    fn roundtrip_msg<Msg>(size: usize, init: impl FnOnce(&mut Msg))
    where
        Msg: Message
            + ?Sized
            + zerocopy::Immutable
            + zerocopy::FromBytes
            + zerocopy::IntoBytes
            + zerocopy::KnownLayout,
        for<'a> &'a Msg: PartialEq + Debug,
    {
        let mut rng = rand::rng();

        let mut buf = alloc::vec![0; Packet::size_for_message(size)];
        let pkt = Packet::init_from_bytes::<Msg>(&mut buf, init).unwrap();

        let init = pkt.as_bytes().to_vec();
        let init = unsafe { Packet::from_bytes_unchecked(&init) }.unwrap();

        let sender_key = DiscoPrivateKey::random();
        let receiver_key = DiscoPrivateKey::random();
        let nonce = rand_array(&mut rng);

        let pkt = pkt
            .encrypt_in_place(&sender_key, &receiver_key.public_key(), nonce)
            .unwrap();

        let decrypted = pkt.decrypt_in_place(&receiver_key).unwrap();
        assert_eq!(decrypted.header().nonce, nonce);
        assert_eq!(decrypted.header().sender_pub, sender_key.public_key());
        assert_eq!(decrypted.ty(), Some(Msg::TYPE));

        let result = decrypted.as_msg::<Msg>().unwrap();
        assert_eq!(init.as_msg::<Msg>().unwrap(), result);
    }

    #[test]
    fn roundtrip_ping() {
        let mut rng = rand::rng();

        roundtrip_msg::<Ping>(Ping::size_with_padding(0), |ping| {
            ping.node_key = NodePrivateKey::random().public_key();
            ping.tx_id = rand_array(&mut rng);
        });
    }

    #[test]
    fn roundtrip_pong() {
        let mut rng = rand::rng();

        let payload = Pong {
            tx_id: rand_array(&mut rng),
            src: SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 1, 0, 0).into(),
        };

        roundtrip_msg(Pong::size(), |pong| {
            *pong = payload;
        });
    }

    #[test]
    fn roundtrip_callmemaybe() {
        roundtrip_msg::<CallMeMaybe>(CallMeMaybe::size_for_endpoint_count(3), |cmm| {
            cmm.endpoints[0] = "[a:b::]:80".parse::<SocketAddrV6>().unwrap().into();
            cmm.endpoints[1] = "[b:c::]:8080".parse::<SocketAddrV6>().unwrap().into();
            cmm.endpoints[2] = "[c:d::]:1234".parse::<SocketAddrV6>().unwrap().into();
        });
    }

    /// What Go's `BindUDPRelayEndpointCommon.encode` writes: VNI, generation, remote key, challenge.
    fn bind_bytes(remote: &DiscoPublicKey) -> alloc::vec::Vec<u8> {
        let mut want = alloc::vec![0x00, 0xab, 0xcd, 0xef, 0, 0, 0, 7];
        want.extend_from_slice(remote.as_bytes());
        want.extend_from_slice(&[9; CHALLENGE_LEN]);
        want
    }

    fn set_bind(
        remote: DiscoPublicKey,
    ) -> impl Fn(
        &mut zerocopy::U32<zerocopy::NetworkEndian>,
        &mut zerocopy::U32<zerocopy::NetworkEndian>,
        &mut DiscoPublicKey,
        &mut [u8; CHALLENGE_LEN],
    ) {
        move |vni, generation, key, challenge| {
            vni.set(0xabcdef);
            generation.set(7);
            *key = remote;
            *challenge = [9; CHALLENGE_LEN];
        }
    }

    #[test]
    fn bind_messages_are_laid_out_as_in_go() {
        let remote = DiscoPrivateKey::random().public_key();
        let want = bind_bytes(&remote);
        let set = set_bind(remote);
        let mut buf = alloc::vec![0; BindUdpRelayEndpoint::SIZE];
        let m = BindUdpRelayEndpoint::mut_from_bytes(&mut buf).unwrap();
        set(
            &mut m.vni,
            &mut m.generation,
            &mut m.remote_key,
            &mut m.challenge,
        );
        assert_eq!(buf, want);
        let m = BindUdpRelayEndpointChallenge::mut_from_bytes(&mut buf).unwrap();
        set(
            &mut m.vni,
            &mut m.generation,
            &mut m.remote_key,
            &mut m.challenge,
        );
        assert_eq!(buf, want);
        let m = BindUdpRelayEndpointAnswer::mut_from_bytes(&mut buf).unwrap();
        set(
            &mut m.vni,
            &mut m.generation,
            &mut m.remote_key,
            &mut m.challenge,
        );
        assert_eq!(buf, want);
        assert_eq!(
            BindUdpRelayEndpoint::SIZE,
            72,
            "Go's bindUDPRelayEndpointCommonLen"
        );

        // Go reads a longer one too, and so do we.
        let mut longer = want.clone();
        longer.extend_from_slice(&[1, 2, 3]);
        let m = BindUdpRelayEndpointAnswer::ref_from_bytes(&longer).unwrap();
        assert_eq!((m.vni.get(), m.generation.get()), (0xabcdef, 7));
        assert_eq!(m.remote_key, remote);
        assert_eq!(m.challenge, [9; CHALLENGE_LEN]);
        assert!(BindUdpRelayEndpoint::ref_from_bytes(&want[..71]).is_err());
    }

    #[test]
    fn bind_messages_roundtrip() {
        let remote = DiscoPrivateKey::random().public_key();
        let set = set_bind(remote);
        let size = BindUdpRelayEndpoint::SIZE;
        roundtrip_msg::<BindUdpRelayEndpoint>(size, |m| {
            set(
                &mut m.vni,
                &mut m.generation,
                &mut m.remote_key,
                &mut m.challenge,
            )
        });
        roundtrip_msg::<BindUdpRelayEndpointChallenge>(size, |m| {
            set(
                &mut m.vni,
                &mut m.generation,
                &mut m.remote_key,
                &mut m.challenge,
            )
        });
        roundtrip_msg::<BindUdpRelayEndpointAnswer>(size, |m| {
            set(
                &mut m.vni,
                &mut m.generation,
                &mut m.remote_key,
                &mut m.challenge,
            )
        });
    }

    #[test]
    fn an_allocation_request_is_laid_out_as_in_go() {
        let (a, b) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        let mut want = alloc::vec::Vec::new();
        want.extend_from_slice(a.as_bytes());
        want.extend_from_slice(b.as_bytes());
        want.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let mut buf = alloc::vec![0; AllocateUdpRelayEndpointRequest::SIZE];
        let m = AllocateUdpRelayEndpointRequest::mut_from_bytes(&mut buf).unwrap();
        m.client_disco = [a, b];
        m.generation.set(0x01020304);
        assert_eq!(buf, want);
        roundtrip_msg::<AllocateUdpRelayEndpointRequest>(
            AllocateUdpRelayEndpointRequest::SIZE,
            |m| {
                m.client_disco = [a, b];
                m.generation.set(9);
            },
        );
    }

    fn relay_endpoint() -> RelayEndpoint {
        RelayEndpoint {
            server_disco: DiscoPrivateKey::random().public_key(),
            client_disco: [
                DiscoPrivateKey::random().public_key(),
                DiscoPrivateKey::random().public_key(),
            ],
            lamport_id: 0x0102030405060708,
            vni: 0xabcdef,
            bind_lifetime: core::time::Duration::from_secs(30),
            steady_state_lifetime: core::time::Duration::from_secs(300),
            addresses: alloc::vec![
                "192.0.2.1:7777".parse().unwrap(),
                "[2001:db8::1]:7778".parse().unwrap(),
            ],
        }
    }

    /// What Go's `UDPRelayEndpoint.encode` writes.
    fn endpoint_bytes(e: &RelayEndpoint) -> alloc::vec::Vec<u8> {
        let mut want = alloc::vec::Vec::new();
        want.extend_from_slice(e.server_disco.as_bytes());
        want.extend_from_slice(e.client_disco[0].as_bytes());
        want.extend_from_slice(e.client_disco[1].as_bytes());
        want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        want.extend_from_slice(&[0, 0xab, 0xcd, 0xef]);
        want.extend_from_slice(&30_000_000_000u64.to_be_bytes());
        want.extend_from_slice(&300_000_000_000u64.to_be_bytes());
        // As 16 bytes, IPv4 mapped, then the port.
        want.extend_from_slice(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1, 0x1e, 0x61,
        ]);
        want.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1e, 0x62,
        ]);
        want
    }

    #[test]
    fn a_call_me_maybe_via_is_laid_out_as_in_go() {
        let endpoint = relay_endpoint();
        let mut buf = alloc::vec![0; CallMeMaybeVia::size_for_addresses(2)];
        CallMeMaybeVia::mut_from_bytes(&mut buf)
            .unwrap()
            .set_endpoint(&endpoint);
        assert_eq!(buf, endpoint_bytes(&endpoint));
        let read = CallMeMaybeVia::ref_from_bytes(&buf).unwrap().endpoint();
        assert_eq!(
            read,
            Some(endpoint.clone()),
            "IPv4 comes back unmapped, as in Go"
        );
        roundtrip_msg::<CallMeMaybeVia>(CallMeMaybeVia::size_for_addresses(2), |m| {
            m.set_endpoint(&endpoint)
        });
    }

    #[test]
    fn an_allocation_response_is_laid_out_as_in_go() {
        let endpoint = relay_endpoint();
        let mut want = alloc::vec![0, 0, 0, 5];
        want.extend(endpoint_bytes(&endpoint));
        let mut buf = alloc::vec![0; AllocateUdpRelayEndpointResponse::size_for_addresses(2)];
        let m = AllocateUdpRelayEndpointResponse::mut_from_bytes(&mut buf).unwrap();
        m.generation.set(5);
        m.set_endpoint(&endpoint);
        assert_eq!(buf, want);
        let m = AllocateUdpRelayEndpointResponse::ref_from_bytes(&buf).unwrap();
        assert_eq!((m.generation.get(), m.endpoint()), (5, Some(endpoint)));
    }

    #[test]
    fn an_endpoint_needs_an_address() {
        let endpoint = relay_endpoint();
        let mut buf = alloc::vec![0; CallMeMaybeVia::size_for_addresses(0)];
        CallMeMaybeVia::mut_from_bytes(&mut buf)
            .unwrap()
            .set_endpoint(&endpoint);
        assert_eq!(
            CallMeMaybeVia::ref_from_bytes(&buf).unwrap().endpoint(),
            None
        );
        // Not a whole address more.
        buf.push(0);
        assert!(CallMeMaybeVia::ref_from_bytes(&buf).is_err());
    }

    proptest::proptest! {
        /// Anybody can send us anything.
        #[test]
        fn anything_can_be_received(
            is_disco: bool,
            rest: alloc::vec::Vec<u8>,
        ) {
            let mut packet = alloc::vec::Vec::new();
            if is_disco {
                packet.extend_from_slice("TS💬".as_bytes());
            }
            packet.extend(rest);
            let is_disco = is_disco_message(&packet);
            if let Ok(packet) = Packet::from_encrypted_bytes_mut(&mut packet) {
                assert!(is_disco);
                let key = DiscoPrivateKey::random();
                assert!(packet.decrypt_in_place(&key).is_err());
            }
        }

        /// A peer can encrypt anything for us.
        #[test]
        fn any_message_can_be_read(ty: u8, version: u8, message: alloc::vec::Vec<u8>) {
            let (sender, receiver) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
            let mut buf = Packet::vec_for_message(message.len());
            let start = buf.len() - message.len();
            buf[start..].copy_from_slice(&message);
            buf[start - 2] = ty;
            buf[start - 1] = version;
            // SAFETY: the type and the version have just been set.
            let packet = unsafe { Packet::from_bytes_unchecked_mut(&mut buf) }.unwrap();
            packet
                .encrypt_in_place(&sender, &receiver.public_key(), rand::random())
                .unwrap();

            let packet = Packet::from_encrypted_bytes_mut(&mut buf).unwrap();
            if let Ok(packet) = packet.decrypt_in_place(&receiver) {
                assert_eq!(version, 0);
                if let Some(ping) = packet.as_msg::<Ping>() {
                    assert!(!alloc::format!("{ping:?}").is_empty());
                }
                if let Some(pong) = packet.as_msg::<Pong>() {
                    assert!(!alloc::format!("{pong:?}").is_empty());
                }
                if let Some(call) = packet.as_msg::<CallMeMaybe>() {
                    assert!(!alloc::format!("{call:?}").is_empty());
                }
                assert!(!alloc::format!("{packet:?}").is_empty());
                if let Some(via) = packet.as_msg::<CallMeMaybeVia>() {
                    let _endpoint = via.endpoint();
                }
                if let Some(answer) = packet.as_msg::<AllocateUdpRelayEndpointResponse>() {
                    let _endpoint = answer.endpoint();
                }
            }
        }
    }
}
