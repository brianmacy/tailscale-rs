//! The packets of PCP, see RFC 6887. As in Go (`net/portmapper`).

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
};

/// The version byte of requests and answers.
pub const VERSION: u8 = 2;

const OP_ANNOUNCE: u8 = 0;
const OP_MAP: u8 = 1;
const ANSWER: u8 = 0x80;

const HEADER_LEN: usize = 24;
const MAP_LEN: usize = 36;

/// The number of UDP among the IP protocols.
const UDP: u8 = 17;

/// Tells our requests from those of others. Only who knows it can renew or end a mapping.
pub type Nonce = [u8; 12];

fn header(op: u8, own_ip: Ipv4Addr, lifetime: u32) -> [u8; HEADER_LEN] {
    let mut packet = [0; HEADER_LEN];
    packet[0] = VERSION;
    packet[1] = op;
    packet[4..8].copy_from_slice(&lifetime.to_be_bytes());
    packet[8..].copy_from_slice(&own_ip.to_ipv6_mapped().octets());
    packet
}

/// Asks whether the router speaks PCP.
pub fn announce_request(own_ip: Ipv4Addr) -> [u8; HEADER_LEN] {
    header(OP_ANNOUNCE, own_ip, 0)
}

/// Asks for a mapping of one of our UDP ports, or for its end if the lifetime is 0.
pub fn map_request(
    own_ip: Ipv4Addr,
    internal: NonZeroU16,
    external: u16,
    lifetime: u32,
    nonce: &Nonce,
) -> [u8; HEADER_LEN + MAP_LEN] {
    let mut packet = [0; HEADER_LEN + MAP_LEN];
    packet[..HEADER_LEN].copy_from_slice(&header(OP_MAP, own_ip, lifetime));
    let map = &mut packet[HEADER_LEN..];
    map[..12].copy_from_slice(nonce);
    map[12] = UDP;
    map[16..18].copy_from_slice(&internal.get().to_be_bytes());
    map[18..20].copy_from_slice(&external.to_be_bytes());
    // We leave the outside address to the router.
    map[20..].copy_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
    packet
}

/// What a router answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It speaks PCP.
    Announce,
    /// It has mapped a port.
    Mapped {
        /// The nonce from the request.
        nonce: Nonce,
        /// Our port.
        internal: u16,
        /// The router's port.
        external: u16,
        /// The router's outside address.
        address: Ipv6Addr,
        /// For how many seconds.
        lifetime: u32,
    },
    /// It refuses, with the code of the reason.
    Refused {
        /// The nonce from the request, if it was one for a mapping.
        nonce: Option<Nonce>,
        /// The reason.
        code: u8,
    },
}

/// Reads an answer. Returns `None` if it is none.
pub fn parse(packet: &[u8]) -> Option<Answer> {
    let (header, rest) = packet.split_first_chunk::<HEADER_LEN>()?;
    let &[version, op, _, code, l0, l1, l2, l3, ..] = header;
    if version != VERSION || op & ANSWER == 0 {
        return None;
    }
    // Options can follow.
    let map = rest.first_chunk::<MAP_LEN>();
    let nonce = map.and_then(|map| map.first_chunk().copied());
    match op & !ANSWER {
        OP_ANNOUNCE | OP_MAP if code != 0 => Some(Answer::Refused {
            nonce: nonce.filter(|_| op & !ANSWER == OP_MAP),
            code,
        }),
        OP_ANNOUNCE => Some(Answer::Announce),
        OP_MAP => {
            let map = map.filter(|map| map[12] == UDP)?;
            Some(Answer::Mapped {
                nonce: nonce?,
                internal: u16::from_be_bytes([map[16], map[17]]),
                external: u16::from_be_bytes([map[18], map[19]]),
                address: Ipv6Addr::from(*map.last_chunk::<16>()?),
                lifetime: u32::from_be_bytes([l0, l1, l2, l3]),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Go's `examplePCPMapResponse`.
    const MAPPED: [u8; 60] = [
        2, 129, 0, 0, 0, 0, 28, 32, 0, 2, 155, 237, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 129, 112,
        9, 24, 241, 208, 251, 45, 157, 76, 10, 188, 17, 0, 0, 0, 4, 210, 4, 210, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 255, 255, 135, 180, 175, 246,
    ];
    const NONCE: Nonce = [129, 112, 9, 24, 241, 208, 251, 45, 157, 76, 10, 188];

    fn with(at: usize, value: u8) -> [u8; 60] {
        let mut packet = MAPPED;
        packet[at] = value;
        packet
    }

    /// Go's `TestParsePCPMapResponse`.
    #[test]
    fn a_mapping() {
        let expected = Answer::Mapped {
            nonce: NONCE,
            internal: 1234,
            external: 1234,
            address: Ipv4Addr::new(135, 180, 175, 246).to_ipv6_mapped(),
            lifetime: 7200,
        };
        assert_eq!(parse(&MAPPED), Some(expected));
        assert_eq!(parse(&[&MAPPED[..], &[0; 4]].concat()), Some(expected));
    }

    #[test]
    fn other_answers() {
        assert_eq!(parse(&with(1, 128)[..24]), Some(Answer::Announce));
        let refused = |nonce| Some(Answer::Refused { nonce, code: 2 });
        assert_eq!(parse(&with(3, 2)), refused(Some(NONCE)));
        assert_eq!(parse(&with(3, 2)[..24]), refused(None));
    }

    #[test]
    fn what_is_not_an_answer() {
        for len in 0..MAPPED.len() {
            assert_eq!(parse(&MAPPED[..len]), None, "{len}");
        }
        assert_eq!(parse(&with(0, 0)), None, "another version");
        assert_eq!(parse(&with(1, 1)), None, "a request");
        assert_eq!(parse(&with(1, 130)), None, "a mapping to one peer");
        assert_eq!(parse(&with(36, 6)), None, "tcp");
    }

    /// The router repeats the request in its answer.
    #[test]
    fn requests() {
        let port = NonZeroU16::new(1234).unwrap();
        let own_ip = Ipv4Addr::new(192, 168, 1, 2);
        let mut expected = MAPPED;
        expected[1] = 1;
        expected[8..12].fill(0);
        expected[18..24].copy_from_slice(&[255, 255, 192, 168, 1, 2]);
        expected[56..].fill(0);
        assert_eq!(map_request(own_ip, port, 1234, 7200, &NONCE), expected);

        let mut announce = [0; 24];
        announce[0] = 2;
        announce[18..].copy_from_slice(&expected[18..24]);
        assert_eq!(announce_request(own_ip), announce);
    }

    proptest! {
        #[test]
        fn anything_can_be_parsed(packet: Vec<u8>) {
            parse(&packet);
        }

        /// Nearly an answer, so that the parser gets further.
        #[test]
        fn anything_in_an_answer_can_be_parsed(
            op in 128u8..131,
            code in 0u8..3,
            mut packet in proptest::collection::vec(any::<u8>(), 4..70),
        ) {
            packet[0] = VERSION;
            packet[1] = op;
            packet[3] = code;
            parse(&packet);
        }
    }
}
