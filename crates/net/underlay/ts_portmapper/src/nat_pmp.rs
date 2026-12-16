//! The packets of NAT-PMP, see RFC 6886. As in Go (`net/portmapper`).

use std::{net::Ipv4Addr, num::NonZeroU16};

/// The version byte of requests and answers.
pub const VERSION: u8 = 0;

/// Asks for the router's outside address.
pub const ADDRESS_REQUEST: [u8; 2] = [VERSION, OP_ADDRESS];

const OP_ADDRESS: u8 = 0;
const OP_MAP_UDP: u8 = 1;
const ANSWER: u8 = 0x80;

/// Asks for a mapping of one of our UDP ports, or for its end if the lifetime is 0.
pub fn map_request(internal: NonZeroU16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut packet = [0; 12];
    packet[0] = VERSION;
    packet[1] = OP_MAP_UDP;
    packet[4..6].copy_from_slice(&internal.get().to_be_bytes());
    packet[6..8].copy_from_slice(&external.to_be_bytes());
    packet[8..].copy_from_slice(&lifetime.to_be_bytes());
    packet
}

/// What a router answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Its outside address. It is 0.0.0.0 if it has none yet.
    Address(Ipv4Addr),
    /// It has mapped a port.
    Mapped {
        /// Our port.
        internal: u16,
        /// The router's port.
        external: u16,
        /// For how many seconds.
        lifetime: u32,
    },
    /// It refuses, with the code of the reason.
    Refused(u16),
}

/// Reads an answer. Returns `None` if it is none.
pub fn parse(packet: &[u8]) -> Option<Answer> {
    let (&[version, op, code0, code1], rest) = packet.split_first_chunk()?;
    if version != VERSION || op & ANSWER == 0 {
        return None;
    }
    let code = u16::from_be_bytes([code0, code1]);
    if code != 0 {
        return Some(Answer::Refused(code));
    }
    // The seconds since the router started come first.
    match (op & !ANSWER, rest) {
        (OP_ADDRESS, &[_, _, _, _, a, b, c, d]) => Some(Answer::Address([a, b, c, d].into())),
        (OP_MAP_UDP, &[_, _, _, _, i0, i1, e0, e1, l0, l1, l2, l3]) => Some(Answer::Mapped {
            internal: u16::from_be_bytes([i0, i1]),
            external: u16::from_be_bytes([e0, e1]),
            lifetime: u32::from_be_bytes([l0, l1, l2, l3]),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The examples in RFC 6886, sections 3.2 and 3.3.
    #[test]
    fn answers() {
        let address = [0, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 7];
        let expected = Answer::Address([203, 0, 113, 7].into());
        assert_eq!(parse(&address), Some(expected));

        let mapped = [0, 129, 0, 0, 0, 0, 0, 9, 4, 210, 16, 225, 0, 0, 28, 32];
        let expected = Answer::Mapped {
            internal: 1234,
            external: 4321,
            lifetime: 7200,
        };
        assert_eq!(parse(&mapped), Some(expected));

        // "Not authorized", which some routers send without the rest.
        assert_eq!(parse(&[0, 129, 0, 2]), Some(Answer::Refused(2)));
    }

    #[test]
    fn what_is_not_an_answer() {
        let address = [0, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 7];
        for len in 0..address.len() {
            assert_eq!(parse(&address[..len]), None, "{len}");
        }
        let mut longer = address.to_vec();
        longer.push(0);
        assert_eq!(parse(&longer), None);

        let with = |at: usize, value: u8| {
            let mut packet = address;
            packet[at] = value;
            packet
        };
        assert_eq!(parse(&with(0, 2)), None, "another version");
        assert_eq!(parse(&with(1, 0)), None, "a request");
        assert_eq!(parse(&with(1, 130)), None, "tcp");
    }

    #[test]
    fn requests() {
        let port = NonZeroU16::new(1234).unwrap();
        let packet = [0, 1, 0, 0, 4, 210, 16, 225, 0, 0, 28, 32];
        assert_eq!(map_request(port, 4321, 7200), packet);
    }

    proptest! {
        #[test]
        fn anything_can_be_parsed(packet: Vec<u8>) {
            parse(&packet);
        }

        /// Nearly an answer, so that the parser gets further.
        #[test]
        fn anything_in_an_answer_can_be_parsed(op in 128u8..131, rest: [u8; 12], len in 0usize..17) {
            let mut packet = vec![VERSION, op, 0, 0];
            packet.extend(rest);
            packet.truncate(len);
            parse(&packet);
        }
    }
}
