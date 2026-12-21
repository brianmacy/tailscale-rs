//! What the packet filter needs to know of a packet, read as Go's `net/packet` does (`Decode`).
//!
//! Unlike a general parser, this reads the ports of a packet's first fragment, and tells later
//! fragments, which have none, from packets that only look like one to get past the filter.

use std::net::IpAddr;

const ICMP: u8 = 1;
const IGMP: u8 = 2;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FRAGMENT_V6: u8 = 44;
const ICMP_V6: u8 = 58;
const SCTP: u8 = 132;

/// The lowest offset, in blocks of 8 bytes, that a later fragment may have, as Go's `minFragBlks`:
/// beyond any transport header, so that it cannot rewrite the one that was let in.
const MIN_FRAGMENT_OFFSET: u16 = (60 + 20) / 8;

/// An IP packet's addresses, and what its transport header says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// Who sent it.
    pub src: IpAddr,
    /// Who it is for.
    pub dst: IpAddr,
    /// The number of its transport protocol.
    pub proto: u8,
    pub transport: Transport,
    /// The identification of the packet it is a fragment of, if it is one.
    pub fragment: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Icmp(Icmp),
    Tcp {
        src_port: u16,
        dst_port: u16,
        /// Go's `IsTCPSyn()`: SYN without ACK, which only a new connection starts with.
        first_syn: bool,
    },
    /// UDP or SCTP, of which a flow is remembered.
    Datagram {
        src_port: u16,
        dst_port: u16,
    },
    /// A fragment other than the first, which has no transport header.
    LaterFragment,
    Other,
}

/// What an ICMP message is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icmp {
    /// An echo request, with its identifier.
    Request {
        id: u16,
    },
    /// An echo reply, with the identifier of the request.
    Reply {
        id: u16,
    },
    /// An error about a packet, which it quotes the start of. `None` if that can't be read.
    Error {
        quoted: Option<Quoted>,
    },
    Other,
}

/// The start of the packet that an ICMP error is about: as it was sent, before the error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Quoted {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    /// The ports, or the identifier twice for an echo request.
    pub src_port: u16,
    pub dst_port: u16,
}

impl Header {
    /// Reads `packet`, or returns `None` for what is to be dropped: one that is cut off, is too short
    /// for its transport header, or is a fragment that could rewrite that header.
    pub fn of(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::of_v4(packet),
            6 => Self::of_v6(packet),
            _ => None,
        }
    }

    /// The port it is for, or 0 if it has none.
    pub fn dst_port(&self) -> u16 {
        match self.transport {
            Transport::Tcp { dst_port, .. } | Transport::Datagram { dst_port, .. } => dst_port,
            _ => 0,
        }
    }

    fn of_v4(packet: &[u8]) -> Option<Self> {
        let header: &[u8; 20] = packet.first_chunk()?;
        let start = usize::from(header[0] & 0x0f) * 4;
        if start < header.len() {
            return None;
        }
        let payload = packet.get(start..u16_at(header, 2)?.into())?;
        let proto = header[9];
        let flags = u16_at(header, 6)?;
        let (more, offset) = (flags & 0x2000 != 0, flags & 0x1fff);
        let fragment = (more || offset != 0).then(|| u16_at(header, 4).map(u32::from));
        Some(Self {
            src: IpAddr::from(*header[12..].first_chunk::<4>()?),
            dst: IpAddr::from(*header[16..].first_chunk::<4>()?),
            proto,
            transport: Transport::of(proto, ICMP, offset, payload)?,
            fragment: fragment.flatten(),
        })
    }

    fn of_v6(packet: &[u8]) -> Option<Self> {
        let header: &[u8; 40] = packet.first_chunk()?;
        let end = header.len() + usize::from(u16_at(header, 4)?);
        let mut payload = packet.get(header.len()..end)?;
        let mut proto = header[6];
        let mut offset = 0;
        let mut id = None;
        // Like Go, look behind no other extension header.
        if proto == FRAGMENT_V6 {
            let (fragment, rest) = payload.split_first_chunk::<8>()?;
            proto = fragment[0];
            let field = u16_at(fragment, 2)?;
            offset = field >> 3;
            if field & 1 != 0 || offset != 0 {
                id = Some(u32::from_be_bytes(*fragment[4..].first_chunk()?));
            }
            payload = rest;
        }
        Some(Self {
            src: IpAddr::from(*header[8..].first_chunk::<16>()?),
            dst: IpAddr::from(*header[24..].first_chunk::<16>()?),
            proto,
            transport: Transport::of(proto, ICMP_V6, offset, payload)?,
            fragment: id,
        })
    }
}

impl Transport {
    /// Reads the transport header that `payload` starts with, unless it is a later fragment. `icmp` is
    /// the number of ICMP for the packet's IP version: the other version's is not ICMP there.
    fn of(proto: u8, icmp: u8, fragment_offset: u16, payload: &[u8]) -> Option<Self> {
        match fragment_offset {
            0 => {}
            1..MIN_FRAGMENT_OFFSET => return None,
            _ => return Some(Self::LaterFragment),
        }
        let least = match proto {
            ICMP | ICMP_V6 => 4,
            TCP => 20,
            UDP | IGMP => 8,
            SCTP => 12,
            _ => 0,
        };
        if payload.len() < least {
            return None;
        }
        Some(match proto {
            _ if proto == icmp => Self::Icmp(Icmp::of(proto, payload)),
            TCP => Self::Tcp {
                src_port: u16_at(payload, 0)?,
                dst_port: u16_at(payload, 2)?,
                first_syn: payload[13] & 0x12 == 0x02,
            },
            UDP | SCTP => Self::Datagram {
                src_port: u16_at(payload, 0)?,
                dst_port: u16_at(payload, 2)?,
            },
            _ => Self::Other,
        })
    }
}

impl Icmp {
    fn of(proto: u8, payload: &[u8]) -> Self {
        if payload.len() < 8 {
            return Self::Other;
        }
        let id = || u16_at(payload, 4).unwrap_or_default();
        match (proto, payload[0], payload[1]) {
            (ICMP, 8, 0) | (ICMP_V6, 128, 0) => Self::Request { id: id() },
            (ICMP, 0, 0) | (ICMP_V6, 129, 0) => Self::Reply { id: id() },
            // Destination unreachable, time exceeded, parameter problem. (Go has 18 for the last,
            // but it is 12 in RFC 792.)
            (ICMP, 3 | 11 | 12, _) => Self::Error {
                quoted: Quoted::v4(&payload[8..]),
            },
            // Destination unreachable, packet too big, time exceeded, parameter problem.
            (ICMP_V6, 1..=4, _) => Self::Error {
                quoted: Quoted::v6(&payload[8..]),
            },
            _ => Self::Other,
        }
    }
}

impl Quoted {
    /// The quoted start of an IPv4 packet: its header and at least 8 bytes after it, which an
    /// error carries.
    fn v4(packet: &[u8]) -> Option<Self> {
        let header: &[u8; 20] = packet.first_chunk()?;
        if header[0] >> 4 != 4 || u16_at(header, 6)? & 0x1fff != 0 {
            return None;
        }
        let rest = packet.get(usize::from(header[0] & 0x0f) * 4..)?;
        Self::with_ports(
            IpAddr::from(*header[12..].first_chunk::<4>()?),
            IpAddr::from(*header[16..].first_chunk::<4>()?),
            header[9],
            ICMP,
            rest,
        )
    }

    fn v6(packet: &[u8]) -> Option<Self> {
        let header: &[u8; 40] = packet.first_chunk()?;
        if header[0] >> 4 != 6 {
            return None;
        }
        let mut proto = header[6];
        let mut rest = &packet[40..];
        if proto == FRAGMENT_V6 {
            let (fragment, after) = rest.split_first_chunk::<8>()?;
            if u16_at(fragment, 2)? >> 3 != 0 {
                return None;
            }
            proto = fragment[0];
            rest = after;
        }
        Self::with_ports(
            IpAddr::from(*header[8..].first_chunk::<16>()?),
            IpAddr::from(*header[24..].first_chunk::<16>()?),
            proto,
            ICMP_V6,
            rest,
        )
    }

    fn with_ports(src: IpAddr, dst: IpAddr, proto: u8, icmp: u8, rest: &[u8]) -> Option<Self> {
        let (src_port, dst_port) = match proto {
            TCP | UDP | SCTP => (u16_at(rest, 0)?, u16_at(rest, 2)?),
            _ if proto == icmp => match Icmp::of(proto, rest.get(..8)?) {
                Icmp::Request { id } => (id, id),
                _ => return None,
            },
            _ => return None,
        };
        Some(Self {
            src,
            dst,
            proto,
            src_port,
            dst_port,
        })
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

#[cfg(test)]
mod tests {
    use etherparse::{Icmpv4Type, Icmpv6Type, PacketBuilder, icmpv4, icmpv6};
    use proptest::prelude::*;

    use super::*;

    const V4: ([u8; 4], [u8; 4]) = ([9, 9, 9, 9], [100, 64, 0, 1]);
    const V6: ([u8; 16], [u8; 16]) = ([0x20; 16], [0xfd; 16]);

    fn v4(proto: u8, fragment: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x45, 0];
        out.extend_from_slice(&(20 + payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&fragment.to_be_bytes());
        out.extend_from_slice(&[64, proto, 0, 0]);
        out.extend_from_slice(&V4.0);
        out.extend_from_slice(&V4.1);
        out.extend_from_slice(payload);
        out
    }

    fn v6(proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x60, 0, 0, 0];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&[proto, 64]);
        out.extend_from_slice(&V6.0);
        out.extend_from_slice(&V6.1);
        out.extend_from_slice(payload);
        out
    }

    /// An IPv6 fragment at `offset`, in blocks of 8 bytes.
    fn v6_fragment(proto: u8, offset: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![proto, 0];
        out.extend_from_slice(&(offset << 3 | 1).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(payload);
        v6(FRAGMENT_V6, &out)
    }

    fn transport(packet: &[u8]) -> Option<Transport> {
        Header::of(packet).map(|header| header.transport)
    }

    /// Ports 53 and 40000, and a SYN for TCP.
    fn payload(proto: u8) -> Vec<u8> {
        let mut out = vec![0, 53, 0x9c, 0x40];
        out.resize(if proto == TCP { 20 } else { 12 }, 0);
        if proto == TCP {
            out[13] = 0x02;
        }
        out
    }

    /// Each IP version has an ICMP of its own: the other's number is not ICMP there.
    #[test]
    fn icmp_of_the_other_ip_version_is_not_a_reply() {
        let echo_reply_v6 = [129, 0, 0, 0, 0, 0, 0, 0];
        let in_v4 = Header::of(&v4(ICMP_V6, 0, &echo_reply_v6)).unwrap();
        assert_eq!(in_v4.transport, Transport::Other);
        let in_v6 = Header::of(&v6(ICMP, &[0; 8])).unwrap();
        assert_eq!(in_v6.transport, Transport::Other);
    }

    /// An error quotes the start of the packet it is about, which is read with its ports.
    #[test]
    fn an_icmp_error_says_what_it_is_about() {
        let sent = v4(UDP, 0, &payload(UDP));
        let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
        error.extend_from_slice(&sent[..28]);
        let quoted = Quoted {
            src: V4.0.into(),
            dst: V4.1.into(),
            proto: UDP,
            src_port: 53,
            dst_port: 40000,
        };
        let expected = Transport::Icmp(Icmp::Error {
            quoted: Some(quoted),
        });
        assert_eq!(transport(&v4(ICMP, 0, &error)), Some(expected));

        let sent = v6(UDP, &payload(UDP));
        let mut error = vec![1, 4, 0, 0, 0, 0, 0, 0];
        error.extend_from_slice(&sent[..48]);
        let quoted = Quoted {
            src: V6.0.into(),
            dst: V6.1.into(),
            ..quoted
        };
        let expected = Transport::Icmp(Icmp::Error {
            quoted: Some(quoted),
        });
        assert_eq!(transport(&v6(ICMP_V6, &error)), Some(expected));

        // Cut short before the ports: about nothing that can be told.
        let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
        error.extend_from_slice(&v4(UDP, 0, &payload(UDP))[..22]);
        let expected = Transport::Icmp(Icmp::Error { quoted: None });
        assert_eq!(transport(&v4(ICMP, 0, &error)), Some(expected));
    }

    #[test]
    fn fragments_carry_the_identification() {
        let payload = payload(UDP);
        assert_eq!(Header::of(&v4(UDP, 0, &payload)).unwrap().fragment, None);
        // The helper's identification is 0 for IPv4 and 1 for IPv6.
        assert_eq!(
            Header::of(&v4(UDP, 0x2000, &payload)).unwrap().fragment,
            Some(0)
        );
        let later = v4(UDP, MIN_FRAGMENT_OFFSET, &payload);
        assert_eq!(Header::of(&later).unwrap().fragment, Some(0));
        let first_v6 = v6_fragment(UDP, 0, &payload);
        assert_eq!(Header::of(&first_v6).unwrap().fragment, Some(1));
    }

    #[test]
    fn addresses_and_ports_are_read() {
        for (proto, packets) in [TCP, UDP, SCTP].map(|proto| {
            let payload = payload(proto);
            let first = v4(proto, 0x2000, &payload);
            let first_v6 = v6_fragment(proto, 0, &payload);
            let whole = (v4(proto, 0, &payload), v6(proto, &payload));
            (proto, [whole.0, first, whole.1, first_v6])
        }) {
            for (at, packet) in packets.iter().enumerate() {
                let header = Header::of(packet).unwrap();
                let (src, dst) = match at {
                    0 | 1 => (V4.0.into(), V4.1.into()),
                    _ => (V6.0.into(), V6.1.into()),
                };
                assert_eq!((header.src, header.dst), (src, dst));
                assert_eq!((header.proto, header.dst_port()), (proto, 40000));
                let (src_port, dst_port) = (53, 40000);
                let expected = match proto {
                    TCP => Transport::Tcp {
                        src_port,
                        dst_port,
                        first_syn: true,
                    },
                    _ => Transport::Datagram { src_port, dst_port },
                };
                assert_eq!(header.transport, expected);
            }
        }
    }

    #[test]
    fn a_first_fragment_too_short_for_its_header_is_dropped() {
        for proto in [TCP, UDP, SCTP, ICMP] {
            assert_eq!(transport(&v4(proto, 0x2000, &[0; 3])), None);
        }
        assert_eq!(transport(&v4(TCP, 0x2000, &[0; 16])), None);
        assert_eq!(transport(&v6_fragment(TCP, 0, &[0; 16])), None);
        assert_eq!(transport(&v6(FRAGMENT_V6, &[0; 7])), None);
    }

    #[test]
    fn a_later_fragment_that_could_rewrite_the_header_is_dropped() {
        for offset in 1..MIN_FRAGMENT_OFFSET {
            assert_eq!(transport(&v4(TCP, offset, &[0; 64])), None);
            assert_eq!(transport(&v6_fragment(TCP, offset, &[0; 64])), None);
        }
        let later = Some(Transport::LaterFragment);
        let offset = MIN_FRAGMENT_OFFSET;
        assert_eq!(transport(&v4(TCP, offset, &[0; 64])), later);
        assert_eq!(transport(&v6_fragment(TCP, offset, &[0; 64])), later);
    }

    #[test]
    fn icmp_replies_and_errors_are_told_from_requests() {
        use icmpv4::{DestUnreachableHeader, ParameterProblemHeader, TimeExceededCode};
        let echo = etherparse::IcmpEchoHeader { id: 1, seq: 1 };
        let error = Icmp::Error { quoted: None };
        for (kind, icmp) in [
            (Icmpv4Type::EchoReply(echo), Icmp::Reply { id: 1 }),
            (Icmpv4Type::EchoRequest(echo), Icmp::Request { id: 1 }),
            (
                Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port),
                error,
            ),
            (
                Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit),
                error,
            ),
            (
                Icmpv4Type::ParameterProblem(ParameterProblemHeader::BadLength),
                error,
            ),
        ] {
            let mut packet = Vec::new();
            PacketBuilder::ipv4(V4.0, V4.1, 64)
                .icmpv4(kind.clone())
                .write(&mut packet, &[])
                .unwrap();
            let expected = Some(Transport::Icmp(icmp));
            assert_eq!(transport(&packet), expected, "{kind:?}");
        }
        for (kind, icmp) in [
            (Icmpv6Type::EchoReply(echo), Icmp::Reply { id: 1 }),
            (Icmpv6Type::EchoRequest(echo), Icmp::Request { id: 1 }),
            (
                Icmpv6Type::DestinationUnreachable(icmpv6::DestUnreachableCode::Port),
                error,
            ),
            (Icmpv6Type::PacketTooBig { mtu: 1280 }, error),
            (
                Icmpv6Type::TimeExceeded(icmpv6::TimeExceededCode::HopLimitExceeded),
                error,
            ),
            (
                Icmpv6Type::ParameterProblem(icmpv6::ParameterProblemHeader {
                    code: icmpv6::ParameterProblemCode::ErroneousHeaderField,
                    pointer: 0,
                }),
                error,
            ),
        ] {
            let mut packet = Vec::new();
            PacketBuilder::ipv6(V6.0, V6.1, 64)
                .icmpv6(kind)
                .write(&mut packet, &[])
                .unwrap();
            let expected = Some(Transport::Icmp(icmp));
            assert_eq!(transport(&packet), expected, "{kind:?}");
        }
    }

    #[test]
    fn what_is_cut_off_is_dropped() {
        for packet in [v4(UDP, 0, &payload(UDP)), v6(UDP, &payload(UDP))] {
            for len in 0..packet.len() {
                assert_eq!(Header::of(&packet[..len]), None);
            }
        }
    }

    proptest! {
        #[test]
        fn anything_can_be_read(mut packet: Vec<u8>, version in 4u8..7) {
            if let Some(first) = packet.first_mut() {
                *first = version << 4 | *first & 0x0f;
            }
            let _ = Header::of(&packet);
        }
    }
}
