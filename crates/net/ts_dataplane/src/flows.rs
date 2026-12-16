//! Replies to what this node sent, which the packet filter lets in before its rules, as Go's
//! `wgengine/filter` does (`runIn4`, `runIn6` and `RunOut`): ICMP echo replies and errors, TCP
//! segments other than a connection's first SYN, and UDP from an address and port this node sent to.
//!
//! The rules from control name only tailnet sources, so without this nothing from beyond the
//! tailnet, such as a reply through an exit node or a subnet router, gets in.

use std::{collections::HashMap, net::IpAddr};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};

/// How many UDP flows are remembered, as Go's `lruMax`; the least recently used is forgotten.
const KEPT: usize = 512;

/// A UDP flow as the reply to it looks: its source is where this node sent to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Flow {
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

/// The UDP flows this node sent recently.
#[derive(Default)]
pub struct Flows {
    /// Each flow and when it was last used, counted in packets.
    used: HashMap<Flow, u64>,
    clock: u64,
}

impl Flows {
    /// Notes a packet this node sends: a UDP one starts or refreshes its flow.
    pub fn sent(&mut self, packet: &[u8]) {
        let Some(parsed) = Parsed::of(packet) else {
            return;
        };
        let Transport::Udp { src_port, dst_port } = parsed.transport else {
            return;
        };
        let flow = Flow {
            src: parsed.dst,
            src_port: dst_port,
            dst: parsed.src,
            dst_port: src_port,
        };
        self.clock += 1;
        if self.used.len() >= KEPT && !self.used.contains_key(&flow) {
            let oldest = self.used.iter().min_by_key(|(_, at)| **at).map(|(f, _)| *f);
            if let Some(oldest) = oldest {
                self.used.remove(&oldest);
            }
        }
        self.used.insert(flow, self.clock);
    }

    /// Whether a packet that arrived is a reply to what this node sent, so it is let in whatever the
    /// rules say.
    pub fn is_reply(&mut self, packet: &[u8]) -> bool {
        let Some(parsed) = Parsed::of(packet) else {
            return false;
        };
        match parsed.transport {
            Transport::Icmp { reply_or_error } => reply_or_error,
            Transport::Tcp { first_syn } => !first_syn,
            Transport::Udp { src_port, dst_port } => {
                let flow = Flow {
                    src: parsed.src,
                    src_port,
                    dst: parsed.dst,
                    dst_port,
                };
                self.clock += 1;
                match self.used.get_mut(&flow) {
                    Some(at) => {
                        *at = self.clock;
                        true
                    }
                    None => false,
                }
            }
            Transport::Other => false,
        }
    }
}

enum Transport {
    /// Go's `IsEchoResponse() || IsError()`: an echo reply, or destination unreachable or time
    /// exceeded.
    Icmp {
        reply_or_error: bool,
    },
    /// Go's `IsTCPSyn()`: SYN without ACK, which only a new connection starts with.
    Tcp {
        first_syn: bool,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    Other,
}

struct Parsed {
    src: IpAddr,
    dst: IpAddr,
    transport: Transport,
}

impl Parsed {
    fn of(packet: &[u8]) -> Option<Self> {
        let sliced = SlicedPacket::from_ip(packet).ok()?;
        let (src, dst): (IpAddr, IpAddr) = match &sliced.net {
            Some(NetSlice::Ipv4(ip)) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
            ),
            Some(NetSlice::Ipv6(ip)) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
            ),
            _ => return None,
        };
        let transport = match &sliced.transport {
            Some(TransportSlice::Icmpv4(icmp)) => Transport::Icmp {
                // Echo reply, destination unreachable, time exceeded.
                reply_or_error: matches!(icmp.type_u8(), 0 | 3 | 11),
            },
            Some(TransportSlice::Icmpv6(icmp)) => Transport::Icmp {
                // Echo reply, destination unreachable, time exceeded.
                reply_or_error: matches!(icmp.type_u8(), 129 | 1 | 3),
            },
            Some(TransportSlice::Tcp(tcp)) => Transport::Tcp {
                first_syn: tcp.syn() && !tcp.ack(),
            },
            Some(TransportSlice::Udp(udp)) => Transport::Udp {
                src_port: udp.source_port(),
                dst_port: udp.destination_port(),
            },
            _ => Transport::Other,
        };
        Some(Self {
            src,
            dst,
            transport,
        })
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const ME: [u8; 4] = [100, 64, 0, 1];
    const FAR: [u8; 4] = [9, 9, 9, 9];

    fn udp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src, dst, 64).udp(src_port, dst_port);
        let mut out = Vec::new();
        builder.write(&mut out, b"query").unwrap();
        out
    }

    fn tcp(src: [u8; 4], dst: [u8; 4], syn: bool, ack: bool) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv4(src, dst, 64).tcp(443, 50000, 1, 1000);
        if syn {
            builder = builder.syn();
        }
        if ack {
            builder = builder.ack(1);
        }
        let mut out = Vec::new();
        builder.write(&mut out, &[]).unwrap();
        out
    }

    fn icmp(src: [u8; 4], dst: [u8; 4], kind: etherparse::Icmpv4Type) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src, dst, 64).icmpv4(kind);
        let mut out = Vec::new();
        builder.write(&mut out, &[]).unwrap();
        out
    }

    #[test]
    fn a_udp_reply_gets_in_only_to_the_flow_that_was_sent() {
        let mut flows = Flows::default();
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40000)));
        flows.sent(&udp(ME, FAR, 40000, 53));
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000)));
        // Another port of ours, another port of theirs, another address: not replies.
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40001)));
        assert!(!flows.is_reply(&udp(FAR, ME, 54, 40000)));
        assert!(!flows.is_reply(&udp([1, 1, 1, 1], ME, 53, 40000)));
    }

    #[test]
    fn the_least_recently_used_flow_is_forgotten() {
        let mut flows = Flows::default();
        for port in 0..KEPT as u16 {
            flows.sent(&udp(ME, FAR, 10000 + port, 53));
        }
        // The first is used again, so the second is the oldest when one more is sent.
        assert!(flows.is_reply(&udp(FAR, ME, 53, 10000)));
        flows.sent(&udp(ME, FAR, 20000, 53));
        assert_eq!(flows.used.len(), KEPT);
        assert!(flows.is_reply(&udp(FAR, ME, 53, 10000)));
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 10001)));
        assert!(flows.is_reply(&udp(FAR, ME, 53, 20000)));
    }

    #[test]
    fn tcp_gets_in_unless_it_opens_a_connection() {
        let mut flows = Flows::default();
        assert!(!flows.is_reply(&tcp(FAR, ME, true, false)));
        assert!(flows.is_reply(&tcp(FAR, ME, true, true)));
        assert!(flows.is_reply(&tcp(FAR, ME, false, true)));
    }

    #[test]
    fn icmp_replies_and_errors_get_in_but_not_requests() {
        use etherparse::{IcmpEchoHeader, Icmpv4Type, icmpv4::DestUnreachableHeader};
        let mut flows = Flows::default();
        let echo = IcmpEchoHeader { id: 1, seq: 1 };
        assert!(flows.is_reply(&icmp(FAR, ME, Icmpv4Type::EchoReply(echo))));
        assert!(!flows.is_reply(&icmp(FAR, ME, Icmpv4Type::EchoRequest(echo))));
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        assert!(flows.is_reply(&icmp(FAR, ME, unreachable)));
    }

    #[test]
    fn what_is_not_ip_is_not_a_reply() {
        let mut flows = Flows::default();
        flows.sent(b"not a packet");
        assert!(!flows.is_reply(b"not a packet"));
        assert!(flows.used.is_empty());
    }
}
