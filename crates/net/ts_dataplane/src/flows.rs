//! Replies to what this node sent, which the packet filter lets in before its rules, as Go's
//! `wgengine/filter` does (`runIn4`, `runIn6` and `RunOut`): ICMP echo replies and errors, TCP
//! segments other than a connection's first SYN, UDP and SCTP from an address and port this node sent
//! to, and later fragments, without which a large reply would not be whole.
//!
//! The rules from control name only tailnet sources, so without this nothing from beyond the
//! tailnet, such as a reply through an exit node or a subnet router, gets in.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
};

use crate::header::{Header, Transport};

/// How many flows are remembered, as Go's `lruMax`; the least recently used is forgotten.
const KEPT: usize = 512;

/// The one link-local address that is worth sending to, as Go's `gcpDNSAddr`.
const CLOUD_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// A UDP or SCTP flow as the reply to it looks: its source is where this node sent to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Flow {
    proto: u8,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

/// The UDP and SCTP flows this node sent recently.
#[derive(Default)]
pub struct Flows {
    /// Each flow and when it was last used, counted in packets.
    used: HashMap<Flow, u64>,
    clock: u64,
}

impl Flows {
    /// Notes a packet this node sends: a UDP or SCTP one starts or refreshes its flow.
    pub fn sent(&mut self, packet: &Header) {
        let Transport::Datagram { src_port, dst_port } = packet.transport else {
            return;
        };
        // Go's filter drops these on their way out, so they do not push out others here either.
        if goes_nowhere(packet.dst) {
            return;
        }
        let flow = Flow {
            proto: packet.proto,
            src: packet.dst,
            src_port: dst_port,
            dst: packet.src,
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
    pub fn is_reply(&mut self, packet: &Header) -> bool {
        match packet.transport {
            Transport::Icmp { reply_or_error } => reply_or_error,
            Transport::Tcp { first_syn, .. } => !first_syn,
            Transport::Datagram { src_port, dst_port } => {
                let flow = Flow {
                    proto: packet.proto,
                    src: packet.src,
                    src_port,
                    dst: packet.dst,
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
            // Useless without the first, which is checked, so the receiver throws it away then.
            Transport::LaterFragment => true,
            Transport::Other => false,
        }
    }
}

/// Multicast and link-local addresses, which no tailnet routes.
pub fn goes_nowhere(addr: IpAddr) -> bool {
    let link_local = match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    addr.is_multicast() || link_local && addr != CLOUD_DNS
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const ME: [u8; 4] = [100, 64, 0, 1];
    const FAR: [u8; 4] = [9, 9, 9, 9];

    fn udp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Header {
        let builder = PacketBuilder::ipv4(src, dst, 64).udp(src_port, dst_port);
        let mut out = Vec::new();
        builder.write(&mut out, b"query").unwrap();
        Header::of(&out).unwrap()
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
    fn sctp_flows_are_remembered_apart_from_udp() {
        let sctp = |packet: Header| Header {
            proto: 132,
            ..packet
        };
        let mut flows = Flows::default();
        flows.sent(&sctp(udp(ME, FAR, 40000, 53)));
        assert!(flows.is_reply(&sctp(udp(FAR, ME, 53, 40000))));
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40000)));
    }

    #[test]
    fn what_goes_nowhere_takes_no_room() {
        let mut flows = Flows::default();
        flows.sent(&udp(ME, [224, 0, 0, 251], 5353, 5353));
        flows.sent(&udp(ME, [169, 254, 3, 4], 40000, 53));
        assert!(flows.used.is_empty());
        flows.sent(&udp(ME, [169, 254, 169, 254], 40000, 53));
        assert_eq!(flows.used.len(), 1);
    }
}
