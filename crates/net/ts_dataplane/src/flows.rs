//! Replies to what this node sent, which the packet filter lets in before its rules: connection
//! tracking keyed on the protocol, addresses and ports of each flow.
//!
//! Go's `wgengine/filter` (`runIn4`, `runIn6`) lets in every TCP segment but a connection's first
//! SYN, every ICMP reply and error, and every later fragment, whatever its destination. Through an
//! exit node or a subnet router, a peer could then send such packets anywhere, as the node
//! (brianmacy/tailscale-rs#25). Here a packet gets in before the rules only if it belongs to a
//! flow that this node sent: TCP, UDP and SCTP from the address and port it sent to, an echo reply
//! to its request, an ICMP error about a packet it sent, and the later fragments of a packet whose
//! first fragment got in.
//!
//! The rules from control name only tailnet sources, so without this nothing from beyond the
//! tailnet, such as a reply through an exit node or a subnet router, gets in.
//!
//! A flow is forgotten once it has been idle too long, and a flow that a peer opened (one whose
//! first packet the rules let in) is forgotten when the rules change, so that a peer whose access
//! was taken away does not keep it on what it opened before (brianmacy/tailscale-rs#28). Flows that
//! this node opened outlast rule changes, as Go's filter keeps its state (`shareStateWith`): the
//! rules were never asked about them.

use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use crate::header::{Header, Icmp, Quoted, Transport};

/// How many flows are remembered; the least recently used is forgotten. Go remembers 512 UDP
/// flows (`lruMax`), but here TCP connections count too.
const KEPT: usize = 16384;

/// How many fragmented packets are remembered whose first fragment got in.
const FRAGMENTS_KEPT: usize = 512;

/// How long a TCP flow is remembered once idle: the least that RFC 5382 (REQ-5) asks of a NAT for
/// an established connection.
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);

/// How long any other flow is remembered once idle: what RFC 4787 (REQ-5) recommends for UDP.
const DATAGRAM_IDLE: Duration = Duration::from_secs(5 * 60);

/// The TCP protocol number.
const TCP: u8 = 6;

/// The one link-local address that is worth sending to, as Go's `gcpDNSAddr`.
const CLOUD_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// A flow as the reply to it looks: its source is where this node sent to. For ICMP echo, both
/// ports are the identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Flow {
    proto: u8,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

impl Flow {
    /// The flow of a packet that arrived.
    fn of(packet: &Header, src_port: u16, dst_port: u16) -> Self {
        Flow {
            proto: packet.proto,
            src: packet.src,
            src_port,
            dst: packet.dst,
            dst_port,
        }
    }

    /// The flow that replies to a packet this node sent belong to.
    fn reply_to(packet: &Header, src_port: u16, dst_port: u16) -> Self {
        Flow {
            proto: packet.proto,
            src: packet.dst,
            src_port: dst_port,
            dst: packet.src,
            dst_port: src_port,
        }
    }

    /// The flow that replies to the packet an ICMP error quotes belong to.
    fn reply_to_quoted(quoted: &Quoted) -> Self {
        Flow {
            proto: quoted.proto,
            src: quoted.dst,
            src_port: quoted.dst_port,
            dst: quoted.src,
            dst_port: quoted.src_port,
        }
    }
}

/// A fragmented packet whose first fragment got in.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Fragmented {
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
}

/// What is known of a remembered flow.
#[derive(Clone, Copy, Debug)]
struct Use {
    /// When a packet of it was last seen.
    last: Instant,
    /// Whether a peer opened it, so that the rules let it in.
    by_peer: bool,
}

/// Keys remembered until `kept` others have been used since.
struct Lru<K, V = ()> {
    used: HashMap<K, (u64, V)>,
    by_age: BTreeMap<u64, K>,
    clock: u64,
    kept: usize,
}

impl<K: Copy + Eq + Hash, V> Lru<K, V> {
    fn new(kept: usize) -> Self {
        Self {
            used: HashMap::new(),
            by_age: BTreeMap::new(),
            clock: 0,
            kept,
        }
    }

    /// Remembers `key` as the most recently used, with `value` if it was not remembered yet.
    fn insert(&mut self, key: K, value: V) -> &mut V {
        if self.touch(&key).is_none() {
            if self.used.len() >= self.kept
                && let Some((_, oldest)) = self.by_age.pop_first()
            {
                self.used.remove(&oldest);
            }
            self.clock += 1;
            self.used.insert(key, (self.clock, value));
            self.by_age.insert(self.clock, key);
        }
        &mut self.used.get_mut(&key).expect("just inserted").1
    }

    /// What is remembered of `key`, which makes it the most recently used.
    fn touch(&mut self, key: &K) -> Option<&mut V> {
        let (at, value) = self.used.get_mut(key)?;
        self.by_age.remove(at);
        self.clock += 1;
        *at = self.clock;
        self.by_age.insert(self.clock, *key);
        Some(value)
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.used.get(key).map(|(_, value)| value)
    }

    fn remove(&mut self, key: &K) {
        if let Some((at, _)) = self.used.remove(key) {
            self.by_age.remove(&at);
        }
    }

    /// Forgets every key for which `forget` is true.
    fn forget(&mut self, mut forget: impl FnMut(&V) -> bool) {
        let by_age = &mut self.by_age;
        self.used.retain(|_, (at, value)| {
            let keep = !forget(value);
            if !keep {
                by_age.remove(at);
            }
            keep
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.used.len()
    }
}

/// The flows this node sent recently.
pub struct Flows {
    flows: Lru<Flow, Use>,
    fragments: Lru<Fragmented>,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            flows: Lru::new(KEPT),
            fragments: Lru::new(FRAGMENTS_KEPT),
        }
    }
}

impl Flows {
    /// Notes a packet this node sends: a TCP, UDP or SCTP packet, or an echo request, starts or
    /// refreshes its flow.
    pub fn sent(&mut self, packet: &Header, now: Instant) {
        let (src_port, dst_port) = match packet.transport {
            Transport::Tcp {
                src_port, dst_port, ..
            }
            | Transport::Datagram { src_port, dst_port } => (src_port, dst_port),
            Transport::Icmp(Icmp::Request { id }) => (id, id),
            _ => return,
        };
        // Go's filter drops these on their way out, so they do not push out others here either.
        if goes_nowhere(packet.dst) {
            return;
        }
        let flow = Flow::reply_to(packet, src_port, dst_port);
        let fresh = Use {
            last: now,
            by_peer: false,
        };
        // A flow that went idle is opened anew, here by this node.
        if self
            .flows
            .get(&flow)
            .is_some_and(|known| idle(&flow, known, now))
        {
            self.flows.remove(&flow);
        }
        self.flows.insert(flow, fresh).last = now;
    }

    /// Whether a packet that arrived is a reply to what this node sent, so it is let in whatever the
    /// rules say.
    pub fn is_reply(&mut self, packet: &Header, now: Instant) -> bool {
        match packet.transport {
            // A new connection is for the rules, even on the ports of one that was.
            Transport::Tcp {
                first_syn: true, ..
            } => false,
            Transport::Tcp {
                src_port, dst_port, ..
            }
            | Transport::Datagram { src_port, dst_port } => {
                self.refresh(Flow::of(packet, src_port, dst_port), now)
            }
            Transport::Icmp(Icmp::Reply { id }) => self.refresh(Flow::of(packet, id, id), now),
            // The error may come from a router on the way, but it must be about what this node sent.
            Transport::Icmp(Icmp::Error {
                quoted: Some(quoted),
            }) => {
                let flow = Flow::reply_to_quoted(&quoted);
                packet.dst == quoted.src
                    && self
                        .flows
                        .get(&flow)
                        .is_some_and(|known| !idle(&flow, known, now))
            }
            Transport::LaterFragment => packet
                .fragment
                .is_some_and(|id| self.fragments.touch(&Fragmented::of(packet, id)).is_some()),
            Transport::Icmp(_) | Transport::Other => false,
        }
    }

    /// Whether `flow` is remembered and not idle, which makes it used now.
    fn refresh(&mut self, flow: Flow, now: Instant) -> bool {
        let Some(known) = self.flows.touch(&flow) else {
            return false;
        };
        if idle(&flow, known, now) {
            self.flows.remove(&flow);
            return false;
        }
        known.last = now;
        true
    }

    /// Forgets the flows that peers opened: the rules that let them in have changed.
    pub fn rules_changed(&mut self) {
        self.flows.forget(|known| known.by_peer);
    }

    /// Notes a packet that got in: if it is the first fragment of a packet, its later fragments
    /// may follow. If the rules let it in, rather than as a reply, the flow it opens is a peer's;
    /// a reply leaves its flow as this node's (brianmacy/tailscale-rs#30).
    pub fn let_in(&mut self, packet: &Header, now: Instant, by_rules: bool) {
        if let Some(id) = packet.fragment
            && packet.transport != Transport::LaterFragment
        {
            self.fragments.insert(Fragmented::of(packet, id), ());
        }
        if !by_rules {
            return;
        }
        let flow = match packet.transport {
            Transport::Tcp {
                src_port, dst_port, ..
            }
            | Transport::Datagram { src_port, dst_port } => Flow::of(packet, src_port, dst_port),
            _ => return,
        };
        if goes_nowhere(packet.src) {
            return;
        }
        let known = self.flows.insert(
            flow,
            Use {
                last: now,
                by_peer: true,
            },
        );
        known.last = now;
        known.by_peer = true;
    }
}

impl Fragmented {
    fn of(packet: &Header, id: u32) -> Self {
        Fragmented {
            proto: packet.proto,
            src: packet.src,
            dst: packet.dst,
            id,
        }
    }
}

/// Whether `known` has been idle too long to be a flow still.
fn idle(flow: &Flow, known: &Use, now: Instant) -> bool {
    let timeout = if flow.proto == TCP {
        TCP_IDLE
    } else {
        DATAGRAM_IDLE
    };
    now.saturating_duration_since(known.last) >= timeout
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
    use etherparse::{IcmpEchoHeader, Icmpv4Type, PacketBuilder, icmpv4::DestUnreachableHeader};

    use super::*;

    const ME: [u8; 4] = [100, 64, 0, 1];
    const PEER: [u8; 4] = [100, 64, 0, 2];
    const FAR: [u8; 4] = [9, 9, 9, 9];

    fn read(packet: &[u8]) -> Header {
        Header::of(packet).unwrap()
    }

    fn udp_bytes(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src, dst, 64).udp(src_port, dst_port);
        let mut out = Vec::new();
        builder.write(&mut out, b"query").unwrap();
        out
    }

    fn udp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Header {
        read(&udp_bytes(src, dst, src_port, dst_port))
    }

    /// A TCP segment that is not a connection's first SYN.
    fn ack(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Header {
        let builder = PacketBuilder::ipv4(src, dst, 64)
            .tcp(src_port, dst_port, 1, 1024)
            .ack(1);
        let mut out = Vec::new();
        builder.write(&mut out, &[]).unwrap();
        read(&out)
    }

    /// A connection's first SYN.
    fn syn(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Header {
        let builder = PacketBuilder::ipv4(src, dst, 64)
            .tcp(src_port, dst_port, 1, 1024)
            .syn();
        let mut out = Vec::new();
        builder.write(&mut out, &[]).unwrap();
        read(&out)
    }

    fn icmp(src: [u8; 4], dst: [u8; 4], kind: Icmpv4Type, payload: &[u8]) -> Header {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .icmpv4(kind)
            .write(&mut out, payload)
            .unwrap();
        read(&out)
    }

    /// A fragment of an IPv4 UDP packet with identification `id`: the first, or a later one.
    fn fragment(src: [u8; 4], dst: [u8; 4], id: u16, first: bool) -> Header {
        let mut out = udp_bytes(src, dst, 53, 40000);
        out[4..6].copy_from_slice(&id.to_be_bytes());
        let flags: u16 = if first { 0x2000 } else { 100 };
        out[6..8].copy_from_slice(&flags.to_be_bytes());
        read(&out)
    }

    #[test]
    fn a_udp_reply_gets_in_only_to_the_flow_that_was_sent() {
        let now = Instant::now();
        let mut flows = Flows::default();
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40000), now));
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000), now));
        // Another port of ours, another port of theirs, another address: not replies.
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40001), now));
        assert!(!flows.is_reply(&udp(FAR, ME, 54, 40000), now));
        assert!(!flows.is_reply(&udp([1, 1, 1, 1], ME, 53, 40000), now));
    }

    /// A TCP segment gets in before the rules only on a connection this node sent on: a peer can't
    /// push ACKs or RSTs through an exit node to anywhere it likes (brianmacy/tailscale-rs#25).
    #[test]
    fn tcp_gets_in_only_on_a_connection_that_was_sent() {
        let now = Instant::now();
        let mut flows = Flows::default();
        assert!(!flows.is_reply(&ack(PEER, FAR, 40000, 443), now));
        assert!(!flows.is_reply(&ack(FAR, ME, 443, 40000), now));
        flows.sent(&ack(ME, FAR, 40000, 443), now);
        assert!(flows.is_reply(&ack(FAR, ME, 443, 40000), now));
        assert!(!flows.is_reply(&ack(FAR, ME, 443, 40001), now));
        assert!(!flows.is_reply(&ack(PEER, FAR, 40000, 443), now));
        // A connection that a peer opened to this node: once this node answers, the rest is in.
        flows.sent(&ack(ME, PEER, 22, 50000), now);
        assert!(flows.is_reply(&ack(PEER, ME, 50000, 22), now));
    }

    /// A new connection on the ports of one that was goes to the rules (brianmacy/tailscale-rs#28).
    #[test]
    fn a_first_syn_is_never_a_reply() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.sent(&ack(ME, PEER, 22, 50000), now);
        assert!(flows.is_reply(&ack(PEER, ME, 50000, 22), now));
        assert!(!flows.is_reply(&syn(PEER, ME, 50000, 22), now));
    }

    /// Flows end once idle: UDP after minutes, TCP after hours (brianmacy/tailscale-rs#28).
    #[test]
    fn idle_flows_are_forgotten() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        flows.sent(&ack(ME, FAR, 40000, 443), now);
        // Each packet keeps its flow going.
        let later = now + DATAGRAM_IDLE / 2;
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000), later));
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000), later + DATAGRAM_IDLE / 2));
        let idle = later + DATAGRAM_IDLE / 2 + DATAGRAM_IDLE;
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40000), idle));
        assert!(flows.is_reply(&ack(FAR, ME, 443, 40000), idle));
        assert!(!flows.is_reply(&ack(FAR, ME, 443, 40000), idle + TCP_IDLE));
        // An ICMP error about a flow that went idle is not let in either.
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        let sent = udp_bytes(ME, FAR, 40001, 53);
        flows.sent(&read(&sent), now);
        let error = icmp([192, 0, 2, 1], ME, unreachable, &sent);
        assert!(flows.is_reply(&error, now));
        assert!(!flows.is_reply(&error, now + DATAGRAM_IDLE));
        // Sending again opens it anew.
        flows.sent(&udp(ME, FAR, 40000, 53), idle);
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000), idle));
    }

    /// What the rules let a peer open ends when the rules change; what this node opened does not
    /// (brianmacy/tailscale-rs#28).
    #[test]
    fn new_rules_end_what_peers_opened() {
        let now = Instant::now();
        let mut flows = Flows::default();
        // A peer reaches this node, and through it the internet, as an exit node's client does.
        flows.let_in(&udp(PEER, ME, 50000, 53), now, true);
        flows.sent(&udp(ME, PEER, 53, 50000), now);
        flows.let_in(&udp(PEER, FAR, 50001, 443), now, true);
        // This node opens its own.
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        flows.sent(&ack(ME, PEER, 40001, 22), now);
        assert!(flows.is_reply(&udp(PEER, ME, 50000, 53), now));
        assert!(flows.is_reply(&udp(PEER, FAR, 50001, 443), now));

        flows.rules_changed();
        assert!(!flows.is_reply(&udp(PEER, ME, 50000, 53), now));
        assert!(!flows.is_reply(&udp(PEER, FAR, 50001, 443), now));
        assert!(flows.is_reply(&udp(FAR, ME, 53, 40000), now));
        assert!(flows.is_reply(&ack(PEER, ME, 22, 40001), now));
    }

    #[test]
    fn an_echo_reply_gets_in_only_after_its_request() {
        let now = Instant::now();
        let mut flows = Flows::default();
        let echo = |id| IcmpEchoHeader { id, seq: 1 };
        assert!(!flows.is_reply(&icmp(FAR, ME, Icmpv4Type::EchoReply(echo(7)), &[]), now));
        flows.sent(&icmp(ME, FAR, Icmpv4Type::EchoRequest(echo(7)), &[]), now);
        assert!(flows.is_reply(&icmp(FAR, ME, Icmpv4Type::EchoReply(echo(7)), &[]), now));
        assert!(!flows.is_reply(&icmp(FAR, ME, Icmpv4Type::EchoReply(echo(8)), &[]), now));
        assert!(!flows.is_reply(&icmp(PEER, FAR, Icmpv4Type::EchoReply(echo(7)), &[]), now));
    }

    #[test]
    fn an_icmp_error_gets_in_only_about_what_was_sent() {
        let now = Instant::now();
        let mut flows = Flows::default();
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        let sent = udp_bytes(ME, FAR, 40000, 53);
        let router = [192, 0, 2, 1];
        assert!(!flows.is_reply(&icmp(router, ME, unreachable.clone(), &sent), now));
        flows.sent(&read(&sent), now);
        assert!(flows.is_reply(&icmp(router, ME, unreachable.clone(), &sent), now));
        // About something else, or sent on to someone else: not in.
        let other = udp_bytes(ME, FAR, 40001, 53);
        assert!(!flows.is_reply(&icmp(router, ME, unreachable.clone(), &other), now));
        assert!(!flows.is_reply(&icmp(router, FAR, unreachable.clone(), &sent), now));
        // An error that quotes nothing readable.
        assert!(!flows.is_reply(&icmp(router, ME, unreachable, &[]), now));
    }

    #[test]
    fn later_fragments_get_in_only_after_their_first() {
        let now = Instant::now();
        let mut flows = Flows::default();
        assert!(!flows.is_reply(&fragment(PEER, FAR, 9, false), now));
        flows.let_in(&fragment(PEER, FAR, 9, true), now, true);
        assert!(flows.is_reply(&fragment(PEER, FAR, 9, false), now));
        assert!(!flows.is_reply(&fragment(PEER, FAR, 10, false), now));
        assert!(!flows.is_reply(&fragment(PEER, ME, 9, false), now));
        // A whole packet that got in leaves no room for fragments.
        flows.let_in(&udp(PEER, ME, 53, 40000), now, true);
        assert_eq!(flows.fragments.len(), 1);
    }

    #[test]
    fn the_least_recently_used_flow_is_forgotten() {
        let now = Instant::now();
        let mut flows = Flows {
            flows: Lru::new(4),
            fragments: Lru::new(4),
        };
        for port in 0..4 {
            flows.sent(&udp(ME, FAR, 10000 + port, 53), now);
        }
        // The first is used again, so the second is the oldest when one more is sent.
        assert!(flows.is_reply(&udp(FAR, ME, 53, 10000), now));
        flows.sent(&udp(ME, FAR, 20000, 53), now);
        assert_eq!(flows.flows.len(), 4);
        assert!(flows.is_reply(&udp(FAR, ME, 53, 10000), now));
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 10001), now));
        assert!(flows.is_reply(&udp(FAR, ME, 53, 20000), now));
    }

    #[test]
    fn sctp_flows_are_remembered_apart_from_udp() {
        let now = Instant::now();
        let sctp = |packet: Header| Header {
            proto: 132,
            ..packet
        };
        let mut flows = Flows::default();
        flows.sent(&sctp(udp(ME, FAR, 40000, 53)), now);
        assert!(flows.is_reply(&sctp(udp(FAR, ME, 53, 40000)), now));
        assert!(!flows.is_reply(&udp(FAR, ME, 53, 40000), now));
    }

    #[test]
    fn what_goes_nowhere_takes_no_room() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.sent(&udp(ME, [224, 0, 0, 251], 5353, 5353), now);
        flows.sent(&udp(ME, [169, 254, 3, 4], 40000, 53), now);
        assert_eq!(flows.flows.len(), 0);
        flows.sent(&udp(ME, [169, 254, 169, 254], 40000, 53), now);
        assert_eq!(flows.flows.len(), 1);
    }
}
