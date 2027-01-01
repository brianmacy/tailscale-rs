//! Replies to what this node sent, which the packet filter lets in before its rules: connection
//! tracking keyed on the protocol, addresses and ports of each flow.
//!
//! Go's `wgengine/filter` (`runIn4`, `runIn6`) lets in every TCP segment but a connection's first
//! SYN, every ICMP reply and error, and every later fragment, whatever its destination. Through an
//! exit node or a subnet router, a peer could then send such packets anywhere, as the node
//! (brianmacy/tailscale-rs#25). Here a packet gets in before the rules only if it belongs to a
//! flow that this node sent: TCP, UDP and SCTP from the address and port it sent to, an echo reply
//! to its request, an ICMP error about a packet it sent, from the peer that the packet went to, and the
//! later fragments of a packet whose first fragment got in.
//!
//! The rules from control name only tailnet sources, so without this nothing from beyond the
//! tailnet, such as a reply through an exit node or a subnet router, gets in.
//!
//! A flow is forgotten once it has been idle too long. Flows that this node opened outlast rule changes, as Go's
//! filter keeps its state (`shareStateWith`): the rules were never asked about them. A flow that a peer opened (one
//! that the rules let in) stays known as the peer's, but skips the rules only until they change. Then they are asked
//! again, whatever the far side sends meanwhile, so that a peer whose access was taken away does not keep it on what it
//! opened before (brianmacy/tailscale-rs#28).
//!
//! That holds when this node takes up such a flow itself, too, and the price is accepted (brianmacy/tailscale-rs#61):
//! where this node starts an exchange of its own on the same UDP ports as one that the peer once opened, which needs
//! fixed ports on both ends (such as NTP's 123 or IKE's 500), the replies are left to the rules. If those no longer let
//! the peer in, the replies are dropped for as long as the flow is remembered, which its own packets keep up. Nothing
//! that this node sees tells such an exchange from its service answering the peer late: both are a datagram on that
//! flow from this node after a silence, and only the socket that sent it knows. Go's filter lets both in, as it lets
//! in whatever answers a UDP flow that this node sent on, whatever the rules; that is what #28 closed. An exchange
//! from a port of its own, as most clients use, gets its replies.
//!
//! What this node sends includes what it forwards from beyond, as an exit node or a subnet router. So a packet to a
//! peer opens a flow only if it can't be part of one that the peer opened, as far as that can be told
//! ([`Flows::sent`]).

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    hash::Hash,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use ts_bart::RoutingTable;
use ts_tunnel::PeerId;

use crate::header::{Header, Icmp, Quoted, Transport};

/// How many flows are remembered of those that peers opened, as many of this node's own, and as many that it forwards
/// from beyond; the least recently used is forgotten.
/// Go remembers 512 UDP flows (`lruMax`), but here TCP connections count too.
const KEPT: usize = 16384;

/// How many fragmented packets are remembered whose first fragment got in.
const FRAGMENTS_KEPT: usize = 512;

/// How many of those may be one peer's, so that one peer can't push out the others' (#69): its own oldest goes.
const FRAGMENTS_PER_PEER: usize = FRAGMENTS_KEPT / 4;

/// How long a TCP flow is remembered once idle: the least that RFC 5382 (REQ-5) asks of a NAT for
/// an established connection.
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);

/// How long any other flow is remembered once idle: what RFC 4787 (REQ-5) recommends for UDP.
const DATAGRAM_IDLE: Duration = Duration::from_secs(5 * 60);

/// How long the later fragments of a packet may follow its first: how long RFC 8200 (section 4.5) lets a receiver wait
/// for them. RFC 1122 (section 3.3.2) has 60 to 120 s for IPv4.
const FRAGMENTS_FOLLOW: Duration = Duration::from_secs(60);

/// How many addresses are remembered whose flows were pushed out. Beyond that, it counts for all of the peer's that has
/// the most of them.
const LOST_KEPT: usize = 1024;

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

/// A flow that this node opened, or someone beyond it.
#[derive(Clone, Copy, Debug)]
struct Ours {
    /// When a packet of it was last seen.
    last: Instant,
    /// Whether it is certain that no peer opened it.
    certain: bool,
}

/// A flow that a peer opened.
#[derive(Clone, Copy, Debug)]
struct Peers {
    /// When a packet of it was last seen that got through.
    last: Instant,
    /// The rules that let it in last, by [`Flows::rules`]. `None` if they are not known to.
    rules: Option<u64>,
}

impl Peers {
    /// Whether `flow`, which this is known of, gets in under `rules` without asking them again.
    fn skips(&self, rules: u64, flow: &Flow, now: Instant) -> bool {
        self.rules == Some(rules) && !idle(flow, self.last, now)
    }
}

/// A packet whose first fragment got in.
#[derive(Clone, Copy, Debug)]
struct First {
    at: Instant,
    /// The peer that sent it.
    peer: PeerId,
    /// The rules that let it in, or `None` if it was a reply.
    rules: Option<u64>,
}

/// The first fragments that a peer has remembered.
#[derive(Default)]
struct OwnFragments {
    /// How many.
    kept: usize,
    /// Their keys, oldest first, each with its [`Lru::stamp`] when it was added. One whose stamp is no longer its
    /// entry's was used again since, or is gone; it is passed over.
    keys: VecDeque<(u64, Fragmented)>,
}

/// Why a packet is let in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grounds {
    /// It replies to what this node sent.
    Reply,
    /// It belongs to a flow of the peer's, which the current rules let in.
    Flow,
    /// The rules allow it.
    Rules,
}

/// What the remembered flows say of a packet that arrived.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Known {
    /// It is let in, and the rules need not be asked.
    LetIn(Grounds),
    /// It is let in, but the peer may have opened its flow. If the rules allow it, the flow counts as the peer's from
    /// then on, else it is a reply.
    Unsure,
    /// It is up to the rules.
    No,
}

/// Keys remembered until `kept` others have been used since.
struct Lru<K, V> {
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

    /// Remembers `key` with `value` as the most recently used. Returns the one that it pushed out.
    fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(known) = self.touch(&key) {
            *known = value;
            return None;
        }
        let pushed_out = if self.used.len() >= self.kept
            && let Some((_, oldest)) = self.by_age.pop_first()
        {
            self.used.remove(&oldest).map(|(_, value)| (oldest, value))
        } else {
            None
        };
        self.clock += 1;
        self.used.insert(key, (self.clock, value));
        self.by_age.insert(self.clock, key);
        pushed_out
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

    /// When `key` was last used, by this table's clock: unique to that use.
    fn stamp(&self, key: &K) -> Option<u64> {
        self.used.get(key).map(|(at, _)| *at)
    }

    fn remove(&mut self, key: &K) {
        if let Some((at, _)) = self.used.remove(key) {
            self.by_age.remove(&at);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.used.len()
    }
}

/// The flows this node sent or let in recently.
pub struct Flows {
    /// This node's own addresses: what it sends from others, it forwards.
    own: Vec<IpAddr>,
    /// Whose each address is: packets come from there only through that peer, and go there through it.
    sources: Arc<ts_bart::Table<ts_transport::PeerId>>,
    /// Goes up when the rules change.
    rules: u64,
    /// No flow is in more than one of these. Peers can't push out what isn't theirs, nor hosts beyond, as on a subnet
    /// router's LAN, what this node sent itself.
    ours: Lru<Flow, Ours>,
    /// Like `ours`, but forwarded from beyond.
    forwarded: Lru<Flow, Ours>,
    peers: Lru<Flow, Peers>,
    /// To which addresses and by which protocol a peer's flow may still be going on that was pushed out of `peers`, and
    /// until when.
    lost: HashMap<(IpAddr, u8), Instant>,
    /// The same for all addresses of a peer that had too many, as a subnet router can: only what goes to that peer is
    /// taken for its own then (brianmacy/tailscale-rs#82). `None` stands for the addresses that are nobody's. If the
    /// addresses become another peer's meanwhile, this no longer counts for them.
    lost_of: HashMap<(Option<PeerId>, u8), Instant>,
    fragments: Lru<Fragmented, First>,
    /// Which of `fragments` are each peer's.
    fragments_of: HashMap<PeerId, OwnFragments>,
}

impl Default for Flows {
    fn default() -> Self {
        Self::keeping(KEPT)
    }
}

impl Flows {
    fn keeping(kept: usize) -> Self {
        Self {
            own: Vec::new(),
            sources: Default::default(),
            rules: 0,
            ours: Lru::new(kept),
            forwarded: Lru::new(kept),
            peers: Lru::new(kept),
            lost: HashMap::new(),
            lost_of: HashMap::new(),
            fragments: Lru::new(FRAGMENTS_KEPT),
            fragments_of: HashMap::new(),
        }
    }

    /// Sets this node's own addresses. Until then, all that it sends counts as forwarded.
    pub fn set_own(&mut self, own: Vec<IpAddr>) {
        self.own = own;
    }

    pub fn own(&self) -> &[IpAddr] {
        &self.own
    }

    /// Sets whose each address is. As with new rules, these are asked again about the flows that peers opened.
    pub fn set_sources(&mut self, sources: Arc<ts_bart::Table<ts_transport::PeerId>>) {
        self.sources = sources;
        self.rules_changed();
    }

    /// The peer whose address `addr` is.
    fn owner(&self, addr: IpAddr) -> Option<PeerId> {
        self.sources.lookup(addr).map(|peer| PeerId(peer.0))
    }

    /// Notes a packet this node sends: a TCP, UDP or SCTP packet, or an echo request, refreshes its flow, or opens one if
    /// there is none. It never makes a peer's flow anyone else's, nor lets it past new rules.
    ///
    /// A TCP flow opens with the first SYN. This node's own connections may be older than what is remembered, after a
    /// restart, so one that is under way counts too, but not as certain: the peer may have opened it. A connection from
    /// beyond doesn't, as it is far more likely one that the peer opened through an exit node.
    ///
    /// UDP has no such sign. What this node sends itself opens its own flow. What comes from beyond does as well, as
    /// from a subnet router's LAN, but isn't certain either.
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
        let (opens, under_way) = match packet.transport {
            Transport::Tcp { first_syn, .. } => (first_syn, !first_syn),
            _ => (false, false),
        };

        if let Some(known) = self.peers.touch(&flow) {
            if !idle(&flow, known.last, now) {
                known.last = now;
                return;
            }
            // Of a flow that goes on after all, it's still known whose it is, even if this node speaks first, as a
            // service that answers late does (brianmacy/tailscale-rs#28). Only a new connection is this node's. An
            // exchange of this node's own on the same fixed UDP ports looks the same, and is left to the rules too
            // (brianmacy/tailscale-rs#61, see the module's documentation).
            if !opens {
                *known = Peers {
                    last: now,
                    rules: None,
                };
                return;
            }
            self.peers.remove(&flow);
        }
        if let Some(known) = self.touch_ours(&flow) {
            if !idle(&flow, known.last, now) {
                known.last = now;
                known.certain |= opens;
                return;
            }
            self.remove_ours(&flow);
        }

        let own = self.own.contains(&packet.src);
        if under_way && !own {
            return;
        }
        if !opens && self.may_be_lost(&flow, now) {
            self.insert_peers(
                flow,
                Peers {
                    last: now,
                    rules: None,
                },
                now,
            );
            return;
        }
        let ours = Ours {
            last: now,
            certain: opens || own && !under_way,
        };
        match own {
            true => self.ours.insert(flow, ours),
            false => self.forwarded.insert(flow, ours),
        };
    }

    /// Whether a packet that arrived from `peer` is let in for what was sent or let in before.
    pub fn known(&mut self, packet: &Header, now: Instant, peer: PeerId) -> Known {
        match packet.transport {
            // A new connection is for the rules, even on the ports of one that was.
            Transport::Tcp {
                first_syn: true, ..
            } => Known::No,
            Transport::Tcp {
                src_port, dst_port, ..
            }
            | Transport::Datagram { src_port, dst_port } => {
                self.refresh(&Flow::of(packet, src_port, dst_port), now)
            }
            Transport::Icmp(Icmp::Reply { id }) => self.refresh(&Flow::of(packet, id, id), now),
            // The error may come from a router on the way, but it must be about what this node sent, and from the peer
            // that it was sent to: the host itself, or the subnet router or exit node that the way there leads
            // through. No other peer has seen the packet (brianmacy/tailscale-rs#82).
            Transport::Icmp(Icmp::Error {
                quoted: Some(quoted),
            }) if packet.dst == quoted.src && self.owner(quoted.dst) == Some(peer) => {
                let flow = Flow::reply_to_quoted(&quoted);
                if let Some(known) = self.peers.get(&flow) {
                    return match known.skips(self.rules, &flow, now) {
                        true => Known::LetIn(Grounds::Flow),
                        false => Known::No,
                    };
                }
                match self.ours.get(&flow).or_else(|| self.forwarded.get(&flow)) {
                    Some(known) if !idle(&flow, known.last, now) => Known::LetIn(Grounds::Reply),
                    _ => Known::No,
                }
            }
            Transport::LaterFragment => {
                let first = packet
                    .fragment
                    .and_then(|id| self.fragments.get(&Fragmented::of(packet, id)));
                match first {
                    Some(first) if now.saturating_duration_since(first.at) >= FRAGMENTS_FOLLOW => {
                        Known::No
                    }
                    Some(First { rules: None, .. }) => Known::LetIn(Grounds::Reply),
                    Some(First { rules, .. }) if *rules == Some(self.rules) => {
                        Known::LetIn(Grounds::Flow)
                    }
                    _ => Known::No,
                }
            }
            Transport::Icmp(_) | Transport::Other => Known::No,
        }
    }

    /// What is known of `flow`. If a packet of it is let in, it's used now.
    fn refresh(&mut self, flow: &Flow, now: Instant) -> Known {
        if let Some(known) = self.peers.touch(flow) {
            if !known.skips(self.rules, flow, now) {
                return Known::No;
            }
            known.last = now;
            return Known::LetIn(Grounds::Flow);
        }
        let Some(known) = self.touch_ours(flow) else {
            return Known::No;
        };
        if idle(flow, known.last, now) {
            self.remove_ours(flow);
            return Known::No;
        }
        known.last = now;
        match known.certain {
            true => Known::LetIn(Grounds::Reply),
            false => Known::Unsure,
        }
    }

    /// Remembers the first fragment of a packet. A peer that has [`FRAGMENTS_PER_PEER`] remembered loses its oldest.
    fn first_fragment(&mut self, key: Fragmented, first: First) {
        let peer = first.peer;
        let known = self.fragments.get(&key).map(|known| known.peer);
        if known.is_none()
            && let Some(own) = self.fragments_of.get_mut(&peer)
            && own.kept >= FRAGMENTS_PER_PEER
        {
            // Those passed over were used again since or are gone: each key is passed over once.
            let fragments = &self.fragments;
            let oldest = std::iter::from_fn(|| own.keys.pop_front())
                .find(|(stamp, key)| fragments.stamp(key) == Some(*stamp));
            if let Some((_, oldest)) = oldest {
                self.fragments.remove(&oldest);
                self.fragment_gone(peer);
            }
        }
        if known != Some(peer) {
            known.inspect(|known| self.fragment_gone(*known));
            self.fragments_of.entry(peer).or_default().kept += 1;
        }
        if let Some((_, out)) = self.fragments.insert(key, first) {
            self.fragment_gone(out.peer);
        }
        let Some(stamp) = self.fragments.stamp(&key) else {
            return;
        };
        let fragments = &self.fragments;
        let own = self.fragments_of.entry(peer).or_default();
        own.keys.push_back((stamp, key));
        // Those pushed out by others, or used again, would pile up: dropping them costs no more than adding them did.
        if own.keys.len() > 2 * own.kept + 16 {
            own.keys
                .retain(|(stamp, key)| fragments.stamp(key) == Some(*stamp));
        }
    }

    /// Counts one of `peer`'s first fragments as forgotten.
    fn fragment_gone(&mut self, peer: PeerId) {
        if let Some(own) = self.fragments_of.get_mut(&peer) {
            own.kept -= 1;
            if own.kept == 0 {
                self.fragments_of.remove(&peer);
            }
        }
    }

    /// From now on, the rules are asked again about the flows that peers opened.
    pub fn rules_changed(&mut self) {
        self.rules += 1;
    }

    /// Notes a packet that got in: if it is the first fragment of a packet, its later fragments may follow. If the rules
    /// let it in, its flow is the peer's; a reply leaves its flow as this node's (brianmacy/tailscale-rs#30).
    pub fn let_in(&mut self, packet: &Header, now: Instant, grounds: Grounds, peer: PeerId) {
        let rules = (grounds != Grounds::Reply).then_some(self.rules);
        if let Some(id) = packet.fragment
            && packet.transport != Transport::LaterFragment
        {
            self.first_fragment(
                Fragmented::of(packet, id),
                First {
                    at: now,
                    peer,
                    rules,
                },
            );
        }
        if grounds != Grounds::Rules {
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
        self.remove_ours(&flow);
        self.insert_peers(flow, Peers { last: now, rules }, now);
    }

    /// What is known of a flow of this node's own or that it forwards, which makes it the most recently used.
    fn touch_ours(&mut self, flow: &Flow) -> Option<&mut Ours> {
        match self.ours.get(flow) {
            Some(_) => self.ours.touch(flow),
            None => self.forwarded.touch(flow),
        }
    }

    fn remove_ours(&mut self, flow: &Flow) {
        self.ours.remove(flow);
        self.forwarded.remove(flow);
    }

    /// Remembers a peer's flow. If that pushes out one that may still be going on, this is noted.
    fn insert_peers(&mut self, flow: Flow, peers: Peers, now: Instant) {
        let Some((lost, known)) = self.peers.insert(flow, peers) else {
            return;
        };
        if idle(&lost, known.last, now) {
            return;
        }
        let until = known.last + idle_after(lost.proto);
        if self.lost.len() >= LOST_KEPT {
            self.lost.retain(|_, until| *until > now);
        }
        if self.lost.len() >= LOST_KEPT {
            self.lost_of.retain(|_, until| *until > now);
            self.join_lost();
        }
        let known = self.lost.entry((lost.src, lost.proto)).or_insert(until);
        *known = until.max(*known);
    }

    /// Makes room in `lost`: of the peer with the most addresses there by one protocol, all count from now on.
    fn join_lost(&mut self) {
        let mut addresses: HashMap<_, usize> = HashMap::new();
        for &(addr, proto) in self.lost.keys() {
            *addresses.entry((self.owner(addr), proto)).or_default() += 1;
        }
        let Some((most, _)) = addresses.into_iter().max_by_key(|(_, count)| *count) else {
            return;
        };
        let mut lost = core::mem::take(&mut self.lost);
        let joined = lost.extract_if(|&(addr, proto), _| (self.owner(addr), proto) == most);
        if let Some(until) = joined.map(|(_, until)| until).max() {
            let known = self.lost_of.entry(most).or_insert(until);
            *known = until.max(*known);
        }
        self.lost = lost;
    }

    /// Whether `flow` may be one that a peer opened and that was pushed out since.
    fn may_be_lost(&self, flow: &Flow, now: Instant) -> bool {
        let goes_on = |until: Option<&Instant>| until.is_some_and(|until| *until > now);
        goes_on(self.lost.get(&(flow.src, flow.proto)))
            || !self.lost_of.is_empty()
                && goes_on(self.lost_of.get(&(self.owner(flow.src), flow.proto)))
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

/// Whether a flow whose last packet was at `last` has been idle too long to be one still.
fn idle(flow: &Flow, last: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last) >= idle_after(flow.proto)
}

fn idle_after(proto: u8) -> Duration {
    match proto {
        TCP => TCP_IDLE,
        _ => DATAGRAM_IDLE,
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
    use etherparse::{IcmpEchoHeader, Icmpv4Type, PacketBuilder, icmpv4::DestUnreachableHeader};

    use super::*;

    const ME: [u8; 4] = [100, 64, 0, 1];
    /// The peer that the packets come from.
    const FROM: PeerId = PeerId(1);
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

    /// Flows as ME remembers them.
    fn keeping(kept: usize) -> Flows {
        let mut flows = Flows::keeping(kept);
        flows.set_own(vec![ME.into()]);
        flows.set_sources(sources(&[("0.0.0.0/0", FROM)]));
        flows
    }

    /// Whose the addresses are.
    fn sources(routes: &[(&str, PeerId)]) -> Arc<ts_bart::Table<ts_transport::PeerId>> {
        let mut table = ts_bart::Table::default();
        for (route, peer) in routes {
            table.insert(route.parse().unwrap(), ts_transport::PeerId(peer.0));
        }
        Arc::new(table)
    }

    /// Whether `packet` gets in if the rules refuse it.
    fn lets_in(flows: &mut Flows, packet: &Header, now: Instant) -> bool {
        flows.known(packet, now, FROM) != Known::No
    }

    #[test]
    fn a_udp_reply_gets_in_only_to_the_flow_that_was_sent() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 53, 40000), now));
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 40000), now));
        // Another port of ours, another port of theirs, another address: not replies.
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 53, 40001), now));
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 54, 40000), now));
        assert!(!lets_in(&mut flows, &udp([1, 1, 1, 1], ME, 53, 40000), now));
    }

    /// A TCP segment gets in before the rules only on a connection this node sent on: a peer can't
    /// push ACKs or RSTs through an exit node to anywhere it likes (brianmacy/tailscale-rs#25).
    #[test]
    fn tcp_gets_in_only_on_a_connection_that_was_sent() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        assert!(!lets_in(&mut flows, &ack(PEER, FAR, 40000, 443), now));
        assert!(!lets_in(&mut flows, &ack(FAR, ME, 443, 40000), now));
        flows.sent(&ack(ME, FAR, 40000, 443), now);
        assert!(lets_in(&mut flows, &ack(FAR, ME, 443, 40000), now));
        assert!(!lets_in(&mut flows, &ack(FAR, ME, 443, 40001), now));
        assert!(!lets_in(&mut flows, &ack(PEER, FAR, 40000, 443), now));
        // A connection that a peer opened to this node: once this node answers, the rest is in.
        flows.sent(&ack(ME, PEER, 22, 50000), now);
        assert!(lets_in(&mut flows, &ack(PEER, ME, 50000, 22), now));
    }

    /// A new connection on the ports of one that was goes to the rules (brianmacy/tailscale-rs#28).
    #[test]
    fn a_first_syn_is_never_a_reply() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        flows.sent(&ack(ME, PEER, 22, 50000), now);
        assert!(lets_in(&mut flows, &ack(PEER, ME, 50000, 22), now));
        assert!(!lets_in(&mut flows, &syn(PEER, ME, 50000, 22), now));
    }

    /// Flows end once idle: UDP after minutes, TCP after hours (brianmacy/tailscale-rs#28).
    #[test]
    fn idle_flows_are_forgotten() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        flows.sent(&ack(ME, FAR, 40000, 443), now);
        // Each packet keeps its flow going.
        let later = now + DATAGRAM_IDLE / 2;
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 40000), later));
        assert!(lets_in(
            &mut flows,
            &udp(FAR, ME, 53, 40000),
            later + DATAGRAM_IDLE / 2
        ));
        let idle = later + DATAGRAM_IDLE / 2 + DATAGRAM_IDLE;
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 53, 40000), idle));
        assert!(lets_in(&mut flows, &ack(FAR, ME, 443, 40000), idle));
        assert!(!lets_in(
            &mut flows,
            &ack(FAR, ME, 443, 40000),
            idle + TCP_IDLE
        ));
        // An ICMP error about a flow that went idle is not let in either.
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        let sent = udp_bytes(ME, FAR, 40001, 53);
        flows.sent(&read(&sent), now);
        let error = icmp([192, 0, 2, 1], ME, unreachable, &sent);
        assert!(lets_in(&mut flows, &error, now));
        assert!(!lets_in(&mut flows, &error, now + DATAGRAM_IDLE));
        // Sending again opens it anew.
        flows.sent(&udp(ME, FAR, 40000, 53), idle);
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 40000), idle));
    }

    /// What the rules let a peer open goes to them again when they change, whatever the far side sends meanwhile; what this
    /// node opened does not (brianmacy/tailscale-rs#28).
    #[test]
    fn new_rules_end_what_peers_opened() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        // A peer reaches this node, and through it the internet, as an exit node's client does.
        let peers = [
            (udp(PEER, ME, 50000, 53), udp(ME, PEER, 53, 50000)),
            (udp(PEER, FAR, 50001, 443), udp(FAR, PEER, 443, 50001)),
            (ack(PEER, ME, 50002, 22), ack(ME, PEER, 22, 50002)),
            (ack(PEER, FAR, 50003, 443), ack(FAR, PEER, 443, 50003)),
        ];
        for (from_peer, answer) in &peers {
            flows.let_in(from_peer, now, Grounds::Rules, FROM);
            flows.sent(answer, now);
            assert_eq!(
                flows.known(from_peer, now, FROM),
                Known::LetIn(Grounds::Flow)
            );
        }
        // This node opens its own.
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        flows.sent(&syn(ME, PEER, 40001, 22), now);

        for change in 1..=2 {
            flows.rules_changed();
            for (from_peer, answer) in &peers {
                assert_eq!(
                    flows.known(from_peer, now, FROM),
                    Known::No,
                    "change {change}"
                );
                flows.sent(answer, now);
                assert_eq!(
                    flows.known(from_peer, now, FROM),
                    Known::No,
                    "change {change}"
                );
            }
            for ours in [udp(FAR, ME, 53, 40000), ack(PEER, ME, 22, 40001)] {
                assert_eq!(flows.known(&ours, now, FROM), Known::LetIn(Grounds::Reply));
            }
        }
        // If the new rules allow it, it goes on, until the next ones.
        for (from_peer, _) in &peers {
            flows.let_in(from_peer, now, Grounds::Rules, FROM);
            assert_eq!(
                flows.known(from_peer, now, FROM),
                Known::LetIn(Grounds::Flow)
            );
        }
        flows.rules_changed();
        for (from_peer, _) in &peers {
            assert_eq!(flows.known(from_peer, now, FROM), Known::No);
        }
    }

    /// An error about what this node sent on a peer's flow gets in only as long as the flow does.
    #[test]
    fn new_rules_end_errors_about_what_peers_opened() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        let answer = udp_bytes(FAR, PEER, 443, 50000);
        let error = icmp(PEER, FAR, unreachable, &answer);
        flows.let_in(&udp(PEER, FAR, 50000, 443), now, Grounds::Rules, FROM);
        assert_eq!(flows.known(&error, now, FROM), Known::LetIn(Grounds::Flow));
        flows.rules_changed();
        flows.sent(&read(&answer), now);
        assert_eq!(flows.known(&error, now, FROM), Known::No);
    }

    /// Of a connection that nothing is remembered of, as after a restart, only this node's own goes on, and only until
    /// the rules allow the peer's side of it: then it counts as the peer's.
    #[test]
    fn a_connection_that_is_under_way_opens_only_our_own_flow() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        flows.sent(&ack(FAR, PEER, 443, 50000), now);
        assert_eq!(
            flows.known(&ack(PEER, FAR, 50000, 443), now, FROM),
            Known::No
        );
        flows.sent(&syn(FAR, PEER, 443, 50000), now);
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&ack(PEER, FAR, 50000, 443), now, FROM), reply);

        let from_peer = ack(PEER, ME, 50001, 22);
        flows.sent(&ack(ME, PEER, 22, 50001), now);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::Unsure);
        flows.rules_changed();
        assert_eq!(flows.known(&from_peer, now, FROM), Known::Unsure);
        flows.let_in(&from_peer, now, Grounds::Reply, FROM);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::Unsure);
        flows.let_in(&from_peer, now, Grounds::Rules, FROM);
        flows.rules_changed();
        flows.sent(&ack(ME, PEER, 22, 50001), now);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::No);
    }

    /// UDP from beyond opens a flow to a peer, as from a LAN behind a subnet router. If the rules allow the peer's side
    /// anyway, it is the peer's: an exit node may only have forgotten in a restart who opened it.
    #[test]
    fn udp_from_beyond_opens_a_flow_until_the_rules_allow_it() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let from_peer = udp(PEER, FAR, 50000, 443);
        flows.sent(&udp(FAR, PEER, 443, 50000), now);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::Unsure);
        flows.let_in(&from_peer, now, Grounds::Rules, FROM);
        flows.rules_changed();
        flows.sent(&udp(FAR, PEER, 443, 50000), now);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::No);
    }

    /// A peer's flow that others pushed out does not come back as anyone else's while it may still be going on.
    #[test]
    fn a_flow_that_was_pushed_out_stays_the_peers() {
        let now = Instant::now();
        let mut flows = keeping(4);
        let idle_later = now + DATAGRAM_IDLE;
        let from_peer = [udp(PEER, FAR, 50000, 443), ack(PEER, ME, 50001, 22)];
        let answers = [udp(FAR, PEER, 443, 50000), ack(ME, PEER, 22, 50001)];
        for packet in &from_peer {
            flows.let_in(packet, now, Grounds::Rules, FROM);
        }
        let other = [100, 64, 0, 3];
        for port in 0..4 {
            flows.let_in(&udp(other, ME, port, 53), now, Grounds::Rules, FROM);
        }
        flows.rules_changed();
        for (packet, answer) in from_peer.iter().zip(&answers) {
            assert_eq!(flows.known(packet, now, FROM), Known::No);
            flows.sent(answer, now);
            assert_eq!(flows.known(packet, now, FROM), Known::No);
        }
        // For other addresses and for new connections, nothing changes.
        flows.sent(&udp(FAR, [100, 64, 0, 4], 443, 50000), now);
        let from_other = udp([100, 64, 0, 4], FAR, 50000, 443);
        assert_eq!(flows.known(&from_other, now, FROM), Known::Unsure);
        flows.sent(&syn(ME, PEER, 40000, 22), now);
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&ack(PEER, ME, 22, 40000), now, FROM), reply);
        // Nor after it would have been idle.
        flows.sent(&udp(FAR, PEER, 443, 50009), idle_later);
        let later = flows.known(&udp(PEER, FAR, 50009, 443), idle_later, FROM);
        assert_eq!(later, Known::Unsure);
    }

    /// The addresses whose flows were pushed out take a limited room too. Beyond that, all of the peer's count.
    #[test]
    fn many_flows_that_were_pushed_out_count_for_all_of_the_peers() {
        let now = Instant::now();
        let mut flows = keeping(1);
        let peer = |i: u16| [100, 65, (i >> 8) as u8, i as u8];
        for i in 0..=2 * LOST_KEPT as u16 {
            flows.let_in(&udp(peer(i), FAR, 50000, 443), now, Grounds::Rules, FROM);
            assert!(flows.lost.len() <= LOST_KEPT);
        }
        flows.sent(&udp(FAR, peer(0), 443, 50000), now);
        assert_eq!(
            flows.known(&udp(peer(0), FAR, 50000, 443), now, FROM),
            Known::No
        );
    }

    /// A peer with many addresses, such as a subnet router, whose flows push out each other and another peer's: what this
    /// node asks others still gets its answers, also where one of their own flows was pushed out
    /// (brianmacy/tailscale-rs#82).
    #[test]
    fn a_peer_with_many_addresses_loses_only_its_own() {
        let now = Instant::now();
        let mut flows = keeping(8);
        let (router, exit) = (PeerId(2), PeerId(3));
        let exits = [100, 64, 0, 3];
        flows.set_sources(sources(&[
            ("10.0.0.0/8", router),
            ("100.64.0.3/32", exit),
            ("0.0.0.0/0", exit),
        ]));
        flows.let_in(&udp(exits, ME, 50000, 53), now, Grounds::Rules, exit);
        let routers = |i: u16| [10, 0, (i >> 8) as u8, i as u8];
        for i in 0..2 * LOST_KEPT as u16 {
            let packet = udp(routers(i), ME, 50000, 53);
            flows.let_in(&packet, now, Grounds::Rules, router);
            assert!(flows.lost.len() <= LOST_KEPT);
        }
        flows.rules_changed();

        flows.sent(&udp(ME, FAR, 40000, 53), now);
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&udp(FAR, ME, 53, 40000), now, exit), reply);
        // The flows that were pushed out stay the peers', wherever they are noted.
        for (addr, peer) in [(routers(0), router), (routers(1500), router), (exits, exit)] {
            flows.sent(&udp(ME, addr, 53, 50000), now);
            let known = flows.known(&udp(addr, ME, 50000, 53), now, peer);
            assert_eq!(known, Known::No, "{addr:?}");
        }
    }

    /// Peers' flows don't push out this node's own.
    #[test]
    fn peers_flows_leave_ours_alone() {
        let now = Instant::now();
        let mut flows = keeping(4);
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        for port in 0..10 {
            flows.let_in(&udp(PEER, ME, port, 53), now, Grounds::Rules, FROM);
        }
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&udp(FAR, ME, 53, 40000), now, FROM), reply);
        assert_eq!(flows.peers.len(), 4);
    }

    /// What a host beyond opens, as on a subnet router's LAN, doesn't push out what this node sent itself.
    #[test]
    fn flows_from_beyond_leave_ours_alone() {
        let now = Instant::now();
        let mut flows = keeping(4);
        flows.sent(&udp(ME, FAR, 40000, 53), now);
        for port in 0..10 {
            flows.sent(&udp([192, 168, 1, 7], PEER, port, 53), now);
        }
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&udp(FAR, ME, 53, 40000), now, FROM), reply);
        assert_eq!(flows.forwarded.len(), 4);
        let from_peer = udp(PEER, [192, 168, 1, 7], 53, 9);
        assert_eq!(flows.known(&from_peer, now, FROM), Known::Unsure);
    }

    /// A peer's flow that went idle stays the peer's when this node's own service speaks first on it, so that it does not
    /// outlast the rules that let it in (brianmacy/tailscale-rs#28). A new connection is this node's.
    #[test]
    fn an_idle_flow_of_a_peers_stays_the_peers() {
        let now = Instant::now();
        let later = now + TCP_IDLE;
        let mut flows = keeping(KEPT);
        let from_peer = udp(PEER, ME, 50000, 53);
        flows.let_in(&from_peer, now, Grounds::Rules, FROM);
        flows.sent(&udp(ME, PEER, 53, 50000), later);
        assert_eq!(flows.known(&from_peer, later, FROM), Known::No);
        flows.let_in(&from_peer, later, Grounds::Rules, FROM);
        flows.rules_changed();
        assert_eq!(flows.known(&from_peer, later, FROM), Known::No);

        let from_peer = ack(PEER, ME, 50001, 22);
        flows.let_in(&from_peer, now, Grounds::Rules, FROM);
        flows.sent(&syn(ME, PEER, 22, 50001), later + TCP_IDLE);
        flows.rules_changed();
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&from_peer, later + TCP_IDLE, FROM), reply);
    }

    /// Where this node reuses the fixed ports of a flow that a peer once opened, the replies are left to the rules
    /// (brianmacy/tailscale-rs#61). That is accepted, as nothing tells it from a service that answers late
    /// (brianmacy/tailscale-rs#28). From a port of its own, the exchange gets its replies.
    #[test]
    fn this_node_reusing_a_peers_fixed_ports_is_left_to_the_rules() {
        let now = Instant::now();
        let later = now + DATAGRAM_IDLE;
        let mut flows = keeping(KEPT);
        let from_peer = udp(PEER, ME, 123, 123);
        flows.let_in(&from_peer, now, Grounds::Rules, FROM);

        // The peer's flow goes idle, and the rules change; then this node asks on the same ports.
        flows.rules_changed();
        flows.sent(&udp(ME, PEER, 123, 123), later);
        assert_eq!(flows.known(&from_peer, later, FROM), Known::No);
        // While it keeps asking, that stays so.
        flows.sent(&udp(ME, PEER, 123, 123), later + DATAGRAM_IDLE);
        assert_eq!(
            flows.known(&from_peer, later + DATAGRAM_IDLE, FROM),
            Known::No
        );

        // From a port of its own, it's this node's flow.
        flows.sent(&udp(ME, PEER, 40000, 123), later);
        let reply = udp(PEER, ME, 123, 40000);
        assert_eq!(
            flows.known(&reply, later, FROM),
            Known::LetIn(Grounds::Reply)
        );
    }

    /// With all the flows there can be: looking at each of them this often would take minutes.
    #[test]
    fn new_rules_cost_the_same_with_many_flows() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        for port in 0..KEPT as u16 {
            flows.let_in(&udp(PEER, FAR, port, 443), now, Grounds::Rules, FROM);
        }
        let start = Instant::now();
        for _ in 0..100_000 {
            flows.rules_changed();
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(flows.known(&udp(PEER, FAR, 1, 443), now, FROM), Known::No);
    }

    /// Fragments follow the first one for a minute, and only under the rules that let it in. Those of a reply need none.
    #[test]
    fn later_fragments_get_in_for_a_while_and_not_past_new_rules() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        flows.let_in(&fragment(PEER, FAR, 1, true), now, Grounds::Rules, FROM);
        flows.let_in(&fragment(PEER, FAR, 2, true), now, Grounds::Flow, FROM);
        flows.let_in(&fragment(FAR, ME, 3, true), now, Grounds::Reply, FROM);
        let later = [
            fragment(PEER, FAR, 1, false),
            fragment(PEER, FAR, 2, false),
            fragment(FAR, ME, 3, false),
        ];
        // Those that follow don't make it longer.
        let last = now + FRAGMENTS_FOLLOW - Duration::from_millis(1);
        for packet in &later {
            assert_ne!(flows.known(packet, last, FROM), Known::No);
            assert_eq!(flows.known(packet, now + FRAGMENTS_FOLLOW, FROM), Known::No);
        }
        flows.rules_changed();
        assert_eq!(flows.known(&later[0], now, FROM), Known::No);
        assert_eq!(flows.known(&later[1], now, FROM), Known::No);
        let reply = Known::LetIn(Grounds::Reply);
        assert_eq!(flows.known(&later[2], now, FROM), reply);
        // The same identification again, let in under the new rules.
        flows.let_in(&fragment(PEER, FAR, 1, true), now, Grounds::Rules, FROM);
        assert_ne!(flows.known(&later[0], now, FROM), Known::No);
    }

    #[test]
    fn an_echo_reply_gets_in_only_after_its_request() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let echo = |id| IcmpEchoHeader { id, seq: 1 };
        assert!(!lets_in(
            &mut flows,
            &icmp(FAR, ME, Icmpv4Type::EchoReply(echo(7)), &[]),
            now
        ));
        flows.sent(&icmp(ME, FAR, Icmpv4Type::EchoRequest(echo(7)), &[]), now);
        assert!(lets_in(
            &mut flows,
            &icmp(FAR, ME, Icmpv4Type::EchoReply(echo(7)), &[]),
            now
        ));
        assert!(!lets_in(
            &mut flows,
            &icmp(FAR, ME, Icmpv4Type::EchoReply(echo(8)), &[]),
            now
        ));
        assert!(!lets_in(
            &mut flows,
            &icmp(PEER, FAR, Icmpv4Type::EchoReply(echo(7)), &[]),
            now
        ));
    }

    #[test]
    fn an_icmp_error_gets_in_only_about_what_was_sent() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let unreachable = Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port);
        let sent = udp_bytes(ME, FAR, 40000, 53);
        let router = [192, 0, 2, 1];
        assert!(!lets_in(
            &mut flows,
            &icmp(router, ME, unreachable.clone(), &sent),
            now
        ));
        flows.sent(&read(&sent), now);
        assert!(lets_in(
            &mut flows,
            &icmp(router, ME, unreachable.clone(), &sent),
            now
        ));
        // About something else, or sent on to someone else: not in.
        let other = udp_bytes(ME, FAR, 40001, 53);
        assert!(!lets_in(
            &mut flows,
            &icmp(router, ME, unreachable.clone(), &other),
            now
        ));
        assert!(!lets_in(
            &mut flows,
            &icmp(router, FAR, unreachable.clone(), &sent),
            now
        ));
        // An error that quotes nothing readable.
        assert!(!lets_in(
            &mut flows,
            &icmp(router, ME, unreachable, &[]),
            now
        ));
    }

    /// An error comes from the peer that the packet went to, whoever's address it has: a peer itself, the router behind a
    /// subnet router, one on the internet behind an exit node. As path MTU errors do. Another peer has no part in it
    /// (brianmacy/tailscale-rs#82).
    #[test]
    fn an_icmp_error_gets_in_only_from_the_peer_on_the_way() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let (router, exit, other) = (PeerId(2), PeerId(3), PeerId(4));
        let (routers, exits, others) = ([100, 64, 0, 3], [100, 64, 0, 4], [100, 64, 0, 5]);
        flows.set_sources(sources(&[
            ("100.64.0.2/32", FROM),
            ("100.64.0.3/32", router),
            ("10.0.0.0/8", router),
            ("100.64.0.4/32", exit),
            ("0.0.0.0/0", exit),
            ("100.64.0.5/32", other),
        ]));
        let too_big =
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::FragmentationNeeded {
                next_hop_mtu: 1200,
            });
        // Where it goes, through whom, and who may say that it is too large.
        let ways = [
            (PEER, FROM, vec![PEER]),
            (
                [10, 1, 2, 3],
                router,
                vec![routers, [10, 0, 0, 1], [10, 1, 2, 3]],
            ),
            (FAR, exit, vec![exits, [192, 0, 2, 1], FAR]),
        ];
        for (to, through, senders) in ways {
            let sent = udp_bytes(ME, to, 40000, 443);
            flows.sent(&read(&sent), now);
            for sender in senders {
                let error = icmp(sender, ME, too_big.clone(), &sent);
                let reply = Known::LetIn(Grounds::Reply);
                assert_eq!(flows.known(&error, now, through), reply, "{sender:?}");
            }
            let error = icmp(others, ME, too_big.clone(), &sent);
            assert_eq!(flows.known(&error, now, other), Known::No, "about {to:?}");
        }
    }

    #[test]
    fn later_fragments_get_in_only_after_their_first() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        assert!(!lets_in(&mut flows, &fragment(PEER, FAR, 9, false), now));
        flows.let_in(&fragment(PEER, FAR, 9, true), now, Grounds::Rules, FROM);
        assert!(lets_in(&mut flows, &fragment(PEER, FAR, 9, false), now));
        assert!(!lets_in(&mut flows, &fragment(PEER, FAR, 10, false), now));
        assert!(!lets_in(&mut flows, &fragment(PEER, ME, 9, false), now));
        // A whole packet that got in leaves no room for fragments.
        flows.let_in(&udp(PEER, ME, 53, 40000), now, Grounds::Rules, FROM);
        assert_eq!(flows.fragments.len(), 1);
    }

    #[test]
    fn the_least_recently_used_flow_is_forgotten() {
        let now = Instant::now();
        let mut flows = keeping(4);
        for port in 0..4 {
            flows.sent(&udp(ME, FAR, 10000 + port, 53), now);
        }
        // The first is used again, so the second is the oldest when one more is sent.
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 10000), now));
        flows.sent(&udp(ME, FAR, 20000, 53), now);
        assert_eq!(flows.ours.len(), 4);
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 10000), now));
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 53, 10001), now));
        assert!(lets_in(&mut flows, &udp(FAR, ME, 53, 20000), now));
    }

    #[test]
    fn sctp_flows_are_remembered_apart_from_udp() {
        let now = Instant::now();
        let sctp = |packet: Header| Header {
            proto: 132,
            ..packet
        };
        let mut flows = keeping(KEPT);
        flows.sent(&sctp(udp(ME, FAR, 40000, 53)), now);
        assert!(lets_in(&mut flows, &sctp(udp(FAR, ME, 53, 40000)), now));
        assert!(!lets_in(&mut flows, &udp(FAR, ME, 53, 40000), now));
    }

    #[test]
    fn what_goes_nowhere_takes_no_room() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        flows.sent(&udp(ME, [224, 0, 0, 251], 5353, 5353), now);
        flows.sent(&udp(ME, [169, 254, 3, 4], 40000, 53), now);
        assert_eq!(flows.ours.len(), 0);
        flows.sent(&udp(ME, [169, 254, 169, 254], 40000, 53), now);
        assert_eq!(flows.ours.len(), 1);
    }

    /// One peer's fragmented packets push out only its own oldest, not another peer's (#69).
    #[test]
    fn one_peer_pushes_out_only_its_own_fragments() {
        let now = Instant::now();
        let mut flows = keeping(KEPT);
        let other = PeerId(2);
        let theirs = [100, 64, 0, 3];
        flows.let_in(&fragment(theirs, ME, 1, true), now, Grounds::Reply, other);
        let many = u16::try_from(FRAGMENTS_PER_PEER).unwrap();
        for id in 0..=many {
            flows.let_in(&fragment(PEER, ME, id, true), now, Grounds::Reply, FROM);
        }
        assert_eq!(flows.fragments.len(), FRAGMENTS_PER_PEER + 1);
        assert!(lets_in(&mut flows, &fragment(theirs, ME, 1, false), now));
        assert!(!lets_in(&mut flows, &fragment(PEER, ME, 0, false), now));
        assert!(lets_in(&mut flows, &fragment(PEER, ME, 1, false), now));
        assert!(lets_in(&mut flows, &fragment(PEER, ME, many, false), now));
    }

    /// A peer at its share of first fragments, behind all that three others have kept, loses its own oldest without
    /// looking at theirs (#69): it costs about what it does without the others, by the quickest of many short rounds, as
    /// other work on the machine makes some of them slow.
    #[test]
    fn a_peer_at_its_share_of_fragments_costs_the_same_behind_others() {
        const ROUND: u16 = 500;
        let now = Instant::now();
        let many = u16::try_from(FRAGMENTS_PER_PEER).unwrap();
        let mut alone = keeping(KEPT);
        let mut behind = keeping(KEPT);
        for other in 3..=5u8 {
            for id in 0..many {
                let first = fragment([100, 64, 0, other], ME, id, true);
                behind.let_in(&first, now, Grounds::Reply, PeerId(other.into()));
            }
        }
        assert_eq!(behind.fragments.len(), 3 * FRAGMENTS_PER_PEER);

        let round = |flows: &mut Flows, first: u16| {
            let start = Instant::now();
            for id in first..first + ROUND {
                flows.let_in(&fragment(PEER, ME, id, true), now, Grounds::Reply, FROM);
            }
            start.elapsed()
        };
        let quickest = (0..100)
            .map(|i| [&mut alone, &mut behind].map(|flows| round(flows, i * ROUND)))
            .reduce(|a, b| [a[0].min(b[0]), a[1].min(b[1])])
            .unwrap();
        // A look at the others' takes more than ten times as long.
        assert!(quickest[1] < 4 * quickest[0], "{quickest:?}");

        assert_eq!(behind.fragments.len(), FRAGMENTS_KEPT);
        for other in 3..=5u8 {
            assert!(lets_in(
                &mut behind,
                &fragment([100, 64, 0, other], ME, 0, false),
                now
            ));
        }
        // The last of its own are kept, the earlier ones are gone.
        let last = 100 * ROUND - 1;
        assert!(lets_in(&mut behind, &fragment(PEER, ME, last, false), now));
        assert!(!lets_in(
            &mut behind,
            &fragment(PEER, ME, last - many, false),
            now
        ));
    }
}
