//! Paths to peers through peer relays (#38): the client side of Tailscale's UDP relay servers, as Go's
//! `wgengine/magicsock/relaymanager.go` does it.
//!
//! A relay server is a node of the tailnet that the packet filter lets relay for us
//! (`tailscale.com/cap/relay-target`). When a peer has no trusted direct path, its path discoverer asks
//! ([`FindRelayPath`]), and the [`RelayManager`] asks each server over DERP for an endpoint between the two of us
//! ([`AllocateUdpRelayEndpointRequest`]), offers what it gets to the peer over DERP ([`CallMeMaybeVia`]), and binds
//! to it at the server in three steps. A peer's offer starts the same from our side. Once a ping through the
//! server is answered, the path goes to the peer's path discoverer ([`RelayPathFound`]), which uses it only while
//! there is no direct one and keeps it with its heartbeats like any other.
//!
//! The messages of the handshake are sealed to the server's disco key and sent in a Geneve header with the
//! control bit and the endpoint's VNI; pings to the peer and its WireGuard go in one without it (`direct.rs`).
//!
//! Go's limits: at most [`MAX_PINGS`] pings in a handshake, which lasts at most [`HANDSHAKE_LIFETIME`]; an
//! allocation is asked again once after [`ALLOCATION_RETRY`] and given up after [`ALLOCATION_TIMEOUT`]; a peer's
//! paths are looked for at most every [`DISCOVERY_INTERVAL`]. Offers are taken only from known peers, over DERP,
//! and a server's answer only to an allocation of ours that is under way at it, once.
//!
//! Ours, as Go has none: a peer's offers start at most [`MAX_OFFERED_HANDSHAKES`] handshakes at once, and as many
//! within [`OFFERS_WITHIN`], so that one that makes up servers or newer offers can't have us send for each. As in Go,
//! an offered server needn't be one that may relay for us: it may be only the peer's to use, and we may not even know
//! it. Of an endpoint's addresses, those that can't be a server's (port 0, and those that can't be a peer's either:
//! this host, the tailnet, unspecified, multicast, broadcast) and repeated ones are skipped, and at most
//! [`MAX_ADDRESSES`] of the rest get a bind.
//!
//! Nothing runs on a timer while nothing is under way: the manager wakes at the next allocation retry or timeout,
//! or the end of a handshake.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use kameo::{
    actor::{ActorRef, WeakActorRef},
    message::{Context, Message},
};
use kameo_actors::scheduler::SetTimeout;
use tokio::{task::AbortHandle, time::Instant};
use ts_capabilityversion::CapabilityVersion;
use ts_control::Node;
use ts_dataplane::GeneveHeader;
use ts_disco_protocol::{
    AllocateUdpRelayEndpointRequest, AllocateUdpRelayEndpointResponse, BindUdpRelayEndpoint,
    BindUdpRelayEndpointAnswer, BindUdpRelayEndpointChallenge, CHALLENGE_LEN, CallMeMaybeVia,
    MessageType, Ping, Pong, RelayEndpoint,
};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use zerocopy::IntoBytes;

use crate::{
    Error,
    dataplane::IncomingDiscoMsg,
    disco::{SendDisco, may_be_peer},
    env::Env,
    error::ResultExt as _,
    outbox::{BusMessage, Waiting},
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("relay manager");

/// The peer capability that lets a node relay for us.
pub const RELAY_TARGET: &str = "tailscale.com/cap/relay-target";

/// The first capability version that knows peer relays with allocation over DERP, as Go's
/// `capVerIsRelayCapable`.
const RELAY_CAPABLE: CapabilityVersion = CapabilityVersion::V121;

/// The longest a handshake lasts, whatever the server says (Go's `maxHandshakeLifetime`).
pub const HANDSHAKE_LIFETIME: Duration = Duration::from_secs(30);

/// The most pings in a handshake: a ping from the peer gets one back, so there is a limit (Go's `limitPings`).
pub const MAX_PINGS: usize = 10;

/// When an allocation is asked for again, once: DERP can lose it, or the server isn't ready yet (Go's
/// `udprelay.ServerRetryAfter`).
pub const ALLOCATION_RETRY: Duration = Duration::from_secs(3);

/// When an allocation is given up (Go's `allocateUDPRelayEndpointRequestTimeout`).
pub const ALLOCATION_TIMEOUT: Duration = Duration::from_secs(10);

/// The shortest time between two searches for a peer's relay paths (Go's `discoverUDPRelayPathsInterval`).
pub const DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);

/// How many handshakes a peer's offers may have under way at once. Ours: Go starts one for each offer of a server
/// that it has none with. A peer can have an endpoint on each relay server, and few tailnets have more.
pub const MAX_OFFERED_HANDSHAKES: usize = 8;

/// A peer's offers start at most [`MAX_OFFERED_HANDSHAKES`] handshakes within this time, those that ended or that a
/// newer offer replaced included: each sends up to [`MAX_ADDRESSES`] binds. Ours, as Go has no limit.
pub const OFFERS_WITHIN: Duration = Duration::from_secs(5);

/// How many of an endpoint's addresses get a bind. Ours: Go sends one to each. Go's server offers its static
/// addresses, those of its interfaces and the one seen from outside.
pub const MAX_ADDRESSES: usize = 32;

/// Asks for paths to `peer` through relay servers, from its path discoverer, which has no trusted direct path.
#[derive(Clone, Debug)]
pub struct FindRelayPath {
    /// The peer.
    pub peer: PeerId,
}

impl BusMessage for FindRelayPath {
    const WAITING: Waiting = Waiting::Drop;
}

/// A path to `peer` through a relay server, on which a ping was answered.
#[derive(Clone, Debug)]
pub struct RelayPathFound {
    /// The peer.
    pub peer: PeerId,
    /// The relay server's address and the endpoint's VNI.
    pub ep: DynEndpoint,
    /// The transport that it came over.
    pub transport: UnderlayTransportId,
    /// How long the ping took.
    pub latency: Duration,
}

impl BusMessage for RelayPathFound {
    const WAITING: Waiting = Waiting::Drop;
}

/// The disco keys of the relay servers with which we are binding: the dataplane takes their messages, which come
/// through a relay only, though they aren't peers.
#[derive(Clone, Debug, Default)]
pub struct RelayServerKeys(pub Arc<HashSet<DiscoPublicKey>>);

impl BusMessage for RelayServerKeys {
    // The bind goes out only once the dataplane has the key: what the server answers can be there at once, and isn't
    // sent again. The dataplane never waits for the relay manager.
    const WAITING: Waiting = Waiting::Block;
}

/// A node that may relay for us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Server {
    node_key: NodePublicKey,
    disco_key: DiscoPublicKey,
}

/// An allocation asked of a server for us and a peer.
struct Allocation {
    peer: PeerId,
    peer_disco: DiscoPublicKey,
    server: Server,
    asked: Instant,
    asked_again: bool,
}

/// A handshake with a server endpoint, from the first message to the first answered ping.
struct Handshake {
    peer: PeerId,
    peer_disco: DiscoPublicKey,
    endpoint: RelayEndpoint,
    /// Not zero, new for each.
    generation: u32,
    /// Whether the server's challenge was answered.
    answered: bool,
    /// The pings sent to the peer through the server, and when.
    pings: HashMap<[u8; 12], Instant>,
    /// When it is given up.
    until: Instant,
    /// Whether the peer offered it.
    offered: bool,
}

/// Which handshake: the server's disco key, the endpoint's VNI, and the peer's disco key, so that a peer's offer that
/// names the endpoint of a handshake with another peer has nothing to do with that one (#74).
type Key = (DiscoPublicKey, u32, DiscoPublicKey);

/// See the [module](self).
pub struct RelayManager {
    env: Env,
    /// Our own node, from control.
    node: Option<Node>,
    /// The peer capabilities that the packet filter grants.
    grants: ts_control::CapGrants,
    /// Allocations being asked for, by generation.
    allocations: HashMap<u32, Allocation>,
    /// Handshakes under way.
    handshakes: HashMap<Key, Handshake>,
    /// When each peer's relay paths were last looked for.
    searched: HashMap<PeerId, Instant>,
    /// When each peer's offers started handshakes within [`OFFERS_WITHIN`].
    offers: HashMap<PeerId, Vec<Instant>>,
    /// The last generation of allocations and handshakes.
    generation: u32,
    /// What the dataplane was last told.
    published: Option<HashSet<DiscoPublicKey>>,
    /// Itself, to wake at the next deadline.
    slf: WeakActorRef<Self>,
    /// When it wakes next, if anything is under way.
    wake: Option<(Instant, AbortHandle)>,
}

/// The next deadline has come.
#[derive(Clone, Copy)]
struct Tick;

impl kameo::Actor for RelayManager {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.subscribe::<FindRelayPath>(&slf).await?;
        env.register(None, &slf).await?;
        Ok(Self {
            env,
            node: None,
            grants: Default::default(),
            allocations: HashMap::new(),
            handshakes: HashMap::new(),
            searched: HashMap::new(),
            offers: HashMap::new(),
            generation: 0,
            published: None,
            slf: slf.downgrade(),
            wake: None,
        })
    }
}

impl RelayManager {
    /// A new generation, never zero.
    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1).max(1);
        self.generation
    }

    /// The servers that may relay for us, as Go's `updateRelayServersSet`: nodes new enough, to which the filter
    /// grants [`RELAY_TARGET`] towards us.
    fn servers(&self) -> Vec<Server> {
        let Some(node) = &self.node else {
            return vec![];
        };
        let ours = node.tailnet_address.addrs().collect::<Vec<_>>();
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        peers
            .iter()
            .filter(|(_, peer)| !peer.expired && peer.capability_version >= RELAY_CAPABLE)
            .filter_map(|(_, peer)| {
                let granted = peer.tailnet_address.addrs().any(|src| {
                    ours.iter()
                        .any(|&dst| self.grants.grants(src, dst, RELAY_TARGET))
                });
                granted.then_some(Server {
                    node_key: peer.node_key,
                    disco_key: peer.disco_key?,
                })
            })
            .collect()
    }

    /// The peer with this disco key, if only one has it.
    fn peer_by_disco(&self, disco: &DiscoPublicKey) -> Option<(PeerId, Node)> {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        peers
            .indexes()
            .disco_key
            .with(disco, |peers| {
                let first = peers.next().map(|(&id, node)| (id, node.clone()));
                first.filter(|_| peers.next().is_none())
            })
            .flatten()
            .filter(|(_, node)| !node.expired)
    }

    async fn send(
        &self,
        ty: MessageType,
        ep: DynEndpoint,
        buf: bytes::Bytes,
        peer: DiscoPublicKey,
    ) {
        let sent = self
            .env
            .send_disco(SendDisco {
                buf,
                ep,
                ty,
                asks: false,
                peer: Some(peer),
            })
            .await;
        if let Err(error) = sent {
            tracing::debug!(%error, "sending a relay message");
        }
    }

    /// Asks every server for an endpoint between us and `peer`.
    async fn find(&mut self, peer: PeerId) {
        let now = Instant::now();
        self.searched
            .retain(|_, &mut at| now < at + DISCOVERY_INTERVAL);
        if self
            .searched
            .get(&peer)
            .is_some_and(|&at| now < at + DISCOVERY_INTERVAL)
        {
            return;
        }
        let node = {
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
            peers.get(&peer)
        };
        let Some(node) = node.filter(|node| node.capability_version >= RELAY_CAPABLE) else {
            return;
        };
        let Some(peer_disco) = node.disco_key else {
            return;
        };
        let servers = self.servers();
        if servers.is_empty() {
            tracing::trace!(?peer, "no peer relay servers");
            return;
        }
        self.searched.insert(peer, now);
        let ours = self.env.keys.disco_keys.public;
        for server in servers {
            // Neither of the two relays for itself.
            if server.node_key == node.node_key || server.disco_key == ours {
                continue;
            }
            let generation = self.next_generation();
            self.allocations.insert(
                generation,
                Allocation {
                    peer,
                    peer_disco,
                    server,
                    asked: now,
                    asked_again: false,
                },
            );
            self.ask(generation).await;
        }
    }

    /// Sends the request of the allocation `generation` over DERP.
    async fn ask(&self, generation: u32) {
        let Some(allocation) = self.allocations.get(&generation) else {
            return;
        };
        let pair = sorted(self.env.keys.disco_keys.public, allocation.peer_disco);
        let buf = self.env.disco_packet::<AllocateUdpRelayEndpointRequest>(
            AllocateUdpRelayEndpointRequest::SIZE,
            &allocation.server.disco_key,
            |request| {
                request.client_disco = pair;
                request.generation.set(generation);
            },
        );
        tracing::debug!(server = ?allocation.server.node_key, generation, "asking for a relay endpoint");
        let ep = DynEndpoint::derp(allocation.server.node_key);
        self.send(
            MessageType::AllocateUdpRelayEndpointRequest,
            ep,
            buf,
            allocation.server.disco_key,
        )
        .await;
    }

    /// A server's answer to an allocation of ours.
    async fn allocated(&mut self, from: DiscoPublicKey, answer: &AllocateUdpRelayEndpointResponse) {
        let generation = answer.generation.get();
        let Some(allocation) = self.allocations.get(&generation) else {
            return;
        };
        let pair = sorted(self.env.keys.disco_keys.public, allocation.peer_disco);
        if from != allocation.server.disco_key || answer.client_disco != pair {
            return;
        }
        let Some(endpoint) = answer.endpoint() else {
            tracing::debug!("a relay endpoint without an address");
            return;
        };
        let Some(allocation) = self.allocations.remove(&generation) else {
            return;
        };
        // The peer binds to it too, once it has it.
        let offer = self.env.disco_packet::<CallMeMaybeVia>(
            CallMeMaybeVia::size_for_addresses(endpoint.addresses.len()),
            &allocation.peer_disco,
            |via| via.set_endpoint(&endpoint),
        );
        let to_peer = {
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
            peers.get(&allocation.peer).map(|node| node.node_key)
        };
        if let Some(node_key) = to_peer {
            self.send(
                MessageType::CallMeMaybeVia,
                DynEndpoint::derp(node_key),
                offer,
                allocation.peer_disco,
            )
            .await;
        }
        self.bind(allocation.peer, allocation.peer_disco, endpoint, false)
            .await;
    }

    /// A peer's offer of an endpoint, over DERP.
    async fn offered(&mut self, from: DiscoPublicKey, via: &CallMeMaybeVia) {
        let Some((peer, _)) = self.peer_by_disco(&from) else {
            return;
        };
        let Some(endpoint) = via.endpoint() else {
            return;
        };
        let ours = self.env.keys.disco_keys.public;
        if endpoint.client_disco != sorted(ours, from) {
            tracing::debug!("an offered relay endpoint is for others");
            return;
        }
        self.bind(peer, from, endpoint, true).await;
    }

    /// Starts the handshake with an endpoint on a server, unless one with it, or a newer one with the server, is
    /// under way (Go's `handleNewServerEndpointRunLoop`). One that the peer `offered` waits its turn if its offers
    /// have [`MAX_OFFERED_HANDSHAKES`] under way.
    async fn bind(
        &mut self,
        peer: PeerId,
        peer_disco: DiscoPublicKey,
        mut endpoint: RelayEndpoint,
        offered: bool,
    ) {
        // A relay server always has a disco key: a zero one would come from a malformed offer.
        if *endpoint.server_disco.as_bytes() == [0; 32] {
            return;
        }
        // The tests' servers are on this host.
        endpoint.addresses = usable(&endpoint.addresses, cfg!(test));
        if endpoint.addresses.is_empty() {
            tracing::debug!(?peer, "a relay endpoint without a usable address");
            return;
        }
        let key = (endpoint.server_disco, endpoint.vni, peer_disco);
        if self
            .handshakes
            .get(&key)
            .is_some_and(|known| known.endpoint.lamport_id >= endpoint.lamport_id)
        {
            return;
        }
        let now = Instant::now();
        self.offers.retain(|_, started| {
            started.retain(|&at| now - at < OFFERS_WITHIN);
            !started.is_empty()
        });
        if offered
            && self
                .offers
                .get(&peer)
                .is_some_and(|started| started.len() >= MAX_OFFERED_HANDSHAKES)
        {
            tracing::debug!(
                ?peer,
                "too many relay endpoints offered within a short time"
            );
            return;
        }
        let older = self.handshakes.iter().find_map(|(&key, known)| {
            (known.peer == peer && known.endpoint.server_disco == endpoint.server_disco)
                .then_some((key, known.endpoint.lamport_id))
        });
        if let Some((older, lamport_id)) = older {
            if lamport_id >= endpoint.lamport_id {
                return;
            }
            self.handshakes.remove(&older);
        } else if offered
            && !self.handshakes.contains_key(&key)
            && self
                .handshakes
                .values()
                .filter(|known| known.peer == peer && known.offered)
                .count()
                >= MAX_OFFERED_HANDSHAKES
        {
            tracing::debug!(?peer, "too many relay endpoints offered at once");
            return;
        }
        let generation = self.next_generation();
        let until = now + endpoint.bind_lifetime.min(HANDSHAKE_LIFETIME);
        if offered {
            self.offers.entry(peer).or_default().push(now);
        }
        let handshake = Handshake {
            peer,
            peer_disco,
            endpoint,
            generation,
            answered: false,
            pings: HashMap::new(),
            until,
            offered,
        };
        // Its answers come through the relay only, from a key that is no peer's.
        self.handshakes.insert(key, handshake);
        self.publish_keys().await;
        let Some(handshake) = self.handshakes.get(&key) else {
            return;
        };
        let bind = self.handshake_message::<BindUdpRelayEndpoint>(handshake, None);
        for &addr in &handshake.endpoint.addresses {
            self.send(
                MessageType::BindUdpRelayEndpoint,
                DynEndpoint::udp(addr),
                bind.clone(),
                key.0,
            )
            .await;
        }
        tracing::debug!(?peer, server = ?key.0, vni = key.1, "binding to a relay endpoint");
    }

    /// A message of the handshake, sealed to the server, in a Geneve header with the control bit, as it is sent.
    fn handshake_message<M>(
        &self,
        handshake: &Handshake,
        challenge: Option<[u8; CHALLENGE_LEN]>,
    ) -> bytes::Bytes
    where
        M: ?Sized + HandshakeMessage,
    {
        let header = GeneveHeader::encode(GeneveHeader::PROTO_DISCO, handshake.endpoint.vni, true);
        let sealed = self.env.disco_packet::<M>(
            BindUdpRelayEndpoint::SIZE,
            &handshake.endpoint.server_disco,
            |message| {
                let (vni, generation, remote_key, sent) = message.fields();
                vni.set(handshake.endpoint.vni);
                generation.set(handshake.generation);
                *remote_key = handshake.peer_disco;
                *sent = challenge.unwrap_or_default();
            },
        );
        let mut buf = bytes::BytesMut::with_capacity(header.len() + sealed.len());
        buf.extend_from_slice(&header);
        buf.extend_from_slice(&sealed);
        buf.freeze()
    }

    /// Pings the peer through the server, if the handshake may send more.
    async fn ping(&mut self, key: Key, at: SocketAddr) {
        let ours = self.env.keys.node_keys.public;
        let Some(handshake) = self.handshakes.get_mut(&key) else {
            return;
        };
        if handshake.pings.len() >= MAX_PINGS {
            return;
        }
        let tx_id: [u8; 12] = rand::random();
        handshake.pings.insert(tx_id, Instant::now());
        let peer_disco = handshake.peer_disco;
        let ping = self
            .env
            .disco_packet::<Ping>(Ping::size_with_padding(0), &peer_disco, |ping| {
                ping.node_key = ours;
                ping.tx_id = tx_id;
            });
        // `direct.rs` puts it in a Geneve header without the control bit.
        self.send(
            MessageType::Ping,
            DynEndpoint::udp_relay(at, key.1),
            ping,
            peer_disco,
        )
        .await;
    }

    /// A disco message that came through a relay server: the server's challenge, or the peer's ping or pong.
    async fn relayed(&mut self, msg: &IncomingDiscoMsg) {
        let Some(relay) = msg.sender.as_udp_relay() else {
            return;
        };
        let pkt = msg.packet.get();
        let from = *pkt.sender_pubkey();
        let at = relay.server();
        if let Some(challenge) = pkt.as_msg::<BindUdpRelayEndpointChallenge>() {
            let key = (from, relay.vni(), challenge.remote_key);
            let Some(handshake) = self.handshakes.get_mut(&key) else {
                return;
            };
            if challenge.generation.get() != handshake.generation
                || challenge.vni.get() != handshake.endpoint.vni
                || handshake.answered
            {
                return;
            }
            handshake.answered = true;
            let Some(handshake) = self.handshakes.get(&key) else {
                return;
            };
            let answer = self.handshake_message::<BindUdpRelayEndpointAnswer>(
                handshake,
                Some(challenge.challenge),
            );
            self.send(
                MessageType::BindUdpRelayEndpointAnswer,
                DynEndpoint::udp(at),
                answer,
                from,
            )
            .await;
            self.ping(key, at).await;
            return;
        }
        // From the peer: which of our handshakes, if any, is its.
        let Some(key) = self.handshakes.iter().find_map(|(&key, handshake)| {
            (handshake.peer_disco == from
                && key.1 == relay.vni()
                && handshake.endpoint.addresses.contains(&at))
            .then_some(key)
        }) else {
            return;
        };
        if pkt.as_msg::<Ping>().is_some() {
            // Its handshake is done, ours may be: the answer to it goes out anyway (`disco.rs`), and another
            // ping of ours, as the first may have come too early.
            if self.handshakes.get(&key).is_some_and(|h| h.answered) {
                self.ping(key, at).await;
            }
            return;
        }
        let Some(pong) = pkt.as_msg::<Pong>() else {
            return;
        };
        let Some(sent) = self
            .handshakes
            .get(&key)
            .and_then(|handshake| handshake.pings.get(&pong.tx_id).copied())
        else {
            return;
        };
        let Some(handshake) = self.handshakes.remove(&key) else {
            return;
        };
        self.publish_keys().await;
        let found = RelayPathFound {
            peer: handshake.peer,
            ep: msg.sender.clone(),
            transport: msg.transport,
            latency: sent.elapsed(),
        };
        tracing::debug!(?found, "a path through a relay works");
        if let Err(error) = self.env.publish_noretain(found).await {
            tracing::debug!(%error, "telling of a relay path");
        }
    }

    /// Wakes at the next deadline, and not at all while nothing is under way.
    async fn rearm(&mut self) {
        let next = next_deadline(self.allocations.values(), self.handshakes.values());
        if self.wake.as_ref().map(|(at, _)| *at) == next {
            return;
        }
        if let Some((_, timer)) = self.wake.take() {
            timer.abort();
        }
        let Some(next) = next else {
            return;
        };
        let wait = next.saturating_duration_since(Instant::now());
        let timer = SetTimeout::new(self.slf.clone(), wait, Tick);
        match self
            .env
            .scheduler
            .ask(timer)
            .await
            .with_actor_info(&self.env.scheduler)
        {
            Ok(timer) => self.wake = Some((next, timer)),
            Err(error) => error.report(&self.env, "scheduling the relay manager's next deadline"),
        }
    }

    /// Tells the dataplane whose messages to take, if that has changed.
    async fn publish_keys(&mut self) {
        let keys: HashSet<_> = self.handshakes.keys().map(|(server, ..)| *server).collect();
        if self.published.as_ref() == Some(&keys) {
            return;
        }
        self.published = Some(keys.clone());
        if let Err(error) = self.env.publish(RelayServerKeys(Arc::new(keys))).await {
            tracing::debug!(%error, "telling the dataplane of relay servers");
        }
    }
}

/// The addresses that may be a server's, each once, at most [`MAX_ADDRESSES`], in the order given. Those of this host
/// itself only if `loopback`.
fn usable(addresses: &[SocketAddr], loopback: bool) -> Vec<SocketAddr> {
    let mut usable = Vec::new();
    for &addr in addresses {
        let ip = addr.ip().to_canonical();
        if addr.port() == 0 || !(may_be_peer(ip) || loopback && ip.is_loopback()) {
            continue;
        }
        if !usable.contains(&addr) {
            usable.push(addr);
        }
        if usable.len() == MAX_ADDRESSES {
            break;
        }
    }
    usable
}

/// When an allocation is asked again or given up, or a handshake ends, whichever comes first; none while nothing is
/// under way.
fn next_deadline<'a>(
    allocations: impl Iterator<Item = &'a Allocation>,
    handshakes: impl Iterator<Item = &'a Handshake>,
) -> Option<Instant> {
    let allocations = allocations.map(|allocation| {
        if allocation.asked_again {
            allocation.asked + ALLOCATION_TIMEOUT
        } else {
            allocation.asked + ALLOCATION_RETRY
        }
    });
    allocations
        .chain(handshakes.map(|handshake| handshake.until))
        .min()
}

/// The two disco keys in Go's order (`key.NewSortedPairOfDiscoPublic`).
pub(crate) fn sorted(a: DiscoPublicKey, b: DiscoPublicKey) -> [DiscoPublicKey; 2] {
    if a.as_bytes() <= b.as_bytes() {
        [a, b]
    } else {
        [b, a]
    }
}

type BigEndian32 = zerocopy::U32<zerocopy::NetworkEndian>;

/// The fields of a handshake message: VNI, generation, remote key, challenge.
type HandshakeFields<'a> = (
    &'a mut BigEndian32,
    &'a mut BigEndian32,
    &'a mut DiscoPublicKey,
    &'a mut [u8; CHALLENGE_LEN],
);

/// The messages of the handshake that we send, which have the same fields.
trait HandshakeMessage:
    ts_disco_protocol::Message
    + zerocopy::Immutable
    + zerocopy::TryFromBytes
    + zerocopy::IntoBytes
    + zerocopy::KnownLayout
{
    fn fields(&mut self) -> HandshakeFields<'_>;
}

macro_rules! handshake_message {
    ($($name:ident),*) => {$(
        impl HandshakeMessage for $name {
            fn fields(&mut self) -> HandshakeFields<'_> {
                (
                    &mut self.vni,
                    &mut self.generation,
                    &mut self.remote_key,
                    &mut self.challenge,
                )
            }
        }
    )*};
}

handshake_message!(BindUdpRelayEndpoint, BindUdpRelayEndpointAnswer);

impl Message<Arc<ts_control::StateUpdate>> for RelayManager {
    type Reply = ();

    async fn handle(
        &mut self,
        update: Arc<ts_control::StateUpdate>,
        _: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(node) = &update.node {
            self.node = Some(node.clone());
        }
        if let Some(grants) = &update.cap_grants {
            self.grants.apply(grants);
        }
    }
}

impl Message<FindRelayPath> for RelayManager {
    type Reply = ();

    async fn handle(&mut self, msg: FindRelayPath, _: &mut Context<Self, Self::Reply>) {
        self.find(msg.peer).await;
        self.rearm().await;
    }
}

impl Message<IncomingDiscoMsg> for RelayManager {
    type Reply = ();

    async fn handle(&mut self, msg: IncomingDiscoMsg, _: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();
        let from = *pkt.sender_pubkey();
        if msg.sender.is_disco_coordinator() {
            if let Some(answer) = pkt.as_msg::<AllocateUdpRelayEndpointResponse>() {
                self.allocated(from, answer).await;
            } else if let Some(via) = pkt.as_msg::<CallMeMaybeVia>() {
                self.offered(from, via).await;
            }
        } else {
            self.relayed(&msg).await;
        }
        self.rearm().await;
    }
}

/// When the manager wakes next, if at all: for tests.
#[cfg(test)]
pub(crate) struct NextWake;

#[cfg(test)]
impl Message<NextWake> for RelayManager {
    type Reply = Option<Instant>;

    async fn handle(&mut self, _: NextWake, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.wake.as_ref().map(|(at, _)| *at)
    }
}

impl Message<Tick> for RelayManager {
    type Reply = ();

    async fn handle(&mut self, _: Tick, _: &mut Context<Self, Self::Reply>) {
        let now = Instant::now();
        // The timer that went off, unless this came from one aborted after it did.
        if self.wake.as_ref().is_some_and(|(at, _)| *at <= now) {
            self.wake = None;
        }
        self.allocations
            .retain(|_, allocation| now < allocation.asked + ALLOCATION_TIMEOUT);
        let again: Vec<_> = self
            .allocations
            .iter_mut()
            .filter(|(_, allocation)| {
                !allocation.asked_again && now >= allocation.asked + ALLOCATION_RETRY
            })
            .map(|(&generation, allocation)| {
                allocation.asked_again = true;
                generation
            })
            .collect();
        for generation in again {
            self.ask(generation).await;
        }
        let before = self.handshakes.len();
        self.handshakes.retain(|_, handshake| now < handshake.until);
        if self.handshakes.len() != before {
            self.publish_keys().await;
        }
        self.rearm().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_addresses_that_can_be_a_servers_get_a_bind() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let mut given = vec![
            addr("0.0.0.0:7000"),
            addr("[::]:7000"),
            addr("224.0.0.1:7000"),
            addr("[ff02::1]:7000"),
            addr("255.255.255.255:7000"),
            addr("127.0.0.1:0"),
            addr("127.0.0.1:7000"),
            addr("127.0.0.1:7000"),
            addr("[::1]:7000"),
        ];
        given.extend((7001..7100).map(|port| SocketAddr::from(([127, 0, 0, 1], port))));
        let usable = usable(&given, true);
        assert_eq!(usable.len(), MAX_ADDRESSES);
        assert_eq!(&usable[..2], [addr("127.0.0.1:7000"), addr("[::1]:7000")]);
        assert_eq!(usable[2], addr("127.0.0.1:7001"), "in the order given");
    }

    /// The same that can't be a peer's: this host, the tailnet, and link-local IPv6 without its interface
    /// (brianmacy/tailscale-rs#74).
    #[test]
    fn a_server_is_neither_this_host_nor_in_the_tailnet() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let given = [
            "127.0.0.1:7000",
            "[::1]:7000",
            "[::ffff:127.0.0.1]:7000",
            "100.64.0.1:7000",
            "[::ffff:100.127.0.1]:7000",
            "[fd7a:115c:a1e0::1]:7000",
            "[fe80::1]:7000",
            "192.168.1.2:7000",
            "192.0.2.1:7000",
            "[2001:db8::1]:7000",
        ]
        .map(addr);
        assert_eq!(usable(&given, false), given[7..]);
        assert_eq!(usable(&given, true).len(), 6, "with this host's");
    }

    #[test]
    fn nothing_under_way_needs_no_wake() {
        assert_eq!(next_deadline([].iter(), [].iter()), None);
        let keys = ts_keys::NodeState::generate();
        let asked = Instant::now();
        let mut allocation = Allocation {
            peer: PeerId(1),
            peer_disco: keys.disco_keys.public,
            server: Server {
                node_key: keys.node_keys.public,
                disco_key: keys.disco_keys.public,
            },
            asked,
            asked_again: false,
        };
        let next = |allocation: &Allocation| next_deadline([allocation].into_iter(), [].iter());
        assert_eq!(next(&allocation), Some(asked + ALLOCATION_RETRY));
        allocation.asked_again = true;
        assert_eq!(next(&allocation), Some(asked + ALLOCATION_TIMEOUT));
    }
}
