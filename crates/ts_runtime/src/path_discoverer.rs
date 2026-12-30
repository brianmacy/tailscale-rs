//! Peer path discovery agent.
//!
//! [`PathDiscoverer`] is the top-level supervisor responsible for creating [`PeerPd`] actors in
//! response to [`ActivePeers`] updates (one [`PeerPd`] per peer we are trying to perform path
//! discovery for). As a reminder, [`ActivePeers`] is the set of peers (tracked and published by the
//! dataplane) that have recent _outgoing_ traffic (this node is trying to send packets to the
//! peer). Peers not part of the [`ActivePeers`] set have no retained path information.
//!
//! [`PeerPd`]'s job is to generate disco traffic to attempt to reach the peer through an avenue
//! other than DERP. Currently, this means probing for UDP connectivity by measuring RTT of a disco
//! ping/pong. A `CallMeMaybe` message is sent to the peer after the pings to attempt to get it to
//! open a reverse path, and the endpoints in the one that the peer sends are pinged too. Once a path
//! is found, it's published to the bus and interested actors may consume it -- most importantly, the
//! route updater will update the underlay route table to use the discovered path, meaning that
//! dataplane traffic will begin using it. The first answer makes the path, and a later one replaces
//! it if that path is better (`is_better`).
//!
//! [`PeerPd`]s attempt to perform path discovery immediately on startup and on a repeating time
//! interval thereafter. Currently, the timeout period for ping responses _is_ this interval
//! (`PROBE_PERIOD`). After each interval, the in-flight state is wiped and a new set of
//! `CallMeMaybe` and `Ping` messages go out; hence, if pongs take more time than the interval to
//! come back, the [`PeerPd`] will never record them.
//!
//! The probes go to every address only while they may find a better path, as in Go
//! (`wantFullPingLocked`): while there is no best path or it isn't trusted, or once a minute
//! (`UPGRADE_INTERVAL`) if it takes longer than 5 ms (`GOOD_ENOUGH`). A path that is good enough gets only the
//! heartbeats.
//!
//! The best path is only trusted for a while after the last pong that arrived over it
//! (`TRUST_DURATION`), and pinged more often than others to keep that up (`HEARTBEAT_INTERVAL`).
//! When the trust runs out, the path is withdrawn, so that traffic goes through DERP again until
//! another one is found.
//!
//! While traffic waits because there is no way at all to the peer, neither a path nor DERP, the probes go sooner
//! (brianmacy/tailscale-rs#65): after `FIRST_PAUSE`, then after pauses that double up to `PROBE_PERIOD`, and from
//! anew when something new is learned of the peer or of this node's own addresses. The dataplane says whose
//! traffic waits ([`WaitingForAWay`]): those whose last handshake found no way. Each peer's actor has its own timer.
//!
//! [`PathDiscoverer`] logs one line whenever a peer starts to be reached in another way, under [`LOG_TARGET`].

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message},
    supervision::RestartPolicy,
};
use kameo_actors::scheduler::{SetInterval, SetTimeout};
use smol_str::SmolStr;
use tokio::time::{Instant, MissedTickBehavior};
use ts_dataplane::async_tokio::{ActivePeers, WaitingForAWay};
use ts_disco_protocol::{CallMeMaybe, Ping, Pong};
use ts_keys::DiscoPublicKey;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_util::fmt::IterFmt;

use crate::{
    Error,
    dataplane::IncomingDiscoMsg,
    direct::NewEndpoints,
    disco::{Disco, SendDisco},
    env::Env,
    home_region::region_code,
    outbox::{BusMessage, Waiting},
    peer_tracker::PeerState,
};

/// The log target for changes of the way to peers and of our home region. Their lines have names, but no
/// addresses.
pub const LOG_TARGET: &str = "ts_runtime::path";

const KV_OWNER_LOG: ts_kv_store::Owner = ts_kv_store::Owner("path discovery");

/// How a peer is reached now, as [`PeerPaths`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPath {
    /// Directly, at this address.
    Direct(std::net::SocketAddr),
    /// Through the DERP server of this region (its code, such as `nyc`, or its number); empty if the
    /// peer has no home region.
    Relay(String),
    /// Through a peer relay: the relay server's address and the endpoint's VNI, as Go's `PeerStatus.PeerRelay`.
    PeerRelay {
        /// The relay server's address.
        server: std::net::SocketAddr,
        /// The endpoint's Virtual Network Identifier at the server.
        vni: u32,
    },
}

impl PeerPath {
    /// The path that a UDP endpoint is: direct, or through a peer relay. `None` for DERP, whose path names the
    /// region, which the endpoint doesn't know.
    pub fn from_endpoint(ep: &DynEndpoint) -> Option<Self> {
        if let Some(relay) = ep.as_udp_relay() {
            return Some(Self::PeerRelay {
                server: relay.server(),
                vni: relay.vni(),
            });
        }
        ep.as_udp().map(Self::Direct)
    }

    /// The path to a peer at `endpoint`: as [`Self::from_endpoint`], or else through DERP in its home region.
    pub(crate) fn new(
        store: &crate::kv::KvStore,
        endpoint: Option<&DynEndpoint>,
        region: Option<ts_derp::RegionId>,
    ) -> Self {
        endpoint.and_then(Self::from_endpoint).unwrap_or_else(|| {
            Self::Relay(
                region
                    .map(|id| region_code(store, KV_OWNER_LOG, id))
                    .unwrap_or_default(),
            )
        })
    }
}

/// Asks how each peer with recent traffic is reached. Idle peers have no path and are left out, as Go
/// shows none for them.
#[derive(Debug, Clone, Copy)]
pub struct PeerPaths;

/// How a peer is reached.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Direct,
    Derp,
}

/// Top-level actor responsible for coordinating path discovery for peers.
///
/// Spawns per-peer child actors to handle discovery, then aggregates and debounces results.
pub struct PathDiscoverer {
    active_peers: ActivePeers,
    /// The actors of the active peers, to which their disco messages go: only to the peer's own, rather than
    /// to all, which would grow with the square of the active peers.
    peer_pds: HashMap<PeerId, ActorRef<PeerPd>>,
    best_paths: BestPathMap,
    /// What we have logged last. Peers stay in it when they go inactive, so that only a change is news.
    logged: HashMap<PeerId, Way>,
    env: Env,
}

pub type BestPathMap = HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>;

#[derive(Clone)]
pub struct BestPaths(pub Arc<BestPathMap>);

impl BusMessage for BestPaths {
    const WAITING: Waiting = Waiting::Merge;
}

/// The result of the search for a path to one peer. It is sent as long as there is none, too.
#[derive(Clone)]
pub(crate) struct PeerBestPath {
    pub(crate) peer: PeerId,
    pub(crate) ep: Option<(UnderlayTransportId, DynEndpoint)>,
    /// The round trip over it, when it was found.
    pub(crate) latency: Option<Duration>,
}

impl BusMessage for PeerBestPath {
    const WAITING: Waiting = Waiting::Merge;

    fn can_merge(&self, newer: &Self) -> bool {
        self.peer == newer.peer
    }
}

impl kameo::Actor for PathDiscoverer {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        env.subscribe::<PeerBestPath>(&slf).await?;
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            peer_pds: Default::default(),
            best_paths: Default::default(),
            logged: Default::default(),
            active_peers: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.best_paths.clear();
        self.publish_best_paths().await;

        Ok(())
    }
}

impl PathDiscoverer {
    fn log_change(&mut self, path: &PeerBestPath) {
        let way = match path.ep {
            Some(_) => Way::Direct,
            None => Way::Derp,
        };
        if self.logged.get(&path.peer) == Some(&way) {
            return;
        }

        let store = self.env.kv_store();
        let Some((name, region)) = store.Peers.with(KV_OWNER_LOG, &path.peer, |node| {
            (node.hostname.clone(), node.derp_region)
        }) else {
            return;
        };
        self.logged.insert(path.peer, way);
        match way {
            Way::Direct => {
                tracing::info!(target: LOG_TARGET, peer = %name, rtt = ?path.latency.unwrap_or_default(), "direct path");
            }
            Way::Derp => {
                let region = region.map(|id| region_code(store, KV_OWNER_LOG, id));
                let region = region.unwrap_or_else(|| "none".to_owned());
                tracing::info!(target: LOG_TARGET, peer = %name, %region, "no direct path, going through DERP");
            }
        }
    }

    /// Tells the node of the best paths. Once the node's bus is gone, as when the node stops, nobody is left to
    /// tell.
    async fn publish_best_paths(&self) {
        let published = self
            .env
            .publish(BestPaths(Arc::new(self.best_paths.clone())));
        match published.await {
            Ok(()) => {}
            Err(error) if error.kind == crate::ErrorKind::ActorGone => {
                tracing::debug!(%error, "the node's bus is gone: the best paths go to nobody");
            }
            Err(error) => tracing::error!(%error, "publishing the best paths"),
        }
    }
}

impl Message<PeerPaths> for PathDiscoverer {
    type Reply = Vec<(ts_keys::NodePublicKey, PeerPath)>;

    async fn handle(&mut self, _: PeerPaths, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let store = self.env.kv_store();
        self.active_peers
            .iter()
            .filter_map(|peer| {
                let (key, region) = store
                    .Peers
                    .with(KV_OWNER_LOG, peer, |node| (node.node_key, node.derp_region))?;
                let best = self.best_paths.get(peer).map(|(_, ep)| ep);
                Some((key, PeerPath::new(store, best, region)))
            })
            .collect()
    }
}

impl Message<ActivePeers> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        for &to_create in msg.difference(&self.active_peers) {
            tracing::trace!(peer_id = ?to_create, "spawning actor for active peer");

            let aref = PeerPd::supervise(ctx.actor_ref(), (self.env.clone(), to_create))
                .restart_policy(RestartPolicy::Transient)
                .spawn()
                .await;

            aref.wait_for_startup_result().await.unwrap();
            self.peer_pds.insert(to_create, aref);
        }

        let mut any_deleted = false;
        for to_delete in self.active_peers.difference(&msg) {
            // deletions are handled by the PeerPds themselves
            any_deleted |= self.best_paths.remove(to_delete).is_some();
            self.peer_pds.remove(to_delete);
        }

        if any_deleted {
            self.publish_best_paths().await;
        }

        self.active_peers = msg;
    }
}

impl Message<IncomingDiscoMsg> for PathDiscoverer {
    type Reply = ();

    /// Passes the message on to the actor of the peer that has its sender's disco key, if it is active. Without
    /// waiting: one whose mailbox is full doesn't get it, as from the bus.
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        if self.peer_pds.is_empty() {
            return;
        }
        let key = *msg.packet.get().sender_pubkey();
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        let ids: Vec<PeerId> = peers
            .indexes()
            .disco_key
            .with(&key, |peers| peers.map(|(id, _)| *id).collect())
            .unwrap_or_default();
        for id in ids {
            let Some(pd) = self.peer_pds.get(&id) else {
                continue;
            };
            if let Err(error) = pd.tell(msg.clone()).try_send() {
                tracing::debug!(peer = ?id, %error, "disco message not passed on");
            }
        }
    }
}

impl Message<PeerBestPath> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, path: PeerBestPath, _ctx: &mut Context<Self, Self::Reply>) {
        self.log_change(&path);
        let PeerBestPath { peer, ep, .. } = path;
        if ep.is_some() && !self.active_peers.contains(&peer) {
            tracing::trace!(?peer, "a path to a peer that is no longer active");
            return;
        }
        let changed = match ep {
            Some(ep) => {
                let ret = self.best_paths.insert(peer, ep.clone());
                ret != Some(ep)
            }
            None => self.best_paths.remove(&peer).is_some(),
        };

        if !changed {
            return;
        }

        self.publish_best_paths().await;
    }
}

type TxId = [u8; 12];

const PROBE_PERIOD: Duration = Duration::from_millis(5_000);

/// The first pause before probing again while traffic waits for a way to the peer. Each next one is twice as long,
/// until `PROBE_PERIOD`, when the usual rounds take over. Go has no such rounds: there, a packet with no direct
/// path goes over DERP, and its pings go at most every 5 s.
const FIRST_PAUSE: Duration = Duration::from_millis(250);

/// A best path that takes no longer than this isn't searched to be bettered. As in Go (`goodEnoughLatency`).
const GOOD_ENOUGH: Duration = Duration::from_millis(5);

/// How often a better path is searched while the best one isn't good enough. As in Go (`upgradeInterval`).
const UPGRADE_INTERVAL: Duration = Duration::from_secs(60);

/// How often the best path is pinged, in addition to the probes. As in Go (`heartbeatInterval`).
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(3_000);

/// How long the best path is used without a pong over it. As in Go (`trustUDPAddrDuration`).
const TRUST_DURATION: Duration = Duration::from_millis(6_500);

/// Duration after which peers' "seen endpoints" are cleaned up if they haven't sent traffic.
const SEEN_ENDPOINTS_TIMEOUT: Duration = Duration::from_millis(30_000);

/// How many endpoints are remembered as those a peer was seen at.
const MAX_SEEN_ENDPOINTS: usize = 16;

/// When disco traffic last came from an endpoint.
#[derive(Clone, Copy)]
struct Seen {
    at: Instant,
    /// Whether the peer has answered a ping there, which who only repeats its packets can't.
    answered: bool,
}

/// The path that we have published for a peer.
struct Best {
    transport: UnderlayTransportId,
    ep: DynEndpoint,
    latency: Duration,
    trusted_until: Instant,
}

/// Whether path `a` is better than path `b`. As in Go (`betterAddr`).
///
/// A direct path is better than one through a peer relay, however slow. Otherwise a path gets a point for each
/// percent that it is faster, and some for its kind of address. One point alone is not enough, so that we don't go
/// back and forth between two paths.
fn is_better(a: (&DynEndpoint, Duration), b: (&DynEndpoint, Duration)) -> bool {
    match (a.0.as_udp_relay().is_some(), b.0.as_udp_relay().is_some()) {
        (false, true) => return true,
        (true, false) => return false,
        _ => {}
    }
    let faster = |fast: Duration, slow: Duration| {
        if fast < slow {
            100 - fast.as_nanos() * 100 / slow.as_nanos()
        } else {
            0
        }
    };
    let a_points = faster(a.1, b.1) + address_points(a.0);
    let b_points = faster(b.1, a.1) + address_points(b.0);
    a_points > b_points && (a_points > 1 || b_points > 0)
}

/// Prefers networks that cost nothing and are likely to be near, and IPv6 as the more robust one. Through a peer
/// relay, by the server's address, as in Go.
fn address_points(ep: &DynEndpoint) -> u128 {
    let addr = ep
        .as_udp()
        .or_else(|| ep.as_udp_relay().map(|relay| relay.server()));
    let Some(ip) = addr.map(|addr| addr.ip().to_canonical()) else {
        return 0;
    };
    let (link_local, private) = match ip {
        IpAddr::V4(ip) => (ip.is_link_local(), ip.is_private()),
        IpAddr::V6(ip) => (ip.is_unicast_link_local(), ip.is_unique_local()),
    };
    let kind = match () {
        () if ip.is_loopback() => 50,
        () if link_local => 30,
        () if private => 20,
        () => 0,
    };
    kind + if ip.is_ipv6() { 10 } else { 0 }
}

/// Single-peer path discovery agent.
struct PeerPd {
    peer_id: PeerId,
    disco_key: Option<DiscoPublicKey>,

    /// When we first had enough information to send probes.
    ///
    /// Until then, we try to immediately send a probe whenever we get new information that might make
    /// this possible.
    ///
    /// This is used as a heuristic improvement to reduce the delay to first probe in the common
    /// case. When [`PeerPd`] spawns, there is _usually_ enough info in the system (in retained bus
    /// messages) to immediately start sending probes for the peer. But since bus messages are sent
    /// asynchronously and with no guaranteed order, we will need to wait briefly (milliseconds at
    /// most in a normal system) for all of them to be delivered/until we have enough local info to
    /// actually send the probes. The message handlers for [`PeerState`] and [`NewEndpoints`] thus
    /// _try_ to call [`PeerPd::start_probes`] only if this field is `None`; that function
    /// evaluates whether it has enough info to actually send the probes, and if so, sets this field
    /// (preventing anything other than the scheduled probe intervals from triggering
    /// probes).
    probing_since: Option<Instant>,
    /// When every address was last probed.
    probed_all: Option<Instant>,
    /// How many disco messages it was given.
    disco_received: u64,
    /// When paths through peer relays were last asked for.
    relay_searched: Option<Instant>,

    /// Whether the peer's traffic waits for a way to it, as the dataplane says.
    waits: bool,
    /// When it last stopped waiting. The dataplane forgets a handshake after 5 s, just before the tunnel repeats
    /// it: a wait that ends so briefly goes on.
    waited_until: Option<Instant>,
    /// While probes go sooner because the traffic waits: the next pause, and which timer is the live one.
    sooner: Option<Sooner>,
    /// Counts the timers set for [`ProbeSoon`], so that only the last one counts.
    sooner_timers: u64,
    /// How many rounds of probes went out, for the tests.
    rounds: u64,

    /// Lookup from transaction id to the endpoint to which it corresponds, and when the ping was sent.
    ///
    /// It is expected that we may get incoming pong traffic from endpoints not in this map, e.g.
    /// from timed out probes.
    tx_lookup: HashMap<TxId, (DynEndpoint, Instant)>,
    /// The path in use, if there is one.
    best: Option<Best>,
    /// Heartbeats that were sent over the best path, and when.
    heartbeats: HashMap<TxId, Instant>,

    this_node_endpoints: Arc<[ts_control::Endpoint]>,

    /// Peer's endpoints learned from control which can be used for disco coordination, i.e. which
    /// can be used to send `CallMeMaybe` messages.
    ///
    /// This field is part of a pair with `endpoints_ctrl` -- the two fields are partitioned out of
    /// the peer's endpoints (reported from control) on the basis of their answer to
    /// [`Endpoint::is_disco_coordinator`][ts_transport::Endpoint::is_disco_coordinator]. This field
    /// has those which respond `true`.
    coord_endpoints_ctrl: HashSet<DynEndpoint>,

    /// Endpoints for this peer derived from the most recent netmap.
    /// Excludes endpoints in [`PeerPd::disco_endpoints_ctrl`].
    endpoints_ctrl: HashSet<DynEndpoint>,

    /// Endpoints for this peer derived from the most recent
    /// [`CallMeMaybe`][ts_disco_protocol::CallMeMaybe] disco message.
    endpoints_cmm: HashSet<DynEndpoint>,

    /// Endpoints for which we've seen disco traffic arrive from this peer, mapped to the instant at
    /// which we most recently saw that traffic.
    ///
    /// We always try to reach out back to the peer over these endpoints, even if they're not
    /// sent by control or in a `CallMeMaybe`.
    seen_peer_endpoints: HashMap<DynEndpoint, Seen>,

    env: Env,
}

impl PeerPd {
    pub fn actor_name(peer_id: PeerId) -> SmolStr {
        smol_str::format_smolstr!("peerpd_{}", peer_id.0)
    }

    /// Uses the path that a pong came over, if it is the first or a better one. As in Go (`handlePongConnLocked`).
    async fn path_works(
        &mut self,
        ep: DynEndpoint,
        transport: UnderlayTransportId,
        latency: Duration,
    ) {
        let now = Instant::now();
        let trusted_until = now + TRUST_DURATION;

        if let Some(best) = self.best.as_mut().filter(|best| now < best.trusted_until) {
            if (best.transport, &best.ep) == (transport, &ep) {
                best.latency = latency;
                best.trusted_until = trusted_until;
                return;
            }
            if !is_better((&ep, latency), (&best.ep, best.latency)) {
                return;
            }
        }

        self.heartbeats.clear();
        self.best = Some(Best {
            transport,
            ep,
            latency,
            trusted_until,
        });
        self.publish_best().await;
    }

    async fn publish_best(&self) {
        let best = self.best.as_ref();
        self.env
            .publish_noretain(PeerBestPath {
                peer: self.peer_id,
                ep: best.map(|best| (best.transport, best.ep.clone())),
                latency: best.map(|best| best.latency),
            })
            .await
            .unwrap();
    }

    /// Withdraws the best path if its trust has run out.
    async fn check_trust(&mut self) {
        let now = Instant::now();
        let Some(best) = self.best.take_if(|best| now >= best.trusted_until) else {
            return;
        };

        tracing::debug!(peer_id = ?self.peer_id, ep = ?best.ep, "no pongs over the best path, giving it up");
        self.heartbeats.clear();
        self.publish_best().await;
        // At once, not with the next round: until then packets go through DERP. Go sends its full ping with the
        // next packet.
        self.start_probes().await;
    }

    /// Goes back to DERP and lets a new search begin, because the peer has restarted, as its new disco key shows.
    ///
    /// In Go (`changedActiveDiscoLocked`), packets then go both over the old path and over DERP until there is a
    /// confirmed one. We have one path at a time, and only DERP is sure to reach the peer.
    async fn forget_path(&mut self) {
        self.probing_since = None;
        self.tx_lookup.clear();
        self.heartbeats.clear();
        if self.best.take().is_some() {
            tracing::debug!(peer_id = ?self.peer_id, "the disco key changed, giving the path up");
            self.publish_best().await;
        }
    }

    async fn start_probes(&mut self) {
        let Some(disco_key) = self.disco_key else {
            tracing::trace!("no disco key known for peer, can't send pings");
            return;
        };

        if self.coord_endpoints_ctrl.is_empty() {
            tracing::trace!("no disco coordinator endpoints, can't send callmemaybes");
            return;
        }

        if self.this_node_endpoints.is_empty() {
            tracing::trace!("no node endpoints, skip");
            return;
        }

        self.probing_since.get_or_insert_with(Instant::now);
        self.probed_all = Some(Instant::now());
        self.rounds += 1;

        // A pong to an earlier round may still come: rounds go sooner than PROBE_PERIOD while traffic waits.
        self.tx_lookup
            .retain(|_, (_, sent)| sent.elapsed() < PROBE_PERIOD);
        // If there is none, not before the first probes had time for an answer.
        let probing = self.probing_since.map_or(Duration::ZERO, |at| at.elapsed());
        if self.best.is_some() || probing >= PROBE_PERIOD / 2 {
            self.publish_best().await;
        }

        // Pings go to all endpoints that are not disco coordinators, and they go first: when the peer
        // gets our `CallMeMaybe` and answers it with pings, our router lets those in. As in Go
        // (`sendDiscoPingsLocked`).
        let mut eps = self.seen_peer_endpoints.keys().collect::<HashSet<_>>();
        eps.extend(&self.endpoints_cmm);
        eps.extend(&self.endpoints_ctrl);
        let eps: Vec<_> = eps.into_iter().cloned().collect();
        for ep in eps {
            self.probe(ep, disco_key).await;
        }

        // Send `CallMeMaybe`s on all disco coordinator endpoints. Reminder: coord_endpoints_ctrl is
        // already filtered at reception-time by Endpoint::is_disco_coordinator.
        for ep in &self.coord_endpoints_ctrl {
            let cmm_pkt = self.env.disco_packet::<CallMeMaybe>(
                CallMeMaybe::size_for_endpoint_count(self.this_node_endpoints.len()),
                &disco_key,
                |cmm| {
                    for (tgt, ep) in cmm
                        .endpoints
                        .iter_mut()
                        .zip(self.this_node_endpoints.iter())
                    {
                        *tgt = ep.endpoint.into();
                    }
                },
            );

            self.env
                .publish_noretain(SendDisco {
                    ep: ep.clone(),
                    buf: cmm_pkt,
                    asks: false,
                    peer: Some(disco_key),
                })
                .await
                .unwrap();

            tracing::trace!(?ep, sent_eps = ?self.this_node_endpoints, "sent callmemaybe");
        }
    }

    /// Pings an endpoint. See [`Self::path_works`] for what its answer does.
    async fn probe(&mut self, ep: DynEndpoint, disco_key: DiscoPublicKey) {
        if ep.is_disco_coordinator() {
            return;
        }
        let tx_id = Self::send_disco_ping(&self.env, ep.clone(), disco_key).await;
        self.tx_lookup.insert(tx_id, (ep, Instant::now()));
    }

    /// Remembers where the peer says that it can be reached, and tries that at once. As in Go
    /// (`handleCallMeMaybe`).
    async fn call_me_maybe(&mut self, cmm: &CallMeMaybe) {
        let Some(disco_key) = self.disco_key else {
            return;
        };
        self.endpoints_cmm = Disco::endpoints(cmm).map(DynEndpoint::udp).collect();
        for ep in self.endpoints_cmm.clone() {
            self.probe(ep, disco_key).await;
        }
    }

    /// Sends a ping and returns its transaction id.
    // this is an associated fn because we need to do a partial reborrow through self
    #[tracing::instrument(skip_all, fields(?ep, %disco_key, tx_id = tracing::field::Empty))]
    async fn send_disco_ping(env: &Env, ep: DynEndpoint, disco_key: DiscoPublicKey) -> TxId {
        // TODO(npry): this currently makes the implicit, awkward, and not-generally-correct
        //   assumption that at most one underlay transport id can carry traffic of a given endpoint
        //   type. this isn't a problem currently because derp (the transport that can currently
        //   have multiple transport ids) doesn't exchange ping/pong traffic, and udp only has one
        //   transport id at the moment, so there's no race (currently, the first latency
        //   report for a given endpoint will win). that's fine conceptually -- we want the fastest
        //   endpoint -- but we should be able to measure all paths concurrently/unambiguously.
        //   intend to refactor so that transaction id allocation occurs in the transport --
        //   probably it reports back to us that it's issued a ping (with timestamp + txid), so we
        //   can correlate it to a possible returned pong

        let tx_id = rand::random();
        tracing::Span::current()
            .record("tx_id", tracing::field::debug(IterFmt::contiguous(&tx_id)));

        let ping_buf = env.disco_packet::<Ping>(Ping::size_with_padding(0), &disco_key, |msg| {
            msg.node_key = env.keys.node_keys.public;
            msg.tx_id = tx_id;
        });

        env.publish_noretain(SendDisco {
            ep,
            buf: ping_buf,
            asks: true,
            peer: Some(disco_key),
        })
        .await
        .unwrap();

        tracing::trace!(tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)), "sent disco ping");

        tx_id
    }

    /// Remembers where a disco message of the peer came from, and whether it `answered` a ping of ours there.
    ///
    /// Whoever has seen a message can send it again from anywhere, so without an answer this is no proof that the
    /// peer is there. The limit is for how many others such a one can have us ping, and those without an answer go
    /// first, so that the peer's real ones stay.
    fn note_seen(&mut self, ep: DynEndpoint, answered: bool) {
        let before = self.seen_peer_endpoints.get(&ep);
        let answered = answered || before.is_some_and(|before| before.answered);
        if before.is_none() && self.seen_peer_endpoints.len() >= MAX_SEEN_ENDPOINTS {
            let seen = self.seen_peer_endpoints.iter();
            let first = seen.min_by_key(|(_, seen)| (seen.answered, seen.at));
            if let Some(first) = first.map(|(ep, _)| ep.clone()) {
                self.seen_peer_endpoints.remove(&first);
            }
        }
        let at = Instant::now();
        self.seen_peer_endpoints.insert(ep, Seen { at, answered });
    }

    fn gc_seen_endpoints(&mut self) {
        let now = Instant::now();

        self.seen_peer_endpoints
            .retain(|_, seen| now - seen.at <= SEEN_ENDPOINTS_TIMEOUT);
    }
}

/// The sooner probes while traffic waits for a way to the peer, see [`FIRST_PAUSE`].
#[derive(Clone, Copy)]
struct Sooner {
    /// The pause before the next round.
    pause: Duration,
    /// When the next round goes.
    at: Instant,
}

/// Time for a sooner round of probes, from the timer with this number.
#[derive(Clone, Copy)]
struct ProbeSoon(u64);

impl PeerPd {
    /// Probes sooner while traffic waits and there is no way to the peer: a round at once, and the pauses from the
    /// first again, if `anew` or not yet. Not sooner than [`FIRST_PAUSE`] after the last round of any kind, however
    /// often something new comes, and a round already due by then isn't put off.
    async fn probe_sooner(&mut self, anew: bool, slf: &ActorRef<Self>) {
        if !self.waits || self.best.is_some() {
            self.sooner = None;
            return;
        }
        if self.sooner.is_some() && !anew {
            return;
        }
        let now = Instant::now();
        let at = self
            .probed_all
            .map_or(now, |last| (last + FIRST_PAUSE).max(now));
        let at = self.sooner.map_or(at, |sooner| sooner.at.min(at));
        self.set_sooner_timer(FIRST_PAUSE, at, slf).await;
    }

    /// Sets the timer for the next sooner round at `at`, with `pause` before the one after.
    async fn set_sooner_timer(&mut self, pause: Duration, at: Instant, slf: &ActorRef<Self>) {
        self.sooner = Some(Sooner { pause, at });
        self.sooner_timers += 1;
        let after = at.saturating_duration_since(Instant::now());
        let timer = SetTimeout::new(slf.downgrade(), after, ProbeSoon(self.sooner_timers));
        if let Err(error) = self.env.scheduler.tell(timer).await {
            tracing::error!(%error, "scheduling a sooner probe");
        }
    }
}

impl Message<ProbeSoon> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, timer: ProbeSoon, ctx: &mut Context<Self, Self::Reply>) {
        if timer.0 != self.sooner_timers {
            return;
        }
        let Some(sooner) = self.sooner.take() else {
            return;
        };
        if !self.waits || self.best.is_some() {
            return;
        }
        tracing::trace!(peer_id = ?self.peer_id, next = ?sooner.pause, "no way to the peer and traffic waits: probing sooner");
        self.start_probes().await;
        // Up to the usual rounds, which go on meanwhile.
        if sooner.pause < PROBE_PERIOD {
            let at = Instant::now() + sooner.pause;
            self.set_sooner_timer(sooner.pause * 2, at, ctx.actor_ref())
                .await;
        }
    }
}

impl Message<WaitingForAWay> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, waiting: WaitingForAWay, ctx: &mut Context<Self, Self::Reply>) {
        let waits = waiting.0.contains(&self.peer_id);
        let now = Instant::now();
        if self.waits && !waits {
            self.waited_until = Some(now);
        }
        let began = waits
            && !self.waits
            && self
                .waited_until
                .is_none_or(|until| now - until >= PROBE_PERIOD);
        self.waits = waits;
        if began || !waits {
            self.probe_sooner(began, ctx.actor_ref()).await;
        }
    }
}

/// Periodic maintenance message triggering probes.
#[derive(Clone, Copy)]
struct ScheduleProbe;

/// Periodic maintenance message that pings the best path.
#[derive(Clone, Copy)]
struct Heartbeat;

/// The trust in the best path may have run out.
struct CheckTrust;

impl kameo::Actor for PeerPd {
    type Args = (Env, PeerId);
    type Error = Error;

    async fn on_start(
        (env, peer_id): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        // Disco messages come from the `PathDiscoverer`, only those of this peer.
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<NewEndpoints>(&slf).await?;
        env.subscribe::<WaitingForAWay>(&slf).await?;
        // Few: only the peer's own count.
        env.subscribe::<crate::relay_manager::RelayPathFound>(&slf)
            .await?;

        env.scheduler
            .ask(
                SetInterval::new(slf.downgrade(), PROBE_PERIOD, ScheduleProbe)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .send()
            .await?;
        env.scheduler
            .ask(
                SetInterval::new(slf.downgrade(), HEARTBEAT_INTERVAL, Heartbeat)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .send()
            .await?;

        env.register(Some(Self::actor_name(peer_id)), &slf).await?;

        Ok(Self {
            env,
            peer_id,
            probing_since: None,
            probed_all: None,
            disco_received: 0,
            relay_searched: None,
            waits: false,
            waited_until: None,
            sooner: None,
            sooner_timers: 0,
            rounds: 0,
            best: None,
            heartbeats: Default::default(),
            this_node_endpoints: Default::default(),
            disco_key: Default::default(),
            tx_lookup: Default::default(),
            endpoints_cmm: Default::default(),
            coord_endpoints_ctrl: Default::default(),
            endpoints_ctrl: Default::default(),
            seen_peer_endpoints: Default::default(),
        })
    }
}

impl Message<ScheduleProbe> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, _: ScheduleProbe, _: &mut Context<Self, Self::Reply>) {
        self.gc_seen_endpoints();
        let now = Instant::now();
        if wants_all_probed(self.best.as_ref(), self.probed_all, now) {
            self.start_probes().await;
        }
        if wants_relay_search(self.best.as_ref(), self.relay_searched, now) {
            self.relay_searched = Some(now);
            let find = crate::relay_manager::FindRelayPath { peer: self.peer_id };
            if let Err(error) = self.env.publish_noretain(find).await {
                tracing::debug!(%error, "asking for paths through peer relays");
            }
        }
    }
}

impl Message<crate::relay_manager::RelayPathFound> for PeerPd {
    type Reply = ();

    async fn handle(
        &mut self,
        found: crate::relay_manager::RelayPathFound,
        _: &mut Context<Self, Self::Reply>,
    ) {
        if found.peer == self.peer_id {
            self.path_works(found.ep, found.transport, found.latency)
                .await;
        }
    }
}

/// How often paths through peer relays are looked for while one is used, as in Go (`upgradeUDPRelayInterval`).
const RELAY_UPGRADE_INTERVAL: Duration = Duration::from_secs(60);

/// Whether to ask for paths through peer relays, with `best` the best path and the last ask at `searched`. Not
/// while a direct path is trusted; while one through a relay is, every minute. As in Go
/// (`wantUDPRelayPathDiscoveryLocked`). Without a trusted path, at every round of probes: the relay manager looks
/// at most every [`DISCOVERY_INTERVAL`](crate::relay_manager::DISCOVERY_INTERVAL), counting only the times when
/// it could ask a server, as Go does. A limit here would also count asks made before the netmap had any.
fn wants_relay_search(best: Option<&Best>, searched: Option<Instant>, now: Instant) -> bool {
    let trusted = best.is_some_and(|best| now < best.trusted_until);
    let relayed = best.is_some_and(|best| best.ep.as_udp_relay().is_some());
    if trusted && !relayed {
        return false;
    }
    !trusted || searched.is_some_and(|at| now - at >= RELAY_UPGRADE_INTERVAL)
}

/// Whether every address should be probed now, with `best` the best path and every address probed last at
/// `probed_all`. As in Go (`wantFullPingLocked`).
fn wants_all_probed(best: Option<&Best>, probed_all: Option<Instant>, now: Instant) -> bool {
    let (Some(best), Some(probed_all)) = (best, probed_all) else {
        return true;
    };
    if now >= best.trusted_until {
        return true;
    }
    best.latency > GOOD_ENOUGH && now - probed_all >= UPGRADE_INTERVAL
}

impl Message<Heartbeat> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, _: Heartbeat, ctx: &mut Context<Self, Self::Reply>) {
        self.check_trust().await;

        let (Some(best), Some(disco_key)) = (&self.best, self.disco_key) else {
            return;
        };

        let tx_id = Self::send_disco_ping(&self.env, best.ep.clone(), disco_key).await;
        let now = Instant::now();
        self.heartbeats
            .retain(|_, &mut sent| now - sent < TRUST_DURATION);
        self.heartbeats.insert(tx_id, now);

        // Pongs are missing, so the trust may run out before the next heartbeat.
        let left = best.trusted_until - now;
        if left < HEARTBEAT_INTERVAL
            && let Err(e) = self
                .env
                .scheduler
                .tell(SetTimeout::new(
                    ctx.actor_ref().downgrade(),
                    left,
                    CheckTrust,
                ))
                .await
        {
            tracing::error!(error = %e, "scheduling a check of the best path");
        }
    }
}

impl Message<CheckTrust> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, _: CheckTrust, _: &mut Context<Self, Self::Reply>) {
        self.check_trust().await;
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("single-peer path discovery");

impl Message<Arc<PeerState>> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, ctx: &mut Context<Self, Self::Reply>) {
        // if this peer was deleted from the netmap, let removal from ActivePeers handle killing
        // this actor, otherwise control flow to PathDiscoverer may get confused. we can wipe out
        // our endpoints and stop doing anything because that doesn't interfere.

        if state.deletions.contains(&self.peer_id) {
            for ep in self
                .endpoints_ctrl
                .drain()
                .chain(self.coord_endpoints_ctrl.drain())
            {
                if self.endpoints_cmm.contains(&ep) || self.seen_peer_endpoints.contains_key(&ep) {
                    continue;
                }

                self.tx_lookup.retain(|_, (pinged, _)| *pinged != ep);
            }

            tracing::debug!(peer_id = ?self.peer_id, "peer deletion: state wiped, waiting for disappearance from activepeers");

            return;
        }

        let Some((disco_key, (coord_endpoints, endpoints))) =
            self.env
                .kv_store()
                .Peers
                .with(KV_OWNER, &self.peer_id, |node| {
                    let endpoints = node
                        .underlay_addresses
                        .iter()
                        .copied()
                        .map(DynEndpoint::udp)
                        .chain(core::iter::once(DynEndpoint::derp(node.node_key)))
                        .partition(|x| x.is_disco_coordinator());
                    (node.disco_key, endpoints)
                })
        else {
            return;
        };

        let restarted =
            disco_key.is_some() && self.disco_key.is_some_and(|key| Some(key) != disco_key);
        self.disco_key = disco_key;
        self.coord_endpoints_ctrl = coord_endpoints;
        self.endpoints_ctrl = endpoints;

        tracing::trace!(peer_id = ?self.peer_id, endpoints_ctrl = ?self.endpoints_ctrl, disco_endpoints_ctrl = ?self.coord_endpoints_ctrl, "endpoint state updated");

        if restarted {
            self.forget_path().await;
        }
        if self.probing_since.is_none() {
            self.start_probes().await;
        }
        if state.upserts.contains(&self.peer_id) {
            self.probe_sooner(true, ctx.actor_ref()).await;
        }
    }
}

impl Message<NewEndpoints> for PeerPd {
    type Reply = ();

    /// They change with the network, too.
    async fn handle(&mut self, msg: NewEndpoints, ctx: &mut Context<Self, Self::Reply>) {
        self.this_node_endpoints = msg.0;

        if self.probing_since.is_none() {
            self.start_probes().await;
        }
        self.probe_sooner(true, ctx.actor_ref()).await;
    }
}

impl Message<ActivePeers> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        if !msg.contains(&self.peer_id) {
            tracing::debug!(peer_id = %self.peer_id, "peer went inactive, stopping path discovery");
            ctx.stop();
        }
    }
}

impl Message<IncomingDiscoMsg> for PeerPd {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(sender = ?msg.sender, transport_id = ?msg.transport))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        self.disco_received += 1;
        let pkt = msg.packet.get();

        // It may have a new key, which the store had first.
        if Some(pkt.sender_pubkey()) != self.disco_key.as_ref() {
            return;
        }

        if msg.sender.is_disco_coordinator()
            && let Some(cmm) = pkt.as_msg::<CallMeMaybe>()
        {
            self.call_me_maybe(cmm).await;
            return;
        }

        let pong = pkt.as_msg::<Pong>();
        // Only the peer knows the IDs of our pings, and only by getting them.
        let answered = pong.is_some_and(|pong| {
            let best = self.best.as_ref().map(|best| &best.ep);
            let heartbeat = self.heartbeats.contains_key(&pong.tx_id);
            let probe = self.tx_lookup.get(&pong.tx_id).map(|(ep, _)| ep);
            probe.or(best.filter(|_| heartbeat)) == Some(&msg.sender)
        });
        if answered
            && let Some(addr) = msg.sender.as_udp()
            && let Err(error) = self
                .env
                .publish_noretain(crate::direct::Answered(addr, *pkt.sender_pubkey()))
                .await
        {
            tracing::debug!(%error, "telling the direct transport of an answer");
        }
        self.note_seen(msg.sender, answered);

        let Some(pong) = pong else {
            return;
        };

        tracing::trace!("got pong");

        let now = Instant::now();

        if let Some(sent) = self.heartbeats.remove(&pong.tx_id) {
            if let Some(best) = &mut self.best {
                best.latency = now - sent;
                best.trusted_until = now + TRUST_DURATION;
            }
            return;
        }

        let Some((ep, sent)) = self.tx_lookup.remove(&pong.tx_id) else {
            tracing::trace!(tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&pong.tx_id)), "no pong known with this tx id");
            return;
        };

        let latency = now - sent;
        tracing::trace!(rtt = ?latency, endpoint = ?ep, peer_id = %self.peer_id, "measured latency");
        self.path_works(ep, msg.transport, latency).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::sync::{mpsc, watch};
    use ts_control::{Endpoint, EndpointType};
    use ts_derp::RegionId;
    use ts_disco_protocol::Packet;
    use ts_keys::{DiscoKeyPair, NodeState};

    use super::*;
    use crate::test_util;

    const PEER: PeerId = PeerId(1);
    const TRANSPORT: UnderlayTransportId = UnderlayTransportId(7);

    /// What control says about the peer's address.
    const ADDRESS: &str = "192.0.2.1:41641";

    /// The peer, which only speaks disco, and what we think is the best path to it.
    struct Peer {
        env: Env,
        keys: watch::Receiver<DiscoKeyPair>,
        /// Where it can be reached.
        address: watch::Receiver<DynEndpoint>,
        /// What we have sent: whether each one was a ping.
        pings: mpsc::UnboundedSender<bool>,
        /// Whether pings reach it, and its pongs us.
        reachable: watch::Receiver<bool>,
        path: watch::Sender<Option<DynEndpoint>>,
    }

    impl kameo::Actor for Peer {
        type Args = Self;
        type Error = Error;

        async fn on_start(peer: Self, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            peer.env.subscribe::<SendDisco>(&slf).await?;
            peer.env.subscribe::<BestPaths>(&slf).await?;
            Ok(peer)
        }
    }

    /// Sends us a message from the peer.
    async fn send_us(env: &Env, sender: DynEndpoint, packet: bytes::Bytes) {
        let mut packet = ts_packet::PacketMut::from(&packet[..]);
        Packet::from_encrypted_bytes_mut(packet.as_mut())
            .unwrap()
            .decrypt_in_place(&env.keys.disco_keys.private)
            .unwrap();
        let packet = yoke::Yoke::try_attach_to_cart(packet.freeze(), |buf| {
            // SAFETY: it has just been decrypted.
            unsafe { Packet::from_bytes_unchecked(buf) }
        })
        .unwrap();

        env.publish_noretain(IncomingDiscoMsg {
            transport: TRANSPORT,
            sender,
            packet,
        })
        .await
        .unwrap();
    }

    impl Message<SendDisco> for Peer {
        type Reply = ();

        async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
            let mut ping = msg.buf.to_vec();
            let ping = Packet::from_encrypted_bytes_mut(&mut ping).unwrap();
            let keys = self.keys.borrow().clone();
            let ping = ping.decrypt_in_place(&keys.private).unwrap();
            let ping = ping.as_msg::<Ping>();
            // Not every test looks at them.
            let _unused = self.pings.send(ping.is_some());
            let Some(ping) = ping else {
                return;
            };
            if !*self.reachable.borrow() || msg.ep != *self.address.borrow() {
                return;
            }

            let us = &self.env.keys.disco_keys;
            let pong = Disco::mk_pkt::<Pong>(Pong::size(), &keys, &us.public, |pong| {
                pong.tx_id = ping.tx_id;
            });
            send_us(&self.env, msg.ep, pong).await;
        }
    }

    impl Message<BestPaths> for Peer {
        type Reply = ();

        async fn handle(&mut self, paths: BestPaths, _: &mut Context<Self, Self::Reply>) {
            self.path
                .send_replace(paths.0.get(&PEER).map(|(_, ep)| ep.clone()));
        }
    }

    struct Setup {
        env: Env,
        /// Where the peer answers.
        address: watch::Sender<DynEndpoint>,
        keys: watch::Sender<DiscoKeyPair>,
        reachable: watch::Sender<bool>,
        path: watch::Receiver<Option<DynEndpoint>>,
        pings: mpsc::UnboundedReceiver<bool>,
        discoverer: ActorRef<PathDiscoverer>,
    }

    /// Starts discovery of a path to one active peer.
    async fn start(
        is_reachable: bool,
    ) -> (watch::Sender<bool>, watch::Receiver<Option<DynEndpoint>>) {
        let setup = start_at(ADDRESS, is_reachable).await;
        (setup.reachable, setup.path)
    }

    fn udp(address: &str) -> DynEndpoint {
        DynEndpoint::udp(address.parse().unwrap())
    }

    /// The same for a peer with that address, which may be another one than control knows.
    async fn start_at(address: &str, is_reachable: bool) -> Setup {
        start_with(address, is_reachable, &[ADDRESS]).await
    }

    /// The same, with these addresses known from control.
    async fn start_with(address: &str, is_reachable: bool, control: &[&str]) -> Setup {
        let env = Env::new(NodeState::generate());
        let (address_tx, address_rx) = watch::channel(udp(address));
        let (keys, keys_rx) = watch::channel(DiscoKeyPair::random());
        let (reachable, reachable_rx) = watch::channel(is_reachable);
        let (path_tx, path) = watch::channel(None);
        let (pings_tx, pings) = mpsc::unbounded_channel();
        Peer::spawn(Peer {
            env: env.clone(),
            keys: keys_rx,
            address: address_rx,
            pings: pings_tx,
            reachable: reachable_rx,
            path: path_tx,
        })
        .wait_for_startup()
        .await;
        let discoverer = PathDiscoverer::spawn(env.clone());
        discoverer.wait_for_startup().await;

        let address: SocketAddr = ADDRESS.parse().unwrap();
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        let mut node = test_util::node(1);
        node.disco_key = Some(keys.borrow().public);
        node.underlay_addresses = control.iter().map(|a| a.parse().unwrap()).collect();
        node.derp_region = Some(RegionId(1.try_into().unwrap()));
        txn.Peers.insert(PEER, node);
        txn.commit().unwrap();

        env.publish(Arc::new(PeerState::default())).await.unwrap();
        env.publish(NewEndpoints(Arc::new([Endpoint {
            endpoint: address,
            ty: EndpointType::Local,
        }])))
        .await
        .unwrap();
        env.publish::<ActivePeers>(Arc::new([PEER].into()))
            .await
            .unwrap();

        Setup {
            env,
            address: address_tx,
            keys,
            reachable,
            path,
            pings,
            discoverer,
        }
    }

    /// Tells us that the peer has another address. Returns how long it takes until we use that.
    async fn call_me_maybe(setup: &mut Setup, sender: DynEndpoint, address: &str) -> Duration {
        // The search must have begun, and not be about to begin again.
        tokio::time::sleep(PROBE_PERIOD / 2).await;
        let us = setup.env.keys.disco_keys.public;
        let size = CallMeMaybe::size_for_endpoint_count(1);
        let keys = setup.keys.borrow().clone();
        let packet = Disco::mk_pkt::<CallMeMaybe>(size, &keys, &us, |cmm| {
            cmm.endpoints[0] = address.parse::<SocketAddr>().unwrap().into();
        });
        let start = Instant::now();
        send_us(&setup.env, sender, packet).await;
        let found = setup.path.wait_for(|path| *path == Some(udp(address)));
        let found = tokio::time::timeout(PROBE_PERIOD * 4, found).await;
        drop(found.map(|path| path.map(drop)));
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_from_the_peer_are_tried_at_once() {
        let address = "198.51.100.1:1";
        let mut setup = start_at(address, true).await;
        let node_key = ts_keys::NodeKeyPair::random().public;
        let took = call_me_maybe(&mut setup, DynEndpoint::derp(node_key), address).await;
        assert!(took < Duration::from_millis(100), "{took:?}");
    }

    /// Only control and DERP know who sent something.
    #[tokio::test(start_paused = true)]
    async fn addresses_count_only_if_they_come_over_derp() {
        let address = "198.51.100.1:1";
        let mut setup = start_at(address, true).await;
        let took = call_me_maybe(&mut setup, udp("203.0.113.1:1"), address).await;
        assert_eq!(took, PROBE_PERIOD * 4, "the address was used");
    }

    /// Whoever repeats a packet of the peer from other addresses doesn't make us forget the one where it answered
    /// (brianmacy/tailscale-rs#7).
    #[tokio::test(start_paused = true)]
    async fn repeated_packets_do_not_push_out_a_peers_address() {
        // Only the peer's packets show this address.
        let address = "198.51.100.1:1";
        let mut setup = start_at(address, true).await;
        // The search must have begun.
        tokio::time::sleep(PROBE_PERIOD / 2).await;
        let us = setup.env.keys.disco_keys.public;
        let keys = setup.keys.borrow().clone();
        let ping = Disco::mk_pkt::<Ping>(Ping::size_with_padding(0), &keys, &us, |_| {});
        send_us(&setup.env, udp(address), ping.clone()).await;
        let found = setup.path.wait_for(|path| *path == Some(udp(address)));
        let found = tokio::time::timeout(PROBE_PERIOD * 2, found).await;
        assert!(found.expect("still no path").is_ok());

        setup.reachable.send_replace(false);
        // All of these are newer than its last answer.
        tokio::time::sleep(Duration::from_millis(100)).await;
        for port in 1..=100 {
            let elsewhere = udp(&format!("203.0.113.1:{port}"));
            send_us(&setup.env, elsewhere, ping.clone()).await;
        }
        let lost = tokio::time::timeout(TRUST_DURATION * 2, setup.path.wait_for(Option::is_none));
        assert!(lost.await.expect("still a path").is_ok());

        // Nothing comes from the peer by itself, but our next pings reach it again.
        setup.reachable.send_replace(true);
        let found = setup.path.wait_for(|path| *path == Some(udp(address)));
        let found = tokio::time::timeout(PROBE_PERIOD * 2, found).await;
        assert!(found.expect("the address is forgotten").is_ok());
    }

    /// When the peer gets our addresses, our router has to know its ones already.
    #[tokio::test(start_paused = true)]
    async fn pings_are_sent_before_our_addresses() {
        let mut setup = start_at(ADDRESS, false).await;
        assert_eq!(setup.pings.recv().await, Some(true));
        assert_eq!(setup.pings.recv().await, Some(false));
    }

    /// It isn't kept until the next search, which is when traffic to the peer would still go through DERP.
    #[tokio::test(start_paused = true)]
    async fn the_first_answer_makes_the_path() {
        // A peer becomes active with each first packet after a while.
        let (_reachable, mut path) = start(true).await;
        let soon = Duration::from_millis(100);
        let found = tokio::time::timeout(soon, path.wait_for(Option::is_some)).await;
        assert!(found.expect("still no path").is_ok());
    }

    #[test]
    fn relay_paths_are_looked_for_as_in_go() {
        let now = Instant::now();
        let best = |ep: DynEndpoint, trusted: bool| Best {
            transport: TRANSPORT,
            ep,
            latency: Duration::from_millis(10),
            trusted_until: if trusted {
                now + Duration::from_secs(1)
            } else {
                now
            },
        };
        let direct = best(udp("203.0.113.1:1"), true);
        let relayed = best(
            DynEndpoint::udp_relay("203.0.113.9:7777".parse().unwrap(), 7),
            true,
        );
        let gone = best(udp("203.0.113.1:1"), false);
        let ago = |secs| Some(now - Duration::from_secs(secs));

        // No path, or one no longer trusted: each time; the relay manager keeps to 30 s.
        assert!(wants_relay_search(None, None, now));
        assert!(wants_relay_search(None, ago(1), now));
        assert!(wants_relay_search(Some(&gone), ago(1), now));
        // Never while a direct path is trusted.
        assert!(!wants_relay_search(Some(&direct), None, now));
        assert!(!wants_relay_search(Some(&direct), ago(600), now));
        // Through a relay: for a better one every minute.
        assert!(!wants_relay_search(Some(&relayed), None, now));
        assert!(!wants_relay_search(Some(&relayed), ago(59), now));
        assert!(wants_relay_search(Some(&relayed), ago(60), now));
    }

    #[test]
    fn better_paths_are_chosen_as_in_go() {
        let ms = Duration::from_millis;
        let (public, other) = (udp("203.0.113.1:1"), udp("198.51.100.1:1"));
        let private = udp("192.168.1.1:1");
        let v6 = udp("[2001:db8::1]:1");
        let link_local = udp("[fe80::1]:1");

        assert!(is_better((&public, ms(10)), (&other, ms(20))));
        assert!(!is_better((&public, ms(20)), (&other, ms(10))));
        // Not back and forth between two that are as good as each other.
        assert!(!is_better(
            (&public, Duration::from_micros(9_950)),
            (&other, ms(10))
        ));
        assert!(!is_better((&public, ms(10)), (&other, ms(10))));
        // The same network counts for 20 percent, IPv6 for 10.
        assert!(is_better((&private, ms(11)), (&public, ms(10))));
        assert!(!is_better((&public, ms(10)), (&private, ms(11))));
        assert!(!is_better((&private, ms(15)), (&public, ms(10))));
        assert!(is_better((&v6, ms(10)), (&public, ms(10))));
        assert!(!is_better((&v6, ms(12)), (&public, ms(10))));
        assert!(is_better((&link_local, ms(10)), (&private, ms(10))));
        // No time at all.
        assert!(!is_better((&public, ms(0)), (&other, ms(0))));

        // Through a peer relay only if there is no direct path, however much faster it is (#38).
        let relayed = DynEndpoint::udp_relay("203.0.113.9:7777".parse().unwrap(), 7);
        let other_relay = DynEndpoint::udp_relay("203.0.113.9:7777".parse().unwrap(), 8);
        assert!(is_better((&public, ms(200)), (&relayed, ms(10))));
        assert!(!is_better((&relayed, ms(1)), (&public, ms(200))));
        assert!(is_better((&relayed, ms(10)), (&other_relay, ms(20))));
        assert!(!is_better((&relayed, ms(10)), (&other_relay, ms(10))));
        // Between two relay paths, the server's address counts as a direct path's does, as in Go.
        let near_relay = DynEndpoint::udp_relay("192.168.1.9:7777".parse().unwrap(), 7);
        assert!(is_better((&near_relay, ms(11)), (&relayed, ms(10))));
        assert!(!is_better((&relayed, ms(10)), (&near_relay, ms(11))));
    }

    #[test]
    fn a_path_through_a_peer_relay_is_its_own_kind() {
        let server: SocketAddr = "203.0.113.9:7777".parse().unwrap();
        let relayed = DynEndpoint::udp_relay(server, 7);
        assert_eq!(
            PeerPath::from_endpoint(&relayed),
            Some(PeerPath::PeerRelay { server, vni: 7 })
        );
        assert_eq!(
            PeerPath::from_endpoint(&udp("203.0.113.1:1")),
            Some(PeerPath::Direct("203.0.113.1:1".parse().unwrap()))
        );
        let derp = DynEndpoint::derp(ts_keys::NodeState::generate().node_keys.public);
        assert_eq!(PeerPath::from_endpoint(&derp), None);
    }

    #[tokio::test(start_paused = true)]
    async fn paths_are_told_direct_or_through_derp() {
        let Setup {
            reachable,
            mut path,
            discoverer,
            ..
        } = start_at(ADDRESS, true).await;
        let long = Duration::from_secs(60);
        let paths = async || -> Vec<PeerPath> {
            let found = discoverer.ask(PeerPaths).await.unwrap();
            found.into_iter().map(|(_, path)| path).collect()
        };

        tokio::time::timeout(long, path.wait_for(Option::is_some))
            .await
            .expect("no path found")
            .unwrap();
        let address: SocketAddr = ADDRESS.parse().unwrap();
        assert_eq!(paths().await, vec![PeerPath::Direct(address)]);

        reachable.send_replace(false);
        tokio::time::timeout(long, path.wait_for(Option::is_none))
            .await
            .expect("still using the dead path")
            .unwrap();
        assert_eq!(paths().await, vec![PeerPath::Relay("1".into())]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_path_is_given_up() {
        let (reachable, mut path) = start(true).await;
        let long = Duration::from_secs(60);

        let found = tokio::time::timeout(long, path.wait_for(Option::is_some)).await;
        assert!(found.expect("no path found").is_ok());

        reachable.send_replace(false);
        let dead = Instant::now();
        let given_up = tokio::time::timeout(long, path.wait_for(Option::is_none)).await;
        assert!(given_up.expect("still using the dead path").is_ok());
        assert!(dead.elapsed() <= TRUST_DURATION, "{:?}", dead.elapsed());

        reachable.send_replace(true);
        let found = tokio::time::timeout(long, path.wait_for(Option::is_some)).await;
        assert!(found.expect("path not found again").is_ok());
    }

    /// It may have another port now, and it is always reachable over DERP.
    #[tokio::test(start_paused = true)]
    async fn a_restarted_peer_gets_a_new_path_at_once() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();

        setup.reachable.send_replace(false);
        setup.keys.send_replace(DiscoKeyPair::random());
        let mut txn = setup
            .env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        let mut node = test_util::node(1);
        node.disco_key = Some(setup.keys.borrow().public);
        node.underlay_addresses = vec![ADDRESS.parse().unwrap()];
        node.derp_region = Some(RegionId(1.try_into().unwrap()));
        txn.Peers.insert(PEER, node);
        txn.commit().unwrap();
        while setup.pings.try_recv().is_ok() {}
        let change = PeerState {
            upserts: [PEER].into(),
            ..Default::default()
        };
        setup.env.publish(Arc::new(change)).await.unwrap();

        let soon = Duration::from_millis(100);
        let given_up = tokio::time::timeout(soon, setup.path.wait_for(Option::is_none)).await;
        assert!(given_up.expect("still using the old path").is_ok());
        let ping = tokio::time::timeout(soon, setup.pings.recv()).await;
        assert_eq!(ping.expect("no new search"), Some(true));

        setup.reachable.send_replace(true);
        let found = setup.path.wait_for(Option::is_some);
        let found = tokio::time::timeout(PROBE_PERIOD * 4, found).await;
        assert!(found.expect("no new path").is_ok());
    }

    /// Tells the discovery whose traffic waits for a way.
    async fn waits(env: &Env, peers: impl IntoIterator<Item = PeerId>) {
        let waiting = WaitingForAWay(Arc::new(peers.into_iter().collect()));
        env.publish(waiting).await.unwrap();
    }

    /// How many pings went out in a minute to a peer that never answers, with and without waiting traffic.
    async fn pings_in_a_minute(traffic_waits: bool) -> usize {
        let mut setup = start_at(ADDRESS, false).await;
        if traffic_waits {
            waits(&setup.env, [PEER]).await;
        }
        let minute = Duration::from_secs(60);
        tokio::time::sleep(minute).await;
        let mut pings = 0;
        while let Ok(ping) = setup.pings.try_recv() {
            pings += usize::from(ping);
        }
        pings
    }

    /// While traffic waits and there is no way, a few rounds go sooner, and then the usual pace again
    /// (brianmacy/tailscale-rs#65).
    #[tokio::test(start_paused = true)]
    async fn probes_go_sooner_only_while_traffic_waits() {
        let usual = (Duration::from_secs(60).as_millis() / PROBE_PERIOD.as_millis()) as usize;
        let without = pings_in_a_minute(false).await;
        assert!(
            without <= usual + 1,
            "{without} pings without waiting traffic"
        );
        let with = pings_in_a_minute(true).await;
        // A round at once, then after pauses of 250 ms, 500 ms, 1 s, 2 s and 4 s; then the usual rounds alone.
        assert!(
            with > without,
            "{with} pings with waiting traffic, {without} without"
        );
        assert!(with <= usual + 7, "{with} pings with waiting traffic");
    }

    /// The dataplane forgets the waiting handshake after 5 s, and the tunnel's next one waits again at once: that
    /// doesn't start the sooner rounds again, and neither do changes of other peers.
    #[tokio::test(start_paused = true)]
    async fn a_wait_that_goes_on_starts_the_sooner_rounds_once() {
        let mut setup = start_at(ADDRESS, false).await;
        let minute = Duration::from_secs(60);
        let start = Instant::now();
        let other = PeerId(2);
        while start.elapsed() < minute {
            waits(&setup.env, [PEER]).await;
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            waits(&setup.env, [PEER, other]).await;
            tokio::time::sleep(Duration::from_millis(2_400)).await;
            waits(&setup.env, []).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut pings = 0;
        while let Ok(ping) = setup.pings.try_recv() {
            pings += usize::from(ping);
        }
        let usual = (minute.as_millis() / PROBE_PERIOD.as_millis()) as usize;
        assert!(pings <= usual + 7, "{pings} pings");
    }

    /// The peer ignores our first ping, as it doesn't know us yet; it is reached long before the next usual round.
    #[tokio::test(start_paused = true)]
    async fn a_first_ping_that_is_ignored_is_repeated_soon_while_traffic_waits() {
        for traffic_waits in [true, false] {
            let setup = start_at(ADDRESS, false).await;
            if traffic_waits {
                waits(&setup.env, [PEER]).await;
            }
            let start = Instant::now();
            tokio::time::sleep(Duration::from_millis(10)).await;
            setup.reachable.send_replace(true);
            let mut path = setup.path;
            let found = tokio::time::timeout(PROBE_PERIOD * 2, path.wait_for(Option::is_some));
            found.await.expect("no path").unwrap();
            let took = start.elapsed();
            if traffic_waits {
                assert!(took < Duration::from_millis(500), "{took:?}");
            } else {
                assert!(took >= PROBE_PERIOD, "{took:?} without waiting traffic");
            }
        }
    }

    /// Something new of the peer starts the sooner rounds from the first pause again, but never more often than it.
    #[tokio::test(start_paused = true)]
    async fn news_start_the_sooner_rounds_again() {
        let mut setup = start_at(ADDRESS, false).await;
        waits(&setup.env, [PEER]).await;
        // The sooner rounds are over.
        tokio::time::sleep(Duration::from_secs(10)).await;
        while setup.pings.try_recv().is_ok() {}

        let change = PeerState {
            upserts: [PEER].into(),
            ..Default::default()
        };
        // Far more news than rounds.
        for _ in 0..100 {
            setup.env.publish(Arc::new(change.clone())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut pings = 0;
        while let Ok(ping) = setup.pings.try_recv() {
            pings += usize::from(ping);
        }
        // One second of news: a round every 250 ms at most, and the usual one; PeerState probes once more by itself
        // only before the first round.
        assert!((2..=6).contains(&pings), "{pings} pings");
    }

    /// With a thousand peers that never answer and whose traffic waits, each has its own few rounds.
    #[tokio::test(start_paused = true)]
    async fn a_thousand_waiting_peers_are_probed_within_bounds() {
        const PEERS: u32 = 1_000;
        let mut setup = start_at(ADDRESS, false).await;
        let ids: Vec<PeerId> = (1..=PEERS).map(PeerId).collect();
        let mut txn = setup
            .env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        for &id in &ids[1..] {
            let mut node = test_util::node(1);
            node.hostname = format!("peer{}", id.0);
            node.stable_id = ts_control::StableNodeId(format!("n{}", id.0));
            // The test's peer reads the pings with its key.
            node.disco_key = Some(setup.keys.borrow().public);
            node.underlay_addresses = vec![ADDRESS.parse().unwrap()];
            node.derp_region = Some(RegionId(1.try_into().unwrap()));
            txn.Peers.insert(id, node);
        }
        txn.commit().unwrap();
        setup
            .env
            .publish(Arc::new(PeerState::default()))
            .await
            .unwrap();
        setup
            .env
            .publish::<ActivePeers>(Arc::new(ids.iter().copied().collect()))
            .await
            .unwrap();
        waits(&setup.env, ids.iter().copied()).await;

        let minute = Duration::from_secs(60);
        tokio::time::sleep(minute).await;
        let mut pings = 0;
        while let Ok(ping) = setup.pings.try_recv() {
            pings += usize::from(ping);
        }
        let usual = (minute.as_millis() / PROBE_PERIOD.as_millis()) as usize;
        let per_peer = pings as f64 / PEERS as f64;
        assert!(pings > PEERS as usize * usual, "{per_peer} pings per peer");
        assert!(
            pings <= PEERS as usize * (usual + 7),
            "{per_peer} pings per peer"
        );
    }

    /// How many disco messages a peer's actor was given.
    struct DiscoReceived;

    impl Message<DiscoReceived> for PeerPd {
        type Reply = u64;

        async fn handle(&mut self, _: DiscoReceived, _: &mut Context<Self, Self::Reply>) -> u64 {
            self.disco_received
        }
    }

    /// A discoverer that stops after the node's bus, as when a node stops, stops without a panic. Found
    /// by the simulated link's tests, where each node that stopped panicked here (#35).
    #[tokio::test(start_paused = true)]
    async fn stopping_after_the_bus_is_no_panic() {
        let setup = start_at(ADDRESS, true).await;
        setup.env.bus.stop_gracefully().await.unwrap();
        setup.env.bus.wait_for_shutdown().await;
        setup.discoverer.stop_gracefully().await.unwrap();
        let stopped = setup.discoverer.wait_for_shutdown_result().await;
        assert!(stopped.is_ok(), "{stopped:?}");
    }

    /// A disco message goes only to the actor of the peer that sent it, not to those of all active peers.
    #[tokio::test(start_paused = true)]
    async fn disco_goes_only_to_its_peer() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        let other = PeerId(2);
        let mut txn = setup
            .env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        let mut node = test_util::node(2);
        node.disco_key = Some(DiscoKeyPair::random().public);
        txn.Peers.insert(other, node);
        txn.commit().unwrap();
        setup
            .env
            .publish(Arc::new(PeerState::default()))
            .await
            .unwrap();
        setup
            .env
            .publish::<ActivePeers>(Arc::new([PEER, other].into()))
            .await
            .unwrap();
        // The first peer's pongs to heartbeats come meanwhile.
        tokio::time::sleep(HEARTBEAT_INTERVAL * 3).await;

        let received = async |id| {
            let pd = setup.env.lookup::<PeerPd>(Some(PeerPd::actor_name(id)));
            pd.await.unwrap().ask(DiscoReceived).await.unwrap()
        };
        assert!(received(PEER).await > 0);
        assert_eq!(received(other).await, 0);
    }

    /// Over a path that is good enough, only the heartbeats go, as in Go: not the probes of every address.
    #[tokio::test(start_paused = true)]
    async fn a_good_path_gets_only_heartbeats() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        tokio::time::sleep(PROBE_PERIOD * 2).await;
        while setup.pings.try_recv().is_ok() {}

        let minute = Duration::from_secs(60);
        tokio::time::sleep(minute).await;
        let mut pings = 0;
        while let Ok(ping) = setup.pings.try_recv() {
            pings += usize::from(ping);
        }
        let heartbeats = (minute.as_millis() / HEARTBEAT_INTERVAL.as_millis()) as usize;
        assert!(
            pings <= heartbeats + 1,
            "{pings} pings, {heartbeats} heartbeats"
        );
        assert!(setup.path.borrow().is_some(), "the path stays");
    }

    /// When the best path loses the trust, every address is probed at once, not with the next round: another one
    /// that works is used right away.
    #[tokio::test(start_paused = true)]
    async fn a_lost_path_is_replaced_at_once() {
        const SECOND: &str = "198.51.100.1:41641";
        let mut setup = start_with(ADDRESS, true, &[ADDRESS, SECOND]).await;
        setup
            .path
            .wait_for(|p| p == &Some(udp(ADDRESS)))
            .await
            .unwrap();
        tokio::time::sleep(PROBE_PERIOD * 2).await;

        // The peer moves to the other address. The old path loses the trust within TRUST_DURATION, and the new
        // one must follow at once, not with the next round.
        setup.address.send_replace(udp(SECOND));
        let moved = tokio::time::Instant::now();
        let replaced = setup.path.wait_for(|p| p == &Some(udp(SECOND)));
        tokio::time::timeout(TRUST_DURATION + PROBE_PERIOD * 2, replaced)
            .await
            .expect("no new path")
            .unwrap();
        let took = moved.elapsed();
        assert!(took < TRUST_DURATION + PROBE_PERIOD / 10, "{took:?}");
    }

    /// Every address is probed while there is no trusted path, and once a minute if the best one is slow.
    #[test]
    fn all_are_probed_only_while_that_may_find_a_better_path() {
        let now = Instant::now();
        let best = |latency, trusted: Duration| Best {
            transport: UnderlayTransportId(1),
            ep: udp(ADDRESS),
            latency,
            trusted_until: now + trusted,
        };
        let (fast, slow) = (Duration::from_millis(1), Duration::from_millis(30));
        let trusted = TRUST_DURATION;
        let just = Some(now - PROBE_PERIOD);
        let long = Some(now - UPGRADE_INTERVAL);
        assert!(wants_all_probed(None, just, now), "no path");
        assert!(
            wants_all_probed(Some(&best(fast, trusted)), None, now),
            "never probed"
        );
        assert!(
            wants_all_probed(Some(&best(fast, Duration::ZERO)), just, now),
            "not trusted"
        );
        assert!(
            !wants_all_probed(Some(&best(fast, trusted)), long, now),
            "good enough"
        );
        assert!(
            !wants_all_probed(Some(&best(slow, trusted)), just, now),
            "slow, just probed"
        );
        assert!(
            wants_all_probed(Some(&best(slow, trusted)), long, now),
            "slow, a minute ago"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_short_loss_does_not_change_the_path() {
        let (reachable, mut path) = start(true).await;
        path.wait_for(Option::is_some).await.unwrap();
        path.mark_unchanged();

        for _ in 0..20 {
            // Long enough to lose a heartbeat, and often a probe too.
            reachable.send_replace(false);
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
            reachable.send_replace(true);
            tokio::time::sleep(HEARTBEAT_INTERVAL * 2).await;
            assert!(path.borrow().is_some());
        }
        assert!(!path.has_changed().unwrap(), "the path was given up");
    }

    #[tokio::test(start_paused = true)]
    async fn only_changes_of_the_way_are_logged() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let long = Duration::from_secs(60);
        let (reachable, _path) = start(true).await;
        tokio::time::sleep(long).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("direct path peer=peer1 rtt="),
            "{lines:?}"
        );
        assert!(!lines[0].contains("192.0.2.1"), "{lines:?}");

        reachable.send_replace(false);
        tokio::time::sleep(long).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("through DERP peer=peer1 region=1"),
            "{lines:?}"
        );

        reachable.send_replace(true);
        tokio::time::sleep(long).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("direct path peer=peer1"), "{lines:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_without_a_direct_path_is_logged_once() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let _peer = start(false).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("through DERP peer=peer1"), "{lines:?}");
    }
}
