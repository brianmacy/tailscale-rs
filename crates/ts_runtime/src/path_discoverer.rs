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
//! another one is found. When the system refuses to send on it, it is withdrawn at once ([`SendFailed`]).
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
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    mailbox::{MailboxReceiver, Signal},
    message::{Context, Message},
    supervision::RestartPolicy,
};
use kameo_actors::scheduler::SetTimeout;
use smol_str::SmolStr;
use tokio::time::{Instant, Sleep};
use ts_dataplane::async_tokio::{ActivePeers, WaitingForAWay};
use ts_disco_protocol::{CallMeMaybe, MessageType, Ping, Pong};
use ts_keys::DiscoPublicKey;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_util::fmt::IterFmt;

use crate::{
    Error,
    dataplane::IncomingDiscoMsg,
    direct::{NewEndpoints, SendFailed},
    disco::{Disco, SendDisco},
    env::Env,
    error::{ResultExt as _, Sent as _},
    home_region::region_code,
    multiderp::HomeDerpConnected,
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
    /// The actors of the active peers. Their disco messages go only to the peer's own, straight from the
    /// [`disco_lines`][crate::disco_lines].
    peer_pds: HashMap<PeerId, ActorRef<PeerPd>>,
    best_paths: BestPathMap,
    small_paths: SmallPaths,
    /// What we have logged last. Peers stay in it when they go inactive, so that only a change is news.
    logged: HashMap<PeerId, Way>,
    env: Env,
}

pub type BestPathMap = HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>;

/// The peers of [`BestPaths`] whose path takes small packets only: what goes to them in the tunnel is kept to
/// [`ts_dataplane::SMALL_PATH_INNER`] bytes, and their path stays direct (#69).
pub type SmallPaths = HashSet<PeerId>;

#[derive(Clone)]
pub struct BestPaths(pub Arc<BestPathMap>, pub Arc<SmallPaths>);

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
    /// Whether it takes small packets only, see [`SmallPaths`].
    pub(crate) small: bool,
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
        env.subscribe::<SendFailed>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            peer_pds: Default::default(),
            best_paths: Default::default(),
            small_paths: Default::default(),
            logged: Default::default(),
            active_peers: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.env.disco_lines.remove_all_peers();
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
        let published = self.env.publish(BestPaths(
            Arc::new(self.best_paths.clone()),
            Arc::new(self.small_paths.clone()),
        ));
        published.await.sent(&self.env, "publishing the best paths");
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

            let started = aref.wait_for_startup_result().await;
            // Without the bus or the registry, no other starts either: the node stops.
            if let Err(kameo::error::HookError::Error(error)) = &started
                && error.is_gone()
            {
                error.report(&self.env, "starting to look for a peer's paths");
                return;
            }
            started.unwrap();
            let line = aref.clone().recipient::<IncomingDiscoMsg>().downgrade();
            self.env.disco_lines.add_peer(to_create, line);
            self.peer_pds.insert(to_create, aref);
        }

        let mut any_deleted = false;
        for to_delete in self.active_peers.difference(&msg) {
            // deletions are handled by the PeerPds themselves
            any_deleted |= self.best_paths.remove(to_delete).is_some();
            self.env.disco_lines.remove_peer(to_delete);
            self.peer_pds.remove(to_delete);
        }

        if any_deleted {
            self.publish_best_paths().await;
        }

        self.active_peers = msg;
    }
}

impl Message<SendFailed> for PathDiscoverer {
    type Reply = ();

    /// Passes it on to the actors of the peers that are reached through it: several may be, behind one relay
    /// server. Without waiting: one whose mailbox is full leaves the path when its trust runs out.
    async fn handle(&mut self, failed: SendFailed, _: &mut Context<Self, Self::Reply>) {
        for (id, _) in self
            .best_paths
            .iter()
            .filter(|(_, (_, ep))| *ep == failed.0)
        {
            let Some(pd) = self.peer_pds.get(id) else {
                continue;
            };
            if let Err(error) = pd.tell(failed.clone()).try_send() {
                tracing::debug!(peer = ?id, %error, "a failed send not passed on");
            }
        }
    }
}

impl Message<PeerBestPath> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, path: PeerBestPath, _ctx: &mut Context<Self, Self::Reply>) {
        self.log_change(&path);
        let PeerBestPath {
            peer, ep, small, ..
        } = path;
        if ep.is_some() && !self.active_peers.contains(&peer) {
            tracing::trace!(?peer, "a path to a peer that is no longer active");
            return;
        }
        let small_changed = if small && ep.is_some() {
            self.small_paths.insert(peer)
        } else {
            self.small_paths.remove(&peer)
        };
        let changed = small_changed
            | match ep {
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

/// A full tunnel packet on the wire, of 1280 bytes in WireGuard (32 bytes more) over UDP and IPv4 or IPv6: what a
/// padded ping must be as large as, to show that a path carries such packets (#69). As Go's `TUNToWireMTU(1280)`
/// for IPv6.
const FULL_ON_THE_WIRE_V4: usize = 1280 + 32 + 28;
const FULL_ON_THE_WIRE_V6: usize = 1280 + 32 + 48;

/// The size of the middle ping, on the wire less IP and UDP: a tunnel packet of [`ts_dataplane::SMALL_PATH_INNER`]
/// bytes, 1280 on the wire over IPv6. A path that carries it but not a full one stays direct, with what goes into the
/// tunnel kept to that size; only one that doesn't carry it either is left for DERP (#69).
const SMALL_IN_THE_DATAGRAM: usize = ts_dataplane::SMALL_PATH_INNER as usize + 32;

/// How long a padded ping and the small one beside it have for their answers before the round is judged, at least;
/// on a slower path, twice its round trip.
const SIZE_ANSWER: Duration = Duration::from_secs(1);

/// How many rounds in which the small and the middle ping were answered and neither padded one make a path one that
/// takes small packets only, with no padded one answered between; as many in which only the small one was make it
/// one that doesn't take even those. A round in which the small ping is lost doesn't count: loss isn't size. A round
/// sends a padded ping, the middle one and a padded one again, so that what a queue that is full or a burst of loss
/// takes, the middle ping among them, doesn't look like size. Each round is asked again at once, so it takes about
/// this many seconds. With pings lost at random, four such rounds in a row come in about one check in 2,000,000 at
/// 20 % and one in 4,000 at 50 % (#69).
const SMALL_ONLY_AFTER: u8 = 4;

/// How many of the handshake's initiations go unanswered over a path that takes small packets only before the log
/// says that the handshake doesn't fit. One goes about every 5 s.
const HANDSHAKE_TRIES_UNANSWERED: u32 = 3;

/// How often the path in use is asked again whether it takes full packets, with a padded ping beside a heartbeat.
const SIZE_RECHECK: Duration = UPGRADE_INTERVAL;

/// How often, at most, the path in use is asked about its size for what the dataplane notes, see
/// [`ts_dataplane::SizeWatch`], and how old the last proof that it takes full packets may be while large ones go out
/// to the peer. A check that the dataplane's notes start counts as proof for as long (#69).
const SIZE_SIGNAL_EVERY: Duration = Duration::from_secs(10);

/// How long large packets may go out to the peer with nothing coming back before the path in use is asked about its
/// size, at least; on a slower path, four of its round trips.
const SIZE_UNANSWERED: Duration = Duration::from_secs(1);

/// How many endpoints are remembered as those a peer was seen at.
const MAX_SEEN_ENDPOINTS: usize = 16;

/// How many pings to the peer's addresses can wait for their pong at once; beyond that, the oldest counts as
/// unanswered. Far more than go out within [`PROBE_PERIOD`], after which they do anyway.
const MAX_PROBES: usize = 1024;

/// When disco traffic last came from an endpoint.
#[derive(Clone, Copy)]
struct Seen {
    at: Instant,
    /// Whether the peer has answered a ping there, which who only repeats its packets can't.
    answered: bool,
}

/// What we know of whether an address carries a full tunnel packet (#69).
#[derive(Default)]
struct Size {
    /// Rounds in a row in which the small ping was answered and the padded one not.
    misses: u8,
    /// Whether it takes small packets only: [`SMALL_ONLY_AFTER`] such rounds. It is still used, with the tunnel's
    /// packets kept small.
    small_only: bool,
    /// Rounds in a row, once it takes small packets only, in which the small ping was answered and the middle one,
    /// of [`SMALL_IN_THE_DATAGRAM`], not.
    middle_misses: u8,
    /// Whether it doesn't carry even the middle one: [`SMALL_ONLY_AFTER`] such rounds. Only then is it left for
    /// DERP, if DERP works.
    tiny: bool,
    /// When a middle ping was last answered there.
    middle_proven: Option<Instant>,
    /// When a padded ping was last answered there.
    proven: Option<Instant>,
    /// When a padded ping last went there.
    asked: Option<Instant>,
}

/// Notes that `ep` was asked whether it carries a full packet. At most [`MAX_SEEN_ENDPOINTS`] are kept: the peer names
/// its own addresses, so the one asked longest ago goes.
fn asked_size(sizes: &mut HashMap<DynEndpoint, Size>, ep: &DynEndpoint, now: Instant) {
    if !sizes.contains_key(ep) && sizes.len() >= MAX_SEEN_ENDPOINTS {
        let oldest = sizes
            .iter()
            .min_by_key(|(_, size)| size.asked)
            .map(|(ep, _)| ep.clone());
        if let Some(oldest) = oldest {
            sizes.remove(&oldest);
        }
    }
    sizes.entry(ep.clone()).or_default().asked = Some(now);
}

/// A padded ping and the small one sent beside it, whose answers are still to be judged.
struct SizeCheck {
    ep: DynEndpoint,
    small: TxId,
    padded: TxId,
    padded_again: TxId,
    /// The middle ping, between the padded ones.
    middle: Option<TxId>,
    middle_answered: bool,
    sent: Instant,
    due: Instant,
    small_answered: bool,
}

/// The time to judge the size checks that are due.
struct JudgeSizes;

/// How many pings go to the peer over DERP in a round, to tell whether DERP delivers to it (#69). The round counts as
/// answered if any of them is.
const DERP_PINGS: usize = 2;

/// How long the pings over DERP have for their answers.
const DERP_ANSWER: Duration = Duration::from_secs(2);

/// How many judged rounds in a row, unanswered, make DERP one that doesn't deliver to the peer, and answered, one that
/// does again. With 20 % of pings lost at random, two unanswered rounds in a row come once in about 600 rounds.
const DERP_ROUNDS_TO_CHANGE: u8 = 2;

/// Whether DERP delivers to the peer, as its answers to our pings over it show (#69).
#[derive(Default)]
struct DerpHealth {
    /// `None` until a round has been judged: it counts as delivering, as before it was measured.
    delivers: Option<bool>,
    /// Judged rounds in a row that were answered, and that weren't.
    answered: u8,
    unanswered: u8,
    /// The pings of the round under way, and whether one was answered.
    pings: Vec<TxId>,
    pending_answered: bool,
}

/// The time to judge the round of pings over DERP.
struct JudgeDerp;

/// How well an address carries the tunnel's packets, from worst to best (#69).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Carries {
    /// Not even those of [`ts_dataplane::SMALL_PATH_INNER`] bytes.
    Less,
    /// Those of [`ts_dataplane::SMALL_PATH_INNER`] bytes, not full ones.
    Small,
    /// Full ones, or not known not to.
    Full,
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
    /// The addresses on which the system refused to send while they were the best path, within the last round, and
    /// when it last did.
    send_failed: HashMap<DynEndpoint, Instant>,
    /// Heartbeats and the small pings of size checks that were sent over the best path, and when.
    heartbeats: HashMap<TxId, Instant>,
    /// Whether each address carries a full packet, and the checks under way (#69).
    sizes: HashMap<DynEndpoint, Size>,
    size_checks: Vec<SizeCheck>,
    /// This actor, for the timers of the size checks.
    me: WeakActorRef<Self>,
    /// Whether our home DERP region's connection is up.
    derp_up: bool,
    /// Whether DERP delivers to the peer, as measured.
    derp: DerpHealth,
    /// What the dataplane notes of the large packets that go to the peer, once it has given it, and when the path in
    /// use was last asked about its size for them or by the heartbeat (#69).
    size_watch: Option<Arc<ts_dataplane::HeldSizeWatch>>,
    size_asked_in_use: Option<Instant>,
    /// Whether the log has said that the handshake doesn't fit the path in use.
    told_handshake: bool,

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

    /// When the next round of probes and the next heartbeat are due.
    next_probes: Instant,
    next_heartbeat: Instant,
    /// Wakes this actor for the one that comes first.
    timer: Pin<Box<Sleep>>,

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
        // Never less than before: without another way, a path that takes even less is better than none.
        if self.carries(&ep) == Carries::Less && self.derp_works() {
            return;
        }
        let now = Instant::now();
        let trusted_until = now + TRUST_DURATION;
        let best_carries = self.best.as_ref().map(|best| self.carries(&best.ep));
        let new_carries = self.carries(&ep);

        if let Some(best) = self.best.as_mut().filter(|best| now < best.trusted_until) {
            if (best.transport, &best.ep) == (transport, &ep) {
                best.latency = latency;
                best.trusted_until = trusted_until;
                return;
            }
            // One that takes larger packets beats one that doesn't, however slow.
            if best_carries != Some(new_carries) {
                if best_carries > Some(new_carries) {
                    return;
                }
            } else if !is_better((&ep, latency), (&best.ep, best.latency)) {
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

    /// Whether the peer can be reached through DERP, as far as we can tell: our home region's connection is up, the
    /// peer has a home region, and DERP hasn't been measured to lose what goes to it. A path that doesn't take even
    /// the tunnel's small packets is left for DERP only then (#69).
    fn derp_works(&self) -> bool {
        self.derp_up
            && self.derp.delivers != Some(false)
            && self
                .env
                .kv_store()
                .Peers
                .with(KV_OWNER, &self.peer_id, |node| node.derp_region.is_some())
                .unwrap_or(false)
    }

    /// How well `ep` carries the tunnel's packets, as far as we know (#69).
    fn carries(&self, ep: &DynEndpoint) -> Carries {
        match self.sizes.get(ep) {
            Some(size) if size.tiny => Carries::Less,
            Some(size) if size.small_only => Carries::Small,
            _ => Carries::Full,
        }
    }

    /// Leaves the path in use for DERP if it doesn't carry even the tunnel's small packets and DERP works, and looks
    /// for another.
    async fn leave_if_tiny(&mut self) {
        let tiny = self
            .best
            .as_ref()
            .is_some_and(|best| self.carries(&best.ep) == Carries::Less);
        if !tiny || !self.derp_works() {
            return;
        }
        self.best = None;
        self.heartbeats.clear();
        self.publish_best().await;
        self.start_probes().await;
    }

    async fn publish_best(&self) {
        let best = self.best.as_ref();
        self.env
            .publish_noretain(PeerBestPath {
                peer: self.peer_id,
                ep: best.map(|best| (best.transport, best.ep.clone())),
                latency: best.map(|best| best.latency),
                small: best.is_some_and(|best| self.carries(&best.ep) != Carries::Full),
            })
            .await
            .sent(&self.env, "publishing the peer's best path");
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

    /// Where the peer may be, from all that say so.
    fn known_endpoints(&self) -> HashSet<DynEndpoint> {
        let seen = self.seen_peer_endpoints.keys();
        let told = self.endpoints_cmm.iter().chain(&self.endpoints_ctrl);
        seen.chain(told).cloned().collect()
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
        self.forget_old_probes();
        // If there is none, not before the first probes had time for an answer.
        let probing = self.probing_since.map_or(Duration::ZERO, |at| at.elapsed());
        if self.best.is_some() || probing >= PROBE_PERIOD / 2 {
            self.publish_best().await;
        }

        // Pings go to all endpoints that are not disco coordinators, and they go first: when the peer
        // gets our `CallMeMaybe` and answers it with pings, our router lets those in. As in Go
        // (`sendDiscoPingsLocked`).
        for ep in self.known_endpoints() {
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
                .send_disco(SendDisco {
                    ep: ep.clone(),
                    ty: MessageType::CallMeMaybe,
                    buf: cmm_pkt,
                    asks: false,
                    peer: Some(disco_key),
                })
                .await
                .sent(&self.env, "publishing a call-me-maybe");

            tracing::trace!(?ep, sent_eps = ?self.this_node_endpoints, "sent callmemaybe");
        }
        self.check_derp_by_the_handshake().await;
        self.ask_derp(disco_key).await;
    }

    /// Whether the path in use, `ep`, should be asked about its size for what the dataplane notes of the large packets
    /// that go to the peer: they went out with nothing coming back for [`SIZE_UNANSWERED`], the fast sign; or they
    /// still go out while the last proof that it takes them is older than [`SIZE_SIGNAL_EVERY`], which bounds the
    /// rest, as when small packets keep coming back while large ones are lost. While it takes small packets only, the
    /// latter is how it is seen to take full ones again. At most once in [`SIZE_SIGNAL_EVERY`]; costs nothing while no
    /// large packets go out (#69).
    async fn size_signal(&mut self, ep: &DynEndpoint, now: Instant) -> bool {
        if self
            .size_asked_in_use
            .is_some_and(|at| now - at < SIZE_SIGNAL_EVERY)
        {
            return false;
        }
        // Until the dataplane gives it: one that isn't up yet is asked again at the next heartbeat.
        if self.size_watch.is_none() {
            let peer = self.peer_id;
            match self
                .env
                .ask::<crate::dataplane::DataplaneActor, _>(
                    None,
                    crate::dataplane::GetSizeWatch { peer },
                    false,
                )
                .await
            {
                Ok(watch) => self.size_watch = Some(watch),
                Err(error) => {
                    tracing::debug!(%error, "can't ask the dataplane for its notes on sizes")
                }
            }
        }
        let Some(watch) = &self.size_watch else {
            return false;
        };
        let size = self.sizes.get(ep);
        if size.is_some_and(|size| size.tiny) {
            return false;
        }
        let small_only = size.is_some_and(|size| size.small_only);
        let latency = self
            .best
            .as_ref()
            .map_or(Duration::ZERO, |best| best.latency);
        let std_now = now.into_std();
        let unanswered = !small_only
            && watch
                .unanswered_for(std_now)
                .is_some_and(|ago| ago >= SIZE_UNANSWERED.max(latency * 4));
        let going = watch
            .large_ago(std_now)
            .is_some_and(|ago| ago < HEARTBEAT_INTERVAL);
        let stale = size
            .and_then(|size| size.proven)
            .is_none_or(|at| now - at >= SIZE_SIGNAL_EVERY);
        let ask = unanswered || (going && stale);
        if ask {
            tracing::debug!(target: LOG_TARGET, peer = %self.name(), unanswered, going, stale,
                "asking the path in use about its size");
        }
        ask
    }

    /// Whether it matters if DERP delivers to the peer: the path in use, or one we know, doesn't take even the
    /// tunnel's small packets, so that it is used only while DERP doesn't deliver. Only then do pings go over DERP: a
    /// path that takes small packets is used whatever DERP does, and without a direct path there is nothing but DERP
    /// (#69).
    fn derp_matters(&self) -> bool {
        self.derp_up
            && match &self.best {
                Some(best) => self.carries(&best.ep) == Carries::Less,
                None => self.sizes.values().any(|size| size.tiny),
            }
    }

    /// Sends the round's pings over DERP, if it matters whether it delivers, and sets the time to judge them.
    async fn ask_derp(&mut self, disco_key: DiscoPublicKey) {
        if !self.derp_matters() || !self.derp.pings.is_empty() {
            return;
        }
        let Some(derp) = self.coord_endpoints_ctrl.iter().next().cloned() else {
            return;
        };
        for _ in 0..DERP_PINGS {
            let tx_id = Self::send_disco_ping(&self.env, derp.clone(), disco_key).await;
            self.derp.pings.push(tx_id);
        }
        self.derp.pending_answered = false;
        let timer = SetTimeout::new(self.me.clone(), DERP_ANSWER, JudgeDerp);
        self.env
            .scheduler
            .tell(timer)
            .await
            .with_actor_info(&self.env.scheduler)
            .sent(&self.env, "scheduling the check of DERP");
    }

    /// Notes a pong that came over DERP.
    fn derp_answered(&mut self, tx_id: &TxId) {
        if self.derp.pings.contains(tx_id) {
            self.derp.pending_answered = true;
        }
    }

    /// Notes whether DERP delivers to the peer, and acts on a change: a path that doesn't take even the tunnel's small
    /// packets is used again once DERP doesn't, and left once it does again.
    async fn derp_judged(&mut self, answered: bool) {
        let health = &mut self.derp;
        let was = health.delivers != Some(false);
        if answered {
            health.answered = health.answered.saturating_add(1);
            health.unanswered = 0;
            if health.delivers.is_none() || health.answered >= DERP_ROUNDS_TO_CHANGE {
                health.delivers = Some(true);
            }
        } else {
            health.unanswered = health.unanswered.saturating_add(1);
            health.answered = 0;
            if health.unanswered >= DERP_ROUNDS_TO_CHANGE {
                health.delivers = Some(false);
            }
        }
        match self.derp_changed(was) {
            Some(true) => self.leave_if_tiny().await,
            Some(false) if self.best.is_none() => self.start_probes().await,
            _ => {}
        }
    }

    /// Logs whether DERP delivers, if that changed from `was`, and returns it then.
    fn derp_changed(&self, was: bool) -> Option<bool> {
        let now = self.derp.delivers != Some(false);
        if now == was {
            return None;
        }
        if now {
            tracing::info!(target: LOG_TARGET, peer = %self.name(), "DERP delivers to the peer again");
        } else {
            tracing::info!(target: LOG_TARGET, peer = %self.name(),
                "DERP doesn't deliver to the peer: the direct path is used, small as it is");
        }
        Some(now)
    }

    /// While the peer is reached through DERP and a direct path is known that doesn't take even the tunnel's small
    /// packets, DERP counts as losing what goes to it as soon as the handshake's initiations go unanswered, without
    /// waiting for the rounds (#69). Called as a round begins, whose pings then go to the direct path too.
    async fn check_derp_by_the_handshake(&mut self) {
        if self.best.is_some() || !self.derp_matters() || self.derp.delivers == Some(false) {
            return;
        }
        if self.handshake_unanswered().await {
            self.derp.delivers = Some(false);
            self.derp.answered = 0;
            self.derp_changed(true);
        }
    }

    /// Forgets the pings whose pongs no longer count.
    fn forget_old_probes(&mut self) {
        self.tx_lookup
            .retain(|_, (_, sent)| sent.elapsed() < PROBE_PERIOD);
    }

    /// Pings an endpoint. See [`Self::path_works`] for what its answer does. Only then is it asked about its size: who
    /// names an address, or repeats a packet from it, must not have us send large packets there (#73).
    async fn probe(&mut self, ep: DynEndpoint, disco_key: DiscoPublicKey) {
        if ep.is_disco_coordinator() {
            return;
        }
        let tx_id = Self::send_disco_ping(&self.env, ep.clone(), disco_key).await;
        self.note_probe(tx_id, ep);
    }

    /// Notes a ping that was sent, so that its pong counts.
    fn note_probe(&mut self, tx_id: TxId, ep: DynEndpoint) {
        if self.tx_lookup.len() >= MAX_PROBES {
            let oldest = self.tx_lookup.iter().min_by_key(|(_, (_, sent))| *sent);
            if let Some(oldest) = oldest.map(|(tx_id, _)| *tx_id) {
                self.tx_lookup.remove(&oldest);
            }
        }
        self.tx_lookup.insert(tx_id, (ep, Instant::now()));
    }

    /// Sends a padded ping, as large as a full tunnel packet, to a direct address where the peer has answered, beside
    /// the small one `small` that just went there or was just answered, and sets the time to judge their answers
    /// (#69). Not to DERP or a peer relay.
    async fn ask_size(
        &mut self,
        ep: DynEndpoint,
        small: TxId,
        small_answered: bool,
        disco_key: DiscoPublicKey,
    ) {
        let Some(addr) = ep.as_udp() else {
            return;
        };
        let full = if addr.is_ipv4() {
            FULL_ON_THE_WIRE_V4
        } else {
            FULL_ON_THE_WIRE_V6
        };
        let headers = if addr.is_ipv4() { 28 } else { 48 };
        let padded = Self::send_padded_ping(&self.env, ep.clone(), disco_key, full - headers).await;
        let middle = Some(
            Self::send_padded_ping(&self.env, ep.clone(), disco_key, SMALL_IN_THE_DATAGRAM).await,
        );
        let padded_again =
            Self::send_padded_ping(&self.env, ep.clone(), disco_key, full - headers).await;
        let now = Instant::now();
        let latency = self
            .best
            .as_ref()
            .filter(|best| best.ep == ep)
            .map_or(Duration::ZERO, |best| best.latency);
        let due = now + SIZE_ANSWER.max(latency * 2);
        asked_size(&mut self.sizes, &ep, now);
        self.size_checks.push(SizeCheck {
            ep,
            small,
            padded,
            padded_again,
            middle,
            middle_answered: false,
            sent: now,
            due,
            small_answered,
        });
        let timer = SetTimeout::new(self.me.clone(), due - now, JudgeSizes);
        self.env
            .scheduler
            .tell(timer)
            .await
            .with_actor_info(&self.env.scheduler)
            .sent(&self.env, "scheduling a size check");
    }

    /// Sends a ping of `bytes` in all, its padding zeros, and returns its transaction id.
    async fn send_padded_ping(
        env: &Env,
        ep: DynEndpoint,
        disco_key: DiscoPublicKey,
        bytes: usize,
    ) -> TxId {
        let tx_id = rand::random();
        let fill = |msg: &mut Ping| {
            msg.node_key = env.keys.node_keys.public;
            msg.tx_id = tx_id;
        };
        let small = env
            .disco_packet::<Ping>(Ping::size_with_padding(0), &disco_key, fill)
            .len();
        let padding = bytes.saturating_sub(small);
        let buf = env.disco_packet::<Ping>(Ping::size_with_padding(padding), &disco_key, fill);
        env.send_disco(SendDisco {
            ep,
            ty: MessageType::Ping,
            buf,
            asks: true,
            peer: Some(disco_key),
        })
        .await
        .sent(env, "publishing a padded ping");
        tx_id
    }

    /// Says once, while the path in use takes small packets only and there is no DERP, if the handshake's
    /// initiations go unanswered: they are larger than a full packet (1376 bytes on the wire over IPv4), so no
    /// session comes up (#69). Over IPv4 they are split on the way, so that happens only where fragments are dropped.
    async fn tell_if_the_handshake_does_not_fit(&mut self) {
        let small_only = self
            .best
            .as_ref()
            .is_some_and(|best| self.sizes.get(&best.ep).is_some_and(|size| size.small_only));
        if !small_only {
            self.told_handshake = false;
            return;
        }
        if self.told_handshake || self.derp_works() {
            return;
        }
        let unanswered = self.handshake_unanswered().await;
        if unanswered {
            self.told_handshake = true;
            tracing::info!(target: LOG_TARGET, peer = %self.name(),
                "the direct path is too small for the handshake, and there is no DERP to go by: no session comes up");
        }
    }

    /// Whether the dataplane's handshake with the peer has gone unanswered [`HANDSHAKE_TRIES_UNANSWERED`] times.
    async fn handshake_unanswered(&self) -> bool {
        let store = self.env.kv_store();
        let Some(key) = store
            .Peers
            .with(KV_OWNER, &self.peer_id, |node| node.node_key)
        else {
            return false;
        };
        let health = match self
            .env
            .ask::<crate::dataplane::DataplaneActor, _>(None, crate::GetPeerHealth, false)
            .await
        {
            Ok(health) => health,
            Err(error) => {
                tracing::debug!(%error, "can't ask how the tunnel to the peer is doing");
                return false;
            }
        };
        health.iter().any(|(k, health)| {
            *k == key
                && health
                    .handshake_pending
                    .as_ref()
                    .is_some_and(|pending| pending.initiations >= HANDSHAKE_TRIES_UNANSWERED)
        })
    }

    /// The peer's name, for the log.
    fn name(&self) -> String {
        let store = self.env.kv_store();
        store
            .Peers
            .with(KV_OWNER, &self.peer_id, |node| node.hostname.clone())
            .unwrap_or_default()
    }

    /// Notes the answer `tx_id` if it belongs to a size check. A padded ping's answer makes the address one that
    /// carries full packets at once, and one that took small packets only usable again. Returns whether it was a
    /// padded ping's.
    async fn size_answered(
        &mut self,
        tx_id: &TxId,
        ep: &DynEndpoint,
        transport: UnderlayTransportId,
    ) -> bool {
        for check in &mut self.size_checks {
            if check.small == *tx_id {
                check.small_answered = true;
            }
        }
        if let Some(check) = self
            .size_checks
            .iter_mut()
            .find(|check| check.middle == Some(*tx_id) && check.ep == *ep)
        {
            check.middle_answered = true;
            let latency = check.sent.elapsed();
            let size = self.sizes.entry(ep.clone()).or_default();
            size.middle_misses = 0;
            size.middle_proven = Some(Instant::now());
            if std::mem::take(&mut size.tiny) {
                tracing::info!(target: LOG_TARGET, peer = %self.name(),
                    "the direct path takes the tunnel's small packets again");
                self.path_works(ep.clone(), transport, latency).await;
            }
            return true;
        }
        let Some(at) = self.size_checks.iter().position(|check| {
            (check.padded == *tx_id || check.padded_again == *tx_id) && check.ep == *ep
        }) else {
            return false;
        };
        let check = self.size_checks.remove(at);
        let size = self.sizes.entry(ep.clone()).or_default();
        size.misses = 0;
        size.proven = Some(Instant::now());
        size.middle_misses = 0;
        size.tiny = false;
        if std::mem::take(&mut size.small_only) {
            tracing::info!(target: LOG_TARGET, peer = %self.name(), "the direct path takes full packets again");
            self.path_works(ep.clone(), transport, check.sent.elapsed())
                .await;
            if self.best.as_ref().is_some_and(|best| best.ep == *ep) {
                self.publish_best().await;
            }
        }
        true
    }

    /// Remembers where the peer says that it can be reached, and tries that at once. As in Go
    /// (`handleCallMeMaybe`).
    async fn call_me_maybe(&mut self, cmm: &CallMeMaybe) {
        let Some(disco_key) = self.disco_key else {
            return;
        };
        self.endpoints_cmm = Disco::endpoints(cmm).map(DynEndpoint::udp).collect();
        // While the best path is good enough there are no rounds, which do this otherwise (#82).
        self.forget_old_probes();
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

        env.send_disco(SendDisco {
            ep,
            ty: MessageType::Ping,
            buf: ping_buf,
            asks: true,
            peer: Some(disco_key),
        })
        .await
        .sent(env, "publishing a ping");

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
        self.env
            .scheduler
            .tell(timer)
            .await
            .with_actor_info(&self.env.scheduler)
            .sent(&self.env, "scheduling a sooner probe");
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
        // Disco messages come over the `DiscoLines`, only those of this peer.
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<NewEndpoints>(&slf).await?;
        env.subscribe::<WaitingForAWay>(&slf).await?;
        env.subscribe::<HomeDerpConnected>(&slf).await?;
        // Few: only the peer's own count.
        env.subscribe::<crate::relay_manager::RelayPathFound>(&slf)
            .await?;

        env.register(Some(Self::actor_name(peer_id)), &slf).await?;

        // Both are due at once.
        let now = Instant::now();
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
            send_failed: HashMap::new(),
            heartbeats: Default::default(),
            sizes: Default::default(),
            size_checks: Default::default(),
            me: slf.downgrade(),
            derp_up: false,
            derp: DerpHealth::default(),
            size_watch: None,
            size_asked_in_use: None,
            told_handshake: false,
            this_node_endpoints: Default::default(),
            disco_key: Default::default(),
            tx_lookup: Default::default(),
            endpoints_cmm: Default::default(),
            coord_endpoints_ctrl: Default::default(),
            endpoints_ctrl: Default::default(),
            seen_peer_endpoints: Default::default(),
            next_probes: now,
            next_heartbeat: now,
            timer: Box::pin(tokio::time::sleep_until(now)),
        })
    }

    /// Also does what is due, in the actor's own task: a timer elsewhere would wake a task to wake this one, for each
    /// peer every few seconds (#36). First, so that messages can't put it off.
    async fn next(
        &mut self,
        _: WeakActorRef<Self>,
        mailbox: &mut MailboxReceiver<Self>,
    ) -> Result<Option<Signal<Self>>, Self::Error> {
        loop {
            let due = self.due();
            if due <= Instant::now() {
                self.do_what_is_due().await;
                continue;
            }
            if self.timer.deadline() != due {
                self.timer.as_mut().reset(due);
            }
            tokio::select! {
                biased;
                signal = mailbox.recv() => {
                    if self.best.is_none() {
                        // A path that this finds gets its first heartbeat when the next one would be due.
                        self.next_heartbeat = next_after(self.next_heartbeat, HEARTBEAT_INTERVAL);
                    }
                    return Ok(signal);
                }
                () = self.timer.as_mut() => {}
            }
        }
    }
}

/// The first time after now of those that follow `at` every `period`; `at` itself if it is still to come.
fn next_after(at: Instant, period: Duration) -> Instant {
    let now = Instant::now();
    if at > now {
        return at;
    }
    let into = (now - at).as_nanos() % period.as_nanos();
    // Less than a period, which is a few seconds.
    now + period - Duration::from_nanos(into as u64)
}

impl PeerPd {
    /// When this actor has something to do next. While there is a path, a round of probes that is due waits for the
    /// next heartbeat, so that the peer has one timer, not two.
    fn due(&self) -> Instant {
        if self.best.is_some() {
            self.next_heartbeat
        } else {
            self.next_probes
        }
    }

    async fn do_what_is_due(&mut self) {
        let probes = self.next_probes <= Instant::now();
        self.next_probes = next_after(self.next_probes, PROBE_PERIOD);
        self.next_heartbeat = next_after(self.next_heartbeat, HEARTBEAT_INTERVAL);
        if self.best.is_some() {
            self.heartbeat().await;
            if self.best.is_none() {
                // Its trust had run out, and a round of probes has gone out for that.
                return;
            }
        }
        if probes {
            self.round_of_probes().await;
        }
    }

    async fn round_of_probes(&mut self) {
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

impl PeerPd {
    /// Pings the best path.
    async fn heartbeat(&mut self) {
        self.check_trust().await;

        let (Some(best), Some(disco_key)) = (&self.best, self.disco_key) else {
            return;
        };

        let ep = best.ep.clone();
        let tx_id = Self::send_disco_ping(&self.env, ep.clone(), disco_key).await;
        let now = Instant::now();
        self.heartbeats
            .retain(|_, &mut sent| now - sent < TRUST_DURATION);
        self.heartbeats.insert(tx_id, now);
        let asked = self.sizes.get(&ep).and_then(|size| size.asked);
        if asked.is_none_or(|asked| now - asked >= SIZE_RECHECK) || self.size_signal(&ep, now).await
        {
            self.size_asked_in_use = Some(now);
            self.ask_size(ep, tx_id, false, disco_key).await;
        }
        self.tell_if_the_handshake_does_not_fit().await;
        // While a path that doesn't take even small packets is in use, DERP is asked whether it delivers again.
        self.ask_derp(disco_key).await;
        let Some(best) = &self.best else {
            return;
        };

        // Pongs are missing, so the trust may run out before the next heartbeat.
        let left = best.trusted_until - now;
        if left < HEARTBEAT_INTERVAL
            && let Err(e) = self
                .env
                .scheduler
                .tell(SetTimeout::new(self.me.clone(), left, CheckTrust))
                .await
        {
            tracing::error!(error = %e, "scheduling a check of the best path");
        }
    }
}

impl Message<JudgeDerp> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, _: JudgeDerp, _: &mut Context<Self, Self::Reply>) {
        if self.derp.pings.is_empty() {
            return;
        }
        self.derp.pings.clear();
        let answered = std::mem::take(&mut self.derp.pending_answered);
        self.derp_judged(answered).await;
    }
}

impl Message<JudgeSizes> for PeerPd {
    type Reply = ();

    /// Judges the size checks whose time is up (#69). A round counts only if the small ping was answered: loss
    /// isn't size. While the path in use hasn't shown that it carries full packets, it is asked again at once, so
    /// that a path that doesn't is left within a few seconds.
    async fn handle(&mut self, _: JudgeSizes, _: &mut Context<Self, Self::Reply>) {
        let now = Instant::now();
        let (due, later) = std::mem::take(&mut self.size_checks)
            .into_iter()
            .partition::<Vec<_>, _>(|check| check.due <= now);
        self.size_checks = later;
        for check in due {
            let ep = check.ep;
            let size = self.sizes.entry(ep.clone()).or_default();
            if check.small_answered {
                if check.middle_answered {
                    size.misses = size.misses.saturating_add(1);
                } else {
                    size.middle_misses = size.middle_misses.saturating_add(1);
                }
            }
            let became_small = size.misses >= SMALL_ONLY_AFTER && !size.small_only;
            let became_tiny = size.middle_misses >= SMALL_ONLY_AFTER && !size.tiny;
            let became_small = became_small || (became_tiny && !size.small_only);
            size.small_only |= became_small;
            size.tiny |= became_tiny;
            let tiny = size.tiny;
            // A round that missed is followed at once until it is settled, however recent the last proof.
            let unsettled = (!size.small_only && size.misses > 0) || size.middle_misses > 0;
            let proven = size.proven.is_some_and(|at| now - at < SIZE_SIGNAL_EVERY)
                || (size.small_only
                    && size
                        .middle_proven
                        .is_some_and(|at| now - at < SIZE_SIGNAL_EVERY));
            let in_use = self.best.as_ref().is_some_and(|best| best.ep == ep);
            if became_small && !became_tiny {
                tracing::info!(target: LOG_TARGET, peer = %self.name(),
                    "the direct path takes small packets only: full ones are lost on it, so what goes to the peer \
                     is kept small and the path stays direct");
            }
            if became_tiny {
                if self.derp_works() {
                    tracing::info!(target: LOG_TARGET, peer = %self.name(),
                        "the direct path doesn't take even the tunnel's small packets: going through DERP");
                } else {
                    tracing::info!(target: LOG_TARGET, peer = %self.name(),
                        "the direct path doesn't take even the tunnel's small packets, but there is no other way");
                }
            }
            if tiny {
                if in_use {
                    self.leave_if_tiny().await;
                }
                continue;
            }
            if became_small && in_use {
                self.publish_best().await;
            }
            if in_use
                && (!proven || unsettled)
                && let Some(disco_key) = self.disco_key
            {
                let tx_id = Self::send_disco_ping(&self.env, ep.clone(), disco_key).await;
                // Not as a probe, whose answer would start another check.
                self.heartbeats.insert(tx_id, now);
                self.ask_size(ep, tx_id, false, disco_key).await;
            }
        }
    }
}

impl Message<SendFailed> for PeerPd {
    type Reply = ();

    /// Withdraws the best path if it is the one that failed, and looks for another at once. One that also failed
    /// within the last round is itself tried again only with the next: where pings go out and packets don't, each
    /// pong would bring the path back to lose more of them (#68). The others that didn't fail are pinged at once (#78).
    async fn handle(&mut self, failed: SendFailed, _: &mut Context<Self, Self::Reply>) {
        let Some(best) = self.best.take_if(|best| best.ep == failed.0) else {
            return;
        };
        tracing::debug!(peer_id = ?self.peer_id, ep = ?best.ep, "nothing can be sent on the best path, giving it up");
        self.heartbeats.clear();
        // A pong to an earlier ping doesn't say that we can send now.
        self.tx_lookup.retain(|_, (ep, _)| *ep != best.ep);
        self.publish_best().await;
        self.send_failed
            .retain(|_, at| at.elapsed() < PROBE_PERIOD * 2);
        let again = self.send_failed.insert(best.ep, Instant::now()).is_some();
        if !again {
            self.start_probes().await;
        } else if let Some(disco_key) = self.disco_key {
            for ep in self.known_endpoints() {
                if !self.send_failed.contains_key(&ep) {
                    self.probe(ep, disco_key).await;
                }
            }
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

impl Message<HomeDerpConnected> for PeerPd {
    type Reply = ();

    /// A path that takes small packets only is left once DERP works, and used again at once when it no longer does:
    /// the next pong over it makes it the best path again (#69).
    async fn handle(&mut self, msg: HomeDerpConnected, _: &mut Context<Self, Self::Reply>) {
        let was = std::mem::replace(&mut self.derp_up, msg.0);
        if msg.0 && !was {
            self.leave_if_tiny().await;
        } else if !msg.0 && was && self.best.is_none() && self.sizes.values().any(|size| size.tiny)
        {
            self.start_probes().await;
        }
    }
}

impl Message<NewEndpoints> for PeerPd {
    type Reply = ();

    /// They change with the network, too.
    async fn handle(&mut self, msg: NewEndpoints, ctx: &mut Context<Self, Self::Reply>) {
        self.this_node_endpoints = msg.0;
        // Our network may be another: what any path took before is to be asked again, at the next heartbeat for the
        // path in use (#69).
        for size in self.sizes.values_mut() {
            size.asked = None;
            size.proven = None;
        }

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
        if msg.sender.is_disco_coordinator() {
            if let Some(pong) = pong {
                self.derp_answered(&pong.tx_id);
            }
            return;
        }
        // Only the peer knows the IDs of our pings, and only by getting them.
        let answered = pong.is_some_and(|pong| {
            let best = self.best.as_ref().map(|best| &best.ep);
            let heartbeat = self.heartbeats.contains_key(&pong.tx_id);
            let probe = self.tx_lookup.get(&pong.tx_id).map(|(ep, _)| ep);
            probe.or(best.filter(|_| heartbeat)) == Some(&msg.sender)
        });
        // Only macOS blocks addresses, and only there does the direct transport need to know.
        if answered
            && cfg!(target_os = "macos")
            && let Some(addr) = msg.sender.as_udp()
        {
            let answered = crate::direct::Answered(addr, *pkt.sender_pubkey());
            self.env.disco_lines.answered(answered);
        }
        self.note_seen(msg.sender.clone(), answered);

        let Some(pong) = pong else {
            return;
        };

        tracing::trace!("got pong");

        if self
            .size_answered(&pong.tx_id, &msg.sender, msg.transport)
            .await
        {
            return;
        }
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
        self.path_works(ep.clone(), msg.transport, latency).await;
        if answered && let Some(disco_key) = self.disco_key {
            self.ask_size(ep, pong.tx_id, true, disco_key).await;
        }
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
        /// Who seals its pongs, if not the peer.
        forger: watch::Receiver<Option<DiscoKeyPair>>,
        /// Where it can be reached.
        address: watch::Receiver<DynEndpoint>,
        /// What we have sent: whether each one was a ping.
        pings: mpsc::UnboundedSender<bool>,
        /// Whether pings reach it, and its pongs us.
        reachable: watch::Receiver<bool>,
        /// The largest ping that reaches it, in bytes on the wire over IPv4: the path's MTU.
        mtu: watch::Receiver<usize>,
        /// How many pings in a thousand are lost on the way, at random.
        loss: watch::Receiver<u32>,
        /// The random numbers of the loss, from a seed.
        rng: rand::rngs::StdRng,
        /// How many padded pings we have sent, which `pings` leaves out.
        padded: Arc<std::sync::atomic::AtomicUsize>,
        /// How many small pings went to other peers.
        others_pings: Arc<std::sync::atomic::AtomicUsize>,
        /// How many bytes of disco went to UDP addresses where the peer isn't.
        elsewhere: Arc<std::sync::atomic::AtomicUsize>,
        /// Whether pings over DERP reach it, how many in a thousand are lost there, and how many came.
        derp_reachable: watch::Receiver<bool>,
        derp_loss: watch::Receiver<u32>,
        derp_pings: Arc<std::sync::atomic::AtomicUsize>,
        path: watch::Sender<Option<DynEndpoint>>,
        /// Whether the path is published as one that takes small packets only.
        small: watch::Sender<bool>,
    }

    impl kameo::Actor for Peer {
        type Args = Self;
        type Error = Error;

        async fn on_start(peer: Self, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            test_util::disco_goes_to(&peer.env, &slf).await?;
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

        env.disco_arrived(IncomingDiscoMsg {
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
            let keys = self.keys.borrow().clone();
            // What goes to another peer, as in a test with two, is sealed for that one's key, not for this.
            if msg.peer.is_some_and(|peer| peer != keys.public) {
                let small = Packet::size_for_message(Ping::size_with_padding(0));
                if msg.ty == MessageType::Ping && msg.buf.len() == small {
                    self.others_pings
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                return;
            }
            if msg.ep.as_udp().is_some() && msg.ep != *self.address.borrow() {
                self.elsewhere
                    .fetch_add(msg.buf.len(), std::sync::atomic::Ordering::Relaxed);
            }
            let mut ping = msg.buf.to_vec();
            let ping = Packet::from_encrypted_bytes_mut(&mut ping).unwrap();
            let ping = ping.decrypt_in_place(&keys.private).unwrap();
            let ping = ping.as_msg::<Ping>();
            // Not every test looks at them. Padded pings, which ask whether full packets fit (#69), and those over
            // DERP are counted by the tests that are about them, not with the rounds.
            if msg.ep.is_disco_coordinator() && ping.is_some() {
                self.derp_pings
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else if ping.is_some_and(|ping| !ping.padding.is_empty()) {
                self.padded
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                let _unused = self.pings.send(ping.is_some());
            }
            let Some(ping) = ping else {
                return;
            };
            let (reachable, loss) = if msg.ep.is_disco_coordinator() {
                (*self.derp_reachable.borrow(), *self.derp_loss.borrow())
            } else {
                let here = msg.ep == *self.address.borrow();
                (*self.reachable.borrow() && here, *self.loss.borrow())
            };
            if !reachable {
                return;
            }
            // The disco packet is all of the UDP datagram.
            if msg.buf.len() + 28 > *self.mtu.borrow() {
                return;
            }
            if rand::RngExt::random_range(&mut self.rng, 0..1000) < loss {
                return;
            }

            let us = &self.env.keys.disco_keys;
            let forger = self.forger.borrow().clone();
            let keys = forger.unwrap_or(keys);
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
            self.small.send_replace(paths.1.contains(&PEER));
        }
    }

    struct Setup {
        env: Env,
        /// Where the peer answers.
        address: watch::Sender<DynEndpoint>,
        keys: watch::Sender<DiscoKeyPair>,
        forger: watch::Sender<Option<DiscoKeyPair>>,
        reachable: watch::Sender<bool>,
        mtu: watch::Sender<usize>,
        loss: watch::Sender<u32>,
        padded: Arc<std::sync::atomic::AtomicUsize>,
        others_pings: Arc<std::sync::atomic::AtomicUsize>,
        elsewhere: Arc<std::sync::atomic::AtomicUsize>,
        derp_reachable: watch::Sender<bool>,
        derp_loss: watch::Sender<u32>,
        derp_pings: Arc<std::sync::atomic::AtomicUsize>,
        path: watch::Receiver<Option<DynEndpoint>>,
        small: watch::Receiver<bool>,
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
        let (forger, forger_rx) = watch::channel(None);
        let (reachable, reachable_rx) = watch::channel(is_reachable);
        let (mtu, mtu_rx) = watch::channel(usize::MAX);
        let (loss, loss_rx) = watch::channel(0);
        let padded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let others_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let elsewhere = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (derp_reachable, derp_reachable_rx) = watch::channel(true);
        let (derp_loss, derp_loss_rx) = watch::channel(0);
        let derp_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (path_tx, path) = watch::channel(None);
        let (small_tx, small) = watch::channel(false);
        let (pings_tx, pings) = mpsc::unbounded_channel();
        Peer::spawn(Peer {
            env: env.clone(),
            keys: keys_rx,
            forger: forger_rx,
            address: address_rx,
            pings: pings_tx,
            reachable: reachable_rx,
            mtu: mtu_rx,
            loss: loss_rx,
            rng: rand::SeedableRng::seed_from_u64(69),
            padded: padded.clone(),
            others_pings: others_pings.clone(),
            elsewhere: elsewhere.clone(),
            derp_reachable: derp_reachable_rx,
            derp_loss: derp_loss_rx,
            derp_pings: derp_pings.clone(),
            path: path_tx,
            small: small_tx,
        })
        .wait_for_startup()
        .await;
        // It gets the peer's call-me-maybes first.
        Disco::spawn(env.clone()).wait_for_startup().await;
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
        env.publish(HomeDerpConnected(true)).await.unwrap();

        Setup {
            env,
            address: address_tx,
            keys,
            forger,
            reachable,
            mtu,
            loss,
            padded,
            others_pings,
            elsewhere,
            derp_reachable,
            derp_loss,
            derp_pings,
            path,
            small,
            pings,
            discoverer,
        }
    }

    /// Tells us that the peer has these addresses.
    async fn send_call_me_maybe(setup: &Setup, sender: DynEndpoint, addresses: &[SocketAddr]) {
        let us = setup.env.keys.disco_keys.public;
        let size = CallMeMaybe::size_for_endpoint_count(addresses.len());
        let keys = setup.keys.borrow().clone();
        let packet = Disco::mk_pkt::<CallMeMaybe>(size, &keys, &us, |cmm| {
            for (endpoint, &address) in cmm.endpoints.iter_mut().zip(addresses) {
                *endpoint = address.into();
            }
        });
        send_us(&setup.env, sender, packet).await;
    }

    /// As many addresses as we ping for one call-me-maybe, where the peer isn't.
    fn strangers(third: u8) -> Vec<SocketAddr> {
        let hosts = 1..=32;
        hosts
            .map(|host| ([203, 0, third, host], 1).into())
            .collect()
    }

    /// Tells us that the peer has another address. Returns how long it takes until we use that.
    async fn call_me_maybe(setup: &mut Setup, sender: DynEndpoint, address: &str) -> Duration {
        // The search must have begun, and not be about to begin again.
        tokio::time::sleep(PROBE_PERIOD / 2).await;
        let start = Instant::now();
        send_call_me_maybe(setup, sender, &[address.parse().unwrap()]).await;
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

    /// A peer can't have us send much to addresses that it names (brianmacy/tailscale-rs#73): one small ping each, and
    /// nothing more for what it sends within [`CALL_EVERY`](crate::disco::CALL_EVERY).
    #[tokio::test(start_paused = true)]
    async fn a_call_me_maybe_costs_little() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        // With a path that is good enough, nothing else is sent to these addresses.
        tokio::time::sleep(PROBE_PERIOD * 2).await;
        let sent = || setup.elsewhere.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(sent(), 0);

        let derp = DynEndpoint::derp(ts_keys::NodeKeyPair::random().public);
        send_call_me_maybe(&setup, derp.clone(), &strangers(1)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let first = sent();
        eprintln!("{first} bytes for one call-me-maybe");
        let ping = Packet::size_for_message(Ping::size_with_padding(0));
        assert!((ping..=32 * ping).contains(&first), "{first} bytes");

        for third in 2..100 {
            send_call_me_maybe(&setup, derp.clone(), &strangers(third)).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sent(), first, "more within the time");
        // The last of them has its turn, and no other.
        tokio::time::sleep(PROBE_PERIOD * 2).await;
        let all = sent();
        assert!((first + ping..=2 * 32 * ping).contains(&all), "{all} bytes");
    }

    /// How many pings the peer's actor remembers.
    struct Probes;

    impl Message<Probes> for PeerPd {
        type Reply = usize;

        async fn handle(&mut self, _: Probes, _: &mut Context<Self, Self::Reply>) -> usize {
            self.tx_lookup.len()
        }
    }

    /// A peer that keeps naming addresses where it isn't, while the path to it is good enough so that there are no
    /// rounds of probes, doesn't have us remember ever more pings (brianmacy/tailscale-rs#82).
    #[tokio::test(start_paused = true)]
    async fn pings_without_a_pong_are_forgotten() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        let derp = DynEndpoint::derp(ts_keys::NodeKeyPair::random().public);
        let mut most = 0;
        for third in 0..200 {
            send_call_me_maybe(&setup, derp.clone(), &strangers(third)).await;
            tokio::time::sleep(crate::disco::CALL_EVERY).await;
            let pd = setup.env.lookup::<PeerPd>(Some(PeerPd::actor_name(PEER)));
            most = most.max(pd.await.unwrap().ask(Probes).await.unwrap());
        }
        // Those of the last PROBE_PERIOD: two messages, and the first round.
        assert!((32..=3 * 32).contains(&most), "{most} pings remembered");
    }

    /// Of the call-me-maybes that come too soon after another, the newest isn't lost: its address is used as soon as
    /// it has its turn.
    #[tokio::test(start_paused = true)]
    async fn the_newest_call_me_maybe_has_its_turn() {
        let address = "198.51.100.1:1";
        let mut setup = start_at(address, true).await;
        tokio::time::sleep(PROBE_PERIOD / 2).await;
        let derp = DynEndpoint::derp(ts_keys::NodeKeyPair::random().public);
        for third in 1..10 {
            send_call_me_maybe(&setup, derp.clone(), &strangers(third)).await;
        }
        let took = call_me_maybe(&mut setup, derp, address).await;
        // It came PROBE_PERIOD / 2 after the first.
        let left = crate::disco::CALL_EVERY - PROBE_PERIOD / 2;
        assert!(took >= left, "{took:?}");
        assert!(took < left + Duration::from_millis(100), "{took:?}");
    }

    /// Whoever repeats a packet of the peer from other addresses has us send only small pings there.
    #[tokio::test(start_paused = true)]
    async fn repeated_packets_cost_little() {
        let setup = start_at(ADDRESS, false).await;
        tokio::time::sleep(PROBE_PERIOD / 2).await;
        let us = setup.env.keys.disco_keys.public;
        let keys = setup.keys.borrow().clone();
        // A pong that answers nothing gets no answer itself.
        let pong = Disco::mk_pkt::<Pong>(Pong::size(), &keys, &us, |_| {});
        for address in strangers(1) {
            send_us(&setup.env, DynEndpoint::udp(address), pong.clone()).await;
        }
        tokio::time::sleep(PROBE_PERIOD).await;
        let sent = setup.elsewhere.load(std::sync::atomic::Ordering::Relaxed);
        let ping = Packet::size_for_message(Ping::size_with_padding(0));
        assert!(
            (ping..=MAX_SEEN_ENDPOINTS * ping).contains(&sent),
            "{sent} bytes in a round"
        );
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

    /// The node's bus stops first when the node stops, and a path that goes dead then can't be published (#71): the
    /// peer's actor goes on, and stops when it is told to, without a panic.
    #[tokio::test(start_paused = true)]
    async fn a_path_lost_after_the_bus_stopped_is_no_panic() {
        let setup = start_at(ADDRESS, true).await;
        let long = Duration::from_secs(60);
        let mut path = setup.path.clone();
        let found = tokio::time::timeout(long, path.wait_for(Option::is_some)).await;
        assert!(found.expect("no path found").is_ok());
        let pd = setup.env.lookup::<PeerPd>(Some(PeerPd::actor_name(PEER)));
        let pd = pd.await.unwrap();

        setup.env.bus.stop_gracefully().await.unwrap();
        setup.env.bus.wait_for_shutdown().await;
        // Its best path loses its trust, and pings go on: each would be published.
        setup.reachable.send_replace(false);
        tokio::time::sleep(TRUST_DURATION * 2).await;
        if !pd.is_alive() {
            let ended = pd.wait_for_shutdown_with_result(|result| format!("{result:?}"));
            panic!("the peer's actor has stopped by itself: {}", ended.await);
        }
        pd.stop_gracefully().await.unwrap();
        let ended = pd.wait_for_shutdown_with_result(|result| format!("{result:?}"));
        let ended = ended.await;
        assert!(!ended.contains("Panic"), "{ended}");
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
            // Each has its own room for messages by its key.
            node.disco_key = Some(DiscoKeyPair::random().public);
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
        let mut pings = setup
            .others_pings
            .load(std::sync::atomic::Ordering::Relaxed);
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

    /// Gives a peer's actor a size watch, as the dataplane would, which the test then marks as traffic goes.
    struct UseSizeWatch(Arc<ts_dataplane::HeldSizeWatch>);

    impl Message<UseSizeWatch> for PeerPd {
        type Reply = ();

        async fn handle(&mut self, msg: UseSizeWatch, _: &mut Context<Self, Self::Reply>) {
            self.size_watch = Some(msg.0);
        }
    }

    /// Traffic to the peer as the dataplane notes it: large packets every 100 ms, and, while `answered` says so,
    /// something back from the peer after each, as TCP's ACKs or other traffic.
    async fn large_traffic(
        setup: &Setup,
        answered: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let watch = Arc::new(ts_dataplane::SizeWatch::new(Instant::now().into_std()));
        let pd = setup.env.lookup::<PeerPd>(Some(PeerPd::actor_name(PEER)));
        pd.await
            .unwrap()
            .ask(UseSizeWatch(Arc::new(watch.hold())))
            .await
            .unwrap();
        tokio::spawn(async move {
            loop {
                watch.large_out(Instant::now().into_std());
                tokio::time::sleep(Duration::from_millis(50)).await;
                if *answered.borrow() {
                    watch.came_in();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    }

    /// Whether the path is published as small at any time within `limit`.
    async fn turns_small_within(setup: &mut Setup, limit: Duration) -> bool {
        tokio::time::timeout(limit, setup.small.wait_for(|small| *small))
            .await
            .is_ok()
    }

    /// How many size checks went out since `padded`, the count of padded pings then: three padded pings each.
    fn checks_since(setup: &Setup, padded: usize) -> usize {
        (setup.padded.load(std::sync::atomic::Ordering::Relaxed) - padded) / 3
    }

    /// A peer's actor that couldn't get the size watch, as before the dataplane was up, asks for it again at a later
    /// heartbeat, so that a path that turns small under large packets is still seen soon (#69).
    #[tokio::test(start_paused = true)]
    async fn the_size_watch_is_asked_for_again_after_a_failed_ask() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        // Heartbeats without a dataplane: each ask fails.
        tokio::time::sleep(HEARTBEAT_INTERVAL * 3).await;
        // A real dataplane, on a node of its own so that what it publishes, such as no active peers, stays there; then
        // found by this one's registry.
        let dataplane = crate::dataplane::DataplaneActor::spawn(Env::new(NodeState::generate()));
        dataplane.wait_for_startup().await;
        setup.env.register(None, &dataplane).await.unwrap();
        // The dataplane's own notes, as it marks them for what goes to the peer.
        let watch = dataplane
            .ask(crate::dataplane::GetSizeWatch { peer: PEER })
            .await
            .unwrap();
        let (answered, answered_rx) = watch::channel(true);
        let _traffic = tokio::spawn(async move {
            loop {
                watch.large_out(Instant::now().into_std());
                tokio::time::sleep(Duration::from_millis(50)).await;
                if *answered_rx.borrow() {
                    watch.came_in();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        // Past the first minute's check, then the path takes small packets only and nothing comes back.
        tokio::time::sleep(Duration::from_secs(70)).await;
        assert!(!*setup.small.borrow());
        setup.mtu.send_replace(SMALL_MTU);
        answered.send_replace(false);
        assert!(turns_small_within(&mut setup, Duration::from_secs(15)).await);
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

    /// Sends us pongs of the peer with this transaction ID, every second for as long as a path without pongs is kept.
    async fn wrong_pongs(setup: &Setup) {
        let keys = setup.keys.borrow().clone();
        let us = setup.env.keys.disco_keys.public;
        for _ in 0..(TRUST_DURATION + HEARTBEAT_INTERVAL).as_secs() {
            let pong = Disco::mk_pkt::<Pong>(Pong::size(), &keys, &us, |pong| {
                pong.tx_id = rand::random();
            });
            send_us(&setup.env, udp(ADDRESS), pong).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Only a pong with the ID of a ping of ours, sealed by the peer that it went to, keeps a path.
    #[tokio::test(start_paused = true)]
    async fn a_pong_that_answers_no_ping_of_ours_keeps_no_path() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        setup.reachable.send_replace(false);
        wrong_pongs(&setup).await;
        assert!(setup.path.borrow().is_none(), "any ID keeps the path");

        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        // Another active peer, which has seen the IDs of our pings.
        let other = DiscoKeyPair::random();
        let mut node = test_util::node(2);
        node.disco_key = Some(other.public);
        let mut txn = setup
            .env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        txn.Peers.insert(PeerId(2), node);
        txn.commit().unwrap();
        let active: ActivePeers = Arc::new([PEER, PeerId(2)].into());
        setup.env.publish(active).await.unwrap();
        setup.forger.send_replace(Some(other));
        tokio::time::sleep(TRUST_DURATION + HEARTBEAT_INTERVAL).await;
        assert!(setup.path.borrow().is_none(), "another's pong keeps it");
    }

    /// A pong that is dropped on the way to the peer's actor, as when that is busy, doesn't take a good path away.
    #[tokio::test(start_paused = true)]
    async fn one_lost_pong_leaves_the_path() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(HEARTBEAT_INTERVAL * 3).await;
            while setup.pings.try_recv().is_ok() {}
            setup.reachable.send_replace(false);
            while !setup.pings.recv().await.unwrap() {}
            setup.reachable.send_replace(true);
            setup.path.mark_unchanged();
            tokio::time::sleep(HEARTBEAT_INTERVAL * 3).await;
            assert!(!setup.path.has_changed().unwrap());
        }
    }

    /// Pings and pongs with a direct peer wake nobody who has nothing to do with them (#36): of what we send, the bus
    /// has only what goes over DERP, and of what arrives, nothing.
    #[tokio::test(start_paused = true)]
    async fn direct_pings_and_pongs_stay_off_the_bus() {
        #[derive(kameo::Actor)]
        struct OnTheBus(mpsc::UnboundedSender<Option<DynEndpoint>>);

        impl Message<SendDisco> for OnTheBus {
            type Reply = ();

            async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
                self.0.send(Some(msg.ep)).unwrap();
            }
        }

        impl Message<IncomingDiscoMsg> for OnTheBus {
            type Reply = ();

            async fn handle(&mut self, _: IncomingDiscoMsg, _: &mut Context<Self, Self::Reply>) {
                self.0.send(None).unwrap();
            }
        }

        let mut setup = start_at(ADDRESS, true).await;
        let (tx, mut seen) = mpsc::unbounded_channel();
        let bus = OnTheBus::spawn(OnTheBus(tx));
        setup.env.subscribe::<SendDisco>(&bus).await.unwrap();
        setup.env.subscribe::<IncomingDiscoMsg>(&bus).await.unwrap();
        setup.path.wait_for(Option::is_some).await.unwrap();
        // Then a search, too, which also sends a call-me-maybe over DERP.
        setup.reachable.send_replace(false);
        setup.path.wait_for(Option::is_none).await.unwrap();
        tokio::time::sleep(PROBE_PERIOD * 2).await;

        let mut over_derp = 0;
        while let Ok(seen) = seen.try_recv() {
            let ep = seen.expect("what arrives is on the bus");
            assert!(ep.as_derp().is_some(), "{ep:?} is on the bus");
            over_derp += 1;
        }
        assert!(over_derp > 0);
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

    /// When a node is dropped, its bus can be gone before a peer that has just become active has its actor. That
    /// is no reason to panic.
    #[tokio::test]
    async fn a_peer_that_comes_after_the_bus_is_gone_is_left_out() {
        let env = Env::new(NodeState::generate());
        let discoverer = PathDiscoverer::spawn(env.clone());
        discoverer.wait_for_startup().await;
        env.begin_stop();
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;

        let active: ActivePeers = Arc::new([PEER].into());
        discoverer.tell(active).await.unwrap();
        discoverer.ask(PeerPaths).await.expect("it goes on");
    }

    /// A path on which a send fails is left at once, and another address that answers is used right away (#68).
    #[tokio::test(start_paused = true)]
    async fn a_path_that_cannot_send_is_replaced_at_once() {
        const SECOND: &str = "198.51.100.1:41641";
        let mut setup = start_with(ADDRESS, true, &[ADDRESS, SECOND]).await;
        setup
            .path
            .wait_for(|p| p == &Some(udp(ADDRESS)))
            .await
            .unwrap();
        tokio::time::sleep(PROBE_PERIOD * 2).await;

        // A failure elsewhere is none of this path's.
        let elsewhere = SendFailed(udp(SECOND));
        setup.env.publish_noretain(elsewhere).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*setup.path.borrow(), Some(udp(ADDRESS)));

        setup.address.send_replace(udp(SECOND));
        let failed = SendFailed(udp(ADDRESS));
        setup.env.publish_noretain(failed).await.unwrap();
        let replaced = setup.path.wait_for(|p| p == &Some(udp(SECOND)));
        tokio::time::timeout(Duration::from_millis(100), replaced)
            .await
            .expect("no new path")
            .unwrap();
    }

    /// A second address that fails soon after a first doesn't put off the search for a third, and neither does one that
    /// still answers pings but fails again (brianmacy/tailscale-rs#78).
    #[tokio::test(start_paused = true)]
    async fn each_address_that_fails_is_replaced_at_once() {
        const SECOND: &str = "198.51.100.1:41641";
        const THIRD: &str = "198.51.100.2:41641";
        async fn replaced(setup: &mut Setup, failed: &str, by: &str) {
            // Not just before a usual round, which would find it too.
            setup.address.send_replace(udp(by));
            let failed = SendFailed(udp(failed));
            setup.env.publish_noretain(failed).await.unwrap();
            let replaced = setup.path.wait_for(|p| p == &Some(udp(by)));
            tokio::time::timeout(Duration::from_millis(100), replaced)
                .await
                .unwrap_or_else(|_| panic!("{by} is not used"))
                .unwrap();
        }
        let mut setup = start_with(ADDRESS, true, &[ADDRESS, SECOND, THIRD]).await;
        let first = setup.path.wait_for(|p| p == &Some(udp(ADDRESS)));
        first.await.unwrap();
        tokio::time::sleep(PROBE_PERIOD * 3).await;
        replaced(&mut setup, ADDRESS, SECOND).await;
        replaced(&mut setup, SECOND, THIRD).await;

        tokio::time::sleep(PROBE_PERIOD * 3).await;
        // Its pings still get through, so it is back at once.
        setup.path.borrow_and_update();
        let failed = SendFailed(udp(THIRD));
        setup.env.publish_noretain(failed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*setup.path.borrow(), Some(udp(THIRD)));
        replaced(&mut setup, THIRD, ADDRESS).await;
    }

    /// Where pings get through and the peer's packets don't, the path is not taken up again with each pong: that
    /// would lose packets each time. After a second failure, only the usual rounds look for it (#68).
    #[tokio::test(start_paused = true)]
    async fn a_path_that_fails_again_and_again_is_tried_with_the_usual_rounds() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        tokio::time::sleep(PROBE_PERIOD * 2).await;

        // A packet each 100 ms, which fails whenever the path is in use.
        let start = Instant::now();
        let mut failures = 0;
        while start.elapsed() < PROBE_PERIOD * 10 {
            if setup.path.borrow().is_some() {
                let failed = SendFailed(udp(ADDRESS));
                setup.env.publish_noretain(failed).await.unwrap();
                failures += 1;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Twice at the start, then at most one for each round.
        assert!((2..=12).contains(&failures), "{failures} times");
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

    /// A path whose MTU is below a full tunnel packet: 1300 on the wire, where WireGuard over IPv4 needs 1340.
    const SMALL_MTU: usize = 1300;

    /// A path whose MTU is below even the tunnel's small packets: 1250 on the wire, where 1200 bytes in the tunnel need
    /// 1260 over IPv4.
    const TINY_MTU: usize = 1250;

    /// The lines that say that a path takes only small packets.
    fn small_only_lines(log: &test_util::Log) -> Vec<String> {
        let lines = log.take();
        lines
            .into_iter()
            .filter(|line| {
                line.contains("small packets only")
                    || line.contains("even the tunnel's small packets")
            })
            .collect()
    }

    /// A path that answers small pings but loses even the tunnel's small packets is left within about 4 s of being
    /// chosen, for DERP, and the change is logged (#69).
    #[tokio::test(start_paused = true)]
    async fn a_path_that_passes_only_small_pings_is_left_soon() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.mtu.send_replace(TINY_MTU);
        setup.path.wait_for(Option::is_some).await.unwrap();
        let chosen = tokio::time::Instant::now();
        let left = setup.path.wait_for(Option::is_none);
        tokio::time::timeout(Duration::from_secs(6), left)
            .await
            .expect("the path that takes only small pings stays")
            .unwrap();
        let took = chosen.elapsed();
        assert!(took <= Duration::from_millis(5_000), "{took:?}");
        // And it stays left: small pongs don't take it back.
        tokio::time::sleep(UPGRADE_INTERVAL * 2).await;
        assert!(setup.path.borrow().is_none(), "taken back");
        let lines = small_only_lines(&log);
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    /// Loss isn't size: with 5 % of pings lost at random, and no limit on their size, a path is never left for
    /// taking only small packets, over an hour. Its trust may still run out, as before.
    #[tokio::test(start_paused = true)]
    async fn loss_is_not_size() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.loss.send_replace(50);
        setup.path.wait_for(Option::is_some).await.unwrap();
        let mut lost_trust = 0;
        let hour = tokio::time::Instant::now() + Duration::from_secs(3600);
        while tokio::time::Instant::now() < hour {
            setup.path.mark_unchanged();
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
            if setup.path.has_changed().unwrap() && setup.path.borrow().is_none() {
                lost_trust += 1;
            }
        }
        eprintln!("an hour at 5 % loss: the trust ran out about {lost_trust} times");
        let lines = small_only_lines(&log);
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// Without DERP, a path that doesn't take even the tunnel's small packets stays in use: it is better than none.
    /// Once DERP comes, it is left; once DERP goes again, it is used again within a round trip of a ping.
    #[tokio::test(start_paused = true)]
    async fn a_tiny_path_is_left_only_for_derp() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.env.publish(HomeDerpConnected(false)).await.unwrap();
        setup.mtu.send_replace(TINY_MTU);
        setup.path.wait_for(Option::is_some).await.unwrap();
        tokio::time::sleep(UPGRADE_INTERVAL * 2).await;
        assert!(setup.path.borrow().is_some(), "left without another way");
        let lines = small_only_lines(&log);
        assert_eq!(lines.len(), 1, "{lines:?}");

        setup.env.publish(HomeDerpConnected(true)).await.unwrap();
        let left = setup.path.wait_for(Option::is_none);
        tokio::time::timeout(Duration::from_secs(1), left)
            .await
            .expect("not left once DERP came")
            .unwrap();

        setup.env.publish(HomeDerpConnected(false)).await.unwrap();
        let gone = tokio::time::Instant::now();
        let back = setup.path.wait_for(Option::is_some);
        tokio::time::timeout(Duration::from_secs(1), back)
            .await
            .expect("not used again once DERP went")
            .unwrap();
        eprintln!("used again {:?} after DERP went", gone.elapsed());
    }

    /// A path that loses full tunnel packets but carries those of 1280 bytes on the wire stays direct, and is
    /// published as small within a few seconds, so that what goes into the tunnel is kept small. Once it takes full
    /// packets again, that is noticed with the next check of their size (#69).
    #[tokio::test(start_paused = true)]
    async fn a_path_that_takes_small_packets_stays_direct_and_is_marked_small() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.mtu.send_replace(SMALL_MTU);
        setup.path.wait_for(Option::is_some).await.unwrap();
        let chosen = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), setup.small.wait_for(|small| *small))
            .await
            .expect("not marked small")
            .unwrap();
        eprintln!("marked small {:?} after it was chosen", chosen.elapsed());
        setup.path.mark_unchanged();
        tokio::time::sleep(UPGRADE_INTERVAL * 3).await;
        assert!(!setup.path.has_changed().unwrap(), "the path changed");
        assert!(setup.path.borrow().is_some() && *setup.small.borrow());
        let lines = small_only_lines(&log);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("stays direct"), "{lines:?}");

        setup.mtu.send_replace(usize::MAX);
        tokio::time::timeout(
            SIZE_RECHECK + HEARTBEAT_INTERVAL * 2,
            setup.small.wait_for(|small| !*small),
        )
        .await
        .expect("still small once full packets pass")
        .unwrap();
        assert!(setup.path.borrow().is_some());
    }

    /// Until DERP's first rounds have been judged, it counts as delivering, as before it was measured: a path that
    /// doesn't take even the tunnel's small packets is left for it as soon as that is known, with DERP that answers
    /// nothing. Once two rounds over DERP go unanswered, the direct path is used again, small as it is; once DERP
    /// answers again, it is left again (#69).
    #[tokio::test(start_paused = true)]
    async fn derp_counts_until_it_is_measured_and_then_falls_back_both_ways() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.derp_reachable.send_replace(false);
        setup.mtu.send_replace(TINY_MTU);
        setup.path.wait_for(Option::is_some).await.unwrap();
        let chosen = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(6), setup.path.wait_for(Option::is_none))
            .await
            .expect("not left for DERP before it was measured")
            .unwrap();
        let left = chosen.elapsed();
        assert!(left <= Duration::from_millis(5_000), "{left:?}");

        tokio::time::timeout(PROBE_PERIOD * 4, setup.path.wait_for(Option::is_some))
            .await
            .expect("not used again once DERP delivered nothing")
            .unwrap();
        let back = chosen.elapsed();
        let lines = log.take();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("DERP doesn't deliver")),
            "{lines:?}"
        );

        setup.derp_reachable.send_replace(true);
        let again = tokio::time::Instant::now();
        tokio::time::timeout(PROBE_PERIOD * 4, setup.path.wait_for(Option::is_none))
            .await
            .expect("not left once DERP delivered again")
            .unwrap();
        eprintln!(
            "left for DERP {left:?} after it was chosen, used again {back:?} after; left again {:?} after DERP came \
             back",
            again.elapsed()
        );
    }

    /// A path that takes full packets sends no pings over DERP, nor does one where there is nothing but DERP.
    #[tokio::test(start_paused = true)]
    async fn derp_is_asked_only_where_it_matters() {
        for (case, mtu, reachable) in [
            ("a full path", usize::MAX, true),
            ("no direct path", usize::MAX, false),
        ] {
            let setup = start_at(ADDRESS, reachable).await;
            setup.mtu.send_replace(mtu);
            tokio::time::sleep(Duration::from_secs(600)).await;
            if reachable {
                assert!(setup.path.borrow().is_some(), "{case}");
            }
            let pings = setup.derp_pings.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(pings, 0, "{case}");
        }
    }

    /// With pings lost at random both directly and over DERP, the peer doesn't go back and forth: over 10 minutes, on
    /// a path that takes small packets only, which stays whatever DERP does, and on one that doesn't take those
    /// either, which is left for DERP while DERP delivers. The trust of a direct path runs out now and then when its
    /// pongs are lost, as before, so a small path may change as often as a full one at the same loss, and no more; a
    /// path left for DERP doesn't change at all (#69).
    #[tokio::test(start_paused = true)]
    async fn random_loss_on_both_ways_does_not_flap() {
        let mut full = std::collections::HashMap::new();
        for (mtu, loss) in [
            (usize::MAX, 50),
            (usize::MAX, 200),
            (SMALL_MTU, 50),
            (SMALL_MTU, 200),
            (TINY_MTU, 50),
            (TINY_MTU, 200),
        ] {
            let mut setup = start_at(ADDRESS, true).await;
            setup.mtu.send_replace(mtu);
            setup.loss.send_replace(loss);
            setup.derp_loss.send_replace(loss);
            // Settled first: chosen, and judged for its size.
            tokio::time::sleep(Duration::from_secs(30)).await;
            setup.path.mark_unchanged();
            let mut changes = 0;
            let mut seen = Vec::new();
            let end = tokio::time::Instant::now() + Duration::from_secs(600);
            while tokio::time::Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if setup.path.has_changed().unwrap() {
                    changes += 1;
                    seen.push(setup.path.borrow_and_update().is_some());
                }
            }
            let derp = setup.derp_pings.load(std::sync::atomic::Ordering::Relaxed);
            eprintln!(
                "MTU {mtu}, {} % lost: {changes} changes of the path in 10 minutes ({seen:?}); {derp} pings over DERP",
                loss / 10
            );
            match mtu {
                usize::MAX => drop(full.insert(loss, changes)),
                TINY_MTU => assert_eq!(changes, 0, "loss {loss}"),
                _ => assert!(
                    changes <= full[&loss] + 2,
                    "loss {loss}: {changes} changes, {} on a full path",
                    full[&loss]
                ),
            }
        }
    }

    /// How many pings go to one peer per minute, small and padded, over 10 minutes: on a path in use that carries full
    /// packets, on one that doesn't, which is left for DERP, and on none at all. Printed, for #69's figures.
    #[tokio::test(start_paused = true)]
    #[ignore = "a measurement"]
    async fn pings_per_minute() {
        for (case, mtu, reachable) in [
            ("a full path", usize::MAX, true),
            (
                "a path that takes small packets only, kept direct",
                SMALL_MTU,
                true,
            ),
            (
                "a path that doesn't take those either, left for DERP",
                TINY_MTU,
                true,
            ),
            ("no answer", usize::MAX, false),
        ] {
            let mut setup = start_at(ADDRESS, reachable).await;
            setup.mtu.send_replace(mtu);
            if reachable {
                setup.path.wait_for(Option::is_some).await.unwrap();
            }
            // After the first minute, as it goes on.
            tokio::time::sleep(Duration::from_secs(60)).await;
            while setup.pings.try_recv().is_ok() {}
            let padded = setup.padded.load(std::sync::atomic::Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(600)).await;
            let mut small = 0;
            while let Ok(ping) = setup.pings.try_recv() {
                small += usize::from(ping);
            }
            let padded = setup.padded.load(std::sync::atomic::Ordering::Relaxed) - padded;
            eprintln!(
                "{case}: {:.1} small and {:.1} padded pings per minute",
                small as f64 / 10.0,
                padded as f64 / 10.0
            );
        }
    }

    /// A path in use that turns small under large packets is seen soon, not at the next check a minute on (#69):
    /// within a few seconds when nothing comes back, and within about [`SIZE_SIGNAL_EVERY`] when small packets keep
    /// coming back while the large ones are lost.
    #[tokio::test(start_paused = true)]
    async fn a_path_that_turns_small_under_large_packets_is_seen_soon() {
        for (case, back_once_small, within) in [
            ("nothing comes back", false, Duration::from_secs(8)),
            (
                "small packets keep coming back",
                true,
                Duration::from_secs(20),
            ),
        ] {
            let mut setup = start_at(ADDRESS, true).await;
            setup.path.wait_for(Option::is_some).await.unwrap();
            let (answered, answered_rx) = watch::channel(true);
            let _traffic = large_traffic(&setup, answered_rx).await;
            // Past the first minute's check, with the path proven.
            tokio::time::sleep(Duration::from_secs(70)).await;
            assert!(!*setup.small.borrow(), "{case}");

            setup.mtu.send_replace(SMALL_MTU);
            answered.send_replace(back_once_small);
            let turned = Instant::now();
            tokio::time::timeout(
                Duration::from_secs(60),
                setup.small.wait_for(|small| *small),
            )
            .await
            .unwrap_or_else(|_| panic!("{case}: not seen within a minute"))
            .unwrap();
            let seen = turned.elapsed();
            eprintln!("{case}: seen to take small packets only {seen:?} after it turned");
            assert!(seen <= within, "{case}: {seen:?}");
            assert!(setup.path.borrow().is_some(), "{case}: left");
        }
    }

    /// Large packets going one way only, as UDP that nothing answers, on a healthy path: the checks they start are
    /// counted, at most one in [`SIZE_SIGNAL_EVERY`], and the path stays full (#69).
    #[tokio::test(start_paused = true)]
    async fn one_way_large_packets_on_a_healthy_path_cost_a_check_in_ten_seconds() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        let (_answered, answered_rx) = watch::channel(false);
        let _traffic = large_traffic(&setup, answered_rx).await;
        let padded = setup.padded.load(std::sync::atomic::Ordering::Relaxed);
        let small = turns_small_within(&mut setup, Duration::from_secs(600)).await;
        let checks = checks_since(&setup, padded);
        eprintln!("one-way large packets on a healthy path: {checks} size checks in 10 minutes");
        assert!((50..=62).contains(&checks), "{checks}");
        assert!(!small, "taken to be small");
    }

    /// Loss on a full path doesn't make it look small while a bulk flow, answered, keeps the checks going every
    /// [`SIZE_SIGNAL_EVERY`]: 5 % and 20 % of pings lost at random, and half of them, as when the queue is full,
    /// over 10 minutes, with no change of size (#69).
    #[tokio::test(start_paused = true)]
    async fn loss_and_a_full_queue_do_not_look_like_a_small_path() {
        for loss in [50, 200, 500] {
            let mut setup = start_at(ADDRESS, true).await;
            setup.path.wait_for(Option::is_some).await.unwrap();
            let (_answered, answered_rx) = watch::channel(true);
            let _traffic = large_traffic(&setup, answered_rx).await;
            setup.loss.send_replace(loss);
            let padded = setup.padded.load(std::sync::atomic::Ordering::Relaxed);
            let small = turns_small_within(&mut setup, Duration::from_secs(600)).await;
            let checks = checks_since(&setup, padded);
            eprintln!(
                "{} % lost under a bulk flow: {checks} size checks in 10 minutes, taken to be small: {small}",
                loss / 10
            );
            assert!(!small, "loss {loss}: taken to be small");
        }
    }

    /// A path that takes small packets only and recovers is seen to take full ones again within about
    /// [`SIZE_SIGNAL_EVERY`] while large packets want to go, as they are split, and then stays so, without going back
    /// and forth (#69). With no large packets, the check a minute does it.
    #[tokio::test(start_paused = true)]
    async fn a_small_path_that_recovers_is_full_again_soon_and_stays() {
        let mut setup = start_at(ADDRESS, true).await;
        setup.mtu.send_replace(SMALL_MTU);
        setup.path.wait_for(Option::is_some).await.unwrap();
        let (_answered, answered_rx) = watch::channel(true);
        let _traffic = large_traffic(&setup, answered_rx).await;
        tokio::time::timeout(
            Duration::from_secs(20),
            setup.small.wait_for(|small| *small),
        )
        .await
        .expect("not small")
        .unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;

        setup.mtu.send_replace(usize::MAX);
        let recovered = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(60),
            setup.small.wait_for(|small| !*small),
        )
        .await
        .expect("not full again within a minute")
        .unwrap();
        let back = recovered.elapsed();
        let again = turns_small_within(&mut setup, Duration::from_secs(600)).await;
        eprintln!("a small path that recovered: full again {back:?} later");
        assert!(back <= Duration::from_secs(15), "{back:?}");
        assert!(!again, "went back and forth");
        assert!(setup.path.borrow().is_some());
    }

    /// A peer that names ever more addresses of its own keeps no more than [`MAX_SEEN_ENDPOINTS`] in the sizes, and the
    /// newest stay.
    #[test]
    fn the_sizes_keep_the_newest_addresses() {
        let mut sizes = HashMap::new();
        let start = Instant::now();
        for i in 0..100u16 {
            let ep = udp(&format!("192.0.2.1:{}", 1000 + i));
            asked_size(&mut sizes, &ep, start + Duration::from_secs(i.into()));
            assert!(sizes.len() <= MAX_SEEN_ENDPOINTS, "{}", sizes.len());
        }
        for i in 100 - MAX_SEEN_ENDPOINTS as u16..100 {
            assert!(
                sizes.contains_key(&udp(&format!("192.0.2.1:{}", 1000 + i))),
                "{i}"
            );
        }
        // One asked again isn't new: it stays, and nothing goes.
        let again = udp("192.0.2.1:1099");
        asked_size(&mut sizes, &again, start + Duration::from_secs(200));
        assert_eq!(sizes.len(), MAX_SEEN_ENDPOINTS);
        assert!(sizes.contains_key(&udp("192.0.2.1:1084")));
    }

    /// A limit that appears on a path in use is noticed within a minute and the path left; once it goes away, the
    /// path is taken again with the next full round, and stays, without going back and forth.
    #[tokio::test(start_paused = true)]
    async fn a_limit_that_comes_and_goes() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = start_at(ADDRESS, true).await;
        setup.path.wait_for(Option::is_some).await.unwrap();
        tokio::time::sleep(UPGRADE_INTERVAL / 2).await;

        setup.mtu.send_replace(TINY_MTU);
        let limited = tokio::time::Instant::now();
        let left = setup.path.wait_for(Option::is_none);
        tokio::time::timeout(UPGRADE_INTERVAL + Duration::from_secs(6), left)
            .await
            .expect("a limit on a path in use isn't noticed")
            .unwrap();
        eprintln!("the limit was noticed after {:?}", limited.elapsed());

        setup.mtu.send_replace(usize::MAX);
        let open = tokio::time::Instant::now();
        let back = setup.path.wait_for(Option::is_some);
        tokio::time::timeout(PROBE_PERIOD * 2, back)
            .await
            .expect("not taken back once the limit went")
            .unwrap();
        eprintln!("taken back after {:?}", open.elapsed());
        setup.path.mark_unchanged();
        tokio::time::sleep(UPGRADE_INTERVAL * 5).await;
        assert!(
            !setup.path.has_changed().unwrap(),
            "the path went back and forth"
        );
        let lines = small_only_lines(&log);
        assert_eq!(lines.len(), 1, "{lines:?}");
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
