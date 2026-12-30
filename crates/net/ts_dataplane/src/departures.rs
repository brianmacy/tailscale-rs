//! Packets for peers, routed and given their nonces without the dataplane's lock.
//!
//! The outbound task reads routes and sessions from a snapshot that the dataplane publishes, under its lock,
//! whenever they change. A peer that has a live session, not due for a new one, and no handshake waiting for
//! the next data is sent to with nothing but the session's nonces, which the snapshot shares with the session;
//! the rest of what sending does, such as the timer that waits for an answer, follows under the lock soon
//! after. Everything else, such as data for a peer without a session or for this node itself, goes the slow
//! way, under the lock. A peer goes one way or the other for a whole batch, and batches go in turn, so each
//! peer's nonces stay in the order that its data is sent.
//!
//! Sealed data goes out only if the latest snapshot still has its peer with the key it was sealed for: a peer
//! that is removed or has a new key gets nothing more.

use std::{
    collections::HashMap,
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Instant, SystemTime},
};

use ts_packet::PacketMut;
use ts_transport::{PeerId, UnderlayTransportId};
use ts_tunnel::{NodePublicKey, Sender, Until};

use crate::{
    DataPlane, Sealing, async_tokio::ToUnderlay, overlay_router, queue::Tx, underlay_router,
};

/// The latest snapshot.
#[derive(Default)]
pub(crate) struct Departures {
    current: RwLock<Arc<Snapshot>>,
    /// Sends all the slow way. For tests.
    pub(crate) slow_only: AtomicBool,
    /// How many batches for a peer were sent without the lock, and with it. For tests.
    pub(crate) sent_fast: AtomicUsize,
    pub(crate) sent_slow: AtomicUsize,
    /// How many times the peers were published. For tests.
    pub(crate) peer_tables: AtomicUsize,
    /// How often the routes were published.
    pub(crate) route_tables: AtomicUsize,
}

impl Departures {
    /// The latest snapshot.
    pub(crate) fn load(&self) -> Arc<Snapshot> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self, snapshot: Snapshot) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
    }

    /// Publishes the routes and the queues to the underlays anew, with the peers as they are.
    pub(crate) fn publish_routes(&self, routes: Routes) {
        self.route_tables.fetch_add(1, Relaxed);
        let peers = self.load().peers.clone();
        self.store(Snapshot {
            routes: Arc::new(routes),
            peers,
        });
    }

    /// Whether these are the routes published: the same overlay table, and equal underlay routes.
    pub(crate) fn has_routes(
        &self,
        overlay: &overlay_router::outbound::Router,
        underlay: &underlay_router::outbound::Router,
    ) -> bool {
        let current = self.load();
        current.routes.overlay.same_as(overlay) && current.routes.underlay == *underlay
    }

    /// Publishes the peers anew, with the routes as they are: if they `changed`, or the time of one of those
    /// sent to without the lock is up by either clock.
    pub(crate) fn publish_peers(&self, dp: &DataPlane, now: Instant, changed: bool) {
        let current = self.load();
        let due = current
            .peers
            .until
            .is_some_and(|until| !until.is_after(now, SystemTime::now()));
        if !changed && !due {
            return;
        }
        self.peer_tables.fetch_add(1, Relaxed);
        self.store(Snapshot {
            routes: current.routes.clone(),
            peers: Arc::new(Peers::of(dp, now)),
        });
    }
}

/// What the outbound task reads without the dataplane's lock.
#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) routes: Arc<Routes>,
    pub(crate) peers: Arc<Peers>,
}

/// The routes, and the queues to the underlays.
#[derive(Default)]
pub(crate) struct Routes {
    pub(crate) overlay: overlay_router::outbound::Router,
    pub(crate) underlay: underlay_router::outbound::Router,
    pub(crate) transports: HashMap<UnderlayTransportId, Tx<ToUnderlay>>,
    /// The underlays that are waited for, see [`crate::async_tokio::Backpressure::Wait`].
    pub(crate) waited_for: Vec<(UnderlayTransportId, Tx<ToUnderlay>)>,
}

/// The peers' keys, and what sends to those that can be sent to without the lock.
#[derive(Default)]
pub(crate) struct Peers {
    keys: HashMap<ts_tunnel::PeerId, NodePublicKey>,
    fast: HashMap<ts_tunnel::PeerId, (NodePublicKey, Sender, Until)>,
    /// When the first of `fast` must be sent to the slow way; then these are taken again.
    until: Option<Until>,
}

impl Peers {
    fn of(dp: &DataPlane, now: Instant) -> Self {
        let fast: HashMap<_, _> = dp
            .wireguard
            .fast_senders(now)
            .map(|(peer, key, sender, until)| (peer, (key, sender, until)))
            .collect();
        Peers {
            keys: dp.wireguard.peer_keys().collect(),
            until: fast.values().map(|(.., until)| *until).reduce(Until::min),
            fast,
        }
    }

    /// Whether data sealed for `peer` while it had `key` may still go out.
    pub(crate) fn still_sealing_for(
        &self,
        peer: ts_tunnel::PeerId,
        key: Option<NodePublicKey>,
    ) -> bool {
        key.is_some() && self.keys.get(&peer).copied() == key
    }
}

/// What one batch from overlays comes to without the lock.
#[derive(Default)]
pub(crate) struct Fast {
    /// Data with its nonces, to seal, with the key of its peer.
    pub(crate) sealing: Vec<(Sealing, NodePublicKey)>,
    /// The packets that go the slow way, in the order they came.
    pub(crate) slow: Vec<PacketMut>,
    /// The peers that were sent to.
    pub(crate) sent: Vec<ts_tunnel::PeerId>,
}

impl Snapshot {
    /// Routes the packets, whose flows are noted already, and reserves nonces for those that can be sent to
    /// without the lock.
    pub(crate) fn send(&self, packets: Vec<PacketMut>, now: Instant) -> Fast {
        let overlay_router::outbound::Result {
            to_wireguard,
            loopback,
        } = self.routes.overlay.route(packets);
        let mut fast = Fast::default();
        // Once a batch: the system may have slept since the snapshot was taken, and the monotonic clock stood.
        let wall = SystemTime::now();
        for (_, packets) in loopback {
            fast.slow.extend(packets);
        }
        for (peer, mut packets) in to_wireguard {
            let id = ts_tunnel::PeerId(peer.0);
            let sender = self
                .peers
                .fast
                .get(&id)
                .filter(|(.., until)| until.is_after(now, wall));
            let to = self.routes.underlay.table.get(&PeerId(peer.0));
            match (sender, to) {
                (Some((key, sender, _)), Some(to)) => {
                    let peer = PeerId(peer.0);
                    let underlay = &self.routes.underlay;
                    if crate::fit::fit(&mut packets, underlay.small_for(&peer))
                        && let Some(watch) = underlay.watch.get(&peer)
                    {
                        watch.large_out(now);
                    }
                    let job = sender.reserve(packets);
                    fast.sealing.push(((id, to.clone(), job), *key));
                    fast.sent.push(id);
                }
                // Without a route, the slow way drops it, as it does for others.
                _ => fast.slow.extend(packets),
            }
        }
        fast
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ts_bart::RoutingTable;
    use ts_transport::DynEndpoint;
    use ts_tunnel::{NodeKeyPair, PeerConfig, Source};

    use super::*;

    /// A node with its key.
    fn node() -> (DataPlane, NodePublicKey) {
        let key = NodeKeyPair::random();
        let public = key.public;
        (DataPlane::new(key), public)
    }

    /// A packet to `dst`.
    fn packet(dst: [u8; 4]) -> PacketMut {
        let mut packet = PacketMut::new(20);
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    /// Makes each the other's peer, with these ids, and a session that `from` started.
    fn connect(
        (from, from_key, from_id): (&mut DataPlane, NodePublicKey, ts_tunnel::PeerId),
        (to, to_key, to_id): (&mut DataPlane, NodePublicKey, ts_tunnel::PeerId),
        now: Instant,
    ) {
        from.wireguard
            .upsert_peer(PeerConfig::new(to_id, to_key, [0; 32]));
        to.wireguard
            .upsert_peer(PeerConfig::new(from_id, from_key, [0; 32]));
        let all = |to_peers: HashMap<_, Vec<PacketMut>>, to_source: Vec<PacketMut>| {
            to_peers
                .into_values()
                .flatten()
                .chain(to_source)
                .collect::<Vec<_>>()
        };
        let sent = from.wireguard.send(now, [(to_id, vec![packet([0; 4])])]);
        let answer = to
            .wireguard
            .recv(now, Source::Other, all(sent.to_peers, vec![]));
        let data = from
            .wireguard
            .recv(now, Source::Other, all(answer.to_peers, answer.to_source));
        // The data that waited for the session confirms it.
        to.wireguard
            .recv(now, Source::Other, all(data.to_peers, data.to_source));
        assert!(from.wireguard.fast_senders(now).any(|(id, ..)| id == to_id));
        assert!(to.wireguard.fast_senders(now).any(|(id, ..)| id == from_id));
    }

    /// A snapshot taken before the system slept, with a sender whose time is up by the wall clock though not
    /// by the monotonic one, which stood still: its peer is sent to the slow way, which starts a handshake.
    #[test]
    fn after_a_sleep_a_session_past_its_time_is_not_sent_on() {
        let now = Instant::now();
        let (mut a, a_key) = node();
        let (mut b, b_key) = node();
        let (a_id, b_id) = (ts_tunnel::PeerId(1), ts_tunnel::PeerId(2));
        connect((&mut a, a_key, a_id), (&mut b, b_key, b_id), now);

        let mut routes = Routes::default();
        let mut table = ts_bart::Table::default();
        table.insert(
            "100.64.0.2/32".parse().unwrap(),
            overlay_router::outbound::RouteAction::Wireguard(PeerId(b_id.0)),
        );
        routes.overlay.swap(table);
        routes
            .underlay
            .table
            .insert(PeerId(b_id.0), (0.into(), DynEndpoint::derp(b_key)));
        let snapshot = |wall: SystemTime| {
            let mut peers = Peers::of(&a, now);
            for (.., until) in peers.fast.values_mut() {
                until.wall = wall;
            }
            Snapshot {
                routes: Arc::new(Routes {
                    overlay: routes.overlay.clone(),
                    underlay: routes.underlay.clone(),
                    ..Default::default()
                }),
                peers: Arc::new(peers),
            }
        };

        let awake = snapshot(SystemTime::now() + Duration::from_secs(60));
        let sent = awake.send(vec![packet([100, 64, 0, 2])], now);
        assert_eq!((sent.sealing.len(), sent.slow.len()), (1, 0));

        let slept = snapshot(SystemTime::now() - Duration::from_secs(1));
        let sent = slept.send(vec![packet([100, 64, 0, 2])], now);
        assert_eq!((sent.sealing.len(), sent.slow.len()), (0, 1));
    }

    /// A session that we started and that is due for a new one isn't sent on without the lock, so that it
    /// doesn't keep the time of the next new table in the past: with it beside a fresh one, taking the peers
    /// twice once its time is up makes the table once.
    #[test]
    fn a_session_due_for_a_new_one_has_the_table_made_once() {
        let now = Instant::now();
        let (mut a, a_key) = node();
        let (mut b, b_key) = node();
        let (mut c, c_key) = node();
        let (a_id, b_id, c_id) = (
            ts_tunnel::PeerId(1),
            ts_tunnel::PeerId(2),
            ts_tunnel::PeerId(3),
        );
        // A started its session with B, and C its session with A.
        connect((&mut a, a_key, a_id), (&mut b, b_key, b_id), now);
        connect((&mut c, c_key, c_id), (&mut a, a_key, a_id), now);

        let departures = Departures::default();
        departures.publish_peers(&a, now, true);
        let made = || departures.peer_tables.load(Relaxed);
        assert_eq!(made(), 1);
        // Past the time when A's session with B is due for a new one, before C's expires.
        let later = now + Duration::from_secs(130);
        departures.publish_peers(&a, later, false);
        departures.publish_peers(&a, later, false);
        assert_eq!(made(), 2, "once");
        let fast: Vec<_> = departures.load().peers.fast.keys().copied().collect();
        assert_eq!(fast, [c_id]);
    }

    /// A watch that a path discoverer holds goes on being marked after the routes change around it, by both ways of
    /// sending: the slow one, under the lock, and the fast one, without it (#69).
    #[test]
    fn a_held_watch_is_marked_by_both_ways_after_the_routes_change() {
        let now = Instant::now();
        let (mut a, a_key) = node();
        let (mut b, b_key) = node();
        let (a_id, b_id) = (ts_tunnel::PeerId(1), ts_tunnel::PeerId(2));
        connect((&mut a, a_key, a_id), (&mut b, b_key, b_id), now);
        let mut table = ts_bart::Table::default();
        table.insert(
            "100.64.0.2/32".parse().unwrap(),
            overlay_router::outbound::RouteAction::Wireguard(PeerId(b_id.0)),
        );
        a.or_out.swap(table);
        let (peer, gone) = (PeerId(b_id.0), PeerId(3));
        let route = (0.into(), DynEndpoint::derp(b_key));
        a.set_underlay_routes([(peer, route.clone()), (gone, route.clone())].into());
        let held = a.size_watch(peer, now);
        drop(a.size_watch(gone, now));
        a.set_underlay_routes([(peer, route)].into());
        assert!(!a.ur_out.watch.contains_key(&gone));
        let large = || {
            let mut packet = packet([100, 64, 0, 2]);
            packet.grow_back(1380);
            packet
        };

        a.process_outbound(vec![large()]);
        assert!(held.large_ago(Instant::now()).is_some(), "the slow way");

        let departures = Departures::default();
        departures.publish_peers(&a, now, true);
        departures.publish_routes(Routes {
            overlay: a.or_out.clone(),
            underlay: a.ur_out.clone(),
            ..Default::default()
        });
        let later = Instant::now() + Duration::from_secs(1);
        let sent = departures.load().send(vec![large()], later);
        assert_eq!(sent.sealing.len(), 1);
        assert_eq!(held.large_ago(later), Some(Duration::ZERO), "the fast way");
    }

    /// What was sealed for a peer goes out only while the latest snapshot has it with the same key: not once
    /// it has another key, or is gone.
    #[test]
    fn sealed_data_goes_out_only_to_the_peer_it_was_sealed_for() {
        const PEER: ts_tunnel::PeerId = ts_tunnel::PeerId(1);
        let mut dp = DataPlane::new(NodeKeyPair::random());
        let key = NodeKeyPair::random().public;
        dp.wireguard
            .upsert_peer(PeerConfig::new(PEER, key, [0; 32]));
        let departures = Departures::default();
        let published = |dp: &DataPlane| {
            departures.publish_peers(dp, Instant::now(), true);
            departures.load()
        };
        let old = published(&dp);
        assert!(old.peers.still_sealing_for(PEER, Some(key)));
        assert!(!old.peers.still_sealing_for(PEER, None));

        dp.wireguard
            .upsert_peer(PeerConfig::new(PEER, NodeKeyPair::random().public, [0; 32]));
        assert!(!published(&dp).peers.still_sealing_for(PEER, Some(key)));
        assert!(
            old.peers.still_sealing_for(PEER, Some(key)),
            "an old snapshot still has the old key: only the latest counts"
        );

        dp.wireguard
            .upsert_peer(PeerConfig::new(PEER, key, [0; 32]));
        assert!(published(&dp).peers.still_sealing_for(PEER, Some(key)));
        dp.wireguard.remove_peer(PEER);
        assert!(!published(&dp).peers.still_sealing_for(PEER, Some(key)));
    }
}
