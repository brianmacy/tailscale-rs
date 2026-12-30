use std::{cmp::Reverse, collections::HashMap, net::SocketAddr, sync::Arc};

use ipnet::IpNet;
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::RoutingTable;
use ts_control::{Node, RoutePrefs};
use ts_dataplane::overlay_router::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    env::Env,
    multiderp::DerpTransportMap,
    outbox::{BusMessage, Waiting},
    path_discoverer::{BestPathMap, BestPaths, SmallPaths},
    peer_tracker::PeerState,
};

pub struct RouteUpdater {
    /// Where packets for this node's own addresses go: the netstack, or the embedder's packet
    /// tunnel once it has asked for one.
    default_overlay_transport: OverlayTransportId,
    /// This node's own routes, as control last sent them.
    self_routes: Vec<ipnet::IpNet>,
    /// Map of all available DERP regions to the ID of the underlay transport that handles that
    /// region.
    derp_transport_map: DerpTransportMap,
    best_paths: Arc<BestPathMap>,
    /// The peers among `best_paths` whose path takes small packets only.
    small_paths: Arc<SmallPaths>,
    /// Which of the peers' routes are used.
    prefs: RoutePrefs,
    /// What was published last: the same again isn't, as the dataplane takes its lock to swap tables in.
    published: Option<Arc<PeerRoutesInner>>,
    env: Env,
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("route updater");

/// The peers' routes that are used under `prefs`, to insert into a table in this order.
///
/// Of several peers with the same route, the one with the lowest node id comes last and so gets it,
/// as in Go's `RouteManager.desiredFor`. Both who packets are sent to and who they are accepted from
/// follow this order: if the two differed, every reply would be dropped.
pub fn routes_in_use<'a>(
    peers: impl Iterator<Item = (&'a PeerId, &'a Node)>,
    prefs: &'a RoutePrefs,
) -> impl Iterator<Item = (IpNet, PeerId)> + 'a {
    let mut peers: Vec<_> = peers.filter(|(_, node)| !node.expired).collect();
    peers.sort_unstable_by_key(|(_, node)| Reverse(node.id));
    peers
        .into_iter()
        .flat_map(|(id, node)| node.routes_in_use(prefs).map(|route| (*route, *id)))
}

impl RouteUpdater {
    fn build_peer_routes(&self) -> PeerRoutesInner {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

        tracing::trace!(
            n_peers = peers.len(),
            "reconstructing routes for peer update"
        );

        let mut routes = PeerRoutesInner::default();
        // An address that two peers have tells neither.
        let mut addresses = HashMap::<SocketAddr, Option<PeerId>>::new();

        for (id, peer) in peers {
            if peer.expired {
                continue;
            }

            let path = self.best_paths.get(id).and_then(|(_, ep)| ep.as_udp());
            for &address in peer.underlay_addresses.iter().chain(&path) {
                addresses
                    .entry(address)
                    .and_modify(|other| {
                        if *other != Some(*id) {
                            *other = None;
                        }
                    })
                    .or_insert(Some(*id));
            }

            let span = tracing::trace_span!(
                "peer_route_update",
                peer_key = %peer.node_key,
                region = ?peer.derp_region,
                underlay_transport = tracing::field::Empty,
                ep = tracing::field::Empty,
                peer_id = ?id,
            )
            .entered();

            let derp = peer
                .derp_region
                .and_then(|region| self.derp_transport_map.0.get(&region))
                .map(|transport_id| (*transport_id, DynEndpoint::derp(peer.node_key)));

            let (transport_id, ep) = if let Some((transport_id, ep)) = self.best_paths.get(id) {
                if let Some(derp) = derp {
                    routes.handshake_retry_routes.insert(*id, derp);
                }
                if self.small_paths.contains(id) {
                    routes.small.insert(*id, ts_dataplane::SMALL_PATH_INNER);
                }

                (*transport_id, ep.clone())
            } else if let Some(derp) = derp {
                derp
            } else {
                // If we would log this error because we don't have a derp map or the peer just
                // doesn't have a home region set in control, skip doing so because it'll be spammy.
                if !self.derp_transport_map.0.is_empty() && peer.derp_region.is_some() {
                    tracing::error!("no region stored in multiderp, no underlay route");
                }

                continue;
            };

            routes
                .underlay_routes
                .insert(*id, (transport_id, ep.clone()));

            span.record("underlay_transport", tracing::field::debug(&transport_id));
            span.record("ep", tracing::field::debug(&ep));

            tracing::trace!(?ep, ?transport_id, "selected route for peer");
        }

        routes.peer_addresses = addresses
            .into_iter()
            .filter_map(|(address, id)| Some((address, id?)))
            .collect();

        // Also to those without an underlay route yet, as replies are accepted from nobody else.
        routes.in_use = routes_in_use(peers.iter(), &self.prefs).collect();
        let mut overlay_out_routes = ts_bart::Table::default();
        for &(route, id) in &routes.in_use {
            overlay_out_routes.insert(route, OutboundRouteAction::Wireguard(id));
        }
        routes.overlay_out_routes = Arc::new(overlay_out_routes);

        routes
    }

    /// Publishes the peers' routes, unless they are the same as last time: as when a peer only went online or
    /// offline.
    async fn publish_peer_routes(&mut self) {
        let new_routes = self.build_peer_routes();
        if self
            .published
            .as_ref()
            .is_some_and(|published| published.same_as(&new_routes))
        {
            tracing::trace!("peer routes unchanged");
            return;
        }
        let inner = Arc::new(new_routes);
        // Only what has gone is left out next time; the bus hands it to an actor that subscribes again later,
        // such as a dataplane that its supervisor restarted.
        match self
            .env
            .publish(PeerRouteUpdate {
                inner: inner.clone(),
            })
            .await
        {
            Ok(()) => self.published = Some(inner),
            Err(e) => tracing::error!(error = %e, "publishing peer route update"),
        }
    }
}

impl kameo::Actor for RouteUpdater {
    type Args = (Env, OverlayTransportId);
    type Error = Error;

    async fn on_start(
        (env, default_transport): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<DerpTransportMap>(&slf).await?;
        env.subscribe::<BestPaths>(&slf).await?;
        env.subscribe::<RoutePrefs>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            default_overlay_transport: default_transport,
            self_routes: Vec::new(),
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            small_paths: Default::default(),
            prefs: Default::default(),
            published: None,
            env,
        })
    }
}

#[derive(Clone)]
pub struct SelfRouteUpdate {
    pub overlay_in_routes: Arc<ts_bart::Table<InboundRouteAction>>,
}

impl BusMessage for SelfRouteUpdate {
    const WAITING: Waiting = Waiting::Merge;
}

#[derive(Clone)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

impl BusMessage for PeerRouteUpdate {
    const WAITING: Waiting = Waiting::Merge;
}

#[derive(Default)]
pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
    /// Where to send repeated handshakes in addition: DERP, for peers with a direct path.
    pub handshake_retry_routes: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
    /// The peers whose route in `underlay_routes` takes small packets only, and the largest packet for each in the
    /// tunnel (#69).
    pub small: HashMap<PeerId, u16>,
    /// The UDP addresses that each peer may send from: those in the netmap, and its direct path.
    pub peer_addresses: HashMap<SocketAddr, PeerId>,
    /// Shared, so that the dataplane takes it without a copy.
    pub overlay_out_routes: Arc<ts_bart::Table<OutboundRouteAction>>,
    /// The routes in `overlay_out_routes`, in the order they were inserted.
    pub in_use: Vec<(IpNet, PeerId)>,
}

impl PeerRoutesInner {
    /// Whether these are the same routes as `other`.
    fn same_as(&self, other: &Self) -> bool {
        self.in_use == other.in_use
            && self.underlay_routes == other.underlay_routes
            && self.handshake_retry_routes == other.handshake_retry_routes
            && self.small == other.small
            && self.peer_addresses == other.peer_addresses
    }
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.publish_peer_routes().await;
    }
}

impl Message<RoutePrefs> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: RoutePrefs, _ctx: &mut Context<Self, Self::Reply>) {
        if self.prefs == msg {
            return;
        }

        tracing::debug!(prefs = ?msg, "route preferences changed, building new routes");

        self.prefs = msg;
        self.publish_peer_routes().await;
    }
}

impl Message<DerpTransportMap> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: DerpTransportMap, _ctx: &mut Context<Self, Self::Reply>) {
        if self.derp_transport_map.0 == msg.0 {
            return;
        }

        tracing::debug!("derp transport map changed, building new routes");

        self.derp_transport_map = msg;
        self.publish_peer_routes().await;
    }
}

impl Message<Arc<ts_control::StateUpdate>> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");

        self.self_routes = node.accepted_routes.clone();
        self.publish_self_routes().await;
    }
}

/// Send the packets for this node's own addresses to another overlay transport from now on.
#[derive(Debug, Copy, Clone)]
pub struct SetSelfOverlay(pub OverlayTransportId);

impl Message<SetSelfOverlay> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: SetSelfOverlay, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(overlay = ?msg.0, "own addresses go to a new overlay transport");

        self.default_overlay_transport = msg.0;
        self.publish_self_routes().await;
    }
}

impl RouteUpdater {
    async fn publish_self_routes(&self) {
        let routes = self_routes(&self.self_routes, self.default_overlay_transport);

        if let Err(e) = self
            .env
            .publish(SelfRouteUpdate {
                overlay_in_routes: Arc::new(routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

/// The inbound routes for this node's own addresses: all to one overlay transport.
fn self_routes(
    routes: &[ipnet::IpNet],
    overlay: OverlayTransportId,
) -> ts_bart::Table<InboundRouteAction> {
    let mut out = ts_bart::Table::default();

    for &route in routes {
        out.insert(route, InboundRouteAction::ToOverlay(overlay));
    }

    out
}

impl Message<BestPaths> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        BestPaths(new_bps, small): BestPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.best_paths == new_bps && self.small_paths == small {
            tracing::trace!("no change to best paths, skip");
            return;
        }

        self.best_paths = new_bps;
        self.small_paths = small;

        self.publish_peer_routes().await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kameo::actor::Spawn;
    use tokio::sync::watch;
    use ts_derp::RegionId;
    use ts_keys::NodeState;

    use super::*;
    use crate::{
        src_filter::{SourceFilterState, SourceFilterUpdater},
        test_util,
    };

    #[derive(kameo::Actor)]
    struct Routes(watch::Sender<Arc<PeerRoutesInner>>);

    /// Routes that couldn't be published are tried again, not taken as sent.
    #[tokio::test]
    async fn routes_that_were_not_published_are_not_left_out() {
        let env = Env::new(NodeState::generate());
        let mut updater = RouteUpdater {
            default_overlay_transport: OverlayTransportId(1),
            self_routes: Vec::new(),
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            small_paths: Default::default(),
            prefs: Default::default(),
            published: None,
            env: env.clone(),
        };
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;
        updater.publish_peer_routes().await;
        assert!(updater.published.is_none());
    }

    impl Message<PeerRouteUpdate> for Routes {
        type Reply = ();

        async fn handle(&mut self, msg: PeerRouteUpdate, _: &mut Context<Self, Self::Reply>) {
            self.0.send_replace(msg.inner);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_retries_also_go_through_derp() {
        let env = Env::new(NodeState::generate());
        let (routes_tx, mut routes) = watch::channel(Default::default());
        let recorder = Routes::spawn(Routes(routes_tx));
        env.subscribe::<PeerRouteUpdate>(&recorder).await.unwrap();
        RouteUpdater::spawn((env.clone(), OverlayTransportId(1)))
            .wait_for_startup()
            .await;

        let region = RegionId(1.try_into().unwrap());
        let mut node = test_util::node(1);
        node.derp_region = Some(region);
        let derp = (UnderlayTransportId(1), DynEndpoint::derp(node.node_key));
        let address = "192.0.2.1:41641".parse().unwrap();
        let direct = (UnderlayTransportId(2), DynEndpoint::udp(address));
        let peer = PeerId(1);
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        txn.Peers.insert(peer, node);
        txn.commit().unwrap();

        let mut expect = async |used, retries| {
            let matches = |routes: &Arc<PeerRoutesInner>| {
                routes.underlay_routes.get(&peer) == used
                    && routes.handshake_retry_routes.get(&peer) == retries
            };
            let wait = tokio::time::timeout(Duration::from_secs(1), routes.wait_for(matches));
            assert!(wait.await.is_ok(), "expected {used:?} and {retries:?}");
        };

        env.publish(DerpTransportMap(Arc::new([(region, derp.0)].into())))
            .await
            .unwrap();
        expect(Some(&derp), None).await;

        let paths = [(peer, direct.clone())].into_iter().collect();
        env.publish(BestPaths(Arc::new(paths), Default::default()))
            .await
            .unwrap();
        expect(Some(&direct), Some(&derp)).await;

        env.publish(BestPaths(Default::default(), Default::default()))
            .await
            .unwrap();
        expect(Some(&derp), None).await;
    }

    /// The peers' addresses, for telling who sends data for a session that WireGuard has lost:
    /// those in the netmap and the direct paths, without any that two peers have.
    #[tokio::test(start_paused = true)]
    async fn peers_are_known_by_their_addresses() {
        let env = Env::new(NodeState::generate());
        let (routes_tx, mut routes) = watch::channel(Default::default());
        let recorder = Routes::spawn(Routes(routes_tx));
        env.subscribe::<PeerRouteUpdate>(&recorder).await.unwrap();
        RouteUpdater::spawn((env.clone(), OverlayTransportId(1)))
            .wait_for_startup()
            .await;

        let address = |s: &str| -> SocketAddr { s.parse().unwrap() };
        let shared = address("203.0.113.9:41641");
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        for (id, own) in [(1, "192.0.2.1:41641"), (2, "192.0.2.2:41641")] {
            let mut node = test_util::node(id);
            node.underlay_addresses = vec![address(own), shared];
            txn.Peers.insert(PeerId(id.into()), node);
        }
        txn.commit().unwrap();
        let direct = address("198.51.100.1:5000");
        let paths = [(
            PeerId(1),
            (UnderlayTransportId(2), DynEndpoint::udp(direct)),
        )];
        env.publish(BestPaths(
            Arc::new(paths.into_iter().collect()),
            Default::default(),
        ))
        .await
        .unwrap();

        let expected: HashMap<_, _> = [
            (address("192.0.2.1:41641"), PeerId(1)),
            (address("192.0.2.2:41641"), PeerId(2)),
            (direct, PeerId(1)),
        ]
        .into();
        let wait = routes.wait_for(|routes| routes.peer_addresses == expected);
        let wait = tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .is_ok();
        assert!(wait, "{:?}", routes.borrow().peer_addresses);
    }

    #[derive(kameo::Actor)]
    struct Sources(watch::Sender<Option<SourceFilterState>>);

    impl Message<SourceFilterState> for Sources {
        type Reply = ();

        async fn handle(&mut self, msg: SourceFilterState, _: &mut Context<Self, Self::Reply>) {
            self.0.send_replace(Some(msg));
        }
    }

    /// Of several peers with the same route, packets go to one, and are accepted only from it.
    #[tokio::test(start_paused = true)]
    async fn packets_go_to_the_peer_they_are_accepted_from() {
        let env = Env::new(NodeState::generate());
        let (routes_tx, mut routes) = watch::channel(Default::default());
        let (sources_tx, mut sources) = watch::channel(None);
        let recorder = Routes::spawn(Routes(routes_tx));
        env.subscribe::<PeerRouteUpdate>(&recorder).await.unwrap();
        let recorder = Sources::spawn(Sources(sources_tx));
        env.subscribe::<SourceFilterState>(&recorder).await.unwrap();

        let region = RegionId(1.try_into().unwrap());
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        for id in 1..=20 {
            let mut node = test_util::node(id);
            node.derp_region = Some(region);
            let routes = ["0.0.0.0/0", "::/0", "192.168.7.0/24"];
            node.accepted_routes = routes.map(|route| route.parse().unwrap()).into();
            // The order of the peer ids is not that of control's.
            txn.Peers.insert(PeerId(100 - u32::from(id)), node);
        }
        txn.commit().unwrap();

        RouteUpdater::spawn((env.clone(), OverlayTransportId(1)))
            .wait_for_startup()
            .await;
        SourceFilterUpdater::spawn(env.clone())
            .wait_for_startup()
            .await;
        env.publish(DerpTransportMap(Arc::new(
            [(region, UnderlayTransportId(1))].into(),
        )))
        .await
        .unwrap();

        let exit_node = |id: u8| RoutePrefs {
            exit_node: Some(test_util::node(id).stable_id),
            accept_subnet_routes: true,
        };
        let router = Some(PeerId(99));
        for (prefs, exit, router) in [
            (exit_node(7), Some(PeerId(93)), router),
            (exit_node(12), Some(PeerId(88)), router),
            // One that is gone: nothing goes to another instead.
            (exit_node(21), None, router),
            (
                RoutePrefs {
                    exit_node: None,
                    accept_subnet_routes: false,
                },
                None,
                None,
            ),
        ] {
            env.publish(prefs.clone()).await.unwrap();
            for (far, expected) in [
                ("9.9.9.9", exit),
                ("2620:fe::fe", exit),
                ("192.168.7.20", router.or(exit)),
            ] {
                let far = far.parse().unwrap();
                let sent_to = |routes: &Arc<PeerRoutesInner>| {
                    let to = match routes.overlay_out_routes.lookup(far) {
                        Some(OutboundRouteAction::Wireguard(peer)) => Some(*peer),
                        _ => None,
                    };
                    to == expected
                };
                let accepted_from = |sources: &Option<SourceFilterState>| {
                    let sources = sources.as_ref();
                    sources.is_some_and(|sources| sources.0.lookup(far).copied() == expected)
                };
                let limit = Duration::from_secs(1);
                let sent = tokio::time::timeout(limit, routes.wait_for(sent_to)).await;
                assert!(sent.is_ok(), "{prefs:?}: {far} is sent to another peer");
                let accepted = tokio::time::timeout(limit, sources.wait_for(accepted_from)).await;
                assert!(accepted.is_ok(), "{prefs:?}: {far} comes from another peer");
            }
        }
    }

    #[test]
    fn own_addresses_go_to_the_chosen_overlay() {
        let routes: Vec<ipnet::IpNet> = vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];

        for overlay in [OverlayTransportId(0), OverlayTransportId(7)] {
            let table = self_routes(&routes, overlay);
            for addr in ["100.64.0.1", "fd7a:115c:a1e0::1"] {
                assert!(
                    matches!(
                        table.lookup(addr.parse().unwrap()),
                        Some(InboundRouteAction::ToOverlay(id)) if *id == overlay
                    ),
                    "{addr}"
                );
            }
            assert!(table.lookup("100.64.0.2".parse().unwrap()).is_none());
        }
    }
}
