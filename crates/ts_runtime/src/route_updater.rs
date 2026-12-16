use std::{collections::HashMap, sync::Arc};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::RoutingTable;
use ts_dataplane::overlay_router::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    env::Env,
    multiderp::DerpTransportMap,
    outbox::{BusMessage, Waiting},
    path_discoverer::{BestPathMap, BestPaths},
    peer_tracker::PeerState,
};

pub struct RouteUpdater {
    default_overlay_transport: OverlayTransportId,
    /// Map of all available DERP regions to the ID of the underlay transport that handles that
    /// region.
    derp_transport_map: DerpTransportMap,
    best_paths: Arc<BestPathMap>,
    /// Which of the peers' routes are used.
    prefs: ts_control::RoutePrefs,
    env: Env,
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("route updater");

impl RouteUpdater {
    fn build_peer_routes(&self) -> PeerRoutesInner {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

        tracing::trace!(
            n_peers = peers.len(),
            "reconstructing routes for peer update"
        );

        let mut routes = PeerRoutesInner::default();

        for (id, peer) in peers {
            if peer.expired {
                continue;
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

            for route in peer.routes_in_use(&self.prefs) {
                routes
                    .overlay_out_routes
                    .insert(*route, OutboundRouteAction::Wireguard(*id));
            }
        }

        routes
    }

    async fn publish_peer_routes(&mut self) {
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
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
        env.subscribe::<ts_control::RoutePrefs>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            default_overlay_transport: default_transport,
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            prefs: Default::default(),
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
    pub overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl Message<ts_control::RoutePrefs> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: ts_control::RoutePrefs, _ctx: &mut Context<Self, Self::Reply>) {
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

        let mut out = ts_bart::Table::default();

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");

        for &accepted_route in &node.accepted_routes {
            out.insert(
                accepted_route,
                InboundRouteAction::ToOverlay(self.default_overlay_transport),
            );
        }

        if let Err(e) = self
            .env
            .publish(SelfRouteUpdate {
                overlay_in_routes: Arc::new(out),
            })
            .await
        {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

impl Message<BestPaths> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        BestPaths(new_bps): BestPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.best_paths == new_bps {
            tracing::trace!("no change to best paths, skip");
            return;
        }

        self.best_paths = new_bps;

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
    use crate::test_util;

    #[derive(kameo::Actor)]
    struct Routes(watch::Sender<Arc<PeerRoutesInner>>);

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
        env.publish(BestPaths(Arc::new(paths))).await.unwrap();
        expect(Some(&direct), Some(&derp)).await;

        env.publish(BestPaths(Default::default())).await.unwrap();
        expect(Some(&derp), None).await;
    }
}
