use std::sync::Arc;

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::{RoutingTable, Table};
use ts_transport::PeerId;

use crate::{
    Error,
    env::Env,
    outbox::{BusMessage, Waiting},
    peer_tracker::PeerState,
    route_updater::routes_in_use,
};

pub struct SourceFilterUpdater {
    /// Which of the peers' routes are used: packets from other addresses are dropped.
    prefs: ts_control::RoutePrefs,
    env: Env,
}

impl kameo::Actor for SourceFilterUpdater {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<ts_control::RoutePrefs>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            prefs: Default::default(),
            env,
        })
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("source filter");

#[derive(Clone)]
pub struct SourceFilterState(pub Arc<Table<PeerId>>);

impl BusMessage for SourceFilterState {
    const WAITING: Waiting = Waiting::Merge;
}

impl Message<Arc<PeerState>> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        _state_update: Arc<PeerState>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.publish().await;
    }
}

impl Message<ts_control::RoutePrefs> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: ts_control::RoutePrefs, _ctx: &mut Context<Self, Self::Reply>) {
        if self.prefs != msg {
            self.prefs = msg;
            self.publish().await;
        }
    }
}

impl SourceFilterUpdater {
    fn build(&self) -> Table<PeerId> {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        let mut src_filter = Table::default();
        for (route, id) in routes_in_use(peers.iter(), &self.prefs) {
            src_filter.insert(route, id);
        }
        // Their addresses stay theirs. Left out, they would belong to an exit node or a subnet router whose route
        // has them, which could then pass for the peer.
        for (id, node) in peers.iter().filter(|(_, node)| node.expired) {
            let address = &node.tailnet_address;
            src_filter.insert(address.ipv4.into(), *id);
            src_filter.insert(address.ipv6.into(), *id);
        }
        src_filter
    }

    async fn publish(&self) {
        let src_filter = self.build();

        tracing::trace!(updated_source_filter = ?src_filter);

        if let Err(e) = self
            .env
            .publish(SourceFilterState(Arc::new(src_filter)))
            .await
        {
            tracing::error!(error = %e, "publishing source filter state");
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::NodeState;

    use super::*;
    use crate::test_util;

    /// An exit node may send from anywhere but from another peer's address, also of one that has expired.
    #[tokio::test]
    async fn an_expired_peer_keeps_its_address() {
        let env = Env::new(NodeState::generate());
        let mut exit_node = test_util::node(1);
        exit_node.accepted_routes.push("0.0.0.0/0".parse().unwrap());
        exit_node.accepted_routes.push("::/0".parse().unwrap());
        let mut expired = test_util::node(2);
        expired.expired = true;
        let prefs = ts_control::RoutePrefs {
            exit_node: Some(exit_node.stable_id.clone()),
            ..Default::default()
        };
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        txn.Peers.insert(PeerId(1), exit_node);
        txn.Peers.insert(PeerId(2), expired.clone());
        txn.commit().unwrap();

        let filter = SourceFilterUpdater { prefs, env }.build();
        let owner = |ip: std::net::IpAddr| filter.lookup(ip).copied();
        assert_eq!(owner("192.0.2.1".parse().unwrap()), Some(PeerId(1)));
        let address = &expired.tailnet_address;
        assert_eq!(owner(address.ipv4.addr().into()), Some(PeerId(2)));
        assert_eq!(owner(address.ipv6.addr().into()), Some(PeerId(2)));
    }
}
