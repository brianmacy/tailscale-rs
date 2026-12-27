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
    /// What the last table was made of, in order: the same again isn't published.
    published: Option<Vec<(ipnet::IpNet, PeerId)>>,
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
            published: None,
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
    /// What the table is made of, in the order to insert it.
    fn entries(&self) -> Vec<(ipnet::IpNet, PeerId)> {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        let mut entries: Vec<_> = routes_in_use(peers.iter(), &self.prefs).collect();
        // Their addresses stay theirs. Left out, they would belong to an exit node or a subnet router whose route
        // has them, which could then pass for the peer.
        for (id, node) in peers.iter().filter(|(_, node)| node.expired) {
            let address = &node.tailnet_address;
            entries.push((address.ipv4.into(), *id));
            entries.push((address.ipv6.into(), *id));
        }
        entries
    }

    /// Publishes the table, unless it is made of the same as last time: as when a peer only went online or
    /// offline.
    async fn publish(&mut self) {
        let entries = self.entries();
        if self.published.as_ref() == Some(&entries) {
            tracing::trace!("source filter unchanged");
            return;
        }
        let src_filter = table(&entries);

        tracing::trace!(updated_source_filter = ?src_filter);

        // Only what has gone is left out next time; the bus hands it to an actor that subscribes again later,
        // such as a dataplane that its supervisor restarted.
        match self
            .env
            .publish(SourceFilterState(Arc::new(src_filter)))
            .await
        {
            Ok(()) => self.published = Some(entries),
            Err(e) => tracing::error!(error = %e, "publishing source filter state"),
        }
    }
}

/// The source filter made of `entries`.
fn table(entries: &[(ipnet::IpNet, PeerId)]) -> Table<PeerId> {
    let mut src_filter = Table::default();
    for &(route, id) in entries {
        src_filter.insert(route, id);
    }
    src_filter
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

        let updater = SourceFilterUpdater {
            prefs,
            published: None,
            env,
        };
        let filter = table(&updater.entries());
        let owner = |ip: std::net::IpAddr| filter.lookup(ip).copied();
        assert_eq!(owner("192.0.2.1".parse().unwrap()), Some(PeerId(1)));
        let address = &expired.tailnet_address;
        assert_eq!(owner(address.ipv4.addr().into()), Some(PeerId(2)));
        assert_eq!(owner(address.ipv6.addr().into()), Some(PeerId(2)));
    }

    /// A filter that couldn't be published is tried again, not taken as sent.
    #[tokio::test]
    async fn a_filter_that_was_not_published_is_not_left_out() {
        let env = Env::new(NodeState::generate());
        let mut updater = SourceFilterUpdater {
            prefs: Default::default(),
            published: None,
            env: env.clone(),
        };
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;
        updater.publish().await;
        assert!(updater.published.is_none());
    }
}
