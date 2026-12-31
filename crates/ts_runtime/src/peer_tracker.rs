//! Peer delta update tracking.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use jiff::Timestamp;
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
    reply::ReplySender,
};
use kameo_actors::scheduler::SetTimeout;
use tokio::{sync::watch, task::AbortHandle};
use ts_bart::RoutingTable;
use ts_control::{Node, UserId, UserProfile};
use ts_transport::PeerId;

use crate::{
    Error,
    env::Env,
    error::{ResultExt as _, Sent as _},
    expiry::ExpiryManager,
    kv,
    outbox::{BusMessage, Waiting},
};

/// How many user profiles are kept before those of users with no peer are dropped.
const MAX_USERS: usize = 4096;

/// The longest wait for the next check for expired peers. The timer is monotonic, and the
/// monotonic clock stops while the system sleeps, so after a long sleep a timer for the next expiry
/// could fire hours late. Checking at least this often bounds how late an expired peer is
/// noticed after waking. Go resets its timer when it sees the clock jump, since
/// tailscale/tailscale 0422c46eb.
const MAX_EXPIRY_WAIT: Duration = Duration::from_secs(60);

/// How long to wait for the next check for expired peers, when the next expiry is `next` away.
fn expiry_wait(next: Duration) -> Duration {
    next.min(MAX_EXPIRY_WAIT)
}

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    users: HashMap<UserId, UserProfile>,
    /// The user of this node.
    self_user: Option<UserId>,
    seen_state_update: bool,
    pending_requests: Vec<Pending>,
    env: Env,
    expiry: ExpiryManager,
    /// Checks for expired peers when the next one expires.
    expiry_timer: Option<AbortHandle>,
    /// The peers as [`PeerTracker::peer_changes`] last counted them, and the count of changes.
    counted: Vec<Node>,
    changes: watch::Sender<u64>,
    /// The [`HeardPeers`] published last: the same again isn't.
    heard: Option<Arc<HashSet<PeerId>>>,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("peer tracker");

impl PeerTracker {
    fn peer_by_name_opt(&self, name: &str) -> Option<Node> {
        let name = name.trim_end_matches('.');
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let indexes = txn.Peers.indexes();

        indexes
            .fqdn
            .get(name)
            .or_else(|| indexes.hostname.get(name))
            .map(|(_, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let id = *txn.Peers.indexes().tailnet_ip.inner().0.lookup(ip)?;
        txn.Peers.get(&id)
    }

    /// All peers, sorted by name, then by stable id.
    fn all_peers_now(&self) -> Vec<Node> {
        let mut peers = Vec::new();
        self.env
            .kv_store()
            .Peers
            .for_each(KV_OWNER, |_, node| peers.push(node.clone()));
        peers.sort_by(|a, b| (&a.hostname, &a.stable_id).cmp(&(&b.hostname, &b.stable_id)));
        peers
    }

    /// Get the nodes with the closest matching route.
    fn get_route(&self, route: ipnet::IpNet) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let Some(ids) = txn.Peers.indexes().route.inner().0.lookup_prefix(route) else {
            return Vec::new();
        };

        ids.iter().filter_map(|id| txn.Peers.get(id)).collect()
    }

    fn user_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<&UserProfile> {
        let node = self.peer_by_tailnet_ip_opt(ip)?;
        if node.expired {
            return None;
        }

        acting_user(node.user_id, &node.tags, &self.users)
    }
}

/// The user that a node of `user_id` with these `tags` acts as. `None` if it is tagged, because it
/// then acts as its tags instead, or if control has not told us about the user.
fn acting_user<'a>(
    user_id: UserId,
    tags: &[String],
    users: &'a HashMap<UserId, UserProfile>,
) -> Option<&'a UserProfile> {
    if !tags.is_empty() {
        return None;
    }

    users.get(&user_id)
}

impl kameo::Actor for PeerTracker {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            users: HashMap::default(),
            pending_requests: Default::default(),
            self_user: None,
            seen_state_update: false,
            env,
            expiry: Default::default(),
            expiry_timer: None,
            counted: Vec::new(),
            changes: watch::channel(0).0,
            heard: None,
        })
    }
}

enum Pending {
    PeerByName(PeerByName, ReplySender<Option<Node>>),
    AcceptedRoute(PeerByAcceptedRoute, ReplySender<Vec<Node>>),
    TailnetIp(PeerByTailnetIp, ReplySender<Option<Node>>),
    UserByTailnetIp(UserByTailnetIp, ReplySender<Option<UserProfile>>),
    All(ReplySender<Vec<Node>>),
}

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use kameo::prelude::DelegatedReply;

    use super::*;

    #[kameo::messages]
    impl PeerTracker {
        /// Lookup a peer by name.
        ///
        /// Waits until we've received at least one peer update from control.
        #[message(ctx)]
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::PeerByName(PeerByName { name }, sender));

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name));

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        #[message(ctx)]
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, sender));

                return deleg;
            }

            sender.send(self.get_route(ip.into()));

            deleg
        }

        /// A count that goes up each time a peer is added, removed or changed, expiry included:
        /// read [`AllPeers`] again when it does, rather than now and then.
        #[message]
        pub fn peer_changes(&mut self) -> watch::Receiver<u64> {
            self.changes.subscribe()
        }

        /// All peers in the netmap, sorted by name.
        ///
        /// Waits until we've received at least one peer update from control.
        #[message(ctx)]
        pub fn all_peers(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!("no peer state seen yet, queueing request for all peers");

                self.pending_requests.push(Pending::All(sender));

                return deleg;
            }

            sender.send(self.all_peers_now());

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        #[message(ctx)]
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::TailnetIp(PeerByTailnetIp { ip }, sender));

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip));

            deleg
        }

        /// Lookup the user that the peer with the given tailnet IP address acts as.
        ///
        /// `None` if there is no such peer, if its key has expired, if it is tagged, or if its
        /// user is unknown.
        #[message(ctx)]
        pub fn user_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<UserProfile>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<UserProfile>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests
                    .push(Pending::UserByTailnetIp(UserByTailnetIp { ip }, sender));

                return deleg;
            }

            sender.send(self.user_by_tailnet_ip_opt(ip).cloned());

            deleg
        }

        /// The profile of a user, if control has told us about it. Unlike
        /// [`UserByTailnetIp`], this also finds this node's own user.
        #[message]
        pub fn user_by_id(&mut self, id: UserId) -> Option<UserProfile> {
            self.users.get(&id).cloned()
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct PeerState {
    pub deletions: HashSet<PeerId>,
    pub upserts: HashSet<PeerId>,
}

impl BusMessage for Arc<PeerState> {
    const WAITING: Waiting = Waiting::Merge;

    fn merge(&mut self, newer: Self) {
        let this = Arc::make_mut(self);
        this.upserts.retain(|id| !newer.deletions.contains(id));
        this.deletions.retain(|id| !newer.upserts.contains(id));
        this.upserts.extend(&newer.upserts);
        this.deletions.extend(&newer.deletions);
    }
}

/// The peers of the allowed users, if only theirs are heard.
#[derive(Clone)]
pub(crate) struct HeardPeers(pub Arc<HashSet<PeerId>>);

impl BusMessage for HeardPeers {
    const WAITING: Waiting = Waiting::Merge;
}

impl Message<Arc<ts_control::StateUpdate>> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(node) = &msg.node {
            self.self_user = Some(node.user_id);
        }
        for user in &msg.user_profiles {
            self.users.insert(user.id, user.clone());
        }

        if let Some(control_now) = msg.control_time {
            self.expiry.on_control_time(control_now, Timestamp::now());
        }

        let Some(peer_update) = &msg.peer_update else {
            if msg.control_time.is_some() {
                self.check_expiry(ctx.actor_ref(), None).await;
            }
            if !msg.user_profiles.is_empty() {
                self.publish_heard().await;
            }
            // The first netmap of a tailnet without other devices says nothing of peers.
            if msg.node.is_some() {
                self.service_pending_requests();
            }
            return;
        };

        let mut upserts = HashSet::default();
        let mut deletions = HashSet::default();

        {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);

            match peer_update {
                ts_control::PeerUpdate::Full(new_nodes) => {
                    tracing::trace!("full peer update");

                    let new_ids = new_nodes
                        .iter()
                        .map(|x| &x.stable_id)
                        .collect::<HashSet<_>>();

                    txn.Peers.retain(|id, peer| {
                        let retain = new_ids.contains(&peer.stable_id);

                        if !retain {
                            deletions.insert(*id);
                        }

                        retain
                    });

                    for node in new_nodes {
                        let peer_id = upsert_peer(&mut txn, node);
                        self.expiry.on_upsert(&peer_id);
                        upserts.insert(peer_id);
                    }
                }

                ts_control::PeerUpdate::Delta {
                    patch,
                    remove,
                    upsert,
                } => {
                    tracing::trace!("delta peer update");

                    for peer in remove {
                        let Some(id) = txn.Peers.indexes().control_id().delete(peer) else {
                            tracing::error!(control_node_id = peer, "removed peer was unknown");
                            continue;
                        };
                        deletions.insert(id);
                    }

                    for peer in upsert {
                        let id = upsert_peer(&mut txn, peer);

                        self.expiry.on_upsert(&id);
                        upserts.insert(id);
                    }

                    for update in patch {
                        if txn
                            .Peers
                            .indexes()
                            .control_id()
                            .with_mut(&update.id, |id, node| {
                                node.apply_update(update);
                                upserts.insert(*id);
                            })
                            .is_none()
                        {
                            tracing::warn!(?update, "no peer for update");
                        };
                    }
                }
            }

            // A full netmap has the profiles of users with a peer in it only, and control doesn't
            // send a profile again when a peer of that user comes back in a delta (map version 5
            // on), so profiles of users with no peer are kept, as Go keeps them since
            // tailscale/tailscale 5201273ae. Only past MAX_USERS are they dropped.
            if matches!(peer_update, ts_control::PeerUpdate::Full(_))
                && self.users.len() > MAX_USERS
            {
                let mut used = HashSet::<UserId>::new();
                txn.Peers.retain(|_, peer| {
                    used.insert(peer.user_id);
                    true
                });
                used.extend(self.self_user);
                used.extend(msg.user_profiles.iter().map(|user| user.id));
                self.users.retain(|id, _| used.contains(id));
            }

            let peer_count = txn.Peers.len();

            match txn.commit() {
                Ok(_) => {
                    tracing::debug!(
                        n_upsert = upserts.len(),
                        n_delete = deletions.len(),
                        peer_count,
                        "new peer state"
                    );
                }
                Err(e @ ts_kv_store::Error::NonUniqueIndexKey(_)) => {
                    tracing::error!(error = %e, "discarding peer update");
                    return;
                }
                Err(ts_kv_store::Error::TransactionFailed) => {
                    panic!("Committing transaction failed");
                }
            }
        }

        let changes = PeerState { upserts, deletions };
        self.check_expiry(ctx.actor_ref(), Some(changes)).await;

        // Only now, because the answers depend on who has expired.
        self.service_pending_requests();
    }
}

/// The key of a peer has expired.
struct CheckExpiry;

impl Message<CheckExpiry> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _: CheckExpiry, ctx: &mut Context<Self, Self::Reply>) {
        self.check_expiry(ctx.actor_ref(), None).await;
    }
}

fn upsert_peer(txn: &mut kv::Transaction, peer: &Node) -> PeerId {
    static NEXT_PEER_ID: AtomicU32 = AtomicU32::new(0);

    txn.Peers
        .indexes()
        .stable_id()
        .upsert(&peer.stable_id, peer, || {
            PeerId(NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed))
        })
}

impl PeerTracker {
    /// Updates which peers have expired, and publishes that together with the other `changes`.
    async fn check_expiry(&mut self, slf: &ActorRef<Self>, mut changes: Option<PeerState>) {
        let next = {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);
            let (changed, next) = self.expiry.mark_expired(&mut txn, Timestamp::now());
            if !changed.is_empty() {
                changes.get_or_insert_default().upserts.extend(changed);
            }
            txn.commit().expect("no index depends on the expiry");
            next
        };

        if let Some(timer) = self.expiry_timer.take() {
            timer.abort();
        }
        if let Some(next) = next.map(expiry_wait) {
            let timer = SetTimeout::new(slf.downgrade(), next, CheckExpiry);
            match self
                .env
                .scheduler
                .ask(timer)
                .await
                .with_actor_info(&self.env.scheduler)
            {
                Ok(timer) => self.expiry_timer = Some(timer),
                Err(error) => {
                    error.report(&self.env, "scheduling the next check for expired peers")
                }
            }
        }

        if let Some(changes) = changes {
            self.count_change();
            // First, so that a new peer is heard as soon as the others let its packets through.
            self.publish_heard().await;
            self.env
                .publish(Arc::new(changes))
                .await
                .sent(&self.env, "publishing peer state update");
        }
    }

    /// Publishes which peers are heard, if only those of some users are, and if that changed.
    async fn publish_heard(&mut self) {
        let Some(allowed) = self.env.allowed_users.as_deref() else {
            return;
        };
        let mut heard = HashSet::new();
        self.env.kv_store().Peers.for_each(KV_OWNER, |id, node| {
            let user = (!node.expired)
                .then(|| acting_user(node.user_id, &node.tags, &self.users))
                .flatten();
            // Login names are email addresses, so case doesn't matter.
            let is_allowed = |user: &UserProfile| {
                let login = user.login_name.as_str();
                !login.is_empty() && allowed.iter().any(|it| it.eq_ignore_ascii_case(login))
            };
            if user.is_some_and(is_allowed) {
                heard.insert(*id);
            }
        });
        if self.heard.as_deref() == Some(&heard) {
            return;
        }
        let heard = Arc::new(heard);
        let sent = self.env.publish(HeardPeers(heard.clone())).await;
        if sent.sent(&self.env, "publishing which peers are heard") {
            self.heard = Some(heard);
        }
    }

    /// Counts a change for those who watch the peers, if they changed: a full update sends them
    /// all again.
    fn count_change(&mut self) {
        let peers = self.all_peers_now();
        if peers != self.counted {
            self.counted = peers;
            self.changes.send_modify(|count| *count += 1);
        }
    }

    fn service_pending_requests(&mut self) {
        if self.seen_state_update {
            return;
        }

        self.seen_state_update = true;

        if !self.pending_requests.is_empty() {
            tracing::debug!(
                n_pending = self.pending_requests.len(),
                "state update received, servicing pending requests"
            );
        }

        for req in core::mem::take(&mut self.pending_requests) {
            match req {
                Pending::PeerByName(PeerByName { name }, reply) => {
                    reply.send(self.peer_by_name_opt(&name));
                }
                Pending::TailnetIp(PeerByTailnetIp { ip }, reply) => {
                    reply.send(self.peer_by_tailnet_ip_opt(ip));
                }
                Pending::UserByTailnetIp(UserByTailnetIp { ip }, reply) => {
                    reply.send(self.user_by_tailnet_ip_opt(ip).cloned());
                }
                Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, reply) => {
                    reply.send(self.get_route(ip.into()));
                }
                Pending::All(reply) => {
                    reply.send(self.all_peers_now());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::{SignedDuration, Timestamp};
    use kameo::actor::Spawn;
    use tokio::sync::watch;
    use ts_control::{NodeUpdate, PeerUpdate, StateUpdate};
    use ts_dataplane::overlay_router::outbound::RouteAction;
    use ts_keys::{NodeKeyPair, NodePublicKey, NodeState};

    use super::*;
    use crate::{
        dataplane::{DataplaneActor, HasWireguardPeer},
        route_updater::{PeerRouteUpdate, RouteUpdater},
        src_filter::{SourceFilterState, SourceFilterUpdater},
        test_util,
    };

    /// Reports for which peers packets are accepted and sent.
    #[derive(kameo::Actor)]
    struct Recorder {
        accepted: watch::Sender<Vec<bool>>,
        sent: watch::Sender<Vec<bool>>,
        /// How many source filters and route tables were published.
        published: Arc<core::sync::atomic::AtomicUsize>,
    }

    fn address(id: u8) -> IpAddr {
        [100, 64, 0, id].into()
    }

    /// In the network behind that peer. An expired peer keeps its own address, so that no other can use it.
    fn behind(id: u8) -> IpAddr {
        [10, 0, 0, id].into()
    }

    impl Message<SourceFilterState> for Recorder {
        type Reply = ();

        async fn handle(&mut self, filter: SourceFilterState, _: &mut Context<Self, Self::Reply>) {
            self.published
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            self.accepted.send_replace(
                [1, 2, 3]
                    .map(|id| filter.0.lookup(behind(id)).is_some())
                    .into(),
            );
        }
    }

    impl Message<PeerRouteUpdate> for Recorder {
        type Reply = ();

        async fn handle(&mut self, routes: PeerRouteUpdate, _: &mut Context<Self, Self::Reply>) {
            self.published
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let routes = &routes.inner.overlay_out_routes;
            let sent = [1, 2, 3]
                .map(|id| matches!(routes.lookup(address(id)), Some(RouteAction::Wireguard(_))));
            self.sent.send_replace(sent.into());
        }
    }

    struct Us {
        env: Env,
        dataplane: ActorRef<DataplaneActor>,
        tracker: ActorRef<PeerTracker>,
        accepted: watch::Receiver<Vec<bool>>,
        sent: watch::Receiver<Vec<bool>>,
        published: Arc<core::sync::atomic::AtomicUsize>,
        keys: [NodePublicKey; 3],
    }

    impl Us {
        async fn start() -> Self {
            let env = Env::new(NodeState::generate());
            let (accepted_tx, accepted) = watch::channel(vec![]);
            let (sent_tx, sent) = watch::channel(vec![]);
            let published = Arc::new(core::sync::atomic::AtomicUsize::new(0));
            let recorder = Recorder::spawn(Recorder {
                accepted: accepted_tx,
                sent: sent_tx,
                published: published.clone(),
            });
            env.subscribe::<SourceFilterState>(&recorder).await.unwrap();
            env.subscribe::<PeerRouteUpdate>(&recorder).await.unwrap();

            let dataplane = DataplaneActor::spawn(env.clone());
            dataplane.wait_for_startup().await;
            let region = ts_derp::RegionId(1.try_into().unwrap());
            env.publish(crate::multiderp::DerpTransportMap(Arc::new(
                [(region, ts_transport::UnderlayTransportId(1))].into(),
            )))
            .await
            .unwrap();
            RouteUpdater::spawn((env.clone(), ts_transport::OverlayTransportId(1)))
                .wait_for_startup()
                .await;
            SourceFilterUpdater::spawn(env.clone())
                .wait_for_startup()
                .await;
            let tracker = PeerTracker::spawn(env.clone());
            tracker.wait_for_startup().await;

            Self {
                env,
                dataplane,
                tracker,
                accepted,
                sent,
                published,
                keys: [1, 2, 3].map(|_| NodeKeyPair::random().public),
            }
        }

        fn node(&self, id: u8, expiry: Option<Timestamp>) -> Node {
            let mut node = test_util::node(id);
            node.node_key = self.keys[usize::from(id) - 1];
            node.node_key_expiry = expiry;
            node.accepted_routes = [address(id), behind(id)].map(ipnet::IpNet::from).into();
            node.derp_region = Some(ts_derp::RegionId(1.try_into().unwrap()));
            node
        }

        async fn update(&self, control_time: Option<Timestamp>, peers: Option<PeerUpdate>) {
            self.env
                .publish(Arc::new(StateUpdate {
                    derp: None,
                    dns_config: None,
                    ssh_policy: None,
                    tailnet_lock: None,
                    tailnet_lock_head: None,
                    node: None,
                    peer_update: peers,
                    ping: None,
                    packetfilter: None,
                    cap_grants: None,
                    control_messages: None,
                    pop_browser_url: None,
                    dial_plan: None,
                    control_time,
                    user_profiles: vec![user(1)],
                    exit_node_filtered_set: None,
                }))
                .await
                .unwrap();
        }

        /// Waits until we are connected to these peers only.
        async fn expect(&mut self, expected: [bool; 3]) {
            let wait = async {
                self.accepted.wait_for(|x| x == &expected).await.unwrap();
                self.sent.wait_for(|x| x == &expected).await.unwrap();
                for (id, expected) in (1..).zip(expected) {
                    let ip = address(id);
                    let user = self.tracker.ask(UserByTailnetIp { ip }).await.unwrap();
                    assert_eq!(user.is_some(), expected, "user of {ip}");
                }
                for (key, expected) in self.keys.into_iter().zip(expected) {
                    while self.dataplane.ask(HasWireguardPeer { key }).await.unwrap() != expected {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(5), wait)
                .await
                .unwrap_or_else(|_| panic!("expected {expected:?}, is {:?}", self.accepted));
        }
    }

    #[tokio::test]
    async fn expired_peers_are_left_out() {
        let mut us = Us::start().await;
        let now = Timestamp::now();
        let hour = SignedDuration::from_hours(1);

        let mut expired = us.node(3, None);
        expired.expired = true;
        let peers = vec![us.node(1, None), us.node(2, Some(now - hour)), expired];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        us.expect([true, false, false]).await;

        // The key of the second one is extended.
        let patch = PeerUpdate::Delta {
            patch: vec![NodeUpdate {
                id: 2,
                node_key_expiry: Some(now + hour),
                ..Default::default()
            }],
            upsert: vec![],
            remove: vec![],
        };
        us.update(None, Some(patch)).await;
        us.expect([true, true, false]).await;

        // It's two hours later than we think.
        us.update(Some(now + hour * 2), None).await;
        us.expect([true, false, false]).await;

        // Somebody corrected our clock.
        us.update(Some(now), None).await;
        us.expect([true, true, false]).await;
    }

    /// A peer that only goes offline changes no route and no key: neither the routes nor the source filter
    /// are published again, so the dataplane doesn't take its lock to swap them in.
    #[tokio::test]
    async fn a_peer_that_goes_offline_changes_no_tables() {
        let mut us = Us::start().await;
        let peers = vec![us.node(1, None), us.node(2, None)];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        us.expect([true, true, false]).await;
        let count = us.published.clone();
        let published = || count.load(core::sync::atomic::Ordering::Relaxed);
        let before = published();

        let offline = PeerUpdate::Delta {
            patch: vec![NodeUpdate {
                id: 2,
                status: ts_control::NodeStatus::Offline(ts_control::NodeLastSeen {
                    control: None,
                    estimated: Timestamp::now(),
                }),
                ..Default::default()
            }],
            upsert: vec![],
            remove: vec![],
        };
        us.update(None, Some(offline)).await;
        // A route that does change is published, after the offline one if that was.
        let changed = PeerUpdate::Delta {
            patch: vec![],
            upsert: vec![us.node(3, None)],
            remove: vec![],
        };
        us.update(None, Some(changed)).await;
        us.expect([true, true, true]).await;
        assert_eq!(published() - before, 2, "only the change to peer 3");
    }

    /// A dataplane that starts again, as its supervisor does after a panic, gets the routes, the source filter
    /// and the peers that were published before, although none of them changes again.
    #[tokio::test]
    async fn a_restarted_dataplane_gets_the_tables_that_are_unchanged() {
        let mut us = Us::start().await;
        let peers = vec![us.node(1, None), us.node(2, None)];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        us.expect([true, true, false]).await;

        us.dataplane.kill();
        us.dataplane.wait_for_shutdown().await;
        let (accepted_tx, accepted) = watch::channel(vec![]);
        let (sent_tx, sent) = watch::channel(vec![]);
        let late = Recorder::spawn(Recorder {
            accepted: accepted_tx,
            sent: sent_tx,
            published: Default::default(),
        });
        // As the dataplane's on_start does.
        us.env.subscribe::<SourceFilterState>(&late).await.unwrap();
        us.env.subscribe::<PeerRouteUpdate>(&late).await.unwrap();
        us.dataplane = DataplaneActor::spawn(us.env.clone());
        us.accepted = accepted;
        us.sent = sent;
        us.expect([true, true, false]).await;
    }

    #[tokio::test]
    async fn control_decides_that_a_peer_has_expired() {
        let mut us = Us::start().await;
        let now = Timestamp::now();
        let hour = SignedDuration::from_hours(1);

        // We notice first that the second one has expired.
        let peers = vec![us.node(1, None), us.node(2, Some(now - hour))];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        us.expect([true, false, false]).await;

        // Control says so as well, although with a later time.
        let mut peers = [us.node(1, None), us.node(2, Some(now + hour))];
        for peer in &mut peers {
            peer.expired = true;
        }
        us.update(None, Some(PeerUpdate::Full(peers.into()))).await;
        us.expect([false, false, false]).await;
    }

    #[tokio::test]
    async fn early_questions_get_no_expired_user() {
        let us = Us::start().await;
        let hour = SignedDuration::from_hours(1);

        // Asked before we know any peer.
        let [valid, expired] = [1, 2].map(|id| {
            let tracker = us.tracker.clone();
            let ip = address(id);
            tokio::spawn(async move { tracker.ask(UserByTailnetIp { ip }).await.unwrap() })
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let peers = vec![us.node(1, None), us.node(2, Some(Timestamp::now() - hour))];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        assert!(valid.await.unwrap().is_some());
        assert!(expired.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn users_by_id() {
        let mut us = Us::start().await;
        us.update(None, Some(PeerUpdate::Full(vec![us.node(1, None)])))
            .await;
        us.expect([true, false, false]).await;
        let found = us.tracker.ask(UserById { id: 1 }).await.unwrap();
        assert_eq!(found, Some(user(1)));
        assert_eq!(us.tracker.ask(UserById { id: 7 }).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_peer_expires_without_an_update() {
        let mut us = Us::start().await;
        let soon = Timestamp::now() + SignedDuration::from_millis(500);

        let peers = vec![us.node(1, None), us.node(2, Some(soon))];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        us.expect([true, true, false]).await;
        us.expect([true, false, false]).await;
        assert!(Timestamp::now() >= soon);
    }

    /// The count of changes goes up when the peers change, and only then (brianmacy/tailscale-rs#31).
    #[tokio::test]
    async fn changes_to_the_peers_are_counted() {
        let us = Us::start().await;
        let changes = us.tracker.ask(PeerChanges).await.unwrap();
        // Once the tracker has handled what was sent before, how many changes it counted.
        let count = async || {
            us.tracker.ask(AllPeers).await.unwrap();
            *changes.borrow()
        };
        assert_eq!(*changes.borrow(), 0);

        let peers = vec![us.node(1, None), us.node(2, None)];
        us.update(None, Some(PeerUpdate::Full(peers.clone()))).await;
        assert_eq!(count().await, 1);
        // The same peers again: no change.
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        assert_eq!(count().await, 1);

        let moved = PeerUpdate::Delta {
            patch: vec![NodeUpdate {
                id: 2,
                derp_region: Some(ts_derp::RegionId(2.try_into().unwrap())),
                ..Default::default()
            }],
            upsert: vec![],
            remove: vec![],
        };
        us.update(None, Some(moved)).await;
        assert_eq!(count().await, 2);

        let removed = PeerUpdate::Delta {
            patch: vec![],
            upsert: vec![],
            remove: vec![1],
        };
        us.update(None, Some(removed)).await;
        assert_eq!(count().await, 3);

        // One that expires later, by itself.
        let soon = Timestamp::now() + SignedDuration::from_millis(300);
        let peers = vec![us.node(2, None), us.node(3, Some(soon))];
        us.update(None, Some(PeerUpdate::Full(peers))).await;
        assert_eq!(count().await, 4);
        let mut changes = changes.clone();
        tokio::time::timeout(Duration::from_secs(5), changes.wait_for(|&n| n == 5))
            .await
            .expect("the expiry is counted")
            .unwrap();
    }

    fn user(id: UserId) -> UserProfile {
        UserProfile {
            id,
            login_name: format!("user{id}@example.com"),
            display_name: None,
        }
    }

    /// The expiry timer never waits so long that a sleep could make it hours late.
    #[test]
    fn the_expiry_check_waits_a_minute_at_most() {
        assert_eq!(expiry_wait(Duration::from_secs(5)), Duration::from_secs(5));
        let months = Duration::from_secs(180 * 24 * 3600);
        assert_eq!(expiry_wait(months), MAX_EXPIRY_WAIT);
    }

    #[test]
    fn acting_user_is_none_for_tagged_and_unknown() {
        let users = HashMap::from([(1, user(1)), (2, user(2))]);
        let server = ["tag:server".to_string()];

        assert_eq!(acting_user(2, &[], &users), Some(&user(2)));
        assert_eq!(acting_user(2, &server, &users), None);
        assert_eq!(acting_user(3, &[], &users), None);
    }

    /// A peer that comes back in a delta after a full netmap without it still has its user,
    /// although control doesn't send the profile again.
    #[tokio::test]
    async fn a_returning_peer_keeps_its_user() {
        let us = Us::start().await;
        let publish = |peers, user_profiles| {
            us.env.publish(Arc::new(StateUpdate {
                derp: None,
                dns_config: None,
                ssh_policy: None,
                tailnet_lock: None,
                tailnet_lock_head: None,
                node: None,
                peer_update: Some(peers),
                ping: None,
                packetfilter: None,
                cap_grants: None,
                control_messages: None,
                pop_browser_url: None,
                dial_plan: None,
                control_time: None,
                user_profiles,
                exit_node_filtered_set: None,
            }))
        };
        publish(PeerUpdate::Full(vec![us.node(1, None)]), vec![user(1)])
            .await
            .unwrap();
        publish(PeerUpdate::Full(vec![]), vec![]).await.unwrap();
        let delta = PeerUpdate::Delta {
            patch: vec![],
            upsert: vec![us.node(1, None)],
            remove: vec![],
        };
        publish(delta, vec![]).await.unwrap();

        let ip = address(1);
        let found = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(user) = us.tracker.ask(UserByTailnetIp { ip }).await.unwrap() {
                    return user;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the returning peer has no user");
        assert_eq!(found, user(1));
    }

    /// With allowed users, only their devices are heard, and only until the key expires. A user without a login name is
    /// none of them, even if the list has an empty name.
    #[tokio::test]
    async fn the_devices_of_allowed_users_are_heard_until_they_expire() {
        #[derive(kameo::Actor)]
        struct Heard(tokio::sync::mpsc::UnboundedSender<usize>);
        impl Message<HeardPeers> for Heard {
            type Reply = ();
            async fn handle(&mut self, heard: HeardPeers, _: &mut Context<Self, Self::Reply>) {
                self.0.send(heard.0.len()).unwrap();
            }
        }

        let mut env = Env::new(NodeState::generate());
        env.allowed_users = Some(["USER1@example.com".into(), "".into()].into());
        let (tx, mut heard) = tokio::sync::mpsc::unbounded_channel();
        env.subscribe::<HeardPeers>(&Heard::spawn(Heard(tx)))
            .await
            .unwrap();
        let tracker = PeerTracker::spawn(env);
        tracker.wait_for_startup().await;

        let expiry = Timestamp::now() + SignedDuration::from_secs(2);
        let peers = [(1, 1, Some(expiry)), (2, 1, None), (3, 2, None)].map(|(id, user, expiry)| {
            let mut node = test_util::node(id);
            node.user_id = user;
            node.node_key = NodeKeyPair::random().public;
            node.node_key_expiry = expiry;
            node
        });
        let mut nameless = user(2);
        nameless.login_name.clear();
        let update = StateUpdate {
            derp: None,
            dns_config: None,
            ssh_policy: None,
            tailnet_lock: None,
            tailnet_lock_head: None,
            node: None,
            peer_update: Some(PeerUpdate::Full(peers.into())),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            control_messages: None,
            pop_browser_url: None,
            dial_plan: None,
            control_time: Some(Timestamp::now()),
            user_profiles: vec![user(1), nameless],
            exit_node_filtered_set: None,
        };
        tracker.ask(Arc::new(update)).await.unwrap();
        for expected in [2, 1] {
            let next = tokio::time::timeout(Duration::from_secs(10), heard.recv());
            assert_eq!(next.await.expect("a change"), Some(expected));
        }
    }

    /// Control may move a key or a name to another node.
    #[tokio::test]
    async fn keys_and_names_can_move_between_peers() {
        let env = Env::new(NodeState::generate());
        let dataplane = DataplaneActor::spawn(env.clone());
        dataplane.wait_for_startup().await;
        let tracker = PeerTracker::spawn(env.clone());
        tracker.wait_for_startup().await;

        let keys = [1, 2, 3].map(|_| NodeKeyPair::random().public);
        let node = |id: u8, name: &str, key: usize| {
            let mut node = test_util::node(id);
            node.hostname = name.into();
            node.tailnet = Some("example.ts.net".into());
            node.node_key = keys[key];
            node
        };
        let delta = |upsert, remove| PeerUpdate::Delta {
            patch: vec![],
            upsert,
            remove,
        };

        let updates = [
            // Two peers, then one of them is added again as a new node.
            PeerUpdate::Full(vec![node(1, "a", 0), node(2, "b", 1)]),
            delta(vec![node(3, "a", 0)], vec![1]),
            // They swap keys and names.
            delta(vec![node(2, "a", 0), node(3, "b", 1)], vec![]),
            // The old node is only removed after the new one has appeared.
            delta(vec![node(4, "a", 0)], vec![]),
            delta(vec![node(5, "c", 2)], vec![2]),
        ];
        for (i, update) in updates.into_iter().enumerate() {
            env.publish(Arc::new(StateUpdate {
                derp: None,
                dns_config: None,
                ssh_policy: None,
                tailnet_lock: None,
                tailnet_lock_head: None,
                node: None,
                peer_update: Some(update),
                ping: None,
                packetfilter: None,
                cap_grants: None,
                control_messages: None,
                pop_browser_url: None,
                dial_plan: None,
                control_time: None,
                user_profiles: vec![],
                exit_node_filtered_set: None,
            }))
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;

            for (key, expected) in keys.into_iter().zip([true, true, i == 4]) {
                let has = dataplane.ask(HasWireguardPeer { key }).await;
                assert_eq!(has.ok(), Some(expected), "after update {i}");
            }
        }

        let name = "a.example.ts.net".into();
        let peer = tracker.ask(PeerByName { name }).await.unwrap().unwrap();
        assert_eq!((peer.id, peer.node_key), (4, keys[0]));
    }
}
