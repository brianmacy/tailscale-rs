use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{Stream, StreamExt};
use kameo::{
    actor::{ActorRef, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use ts_dataplane::async_tokio::{
    ActivePeers, Arrivals, Backpressure, DiscoBatch, FromOverlay, Rx, Space, StunBatch, ToOverlay,
    ToUnderlay, Tx, WaitingForAWay,
};
use ts_disco_protocol::{MessageType, Packet, Ping, Plaintext, Pong};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::{PendingHandshake, Source};

use crate::{
    Error, Task,
    disco::SendDisco,
    env::Env,
    error::Sent as _,
    outbox::{BusMessage, Waiting},
    packetfilter::PacketFilterState,
    path_discoverer::PeerPath,
    peer_tracker::{HeardPeers, PeerState},
    route_updater::{PeerRouteUpdate, SelfRouteUpdate},
    src_filter::SourceFilterState,
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("dataplane");

/// How the tunnel to a peer is doing, as `Device::peer_health` in the `tailscale` crate tells it.
///
/// Nothing back from a peer for up to 10 s says nothing about it: see [`unanswered_since`](Self::unanswered_since).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerHealth {
    /// When the last packets from the peer came that could be decrypted: data or keepalives.
    pub last_received: Option<Instant>,
    /// When data was last sent to the peer, encrypted for a session. Keepalives and handshakes don't count, nor does data
    /// that still waits for a session.
    pub last_sent: Option<Instant>,
    /// Since when data has gone to the peer with nothing coming back: neither data, nor a keepalive, nor a handshake
    /// message.
    ///
    /// Up to 10 s of it are normal while all goes one way, and more by what the way takes: a peer that has nothing to say
    /// answers data only with a keepalive after 10 s. With traffic both ways it comes and goes with each round trip. If
    /// nothing has come after 15 s, a new handshake starts.
    pub unanswered_since: Option<Instant>,
    /// The handshake that this node began and that the peer hasn't answered yet. One starts every 2 minutes or so while
    /// there is traffic, and is usually answered within a round trip; without an answer it is repeated about every 5 s.
    pub handshake_pending: Option<PendingHandshake>,
    /// When a handshake with the peer last completed, whoever began it.
    pub last_handshake: Option<Instant>,
    /// When a handshake was last given up, after 90 s without an answer, if none has completed since.
    pub handshake_failed: Option<Instant>,
    /// How the peer is reached, idle or not; `None` if there is no way to it.
    pub path: Option<PeerPath>,
    /// Whether `path` is a direct one that takes small packets only, so that what goes to the peer is kept to
    /// [`ts_dataplane::SMALL_PATH_INNER`] bytes in the tunnel (brianmacy/tailscale-rs#69). Shown as "direct (small
    /// packets)".
    pub small_packets: bool,
}

pub struct DataplaneActor {
    /// The packet path, which ends with this actor.
    run: crate::task::OwnedTask,
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    env: Env,
    /// The disco keys that WireGuard's peers had last.
    disco_keys: HashMap<PeerId, Option<DiscoPublicKey>>,
    /// What WireGuard was given for each peer: its key, and whether it uses hybrid handshakes.
    given: HashMap<PeerId, (NodePublicKey, bool)>,
    /// The port of this node's peer API, if it has one.
    peer_api_port: Option<u16>,
    /// This node's own tailnet addresses.
    self_addresses: Vec<core::net::IpAddr>,
    /// The addresses that have to show that a peer is there; at most [`MAX_CHALLENGES`].
    challenges: Vec<Challenge>,
    /// The peer relay servers with which the relay manager binds: their disco messages come through them.
    relay_servers: crate::relay_manager::RelayServerKeys,
}

#[kameo::messages]
impl DataplaneActor {
    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        self.dataplane.new_overlay_transport().await
    }

    /// An overlay transport with `queues` queues to receive from, see
    /// [`ts_dataplane::async_tokio::DataPlane::new_overlay_queues`].
    #[message]
    pub async fn new_overlay_queues(
        &self,
        queues: core::num::NonZeroUsize,
        backpressure: Backpressure,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Vec<Rx<ToOverlay>>) {
        self.dataplane
            .new_overlay_queues(queues, backpressure)
            .await
    }

    /// Forget an overlay transport, which ends its receiver.
    #[message]
    pub async fn remove_overlay_transport(&self, id: OverlayTransportId) {
        self.dataplane.remove_overlay_transport(id).await
    }

    #[message]
    pub async fn new_underlay_transport(
        &self,
        backpressure: Backpressure,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Arrivals) {
        self.dataplane.new_underlay_transport(backpressure).await
    }

    /// How the tunnel to each peer is doing that has a session or a handshake under way, or whose last handshake failed.
    #[message]
    pub async fn get_peer_health(&self) -> Vec<(NodePublicKey, PeerHealth)> {
        let known: Vec<_> = {
            let dp = self.dataplane.inner().await;
            dp.wireguard
                .peer_health(Instant::now())
                .map(|(id, key, health)| {
                    let id = PeerId(id.0);
                    let way = dp.ur_out.table.get(&id).map(|(_, ep)| ep.clone());
                    let small = dp.ur_out.small.contains_key(&id);
                    (id, key, health, way, small)
                })
                .collect()
        };
        let store = self.env.kv_store();
        let health = known
            .into_iter()
            .map(|(id, key, health, way, small_packets)| {
                let path = way.map(|endpoint| {
                    let region = store.Peers.with(KV_OWNER, &id, |node| node.derp_region);
                    PeerPath::new(store, Some(&endpoint), region.flatten())
                });
                let health = PeerHealth {
                    last_received: health.last_received,
                    last_sent: health.last_sent,
                    unanswered_since: health.unanswered_since,
                    handshake_pending: health.handshake_pending,
                    last_handshake: health.last_handshake,
                    handshake_failed: health.handshake_failed,
                    path,
                    small_packets,
                };
                (key, health)
            });
        health.collect()
    }

    /// What the dataplane notes of the large packets that go to the peer, for its path discoverer (#69).
    #[message]
    pub async fn get_size_watch(&self, peer: PeerId) -> Arc<ts_dataplane::HeldSizeWatch> {
        Arc::new(
            self.dataplane
                .inner()
                .await
                .size_watch(peer, Instant::now()),
        )
    }

    /// A number that changes when a peer's health does: read [`GetPeerHealth`] again then.
    #[message]
    pub async fn peer_health_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.dataplane.health_changes().await
    }

    /// Send a message directly to an underlay transport, bypassing the routing layer.
    #[message]
    pub async fn send_underlay(
        &self,
        underlay_id: UnderlayTransportId,
        endpoint: DynEndpoint,
        bufs: Vec<PacketMut>,
    ) -> bool {
        self.dataplane
            .send_underlay(underlay_id, endpoint, bufs)
            .await
    }
}

impl DataplaneActor {
    /// Whether the sender of a disco message is a peer: its disco key must belong to one whose key
    /// has not expired, and if the message came through DERP, to the one that DERP reports as the
    /// sender.
    fn is_from_peer(&self, sender: &DiscoPublicKey, ep: &DynEndpoint) -> bool {
        // A relay server's handshake, which comes through that server.
        if ep.as_udp_relay().is_some() && self.relay_servers.0.contains(sender) {
            return true;
        }
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        let derp_sender = ep.as_derp();

        peers
            .indexes()
            .disco_key
            .with(sender, |mut peers| {
                Iterator::any(&mut peers, |(_, node)| {
                    !node.expired && derp_sender.is_none_or(|key| node.node_key == key)
                })
            })
            .unwrap_or(false)
    }

    /// Finds out whether a peer that pings us is at the address it seems to ping from, and tells
    /// WireGuard if it is.
    ///
    /// The netmap doesn't have all addresses that peers send from, such as the link-local ones in
    /// the same LAN. The ping alone proves nothing: anyone who has seen it can send it again from
    /// elsewhere. So we ping back, and only the answer to that counts. A disco key that several peers
    /// claim tells none of them.
    async fn check_address(&mut self, pkt: &Packet<Plaintext>, ep: &DynEndpoint) {
        let Some(address) = ep.as_udp() else {
            return;
        };
        let now = Instant::now();
        self.challenges
            .retain(|challenge| now - challenge.sent < CHALLENGE_INTERVAL);
        let sender = pkt.sender_pubkey();

        if let Some(pong) = pkt.as_msg::<Pong>() {
            let answered = self.challenges.iter().any(|challenge| {
                challenge.tx_id == pong.tx_id
                    && challenge.address == address
                    && challenge.disco_key == *sender
            });
            if answered && let Some((key, _)) = self.only_peer(sender, address) {
                let mut dp = self.dataplane.inner().await;
                dp.wireguard.introduce(Source::Udp(address), key, now);
            }
            return;
        }

        let is_due = self.challenges.len() < MAX_CHALLENGES
            && self.challenges.iter().all(|c| c.address != address);
        if pkt.as_msg::<Ping>().is_none()
            || !is_due
            || self
                .only_peer(sender, address)
                .is_none_or(|(_, is_known)| is_known)
        {
            return;
        }
        let tx_id = rand::random();
        let keys = &self.env.keys;
        let buf = self
            .env
            .disco_packet::<Ping>(Ping::size_with_padding(0), sender, |ping| {
                ping.node_key = keys.node_keys.public;
                ping.tx_id = tx_id;
            });
        self.challenges.push(Challenge {
            address,
            disco_key: *sender,
            tx_id,
            sent: now,
        });
        let ping = SendDisco {
            ep: ep.clone(),
            ty: MessageType::Ping,
            buf,
            // It asks, but not at an address where a peer is known to be: whoever has seen a ping can
            // choose it. And one that has just sent to us is not blocked.
            asks: false,
            peer: Some(*sender),
        };
        self.env
            .send_disco(ping)
            .await
            .sent(&self.env, "publishing a ping to answer");
    }

    /// The node key of the only peer with a disco key, and whether the netmap has the address for it.
    fn only_peer(
        &self,
        disco_key: &DiscoPublicKey,
        address: SocketAddr,
    ) -> Option<(NodePublicKey, bool)> {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
        let peer = peers.indexes().disco_key.with(disco_key, |peers| {
            let mut peers = peers
                .filter(|(_, node)| !node.expired)
                .map(|(_, node)| (node.node_key, node.underlay_addresses.contains(&address)));
            peers.next().filter(|_| peers.next().is_none())
        });
        peer.flatten()
    }
}

/// How long we wait for the answer to a [`Challenge`], and until the address gets the next one.
const CHALLENGE_INTERVAL: Duration = Duration::from_secs(5);

/// The most addresses that are checked at a time.
const MAX_CHALLENGES: usize = 64;

/// A ping that only whoever is at the address can answer.
struct Challenge {
    address: SocketAddr,
    disco_key: DiscoPublicKey,
    tx_id: [u8; 12],
    sent: Instant,
}

pub type DiscoPacket = yoke::Yoke<&'static Packet<Plaintext>, ts_packet::Packet>;

#[derive(Clone)]
pub struct IncomingDiscoMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub packet: DiscoPacket,
}

impl BusMessage for IncomingDiscoMsg {
    const WAITING: Waiting = Waiting::Drop;

    fn peer(&self) -> Option<DiscoPublicKey> {
        Some(*self.packet.get().sender_pubkey())
    }
}

impl Debug for IncomingDiscoMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.packet.get().fmt(f)
    }
}

impl AsRef<Packet<Plaintext>> for IncomingDiscoMsg {
    fn as_ref(&self) -> &Packet<Plaintext> {
        self.packet.get()
    }
}

/// The batches that come out of a queue. They count there until they have been handled.
pub fn stream<T>(rx: Rx<T>) -> impl Stream<Item = (T, Space)> {
    futures_util::stream::unfold(rx, async |mut rx| Some((rx.recv_with_space().await?, rx)))
}

struct DiscoInternal((DiscoBatch, Space));

#[derive(Debug, Clone)]
#[expect(dead_code)]
pub struct IncomingStunMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub pkt: ts_packet::Packet,
    /// When it was read from the socket: the round trip ends then, not once it has been through the queues.
    pub received: std::time::Instant,
}

impl BusMessage for IncomingStunMsg {
    const WAITING: Waiting = Waiting::Drop;
}

impl BusMessage for ActivePeers {
    const WAITING: Waiting = Waiting::Merge;
}

impl BusMessage for WaitingForAWay {
    const WAITING: Waiting = Waiting::Merge;
}

struct StunInternal((StunBatch, Space));

impl kameo::Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (dataplane, disco, stun, active_peers) =
            ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());

        let dataplane = Arc::new(dataplane);
        if env.allowed_users.is_some() {
            // Nobody until the peer tracker says who.
            let nobody = Some(Default::default());
            dataplane.inner().await.set_heard_peers(nobody);
        }

        slf.attach_stream(stream(disco).map(DiscoInternal).boxed(), (), ());

        slf.attach_stream(stream(stun).map(StunInternal).boxed(), (), ());

        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(active_peers),
            (),
            (),
        );
        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(dataplane.waiting_for_a_way().await),
            (),
            (),
        );

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<HeardPeers>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<crate::PeerApiPort>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<crate::relay_manager::RelayServerKeys>(&slf)
            .await?;

        let task_dataplane = dataplane.clone();

        let run = Task::spawn_owned(&slf, async move {
            task_dataplane.run().await;
        })
        .await;

        tracing::trace!("dataplane running");
        env.register(None, &slf).await?;

        Ok(Self {
            run,
            dataplane,
            env,
            disco_keys: HashMap::new(),
            given: HashMap::new(),
            peer_api_port: None,
            self_addresses: Vec::new(),
            challenges: Vec::new(),
            relay_servers: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.run.end();
        // The node ends with this, but the runtime may have started an actor again that stopped for the same reason.
        // Without this, that one would wait for a dataplane to ask, and the runtime for it.
        if let Err(error) = self.env.ended::<Self>(None).await {
            tracing::debug!(%error, "the registry has already stopped");
        }
        Ok(())
    }
}

impl DataplaneActor {
    /// Let connections to the peer API in at each of this node's addresses.
    async fn set_peer_api(&self) {
        let peer_api = match self.peer_api_port {
            Some(port) => self
                .self_addresses
                .iter()
                .map(|&ip| core::net::SocketAddr::new(ip, port))
                .collect(),
            None => Vec::new(),
        };
        tracing::debug!(?peer_api, "peer api");
        self.dataplane.inner().await.peer_api = peer_api;
    }
}

impl Message<crate::PeerApiPort> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: crate::PeerApiPort, _ctx: &mut Context<Self, Self::Reply>) {
        if self.peer_api_port != msg.0 {
            self.peer_api_port = msg.0;
            self.set_peer_api().await;
        }
    }
}

impl Message<Arc<ts_control::StateUpdate>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };
        let self_addresses = node.tailnet_address.addrs().collect::<Vec<_>>();
        if self.self_addresses != self_addresses {
            self.dataplane
                .inner()
                .await
                .set_own_addresses(self_addresses.clone());
            self.self_addresses = self_addresses;
            self.set_peer_api().await;
        }
    }
}

impl Message<StreamMessage<DiscoInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<DiscoInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let ((transport_id, ep, bufs), _space) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for mut buf in bufs {
            let pkt = tracing::debug_span!(
                "disco_ingest",
                ?transport_id,
                ?ep,
                sender_disco = tracing::field::Empty
            )
            .in_scope::<_, Option<IncomingDiscoMsg>>(|| {
                let pkt = match Packet::from_encrypted_bytes_mut(buf.as_mut()) {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        tracing::debug!(error = %e, "parsing disco message");
                        return None;
                    }
                };

                tracing::Span::current()
                    .record("sender_disco", tracing::field::display(pkt.sender_pubkey()));

                if !self.is_from_peer(pkt.sender_pubkey(), &ep) {
                    tracing::debug!("ignoring disco message that isn't from a peer");
                    return None;
                }

                if let Err(e) = pkt.decrypt_with(&self.env.disco_shared(pkt.sender_pubkey())) {
                    tracing::debug!(error = %e, "decrypting disco message");
                    return None;
                };

                let pkt = yoke::Yoke::<&'static Packet<Plaintext>, _>::try_attach_to_cart(
                    buf.freeze(),
                    // SAFETY: we just parsed this from the same buffer, so type/version are set correctly.
                    |buf| unsafe { Packet::from_bytes_unchecked(buf) },
                )
                .unwrap();

                let pkt = IncomingDiscoMsg {
                    transport: transport_id,
                    sender: ep.clone(),
                    packet: pkt,
                };

                tracing::trace!(?pkt, "decrypted disco message");

                Some(pkt)
            });

            if let Some(pkt) = pkt {
                self.check_address(pkt.packet.get(), &ep).await;
                self.env
                    .disco_arrived(pkt)
                    .await
                    .sent(&self.env, "publishing a disco message");
            }
        }
    }
}

impl Message<crate::relay_manager::RelayServerKeys> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: crate::relay_manager::RelayServerKeys,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.relay_servers = msg;
    }
}

impl Message<StreamMessage<StunInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<StunInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let ((transport_id, ep, pkts, received), _space) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for pkt in pkts {
            let published = self
                .env
                .publish_noretain(IncomingStunMsg {
                    transport: transport_id,
                    pkt: pkt.freeze(),
                    sender: ep.clone(),
                    received,
                })
                .await;
            if !published.sent(&self.env, "publishing a STUN message") {
                return;
            }
        }
    }
}

impl Message<StreamMessage<ActivePeers, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<ActivePeers, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let peers = match msg {
            StreamMessage::Next(pkt) => pkt,
            StreamMessage::Finished(_) => {
                // TODO(npry): apply to all stream msg handlers
                tracing::warn!("active peers stream died, killing dataplane");
                ctx.stop();
                return;
            }
            StreamMessage::Started(_) => {
                return;
            }
        };

        tracing::debug!(active_peers = ?peers, "new active_peers");

        self.env
            .publish(peers)
            .await
            .sent(&self.env, "publishing the active peers");
    }
}

impl Message<StreamMessage<WaitingForAWay, (), ()>> for DataplaneActor {
    type Reply = ();

    /// Tells the path discovery which peers' traffic waits for a way to them.
    async fn handle(
        &mut self,
        msg: StreamMessage<WaitingForAWay, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let StreamMessage::Next(waiting) = msg else {
            return;
        };
        tracing::debug!(peers = ?waiting.0, "peers waiting for a way");
        if let Err(error) = self.env.publish(waiting).await {
            tracing::debug!(%error, "publishing the peers waiting for a way");
        }
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");
        self.apply_routes(&msg.inner).await;
    }
}

impl DataplaneActor {
    /// Puts the peers' routes in place. They are made before the dataplane's lock, which packets wait for, so
    /// that under it they are only swapped in; the overlay table is shared, not copied.
    async fn apply_routes(&self, routes: &crate::route_updater::PeerRoutesInner) {
        let overlay = routes.overlay_out_routes.clone();
        let underlay = routes.underlay_routes.clone();
        let retries = routes.handshake_retry_routes.clone();
        let addresses = routes
            .peer_addresses
            .iter()
            .map(|(address, id)| (*address, ts_tunnel::PeerId(id.0)))
            .collect();

        let dp = &mut *self.dataplane.inner().await;
        dp.or_out.set(overlay);
        dp.set_underlay_routes(underlay);
        dp.ur_out.handshake_retries = retries;
        dp.set_small_paths(routes.small.clone());
        dp.wireguard.set_peer_addresses(addresses);
    }
}

impl Message<SelfRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SelfRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.or_in.swap(msg.overlay_in_routes.as_ref().clone());
        }

        tracing::trace!("applied self route update");
    }
}

impl Message<PacketFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PacketFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.set_packet_filter(msg.0);
        }

        tracing::trace!("applied new packet filter");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.set_source_filter(msg.0);
        }

        tracing::trace!("applied new source filter");
    }
}

impl Message<HeardPeers> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: HeardPeers, _ctx: &mut Context<Self, Self::Reply>) {
        let heard = Some(Arc::unwrap_or_clone(msg.0));
        self.dataplane.inner().await.set_heard_peers(heard);
        tracing::trace!("applied who is heard");
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.apply_peers(&msg).await;
    }
}

impl DataplaneActor {
    /// Gives WireGuard what changed for the peers, and says whether anything did. What it needs is read from
    /// the store first, and the dataplane's lock, which packets wait for, is taken only if something did
    /// change: not when a peer only went online or offline, say.
    async fn apply_peers(&mut self, msg: &PeerState) -> bool {
        // First, because a new peer may have the key of a deleted one.
        let mut removed = vec![];
        let mut upserted = vec![];
        {
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
            for delete in &msg.deletions {
                self.disco_keys.remove(delete);
                if self.given.remove(delete).is_some() {
                    removed.push(*delete);
                }
            }
            for &upsert in &msg.upserts {
                peers.with(&upsert, |node| {
                    if node.expired {
                        self.disco_keys.remove(&upsert);
                        if self.given.remove(&upsert).is_some() {
                            removed.push(upsert);
                        }
                        return;
                    }

                    let hybrid = node.uses_hybrid_handshakes();
                    // Every start of a node has a new disco key, so the peer has lost its sessions. As in Go
                    // (`discoChanged`).
                    let before = self.disco_keys.insert(upsert, node.disco_key);
                    let restarted =
                        node.disco_key.is_some() && before.is_some_and(|key| key != node.disco_key);
                    let given = (node.node_key, hybrid);
                    if !restarted && self.given.get(&upsert) == Some(&given) {
                        return;
                    }
                    self.given.insert(upsert, given);
                    if ts_tunnel::POST_QUANTUM_ONLY && !hybrid {
                        tracing::warn!(
                            peer = %node.hostname,
                            "can't connect to this peer, it has no post-quantum handshakes and the `classical-fallback` feature is off"
                        );
                    }
                    if restarted {
                        tracing::debug!(peer = %node.hostname, "the disco key changed");
                    }
                    let mut config = ts_tunnel::PeerConfig::new(
                        ts_tunnel::PeerId(upsert.0),
                        node.node_key,
                        [0u8; 32],
                    );
                    config.hybrid = hybrid;
                    upserted.push((config, restarted));
                });
            }
        }
        if removed.is_empty() && upserted.is_empty() {
            tracing::trace!("no change for wireguard's peers");
            return false;
        }

        {
            let mut dp = self.dataplane.inner().await;
            let wg = &mut dp.wireguard;
            for id in removed {
                wg.remove_peer(ts_tunnel::PeerId(id.0));
            }
            for (config, restarted) in upserted {
                let id = config.id;
                wg.upsert_peer(config);
                if restarted {
                    wg.handshake_on_next_send(id);
                }
            }
        }

        tracing::trace!("applied new peer state");
        true
    }
}

/// Asks whether WireGuard has a peer with this key.
#[cfg(test)]
pub struct HasWireguardPeer {
    pub key: ts_keys::NodePublicKey,
}

/// Asks how many packets were dropped since this node started because a queue was full. The reply is a
/// [`ts_dataplane::async_tokio::DroppedPackets`], in a tuple of one.
#[derive(Debug, Clone, Copy)]
pub struct DroppedPackets;

impl Message<DroppedPackets> for DataplaneActor {
    type Reply = (ts_dataplane::async_tokio::DroppedPackets,);

    async fn handle(
        &mut self,
        _: DroppedPackets,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (self.dataplane.dropped().await,)
    }
}

#[cfg(test)]
impl Message<HasWireguardPeer> for DataplaneActor {
    type Reply = bool;

    async fn handle(&mut self, msg: HasWireguardPeer, _: &mut Context<Self, Self::Reply>) -> bool {
        let dp = self.dataplane.inner().await;
        dp.wireguard.peer_id(msg.key).is_some()
    }
}

/// Asks for the dataplane itself, as for a test that holds it up.
#[cfg(test)]
pub struct GetDataplane;

#[cfg(test)]
impl Message<GetDataplane> for DataplaneActor {
    type Reply = Arc<ts_dataplane::async_tokio::DataPlane>;

    async fn handle(&mut self, _: GetDataplane, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.dataplane.clone()
    }
}

/// Makes the dataplane fail: the actor itself, or the task that moves the packets.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Fail {
    Actor,
    Path,
}

#[cfg(test)]
impl Message<Fail> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, fail: Fail, _: &mut Context<Self, Self::Reply>) {
        match fail {
            Fail::Actor => panic!("a test's panic"),
            Fail::Path => self.run.end(),
        }
    }
}

/// Asks which addresses the dataplane takes for this node's own.
#[cfg(test)]
struct OwnAddresses;

#[cfg(test)]
impl Message<OwnAddresses> for DataplaneActor {
    type Reply = Vec<core::net::IpAddr>;

    async fn handle(&mut self, _: OwnAddresses, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.dataplane.inner().await.own_addresses()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use kameo::actor::Spawn;
    use tracing_subscriber::fmt::MakeWriter;
    use ts_capabilityversion::CapabilityVersion;
    use ts_disco_protocol::Header;
    use ts_keys::{DiscoKeyPair, Export, NodeKeyPair, NodeState};

    use super::*;
    use crate::disco::Disco;

    /// The dataplane learns this node's own addresses from the netmap, to tell what it sends from what it forwards.
    #[tokio::test]
    async fn the_dataplane_knows_our_own_addresses() {
        let env = Env::new(NodeState::generate());
        let actor = DataplaneActor::spawn(env);
        actor.wait_for_startup().await;
        let node = crate::test_util::node(1);
        let own = node
            .tailnet_address
            .addrs()
            .collect::<Vec<core::net::IpAddr>>();
        assert!(actor.ask(OwnAddresses).await.unwrap().is_empty());
        actor
            .ask(Arc::new(ts_control::StateUpdate {
                derp: None,
                node: Some(node),
                peer_update: None,
                user_profiles: vec![],
                ping: None,
                packetfilter: None,
                cap_grants: None,
                control_messages: None,
                pop_browser_url: None,
                dial_plan: None,
                control_time: None,
                exit_node_filtered_set: None,
                dns_config: None,
                ssh_policy: None,
                tailnet_lock: None,
                tailnet_lock_head: None,
            }))
            .await
            .unwrap();
        assert_eq!(actor.ask(OwnAddresses).await.unwrap(), own);
    }

    /// Anyone can send us such packets, as many as they like.
    #[tokio::test]
    async fn invalid_packets_are_not_logged_loudly() {
        static LOG: Mutex<Vec<u8>> = Mutex::new(vec![]);

        let logs = tracing_subscriber::fmt()
            .with_writer(|| LOG.make_writer())
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _logs = tracing::subscriber::set_default(logs);

        let env = Env::new(NodeState::generate());
        let dataplane = DataplaneActor::spawn(env.clone());
        let (id, _, tx) = dataplane
            .ask(NewUnderlayTransport {
                backpressure: Backpressure::Wait,
            })
            .await
            .unwrap();

        // Not for us, so that we can't decrypt it.
        let disco = Disco::mk_pkt::<Ping>(
            Ping::size_with_padding(0),
            &DiscoKeyPair::random(),
            &DiscoKeyPair::random().public,
            |_| (),
        );
        let wireguard = |ty, len| {
            let mut packet = vec![0; len];
            packet[0] = ty;
            packet
        };
        let packets = [
            disco.to_vec(),
            disco[..size_of::<Header>()].to_vec(),
            wireguard(1, 148),
            wireguard(1, 20),
            wireguard(2, 92),
            wireguard(4, 64),
            wireguard(9, 64),
        ];
        for packet in &packets {
            let ep = DynEndpoint::udp("192.0.2.1:1".parse().unwrap());
            tx.send((id, ep, vec![PacketMut::from(&packet[..])]))
                .await
                .unwrap();
        }
        // Everything runs in this thread, so that this lets it process the packets.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        assert_eq!(String::from_utf8_lossy(&LOG.lock().unwrap()), "");
    }

    /// The peers' routes are put in place as they were made: the same routes again publish nothing, which they
    /// would if they were copied on their way in.
    #[tokio::test]
    async fn the_routes_are_taken_as_they_were_made() {
        use ts_bart::RoutingTable;

        let env = Env::new(NodeState::generate());
        let (dataplane, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let dataplane = Arc::new(dataplane);
        let actor = DataplaneActor {
            run: crate::task::OwnedTask::none(),
            dataplane: dataplane.clone(),
            env: env.clone(),
            disco_keys: HashMap::new(),
            given: HashMap::new(),
            peer_api_port: None,
            self_addresses: Vec::new(),
            challenges: Vec::new(),
            relay_servers: Default::default(),
        };
        let mut overlay = ts_bart::Table::default();
        overlay.insert(
            "100.64.0.2/32".parse().unwrap(),
            ts_dataplane::overlay_router::outbound::RouteAction::Wireguard(ts_transport::PeerId(1)),
        );
        let routes = crate::route_updater::PeerRoutesInner {
            overlay_out_routes: Arc::new(overlay),
            underlay_routes: [(
                ts_transport::PeerId(1),
                (
                    ts_transport::UnderlayTransportId::from(1),
                    ts_transport::DynEndpoint::udp("192.0.2.2:41641".parse().unwrap()),
                ),
            )]
            .into(),
            ..Default::default()
        };
        drop(dataplane.inner().await);
        let published = dataplane.routes_published();
        actor.apply_routes(&routes).await;
        assert_eq!(dataplane.routes_published(), published + 1, "new routes");
        actor.apply_routes(&routes).await;
        assert_eq!(
            dataplane.routes_published(),
            published + 1,
            "the same again"
        );
    }

    fn peer_with_disco_key(id: u8, expired: bool) -> (ts_control::Node, DiscoPublicKey) {
        let disco = DiscoKeyPair::random().public;
        let mut node = crate::test_util::node(id);
        node.disco_key = Some(disco);
        node.expired = expired;
        (node, disco)
    }

    /// A peer that only goes online changes nothing for WireGuard: the dataplane's lock isn't taken, and the
    /// packet path's tables aren't made again. A new key, and a peer that is gone, do.
    #[tokio::test]
    async fn only_what_wireguard_needs_takes_the_lock() {
        let env = Env::new(NodeState::generate());
        let (dataplane, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let dataplane = Arc::new(dataplane);
        let mut actor = DataplaneActor {
            run: crate::task::OwnedTask::none(),
            dataplane: dataplane.clone(),
            env: env.clone(),
            disco_keys: HashMap::new(),
            given: HashMap::new(),
            peer_api_port: None,
            self_addresses: Vec::new(),
            challenges: Vec::new(),
            relay_servers: Default::default(),
        };
        let store = |node: &ts_control::Node| {
            let mut txn = env
                .kv_store()
                .begin_transaction(crate::peer_tracker::KV_OWNER);
            txn.Peers
                .indexes()
                .stable_id()
                .upsert(&node.stable_id, node, || ts_transport::PeerId(1));
            txn.commit().unwrap();
        };
        let (mut node, _) = peer_with_disco_key(1, false);
        store(&node);
        let changed = PeerState {
            upserts: [ts_transport::PeerId(1)].into(),
            ..Default::default()
        };
        assert!(actor.apply_peers(&changed).await, "a new peer");

        let made = dataplane.tables_made();
        node.status = ts_control::NodeStatus::Online;
        store(&node);
        assert!(!actor.apply_peers(&changed).await, "only online");
        assert_eq!(dataplane.tables_made(), made);

        node.node_key = NodeKeyPair::random().public;
        store(&node);
        assert!(actor.apply_peers(&changed).await, "a new key");
        assert!(dataplane.tables_made() > made);

        let gone = PeerState {
            deletions: [ts_transport::PeerId(1)].into(),
            ..Default::default()
        };
        assert!(actor.apply_peers(&gone).await, "gone");
        assert!(!actor.apply_peers(&gone).await, "gone already");
    }

    #[tokio::test]
    async fn disco_is_not_accepted_from_expired_peers() {
        let env = Env::new(NodeState::generate());
        let (dataplane, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let actor = DataplaneActor {
            run: crate::task::OwnedTask::none(),
            dataplane: Arc::new(dataplane),
            env: env.clone(),
            disco_keys: HashMap::new(),
            given: HashMap::new(),
            peer_api_port: None,
            self_addresses: Vec::new(),
            challenges: Vec::new(),
            relay_servers: Default::default(),
        };

        let (valid, valid_key) = peer_with_disco_key(1, false);
        let (expired, expired_key) = peer_with_disco_key(2, true);
        {
            let mut txn = env
                .kv_store()
                .begin_transaction(crate::peer_tracker::KV_OWNER);
            for (id, node) in [(1, &valid), (2, &expired)] {
                txn.Peers
                    .indexes()
                    .stable_id()
                    .upsert(&node.stable_id, node, || ts_transport::PeerId(id));
            }
            txn.commit().unwrap();
        }

        let ep = DynEndpoint::udp("192.0.2.1:1".parse().unwrap());
        assert!(actor.is_from_peer(&valid_key, &ep));
        assert!(!actor.is_from_peer(&expired_key, &ep));
        assert!(!actor.is_from_peer(&DiscoKeyPair::random().public, &ep));
    }

    /// A peer relay server is no peer, but the relay manager binds with it through it (#38).
    #[tokio::test]
    async fn disco_is_accepted_from_relay_servers_through_them() {
        let env = Env::new(NodeState::generate());
        let (dataplane, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let server = DiscoKeyPair::random().public;
        let actor = DataplaneActor {
            run: crate::task::OwnedTask::none(),
            dataplane: Arc::new(dataplane),
            env: env.clone(),
            disco_keys: HashMap::new(),
            given: HashMap::new(),
            peer_api_port: None,
            self_addresses: Vec::new(),
            challenges: Vec::new(),
            relay_servers: crate::relay_manager::RelayServerKeys(Arc::new(
                [server].into_iter().collect(),
            )),
        };

        let at = "192.0.2.1:7777".parse().unwrap();
        assert!(actor.is_from_peer(&server, &DynEndpoint::udp_relay(at, 9)));
        // Not straight from its address, nor someone else through it.
        assert!(!actor.is_from_peer(&server, &DynEndpoint::udp(at)));
        let stranger = DiscoKeyPair::random().public;
        assert!(!actor.is_from_peer(&stranger, &DynEndpoint::udp_relay(at, 9)));
    }

    /// Passes on what is sent to peers' disco.
    struct Pinged(tokio::sync::mpsc::UnboundedSender<SendDisco>);

    impl kameo::Actor for Pinged {
        type Args = Self;
        type Error = Error;

        async fn on_start(args: Self, _: ActorRef<Self>) -> Result<Self, Error> {
            Ok(args)
        }
    }

    impl Message<SendDisco> for Pinged {
        type Reply = ();

        async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
            self.0.send(msg).unwrap();
        }
    }

    /// What the dataplane sends after data for an unknown session has come from `address` for long enough.
    /// Before that, a peer pings from there with each of `pings`, and the peers have `disco_keys`. If it
    /// `answers`, it is really there, and the pings are not only repeated by someone else.
    async fn answers_after_restart(
        address: &str,
        pings: &[&DiscoKeyPair],
        disco_keys: &[DiscoPublicKey],
        answers: bool,
    ) -> Vec<DynEndpoint> {
        let env = Env::new(NodeState::generate());
        let dataplane = DataplaneActor::spawn(env.clone());
        let (id, mut sent, tx) = dataplane
            .ask(NewUnderlayTransport {
                backpressure: Backpressure::Wait,
            })
            .await
            .unwrap();

        let mut change = PeerState::default();
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        for (id, disco_key) in (1..).zip(disco_keys) {
            let mut node = crate::test_util::node(id);
            node.node_key = NodeKeyPair::random().public;
            node.disco_key = Some(*disco_key);
            node.capability_version = CapabilityVersion::V152;
            txn.Peers.insert(PeerId(id.into()), node);
            change.upserts.insert(PeerId(id.into()));
        }
        txn.commit().unwrap();
        dataplane.ask(Arc::new(change)).await.unwrap();

        let from = DynEndpoint::udp(address.parse().unwrap());
        let (pinged_tx, mut pinged) = tokio::sync::mpsc::unbounded_channel();
        let recorder = Pinged::spawn(Pinged(pinged_tx));
        crate::test_util::disco_goes_to(&env, &recorder)
            .await
            .unwrap();
        for keys in pings {
            let ping = Disco::mk_pkt::<Ping>(
                Ping::size_with_padding(0),
                keys,
                &env.keys.disco_keys.public,
                |_| (),
            );
            tx.send((id, from.clone(), vec![PacketMut::from(&ping[..])]))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        while answers && let Ok(SendDisco { buf, .. }) = pinged.try_recv() {
            let mut buf = PacketMut::from(&buf[..]);
            let packet = Packet::from_encrypted_bytes_mut(buf.as_mut()).unwrap();
            let ping = packet.decrypt_in_place(&pings[0].private).unwrap();
            let Some(tx_id) = ping.as_msg::<Ping>().map(|ping| ping.tx_id) else {
                continue;
            };
            let us = &env.keys.disco_keys.public;
            let pong = Disco::mk_pkt::<Pong>(Pong::size(), pings[0], us, |pong| pong.tx_id = tx_id);
            tx.send((id, from.clone(), vec![PacketMut::from(&pong[..])]))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut data = vec![4, 0, 0, 0, 7, 0, 0, 0];
        data.resize(64, 0);
        for _ in 0..2 {
            tx.send((id, from.clone(), vec![PacketMut::from(&data[..])]))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        let mut to = vec![];
        while let Ok(Some((endpoint, _))) =
            tokio::time::timeout(Duration::from_millis(100), sent.recv()).await
        {
            to.push(endpoint);
        }
        to
    }

    /// The ping that checks an address goes to wherever a message came from, which anyone can choose
    /// who has seen one. The direct transport must not take silence there for a blocked peer.
    #[tokio::test]
    async fn the_ping_that_checks_an_address_does_not_count_as_one_to_a_peer() {
        let env = Env::new(NodeState::generate());
        let dataplane = DataplaneActor::spawn(env.clone());
        let (id, _sent, tx) = dataplane
            .ask(NewUnderlayTransport {
                backpressure: Backpressure::Wait,
            })
            .await
            .unwrap();

        let peer = DiscoKeyPair::random();
        let mut node = crate::test_util::node(1);
        node.disco_key = Some(peer.public);
        node.capability_version = CapabilityVersion::V152;
        let mut txn = env
            .kv_store()
            .begin_transaction(crate::peer_tracker::KV_OWNER);
        txn.Peers.insert(PeerId(1), node);
        txn.commit().unwrap();
        let mut change = PeerState::default();
        change.upserts.insert(PeerId(1));
        dataplane.ask(Arc::new(change)).await.unwrap();

        let (pinged_tx, mut pinged) = tokio::sync::mpsc::unbounded_channel();
        let recorder = Pinged::spawn(Pinged(pinged_tx));
        crate::test_util::disco_goes_to(&env, &recorder)
            .await
            .unwrap();
        let from = DynEndpoint::udp("[fe80::1%2]:41641".parse().unwrap());
        let us = &env.keys.disco_keys.public;
        let ping = Disco::mk_pkt::<Ping>(Ping::size_with_padding(0), &peer, us, |_| ());
        tx.send((id, from.clone(), vec![PacketMut::from(&ping[..])]))
            .await
            .unwrap();

        let check = tokio::time::timeout(Duration::from_secs(1), pinged.recv());
        let check = check.await.unwrap().unwrap();
        assert_eq!(check.ep, from);
        assert!(!check.asks);
    }

    /// A peer in the same LAN may send from an address that the netmap doesn't have, such as its
    /// link-local one. Its disco messages tell that it is there.
    #[tokio::test]
    async fn after_a_restart_peers_are_known_by_their_disco_messages() {
        let [peer, other] = [DiscoKeyPair::random(), DiscoKeyPair::random()];
        let address = "[fe80::1%2]:41641";
        let keys = [peer.public, other.public];

        let to = answers_after_restart(address, &[&peer], &keys, true).await;
        assert_eq!(to, [DynEndpoint::udp(address.parse().unwrap())]);

        // Someone else has repeated the peer's ping, and can't answer ours.
        let to = answers_after_restart(address, &[&peer], &keys, false).await;
        assert_eq!(to, []);

        // Nobody has told whose address it is, or only a stranger.
        assert_eq!(answers_after_restart(address, &[], &keys, true).await, []);
        let stranger = DiscoKeyPair::random();
        assert_eq!(
            answers_after_restart(address, &[&stranger], &keys, true).await,
            []
        );
        // A disco key that two peers claim tells neither.
        let shared = [peer.public, peer.public];
        assert_eq!(
            answers_after_restart(address, &[&peer], &shared, true).await,
            []
        );
    }

    /// The beginning of a classical handshake, from the node with the private key `[2; 32]` to the one with `[1; 32]`.
    /// Recorded, because not every build can make one, and timed in 2100, so that the clock floor of
    /// `ts_tunnel` never refuses it as a replay.
    #[rustfmt::skip]
    const CLASSICAL: [u8; 148] = [
        0x01, 0x00, 0x00, 0x00, 0xd0, 0x33, 0xb1, 0x05, 0x8f, 0xf1, 0xc1, 0x0a, 0x6b, 0x32, 0x40, 0x3f,
        0x52, 0x30, 0x23, 0x0a, 0x27, 0x31, 0x65, 0x5e, 0xbd, 0xd4, 0x06, 0x30, 0xe8, 0xa0, 0x31, 0x74,
        0x09, 0xc8, 0xb6, 0x3d, 0x22, 0x28, 0xc4, 0x5f, 0xeb, 0x1c, 0x7a, 0xf7, 0x34, 0x2f, 0x38, 0x1e,
        0xcd, 0x65, 0xbc, 0x4c, 0x5c, 0x35, 0x65, 0x29, 0xf7, 0x9e, 0x50, 0x89, 0x7b, 0x73, 0x97, 0xec,
        0xdd, 0x31, 0xe2, 0xcd, 0xd7, 0x16, 0xc4, 0xca, 0x03, 0x20, 0x35, 0xa8, 0xd8, 0x1e, 0x0c, 0xa6,
        0x11, 0xa9, 0x77, 0xce, 0x20, 0xf8, 0x01, 0x2d, 0x59, 0x32, 0x81, 0xa1, 0xc8, 0x07, 0xc6, 0x94,
        0xe5, 0xdb, 0x5a, 0x24, 0x90, 0xc3, 0x49, 0x68, 0xe7, 0x4e, 0xd9, 0x22, 0xf0, 0xf1, 0xb8, 0xac,
        0xf0, 0x12, 0xa6, 0x20, 0x6a, 0x1a, 0xa7, 0xf4, 0xc6, 0xc1, 0x25, 0x07, 0xc3, 0x53, 0x59, 0x95,
        0xc9, 0xc4, 0xc3, 0xa9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    /// The classical handshake needs the `classical-fallback` feature, and then it is only for peers that can't do
    /// better.
    #[tokio::test]
    async fn only_old_peers_fall_back_to_the_classical_handshake() {
        let key = |byte| Export::<NodeKeyPair>::from_bytes([byte; 32]).import();
        let cases = [
            (
                CapabilityVersion::V151,
                cfg!(feature = "classical-fallback"),
            ),
            (CapabilityVersion::V152, false),
        ];
        for (version, expected) in cases {
            let keys = NodeState {
                node_keys: key(1),
                ..NodeState::generate()
            };
            let env = Env::new(keys);
            let dataplane = DataplaneActor::spawn(env.clone());
            let mut node = crate::test_util::node(1);
            node.node_key = key(2).public;
            node.capability_version = version;
            let mut txn = env
                .kv_store()
                .begin_transaction(crate::peer_tracker::KV_OWNER);
            txn.Peers.insert(ts_transport::PeerId(1), node);
            txn.commit().unwrap();
            let change = PeerState {
                upserts: [ts_transport::PeerId(1)].into(),
                ..Default::default()
            };
            dataplane.ask(Arc::new(change)).await.unwrap();

            let packet = PacketMut::from(&CLASSICAL[..]);
            let answered = dataplane.ask(Answers(packet)).await.unwrap();
            assert_eq!(answered, expected, "{version:?}");
        }
    }

    /// Asks whether WireGuard answers a packet.
    struct Answers(PacketMut);

    impl Message<Answers> for DataplaneActor {
        type Reply = bool;

        async fn handle(&mut self, msg: Answers, _: &mut Context<Self, Self::Reply>) -> bool {
            let mut dp = self.dataplane.inner().await;
            let result = dp.wireguard.recv(
                std::time::Instant::now(),
                ts_tunnel::Source::Other,
                vec![msg.0],
            );
            !result.to_peers.is_empty()
        }
    }
}
