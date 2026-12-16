use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use futures_util::{Stream, StreamExt};
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message, StreamMessage},
};
use ts_dataplane::async_tokio::{
    ActivePeers, DiscoBatch, FromOverlay, FromUnderlay, Rx, Space, StunBatch, ToOverlay,
    ToUnderlay, Tx,
};
use ts_disco_protocol::{Packet, Plaintext};
use ts_keys::DiscoPublicKey;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, UnderlayTransportId};

use crate::{
    Error, Task,
    env::Env,
    outbox::{BusMessage, Waiting},
    packetfilter::PacketFilterState,
    peer_tracker::PeerState,
    route_updater::{PeerRouteUpdate, SelfRouteUpdate},
    src_filter::SourceFilterState,
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("dataplane");

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    env: Env,
}

#[kameo::messages]
impl DataplaneActor {
    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        self.dataplane.new_overlay_transport().await
    }

    #[message]
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Tx<FromUnderlay>) {
        self.dataplane.new_underlay_transport().await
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
}

impl BusMessage for IncomingStunMsg {
    const WAITING: Waiting = Waiting::Drop;
}

impl BusMessage for ActivePeers {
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

        slf.attach_stream(stream(disco).map(DiscoInternal).boxed(), (), ());

        slf.attach_stream(stream(stun).map(StunInternal).boxed(), (), ());

        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(active_peers),
            (),
            (),
        );

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;

        let task_dataplane = dataplane.clone();

        Task::spawn_link(&slf, async move {
            task_dataplane.run().await;
        })
        .await;

        tracing::trace!("dataplane running");
        env.register(None, &slf).await?;

        Ok(Self { dataplane, env })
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

                if let Err(e) = pkt.decrypt_in_place(&self.env.keys.disco_keys.private) {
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
                self.env.publish_noretain(pkt).await.unwrap();
            }
        }
    }
}

impl Message<StreamMessage<StunInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<StunInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let ((transport_id, ep, pkts), _space) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for pkt in pkts {
            self.env
                .publish_noretain(IncomingStunMsg {
                    transport: transport_id,
                    pkt: pkt.freeze(),
                    sender: ep.clone(),
                })
                .await
                .unwrap();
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

        self.env.publish(peers).await.unwrap();
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        let dp = &mut *self.dataplane.inner().await;
        dp.or_out.swap(msg.inner.overlay_out_routes.clone());

        dp.ur_out.table = msg.inner.underlay_routes.clone();
        dp.ur_out.handshake_retries = msg.inner.handshake_retry_routes.clone();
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
            dp.packet_filter = msg.0;
        }

        tracing::trace!("applied new packet filter");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.src_filter_in = msg.0;
        }

        tracing::trace!("applied new source filter");
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let mut dp = self.dataplane.inner().await;
            let wg = &mut dp.wireguard;
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

            // First, because a new peer may have the key of a deleted one.
            for delete in &msg.deletions {
                wg.remove_peer(ts_tunnel::PeerId(delete.0));
            }

            for &upsert in &msg.upserts {
                peers.with(&upsert, |node| {
                    if node.expired {
                        wg.remove_peer(ts_tunnel::PeerId(upsert.0));
                        return;
                    }

                    let hybrid = node.uses_hybrid_handshakes();
                    if ts_tunnel::POST_QUANTUM_ONLY && !hybrid {
                        tracing::warn!(
                            peer = %node.hostname,
                            "can't connect to this peer, it has no post-quantum handshakes"
                        );
                    }
                    let mut config = ts_tunnel::PeerConfig::new(
                        ts_tunnel::PeerId(upsert.0),
                        node.node_key,
                        [0u8; 32],
                    );
                    config.hybrid = hybrid;
                    wg.upsert_peer(config);
                });
            }
        }

        tracing::trace!("applied new peer state");
    }
}

/// Asks whether WireGuard has a peer with this key.
#[cfg(test)]
pub struct HasWireguardPeer {
    pub key: ts_keys::NodePublicKey,
}

#[cfg(test)]
impl Message<HasWireguardPeer> for DataplaneActor {
    type Reply = bool;

    async fn handle(&mut self, msg: HasWireguardPeer, _: &mut Context<Self, Self::Reply>) -> bool {
        let dp = self.dataplane.inner().await;
        dp.wireguard.peer_id(msg.key).is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tracing_subscriber::fmt::MakeWriter;
    use ts_disco_protocol::{Header, Ping};
    use ts_keys::{DiscoKeyPair, NodeState};

    use super::*;
    use crate::disco::Disco;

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
        let (id, _, tx) = dataplane.ask(NewUnderlayTransport).await.unwrap();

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

    fn peer_with_disco_key(id: u8, expired: bool) -> (ts_control::Node, DiscoPublicKey) {
        let disco = DiscoKeyPair::random().public;
        let mut node = crate::test_util::node(id);
        node.disco_key = Some(disco);
        node.expired = expired;
        (node, disco)
    }

    #[tokio::test]
    async fn disco_is_not_accepted_from_expired_peers() {
        let env = Env::new(NodeState::generate());
        let (dataplane, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let actor = DataplaneActor {
            dataplane: Arc::new(dataplane),
            env: env.clone(),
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
}
