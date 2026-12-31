use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use itertools::Itertools;
use kameo::{
    actor::{ActorRef, WeakActorRef},
    mailbox::{MailboxReceiver, Signal},
};
use tokio::time::Instant;
use ts_disco_protocol::{CallMeMaybe, MessageType, Ping, Pong, SharedKey};
#[cfg(test)]
use ts_keys::DiscoKeyPair;
use ts_keys::DiscoPublicKey;
use ts_transport::DynEndpoint;
use ts_util::fmt::IterFmt;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{
    dataplane::IncomingDiscoMsg,
    env::Env,
    error::Sent as _,
    home_region::home_region,
    kv,
    outbox::{BusMessage, Waiting},
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("disco");

/// What we report as the address of peers that reached us through DERP. As in Go, it is not a real one
/// (`DerpMagicIPAddr`), and the port is the region, which is our own.
fn derp_address(store: &kv::KvStore) -> SocketAddr {
    let region = home_region(store, KV_OWNER);
    let port = region.and_then(|region| u16::try_from(region.0.get()).ok());
    (Ipv4Addr::new(127, 3, 3, 40), port.unwrap_or_default()).into()
}

pub struct Disco {
    env: Env,
    /// Keeps this actor running: it gets its messages from a line, and an actor that nobody has a reference to stops.
    _me: ActorRef<Self>,
    /// When we last acted on a [`CallMeMaybe`] of each peer, if within [`CALL_EVERY`].
    called: HashMap<DiscoPublicKey, Instant>,
    /// The newest one of each peer that came sooner than that, and when it has its turn.
    waiting: HashMap<DiscoPublicKey, (Instant, IncomingDiscoMsg)>,
}

impl kameo::Actor for Disco {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            _me: slf,
            called: Default::default(),
            waiting: Default::default(),
        })
    }

    /// Answers what waits in its line, between its other messages, and the call-me-maybes whose turn has come.
    async fn next(
        &mut self,
        _: WeakActorRef<Self>,
        mailbox: &mut MailboxReceiver<Self>,
    ) -> Result<Option<Signal<Self>>, Self::Error> {
        loop {
            let due = self.waiting.values().map(|(due, _)| *due).min();
            tokio::select! {
                signal = mailbox.recv() => return Ok(signal),
                msg = self.env.disco_lines.to_disco.next() => self.answer(msg).await,
                () = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                    self.answer_waiting().await;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct SendDisco {
    pub buf: Bytes,
    pub ep: DynEndpoint,
    /// What it is. A pong over UDP also says that the peer pinged us from there, as its disco key sealed the ping: from
    /// then on the address counts as the peer's, as one that [answered][crate::direct::Answered] does.
    pub ty: MessageType,
    /// Whether an answer is due from an address where a peer is known to be, as to a ping. The direct
    /// transport takes silence after such a message for a sign that the system blocks the address.
    pub asks: bool,
    /// The disco key of the peer it is for.
    pub peer: Option<DiscoPublicKey>,
}

impl BusMessage for SendDisco {
    const WAITING: Waiting = Waiting::Drop;

    fn peer(&self) -> Option<DiscoPublicKey> {
        self.peer
    }
}

impl Disco {
    /// Answers the call-me-maybes whose turn has come.
    async fn answer_waiting(&mut self) {
        let now = Instant::now();
        let due = self.waiting.extract_if(|_, (due, _)| *due <= now);
        for (_, (_, msg)) in due.collect::<Vec<_>>() {
            self.answer(msg).await;
        }
    }

    #[tracing::instrument(skip_all, fields(ty = ?msg.packet.get().ty(), sender = ?msg.sender))]
    async fn answer(&mut self, msg: IncomingDiscoMsg) {
        let pkt = msg.packet.get();

        match pkt.ty() {
            Some(MessageType::CallMeMaybe) => {
                if !msg.sender.is_disco_coordinator() {
                    tracing::debug!("call me maybe received but from non-derp endpoint");
                    return;
                };

                let Some(cmm) = pkt.as_msg::<CallMeMaybe>() else {
                    tracing::debug!("malformed call me maybe");
                    return;
                };

                let peer = *pkt.sender_pubkey();
                let now = Instant::now();
                self.called.retain(|_, at| now - *at < CALL_EVERY);
                if let Some(&at) = self.called.get(&peer) {
                    tracing::debug!("call me maybe soon after another, keeping it");
                    self.waiting.insert(peer, (at + CALL_EVERY, msg));
                    return;
                }
                self.called.insert(peer, now);
                // This one is newer.
                self.waiting.remove(&peer);

                // An active peer's actor pings the addresses itself, and measures the paths.
                if self.env.disco_lines.to_peer(self.env.kv_store(), &msg) {
                    return;
                }

                for addr in Self::endpoints(cmm) {
                    let ep = DynEndpoint::udp(addr);

                    let tx_id = rand::random();

                    let buf = self.env.disco_packet::<Ping>(
                        Ping::size_with_padding(0),
                        pkt.sender_pubkey(),
                        |ping| {
                            ping.node_key = self.env.keys.node_keys.public;
                            ping.tx_id = tx_id;
                        },
                    );

                    tracing::debug!(
                        %addr,
                        ?ep,
                        tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)),
                        "sent callmemaybe response ping"
                    );

                    self.env
                        .send_disco(SendDisco {
                            buf,
                            ep,
                            ty: MessageType::Ping,
                            asks: true,
                            peer: Some(*pkt.sender_pubkey()),
                        })
                        .await
                        .sent(
                            &self.env,
                            "publishing the ping that answers a call-me-maybe",
                        );
                }
            }
            Some(MessageType::Ping) => {
                let Some(ping) = pkt.as_msg::<Ping>() else {
                    tracing::debug!("malformed ping");
                    return;
                };
                tracing::debug!(?ping, "got ping");

                // Through a peer relay, the relay server's address, as in Go.
                let sender = msg
                    .sender
                    .as_udp()
                    .or_else(|| msg.sender.as_udp_relay().map(|relay| relay.server()))
                    .unwrap_or_else(|| derp_address(self.env.kv_store()));

                let buf =
                    self.env
                        .disco_packet::<Pong>(Pong::size(), pkt.sender_pubkey(), |pong| {
                            pong.tx_id = ping.tx_id;
                            pong.src = sender.into();
                        });

                self.env
                    .send_disco(SendDisco {
                        buf,
                        ep: msg.sender,
                        ty: MessageType::Pong,
                        asks: false,
                        peer: Some(*pkt.sender_pubkey()),
                    })
                    .await
                    .sent(&self.env, "publishing a pong");
            }
            Some(MessageType::Pong) => {
                // ignore, handled by path discovery
            }
            Some(_ty) => {
                tracing::trace!("unhandled disco type");
            }
            None => {
                tracing::debug!("unknown disco type");
            }
        }
    }
}

/// How often, at most, a peer's [`CallMeMaybe`]s are acted on: the peer chooses the addresses that they have us ping.
/// Shorter than the 5 s in which peers search for a path, so that one each round is taken at once.
pub const CALL_EVERY: Duration = Duration::from_secs(3);

/// The most endpoints of a [`CallMeMaybe`] that are pinged. A node with that many addresses has far fewer that count.
const MAX_ENDPOINTS: usize = 32;

/// Whether a peer may be at this address. This leaves out what reaches this node itself, many nodes or the tailnet.
///
/// Go only leaves out IPv6 link-local addresses. Private, IPv4 link-local and public ones have to stay, even in our
/// own networks: a peer next to us is reached at such an address, one behind the same router perhaps at our own
/// public one, and nothing tells its addresses from a stranger's before it answers. So a peer can have us ping
/// others, but only [`MAX_ENDPOINTS`] of them at a time and others at most every [`CALL_EVERY`]. Each gets one small
/// ping for the message, and while the peer is active one more in each round that searches for a path, usually every
/// 5 s. Larger pings go only to an address that has answered a small one (#73).
pub fn may_be_peer(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        // 100.64.0.0/10 has the tailnet's addresses.
        IpAddr::V4(ip) => !ip.is_broadcast() && !matches!(ip.octets(), [100, 64..=127, ..]),
        // Like Go, ignore link-local ones: we don't know on which interface to ping them. The last is the tailnet's.
        IpAddr::V6(ip) => {
            !ip.is_unicast_link_local() && !matches!(ip.segments(), [0xfd7a, 0x115c, 0xa1e0, ..])
        }
    }
}

impl Disco {
    /// The endpoints in the message that can be pinged, up to [`MAX_ENDPOINTS`]: the peer can put anything there.
    pub fn endpoints(cmm: &CallMeMaybe) -> impl Iterator<Item = SocketAddr> {
        let addrs = cmm.endpoints.iter().copied().map(SocketAddr::from);
        addrs
            .unique()
            .filter(|addr| addr.port() != 0 && may_be_peer(addr.ip().to_canonical()))
            .take(MAX_ENDPOINTS)
    }

    /// A packet from any node. Our own come from [`Env::disco_packet`].
    #[cfg(test)]
    pub fn mk_pkt<Msg>(
        payload_size: usize,
        disco_keys: &DiscoKeyPair,
        rcpt_key: &DiscoPublicKey,
        f: impl FnOnce(&mut Msg),
    ) -> Bytes
    where
        Msg: ?Sized
            + ts_disco_protocol::Message
            + Immutable
            + TryFromBytes
            + IntoBytes
            + KnownLayout,
    {
        let shared = SharedKey::new(&disco_keys.private, rcpt_key);
        Self::seal(payload_size, disco_keys.public, &shared, f)
    }

    pub fn seal<Msg>(
        payload_size: usize,
        sender: DiscoPublicKey,
        shared: &SharedKey,
        f: impl FnOnce(&mut Msg),
    ) -> Bytes
    where
        Msg: ?Sized
            + ts_disco_protocol::Message
            + Immutable
            + TryFromBytes
            + IntoBytes
            + KnownLayout,
    {
        let msg_size = ts_disco_protocol::Packet::size_for_message(payload_size);
        let mut buf = BytesMut::zeroed(msg_size);

        let resp = ts_disco_protocol::Packet::init_from_bytes::<Msg>(&mut buf, f).unwrap();

        resp.encrypt_with(shared, sender, rand::random()).unwrap();

        buf.freeze()
    }
}

#[cfg(test)]
mod tests {
    use kameo::{
        actor::Spawn,
        message::{Context, Message},
    };
    use tokio::sync::mpsc;
    use ts_dataplane::async_tokio::Arrivals;
    use ts_disco_protocol::Packet;
    use ts_keys::NodeState;
    use ts_packet::PacketMut;
    use ts_transport::{PeerId, UnderlayTransportId};

    use super::*;
    use crate::{
        dataplane::{DataplaneActor, NewUnderlayTransport},
        peer_tracker, test_util,
    };

    const ADDRESS: &str = "192.0.2.1:41641";

    /// Reports what we answer.
    #[derive(kameo::Actor)]
    struct Answers(mpsc::UnboundedSender<SendDisco>);

    impl Message<SendDisco> for Answers {
        type Reply = ();

        async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
            self.0.send(msg).unwrap();
        }
    }

    /// Us, with two peers. A third node shares the disco key of the first one.
    struct Us {
        env: Env,
        id: UnderlayTransportId,
        tx: Arrivals,
        answers: mpsc::UnboundedReceiver<SendDisco>,
        peers: [NodeState; 2],
    }

    impl Us {
        async fn start() -> Self {
            let env = Env::new(NodeState::generate());
            let peers = [NodeState::generate(), NodeState::generate()];
            let mut txn = env.kv_store().begin_transaction(peer_tracker::KV_OWNER);
            for (i, keys) in (1..).zip([&peers[0], &peers[1], &peers[0]]) {
                let mut node = test_util::node(i);
                if i < 3 {
                    node.node_key = keys.node_keys.public;
                }
                node.disco_key = Some(keys.disco_keys.public);
                txn.Peers.insert(PeerId(i.into()), node);
            }
            txn.commit().unwrap();

            let (answers_tx, answers) = mpsc::unbounded_channel();
            let recorder = Answers::spawn(Answers(answers_tx));
            test_util::disco_goes_to(&env, &recorder).await.unwrap();
            Disco::spawn(env.clone()).wait_for_startup().await;
            let dataplane = DataplaneActor::spawn(env.clone());
            let (id, _, tx) = dataplane
                .ask(NewUnderlayTransport {
                    backpressure: ts_dataplane::async_tokio::Backpressure::Wait,
                })
                .await
                .unwrap();

            Self {
                env,
                id,
                tx,
                answers,
                peers,
            }
        }

        /// Receives a disco message with any content.
        fn receive(&self, from: &DynEndpoint, keys: &DiscoKeyPair, ty: MessageType, msg: &[u8]) {
            let mut buf = vec![0; Packet::size_for_message(msg.len())];
            let start = buf.len() - msg.len();
            buf[start - 2] = ty as u8;
            buf[start..].copy_from_slice(msg);
            // SAFETY: the type has just been set.
            unsafe { Packet::from_bytes_unchecked_mut(&mut buf) }
                .unwrap()
                .encrypt_in_place(
                    &keys.private,
                    &self.env.keys.disco_keys.public,
                    rand::random(),
                )
                .unwrap();
            self.tx
                .receive((self.id, from.clone(), vec![PacketMut::from(&buf[..])]))
                .unwrap();
        }

        /// Whether a message is answered with one to each of these addresses, and no other.
        async fn answers(&mut self, expected: &[&str]) {
            // Pings whose answers show that all before them has been processed: one for each way that answers take.
            let mut last = vec![
                DynEndpoint::udp("192.0.2.99:1".parse().unwrap()),
                DynEndpoint::derp(self.peers[1].node_keys.public),
            ];
            for (ep, peer) in last.iter().zip(&self.peers) {
                self.receive(ep, &peer.disco_keys, MessageType::Ping, &[9; 44]);
            }

            let mut to = vec![];
            while !last.is_empty() {
                let answer = tokio::time::timeout(Duration::from_secs(10), self.answers.recv());
                let answer = answer.await.expect("disco stopped").unwrap();
                if let Some(at) = last.iter().position(|ep| *ep == answer.ep) {
                    last.remove(at);
                    continue;
                }
                to.push(match answer.ep.as_udp() {
                    Some(addr) => addr.to_string(),
                    None => "derp".to_string(),
                });
            }
            assert_eq!(to, expected);
        }
    }

    fn call_me_maybe(endpoints: &[&str]) -> Vec<u8> {
        endpoints
            .iter()
            .flat_map(|ep| {
                let ep = ts_disco_protocol::Endpoint::from_socket_addr(ep.parse().unwrap());
                ep.as_bytes().to_vec()
            })
            .collect()
    }

    #[tokio::test]
    async fn malformed_messages_are_ignored() {
        let mut us = Us::start().await;
        let peer = us.peers[0].clone();
        let udp = DynEndpoint::udp(ADDRESS.parse().unwrap());
        let derp = DynEndpoint::derp(peer.node_keys.public);

        for len in [0, 1, 11, 12, 43] {
            us.receive(&udp, &peer.disco_keys, MessageType::Ping, &vec![0; len]);
            us.answers(&[]).await;
        }
        for len in [0, 1, 17, 19] {
            let msg = vec![0; len];
            us.receive(&derp, &peer.disco_keys, MessageType::CallMeMaybe, &msg);
            us.answers(&[]).await;
        }
    }

    #[tokio::test]
    async fn only_peers_get_answers() {
        let mut us = Us::start().await;
        let [peer, other] = us.peers.clone();
        let stranger = NodeState::generate();
        let udp = DynEndpoint::udp(ADDRESS.parse().unwrap());

        us.receive(&udp, &peer.disco_keys, MessageType::Ping, &[0; 44]);
        us.answers(&[ADDRESS]).await;
        // For the direct transport, the answer shows whose address it is: nothing else says so.
        us.receive(&udp, &peer.disco_keys, MessageType::Ping, &[0; 44]);
        let answer = us.answers.recv().await.unwrap();
        assert_eq!(answer.ty, MessageType::Pong);
        assert_eq!(answer.peer, Some(peer.disco_keys.public));
        us.receive(&udp, &stranger.disco_keys, MessageType::Ping, &[0; 44]);
        us.answers(&[]).await;

        // The sender that DERP reports has to be the one with the disco key.
        for (node, keys, expected) in [
            (&peer, &peer, &["derp"][..]),
            (&other, &peer, &[]),
            (&peer, &stranger, &[]),
        ] {
            let derp = DynEndpoint::derp(node.node_keys.public);
            us.receive(&derp, &keys.disco_keys, MessageType::Ping, &[0; 44]);
            us.answers(expected).await;
        }

        let cmm = call_me_maybe(&["192.0.2.2:1", "[2001:db8::2]:2"]);
        for (node, keys, expected) in [
            (&peer, &peer, &["192.0.2.2:1", "[2001:db8::2]:2"][..]),
            (&other, &peer, &[]),
            (&stranger, &peer, &[]),
            (&peer, &stranger, &[]),
            (&stranger, &stranger, &[]),
        ] {
            let derp = DynEndpoint::derp(node.node_keys.public);
            us.receive(&derp, &keys.disco_keys, MessageType::CallMeMaybe, &cmm);
            us.answers(expected).await;
        }

        us.receive(&udp, &peer.disco_keys, MessageType::CallMeMaybe, &cmm);
        us.answers(&[]).await;
    }

    #[tokio::test]
    async fn each_address_is_pinged_once() {
        let mut us = Us::start().await;
        let peer = us.peers[0].clone();
        let derp = DynEndpoint::derp(peer.node_keys.public);

        let cmm = call_me_maybe(&["192.0.2.2:1", "[fe80::1]:1", "192.0.2.3:1", "192.0.2.2:1"]);
        us.receive(&derp, &peer.disco_keys, MessageType::CallMeMaybe, &cmm);
        us.answers(&["192.0.2.2:1", "192.0.2.3:1"]).await;
        assert_eq!(cmm.len(), CallMeMaybe::size_for_endpoint_count(4));
    }

    /// A peer can't have us ping ourselves, the tailnet or any number of others.
    #[tokio::test]
    async fn a_peer_does_not_choose_freely_whom_we_ping() {
        let mut us = Us::start().await;
        let peer = us.peers[0].clone();
        let derp = DynEndpoint::derp(peer.node_keys.public);

        let cmm = call_me_maybe(&[
            "127.0.0.1:1",
            "[::ffff:127.0.0.1]:1",
            "[::1]:1",
            "0.0.0.0:1",
            "224.0.0.1:1",
            "[ff02::1]:1",
            "255.255.255.255:1",
            "100.64.0.1:1",
            "[fd7a:115c:a1e0::1]:1",
            "192.0.2.2:0",
            "192.0.2.2:1",
        ]);
        us.receive(&derp, &peer.disco_keys, MessageType::CallMeMaybe, &cmm);
        us.answers(&["192.0.2.2:1"]).await;

        // From the other peer: this one has had its turn.
        let peer = us.peers[1].clone();
        let derp = DynEndpoint::derp(peer.node_keys.public);
        let many = (1..=60).map(|port| format!("192.0.2.2:{port}"));
        let many = many.collect::<Vec<_>>();
        let many = many.iter().map(String::as_str).collect::<Vec<_>>();
        let cmm = call_me_maybe(&many);
        us.receive(&derp, &peer.disco_keys, MessageType::CallMeMaybe, &cmm);
        us.answers(&many[..MAX_ENDPOINTS]).await;
    }

    /// A peer that isn't active has no actor of its own, and this one answers its call-me-maybes: one in
    /// [`CALL_EVERY`], and of those that come sooner only the newest, when it has its turn (#73).
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_is_not_active_has_us_ping_at_most_every_few_seconds() {
        let mut us = Us::start().await;
        let peer = us.peers[0].clone();
        let derp = DynEndpoint::derp(peer.node_keys.public);
        let call = |us: &Us, address: &str| {
            let cmm = call_me_maybe(&[address]);
            us.receive(&derp, &peer.disco_keys, MessageType::CallMeMaybe, &cmm);
        };

        let start = Instant::now();
        call(&us, "192.0.2.2:1");
        us.answers(&["192.0.2.2:1"]).await;
        for port in 2..=20 {
            tokio::time::sleep(CALL_EVERY / 25).await;
            call(&us, &format!("192.0.2.2:{port}"));
            us.answers(&[]).await;
        }
        tokio::time::sleep_until(start + CALL_EVERY - Duration::from_millis(50)).await;
        us.answers(&[]).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        us.answers(&["192.0.2.2:20"]).await;
        tokio::time::sleep(CALL_EVERY * 2).await;
        us.answers(&[]).await;
    }
}
