//! The short ways of disco messages: from who makes one straight to who needs it.
//!
//! Each path in use is pinged every few seconds. Over the [bus][crate::retained_bus], a ping and its answer would wake
//! a task for every actor that gets such messages, most of which have nothing to do with them, and with a thousand
//! active peers that delays the packets of the tunnel (#36).
//!
//! Nobody waits here. What comes faster than it is handled is dropped, as on the network, and counted; and however many
//! others wait, each peer keeps the room of a few messages.

use std::{
    any::TypeId,
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use kameo::{actor::WeakRecipient, error::SendError};
use tokio::sync::Notify;
use ts_disco_protocol::MessageType;
use ts_transport::PeerId;

use crate::{
    dataplane::IncomingDiscoMsg,
    direct::Answered,
    disco::SendDisco,
    kv,
    outbox::{BusMessage, Entries, LOG_INTERVAL, Packet, PacketOf},
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("disco lines");

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What waits for the one who handles it.
pub struct Line<T: Packet> {
    waiting: Mutex<Entries<T>>,
    added: Notify,
}

impl<T: Packet> Default for Line<T> {
    fn default() -> Self {
        Self {
            waiting: Default::default(),
            added: Notify::new(),
        }
    }
}

impl<T: Packet> Line<T> {
    /// Adds a message, and returns the one that had to go for it, if any: the oldest of the peer with the most.
    fn push(&self, message: T) -> Option<T> {
        let mut waiting = lock(&self.waiting);
        let dropped = message
            .packet()
            .and_then(|packet| waiting.make_room(packet));
        waiting.push(message);
        drop(waiting);
        self.added.notify_one();
        dropped
    }

    /// The next message. Only one may wait for it at a time; it takes none if it is cancelled.
    pub async fn next(&self) -> T {
        loop {
            let added = self.added.notified();
            let next = lock(&self.waiting).remove(0);
            match next {
                Some(message) => return message,
                None => added.await,
            }
        }
    }
}

/// What the direct transport is given.
pub enum ToDirect {
    Send(SendDisco),
    /// Never dropped. There are no more of these than answers to pings that the direct transport itself has just sent:
    /// each ping counts as answered once.
    Answered(Answered),
}

impl Packet for ToDirect {
    fn packet(&self) -> Option<PacketOf> {
        match self {
            Self::Send(send) => Some((TypeId::of::<SendDisco>(), send.peer())),
            Self::Answered(_) => None,
        }
    }
}

impl Packet for IncomingDiscoMsg {
    fn packet(&self) -> Option<PacketOf> {
        Some((TypeId::of::<Self>(), self.peer()))
    }
}

/// Where a message was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum At {
    /// On its way out to the peer.
    DirectTransport,
    /// On its way to the actor that answers pings and call-me-maybes.
    Disco,
    /// On its way to the peer's own actor.
    PeerActor,
}

/// How many messages were dropped, by place and kind; `None` for a kind that we don't know.
#[derive(Default)]
struct Dropped {
    counts: HashMap<(At, Option<MessageType>), u64>,
    logged: Option<Instant>,
}

/// The ways of disco messages that need no bus. Get it from [`Env`][crate::Env].
#[derive(Default)]
pub struct DiscoLines {
    /// To the direct transport.
    pub to_direct: Line<ToDirect>,
    /// To [`Disco`][crate::disco::Disco], which answers.
    pub to_disco: Line<IncomingDiscoMsg>,
    /// The actors of the active peers. Weak, as this must not keep them running.
    peers: Mutex<HashMap<PeerId, WeakRecipient<IncomingDiscoMsg>>>,
    dropped: Mutex<Dropped>,
}

impl DiscoLines {
    /// Has the direct transport send a message, over UDP or a peer relay.
    pub fn send(&self, message: SendDisco) {
        if let Some(ToDirect::Send(dropped)) = self.to_direct.push(ToDirect::Send(message)) {
            self.count(At::DirectTransport, Some(dropped.ty));
        }
    }

    /// Tells the direct transport of an answer.
    pub fn answered(&self, answered: Answered) {
        self.to_direct.push(ToDirect::Answered(answered));
    }

    /// Has the actor that answers messages look at one.
    pub fn answer(&self, message: IncomingDiscoMsg) {
        if let Some(dropped) = self.to_disco.push(message) {
            self.count(At::Disco, dropped.packet.get().ty());
        }
    }

    /// From now on, the actor gets the messages of its peer.
    pub fn add_peer(&self, id: PeerId, actor: WeakRecipient<IncomingDiscoMsg>) {
        lock(&self.peers).insert(id, actor);
    }

    pub fn remove_peer(&self, id: &PeerId) {
        lock(&self.peers).remove(id);
    }

    pub fn remove_all_peers(&self) {
        lock(&self.peers).clear();
    }

    /// Gives a message to the actor of the peer that has its sender's disco key, if that is active. Returns whether
    /// one took it.
    pub fn to_peer(&self, store: &kv::KvStore, message: &IncomingDiscoMsg) -> bool {
        let mut taken = false;
        let sender = *message.packet.get().sender_pubkey();
        let tables = store.begin_ro_transaction(KV_OWNER);
        tables.Peers.indexes().disco_key.with(&sender, |ids| {
            for (id, _) in ids {
                let actor = lock(&self.peers).get(id).and_then(WeakRecipient::upgrade);
                let Some(actor) = actor else {
                    continue;
                };
                match actor.tell(message.clone()).try_send() {
                    Ok(()) => taken = true,
                    Err(SendError::MailboxFull(_)) => {
                        self.count(At::PeerActor, message.packet.get().ty());
                    }
                    Err(error) => {
                        tracing::debug!(peer = ?id, %error, "disco message for a peer whose actor stops");
                    }
                }
            }
        });
        taken
    }

    fn count(&self, at: At, kind: Option<MessageType>) {
        let mut dropped = lock(&self.dropped);
        let count = dropped.counts.entry((at, kind)).or_default();
        *count += 1;
        let count = *count;
        if dropped
            .logged
            .is_none_or(|logged| logged.elapsed() >= LOG_INTERVAL)
        {
            dropped.logged = Some(Instant::now());
            tracing::warn!(?at, ?kind, count, all = ?dropped.counts, "more disco messages than can be handled, dropping some");
        }
    }

    /// How many messages of a kind were dropped at a place.
    #[cfg(test)]
    pub fn dropped(&self, at: At, kind: MessageType) -> u64 {
        let dropped = lock(&self.dropped);
        dropped
            .counts
            .get(&(at, Some(kind)))
            .copied()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kameo::{
        actor::{ActorRef, Spawn},
        mailbox,
        message::{Context, Message},
    };
    use tokio::{
        sync::{mpsc, watch},
        time::timeout,
    };
    use ts_disco_protocol::{Packet as DiscoPacket, Pong};
    use ts_keys::{DiscoKeyPair, DiscoPublicKey, NodeState};
    use ts_transport::{DynEndpoint, UnderlayTransportId};

    use super::*;
    use crate::{Env, disco::Disco, test_util};

    fn key(id: u16) -> DiscoPublicKey {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&id.to_be_bytes());
        DiscoPublicKey::from_bytes(key)
    }

    fn message(ty: MessageType, peer: u16, number: u16) -> SendDisco {
        SendDisco {
            buf: Default::default(),
            ep: DynEndpoint::udp(([192, 0, 2, 1], number).into()),
            ty,
            asks: ty == MessageType::Ping,
            peer: Some(key(peer)),
        }
    }

    /// The peers and numbers of all that waits for the direct transport.
    async fn sent(lines: &DiscoLines) -> Vec<(DiscoPublicKey, u16)> {
        let mut sent = vec![];
        while let Ok(next) = timeout(Duration::from_millis(10), lines.to_direct.next()).await {
            if let ToDirect::Send(msg) = next {
                sent.push((msg.peer.unwrap(), msg.ep.as_udp().unwrap().port()));
            }
        }
        sent
    }

    /// While the direct transport is busy, a thousand peers with as much as each may have take nothing from one with
    /// little, nor does one that floods us. What is dropped is counted by its kind.
    #[tokio::test(start_paused = true)]
    async fn many_peers_do_not_crowd_out_one() {
        let lines = DiscoLines::default();
        const QUIET: u16 = 2000;
        lines.send(message(MessageType::Ping, QUIET, 1));
        for number in 0..16 {
            for peer in 0..1000 {
                lines.send(message(MessageType::Ping, peer, number));
            }
        }
        lines.send(message(MessageType::Pong, QUIET, 2));
        assert_eq!(lines.dropped(At::DirectTransport, MessageType::Ping), 0);

        for number in 0..5000 {
            lines.send(message(MessageType::Pong, 1, number));
        }
        let sent = sent(&lines).await;
        let of = |peer| {
            let of_peer = sent.iter().filter(move |(other, _)| *other == key(peer));
            of_peer.map(|(_, number)| *number).collect::<Vec<_>>()
        };
        assert_eq!(of(QUIET), [1, 2]);
        assert_eq!(of(1), Vec::from_iter(4984..5000), "the newest stay");
        assert_eq!(of(2), Vec::from_iter(0..16));
        // The flood takes the place of its own pings first.
        assert_eq!(lines.dropped(At::DirectTransport, MessageType::Ping), 16);
        assert_eq!(lines.dropped(At::DirectTransport, MessageType::Pong), 4984);
    }

    /// The direct transport hears of each answer, however much waits.
    #[tokio::test(start_paused = true)]
    async fn no_answer_is_dropped() {
        let lines = DiscoLines::default();
        for number in 0..5000 {
            lines.send(message(MessageType::Ping, 1, number));
            let addr = ([192, 0, 2, 1], number).into();
            lines.answered(Answered(addr, key(1)));
        }
        let mut answered = 0;
        while let Ok(next) = timeout(Duration::from_millis(10), lines.to_direct.next()).await {
            answered += u32::from(matches!(next, ToDirect::Answered(_)));
        }
        assert_eq!(answered, 5000);
    }

    /// Stands for a peer's actor, which handles its messages only when it may.
    #[derive(kameo::Actor)]
    struct Peer {
        go: watch::Receiver<bool>,
        got: mpsc::UnboundedSender<()>,
    }

    impl Message<IncomingDiscoMsg> for Peer {
        type Reply = ();

        async fn handle(&mut self, _: IncomingDiscoMsg, _: &mut Context<Self, ()>) {
            self.go.wait_for(|&go| go).await.unwrap();
            self.got.send(()).unwrap();
        }
    }

    /// A pong for a peer's actor that is busy is dropped and counted, and holds up neither who gives it nor the
    /// others.
    #[tokio::test]
    async fn a_busy_peers_actor_holds_up_nobody() {
        let env = Env::new(NodeState::generate());
        let (go, going) = watch::channel(false);
        let mut peers = vec![];
        for id in [1, 2] {
            let keys = DiscoKeyPair::random();
            let mut node = test_util::node(id);
            node.disco_key = Some(keys.public);
            let owner = crate::peer_tracker::KV_OWNER;
            let mut txn = env.kv_store().begin_transaction(owner);
            txn.Peers.insert(PeerId(id.into()), node);
            txn.commit().unwrap();
            let (got_tx, got) = mpsc::unbounded_channel();
            let peer = Peer {
                go: going.clone(),
                got: got_tx,
            };
            let actor: ActorRef<Peer> = Peer::spawn_with_mailbox(peer, mailbox::bounded(8));
            let line = actor.clone().recipient().downgrade();
            env.disco_lines.add_peer(PeerId(id.into()), line);
            peers.push((keys, got, actor));
        }
        let arrives = async |from: &DiscoKeyPair| {
            let us = env.keys.disco_keys.public;
            let pong = Disco::mk_pkt::<Pong>(Pong::size(), from, &us, |_| ());
            let mut pong = ts_packet::PacketMut::from(&pong[..]);
            DiscoPacket::from_encrypted_bytes_mut(pong.as_mut())
                .unwrap()
                .decrypt_in_place(&env.keys.disco_keys.private)
                .unwrap();
            let packet = yoke::Yoke::try_attach_to_cart(pong.freeze(), |buf| {
                // SAFETY: it has just been decrypted.
                unsafe { DiscoPacket::from_bytes_unchecked(buf) }
            })
            .unwrap();
            let msg = IncomingDiscoMsg {
                transport: UnderlayTransportId::from(1),
                sender: DynEndpoint::udp("192.0.2.1:1".parse().unwrap()),
                packet,
            };
            env.disco_arrived(msg).await.unwrap();
        };
        for _ in 0..100 {
            arrives(&peers[0].0).await;
        }
        arrives(&peers[1].0).await;
        // The mailbox has room for 8, and one may be with the actor.
        let dropped = env.disco_lines.dropped(At::PeerActor, MessageType::Pong);
        assert!((91..=92).contains(&dropped), "{dropped} were dropped");

        go.send_replace(true);
        let other = timeout(Duration::from_secs(5), peers[1].1.recv()).await;
        assert_eq!(other.expect("the other peer's was lost"), Some(()));
    }
}
