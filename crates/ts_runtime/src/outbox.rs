//! What waits for one actor that gets messages from the [bus][crate::retained_bus].
//!
//! Actors both publish to the bus and get messages from it. So the bus must not wait for an actor: if that
//! one waited for the bus at the same time, nothing would be delivered any more. It puts the messages into
//! the actor's [`Outbox`] instead, and a task of its own passes them on.
//!
//! The space there has a limit, because others decide how many messages there are: every disco packet of a
//! peer is one. What happens at the limit depends on the kind of message, see [`BusMessage`].

use core::{
    any::{Any, TypeId},
    convert::Infallible,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures::future::BoxFuture;
use kameo::actor::Recipient;
use tokio::sync::{Notify, mpsc};
use tokio_util::task::AbortOnDropHandle;
use ts_keys::DiscoPublicKey;

/// How many packets of a type can wait for an actor, in addition to the 64 messages in its mailbox and to each peer's
/// [`PEER_PACKETS`].
const MAX_PACKETS: usize = 256;

/// How many packets of a type can wait for an actor from or for each peer, however many others wait.
///
/// It is more than one round of pings to a peer with a usual number of endpoints. All active peers may be sent theirs
/// at the same time, and again a few seconds later: of what a limit for all of them drops, as much is dropped again
/// in the next round, and those peers stay without a direct path.
const PEER_PACKETS: usize = 16;

/// The least time between two lines in the log about dropped packets.
pub const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// What happens with messages while the actor has not taken an earlier one of the same type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// The new one is [merged][BusMessage::merge] into the earlier one.
    ///
    /// This is for states, of which only the newest counts, and for changes that can be combined.
    Merge,
    /// They wait in line. If there are too many, and more than a few of the same [peer][BusMessage::peer], the oldest of
    /// the peer with the most is dropped.
    ///
    /// This is for packets, which can also get lost on the network.
    Drop,
    /// They wait in line, and who publishes one waits until all actors have it in their mailbox.
    ///
    /// This is for changes of which each is needed. The actors that get them must never wait for one that
    /// publishes them, as both would wait forever.
    Block,
}

/// A message that can be published on the bus.
pub trait BusMessage: Clone + Send + 'static {
    /// What happens if it has to wait.
    const WAITING: Waiting;

    /// With [`Waiting::Drop`]: the peer it comes from or is for, so that one with many does not crowd out the others.
    fn peer(&self) -> Option<DiscoPublicKey> {
        None
    }

    /// With [`Waiting::Merge`]: whether `newer` can be merged into this one.
    fn can_merge(&self, _newer: &Self) -> bool {
        true
    }

    /// With [`Waiting::Merge`]: adds what has happened since. By default, `newer` replaces this one.
    fn merge(&mut self, newer: Self) {
        *self = newer;
    }
}

/// Held by a message until it is delivered. The publisher waits until all copies are gone.
pub type Undelivered = mpsc::Sender<Infallible>;

struct Entry<M: Send + 'static> {
    message: M,
    recipient: Recipient<M>,
    undelivered: Option<Undelivered>,
}

/// The type of a packet, and the peer it comes from or is for.
pub type PacketOf = (TypeId, Option<DiscoPublicKey>);

/// What may wait in [`Entries`].
pub trait Packet {
    /// The type of the message and its peer, if it may be dropped, as with [`Waiting::Drop`].
    fn packet(&self) -> Option<PacketOf>;
}

/// An [`Entry`] of any type.
trait AnyEntry: Packet + Any + Send {
    /// Puts the message into the actor's mailbox. Returns whether the actor is still there.
    fn deliver(self: Box<Self>) -> BoxFuture<'static, bool>;
}

impl<M: BusMessage> Packet for Entry<M> {
    fn packet(&self) -> Option<PacketOf> {
        (M::WAITING == Waiting::Drop).then(|| (TypeId::of::<M>(), self.message.peer()))
    }
}

impl Packet for Box<dyn AnyEntry> {
    fn packet(&self) -> Option<PacketOf> {
        self.as_ref().packet()
    }
}

impl<M: BusMessage> AnyEntry for Entry<M> {
    fn deliver(self: Box<Self>) -> BoxFuture<'static, bool> {
        Box::pin(async move {
            let delivered = self.recipient.tell(self.message).await.is_ok();
            drop(self.undelivered);
            delivered
        })
    }
}

fn downcast<M: Send + 'static>(entry: &mut Box<dyn AnyEntry>) -> Option<&mut Entry<M>> {
    let entry: &mut dyn Any = entry.as_mut();
    entry.downcast_mut()
}

/// How many packets of one type wait.
#[derive(Default)]
struct Packets {
    all: usize,
    /// Only the peers of which any wait.
    of: HashMap<Option<DiscoPublicKey>, usize>,
}

/// What waits, in order, with the packets counted: there may be some for each of thousands of peers, too many to look
/// through for each new one.
pub struct Entries<E> {
    line: VecDeque<E>,
    packets: HashMap<TypeId, Packets>,
}

impl<E> Default for Entries<E> {
    fn default() -> Self {
        Self {
            line: Default::default(),
            packets: Default::default(),
        }
    }
}

impl<E: Packet> Entries<E> {
    pub fn push(&mut self, entry: E) {
        if let Some((ty, peer)) = entry.packet() {
            let packets = self.packets.entry(ty).or_default();
            packets.all += 1;
            *packets.of.entry(peer).or_default() += 1;
        }
        self.line.push_back(entry);
    }

    pub fn remove(&mut self, at: usize) -> Option<E> {
        let entry = self.line.remove(at)?;
        if let Some((ty, peer)) = entry.packet()
            && let Some(packets) = self.packets.get_mut(&ty)
        {
            packets.all -= 1;
            if let Some(n) = packets.of.get_mut(&peer) {
                *n -= 1;
                if *n == 0 {
                    packets.of.remove(&peer);
                }
            }
        }
        Some(entry)
    }

    /// Makes room for another packet like this: if there are too many, takes out the oldest of the peer with the most.
    pub fn make_room(&mut self, (ty, peer): PacketOf) -> Option<E> {
        let packets = self.packets.get(&ty)?;
        let of_peer = *packets.of.get(&peer)?;
        if packets.all < MAX_PACKETS || of_peer < PEER_PACKETS {
            return None;
        }
        // Of several with as many, the one that adds another: it must not take from the others.
        let (&most, _) = packets
            .of
            .iter()
            .max_by_key(|(other, n)| (**n, **other == peer))?;
        let mut line = self.line.iter();
        let oldest = line.position(|entry| entry.packet() == Some((ty, most)))?;
        self.remove(oldest)
    }
}

struct Queue {
    /// `None` if the actor has stopped.
    entries: Mutex<Option<Entries<Box<dyn AnyEntry>>>>,
    added: Notify,
}

impl Queue {
    fn next(&self) -> Option<Box<dyn AnyEntry>> {
        self.entries.lock().unwrap().as_mut()?.remove(0)
    }

    /// Passes the messages on until the actor has stopped.
    async fn run(self: Arc<Self>) {
        loop {
            let added = self.added.notified();
            match self.next() {
                Some(entry) => {
                    if !entry.deliver().await {
                        // Nobody should wait for the delivery of the others.
                        self.entries.lock().unwrap().take();
                        return;
                    }
                }
                None => added.await,
            }
        }
    }
}

/// The messages that wait for an actor. They are dropped with this.
pub struct Outbox {
    queue: Arc<Queue>,
    task: AbortOnDropHandle<()>,
    dropped: u64,
    logged: Option<Instant>,
}

impl Outbox {
    pub fn new() -> Self {
        let queue = Arc::new(Queue {
            entries: Mutex::new(Some(Entries::default())),
            added: Notify::new(),
        });
        Self {
            task: AbortOnDropHandle::new(tokio::spawn(queue.clone().run())),
            queue,
            dropped: 0,
            logged: None,
        }
    }

    /// Whether the actor was still there at the last message.
    pub fn is_open(&self) -> bool {
        !self.task.is_finished()
    }

    /// Adds a message, if the actor is still there. This never waits.
    pub fn push<M: BusMessage>(
        &mut self,
        message: M,
        recipient: &Recipient<M>,
        undelivered: Option<Undelivered>,
    ) {
        let mut queue = self.queue.entries.lock().unwrap();
        let Some(entries) = queue.as_mut() else {
            return;
        };
        if M::WAITING == Waiting::Merge {
            let mut same = entries.line.iter_mut().filter_map(downcast::<M>);
            if let Some(old) = same.find(|old| old.message.can_merge(&message)) {
                old.message.merge(message);
                return;
            }
        }
        let entry: Box<dyn AnyEntry> = Box::new(Entry {
            message,
            recipient: recipient.clone(),
            undelivered,
        });
        let dropped = entry.packet().and_then(|packet| entries.make_room(packet));
        entries.push(entry);
        drop(queue);
        self.queue.added.notify_one();

        if dropped.is_some() {
            self.dropped += 1;
            if self.logged.is_none_or(|at| at.elapsed() >= LOG_INTERVAL) {
                self.logged = Some(Instant::now());
                tracing::warn!(
                    actor = %recipient.id(),
                    message = core::any::type_name::<M>(),
                    dropped = self.dropped,
                    "an actor gets more packets than it can handle, dropping some"
                );
            }
        }
    }
}
