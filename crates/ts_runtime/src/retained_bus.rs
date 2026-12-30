use core::{
    any::{Any, TypeId},
    marker::PhantomData,
};
use std::collections::HashMap;

use kameo::{
    actor::{ActorId, Recipient},
    message::{Context, Message},
};
pub use kameo_actors::message_bus::Register;

use crate::outbox::{BusMessage, Outbox, Undelivered};

/// Type-erased [`SubState<M>`].
type ErasedSubState = Box<dyn Any + Send>;

/// A version of [`MessageBus`][kameo_actor::message_bus::MessageBus] optionally tracking retained
/// state.
///
/// [`Publish`] messages may optionally set the `retained` flag to indicate that the message should
/// be retained on the bus. When present, new [`Register`]ed actors receive the current retained
/// message immediately.
///
/// It never waits for an actor, so whoever publishes doesn't have to wait long for its mailbox.
#[derive(Default, kameo::Actor)]
pub struct RetainedBus {
    /// Essentially: `Map<M, SubState<M>>`.
    subscriptions: HashMap<TypeId, ErasedSubState>,
    /// The messages that wait for each actor.
    outboxes: HashMap<ActorId, Outbox>,
}

// The unwraps in this impl block are safe because they are only present on downcasts, which are
// protected by the invariant that the value type for `TypeId::of::<M>()` is `SubState<M>`.
impl RetainedBus {
    fn get<M>(&self) -> Option<&SubState<M>>
    where
        M: Send + 'static,
    {
        let state = self.subscriptions.get(&TypeId::of::<M>())?;
        Some(state.downcast_ref().unwrap())
    }

    fn get_mut<M>(&mut self) -> Option<&mut SubState<M>>
    where
        M: Send + 'static,
    {
        let state = self.subscriptions.get_mut(&TypeId::of::<M>())?;
        Some(state.downcast_mut().unwrap())
    }

    fn remove<M>(&mut self) -> Option<SubState<M>>
    where
        M: Send + 'static,
    {
        let ret = *self
            .subscriptions
            .remove(&TypeId::of::<M>())?
            .downcast::<SubState<M>>()
            .unwrap();

        Some(ret)
    }
}

fn entry_or_default<M>(subscriptions: &mut HashMap<TypeId, ErasedSubState>) -> &mut SubState<M>
where
    M: Send + 'static,
{
    let state = subscriptions
        .entry(TypeId::of::<M>())
        .or_insert_with(|| Box::new(SubState::<M>::default()));

    // As above, the value has this type.
    state.downcast_mut().unwrap()
}

struct SubState<M>
where
    M: Send + 'static,
{
    retained: Option<M>,
    recipients: HashMap<ActorId, Recipient<M>>,
}

impl<M> Default for SubState<M>
where
    M: Send + 'static,
{
    fn default() -> Self {
        Self {
            retained: None,
            recipients: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Publish<M> {
    pub message: M,
    pub retained: bool,
    /// Dropped when all actors have the message in their mailbox.
    pub undelivered: Option<Undelivered>,
}

impl<M> Publish<M> {
    /// Construct a new unretained publish.
    ///
    /// If there exists a retained message stored in the [`RetainedBus`] for this message type, it
    /// is neither updated nor cleared by this message.
    pub const fn unretained(m: M) -> Self {
        Self {
            message: m,
            retained: false,
            undelivered: None,
        }
    }

    /// Construct a new retained publish.
    ///
    /// It will update the retained message in the [`RetainedBus`].
    pub const fn retained(m: M) -> Self {
        Self {
            message: m,
            retained: true,
            undelivered: None,
        }
    }
}

impl<M> Message<Publish<M>> for RetainedBus
where
    M: BusMessage,
{
    type Reply = ();

    async fn handle(
        &mut self,
        Publish {
            message,
            retained,
            undelivered,
        }: Publish<M>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let outboxes = &mut self.outboxes;
        let state = entry_or_default::<M>(&mut self.subscriptions);

        if retained {
            state.retained = Some(message.clone());
        }

        state.recipients.retain(|id, recip| {
            // actor is dead (this is an expected case)
            if !recip.is_alive() {
                tracing::trace!(
                    ?id,
                    msgty = core::any::type_name::<M>(),
                    "actor gone, remove subscription"
                );
                outboxes.remove(id);
                return false;
            }

            let outbox = outboxes.entry(*id).or_insert_with(Outbox::new);
            outbox.push(message.clone(), recip, undelivered.clone());
            true
        });
    }
}

impl<M> Message<Register<M>> for RetainedBus
where
    M: BusMessage,
{
    type Reply = Option<Recipient<M>>;

    async fn handle(
        &mut self,
        Register(recip): Register<M>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.outboxes.retain(|_, outbox| outbox.is_open());
        let state = entry_or_default::<M>(&mut self.subscriptions);

        // Also to one that we know already: an actor that was restarted has the same id, and has
        // forgotten what it got before.
        if let Some(retained) = &state.retained {
            let outbox = self.outboxes.entry(recip.id()).or_insert_with(Outbox::new);
            outbox.push(retained.clone(), &recip, None);
        }

        state.recipients.insert(recip.id(), recip)
    }
}

/// Get the current retained value for type `M` (if any).
#[derive(Debug, Copy, Clone, Default)]
pub struct GetRetained<M>(PhantomData<M>);

impl<M> Message<GetRetained<M>> for RetainedBus
where
    M: Clone + Send + 'static,
{
    type Reply = Option<M>;

    async fn handle(
        &mut self,
        _: GetRetained<M>,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let state = self.get::<M>()?;
        let ret = state.retained.as_ref()?;

        Some(ret.clone())
    }
}

pub struct Unregister<M> {
    actor_id: ActorId,
    _phantom: PhantomData<M>,
}

impl<M> Unregister<M> {
    pub const fn new(id: ActorId) -> Self {
        Self {
            actor_id: id,
            _phantom: PhantomData,
        }
    }
}

impl<M> Message<Unregister<M>> for RetainedBus
where
    M: Send + 'static,
{
    type Reply = (Option<Recipient<M>>, Option<M>);

    async fn handle(
        &mut self,
        Unregister { actor_id, .. }: Unregister<M>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(state) = self.get_mut::<M>() else {
            return (None, None);
        };

        let ret = state.recipients.remove(&actor_id);

        let state = if state.recipients.is_empty() {
            self.remove::<M>().and_then(|state| state.retained)
        } else {
            None
        };

        (ret, state)
    }
}

#[cfg(test)]
mod test {
    use std::{collections::HashSet, sync::Arc, time::Duration};

    use bytes::Bytes;
    use kameo::actor::{ActorRef, Spawn};
    use tokio::{
        sync::{mpsc, oneshot, watch},
        time::timeout,
    };
    use ts_control::{Endpoint, EndpointType, StateUpdate};
    use ts_keys::NodeState;
    use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

    use super::*;
    use crate::{
        Env, direct::NewEndpoints, disco::SendDisco, outbox::Waiting,
        path_discoverer::PeerBestPath, peer_tracker::PeerState,
    };

    /// Ensure that the downcasts are of the correct types.
    #[test]
    fn basic() {
        type T = ();

        let mut bus = RetainedBus::default();

        let ent = entry_or_default::<T>(&mut bus.subscriptions);
        assert!(ent.retained.is_none());
        assert!(ent.recipients.is_empty());

        assert!(bus.get::<T>().is_some());
        assert!(bus.get_mut::<T>().is_some());

        let ent = bus.remove::<T>().unwrap();
        assert!(ent.retained.is_none());
        assert!(ent.recipients.is_empty());
    }

    #[tokio::test]
    async fn bus_basic() {
        let bus = RetainedBus::spawn_default();
        bus.wait_for_startup_result().await.unwrap();

        #[derive(kameo::Actor)]
        struct Dummy(Option<oneshot::Sender<()>>);

        #[kameo::messages]
        impl Dummy {
            #[message(ctx)]
            async fn test(&self, bus: ActorRef<RetainedBus>, ctx: &mut Context<Self, ()>) {
                bus.ask(Register(ctx.actor_ref().clone().recipient::<Test2>()))
                    .await
                    .unwrap();

                bus.tell(Publish::unretained(Test2)).try_send().unwrap();
            }

            #[message]
            fn test2(&mut self) {
                self.0.take().unwrap().send(()).unwrap();
            }
        }

        impl BusMessage for Test2 {
            const WAITING: Waiting = Waiting::Merge;
        }

        impl Clone for Test2 {
            fn clone(&self) -> Self {
                Self
            }
        }

        let (tx, rx) = oneshot::channel();
        let dummy = Dummy::spawn(Dummy(Some(tx)));
        dummy.ask(Test { bus: bus.clone() }).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .unwrap()
            .unwrap()
    }

    /// Gets messages, but only handles them when it may.
    #[derive(kameo::Actor)]
    struct Receiver {
        go: watch::Receiver<bool>,
        got: mpsc::UnboundedSender<Box<dyn Any + Send>>,
    }

    impl<M: Send + 'static> Message<M> for Receiver {
        type Reply = ();

        async fn handle(&mut self, message: M, _: &mut Context<Self, ()>) {
            self.go.wait_for(|&go| go).await.unwrap();
            self.got.send(Box::new(message)).unwrap();
        }
    }

    /// The other end of a [`Receiver`].
    struct Got {
        go: watch::Sender<bool>,
        got: mpsc::UnboundedReceiver<Box<dyn Any + Send>>,
        actor: ActorRef<Receiver>,
    }

    impl Got {
        fn start(go: bool) -> Self {
            let (go, going) = watch::channel(go);
            let (got_tx, got) = mpsc::unbounded_channel();
            let actor = Receiver::spawn(Receiver {
                go: going,
                got: got_tx,
            });
            Self { go, got, actor }
        }

        async fn next<M: 'static>(&mut self) -> M {
            let next = timeout(Duration::from_secs(5), self.got.recv()).await;
            *next.expect("nothing arrives").unwrap().downcast().unwrap()
        }

        /// Everything up to the first message that fits.
        async fn until<M: 'static>(&mut self, last: impl Fn(&M) -> bool) -> Vec<M> {
            let mut all = vec![];
            while !all.last().is_some_and(&last) {
                all.push(self.next().await);
            }
            all
        }
    }

    fn env() -> Env {
        Env::new(NodeState::generate())
    }

    /// Memory that a message holds. All copies of the message share it.
    struct Counted(#[expect(dead_code)] Arc<()>);

    impl AsRef<[u8]> for Counted {
        fn as_ref(&self) -> &[u8] {
            b"disco"
        }
    }

    fn packet(memory: &Arc<()>, number: u16) -> SendDisco {
        SendDisco {
            buf: Bytes::from_owner(Counted(memory.clone())),
            ep: DynEndpoint::udp(([192, 0, 2, 1], number).into()),
            ty: ts_disco_protocol::MessageType::Ping,
            asks: true,
            peer: None,
        }
    }

    fn endpoints(port: u16) -> NewEndpoints {
        NewEndpoints(Arc::new([Endpoint {
            endpoint: ([192, 0, 2, 1], port).into(),
            ty: EndpointType::Local,
        }]))
    }

    /// The most that may wait for one actor: in the queue for it, in its mailbox, and on the way between.
    const MOST: usize = 256 + 64 + 2;

    /// When too many wait, those of the peer with the most are dropped, and others' are not.
    #[tokio::test]
    async fn a_peer_with_many_packets_does_not_crowd_out_others() {
        let env = env();
        let stuck = Got::start(false);
        let mut healthy = Got::start(true);
        env.subscribe::<SendDisco>(&stuck.actor).await.unwrap();
        env.subscribe::<SendDisco>(&healthy.actor).await.unwrap();

        let [many, few] = [1, 2].map(|id| Some(ts_keys::DiscoPublicKey::from_bytes([id; 32])));
        let (loud, quiet) = (Arc::new(()), Arc::new(()));
        for number in 0..2000 {
            let of_few = number == 400;
            let mut packet = packet(if of_few { &quiet } else { &loud }, number);
            packet.peer = if of_few { few } else { many };
            env.publish_noretain(packet).await.unwrap();
            healthy.next::<SendDisco>().await;
        }
        assert_eq!(Arc::strong_count(&quiet), 2, "it still waits");
        assert!(Arc::strong_count(&loud) <= MOST + 1);
    }

    fn peer(id: u16) -> Option<ts_keys::DiscoPublicKey> {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&id.to_be_bytes());
        Some(ts_keys::DiscoPublicKey::from_bytes(key))
    }

    /// When many peers become active at once, each is sent pings and a call-me-maybe. If some of these are lost, so
    /// are those of the next rounds, which go to all at the same time, too, and the peers stay without a direct path.
    #[tokio::test]
    async fn a_round_of_messages_to_a_thousand_peers_arrives() {
        const PEERS: u16 = 1000;
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<SendDisco>(&slow.actor).await.unwrap();
        let memory = Arc::new(());
        for id in 0..PEERS {
            for number in 0..4 {
                let mut packet = packet(&memory, id * 4 + number);
                packet.peer = peer(id);
                env.publish_noretain(packet).await.unwrap();
            }
        }
        slow.go.send_replace(true);
        for number in 0..PEERS * 4 {
            let sent = slow.next::<SendDisco>().await;
            assert_eq!(sent.ep.as_udp().unwrap().port(), number);
        }
    }

    /// However many peers there are, none has more than its share waiting.
    #[tokio::test]
    async fn a_flood_from_many_peers_takes_limited_memory() {
        const PEERS: u16 = 100;
        let env = env();
        let stuck = Got::start(false);
        env.subscribe::<SendDisco>(&stuck.actor).await.unwrap();
        let memory = Arc::new(());
        for number in 0..20_000 {
            let mut packet = packet(&memory, number);
            packet.peer = peer(number % PEERS);
            env.publish_noretain(packet).await.unwrap();
        }
        // What the bus itself has, too, and each peer's share.
        let most = MOST + 65 + usize::from(PEERS) * 16;
        let waiting = Arc::strong_count(&memory) - 1;
        assert!(waiting <= most, "{waiting} messages wait");
    }

    #[tokio::test]
    async fn a_flood_takes_limited_memory_and_holds_up_nobody_else() {
        let env = env();
        let stuck = Got::start(false);
        let mut healthy = Got::start(true);
        env.subscribe::<SendDisco>(&stuck.actor).await.unwrap();
        env.subscribe::<SendDisco>(&healthy.actor).await.unwrap();

        let memory = Arc::new(());
        for number in 0..20_000 {
            let published = env.publish_noretain(packet(&memory, number));
            timeout(Duration::from_secs(5), published)
                .await
                .expect("the bus waits for an actor")
                .unwrap();
            healthy.next::<SendDisco>().await;
        }
        let waiting = Arc::strong_count(&memory) - 1;
        assert!(waiting <= MOST, "{waiting} messages wait");
    }

    /// Without waiting for anybody between the messages, so that the queue of the bus is tested, too.
    #[tokio::test]
    async fn a_burst_takes_limited_memory_and_the_newest_arrive() {
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<SendDisco>(&slow.actor).await.unwrap();

        let memory = Arc::new(());
        for number in 0..20_000 {
            let published = env.publish_noretain(packet(&memory, number));
            timeout(Duration::from_secs(5), published)
                .await
                .expect("the bus waits for an actor")
                .unwrap();
            // The bus itself has a queue for 64 messages, and one that it handles.
            let waiting = Arc::strong_count(&memory) - 1;
            assert!(waiting <= MOST + 65, "{waiting} messages wait");
        }

        slow.go.send_replace(true);
        let number = |sent: &SendDisco| sent.ep.as_udp().unwrap().port();
        let got = slow.until(|sent| number(sent) == 19_999).await;
        let newest = got.iter().rev().take(256).map(number);
        assert!(newest.eq((0..20_000).rev().take(256)));
    }

    #[tokio::test]
    async fn only_the_newest_state_waits() {
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<NewEndpoints>(&slow.actor).await.unwrap();
        for port in 1..=1000 {
            env.publish(endpoints(port)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        slow.go.send_replace(true);
        let port = |new: &NewEndpoints| new.0[0].endpoint.port();
        let got = slow.until(|new| port(new) == 1000).await;
        assert!(got.len() <= 64 + 3, "{} states waited", got.len());
        assert!(got.is_sorted_by_key(port));
    }

    /// They say what has changed, so none may get lost.
    #[tokio::test]
    async fn peer_changes_are_combined() {
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<Arc<PeerState>>(&slow.actor).await.unwrap();

        // Each peer comes, and the even ones go again. One of them comes back at the end.
        let change = async |id: u32, here: bool| {
            let (mut upserts, mut deletions) = (HashSet::new(), HashSet::new());
            (if here { &mut upserts } else { &mut deletions }).insert(PeerId(id));
            let state = PeerState { deletions, upserts };
            env.publish(Arc::new(state)).await.unwrap();
        };
        for id in 0..500 {
            change(id, true).await;
            if id % 2 == 0 {
                change(id, false).await;
            }
        }
        change(498, true).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        slow.go.send_replace(true);
        let mut here = HashSet::new();
        let mut waited = 0;
        loop {
            let state = slow.next::<Arc<PeerState>>().await;
            assert!(state.deletions.is_disjoint(&state.upserts));
            here.retain(|id| !state.deletions.contains(id));
            here.extend(&state.upserts);
            waited += 1;
            if here.contains(&PeerId(498)) && here.contains(&PeerId(499)) {
                break;
            }
        }
        assert!(waited <= 64 + 3, "{waited} changes waited");
        let odd = (0..500).filter(|id| id % 2 == 1 || *id == 498).map(PeerId);
        assert_eq!(here, odd.collect());
    }

    /// There is one for each peer, so one peer's doesn't replace that of another one.
    #[tokio::test]
    async fn the_newest_path_to_each_peer_waits() {
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<PeerBestPath>(&slow.actor).await.unwrap();
        let path = |peer, port: Option<u16>| {
            let ep = port.map(|port| {
                let ep = DynEndpoint::udp(([192, 0, 2, 1], port).into());
                (UnderlayTransportId::from(1), ep)
            });
            PeerBestPath {
                peer: PeerId(peer),
                ep,
                latency: None,
                small: false,
            }
        };
        for port in 1..=200 {
            for peer in 1..=5 {
                env.publish_noretain(path(peer, Some(port))).await.unwrap();
            }
        }
        for peer in 1..=5 {
            env.publish_noretain(path(peer, None)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        slow.go.send_replace(true);
        let mut paths = HashMap::new();
        let mut waited = 0;
        while paths.len() < 5 || paths.values().any(Option::is_some) {
            let path = slow.next::<PeerBestPath>().await;
            paths.insert(path.peer, path.ep);
            waited += 1;
        }
        assert!(waited <= 64 + 5 + 2, "{waited} paths waited");
    }

    /// A netmap update is neither skipped nor combined, so who publishes them has to wait.
    #[tokio::test]
    async fn every_netmap_update_arrives() {
        let env = env();
        let mut slow = Got::start(false);
        env.subscribe::<Arc<StateUpdate>>(&slow.actor)
            .await
            .unwrap();

        let update = |number: u16| {
            Arc::new(StateUpdate {
                derp: None,
                dns_config: None,
                ssh_policy: None,
                tailnet_lock: None,
                tailnet_lock_head: None,
                node: None,
                peer_update: None,
                ping: None,
                control_time: None,
                user_profiles: vec![],
                packetfilter: None,
                cap_grants: None,
                control_messages: None,
                pop_browser_url: Some(format!("http://localhost/{number}").parse().unwrap()),
                dial_plan: None,
                exit_node_filtered_set: None,
            })
        };
        let publisher = tokio::spawn(async move {
            for number in 1..=1000 {
                env.publish(update(number)).await.unwrap();
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!publisher.is_finished(), "all updates wait somewhere");

        slow.go.send_replace(true);
        for number in 1..=1000 {
            let update = slow.next::<Arc<StateUpdate>>().await;
            let url = update.pop_browser_url.as_ref().unwrap();
            assert_eq!(url.path(), format!("/{number}"));
        }
        publisher.await.unwrap();
    }

    /// Nothing is left of an actor that has stopped, and nobody waits for it.
    #[tokio::test]
    async fn a_stopped_actor_leaves_nothing_behind() {
        let env = env();
        let memory = Arc::new(());
        let stuck = Got::start(false);
        env.subscribe::<SendDisco>(&stuck.actor).await.unwrap();
        for _ in 0..1000 {
            env.publish_noretain(packet(&memory, 0)).await.unwrap();
        }
        stuck.actor.kill();
        stuck.actor.wait_for_shutdown().await;

        let freed = async {
            while Arc::strong_count(&memory) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(5), freed)
            .await
            .expect("its messages are still there");
    }
}
