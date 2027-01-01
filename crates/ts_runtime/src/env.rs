use core::any::Any;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use kameo::{
    Reply,
    actor::{ActorRef, Spawn, WeakActorRef},
    error::SendError,
    message::{Context, Message},
    reply::{DelegatedReply, ForwardedReply},
};
use kameo_actors::scheduler::Scheduler;
use smol_str::SmolStr;
use tokio::sync::mpsc;
use ts_disco_protocol::{MessageType, SharedKey};
use ts_keys::DiscoPublicKey;
use ts_kv_store::Owner;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{
    Error, ErrorKind,
    dataplane::IncomingDiscoMsg,
    disco::{Disco, SendDisco},
    disco_lines::DiscoLines,
    error::ResultExt,
    kv,
    netmon::NetworkWatch,
    outbox::{BusMessage, Waiting},
    registry,
    registry::{ErasedWeakRef, Forward, Registry},
    retained_bus::{Publish, RetainedBus},
};

/// How many shared keys are kept: more than the peers of all but the largest tailnets.
const MAX_DISCO_SHARED: usize = 4096;

#[derive(Clone)]
pub struct Env {
    pub bus: ActorRef<RetainedBus>,
    pub scheduler: ActorRef<Scheduler>,
    pub registry: ActorRef<Registry>,

    pub keys: Arc<ts_keys::NodeState>,
    /// For tasks that hold connections. Actors can subscribe to [`State`][crate::netmon::State].
    pub network: NetworkWatch,
    /// The [`SharedKey`] with each peer that disco messages came from or went to.
    disco_shared: Arc<Mutex<HashMap<DiscoPublicKey, Arc<SharedKey>>>>,
    /// The ways of disco messages that don't take the bus.
    pub disco_lines: Arc<DiscoLines>,

    /// The login names of the users whose devices are heard, from [`Config::allowed_users`][crate::Config]; `None` for
    /// all devices.
    pub allowed_users: Option<Arc<[String]>>,

    notifier: ts_kv_store_kameo::Notifier<kv::KvStore>,
    /// Whether the node is stopping, from [`Runtime::stop`][crate::Runtime::stop] on.
    stopping: Arc<AtomicBool>,
}

/// Marks its node as stopping when it is dropped, for a node that stops because its last handle goes rather than
/// by [`Runtime::stop`][crate::Runtime::stop]: its actors stop then too, in no set order (#71). Drop it before the
/// node's last [`ActorRef`].
#[derive(kameo::Reply)]
pub struct StopMark(Arc<AtomicBool>);

impl Drop for StopMark {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Env {
    pub fn new(keys: ts_keys::NodeState) -> Self {
        let notifier = ts_kv_store_kameo::Notifier::new();
        Self {
            bus: RetainedBus::spawn_default(),
            scheduler: Scheduler::spawn_default(),
            registry: Registry::spawn_default(),
            keys: Arc::new(keys),
            network: Default::default(),
            disco_shared: Default::default(),
            disco_lines: Default::default(),
            allowed_users: None,
            notifier,
            stopping: Default::default(),
        }
    }

    /// Whether the node is stopping: what then finds another part gone is no fault (#71).
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }

    /// From now on, the node is stopping.
    pub(crate) fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// What marks the node as stopping once it is dropped.
    pub(crate) fn stop_mark(&self) -> StopMark {
        StopMark(self.stopping.clone())
    }

    /// What encrypts disco messages from and to a peer. Only ask for peers: it is kept.
    pub fn disco_shared(&self, peer: &DiscoPublicKey) -> Arc<SharedKey> {
        let mut known = self
            .disco_shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(key) = known.get(peer) {
            return key.clone();
        }
        // Every start of a peer has a new key, and nobody says when the old one is done.
        if known.len() >= MAX_DISCO_SHARED {
            known.clear();
        }
        let key = Arc::new(SharedKey::new(&self.keys.disco_keys.private, peer));
        known.insert(*peer, key.clone());
        key
    }

    /// A disco message of ours to a peer.
    pub fn disco_packet<Msg>(
        &self,
        payload_size: usize,
        peer: &DiscoPublicKey,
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
        let ours = self.keys.disco_keys.public;
        Disco::seal(payload_size, ours, &self.disco_shared(peer), f)
    }

    /// Sends a disco message: straight to the direct transport, or for a peer behind DERP to who has the connections
    /// to it.
    pub async fn send_disco(&self, msg: SendDisco) -> Result<(), Error> {
        if msg.ep.as_derp().is_some() {
            return self.publish_noretain(msg).await;
        }
        self.disco_lines.send(msg);
        Ok(())
    }

    /// Gives a disco message from a peer, already opened, to those that need it.
    pub async fn disco_arrived(&self, msg: IncomingDiscoMsg) -> Result<(), Error> {
        let ty = msg.packet.get().ty();
        let to_answer = matches!(ty, Some(MessageType::Ping | MessageType::CallMeMaybe));
        // A call-me-maybe gets to the peer's actor from the one that answers, which limits how many do.
        if matches!(ty, Some(MessageType::Ping | MessageType::Pong)) {
            self.disco_lines.to_peer(self.kv_store(), &msg);
        }
        // What isn't between the peers alone is the relay manager's.
        let relayed = msg.sender.as_udp_relay().is_some();
        if relayed || !(to_answer || ty == Some(MessageType::Pong)) {
            self.publish_noretain(msg.clone()).await?;
        }
        if to_answer {
            self.disco_lines.answer(msg);
        }
        Ok(())
    }

    pub fn kv_store(&self) -> &Arc<kv::KvStore> {
        self.notifier.store()
    }

    /// Stops the store's notifications, once the actors that get them have stopped. Supervisors keep their
    /// children's arguments, which hold an `Env`, so the store may outlive the runtime.
    pub fn stop_notifications(&self) {
        self.notifier.stop();
    }

    pub fn subscribe_store<D: ts_kv_store_kameo::TableBound<kv::KvStore>>(
        &self,
        actor: &ActorRef<impl ts_kv_store_kameo::MessageBound<kv::Notification>>,
        owner: Owner,
    ) {
        self.notifier.subscribe_and_notify::<D>(actor, owner)
    }

    pub async fn subscribe<M>(&self, slf: &ActorRef<impl Message<M>>) -> Result<(), Error>
    where
        M: BusMessage,
    {
        self.bus
            .tell(crate::retained_bus::Register(slf.clone().recipient::<M>()))
            .await
            .with_actor_info(&self.bus)?;

        Ok(())
    }

    /// Sends a message to all actors that have [subscribed][Self::subscribe] to its type, and to those that
    /// do so later.
    ///
    /// Its type decides whether it may be merged with another one or dropped if an actor is slow, see
    /// [`BusMessage`].
    pub async fn publish<M: BusMessage>(&self, msg: M) -> Result<(), Error> {
        self.send(Publish::retained(msg)).await
    }

    /// As [`Self::publish`], but only to the actors that have subscribed already.
    pub async fn publish_noretain<M: BusMessage>(&self, msg: M) -> Result<(), Error> {
        self.send(Publish::unretained(msg)).await
    }

    async fn send<M: BusMessage>(&self, mut publish: Publish<M>) -> Result<(), Error> {
        let (undelivered, mut delivered) = mpsc::channel(1);
        publish.undelivered = (M::WAITING == Waiting::Block).then_some(undelivered);
        self.bus.tell(publish).await.with_actor_info(&self.bus)?;

        // Nothing is ever sent: this ends when the last copy of `undelivered` is gone.
        delivered.recv().await;
        Ok(())
    }

    /// Register an actor in the registry under the specified `name`. If `None`, the actor is
    /// registered as the canonical actor of type `A`.
    ///
    /// If the return value is `Ok(Some(_))`, this registration replaced an existing registration
    /// for the same name. The actor ref is erased, meaning that you must try to downcast it to a
    /// `WeakActorRef<B>` for some actor type `B` if you need an `ActorRef` to send messages to.
    pub async fn register<A>(
        &self,
        name: Option<SmolStr>,
        slf: &ActorRef<A>,
    ) -> Result<Option<ErasedWeakRef>, Error>
    where
        A: kameo::Actor,
    {
        self.registry
            .ask(registry::Register::new(name, slf))
            .await
            .with_actor_info(&self.registry)
    }

    /// Look up an actor in the registry.
    pub async fn lookup_opt<A>(
        &self,
        name: Option<SmolStr>,
    ) -> Result<Option<WeakActorRef<A>>, Error>
    where
        A: kameo::Actor + Any,
    {
        let aref = self
            .registry
            .ask(registry::Lookup::<A>::new(name))
            .await
            .with_actor_info(&self.registry)?;

        Ok(aref)
    }

    /// Look up an actor in the registry.
    ///
    /// Reports an error if the actor is in the registry but dead.
    pub async fn lookup<A>(&self, name: Option<SmolStr>) -> Result<ActorRef<A>, Error>
    where
        A: kameo::Actor + Any,
    {
        let aref = self.lookup_opt::<A>(name).await?;
        self.resolve_aref(aref)
    }

    /// Ensure the given actor exists in the registry.
    ///
    /// If it doesn't, create the actor using the given function to populate its args.
    pub async fn ensure<A, F, Fut>(
        &self,
        name: Option<SmolStr>,
        args_builder: F,
    ) -> Result<(bool, ActorRef<A>), Error>
    where
        A: kameo::Actor,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = A::Args> + Send + 'static,
    {
        let (created, aref) = self
            .registry
            .ask(registry::Ensure::new(name, args_builder))
            .await?;

        Ok((created, aref))
    }

    /// Send an ask to an actor in the registry.
    ///
    /// # Parameters
    ///
    /// - `name`: the name of the actor to send the message to. If `None`, uses the canonical actor.
    /// - `msg`: the message to send.
    /// - `wait`: whether to wait for the actor to be registered if it's not present in the
    ///   registry.
    pub async fn ask<A, M>(
        &self,
        name: Option<SmolStr>,
        mut msg: M,
        wait: bool,
    ) -> Result<<A::Reply as kameo::Reply>::Ok, Error>
    where
        A: Message<M> + Any,
        M: Send + 'static,
    {
        let mk_forward = |msg| Forward::<A, _>::new(name.clone(), msg);

        // If we aren't waiting, this just looks like `return self.registry.ask(forward).await?`
        //
        // If we are, the idea is to prefer to use `registry::Forward` to do both the lookup and
        // forward steps inside the registry (atomically from the rest of the system's perspective).
        // We could do them here, but there could be a race in between (we wouldn't know if the
        // ActorRef for a given name is still alive and owning the name by the time we call it). If
        // the forward fails, we use a lookup to determine if there has been activity on the name,
        // but we throw away the result and just retry the forward for the previously discussed
        // reasons.
        loop {
            let result = self.registry.ask(mk_forward(msg)).await;

            match result {
                Ok(x) => return Ok(x),
                Err(SendError::HandlerError(SendError::ActorNotRunning(m))) if wait => msg = m,
                Err(SendError::HandlerError(e)) => {
                    return Err(e).with_actor_info(&self.registry);
                }
                // The registry itself has stopped, for example because the runtime shuts down.
                Err(e) => return Err(e).with_actor_info(&self.registry),
            }

            tracing::trace!("in ask: actor not available, wait until register");
            self.wait::<A>(name.clone()).await?;
        }
    }

    /// Send a tell to an actor in the registry.
    ///
    /// The result provides no feedback about whether the actor was running or not.
    pub async fn tell<A, M>(&self, name: Option<SmolStr>, msg: M) -> Result<(), Error>
    where
        A: Message<M> + Any,
        M: Send + 'static,
    {
        self.registry
            .tell(Forward::<A, _>::new(name, msg))
            .await
            .with_actor_info(&self.registry)
    }

    /// Forward a message to an actor through the registry.
    pub async fn forward<A, M>(
        &self,
        ctx: &mut Context<impl kameo::Actor, impl Reply>,
        name: Option<SmolStr>,
        msg: M,
    ) -> RegForwarded<A, M>
    where
        A: Message<M> + Any,
        M: Send + 'static,
    {
        ctx.forward(&self.registry, Forward::<A, M>::new(name, msg))
            .await
    }

    /// Wait for a specific actor of type `A` to appear in the registry.
    ///
    /// Reports an error if it has ended for good ([`Env::ended`]).
    pub async fn wait<A>(&self, name: Option<SmolStr>) -> Result<(), Error>
    where
        A: kameo::Actor,
    {
        let found = self
            .registry
            .ask(registry::Lookup::<A>::new(name).wait(true))
            .await
            .with_actor_info(&self.registry)?;

        match found {
            Some(_) => Ok(()),
            None => Err(self.not_registered()),
        }
    }

    /// Says that the actor of type `A` has stopped and won't be started again, so nobody waits for it.
    pub async fn ended<A>(&self, name: Option<SmolStr>) -> Result<(), Error>
    where
        A: kameo::Actor,
    {
        self.registry
            .tell(registry::Ended::<A>::new(name))
            .await
            .with_actor_info(&self.registry)
    }

    fn not_registered(&self) -> Error {
        Error {
            kind: ErrorKind::ActorGone,
            message_ty: Some("Lookup"),
            target_actor: Some((&self.registry).into()),
        }
    }

    fn resolve_aref<A>(&self, aref: Option<WeakActorRef<A>>) -> Result<ActorRef<A>, Error>
    where
        A: kameo::Actor,
    {
        let aref = aref.ok_or_else(|| self.not_registered())?;

        let aref = aref.upgrade().ok_or_else(|| Error {
            kind: ErrorKind::ActorGone,
            message_ty: None,
            target_actor: Some((&aref).into()),
        })?;

        Ok(aref)
    }
}

pub type RegForwarded<A, M> = ForwardedReply<
    Forward<A, M>,
    DelegatedReply<registry::ForwardResult<M, <A as Message<M>>::Reply>>,
>;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(kameo::Actor)]
    struct Target;

    impl Message<u32> for Target {
        type Reply = u32;

        async fn handle(&mut self, number: u32, _: &mut Context<Self, u32>) -> u32 {
            number
        }
    }

    #[tokio::test]
    async fn ask_reports_a_stopped_registry() {
        let env = Env::new(ts_keys::NodeState::generate());
        env.registry.kill();
        env.registry.wait_for_shutdown().await;

        for wait in [false, true] {
            let error = env.ask::<Target, _>(None, 1_u32, wait).await.unwrap_err();
            assert_eq!(error.kind, ErrorKind::ActorGone);
        }
    }

    /// Nobody waits for an actor that has ended for good, neither who waits already nor who comes later.
    #[tokio::test]
    async fn nobody_waits_for_an_actor_that_has_ended() {
        let env = Env::new(ts_keys::NodeState::generate());
        let target = Target::spawn(Target);
        env.register(None, &target).await.unwrap();
        target.kill();
        target.wait_for_shutdown().await;

        let limit = core::time::Duration::from_secs(5);
        let ask = || tokio::time::timeout(limit, env.ask::<Target, _>(None, 1_u32, true));
        let mut early = Box::pin(ask());
        // Both of its requests are with the registry when this is over.
        let short = core::time::Duration::from_millis(200);
        assert!(tokio::time::timeout(short, &mut early).await.is_err());

        env.ended::<Target>(None).await.unwrap();
        for asked in [early.await, ask().await] {
            let error = asked.expect("still waits").unwrap_err();
            assert_eq!(error.kind, ErrorKind::ActorGone);
        }
    }
}
