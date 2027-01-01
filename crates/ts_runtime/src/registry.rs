use core::{
    any::{Any, TypeId, type_name},
    marker::PhantomData,
};
use std::collections::{HashMap, HashSet};

use kameo::{
    Reply,
    actor::{ActorRef, Spawn, WeakActorRef},
    error::{Infallible, SendError},
    message::{Context, Message},
    reply::{BoxReplySender, DelegatedReply},
};
use smol_str::SmolStr;

/// Name for a canonical actor instance.
const CANONICAL: SmolStr = SmolStr::new_static("__canonical__");

/// Complete identifier for an actor registration: the actor type and the user-provided name string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Id {
    actor_ty: TypeId,
    name: SmolStr,
}

impl Id {
    fn new<A>(name: Option<SmolStr>) -> Self
    where
        A: Any,
    {
        match name {
            Some(name) => Self::named::<A>(name),
            None => Self::canonical::<A>(),
        }
    }

    const fn canonical<A>() -> Self
    where
        A: Any,
    {
        Self {
            actor_ty: TypeId::of::<A>(),
            name: CANONICAL,
        }
    }

    const fn named<A>(name: SmolStr) -> Self
    where
        A: Any,
    {
        Self {
            actor_ty: TypeId::of::<A>(),
            name,
        }
    }
}

/// [`WeakActorRef`] with erased actor type.
pub type ErasedWeakRef = Box<dyn Any + Send>;

/// An actor registry which itself runs as an actor and provides naming service for the tuple
/// `(actor_type, name)`.
///
/// # Names
///
/// When you communicate with this registry, you always explicitly name the type of actor you're
/// talking about as well as the user-provided string name. This is an affordance for type-safety;
/// kameo doesn't support fully type-erased actor references or message handlers. As a consequence,
/// names are permitted to overlap between actors of different types, as there can't be a collision
/// between them.
///
/// The conventional structure of names in this registry includes the idea of a "canonical" actor
/// which is unique. For actors expected to run as singletons or to have a single special instance,
/// the `new` function on any of the message types addresses this canonical instance. The canonical
/// name isn't privileged in any other way (e.g. the registry doesn't prevent you from spawning
/// named actors if there's a canonical one), it's just a conventional, easily-addressed name for a
/// special actor if you have one.
///
/// # Liveness
///
/// This registry does not keep actors alive; all refs are held weakly.
///
/// # Comparison to [`kameo::registry`]
///
/// We're not using the singleton [`kameo::registry::ACTOR_REGISTRY`] because it's at global scope,
/// but we need naming services to be scoped to each instance of a tailscale runtime. Rather than
/// dealing with namespace prefixes, we just run a per-runtime registry.
///
/// We don't use [`kameo::registry::ActorRegistry`] for the per-runtime registry because it doesn't
/// have any built-in synchronization, is hard to customize, and requires manual downcasting on the
/// part of the user, despite the fact that the contained actor refs are only usable if you know
/// what kind of messages they can handle (i.e. you essentially must know the actor type a priori).
#[derive(Default)]
pub struct Registry {
    actors: HashMap<Id, ErasedWeakRef>,
    pending_lookups: HashMap<Id, Vec<BoxReplySender>>,
    /// Those that won't be registered again, see [`Ended`].
    ended: HashSet<Id>,
}

impl kameo::Actor for Registry {
    type Args = ();
    type Error = Infallible;

    async fn on_start(_args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self::default())
    }
}

/// Request to register an actor with a given name.
///
/// The registry replies with the [`WeakActorRef`] of an actor that was already registered in this
/// name if there was one.
pub struct Register<A>
where
    A: kameo::Actor,
{
    id: Id,
    aref: WeakActorRef<A>,
}

impl<A> Register<A>
where
    A: kameo::Actor + Any,
{
    /// Construct a register request for the actor of type `A` with the specified `name`, if given,
    /// or the canonical actor if not.
    pub fn new(name: Option<SmolStr>, aref: &ActorRef<A>) -> Self {
        Self {
            id: Id::new::<A>(name),
            aref: aref.downgrade(),
        }
    }
}

impl<A> Message<Register<A>> for Registry
where
    A: kameo::Actor + Any,
{
    type Reply = Option<ErasedWeakRef>;

    async fn handle(
        &mut self,
        msg: Register<A>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Option<ErasedWeakRef> {
        if let Some(pending) = self.pending_lookups.remove(&msg.id) {
            for sender in pending {
                drop(sender.send(Ok(Box::new(Some(msg.aref.clone())))));
            }
        }

        self.actors.insert(msg.id, Box::new(msg.aref))
    }
}

/// Request to unregister an actor for a given name.
///
/// The registry replies with the [`WeakActorRef`] of the unregistered actor if there was one.
pub struct Unregister<A>(Id, PhantomData<A>);

impl<A> Unregister<A>
where
    A: Any,
{
    /// Unregister an actor of type `A` if it exists in the registry. If `name` is `None`, the
    /// canonical actor is unregistered.
    pub fn new(name: Option<SmolStr>) -> Self {
        Self(Id::new::<A>(name), PhantomData)
    }
}

impl<A> Message<Unregister<A>> for Registry
where
    A: kameo::Actor,
{
    type Reply = Option<WeakActorRef<A>>;

    async fn handle(
        &mut self,
        msg: Unregister<A>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Option<WeakActorRef<A>> {
        let previous = self.actors.remove(&msg.0)?;
        *previous.downcast().unwrap()
    }
}

/// Says that an actor has stopped and no other will take its name, so that nobody waits for one: lookups that do are
/// answered with `None`, those of the past and of the future.
pub struct Ended<A>(Id, PhantomData<A>);

impl<A> Ended<A>
where
    A: Any,
{
    /// The actor of type `A` with the given `name`, or the canonical one if `name` is `None`, has ended.
    pub fn new(name: Option<SmolStr>) -> Self {
        Self(Id::new::<A>(name), PhantomData)
    }
}

impl<A> Message<Ended<A>> for Registry
where
    A: kameo::Actor,
{
    type Reply = ();

    async fn handle(&mut self, msg: Ended<A>, _ctx: &mut Context<Self, Self::Reply>) {
        for sender in self.pending_lookups.remove(&msg.0).unwrap_or_default() {
            drop(sender.send(Ok(Box::new(None::<WeakActorRef<A>>))));
        }
        self.ended.insert(msg.0);
    }
}

pub struct Lookup<A> {
    id: Id,
    wait: bool,
    _phantom: PhantomData<A>,
}

impl<A> Lookup<A>
where
    A: Any,
{
    /// Look up the actor with the given `name`, or the canonical actor if `name` is `None`.
    pub fn new(name: Option<SmolStr>) -> Self {
        Self {
            id: Id::new::<A>(name),
            wait: false,
            _phantom: PhantomData,
        }
    }

    /// Wait until an actor is registered with the given name, or it is known that none will be ([`Ended`]).
    pub const fn wait(mut self, wait: bool) -> Self {
        self.wait = wait;
        self
    }
}

impl<A> Message<Lookup<A>> for Registry
where
    A: kameo::Actor,
{
    type Reply = DelegatedReply<Option<WeakActorRef<A>>>;

    async fn handle(
        &mut self,
        msg: Lookup<A>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (deleg, sender) = ctx.reply_sender();

        if let Some(sender) = sender {
            let aref = self
                .actors
                .get(&msg.id)
                .map(|x| x.downcast_ref::<WeakActorRef<A>>().unwrap())
                // Who waits needs one that answers, not one that has just stopped.
                .filter(|x| !msg.wait || x.upgrade().is_some_and(|actor| actor.is_alive()))
                .cloned();

            match (&aref, msg.wait && !self.ended.contains(&msg.id)) {
                (Some(_), _) | (_, false) => {
                    sender.send(aref);
                }
                (None, true) => {
                    self.pending_lookups
                        .entry(msg.id)
                        .or_default()
                        .push(sender.boxed());
                }
            }
        };

        deleg
    }
}

/// Request to ensure a given actor exists in the registry.
///
/// If the actor doesn't exist, it'll be created with the args produced by the contained function.
/// The reply type is whether an actor was created and the ref to the actor.
pub struct Ensure<A, F, Fut> {
    id: Id,
    create: F,
    _phantom: PhantomData<(A, Fut)>,
}

impl<A, F, Fut> Ensure<A, F, Fut> {
    /// Construct an [`Ensure`] message.
    pub fn new(name: Option<SmolStr>, mk_args: F) -> Self
    where
        A: Any,
    {
        Self {
            id: Id::new::<A>(name),
            create: mk_args,
            _phantom: PhantomData,
        }
    }
}

impl<A, F, Fut> Message<Ensure<A, F, Fut>> for Registry
where
    A: kameo::Actor,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = A::Args> + Send + 'static,
{
    type Reply = (bool, ActorRef<A>);

    async fn handle(
        &mut self,
        msg: Ensure<A, F, Fut>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> (bool, ActorRef<A>) {
        if let Some(aref) = self.actors.get(&msg.id) {
            return (false, aref.downcast_ref().cloned().unwrap());
        }

        let args = (msg.create)().await;
        let aref = A::spawn(args);

        self.actors.insert(msg.id, Box::new(aref.downgrade()));

        (true, aref)
    }
}

/// Request to forward a message of type `M` to an actor of type `A` under a particular registered
/// name.
pub struct Forward<A, M> {
    id: Id,
    message: M,
    _phantom: PhantomData<A>,
}

impl<A, M> Forward<A, M>
where
    A: Any,
{
    /// Construct a new [`Forward`] for the message `M`.
    pub fn new(name: Option<SmolStr>, m: M) -> Self {
        Self {
            id: Id::new::<A>(name),
            message: m,
            _phantom: PhantomData,
        }
    }
}

/// Result of handling an `M` with the reply type `R`, or why it couldn't be delivered.
pub type ForwardResult<M, R> = Result<<R as Reply>::Ok, SendError<M, <R as Reply>::Error>>;

impl<A, M> Message<Forward<A, M>> for Registry
where
    A: Message<M>,
    M: Send + 'static,
{
    type Reply = DelegatedReply<ForwardResult<M, A::Reply>>;

    #[tracing::instrument(skip_all, fields(msgty = type_name::<M>(), actor = type_name::<A>(), name = %msg.id.name
    ))]
    async fn handle(
        &mut self,
        msg: Forward<A, M>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();

        let aref = self
            .actors
            .get(&msg.id)
            .and_then(|aref| aref.downcast_ref::<WeakActorRef<A>>().unwrap().upgrade());
        let Some(aref) = aref else {
            tracing::trace!("actor not found or dead");
            if let Some(reply) = reply {
                reply.send(Err(SendError::ActorNotRunning(msg.message)));
            }
            return delegated;
        };

        // Don't use kameo's `forward` or `try_forward`: they panic if the actor has stopped or its
        // mailbox is full (tqwewe/kameo#307), which would take the whole runtime down.
        let mut deliver = Box::pin(tokio::task::unconstrained(async move {
            match reply {
                Some(reply) => {
                    let result = aref.ask(msg.message).await;
                    reply.send(result);
                }
                None => {
                    if let Err(e) = aref.tell(msg.message).await {
                        tracing::trace!(error = ?e, "forward error");
                    }
                }
            }
        }));

        // The first poll puts the message into the mailbox, or in line for a place there. This keeps
        // the messages in order without blocking the registry. It only does so reliably if tokio
        // can't interrupt it for using up its budget, hence `unconstrained`.
        if futures::poll!(&mut deliver).is_pending() {
            tokio::spawn(deliver);
        }

        delegated
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kameo::mailbox;
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    /// Passes on the numbers that it gets, after it was told to begin.
    struct Slow(mpsc::UnboundedSender<u32>);

    impl kameo::Actor for Slow {
        type Args = (mpsc::UnboundedSender<u32>, oneshot::Receiver<()>);
        type Error = Infallible;

        async fn on_start(
            (numbers, begin): Self::Args,
            _: ActorRef<Self>,
        ) -> Result<Self, Infallible> {
            begin.await.unwrap();
            Ok(Self(numbers))
        }
    }

    impl Message<u32> for Slow {
        type Reply = u32;

        async fn handle(&mut self, number: u32, _: &mut Context<Self, u32>) -> u32 {
            self.0.send(number).unwrap();
            number * 2
        }
    }

    #[tokio::test]
    async fn full_queue_delays_messages() {
        let (numbers, mut arrived) = mpsc::unbounded_channel();
        let (begin, begun) = oneshot::channel();
        let slow = Slow::spawn_with_mailbox((numbers, begun), mailbox::bounded(2));
        let registry = Registry::spawn(());
        registry.ask(Register::new(None, &slow)).await.unwrap();

        for number in 0..10 {
            let message = Forward::<Slow, _>::new(None, number);
            registry.tell(message).await.unwrap();
        }
        let answer = tokio::spawn({
            let registry = registry.clone();
            async move { registry.ask(Forward::<Slow, _>::new(None, 10_u32)).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(registry.is_alive());

        begin.send(()).unwrap();
        for number in 0..=10 {
            assert_eq!(arrived.recv().await, Some(number));
        }
        assert_eq!(answer.await.unwrap().unwrap(), 20);
    }

    #[tokio::test]
    async fn stopped_actor_returns_the_message() {
        let (numbers, _arrived) = mpsc::unbounded_channel();
        let (begin, begun) = oneshot::channel();
        let slow = Slow::spawn((numbers, begun));
        let registry = Registry::spawn(());
        registry.ask(Register::new(None, &slow)).await.unwrap();
        begin.send(()).unwrap();
        slow.stop_gracefully().await.unwrap();
        slow.wait_for_shutdown().await;

        // `slow` is still referenced here, so the registry finds it.
        let result = registry.ask(Forward::<Slow, _>::new(None, 1_u32)).await;
        assert!(matches!(
            result,
            Err(SendError::HandlerError(SendError::ActorNotRunning(1)))
        ));
        assert!(registry.is_alive());
    }
}
