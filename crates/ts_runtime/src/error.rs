use core::fmt::{Formatter, Write};

use kameo::{
    Actor,
    actor::{ActorRef, WeakActorRef},
    error::{HookError, Infallible, SendError},
};

pub(crate) trait ResultExt {
    type T;

    /// Attach actor info to this result if it's an error.
    fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Result<Self::T, Error>;
}

impl<T, E> ResultExt for Result<T, E>
where
    E: Into<Error>,
{
    type T = T;

    fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Result<T, Error> {
        self.map_err(|e| e.into().with_actor_info(aref))
    }
}

/// What a publish, ask or tell came to, where only its sending matters.
pub(crate) trait Sent {
    /// Whether it was sent. If not, it says so as [`Error::report`] does for the node of `env`.
    fn sent(self, env: &crate::env::Env, what: &str) -> bool;
}

impl<T> Sent for Result<T, Error> {
    fn sent(self, env: &crate::env::Env, what: &str) -> bool {
        match self {
            Ok(_) => true,
            Err(error) => {
                error.report(env, what);
                false
            }
        }
    }
}

/// Errors that may occur while executing or interacting with the runtime.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Error {
    /// Kind of error this is.
    pub kind: ErrorKind,

    /// Rust type name of sent message that caused the error.
    ///
    /// May not be populated if this was not generated as a result of sending a message.
    pub message_ty: Option<&'static str>,

    /// Actor to which the message was being sent (optional).
    ///
    /// May not be populated if either this wasn't from an actor message, or the actor ref
    /// wasn't available when the error was constructed.
    pub target_actor: Option<ActorInfo>,
}

impl Error {
    /// Whether the actor that a message was for, or the node's bus, has stopped.
    pub fn is_gone(&self) -> bool {
        self.kind == ErrorKind::ActorGone
    }

    /// Says that `what` failed, for the node of `env`: as an error, except where the other side has stopped
    /// ([`Self::is_gone`]) and that is no fault, and then at debug level only (#71). It is none once the node stops,
    /// when all its actors go in no set order, nor while it runs for actors that may rightly go then, such as a
    /// removed peer's. The node's bus, scheduler and registry live as long as the node: one gone while it runs has
    /// broken, and that is an error.
    pub(crate) fn report(&self, env: &crate::env::Env, what: &str) {
        if self.is_gone() && (env.stopping() || !self.went_to_the_node_itself()) {
            tracing::debug!(error = %self, "{what}: the other side has stopped");
        } else {
            tracing::error!(error = %self, "{what}");
        }
    }

    /// Whether it went to one of the actors that live as long as the node: its bus, scheduler or registry.
    fn went_to_the_node_itself(&self) -> bool {
        let node = [
            core::any::type_name::<crate::retained_bus::RetainedBus>(),
            core::any::type_name::<kameo_actors::scheduler::Scheduler>(),
            core::any::type_name::<crate::Registry>(),
        ];
        self.target_actor
            .is_some_and(|actor| node.contains(&actor.ty))
    }

    /// Attach information about a destination actor to this error.
    ///
    /// Typically, `aref` will be `&ActorRef`.
    pub fn with_actor_info(self, aref: impl Into<ActorInfo>) -> Self {
        Self {
            target_actor: Some(aref.into()),
            ..self
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        // format is "sending MESSAGE_TYPE to ACTOR: ERROR_DESC", the complexity is to account for
        // independently-optional fields

        if let Some(ty) = self.message_ty {
            write!(f, "sending {ty}")?;

            if self.target_actor.is_some() {
                f.write_char(' ')?;
            }
        }

        if let Some(actor) = &self.target_actor {
            write!(f, "{actor}")?;
        }

        if self.message_ty.is_some() || self.target_actor.is_some() {
            f.write_str(": ")?;
        }

        self.kind.fmt(f)
    }
}

impl core::error::Error for Error {}

impl<M, E> From<SendError<M, E>> for Error {
    fn from(err: SendError<M, E>) -> Self {
        Self {
            kind: err.into(),
            message_ty: Some(core::any::type_name::<M>()),
            target_actor: None,
        }
    }
}

impl<E> From<HookError<E>> for Error {
    fn from(value: HookError<E>) -> Self {
        match value {
            HookError::Error(_) => Self {
                kind: ErrorKind::ReplyErr,
                target_actor: None,
                message_ty: Some("ActorStartOrStop"),
            },
            HookError::Panicked(_) => Self {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: Some("ActorStartOrStop"),
            },
        }
    }
}

impl From<Infallible> for Error {
    fn from(_: Infallible) -> Self {
        unreachable!()
    }
}

/// Info about an actor that caused an error.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ActorInfo {
    /// The Rust type name of the actor.
    pub ty: &'static str,

    /// The actor's unique id.
    pub id: kameo::actor::ActorId,
}

impl<A> From<&ActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: &ActorRef<A>) -> Self {
        Self {
            ty: core::any::type_name::<A>(),
            id: aref.id(),
        }
    }
}

impl<A> From<ActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: ActorRef<A>) -> Self {
        Self::from(&aref)
    }
}

impl<A> From<&WeakActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: &WeakActorRef<A>) -> Self {
        Self {
            ty: core::any::type_name::<A>(),
            id: aref.id(),
        }
    }
}

impl<A> From<WeakActorRef<A>> for ActorInfo
where
    A: Actor,
{
    fn from(aref: WeakActorRef<A>) -> Self {
        Self::from(&aref)
    }
}

impl core::fmt::Display for ActorInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({})", self.ty, self.id)
    }
}

/// Kinds of errors that may occur while running the runtime.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// An actor that was expected to be available was unreachable, probably because it
    /// either panicked or exited. It's unlikely this operation can be retried successfully.
    ActorGone,

    /// The actor replied with an error.
    ReplyErr,

    /// The target actor's mailbox was full.
    MailboxFull,

    /// An operation timed out.
    Timeout,
}

impl core::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ActorGone => write!(f, "expected actor is unreachable"),
            Self::ReplyErr => write!(f, "actor replied with an error"),
            Self::MailboxFull => write!(f, "actor's mailbox was full"),
            Self::Timeout => write!(f, "operation timed out"),
        }
    }
}

impl<M, E> From<SendError<M, E>> for ErrorKind {
    fn from(err: SendError<M, E>) -> Self {
        match err {
            SendError::ActorNotRunning(_) | SendError::ActorStopped => ErrorKind::ActorGone,
            SendError::HandlerError(_) => ErrorKind::ReplyErr,
            SendError::MailboxFull(..) => ErrorKind::MailboxFull,
            SendError::Timeout(_) => ErrorKind::Timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use kameo::actor::Spawn as _;
    use ts_keys::NodeState;

    use super::Sent as _;
    use crate::{env::Env, test_util::logged};

    /// What a publish to `env`'s bus logs, once the bus has stopped.
    async fn publish_to_a_stopped_bus(env: &Env) -> String {
        logged(tracing::Level::DEBUG, async {
            assert!(
                !env.publish(crate::direct::LocalPort(1))
                    .await
                    .sent(env, "publishing a number")
            );
        })
        .await
    }

    fn lines(log: &str, level: &str) -> usize {
        log.lines()
            .filter(|line| line.contains(level) && line.contains("publishing a number"))
            .count()
    }

    /// The bus lives as long as the node: gone while the node runs, it has broken, which is an error; gone once the
    /// node stops, it is not (#71).
    #[tokio::test]
    async fn a_bus_gone_is_an_error_unless_the_node_stops() {
        let env = Env::new(NodeState::generate());
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;

        let running = publish_to_a_stopped_bus(&env).await;
        assert_eq!(
            (lines(&running, "ERROR"), lines(&running, "DEBUG")),
            (1, 0),
            "{running}"
        );
        env.begin_stop();
        let stopping = publish_to_a_stopped_bus(&env).await;
        assert_eq!(
            (lines(&stopping, "ERROR"), lines(&stopping, "DEBUG")),
            (0, 1),
            "{stopping}"
        );
    }

    /// A peer's actor, say: it may rightly go while the node runs.
    #[derive(kameo::Actor)]
    struct Peer;

    impl kameo::message::Message<()> for Peer {
        type Reply = ();

        async fn handle(&mut self, _: (), _: &mut kameo::message::Context<Self, Self::Reply>) {}
    }

    /// An actor that may rightly go while the node runs, as a removed peer's does, is no fault when it has gone.
    #[tokio::test]
    async fn another_actor_gone_while_the_node_runs_is_no_error() {
        let env = Env::new(NodeState::generate());
        let peer = Peer::spawn(Peer);
        peer.stop_gracefully().await.unwrap();
        peer.wait_for_shutdown().await;
        let log = logged(tracing::Level::DEBUG, async {
            let told = peer.tell(()).await.map_err(super::Error::from);
            assert!(!told.sent(&env, "publishing a number"));
        })
        .await;
        assert_eq!(
            (lines(&log, "ERROR"), lines(&log, "DEBUG")),
            (0, 1),
            "{log}"
        );
    }

    /// A node that stops because its last handle goes is marked as stopping first.
    #[test]
    fn a_stop_mark_dropped_marks_the_node_as_stopping() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let env = Env::new(NodeState::generate());
            let mark = env.stop_mark();
            assert!(!env.stopping());
            drop(mark);
            assert!(env.stopping());
        });
    }
}
