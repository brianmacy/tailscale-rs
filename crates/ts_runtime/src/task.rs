use core::{marker::PhantomData, ops::ControlFlow, panic::AssertUnwindSafe, pin::Pin};

use futures::FutureExt;
use kameo::{
    actor::{ActorId, ActorRef, WeakActorRef},
    error::{ActorStopReason, Infallible},
    message::{Context, Message},
};
use tokio_util::task::AbortOnDropHandle;

/// An actor that runs a future and is associated bidirectionally with its lifecycle: the actor
/// dying stops the task, and the task dying kills the actor.
///
/// To support background tasks, [`Task`] holds its own [`ActorRef`] -- it doesn't die if you don't
/// hold a reference to it.
///
/// Kameo doesn't natively provide functionality for this -- [`ActorRef::attach_stream`] is the
/// closest thing, but it doesn't fit the mental model of a background task that doesn't necessarily
/// produce messages. So instead this is a thin wrapper around [`tokio::spawn`], and the inner
/// future kills the actor if the future completes.
///
/// [`Task`] implements [`Message<Infallible>`] so it can be addressed as a type-erased
/// [`Recipient`][kameo::prelude::Recipient] even though it doesn't accept any messages.
///
/// If you need to be generic over the task future or would need to name the type of an anonymous
/// future, it's recommended to box the future and use [`ErasedTask`] as the task type.
///
/// # Examples
///
/// Spawning a task that shares lifecycle with a parent:
///
/// ```
/// # use ts_runtime::Task;
/// # use core::time::Duration;
/// # use futures::FutureExt;
/// # use kameo::prelude::{Actor, Spawn, ActorRef};
/// struct Parent;
///
/// impl Actor for Parent {
///     type Error = ();
///     type Args = ();
///
///     async fn on_start(_: (), slf: ActorRef<Self>) -> Result<Self, ()> {
///         Task::spawn_link(&slf, async move {
///             for i in 0.. {
///                 println!("{i}");
///                 tokio::time::sleep(Duration::from_millis(25)).await;
///             }
///         });
///
///         // ... other self-init ...
///
///         Ok(Self)
///     }
/// }
///
/// # tokio_test::block_on(async move {
/// let parent = Parent::spawn(());
/// tokio::time::sleep(Duration::from_millis(99)).await;
/// parent.kill();
/// // prints 0, 1, 2, 3, then the parent and task are killed
/// # });
/// ```
pub struct Task<Fut>(Option<AbortOnDropHandle<()>>, PhantomData<Fut>);

/// A [`Task`] that was spawned with a boxed future.
///
/// This can be used to operate generically over collections of tasks with different worker futures.
pub type ErasedTask = Task<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>;

/// Run the task future.
///
/// The `slf` as a strong [`ActorRef`] held throughout this future is load-bearing for the way we
/// expect to use [`Task`]: the [`Task`] keeps itself alive as long as its worker future is running
/// (a strong ref means kameo won't gc it).
async fn run_fut<Fut>(fut: Fut, slf: ActorRef<Task<Fut>>)
where
    Fut: Future<Output = ()> + Send + 'static,
{
    match AssertUnwindSafe(fut).catch_unwind().await {
        Ok(_) => {
            if slf.stop_gracefully().await.is_err() {
                slf.kill();
            }
        }
        Err(e) => {
            slf.kill();

            std::panic::resume_unwind(e)
        }
    }
}

/// A [`Task`] that its owner holds: it ends when this is dropped, as with its owner's state.
///
/// A link alone doesn't end it when the owner is stopped by its supervisor, which kameo tells only the
/// supervisor, not the actors linked to the owner; and the task keeps itself alive.
pub struct OwnedTask {
    end: Box<dyn Fn() + Send + Sync>,
    /// Which actor it is; `None` for none.
    id: Option<ActorId>,
}

impl OwnedTask {
    /// One that owns no task, for actors that tests make by hand.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            end: Box::new(|| ()),
            id: None,
        }
    }
}

impl OwnedTask {
    /// Ends the task. For the owner's `on_stop`: kameo may keep a stopped actor's state, so dropping it is
    /// not enough.
    pub fn end(&self) {
        (self.end)();
    }

    /// For the `on_link_died` of an actor with these tasks: it stops if one of them died, and only then. A supervisor
    /// starts an actor again with the same id and mailbox, where the ends of the earlier tasks may arrive after that:
    /// they would stop the new actor, and so on until the supervisor gives up.
    pub fn died(
        tasks: &[Self],
        id: ActorId,
        reason: ActorStopReason,
    ) -> ControlFlow<ActorStopReason> {
        if reason.is_normal() || tasks.iter().all(|task| task.id != Some(id)) {
            return ControlFlow::Continue(());
        }
        let reason = Box::new(reason);
        ControlFlow::Break(ActorStopReason::LinkDied { id, reason })
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        self.end();
    }
}

impl<Fut> Task<Fut>
where
    Fut: Future<Output = ()> + Send + 'static,
{
    /// Spawns a task linked to `owner`, which is to hold the result as long as the task is to run.
    pub async fn spawn_owned<A: kameo::Actor>(owner: &ActorRef<A>, fut: Fut) -> OwnedTask {
        let task = <Self as kameo::actor::Spawn>::spawn_link(owner, fut).await;
        OwnedTask {
            id: Some(task.id()),
            end: Box::new(move || task.kill()),
        }
    }
}

impl<Fut> kameo::Actor for Task<Fut>
where
    Fut: Future<Output = ()> + Send + 'static,
{
    type Args = Fut;
    type Error = core::convert::Infallible;

    async fn on_start(fut: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(
            Some(AbortOnDropHandle::new(tokio::spawn(run_fut(fut, slf)))),
            PhantomData,
        ))
    }

    /// Stops with the actor that it is linked to, also when that one stops normally, which a link alone doesn't
    /// do: the future keeps this alive, and would go on after its owner is gone.
    async fn on_link_died(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorId,
        _: ActorStopReason,
    ) -> Result<ControlFlow<ActorStopReason>, Self::Error> {
        Ok(ControlFlow::Break(ActorStopReason::Normal))
    }

    // In case there's a condition where the actor is retained in memory for a while after it's
    // stopped, explicitly trigger abort here rather than waiting for the actor to be dropped.
    //
    // The AbortOnDropHandle conversely ensures that the task is aborted if `on_stop` is not called.
    async fn on_stop(
        &mut self,
        slf: WeakActorRef<Self>,
        reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        tracing::trace!(?slf, ?reason, "task stopping");

        // Unwrap is safe: on_stop is called exactly once and the option is always populated by
        // actor construction.
        //
        // This ensures that the task is aborted at the end of this scope if it's not already
        // finished (checked in the next block).
        let handle = self.0.take().unwrap();

        if handle.is_finished()
            && let Some(panic) = panic_of(handle.detach().await)
        {
            // Rethrow it here to make it appear as this actor's panic to kameo.
            std::panic::resume_unwind(panic)
        }

        Ok(())
    }
}

/// The panic that a finished task ended with, if it did. A task that was cancelled did not panic: the
/// runtime does that with every task when it shuts down, which this actor can still see happen.
fn panic_of(result: Result<(), tokio::task::JoinError>) -> Option<Box<dyn core::any::Any + Send>> {
    result.err()?.try_into_panic().ok()
}

impl<Fut> Message<Infallible> for Task<Fut>
where
    Fut: Future<Output = ()> + Send + 'static,
{
    type Reply = Infallible;

    async fn handle(&mut self, _: Infallible, _: &mut Context<Self, Self::Reply>) -> Infallible {
        unreachable!()
    }
}

#[cfg(test)]
mod test {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use kameo::{actor::Spawn, error::HookError};

    use super::*;

    #[tokio::test]
    async fn a_cancelled_task_did_not_panic() {
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        assert!(panic_of(task.await).is_none());
    }

    #[tokio::test]
    async fn the_panic_of_a_task_is_passed_on() {
        let task = tokio::spawn(async { panic!("went wrong") });
        let panic = panic_of(task.await).expect("a panic");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"went wrong"));
        assert!(panic_of(Ok(())).is_none());
    }

    #[tokio::test]
    async fn kill_stops_task() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);

        let task = Task::spawn(async move {
            loop {
                tx.send(()).await.unwrap();
            }
        });

        // can receive as many messages as we want
        for _ in 0..5 {
            rx.recv().await.unwrap();
        }

        task.kill();
        task.wait_for_shutdown().await;

        // drain final buffered message
        rx.recv().await.unwrap();

        assert!(rx.is_closed());
        assert!(rx.is_empty());
    }

    #[tokio::test]
    async fn task_complete_stops_actor() {
        let notify = Arc::new(tokio::sync::Notify::new());
        let completed = Arc::new(AtomicBool::new(false));

        let task = Task::spawn({
            let notify = notify.clone();
            let completed = completed.clone();

            async move {
                notify.notified().await;
                completed.store(true, Ordering::SeqCst);
            }
        });

        assert!(task.is_alive());
        assert!(!completed.load(Ordering::SeqCst));

        notify.notify_one();

        tokio::time::timeout(Duration::from_millis(100), task.wait_for_shutdown())
            .await
            .unwrap();

        assert!(!task.is_alive());
        assert!(completed.load(Ordering::SeqCst));

        let result = task.get_shutdown_result().unwrap();
        assert!(result.is_ok());
    }

    /// An actor that does nothing, to own a task.
    struct Owner;

    impl kameo::Actor for Owner {
        type Args = ();
        type Error = core::convert::Infallible;

        async fn on_start(_: (), _: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }

    /// A task stops with the actor that owns it, also when that one stops normally.
    #[tokio::test]
    async fn a_task_stops_with_its_owner() {
        let owner = Owner::spawn(());
        let task = Task::spawn_link(&owner, std::future::pending::<()>()).await;
        assert!(task.is_alive());

        owner.stop_gracefully().await.unwrap();
        owner.wait_for_shutdown().await;
        tokio::time::timeout(Duration::from_secs(1), task.wait_for_shutdown())
            .await
            .expect("the task goes on without its owner");
        assert!(!task.is_alive());
    }

    /// Holds a task whose future holds a token, which it tells of in `alive`.
    struct Holder {
        task: OwnedTask,
    }

    type Token = Arc<std::sync::Mutex<std::sync::Weak<()>>>;

    impl kameo::Actor for Holder {
        // Not the token itself: the supervisor keeps the arguments.
        type Args = Token;
        type Error = core::convert::Infallible;

        async fn on_start(alive: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            let token = Arc::new(());
            *alive.lock().unwrap() = Arc::downgrade(&token);
            let task = Task::spawn_owned(&slf, async move {
                let _token = token;
                std::future::pending::<()>().await;
            });
            Ok(Self { task: task.await })
        }

        async fn on_stop(
            &mut self,
            _: WeakActorRef<Self>,
            _: ActorStopReason,
        ) -> Result<(), Self::Error> {
            self.task.end();
            Ok(())
        }
    }

    /// A task that its owner holds ends with it, also when the owner's supervisor stops it, which a link alone
    /// doesn't do.
    #[tokio::test]
    async fn an_owned_task_ends_when_its_supervisor_stops_the_owner() {
        let alive = Token::default();
        let supervisor = Owner::spawn(());
        let holder = Holder::supervise(&supervisor, alive.clone()).spawn().await;
        holder.wait_for_startup().await;
        assert!(alive.lock().unwrap().upgrade().is_some());

        supervisor.stop_gracefully().await.unwrap();
        supervisor.wait_for_shutdown().await;
        let ended = async {
            while alive.lock().unwrap().upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(1), ended)
            .await
            .expect("the task goes on without its owner");
    }

    #[tokio::test]
    async fn task_panic_stops_actor() {
        let notify = Arc::new(tokio::sync::Notify::new());

        let task = Task::spawn({
            let notify = notify.clone();

            async move {
                notify.notified().await;
                panic!();
            }
        });

        assert!(task.is_alive());

        notify.notify_one();

        tokio::time::timeout(Duration::from_millis(100), task.wait_for_shutdown())
            .await
            .unwrap();

        assert!(!task.is_alive());

        let result = task.get_shutdown_result().unwrap().unwrap_err();
        assert!(matches!(result, HookError::Panicked(_)));
    }
}
