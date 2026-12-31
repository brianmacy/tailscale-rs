use std::{
    cell::Cell,
    net::IpAddr,
    ops::ControlFlow,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorId, ActorRef, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message},
};
use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::sync::Mutex;
use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx, Unsent};
use ts_packet::PacketMut;
use ts_transport::OverlayTransportId;

use crate::{
    Error,
    env::Env,
    task::{OwnedTask, Task},
};

/// The most packets from the netstack in one batch for the dataplane.
const MAX_BATCH: usize = 64;

/// How much of what the netstack sends may be on its way through this node, until the socket has it: what the socket
/// takes in this time. More makes nothing faster and only a longer queue, which is ping: with the 4 MiB that the dataplane
/// takes, four connections filled the queue to the socket for 20 ms on macOS. What is beyond it waits in the buffers of
/// the connections, in nobody else's way. Measured in docs/adr/0008-little-waits-in-the-node.md.
const UNSENT: Unsent = {
    let (micros, least) = if cfg!(target_os = "linux") {
        (250, 32 << 10)
    } else {
        (500, 64 << 10)
    };
    Unsent {
        time: std::time::Duration::from_micros(micros),
        bytes: (least, 1 << 20),
    }
};

/// The longest that a batch from the netstack waits for the dataplane to have room, before it is dropped.
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// How often a netstack that failed is replaced, unless the last one ran for [`QUIET`]. The next failure ends the node.
pub const RESTARTS: u32 = 3;

/// How long a netstack has to run until the earlier failures are forgotten.
pub const QUIET: Duration = Duration::from_secs(3600);

/// The supervisor decides about a restart by a clock of its own, read a little earlier or later. This much later is it
/// certain that it too has forgotten the failures.
const CERTAINLY_QUIET: Duration = QUIET.saturating_add(Duration::from_secs(60));

/// What a netstack leaves to the one that replaces it.
#[derive(Default)]
pub struct Legacy {
    /// This node's addresses: control doesn't send them again.
    ips: Vec<IpAddr>,
    last: Option<Start>,
}

/// A start of the netstack.
#[derive(Clone, Copy)]
struct Start {
    at: Instant,
    /// How many failures came before it.
    failures: u32,
}

impl Start {
    fn after(last: Option<Self>, at: Instant) -> Self {
        let failures = match last {
            None => 0,
            Some(last) if last.is_forgotten(at) => 1,
            Some(last) => last.failures + 1,
        };
        Self { at, failures }
    }

    fn is_forgotten(self, now: Instant) -> bool {
        now.duration_since(self.at) > CERTAINLY_QUIET
    }

    /// Whether another netstack follows if this one fails now.
    fn is_followed(self, now: Instant) -> bool {
        self.failures < RESTARTS || self.is_forgotten(now)
    }

    /// Runs a task of this netstack, so that a panic in it is known as one.
    ///
    /// Boxed, as the netstack is large, and each future around it would be larger than a thread's stack has room for.
    async fn run(self, mut task: Pin<Box<impl Future<Output = ()>>>) {
        std::future::poll_fn(move |cx| {
            let _running = Running(RUNNING.replace(Some(self)));
            task.as_mut().poll(cx)
        })
        .await;
    }
}

thread_local! {
    /// The netstack that this thread is running now.
    static RUNNING: Cell<Option<Start>> = const { Cell::new(None) };
}

/// Puts back what [`RUNNING`] was when it is dropped, also by a panic: after the panic hook.
struct Running(Option<Start>);

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.set(self.0);
    }
}

/// For a panic hook that ends the process: whether the panic is one in a node's netstack that the node survives, as it
/// starts a new netstack. It does so three times, and again after an hour without a panic; after the next panic the
/// node ends, and this is false, as it is for every panic elsewhere.
///
/// Only the thread that panics can tell, so call it in the hook itself. A program built with `panic = "abort"` survives
/// no panic, whatever this says.
pub fn netstack_restarts_after_panic() -> bool {
    RUNNING
        .get()
        .is_some_and(|start| start.is_followed(Instant::now()))
}

pub struct NetstackActor {
    channel: Channel,
    legacy: Arc<std::sync::Mutex<Legacy>>,
    /// They end with this actor.
    tasks: [OwnedTask; 3],
}

impl kameo::Actor for NetstackActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayTransportId,
        Tx<FromOverlay>,
        Arc<Mutex<Rx<ToOverlay>>>,
        Arc<std::sync::Mutex<Legacy>>,
    );
    type Error = Error;

    async fn on_start(
        (env, config, id, netstack_up, netstack_down, legacy): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let (start, ips) = {
            let mut legacy = lock(&legacy);
            let start = Start::after(legacy.last, Instant::now());
            legacy.last = Some(start);
            (start, legacy.ips.clone())
        };
        if start.failures > 0 {
            tracing::error!(
                failures = start.failures,
                limit = RESTARTS,
                "the netstack failed, with all of its sockets; starting a new one"
            );
        }

        let (
            mut netstack,
            netstack::WakingPipe {
                rx: mut netstack_down_rx,
                tx: netstack_down_tx,
            },
        ) = netstack::piped(config);
        let channel = netstack.command_channel();
        let netstack_up = netstack_up.until_sent(UNSENT);

        let run = Box::pin(async move { netstack.run_tokio().await });
        let run = Task::spawn_owned(&slf, start.run(run)).await;
        if !ips.is_empty() {
            set_ips(&channel, ips).await;
        }

        let down = Task::spawn_owned(&slf, async move {
            while let Some(first) = netstack_down_rx.recv_async().await {
                let batch = take_batch(first, &mut netstack_down_rx);
                // The netstack waits for the dataplane rather than have its packets dropped, which TCP
                // takes for congestion. Not for long, though: the netstack has other work.
                if netstack_up
                    .send_within((id, batch), SEND_TIMEOUT)
                    .await
                    .is_err()
                {
                    break;
                }
            }

            tracing::warn!("netstack downlink shut down!");
        })
        .await;

        let up = Task::spawn_owned(&slf, async move {
            // NetstackActor is supervised, so the same netstack down channel may be handed to
            // another actor instance if this one panics. We hold this mutex open indefinitely,
            // relying on the Drop of this future to clean it up when the owning joinset drops.
            let mut netstack_down = netstack_down.lock().await;

            while let Some(bufs) = netstack_down.recv().await {
                for packet in bufs {
                    netstack_down_tx.send_packet_async(packet).await;
                }
            }

            tracing::warn!("netstack uplink shut down!");
        })
        .await;

        env.register(None, &slf).await?;

        Ok(Self {
            channel,
            legacy,
            tasks: [run, down, up],
        })
    }

    async fn on_link_died(
        &mut self,
        _: WeakActorRef<Self>,
        id: ActorId,
        reason: ActorStopReason,
    ) -> Result<ControlFlow<ActorStopReason>, Self::Error> {
        Ok(OwnedTask::died(&self.tasks, id, reason))
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.tasks.iter().for_each(OwnedTask::end);
        Ok(())
    }
}

/// A panic can't leave it half changed.
fn lock(legacy: &std::sync::Mutex<Legacy>) -> std::sync::MutexGuard<'_, Legacy> {
    legacy
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn set_ips(channel: &Channel, ips: Vec<IpAddr>) {
    if let Err(e) = channel.set_ips(ips).await {
        tracing::error!(error = %e, "setting netstack ips");
    }
}

/// `first`, and whatever else the netstack has ready, up to [`MAX_BATCH`] in all: the dataplane and the
/// sockets handle the packets of a batch together.
///
/// The netstack writes each into a packet with room for WireGuard, which is passed on as it is.
fn take_batch(first: PacketMut, rx: &mut netstack::WakingPipeReceiver) -> Vec<PacketMut> {
    let mut batch = Vec::with_capacity(MAX_BATCH);
    batch.push(first);
    while batch.len() < MAX_BATCH
        && let Some(packet) = rx.recv_ready()
    {
        batch.push(packet);
    }
    batch
}

/// Get a netstack command channel.
#[derive(Debug, Copy, Clone)]
pub struct GetChannel;

impl Message<GetChannel> for NetstackActor {
    type Reply = (Channel,);

    async fn handle(
        &mut self,
        _: GetChannel,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (self.channel.clone(),)
    }
}

impl Message<Arc<ts_control::StateUpdate>> for NetstackActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(self_node) = &msg.node else {
            return;
        };

        tracing::debug!(new_tailnet_ips = ?self_node.tailnet_address);

        // Without addresses, as control may send this node (brianmacy/tailscale-rs#59), it has none until control
        // sends them.
        let ips = self_node.tailnet_address.addrs().collect::<Vec<_>>();
        lock(&self.legacy).ips.clone_from(&ips);
        set_ips(&self.channel, ips).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The netstack is replaced as often as the supervisor allows, and a long quiet time counts as a new beginning.
    #[test]
    fn failures_count_until_it_was_quiet() {
        let mut now = Instant::now();
        let mut start = Start::after(None, now);
        for failures in 1..=RESTARTS {
            assert!(start.is_followed(now));
            now += QUIET;
            start = Start::after(Some(start), now);
            assert_eq!(start.failures, failures);
        }
        assert!(!start.is_followed(now));
        assert!(!start.is_followed(now + QUIET), "it may not be over yet");
        now += QUIET * 2;
        assert!(start.is_followed(now));
        assert_eq!(Start::after(Some(start), now).failures, 1);
    }

    /// Elsewhere, and once the netstack has run, a panic is not the netstack's.
    #[tokio::test]
    async fn only_a_running_netstack_is_marked() {
        assert!(!netstack_restarts_after_panic());
        let start = Start::after(None, Instant::now());
        start
            .run(Box::pin(async {
                assert!(netstack_restarts_after_panic());
                tokio::task::yield_now().await;
                assert!(netstack_restarts_after_panic());
            }))
            .await;
        assert!(!netstack_restarts_after_panic());
        let panics = start.run(Box::pin(async { panic!("a test's panic") }));
        let result = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(panics)).await;
        assert!(result.is_err());
        assert!(!netstack_restarts_after_panic());
    }

    /// What the netstack has ready goes to the dataplane together, in order, not one packet at a time.
    #[tokio::test]
    async fn packets_from_the_netstack_go_in_batches() {
        let (ours, mut theirs) = netstack::WakingPipe::unbounded();
        for i in 0..100u8 {
            ours.tx.send_async(&[i; 40]).await;
        }
        let theirs = &mut theirs.rx;
        let mut sizes = vec![];
        let mut order = vec![];
        while let Some(first) = theirs.recv_ready() {
            let batch = take_batch(first, theirs);
            sizes.push(batch.len());
            order.extend(batch.iter().map(|p| p.as_ref()[0]));
        }
        assert_eq!(sizes, [64, 36]);
        assert_eq!(order, (0..100).collect::<Vec<_>>());
    }
}
