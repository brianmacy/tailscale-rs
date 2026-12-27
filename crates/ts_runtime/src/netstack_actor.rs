use std::sync::Arc;

use kameo::{
    actor::{ActorRef, WeakActorRef},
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

pub struct NetstackActor {
    channel: Channel,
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
    );
    type Error = Error;

    async fn on_start(
        (env, config, id, netstack_up, netstack_down): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let (
            mut netstack,
            netstack::WakingPipe {
                rx: mut netstack_down_rx,
                tx: netstack_down_tx,
            },
        ) = netstack::piped(config);
        let channel = netstack.command_channel();
        let netstack_up = netstack_up.until_sent(UNSENT);

        let run = Task::spawn_owned(&slf, async move {
            netstack.run_tokio().await;
        })
        .await;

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
            tasks: [run, down, up],
        })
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
        if let Err(e) = self.channel.set_ips(ips).await {
            tracing::error!(error = %e, "setting netstack ips");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
