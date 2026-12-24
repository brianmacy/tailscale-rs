use std::sync::Arc;

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::sync::Mutex;
use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
use ts_packet::{HEAD_ROOM, PacketMut, Slabs, TAIL_ROOM};
use ts_transport::OverlayTransportId;

use crate::{Error, env::Env, task::Task};

/// The most packets from the netstack in one batch for the dataplane.
const MAX_BATCH: usize = 64;

/// The longest that a batch from the netstack waits for the dataplane to have room, before it is dropped.
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub struct NetstackActor {
    channel: Channel,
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

        Task::spawn_link(&slf, async move {
            netstack.run_tokio().await;
        })
        .await;

        Task::spawn_link(&slf, async move {
            // Its packets are cut from these, and are gone once sent.
            let mut slabs = Slabs::new(SLAB, SLABS);
            while let Some(buf) = netstack_down_rx.recv_async().await {
                let batch = take_batch(&buf, &mut netstack_down_rx, &mut slabs);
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

        Task::spawn_link(&slf, async move {
            // NetstackActor is supervised, so the same netstack down channel may be handed to
            // another actor instance if this one panics. We hold this mutex open indefinitely,
            // relying on the Drop of this future to clean it up when the owning joinset drops.
            let mut netstack_down = netstack_down.lock().await;

            while let Some(bufs) = netstack_down.recv().await {
                for buf in bufs {
                    let buf: PacketMut = buf;
                    netstack_down_tx.send_async(buf.as_ref()).await;
                }
            }

            tracing::warn!("netstack uplink shut down!");
        })
        .await;

        env.register(None, &slf).await?;

        Ok(Self { channel })
    }
}

/// `first`, and whatever else the netstack has ready, up to [`MAX_BATCH`] in all: the dataplane and the
/// sockets handle the packets of a batch together.
///
/// Each is copied out of the netstack's buffer, once, into a packet cut from `slabs` with room for WireGuard.
fn take_batch(
    first: &[u8],
    rx: &mut netstack::WakingPipeReceiver,
    slabs: &mut Slabs,
) -> Vec<PacketMut> {
    let mut copy = |bytes: &[u8]| {
        let mut packet = slabs.packet(HEAD_ROOM, bytes.len() + TAIL_ROOM);
        packet.extend_from_slice(bytes);
        packet
    };
    let mut batch = Vec::with_capacity(MAX_BATCH);
    batch.push(copy(first));
    while batch.len() < MAX_BATCH
        && let Some(buf) = rx.recv_ready()
    {
        batch.push(copy(&buf[..]));
    }
    batch
}

/// How large the slabs are that the netstack's packets are cut from: about 200 of 1280 bytes.
const SLAB: usize = 256 << 10;

/// How many of them are kept for when their packets are gone.
const SLABS: usize = 4;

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

        if let Err(e) = self
            .channel
            .set_ips([
                self_node.tailnet_address.ipv4.addr().into(),
                self_node.tailnet_address.ipv6.addr().into(),
            ])
            .await
        {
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
        let mut slabs = Slabs::new(SLAB, SLABS);
        while let Some(first) = theirs.recv_ready() {
            let batch = take_batch(&first, theirs, &mut slabs);
            sizes.push(batch.len());
            order.extend(batch.iter().map(|p| p.as_ref()[0]));
            // Each with room for WireGuard, in one slab.
            assert!(
                batch
                    .iter()
                    .all(|p| p.headroom() >= 16 && p.capacity() >= 40 + 32)
            );
        }
        assert_eq!(sizes, [64, 36]);
        assert_eq!(order, (0..100).collect::<Vec<_>>());
        assert_eq!(slabs.made(), 1);
    }
}
