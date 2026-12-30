mod send_queue;
mod uniderp;

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use kameo_actors::scheduler::SetTimeout;
use ts_control::DerpRegion;
use ts_derp::RegionId;
use ts_packet::PacketMut;
use ts_transport::UnderlayTransportId;
#[cfg(test)]
pub(crate) use uniderp::connect_for_test;

#[cfg(test)]
pub use self::uniderp::Heard;
pub use self::uniderp::{HomeDerpConnected, LastHeard, Uniderp};
use crate::{
    Env, Error,
    dataplane::{DataplaneActor, SendUnderlay},
    disco::SendDisco,
    error::{ResultExt as _, Sent as _},
    kv,
    outbox::{BusMessage, Waiting},
};

/// Consumes derp map updates and spawns an actor per region that runs an underlay transport.
/// Also consumes home derp indications (for this node) to notify the relevant task that it
/// should keep the transport awake even if there is no traffic.
///
/// Other than the home task (which is always kept alive to receive packets), the transport
/// tasks keep the connection alive as long as there is traffic sent or received, and for a
/// short grace period afterward. Connections are otherwise closed not in use.
pub struct Multiderp {
    region_map: HashMap<RegionId, UnderlayTransportId>,
    env: Env,
    debounce_state: DebounceState,
}

impl kameo::Actor for Multiderp {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<SendDisco>(&slf).await?;
        env.register(None, &slf).await?;
        env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        Ok(Self {
            env,
            region_map: Default::default(),
            debounce_state: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        let published = self.env.publish(DerpTransportMap::default());
        published
            .await
            .sent(&self.env, "publishing that no DERP region is left");

        Ok(())
    }
}

impl Multiderp {
    async fn ensure_all_regions(&self, slf: &ActorRef<Self>) {
        let regions: Vec<(RegionId, DerpRegion)> =
            self.env.kv_store().DerpMap.with_iter(KV_OWNER, |regions| {
                regions.map(|(id, region)| (*id, region.clone())).collect()
            });

        for (id, region) in regions {
            self.ensure_region(slf, id, region).await;
        }
    }

    #[tracing::instrument(skip_all, fields(region_id = %id))]
    async fn ensure_region(&self, slf: &ActorRef<Self>, id: RegionId, region: DerpRegion) {
        if self
            .env
            .lookup_opt::<Uniderp>(Some(Uniderp::name(id)))
            .await
            .unwrap()
            .is_some()
        {
            return;
        }

        tracing::trace!("spawn new uniderp");
        Uniderp::supervise(
            slf,
            uniderp::Args {
                env: self.env.clone(),
                region,
                region_id: id,
            },
        )
        .spawn()
        .await;
    }

    /// Trailing-edge debounce for region id -> transport id map updates.
    ///
    /// Delays these messages slightly in the interest of coalescing large quantities of updates
    /// from derp map updates and uniderp spawns to avoid repetitive, partial downstream route
    /// recomputations.
    async fn debounce_map_publish(&mut self, slf: &ActorRef<Self>) {
        const DEBOUNCE_DUR: Duration = Duration::from_millis(25);

        if self.debounce_state.publish_enqueued {
            return;
        }

        let scheduled = self
            .env
            .scheduler
            .ask(SetTimeout::new(
                slf.downgrade(),
                DEBOUNCE_DUR,
                DebouncedPublish,
            ))
            .await
            .with_actor_info(&self.env.scheduler);
        if !scheduled.sent(&self.env, "scheduling the DERP map's publish") {
            return;
        }

        self.debounce_state.publish_enqueued = true;
    }

    async fn do_map_publish(&mut self) {
        self.env
            .publish(DerpTransportMap(Arc::new(self.region_map.clone())))
            .await
            .sent(&self.env, "publishing the DERP map");

        self.debounce_state.last_publish = Some(Instant::now());
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("multiderp");

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Multiderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_map(&notifications) {
                    self.ensure_all_regions(ctx.actor_ref()).await;
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DerpTransportMap(pub Arc<HashMap<RegionId, UnderlayTransportId>>);

impl BusMessage for DerpTransportMap {
    const WAITING: Waiting = Waiting::Merge;
}

struct SetRegionTransportId(RegionId, Option<UnderlayTransportId>);

impl Message<SetRegionTransportId> for Multiderp {
    type Reply = ();

    async fn handle(
        &mut self,
        SetRegionTransportId(region, id): SetRegionTransportId,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let pre = self.region_map.get(&region).copied();

        match id {
            Some(id) => {
                self.region_map.insert(region, id);
            }
            None => {
                self.region_map.remove(&region);
            }
        }

        let post = self.region_map.get(&region).copied();

        if pre != post {
            self.debounce_map_publish(_ctx.actor_ref()).await;
        }
    }
}

#[derive(Default)]
struct DebounceState {
    /// The last time a message was published.
    last_publish: Option<Instant>,

    /// Whether there is a publish timer currently enqueued.
    publish_enqueued: bool,
}

#[derive(Copy, Clone, Debug)]
struct DebouncedPublish;

impl Message<DebouncedPublish> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, _: DebouncedPublish, _: &mut Context<Self, Self::Reply>) {
        self.do_map_publish().await;
        self.debounce_state.publish_enqueued = false;
    }
}

impl Message<SendDisco> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, send: SendDisco, _: &mut Context<Self, Self::Reply>) {
        let Some(nodekey) = send.ep.as_derp() else {
            return;
        };

        let Some(derp_region) = self
            .env
            .kv_store()
            .Peers
            .indexes(KV_OWNER)
            .node_key
            .with(&nodekey, |_, peer| peer.derp_region)
        else {
            tracing::trace!(%nodekey, "no known peer");
            return;
        };

        let Some(derp_region) = derp_region else {
            tracing::trace!(%nodekey, "peer had no derp region");
            return;
        };

        let Some(transport_id) = self.region_map.get(&derp_region) else {
            tracing::trace!(%nodekey, ?derp_region, "derp region had no transport");
            return;
        };

        let sent = self
            .env
            .ask::<DataplaneActor, _>(
                None,
                SendUnderlay {
                    endpoint: send.ep,
                    bufs: vec![PacketMut::from(send.buf.to_vec())],
                    underlay_id: *transport_id,
                },
                true,
            )
            .await;

        tracing::trace!(?sent, %nodekey, ?derp_region, "disco send result");
        sent.sent(&self.env, "sending a disco message over DERP");
    }
}

#[cfg(test)]
mod tests {
    use kameo::actor::Spawn;

    use super::*;

    /// While a node stops, kameo may end the bus before this actor's own end: it has nobody left to tell then, which
    /// is no error (#71).
    #[tokio::test]
    async fn stops_quietly_after_the_bus() {
        let env = Env::new(ts_keys::NodeState::generate());
        let multiderp = Multiderp::spawn(env.clone());
        multiderp.wait_for_startup().await;

        env.begin_stop();
        env.bus.stop_gracefully().await.unwrap();
        env.bus.wait_for_shutdown().await;
        multiderp.stop_gracefully().await.unwrap();
        multiderp
            .wait_for_shutdown_with_result(|result| assert!(result.is_ok(), "{result:?}"))
            .await;
    }
}
