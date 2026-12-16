use std::time::Duration;

use kameo::{
    actor::ActorRef,
    message::{Context, Message, StreamMessage},
};
use ts_derp::RegionId;

use crate::{Error, env::Env, kv, path_discoverer::LOG_TARGET};

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("derp_latency");

/// The region with the lowest measured latency, if any.
pub(crate) fn preferred_region(store: &kv::KvStore, owner: ts_kv_store::Owner) -> Option<RegionId> {
    store.DerpLatency.with_iter(owner, |it| {
        it.min_by(|(a_id, a), (b_id, b)| a.total_cmp(b).then(a_id.cmp(b_id)))
            .map(|(id, _)| *id)
    })
}

/// The short name of a region, such as `nyc`, or its number if we don't know it.
pub(crate) fn region_code(store: &kv::KvStore, owner: ts_kv_store::Owner, id: RegionId) -> String {
    let code = store
        .DerpMap
        .with(owner, &id, |region| region.info.code.clone());
    code.unwrap_or_else(|| id.0.to_string())
}

pub struct DerpLatencyMeasurer {
    env: Env,
    /// The home region that we have logged last.
    logged: Option<RegionId>,
}

impl DerpLatencyMeasurer {
    /// Logs the home region, if it is another one.
    fn log_home(&mut self) {
        let store = self.env.kv_store();
        let home = preferred_region(store, KV_OWNER);
        if home == self.logged {
            return;
        }
        self.logged = home;

        let Some(id) = home else {
            tracing::info!(target: LOG_TARGET, "no home region");
            return;
        };
        let region = region_code(store, KV_OWNER, id);
        let rtt = store.DerpLatency.with(KV_OWNER, &id, |&secs| secs);
        let rtt = Duration::from_secs_f64(rtt.unwrap_or_default());
        tracing::info!(target: LOG_TARGET, %region, ?rtt, "home region");
    }
}

impl kameo::Actor for DerpLatencyMeasurer {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);
        env.register(None, &slf).await?;

        tracing::trace!("derp latency measurer running");

        Ok(Self { env, logged: None })
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg {
            StreamMessage::Next(notifications) if !kv::has_derp_map(&notifications) => return,
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
                return;
            }
            _ => {}
        }

        tracing::trace!("new derp map: beginning measurement");

        let derp_map: ts_control::DerpMap = self.env.kv_store().DerpMap.with_iter(KV_OWNER, |it| {
            it.map(|(id, region)| (*id, region.clone())).collect()
        });
        // TODO(nrc): would be nice for this to use the kv store directly so we don't need to clone the derp map.
        let latencies = ts_netcheck::measure_derp_map(&derp_map, &Default::default()).await;

        tracing::trace!(?latencies, "measurement complete");

        let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);
        txn.DerpLatency.clear();
        for result in latencies {
            txn.DerpLatency
                .insert(result.id, result.latency.as_secs_f64());
        }
        txn.commit().unwrap();
        self.log_home();
    }
}

#[cfg(test)]
mod tests {
    use ts_control::DerpRegion;
    use ts_derp::RegionInfo;
    use ts_keys::NodeState;

    use super::*;
    use crate::{control_runner, test_util};

    fn id(id: u32) -> RegionId {
        RegionId(id.try_into().unwrap())
    }

    #[tokio::test]
    async fn only_changes_of_the_home_region_are_logged() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let env = Env::new(NodeState::generate());
        let mut measurer = DerpLatencyMeasurer {
            env: env.clone(),
            logged: None,
        };
        let mut txn = env.kv_store().begin_transaction(control_runner::KV_OWNER);
        for (number, code) in [(1, "nyc"), (2, "tor")] {
            let info = RegionInfo {
                name: code.to_owned(),
                code: code.to_owned(),
                no_measure_no_home: false,
            };
            let servers = vec![];
            txn.DerpMap.insert(id(number), DerpRegion { info, servers });
        }
        txn.commit().unwrap();

        let mut measured = |nyc: f64, tor: f64| {
            let mut txn = env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpLatency.clear();
            txn.DerpLatency.insert(id(1), nyc);
            txn.DerpLatency.insert(id(2), tor);
            txn.commit().unwrap();
            measurer.log_home();
            log.take()
        };

        let lines = measured(0.02, 0.03);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("home region region=nyc rtt=20ms"),
            "{lines:?}"
        );
        assert!(measured(0.025, 0.03).is_empty());
        let lines = measured(0.04, 0.03);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("home region region=tor rtt=30ms"),
            "{lines:?}"
        );
    }
}
