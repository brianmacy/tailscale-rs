use std::{net::IpAddr, sync::Arc};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};

use crate::{
    Error,
    env::Env,
    outbox::{BusMessage, Waiting},
};

type Rules = ts_packetfilter::CheckingFilter<
    ts_packetfilter::HashbrownFilter,
    ts_bart_packetfilter::BartFilter,
>;

pub struct PacketfilterUpdater {
    env: Env,
    pf_state: Rules,
}

#[derive(Clone)]
pub struct PacketFilterState(pub Arc<dyn ts_packetfilter::Filter + Send + Sync>);

impl BusMessage for PacketFilterState {
    const WAITING: Waiting = Waiting::Merge;
}

impl kameo::Actor for PacketfilterUpdater {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            pf_state: Default::default(),
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for PacketfilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some((pf_ruleset, pf_map)) = &state_update.packetfilter else {
            return;
        };
        ts_packetfilter_state::apply_update(&mut self.pf_state, pf_ruleset.clone(), pf_map);

        tracing::trace!(updated_packet_filter = ?self.pf_state.0);

        if let Err(e) = self
            .env
            .publish(PacketFilterState(Arc::new(self.pf_state.clone())))
            .await
        {
            tracing::error!(error = %e, "publishing packet filter state");
        }
    }
}

/// Whether the tailnet's rules let `src` open a TCP connection to `port` at `dst`, as Go's
/// `Filter.CheckTCP`. A peer API checks with it who may use what, as its connections get past
/// the rules.
#[derive(Debug, Clone, Copy)]
pub struct AllowsTcp {
    /// Who connects.
    pub src: IpAddr,
    /// Where to. Go asks about `0.0.0.0` (IPv4) or `2000::` (IPv6) for "the internet".
    pub dst: IpAddr,
    /// The port.
    pub port: u16,
}

impl Message<AllowsTcp> for PacketfilterUpdater {
    type Reply = bool;

    async fn handle(&mut self, msg: AllowsTcp, _ctx: &mut Context<Self, Self::Reply>) -> bool {
        use ts_packetfilter::FilterExt;

        let info = ts_packetfilter::PacketInfo {
            src: msg.src,
            dst: msg.dst,
            ip_proto: ts_packetfilter::IpProto::TCP,
            port: msg.port,
        };
        self.pf_state.can_access(&info, [])
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kameo::actor::Spawn;
    use ts_control::StateUpdate;
    use ts_packetfilter::{DstMatch, IpProto, Rule, SrcMatch};

    use super::*;

    fn update(packetfilter: Option<ts_control::FilterUpdate>) -> Arc<StateUpdate> {
        Arc::new(StateUpdate {
            kept: false,
            derp: None,
            node: None,
            peer_update: None,
            user_profiles: vec![],
            ping: None,
            packetfilter,
            cap_grants: None,
            control_messages: None,
            pop_browser_url: None,
            dial_plan: None,
            control_time: None,
            exit_node_filtered_set: None,
            dns_config: None,
            ssh_policy: None,
            tailnet_lock: None,
            tailnet_lock_head: None,
        })
    }

    /// `AllowsTcp` answers by the tailnet's rules, and an update without rules keeps them.
    #[tokio::test]
    async fn allows_tcp_follows_the_rules() {
        let env = Env::new(ts_keys::NodeState::generate());
        let filter = PacketfilterUpdater::spawn(env);
        filter.wait_for_startup().await;
        let everyone = Rule {
            src: SrcMatch {
                pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec!["0.0.0.0/0".parse().unwrap()],
            }],
        };
        let allows = async || {
            let msg = AllowsTcp {
                src: "100.64.0.1".parse().unwrap(),
                dst: "100.64.0.9".parse().unwrap(),
                port: 22,
            };
            filter.ask(msg).await.unwrap()
        };

        assert!(!allows().await);
        filter
            .ask(update(Some((Some(vec![everyone]), BTreeMap::new()))))
            .await
            .unwrap();
        assert!(allows().await);
        filter.ask(update(None)).await.unwrap();
        assert!(allows().await);
        filter
            .ask(update(Some((Some(vec![]), BTreeMap::new()))))
            .await
            .unwrap();
        assert!(!allows().await);
    }
}
