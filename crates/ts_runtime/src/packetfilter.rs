use std::{collections::BTreeSet, net::IpAddr, sync::Arc};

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
    pf_state: WithoutSources<Rules>,
}

/// The rules, except that nothing from `denied` matches them: those are the peers that may reach
/// only this node's PeerAPI (Go's `UnsignedPeerAPIOnly`). Go throws away the whole filter if it
/// lets such a peer in (`packetFilterPermitsUnlockedNodes`); leaving out only that peer keeps the
/// rest of the tailnet working. The dataplane asks these rules before it lets a connection to the
/// PeerAPI in, and so does the PeerAPI, so they can't reach it either.
#[derive(Clone, Default)]
struct WithoutSources<F> {
    rules: F,
    denied: Arc<BTreeSet<IpAddr>>,
}

impl<F: ts_packetfilter::Filter> ts_packetfilter::Filter for WithoutSources<F> {
    fn match_for(
        &self,
        info: &ts_packetfilter::PacketInfo,
        caps: ts_packetfilter::filter::CapIter,
    ) -> Option<&str> {
        if self.denied.contains(&info.src) {
            return None;
        }
        self.rules.match_for(info, caps)
    }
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
        if let Some(denied) = &state_update.peer_api_only {
            self.pf_state.denied = Arc::new(denied.iter().copied().collect());
        }
        if let Some((pf_ruleset, pf_map)) = &state_update.packetfilter {
            ts_packetfilter_state::apply_update(
                &mut self.pf_state.rules,
                pf_ruleset.clone(),
                pf_map,
            );
        } else if state_update.peer_api_only.is_none() {
            return;
        }

        tracing::trace!(updated_packet_filter = ?self.pf_state.rules.0);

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

    fn update(
        packetfilter: Option<ts_control::FilterUpdate>,
        peer_api_only: Option<Vec<IpAddr>>,
    ) -> Arc<StateUpdate> {
        Arc::new(StateUpdate {
            derp: None,
            node: None,
            peer_update: None,
            user_profiles: vec![],
            ping: None,
            packetfilter,
            pop_browser_url: None,
            dial_plan: None,
            control_time: None,
            exit_node_filtered_set: None,
            dns_config: None,
            ssh_policy: None,
            tailnet_lock: None,
            tailnet_lock_head: None,
            peer_api_only,
        })
    }

    /// A PeerAPI-only peer gets nothing from the rules, even ones that let everyone in.
    #[tokio::test]
    async fn rules_do_not_let_in_a_peer_api_only_peer() {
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
        let (signed, unsigned) = ("100.64.0.1", "100.64.0.2");
        let allows = async |src: &str| {
            let msg = AllowsTcp {
                src: src.parse().unwrap(),
                dst: "100.64.0.9".parse().unwrap(),
                port: 22,
            };
            filter.ask(msg).await.unwrap()
        };

        filter
            .ask(update(Some((Some(vec![everyone]), BTreeMap::new())), None))
            .await
            .unwrap();
        assert!(allows(signed).await && allows(unsigned).await);

        let peer_api_only = Some(vec![unsigned.parse().unwrap()]);
        filter.ask(update(None, peer_api_only)).await.unwrap();
        assert!(allows(signed).await);
        assert!(!allows(unsigned).await);

        // Neither changing: what was said stays.
        filter.ask(update(None, None)).await.unwrap();
        assert!(!allows(unsigned).await);
        filter.ask(update(None, Some(vec![]))).await.unwrap();
        assert!(allows(unsigned).await);
    }
}
