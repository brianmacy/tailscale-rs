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

pub struct PacketfilterUpdater {
    env: Env,
    pf_state: ts_packetfilter::CheckingFilter<
        ts_packetfilter::HashbrownFilter,
        ts_bart_packetfilter::BartFilter,
    >,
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
