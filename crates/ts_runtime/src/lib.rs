#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use std::{sync::Arc, time::Duration};

use kameo::{actor::WeakActorRef, error::ActorStopReason, message::Context};
use tokio::sync::Mutex;

use crate::{
    control_runner::ControlRunner,
    dataplane::DataplaneActor,
    env::RegForwarded,
    error::Sent as _,
    multiderp::Multiderp,
    netstack_actor::NetstackActor,
    peer_tracker::PeerTracker,
    port_mapper::{Mappings, PortMapper},
};

mod backoff;
#[cfg(test)]
mod beside_flood_test;
/// Control runner.
pub mod control_runner;
#[cfg(test)]
mod counting_alloc;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod cpu_gate_test;
mod dataplane;
mod direct;
mod disco;
mod disco_lines;
mod endpoint_tracker;
mod env;
mod error;
mod exit_dns;
mod expiry;
#[cfg(test)]
mod flood_test;
#[cfg(test)]
mod handshake_flood_test;
#[cfg(test)]
mod heard_test;
mod home_region;
#[cfg(target_os = "linux")]
mod host_watch;
mod kept_map;
#[cfg(test)]
mod kept_map_test;
#[cfg(all(test, target_os = "linux"))]
mod kernel_link_test;
mod kv;
mod multiderp;
#[cfg(test)]
mod netmap_ping_test;
mod netmon;
mod netstack_actor;
#[cfg(test)]
mod no_addresses_test;
mod outbox;
#[cfg(test)]
mod packet_tunnel_test;
mod packetfilter;
mod path_discoverer;
#[cfg(test)]
mod peer_api_test;
#[cfg(test)]
mod peer_health_test;
pub mod peer_tracker;
#[cfg(test)]
mod ping_test;
mod port_mapper;
mod registry;
mod relay_manager;
#[cfg(test)]
mod relay_offer_test;
#[cfg(test)]
mod relay_test;
#[cfg(test)]
mod restart_test;
mod retained_bus;
mod route_updater;
#[cfg(test)]
mod sim_link_test;
#[cfg(test)]
mod slow_link;
mod src_filter;
#[cfg(test)]
mod stranger_test;
mod stunner;
mod tailnet_lock;
mod task;
#[cfg(any(test, feature = "test-util"))]
mod test_control;
#[cfg(test)]
mod test_derp;
#[cfg(any(test, feature = "test-util"))]
mod test_node;
#[cfg(test)]
mod throughput_test;
/// A control server and whole nodes, for the tests of crates built on this one (feature `test-util`).
/// Never for a program.
#[cfg(feature = "test-util")]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod testing {
    pub use crate::{
        test_control::{Requests, TestControl},
        test_node::{ECHO_PORT, Link, Relay, TestNode, free_port},
    };
}
#[cfg(test)]
mod test_util;
mod udp;

pub(crate) use env::Env;
pub use env::StopMark;
pub use error::{Error, ErrorKind};
pub use kameo::actor::{ActorRef, Spawn};
pub use netstack_actor::netstack_restarts_after_panic;
pub use registry::Registry;
pub use task::{ErasedTask, Task};
/// Whether the classical WireGuard handshake was left out, as it is unless `classical-fallback` is on.
pub use ts_tunnel::POST_QUANTUM_ONLY;

/// The runtime for a tailscale device.
pub struct Runtime {
    env: Env,
    mappings: Mappings,
    /// The routes this node offers, shared with the [`ControlRunner`].
    advertise_routes: Arc<std::sync::Mutex<Vec<ipnet::IpNet>>>,
    /// What the application says of itself, shared in the same way.
    app_info: Arc<std::sync::Mutex<ts_control::AppInfo>>,
    /// The overlay transport of the embedder's packet tunnel, if it has asked for one.
    packet_tunnel: Option<ts_transport::OverlayTransportId>,
}

/// Configuration for starting a [`Runtime`].
#[derive(Debug, Clone)]
pub struct Config {
    /// The control configuration to use.
    pub control_config: ts_control::Config,
    /// The auth key to use to connect to the control server.
    pub auth_key: Option<String>,
    /// The keys to use.
    pub keys: ts_keys::NodeState,
    /// Bytes of buffer for each direction of each UDP socket.
    pub udp_buffer_size: usize,
    /// Datagrams each direction of each UDP socket can hold.
    pub udp_message_count: usize,
    /// How the netstack's TCP connections behave.
    pub tcp: netstack::netcore::TcpOptions,
    /// The UDP port for traffic with peers, or 0 for any.
    pub udp_port: u16,
    /// Whether to ask the router for a port through which peers can reach us.
    pub port_mapping: bool,
    /// The login names of the users whose devices are heard; `None` for all devices.
    pub allowed_users: Option<Vec<String>>,
}

impl kameo::Actor for Runtime {
    type Error = Error;
    type Args = Config;

    async fn on_start(config: Config, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let mut env = Env::new(config.keys);
        env.allowed_users = config.allowed_users.map(Into::into);

        env.bus.link(&slf).await;
        env.scheduler.link(&slf).await;
        env.registry.link(&slf).await;

        #[cfg(feature = "console")]
        {
            // Runs detached.
            if let Err(e) =
                kameo::console::serve((core::net::Ipv4Addr::new(127, 0, 0, 1), 9999)).await
            {
                tracing::error!(error = %e, "console died");
            };
        }

        DataplaneActor::supervise(&slf, env.clone())
            // The others hold the queues of this one, so the node ends with it.
            .restart_limit(0, Duration::ZERO)
            .spawn()
            .await;

        let (netstack_id, netstack_up, netstack_down) = env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        disco::Disco::supervise(&slf, env.clone()).spawn().await;

        Multiderp::supervise(&slf, env.clone()).spawn().await;
        direct::DirectActor::supervise(&slf, (env.clone(), config.udp_port))
            .spawn()
            .await;

        let mappings = Mappings::default();
        if config.port_mapping {
            let args = PortMapper::args(env.clone(), mappings.clone());
            PortMapper::supervise(&slf, args).spawn().await;
        }

        route_updater::RouteUpdater::supervise(&slf, (env.clone(), netstack_id))
            .spawn()
            .await;
        packetfilter::PacketfilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        exit_dns::ExitDnsFilter::supervise(&slf, env.clone())
            .spawn()
            .await;
        src_filter::SourceFilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        home_region::HomeRegion::supervise(&slf, env.clone())
            .spawn()
            .await;
        stunner::Stunner::supervise(&slf, env.clone()).spawn().await;
        path_discoverer::PathDiscoverer::supervise(&slf, env.clone())
            .spawn()
            .await;
        relay_manager::RelayManager::supervise(&slf, env.clone())
            .spawn()
            .await;

        if let Some(mon) = ts_netmon::platform_mon() {
            netmon::NetmonActor::supervise(&slf, (env.clone(), Arc::new(mon)))
                .spawn()
                .await;
        }

        PeerTracker::supervise(&slf, env.clone()).spawn().await;

        NetstackActor::supervise(
            &slf,
            (
                env.clone(),
                netstack::netcore::Config {
                    tcp: config.tcp,
                    udp_buffer_size: config.udp_buffer_size,
                    udp_message_count: config.udp_message_count,
                    command_channel_capacity: Some(128),
                    ..Default::default()
                },
                netstack_id,
                netstack_up,
                Arc::new(Mutex::new(netstack_down)),
                Default::default(),
            ),
        )
        .restart_limit(netstack_actor::RESTARTS, netstack_actor::QUIET)
        .spawn()
        .await;

        control_runner::DialerActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        let params =
            control_runner::Params::new(config.control_config, config.auth_key, env.clone());
        let advertise_routes = params.advertise_routes.clone();
        let app_info = params.app_info.clone();
        ControlRunner::supervise(&slf, params)
            // It stops whenever the connection to control is lost, however often that happens.
            .restart_limit(u32::MAX, Duration::ZERO)
            .spawn()
            .await;

        // Actors we forward messages for:
        env.wait::<ControlRunner>(None).await?;
        env.wait::<NetstackActor>(None).await?;
        env.wait::<PeerTracker>(None).await?;
        env.wait::<packetfilter::PacketfilterUpdater>(None).await?;
        env.wait::<exit_dns::ExitDnsFilter>(None).await?;
        env.wait::<path_discoverer::PathDiscoverer>(None).await?;

        Ok(Self {
            env,
            mappings,
            advertise_routes,
            app_info,
            packet_tunnel: None,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.mappings.ended().await;
        // They are linked, not supervised, and a link doesn't stop them when this stops normally. The other
        // actors have stopped by now, so nobody needs them any more.
        stop_and_wait(&self.env.bus).await;
        stop_and_wait(&self.env.scheduler).await;
        stop_and_wait(&self.env.registry).await;
        self.env.stop_notifications();
        Ok(())
    }
}

/// Stops an actor and waits until it has.
async fn stop_and_wait<A: kameo::Actor>(actor: &ActorRef<A>) {
    if let Err(error) = actor.stop_gracefully().await {
        tracing::debug!(%error, "already stopped");
    }
    actor.wait_for_shutdown().await;
}

impl Runtime {
    /// Stops the runtime and returns when it has cleaned up. [`ActorRef::wait_for_shutdown`] returns before that.
    pub async fn stop(runtime: &ActorRef<Self>) {
        if let Err(error) = runtime.ask(BeginStop).await {
            tracing::debug!(%error, "the runtime has already stopped");
        }
        if let Err(error) = runtime.stop_gracefully().await {
            tracing::debug!(%error, "the runtime has already stopped");
        }
        runtime
            .wait_for_shutdown_with_result(|result| {
                if let Err(error) = result {
                    tracing::error!(%error, "stopping the runtime");
                }
            })
            .await;
    }
}

macro_rules! forward {
    ($actor:ty, $($msg:ty),* $(,)?) => {
        $(
            pub use $msg;

            impl kameo::message::Message<$msg> for Runtime {
                type Reply = RegForwarded<$actor, $msg>;

                async fn handle(
                    &mut self,
                    msg: $msg,
                    ctx: &mut Context<Self, Self::Reply>,
                ) -> RegForwarded<$actor, $msg> {
                    self.env.forward(ctx, None, msg).await
                }
            }
        )*
    };
}

forward!(NetstackActor, netstack_actor::GetChannel);
forward!(path_discoverer::PathDiscoverer, path_discoverer::PeerPaths);
forward!(
    DataplaneActor,
    dataplane::DroppedPackets,
    dataplane::GetPeerHealth,
    dataplane::PeerHealthChanges,
);
#[cfg(test)]
forward!(DataplaneActor, dataplane::GetDataplane);
pub use dataplane::PeerHealth;
pub use path_discoverer::PeerPath;
forward!(home_region::HomeRegion, home_region::GetNetworkReport);
pub use control_runner::KeptMapState;
pub use home_region::{NetworkReport, RegionLatency};
pub use tailnet_lock::{FilteredPeer, TailnetLockState, TrustedKey};
#[doc(inline)]
pub use ts_derp::RegionId;
#[doc(inline)]
pub use ts_tunnel::PendingHandshake;
forward!(
    ControlRunner,
    control_runner::Ipv4,
    control_runner::Ipv6,
    control_runner::SelfNode,
    control_runner::AuthUrl,
    control_runner::DnsConfig,
    control_runner::SshPolicy,
    control_runner::TailnetLock,
    control_runner::TailnetLockStatus,
    control_runner::ControlConnection,
    control_runner::Logout,
    control_runner::ControlMessages,
    control_runner::KeptNetworkMap,
);
forward!(packetfilter::PacketfilterUpdater, packetfilter::AllowsTcp);
forward!(exit_dns::ExitDnsFilter, exit_dns::ExitNodeDnsAllows);
forward!(
    PeerTracker,
    peer_tracker::PeerByName,
    peer_tracker::PeerByTailnetIp,
    peer_tracker::PeerByAcceptedRoute,
    peer_tracker::UserByTailnetIp,
    peer_tracker::AllPeers,
    peer_tracker::PeerChanges,
    peer_tracker::UserById,
);

/// Offer these routes to the tailnet in place of those offered so far, as Go's
/// `AdvertiseRoutes` pref does: an empty list withdraws them all.
#[derive(Debug, Clone)]
pub struct SetAdvertisedRoutes(pub Vec<ipnet::IpNet>);

impl kameo::message::Message<SetAdvertisedRoutes> for Runtime {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        msg: SetAdvertisedRoutes,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        control_runner::change(&self.env, &self.advertise_routes, msg.0).await
    }
}

/// What the application says of itself from now on.
#[derive(Debug, Clone)]
pub struct SetAppInfo(pub ts_control::AppInfo);

impl kameo::message::Message<SetAppInfo> for Runtime {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        msg: SetAppInfo,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        control_runner::change(&self.env, &self.app_info, msg.0).await
    }
}

/// What marks the node as stopping once it is dropped: see [`StopMark`].
pub struct GetStopMark;

impl kameo::message::Message<GetStopMark> for Runtime {
    type Reply = StopMark;

    async fn handle(&mut self, _: GetStopMark, _: &mut Context<Self, Self::Reply>) -> StopMark {
        self.env.stop_mark()
    }
}

/// The node begins to stop: its parts may go in any order now.
struct BeginStop;

impl kameo::message::Message<BeginStop> for Runtime {
    type Reply = ();

    async fn handle(&mut self, _: BeginStop, _: &mut Context<Self, Self::Reply>) {
        self.env.begin_stop();
    }
}

/// Choose which of the peers' routes are used: the exit node, and whether subnet routes are.
#[derive(Debug, Clone)]
pub struct SetRoutePrefs(pub ts_control::RoutePrefs);

/// Only the newest preferences count.
impl outbox::BusMessage for ts_control::RoutePrefs {
    const WAITING: outbox::Waiting = outbox::Waiting::Merge;
}

/// The port of this node's PeerAPI, which it then advertises to control as its `peerapi4` and
/// `peerapi6` services; `None` advertises none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerApiPort(pub Option<u16>);

/// Only the newest port counts.
impl outbox::BusMessage for PeerApiPort {
    const WAITING: outbox::Waiting = outbox::Waiting::Merge;
}

impl kameo::message::Message<PeerApiPort> for Runtime {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        msg: PeerApiPort,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.env.publish(msg).await
    }
}

impl kameo::message::Message<SetRoutePrefs> for Runtime {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        msg: SetRoutePrefs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.env.publish(msg.0).await
    }
}

/// Create an overlay transport for raw IP packets, and send the packets for this node's own
/// addresses to it from now on instead of to the netstack. Meant for an embedder with a TUN
/// device or a platform packet tunnel. A second request replaces the first.
///
/// Packets for it wait while it has no room, back to the sockets they came from, rather than being
/// dropped, as long as it takes some, and for up to 50 ms while it takes none; see
/// [`ts_dataplane::async_tokio::DataPlane::new_overlay_queues`].
#[derive(Debug, Copy, Clone)]
pub struct NewPacketTunnel;

/// As [`NewPacketTunnel`], with this many queues to receive from, for as many readers, such as
/// a TUN device's queues. Each packet goes to one of them by its flow.
#[derive(Debug, Copy, Clone)]
pub struct NewPacketTunnelQueues(pub core::num::NonZeroUsize);

/// The reply to [`NewPacketTunnel`]: the transport's id, where to send packets from the
/// embedder, and where packets for it arrive.
pub type PacketTunnelChannels = (
    ts_transport::OverlayTransportId,
    ts_dataplane::async_tokio::Tx<ts_dataplane::async_tokio::FromOverlay>,
    ts_dataplane::async_tokio::Rx<ts_dataplane::async_tokio::ToOverlay>,
);

/// The reply to [`NewPacketTunnelQueues`]: as [`PacketTunnelChannels`], with a receiver for each
/// queue.
pub type PacketTunnelQueues = (
    ts_transport::OverlayTransportId,
    ts_dataplane::async_tokio::Tx<ts_dataplane::async_tokio::FromOverlay>,
    Vec<ts_dataplane::async_tokio::Rx<ts_dataplane::async_tokio::ToOverlay>>,
);

impl kameo::message::Message<NewPacketTunnel> for Runtime {
    type Reply = Result<PacketTunnelChannels, Error>;

    async fn handle(
        &mut self,
        _msg: NewPacketTunnel,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (id, up, mut down) = self.new_packet_tunnel(core::num::NonZeroUsize::MIN).await?;
        Ok((id, up, down.pop().expect("one queue")))
    }
}

impl kameo::message::Message<NewPacketTunnelQueues> for Runtime {
    type Reply = Result<PacketTunnelQueues, Error>;

    async fn handle(
        &mut self,
        NewPacketTunnelQueues(queues): NewPacketTunnelQueues,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.new_packet_tunnel(queues).await
    }
}

impl Runtime {
    async fn new_packet_tunnel(
        &mut self,
        queues: core::num::NonZeroUsize,
    ) -> Result<PacketTunnelQueues, Error> {
        let new = dataplane::NewOverlayQueues {
            queues,
            backpressure: ts_dataplane::async_tokio::Backpressure::Wait,
        };
        let (id, up, down) = self.env.ask::<DataplaneActor, _>(None, new, true).await?;
        self.env
            .ask::<route_updater::RouteUpdater, _>(None, route_updater::SetSelfOverlay(id), true)
            .await?;

        // The tunnel before this one gets nothing more, so its receiver ends.
        if let Some(id) = self.packet_tunnel.replace(id) {
            let remove = dataplane::RemoveOverlayTransport { id };
            // The new one works all the same.
            self.env
                .ask::<DataplaneActor, _>(None, remove, true)
                .await
                .sent(&self.env, "removing the packet tunnel before this one");
        }

        Ok((id, up, down))
    }
}
