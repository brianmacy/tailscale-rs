//! Chooses the DERP region through which peers reach us.

use std::{
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use kameo::{
    actor::{ActorRef, WeakActorRef},
    message::{Context, Message},
};
use rand::seq::IteratorRandom;
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;
use ts_control::DerpMap;
use ts_derp::RegionId;
use ts_netcheck::{HomePicker, IpVersions, Latencies, Report};

use crate::{
    Error,
    control_runner::ControlConnected,
    env::Env,
    kv,
    multiderp::{LastHeard, Uniderp},
    netmon::{self, Network},
    path_discoverer::LOG_TARGET,
    port_mapper::PortMapped,
};

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("home region");

/// The time between measurements over HTTPS, if the network stays the same.
const HTTPS_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Our home region, if we have one.
pub(crate) fn home_region(store: &kv::KvStore, owner: ts_kv_store::Owner) -> Option<RegionId> {
    store.HomeRegion.get(owner, &())
}

/// The short name of a region, such as `nyc`, or its number if we don't know it.
pub(crate) fn region_code(store: &kv::KvStore, owner: ts_kv_store::Owner, id: RegionId) -> String {
    let code = store
        .DerpMap
        .with(owner, &id, |region| region.info.code.clone());
    code.unwrap_or_else(|| id.0.to_string())
}

/// What this node last found out about the network it is in, as [`GetNetworkReport`] answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, kameo::Reply)]
pub struct NetworkReport {
    /// Whether a STUN server answered. If none did, UDP is blocked, or nothing has been measured yet.
    pub udp: bool,
    /// Our outside addresses, as the STUN servers see them.
    pub addresses: Vec<SocketAddr>,
    /// Whether the router uses another outside port for each destination, which makes direct paths
    /// hard to find. `None` if fewer than two servers answered.
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// The router's outside address and port from which packets come to us, if it maps one.
    pub port_mapping: Option<SocketAddrV4>,
    /// The protocols for port mappings that the router speaks: NAT-PMP, PCP and UPnP.
    pub port_mapping_protocols: Vec<&'static str>,
    /// The DERP regions that answered, nearest first.
    pub regions: Vec<RegionLatency>,
}

/// A DERP region and how far away it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionLatency {
    /// Its number in the DERP map, as in a node's `derp_region`.
    pub id: RegionId,
    /// Its short name, such as `nyc`, or its number if control gave none.
    pub code: String,
    /// Its name.
    pub name: String,
    /// The round trip to it.
    pub latency: Duration,
    /// Whether peers reach us through it.
    pub is_home: bool,
}

/// Asks what this node last found out about its network.
#[derive(Debug, Clone, Copy)]
pub struct GetNetworkReport;

/// Chooses the home region again after each [`Report`], and puts it into the store.
///
/// If no STUN server answers, this measures over HTTPS, in a task of its own.
pub struct HomeRegion {
    env: Env,
    picker: HomePicker,
    is_connected: bool,
    network: Option<Network>,
    https: Option<AbortOnDropHandle<()>>,
    /// When the last measurement over HTTPS began.
    https_at: Option<Instant>,
    /// The last report of this network.
    report: Arc<Report>,
    /// What was last measured, by STUN or over HTTPS.
    latency: Latencies,
    port_mapped: PortMapped,
}

/// What we measured over HTTPS.
struct Measured(Latencies);

impl HomeRegion {
    fn derp_map(&self) -> DerpMap {
        self.env.kv_store().DerpMap.with_iter(KV_OWNER, |regions| {
            regions.map(|(&id, region)| (id, region.clone())).collect()
        })
    }

    fn measure_https(&mut self, map: DerpMap, actor: WeakActorRef<Self>) {
        if self.https.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        self.https_at = Some(Instant::now());
        self.https = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let measured = ts_netcheck::measure_derp_map(&map, &Default::default()).await;
            let latency = measured
                .into_iter()
                .map(|region| (region.id, region.latency));
            if let Some(actor) = actor.upgrade()
                && let Err(error) = actor.tell(Measured(latency.collect())).await
            {
                tracing::debug!(%error, "the home region actor has stopped");
            }
        })));
    }

    async fn last_heard(&self) -> Option<Instant> {
        let name = Uniderp::name(self.picker.home()?);
        match self
            .env
            .ask::<Uniderp, _>(Some(name), LastHeard, false)
            .await
        {
            Ok(at) => at,
            Err(error) => {
                tracing::debug!(%error, "asking the home region's connection");
                None
            }
        }
    }

    async fn choose(&mut self, map: &DerpMap, latency: Latencies) {
        self.latency.clone_from(&latency);
        let last_heard = self.last_heard().await;
        let best = self.picker.update(map, latency.clone(), last_heard);

        let store = self.env.kv_store();
        let current = home_region(store, KV_OWNER);
        let usable = current.filter(|home| map.contains_key(home));
        let home = match (best, usable) {
            // Peers would not hear of the new one.
            (_, Some(current)) if !self.is_connected => Some(current),
            (None, Some(current)) => Some(current),
            // Any region is better than none, as in Go (`pickDERPFallback`).
            (None, None) => {
                let regions = map.iter().filter(|(_, r)| ts_netcheck::can_be_home(r));
                regions.map(|(&id, _)| id).choose(&mut rand::rng())
            }
            (best, _) => best,
        };
        if home == current {
            return;
        }

        let mut txn = store.begin_transaction(KV_OWNER);
        txn.HomeRegion.clear();
        if let Some(home) = home {
            txn.HomeRegion.insert((), home);
        }
        txn.commit().unwrap();

        let name = |id: Option<RegionId>| {
            id.map_or_else(|| "none".to_owned(), |id| region_code(store, KV_OWNER, id))
        };
        let rtt = |id: Option<RegionId>| id.and_then(|id| latency.get(&id));
        tracing::info!(
            target: LOG_TARGET,
            region = %name(home),
            rtt = ?rtt(home),
            before = %name(current),
            rtt_before = ?rtt(current),
            "home region"
        );
    }
}

impl kameo::Actor for HomeRegion {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<ControlConnected>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<Arc<Report>>(&slf).await?;
        env.subscribe::<PortMapped>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            picker: Default::default(),
            is_connected: false,
            network: None,
            https: None,
            https_at: None,
            report: Default::default(),
            latency: Default::default(),
            port_mapped: Default::default(),
        })
    }
}

impl Message<ControlConnected> for HomeRegion {
    type Reply = ();

    async fn handle(&mut self, msg: ControlConnected, _: &mut Context<Self, Self::Reply>) {
        self.is_connected = msg.0;
    }
}

impl Message<Arc<netmon::State>> for HomeRegion {
    type Reply = ();

    async fn handle(&mut self, state: Arc<netmon::State>, _: &mut Context<Self, Self::Reply>) {
        let network = Some(Network::from(&*state));
        if self.network != network {
            self.network = network;
            self.picker.forget_latencies();
            self.https = None;
            self.https_at = None;
            self.report = Default::default();
            self.latency.clear();
        }
    }
}

impl Message<PortMapped> for HomeRegion {
    type Reply = ();

    async fn handle(&mut self, mapped: PortMapped, _: &mut Context<Self, Self::Reply>) {
        self.port_mapped = mapped;
    }
}

impl Message<GetNetworkReport> for HomeRegion {
    type Reply = NetworkReport;

    async fn handle(
        &mut self,
        _: GetNetworkReport,
        _: &mut Context<Self, Self::Reply>,
    ) -> NetworkReport {
        let store = self.env.kv_store();
        let home = home_region(store, KV_OWNER);
        let map = self.derp_map();
        let mut regions: Vec<_> = self
            .latency
            .iter()
            .filter_map(|(id, &latency)| {
                let info = &map.get(id)?.info;
                Some(RegionLatency {
                    id: *id,
                    code: region_code(store, KV_OWNER, *id),
                    name: info.name.clone(),
                    latency,
                    is_home: home == Some(*id),
                })
            })
            .collect();
        regions.sort_by_key(|region| region.latency);
        let PortMapped {
            external,
            protocols,
        } = self.port_mapped;
        let spoken = [
            (protocols.nat_pmp, "NAT-PMP"),
            (protocols.pcp, "PCP"),
            (protocols.upnp, "UPnP"),
        ];
        NetworkReport {
            udp: self.report.udp(),
            addresses: self.report.global_addrs().collect(),
            mapping_varies_by_dest_ip: self.report.mapping_varies_by_dest_ip,
            port_mapping: external,
            port_mapping_protocols: spoken.iter().filter(|p| p.0).map(|p| p.1).collect(),
            regions,
        }
    }
}

impl Message<Arc<Report>> for HomeRegion {
    type Reply = ();

    async fn handle(&mut self, report: Arc<Report>, ctx: &mut Context<Self, Self::Reply>) {
        self.report = report.clone();
        let offline = IpVersions {
            ipv4: false,
            ipv6: false,
        };
        let versions = self.network.as_ref().map(Network::ip_versions);
        let map = self.derp_map();
        if map.is_empty() || versions == Some(offline) {
            return;
        }

        let is_recent = |at: Instant| at.elapsed() < HTTPS_INTERVAL;
        if report.udp() || self.https_at.is_some_and(is_recent) {
            self.choose(&map, report.latency()).await;
        } else {
            self.measure_https(map, ctx.actor_ref().downgrade());
        }
    }
}

impl Message<Measured> for HomeRegion {
    type Reply = ();

    async fn handle(&mut self, Measured(latency): Measured, _: &mut Context<Self, Self::Reply>) {
        let map = self.derp_map();
        self.choose(&map, latency).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use kameo::actor::Spawn;
    use tokio::net::TcpListener;
    use ts_control::DerpRegion;
    use ts_derp::{IpUsage, RegionInfo, ServerConnInfo, TlsValidationConfig};
    use ts_keys::NodeState;

    use super::*;
    use crate::{
        control_runner,
        dataplane::DataplaneActor,
        multiderp::{Heard, Multiderp},
        test_util,
    };

    fn id(id: u32) -> RegionId {
        RegionId(id.try_into().unwrap())
    }

    /// Two regions with a server on this port of this machine, or one that can't be measured over HTTPS.
    fn set_map(env: &Env, https_port: Option<u16>) {
        let mut txn = env.kv_store().begin_transaction(control_runner::KV_OWNER);
        for (number, code) in [(1, "nyc"), (2, "tor")] {
            let info = RegionInfo {
                name: code.to_owned(),
                code: code.to_owned(),
                no_measure_no_home: false,
            };
            let server = ServerConnInfo {
                hostname: String::new(),
                ipv4: https_port.map_or(IpUsage::Disable, |_| {
                    IpUsage::FixedAddr(Ipv4Addr::LOCALHOST)
                }),
                ipv6: IpUsage::Disable,
                tls_validation_config: TlsValidationConfig::CommonName {
                    common_name: String::new(),
                },
                https_port: https_port.unwrap_or(443),
                stun_port: None,
                stun_only: false,
                supports_port_80: false,
            };
            let servers = vec![server];
            txn.DerpMap.insert(id(number), DerpRegion { info, servers });
        }
        txn.commit().unwrap();
    }

    struct Setup {
        env: Env,
        actor: ActorRef<HomeRegion>,
    }

    impl Setup {
        async fn new(is_connected: bool) -> Self {
            let env = Env::new(NodeState::generate());
            set_map(&env, None);
            let actor = HomeRegion::spawn(env.clone());
            actor.wait_for_startup().await;
            let setup = Self { env, actor };
            setup.connected(is_connected).await;
            setup
        }

        async fn connected(&self, is_connected: bool) {
            let msg = ControlConnected(is_connected);
            self.actor.ask(msg).await.unwrap();
        }

        /// The home region after a report with these latencies in milliseconds.
        async fn measured(&self, latencies: &[(u32, u64)]) -> Option<u32> {
            let mut report = Report::default();
            for &(region, ms) in latencies {
                let rtt = Duration::from_millis(ms);
                report.latency_v4.insert(id(region), rtt);
            }
            self.actor.ask(Arc::new(report)).await.unwrap();
            self.home()
        }

        fn home(&self) -> Option<u32> {
            let home = home_region(self.env.kv_store(), KV_OWNER);
            home.map(|id| id.0.get())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_changes_are_logged() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let setup = Setup::new(true).await;
        assert_eq!(setup.measured(&[(1, 20), (2, 50)]).await, Some(1));
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("home region region=nyc rtt=Some(20ms) before=none"),
            "{lines:?}"
        );

        // A faster one is not yet a better one.
        assert_eq!(setup.measured(&[(1, 25), (2, 21)]).await, Some(1));
        assert!(log.take().is_empty());

        assert_eq!(setup.measured(&[(1, 90), (2, 10)]).await, Some(2));
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("region=tor rtt=Some(10ms) before=nyc rtt_before=Some(90ms)"),
            "{lines:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_network_report_is_of_this_network() {
        let setup = Setup::new(true).await;
        let report = async || setup.actor.ask(GetNetworkReport).await.unwrap();
        assert_eq!(report().await, NetworkReport::default());

        setup.measured(&[(1, 50), (2, 20)]).await;
        let external = "192.0.2.1:41641".parse().unwrap();
        let mapped = PortMapped {
            external: Some(external),
            protocols: ts_portmapper::Protocols {
                nat_pmp: true,
                pcp: false,
                upnp: true,
            },
        };
        setup.actor.ask(mapped).await.unwrap();
        let region = |number, code: &str, ms, is_home| RegionLatency {
            id: id(number),
            code: code.into(),
            name: code.into(),
            latency: Duration::from_millis(ms),
            is_home,
        };
        let known = NetworkReport {
            udp: true,
            port_mapping: Some(external),
            port_mapping_protocols: vec!["NAT-PMP", "UPnP"],
            regions: vec![region(2, "tor", 20, true), region(1, "nyc", 50, false)],
            ..Default::default()
        };
        assert_eq!(report().await, known);

        // In another network, nothing of that is known.
        let state = Arc::new(test_util::network(&["192.0.2.2/24"]));
        setup.actor.ask(state).await.unwrap();
        setup.actor.ask(PortMapped::default()).await.unwrap();
        assert_eq!(report().await, NetworkReport::default());
    }

    /// Peers learn from control where we are, so they would go on sending to the old one.
    #[tokio::test(start_paused = true)]
    async fn the_region_stays_while_control_is_gone() {
        let setup = Setup::new(false).await;
        // But the first one is better than none.
        assert_eq!(setup.measured(&[(1, 20), (2, 50)]).await, Some(1));
        assert_eq!(setup.measured(&[(2, 50)]).await, Some(1));
        setup.connected(true).await;
        assert_eq!(setup.measured(&[(2, 50)]).await, Some(2));
        // The first one answers again.
        assert_eq!(setup.measured(&[(1, 20), (2, 50)]).await, Some(1));
    }

    /// One lost STUN answer is no reason to leave, if the server goes on sending.
    #[tokio::test(start_paused = true)]
    async fn the_region_stays_while_its_server_sends() {
        let setup = Setup::new(true).await;
        let env = &setup.env;
        DataplaneActor::spawn(env.clone()).wait_for_startup().await;
        let multiderp = Multiderp::spawn(env.clone());
        multiderp.wait_for_startup().await;
        assert_eq!(setup.measured(&[(1, 20), (2, 50)]).await, Some(1));

        let name = Some(Uniderp::name(id(1)));
        env.ask::<Uniderp, _>(name, Heard, true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(setup.measured(&[(2, 50)]).await, Some(1));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(setup.measured(&[(2, 50)]).await, Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn there_is_a_region_without_any_measurement() {
        let setup = Setup::new(true).await;
        setup.measured(&[]).await;
        // After it has tried to measure over HTTPS.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let home = setup.home();
        assert!(home.is_some());
        for _ in 0..20 {
            assert_eq!(setup.measured(&[]).await, home);
            tokio::time::sleep(Duration::from_secs(25)).await;
            assert_eq!(setup.home(), home);
        }

        let other = if home == Some(1) { 2 } else { 1 };
        assert_eq!(setup.measured(&[(other, 50)]).await, Some(other));
    }

    /// It takes many more packets than STUN.
    #[tokio::test]
    async fn https_is_not_measured_with_every_report() {
        let setup = Setup::new(true).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        set_map(&setup.env, Some(listener.local_addr().unwrap().port()));

        // The server hangs up, so that the measurement ends. The first connection can take long on a busy
        // machine, so it gets more time when one is expected.
        let connections = async |expected: bool| {
            let mut connections = 0;
            let mut wait = if expected {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(500)
            };
            while tokio::time::timeout(wait, listener.accept()).await.is_ok() {
                connections += 1;
                wait = Duration::from_millis(500);
            }
            connections
        };
        for addr in ["192.0.2.1/24", "192.0.2.2/24"] {
            let state = Arc::new(test_util::network(&[addr]));
            setup.actor.ask(state).await.unwrap();
            for is_first in [true, false, false] {
                setup.measured(&[]).await;
                assert_eq!(connections(is_first).await > 0, is_first, "{addr}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_chosen_without_a_network() {
        let setup = Setup::new(true).await;
        let state = Arc::new(test_util::network(&["127.0.0.1/8"]));
        setup.actor.ask(state).await.unwrap();
        setup.measured(&[]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(setup.home(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_removed_region_is_left() {
        let setup = Setup::new(true).await;
        assert_eq!(setup.measured(&[(1, 20), (2, 50)]).await, Some(1));
        let store = setup.env.kv_store();
        let mut txn = store.begin_transaction(control_runner::KV_OWNER);
        txn.DerpMap.remove(&id(1));
        txn.commit().unwrap();
        setup.connected(false).await;
        assert_eq!(setup.measured(&[(2, 50)]).await, Some(2));
    }
}
