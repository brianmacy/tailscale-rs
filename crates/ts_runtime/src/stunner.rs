use std::{io, sync::Arc, time::Duration};

use kameo::{
    actor::{ActorRef, WeakActorRef},
    message::{Context, Message, StreamMessage},
};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::task::AbortOnDropHandle;
use ts_netcheck::{IpVersions, Report, Response, stun};

use crate::{
    dataplane::IncomingStunMsg,
    direct::{DirectActor, SendStun},
    env::Env,
    error::Sent as _,
    home_region::home_region,
    kv,
    netmon::{self, Network},
    outbox::{BusMessage, Waiting},
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("stunner");

/// How often all regions are asked, and not only the nearest ones. As in Go (`fullReportInterval`).
const ALL_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How many answers may wait for the report. Anybody can send what looks like one.
const MAX_RESPONSES: usize = 256;

/// The time from one report to the next. As in Go: at random, and always below the 30 seconds after
/// which many routers forget a connection.
fn interval() -> Duration {
    Duration::from_millis(rand::random_range(20_000..26_000))
}

/// Actor that asks STUN servers again and again how they see this node, and publishes what they say
/// as an [`Arc<Report>`].
pub struct Stunner {
    env: Env,
    network: Option<Network>,
    last: Option<Arc<Report>>,
    /// When all regions were asked.
    asked_all: Option<Instant>,
    running: Option<Running>,
    /// Whether something has changed since the running report began.
    again: bool,
    timer: Option<AbortOnDropHandle<()>>,
    /// The id of the next report.
    next_id: u64,
}

/// A report that is being made. It has a task of its own, so that this actor always takes messages.
struct Running {
    id: u64,
    responses: mpsc::Sender<Response>,
    task: AbortOnDropHandle<()>,
}

/// It is time for the next report.
struct Tick;

/// The report with this id is done.
struct Finished(u64, Report);

/// Sends a message unless the actor has stopped.
async fn tell<M: Send + 'static>(actor: &WeakActorRef<Stunner>, msg: M)
where
    Stunner: Message<M>,
{
    if let Some(actor) = actor.upgrade()
        && let Err(error) = actor.tell(msg).await
    {
        tracing::debug!(%error, "the stun actor has stopped");
    }
}

impl Stunner {
    fn start(&mut self, slf: &ActorRef<Self>) {
        if let Some(running) = &self.running
            && !running.task.is_finished()
        {
            self.again = true;
            return;
        }
        self.again = false;

        // Set here and not at the end, so that there is a next report whatever happens to this one.
        self.timer = Some(AbortOnDropHandle::new(tokio::spawn({
            let actor = slf.downgrade();
            async move {
                tokio::time::sleep(interval()).await;
                tell(&actor, Tick).await;
            }
        })));

        let store = self.env.kv_store();
        let map: ts_control::DerpMap = store.DerpMap.with_iter(KV_OWNER, |regions| {
            regions.map(|(&id, region)| (id, region.clone())).collect()
        });
        if map.is_empty() {
            tracing::debug!("skipping stun, servers not populated yet");
            return;
        }
        let home = home_region(store, KV_OWNER);
        let versions = self.network.as_ref().map(Network::ip_versions);
        let versions = versions.unwrap_or(IpVersions {
            ipv4: true,
            ipv6: true,
        });

        let mut last = self.last.clone();
        if self.asked_all.is_none_or(|at| at.elapsed() >= ALL_INTERVAL) {
            last = None;
            self.asked_all = Some(Instant::now());
        }

        let id = self.next_id;
        self.next_id += 1;
        let (responses, mut responses_rx) = mpsc::channel(MAX_RESPONSES);
        let env = self.env.clone();
        let actor = slf.downgrade();
        let task = tokio::spawn(async move {
            let send = |buf, ep| {
                let env = env.clone();
                async move {
                    let sent = env.ask::<DirectActor, _>(None, SendStun { buf, ep }, true);
                    sent.await.map_err(io::Error::other)
                }
            };
            let report = ts_netcheck::report(
                &map,
                versions,
                last.as_deref(),
                home,
                send,
                &mut responses_rx,
            );
            let report = report.await;
            tell(&actor, Finished(id, report)).await;
        });
        self.running = Some(Running {
            id,
            responses,
            task: AbortOnDropHandle::new(task),
        });
    }
}

/// Whoever misses one gets the addresses and latencies again with the next.
impl BusMessage for Arc<Report> {
    const WAITING: Waiting = Waiting::Merge;
}

impl kameo::Actor for Stunner {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<IncomingStunMsg>(&slf).await?;
        env.register(None, &slf).await?;

        let mut stunner = Self {
            env,
            network: None,
            last: None,
            asked_all: None,
            running: None,
            again: false,
            timer: None,
            next_id: 0,
        };
        stunner.start(&slf);
        Ok(stunner)
    }
}

impl Message<Tick> for Stunner {
    type Reply = ();

    async fn handle(&mut self, _: Tick, ctx: &mut Context<Self, Self::Reply>) {
        self.start(ctx.actor_ref());
    }
}

impl Message<Finished> for Stunner {
    type Reply = ();

    async fn handle(
        &mut self,
        Finished(id, report): Finished,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.running.as_ref().is_none_or(|running| running.id != id) {
            tracing::debug!("a stun report of another network came too late");
            return;
        }
        self.running = None;
        tracing::debug!(?report, "stun report");
        if !report.udp() && self.last.as_ref().is_none_or(|last| last.udp()) {
            tracing::warn!("no stun server answers");
        }

        let report = Arc::new(report);
        self.last = Some(report.clone());
        self.env
            .publish(report)
            .await
            .sent(&self.env, "publishing the STUN report");

        if self.again {
            self.start(ctx.actor_ref());
        }
    }
}

impl Message<IncomingStunMsg> for Stunner {
    type Reply = ();

    async fn handle(&mut self, msg: IncomingStunMsg, _ctx: &mut Context<Self, Self::Reply>) {
        // Anybody can send these, so there is no more than a debug message.
        let response = msg.sender.as_udp().zip(stun::try_decode(&msg.pkt));
        let Some((from, (txn, addr))) = response else {
            tracing::debug!(sender = ?msg.sender, "not a stun response");
            return;
        };
        if let Some(running) = &self.running {
            // This fails if the report has just been finished, or if too many wait.
            let received = tokio::time::Instant::from_std(msg.received);
            let response = Response {
                from,
                txn,
                addr,
                received,
            };
            if let Err(error) = running.responses.try_send(response) {
                tracing::debug!(%error, "dropping a stun response");
            }
        }
    }
}

impl Message<Arc<netmon::State>> for Stunner {
    type Reply = ();

    async fn handle(&mut self, state: Arc<netmon::State>, ctx: &mut Context<Self, Self::Reply>) {
        let network = Some(Network::from(&*state));
        if self.network != network {
            self.network = network;
            // What was measured there says nothing about this one, and other regions may be near.
            self.running = None;
            self.asked_all = None;
            self.start(ctx.actor_ref());
        }
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Stunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg {
            StreamMessage::Next(notifications) if kv::has_derp_map(&notifications) => {
                self.asked_all = None;
                self.start(ctx.actor_ref());
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering::Relaxed},
        },
    };

    use kameo::actor::Spawn;
    use tokio::net::UdpSocket;
    use ts_control::{DerpRegion, EndpointType};
    use ts_derp::{IpUsage, RegionId, RegionInfo, ServerConnInfo, TlsValidationConfig};
    use ts_keys::NodeState;

    use super::*;
    use crate::{control_runner, dataplane::DataplaneActor, direct::NewEndpoints, test_util};

    const SOON: Duration = Duration::from_secs(2);

    /// What a server says for the address from which it was asked.
    type Answer = Box<dyn Fn(SocketAddr) -> Option<SocketAddr> + Send>;

    /// A STUN server on a loopback address. It stops with the test's runtime.
    struct Server {
        port: u16,
        answer: Arc<Mutex<Answer>>,
        requests: Arc<AtomicUsize>,
    }

    impl Server {
        async fn new(answer: Answer) -> Self {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let server = Self {
                port: sock.local_addr().unwrap().port(),
                answer: Arc::new(Mutex::new(answer)),
                requests: Default::default(),
            };
            let (answer, requests) = (server.answer.clone(), server.requests.clone());
            tokio::spawn(async move {
                let mut buf = [0; 1500];
                loop {
                    let (len, from) = sock.recv_from(&mut buf).await.unwrap();
                    let txn = stun::try_decode_request(&buf[..len]).unwrap();
                    requests.fetch_add(1, Relaxed);
                    let seen = answer.lock().unwrap()(from);
                    if let Some(seen) = seen {
                        let response = stun::response(txn, seen);
                        sock.send_to(&response, from).await.unwrap();
                    }
                }
            });
            server
        }

        fn region(&self) -> DerpRegion {
            let server = ServerConnInfo {
                hostname: String::new(),
                ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                ipv6: IpUsage::Disable,
                tls_validation_config: TlsValidationConfig::CommonName {
                    common_name: String::new(),
                },
                https_port: 443,
                stun_port: Some(self.port),
                stun_only: false,
                supports_port_80: false,
            };
            let info = RegionInfo {
                name: String::new(),
                code: String::new(),
                no_measure_no_home: false,
            };
            DerpRegion {
                info,
                servers: vec![server],
            }
        }
    }

    fn says(addr: &str) -> Answer {
        let addr = addr.parse().unwrap();
        Box::new(move |_| Some(addr))
    }

    /// Passes on what the others get to know.
    #[derive(kameo::Actor)]
    struct Listener {
        endpoints: mpsc::UnboundedSender<Vec<(SocketAddr, EndpointType)>>,
        reports: mpsc::UnboundedSender<Arc<Report>>,
    }

    impl Message<NewEndpoints> for Listener {
        type Reply = ();

        async fn handle(&mut self, msg: NewEndpoints, _: &mut Context<Self, Self::Reply>) {
            let endpoints = msg.0.iter().map(|ep| (ep.endpoint, ep.ty));
            self.endpoints.send(endpoints.collect()).unwrap();
        }
    }

    impl Message<Arc<Report>> for Listener {
        type Reply = ();

        async fn handle(&mut self, msg: Arc<Report>, _: &mut Context<Self, Self::Reply>) {
            self.reports.send(msg).unwrap();
        }
    }

    struct Setup {
        env: Env,
        stunner: ActorRef<Stunner>,
        endpoints: mpsc::UnboundedReceiver<Vec<(SocketAddr, EndpointType)>>,
        reports: mpsc::UnboundedReceiver<Arc<Report>>,
    }

    impl Setup {
        async fn new(port: u16) -> Self {
            let env = Env::new(NodeState::generate());
            let (endpoints_tx, endpoints) = mpsc::unbounded_channel();
            let (reports_tx, reports) = mpsc::unbounded_channel();
            let listener = Listener::spawn(Listener {
                endpoints: endpoints_tx,
                reports: reports_tx,
            });
            env.subscribe::<NewEndpoints>(&listener).await.unwrap();
            env.subscribe::<Arc<Report>>(&listener).await.unwrap();
            DataplaneActor::spawn(env.clone()).wait_for_startup().await;
            let direct = DirectActor::spawn((env.clone(), port));
            direct.wait_for_startup().await;
            let stunner = Stunner::spawn(env.clone());
            stunner.wait_for_startup().await;
            Self {
                env,
                stunner,
                endpoints,
                reports,
            }
        }

        /// Puts one region for each server into the map.
        fn set_servers(&self, servers: &[Server]) {
            let mut txn = self
                .env
                .kv_store()
                .begin_transaction(control_runner::KV_OWNER);
            for (id, server) in (1u32..).zip(servers) {
                let id = RegionId(id.try_into().unwrap());
                txn.DerpMap.insert(id, server.region());
            }
            txn.commit().unwrap();
        }

        async fn report(&mut self) -> Arc<Report> {
            let report = tokio::time::timeout(SOON * 2, self.reports.recv());
            report.await.expect("no report").unwrap()
        }

        async fn endpoints(&mut self) -> Vec<(SocketAddr, EndpointType)> {
            let endpoints = tokio::time::timeout(SOON, self.endpoints.recv());
            endpoints.await.expect("no new endpoints").unwrap()
        }
    }

    fn stun_endpoint(addr: &str) -> (SocketAddr, EndpointType) {
        (addr.parse().unwrap(), EndpointType::Stun)
    }

    #[tokio::test]
    async fn addresses_are_found_and_stay_for_a_while() {
        let (old, new) = ("192.0.2.1:1", "198.51.100.1:2");
        let mut setup = Setup::new(0).await;
        let servers = [Server::new(says(old)).await, Server::new(says(old)).await];
        // The map comes later than the actor starts.
        setup.set_servers(&servers);
        assert_eq!(setup.endpoints().await, [stun_endpoint(old)]);
        assert_eq!(setup.report().await.mapping_varies_by_dest_ip, Some(false));

        // The same once more is no news.
        setup.stunner.tell(Tick).await.unwrap();
        setup.report().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(setup.endpoints.is_empty());

        for server in &servers {
            *server.answer.lock().unwrap() = says(new);
        }
        setup.stunner.tell(Tick).await.unwrap();
        assert_eq!(
            setup.endpoints().await,
            [stun_endpoint(new), stun_endpoint(old)]
        );
    }

    /// Two ports for one address: the router is one that nobody gets through, unless it has a rule
    /// for our own port.
    #[tokio::test]
    async fn the_own_port_is_tried_behind_a_difficult_router() {
        let is_own = |ty| ty == EndpointType::Stun4LocalPort;
        let port = loop {
            // Systems choose higher ones, so no other test gets it by chance.
            let port = rand::random_range(20_000..30_000);
            if UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await.is_ok() {
                break port;
            }
        };
        for configured in [port, 0] {
            let mut setup = Setup::new(configured).await;
            setup.set_servers(&[
                Server::new(says("192.0.2.1:1")).await,
                Server::new(says("192.0.2.1:2")).await,
            ]);
            let endpoints = setup.endpoints().await;
            assert_eq!(setup.report().await.mapping_varies_by_dest_ip, Some(true));

            let own: Vec<_> = endpoints.iter().filter(|(_, ty)| is_own(*ty)).collect();
            if configured == 0 {
                assert!(own.is_empty(), "{own:?}");
            } else {
                let addr = ([192, 0, 2, 1], port).into();
                assert_eq!(own, [&(addr, EndpointType::Stun4LocalPort)]);
            }
            // Which of the two was first is not certain, but there is only one.
            assert_eq!(endpoints.len() - own.len(), 1, "{endpoints:?}");
        }
    }

    /// A report from before a change may be wrong, so there is another one right after it.
    #[tokio::test]
    async fn a_change_during_a_report_is_not_missed() {
        let mut setup = Setup::new(0).await;
        let server = Server::new(Box::new(|_| None)).await;
        let requests = server.requests.clone();
        setup.set_servers(&[server]);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(requests.load(Relaxed), 3);

        let state = test_util::network(&["192.0.2.1/24"]);
        setup.env.publish(Arc::new(state)).await.unwrap();

        assert!(!setup.report().await.udp());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(requests.load(Relaxed), 6);
    }

    /// Anybody can send us something that looks like it is from a STUN server.
    #[tokio::test]
    async fn strangers_do_not_decide_our_address() {
        let mut setup = Setup::new(0).await;
        let wrong = "203.0.113.66:666".parse().unwrap();
        let answer = move |from| {
            let stranger = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let response = stun::response(stun::new_txn().0, wrong);
            stranger.send_to(&response, from).unwrap();
            Some("192.0.2.1:1".parse().unwrap())
        };
        setup.set_servers(&[
            Server::new(Box::new(answer)).await,
            Server::new(Box::new(answer)).await,
        ]);
        assert_eq!(setup.endpoints().await, [stun_endpoint("192.0.2.1:1")]);
        assert_eq!(setup.report().await.mapping_varies_by_dest_ip, Some(false));
    }
}
