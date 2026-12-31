use std::{
    net::SocketAddrV4,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep_until, timeout},
};
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};
use ts_portmapper::Protocols;

use crate::{
    direct::LocalPort,
    env::Env,
    netmon::{self, HomeRouter},
    outbox::{BusMessage, Waiting},
    path_discoverer::LOG_TARGET,
};

/// How long we wait after the first failure, and at most.
const MIN_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(10 * 60);

/// How long a mapping may take to end. If it takes longer, the router ends it by itself later.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// What the router does for us.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortMapped {
    /// The outside address from which packets come to our port.
    pub external: Option<SocketAddrV4>,
    pub protocols: Protocols,
}

impl BusMessage for PortMapped {
    const WAITING: Waiting = Waiting::Merge;
}

/// Makes the client for a router and our port.
type Connect = Arc<dyn Fn(HomeRouter, NonZeroU16) -> ts_portmapper::PortMapper + Send + Sync>;

/// The tasks that have mappings. Who stops the [`PortMapper`] can wait for them, as its supervisor does not
/// wait until a stopped actor has cleaned up.
#[derive(Clone, Default)]
pub struct Mappings(TaskTracker);

impl Mappings {
    /// Returns when the last mapping has ended, or after a while. Their actor has to be stopped before.
    pub async fn ended(&self) {
        self.0.close();
        if timeout(RELEASE_TIMEOUT, self.0.wait()).await.is_err() {
            tracing::warn!("the router takes too long to end the port mapping");
        }
    }
}

/// Actor that asks the router for a port through which peers can reach us, and publishes it as
/// [`PortMapped`].
pub struct PortMapper {
    env: Env,
    mappings: Mappings,
    connect: Connect,
    router: Option<HomeRouter>,
    port: Option<NonZeroU16>,
    running: Option<Running>,
}

/// The task that has the mapping. When this is dropped, it ends the mapping and itself.
struct Running {
    target: Option<(HomeRouter, NonZeroU16)>,
    /// Set when the next task no longer waits for this one, which then has nothing more to say.
    overtaken: Arc<AtomicBool>,
    stop: DropGuard,
    task: JoinHandle<()>,
}

impl Running {
    /// Returns when the mapping has ended, or after a while.
    async fn stop(self) {
        drop(self.stop);
        match timeout(RELEASE_TIMEOUT, self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::error!(%error, "the port mapper's task"),
            Err(_) => {
                tracing::debug!("the router takes too long to end a mapping");
                self.overtaken.store(true, Ordering::Relaxed);
            }
        }
    }
}

impl PortMapper {
    /// The arguments for real routers.
    pub fn args(env: Env, mappings: Mappings) -> (Env, Mappings, Connect) {
        let connect = |router: HomeRouter, port| {
            ts_portmapper::PortMapper::new(router.ip, router.own_ip, port)
        };
        (env, mappings, Arc::new(connect))
    }

    /// Starts anew if the router or our port is another one.
    fn restart(&mut self) {
        let target = self.router.zip(self.port);
        if self.running.as_ref().and_then(|running| running.target) == target {
            return;
        }
        let old = self.running.take();
        let stop = CancellationToken::new();
        let mapper = target.map(|(router, port)| (self.connect)(router, port));
        let env = self.env.clone();
        let overtaken = Arc::new(AtomicBool::new(false));
        let task = self.mappings.0.spawn({
            let stop = stop.clone();
            let overtaken = overtaken.clone();
            async move {
                // One after the other, so that the last one says what is published.
                if let Some(old) = old {
                    old.stop().await;
                }
                if let Some(mapper) = mapper {
                    keep_mapped(mapper, env, stop, overtaken).await;
                }
            }
        });
        self.running = Some(Running {
            target,
            overtaken,
            stop: stop.drop_guard(),
            task,
        });
    }
}

/// Keeps the port mapped until it is told to stop.
async fn keep_mapped(
    mut mapper: ts_portmapper::PortMapper,
    env: Env,
    stop: CancellationToken,
    overtaken: Arc<AtomicBool>,
) {
    let publish = async |mapped: PortMapped| {
        if overtaken.load(Ordering::Relaxed) {
            return;
        }
        if let Err(error) = env.publish(mapped).await {
            tracing::debug!(%error, "publishing the port mapping");
        }
    };
    let mut published = None;
    let mut logged = None;
    let mut retry = MIN_RETRY;
    while !stop.is_cancelled() {
        // This is not interrupted, as we would not know of a mapping that the router is just making.
        let result = mapper.update().await;
        let mapping = mapper.mapping();
        let mapped = PortMapped {
            external: mapping.map(|mapping| mapping.external),
            protocols: mapper.protocols(),
        };
        if published != Some(mapped) {
            published = Some(mapped);
            publish(mapped).await;
        }

        // The outside address stays out of the log.
        let state = match (mapping, &result) {
            (Some(mapping), _) => Ok((mapping.external.port(), mapping.protocol)),
            (None, Err(error)) => Err(error.to_string()),
            (None, Ok(_)) => Err("the mapping has ended".to_owned()),
        };
        if logged.as_ref() != Some(&state) {
            match &state {
                Ok((external, protocol)) => {
                    tracing::info!(target: LOG_TARGET, external, ?protocol, "the router has mapped our port");
                }
                Err(error) => {
                    tracing::info!(target: LOG_TARGET, %error, "the router does not map our port")
                }
            }
            logged = Some(state);
        }

        let next = match result {
            Ok(mapping) => {
                retry = MIN_RETRY;
                mapping.renew
            }
            Err(error) => {
                tracing::debug!(%error, ?retry, "asking the router for a mapping");
                let next = Instant::now() + retry;
                retry = (retry * 2).min(MAX_RETRY);
                // Peers must not use it any longer than it lasts.
                mapping.map_or(next, |mapping| next.min(mapping.until))
            }
        };
        tokio::select! {
            () = stop.cancelled() => {}
            () = sleep_until(next) => {}
        }
    }
    publish(PortMapped::default()).await;
    mapper.release().await;
}

impl kameo::Actor for PortMapper {
    type Args = (Env, Mappings, Connect);
    type Error = crate::Error;

    async fn on_start(
        (env, mappings, connect): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<LocalPort>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        Ok(Self {
            env,
            mappings,
            connect,
            router: None,
            port: None,
            running: None,
        })
    }
}

impl Message<LocalPort> for PortMapper {
    type Reply = ();

    async fn handle(&mut self, msg: LocalPort, _: &mut Context<Self, Self::Reply>) {
        self.port = NonZeroU16::new(msg.0);
        self.restart();
    }
}

impl Message<Arc<netmon::State>> for PortMapper {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _: &mut Context<Self, Self::Reply>) {
        self.router = msg.home_router();
        self.restart();
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, sync::Mutex};

    use kameo::{
        actor::{Spawn, WeakActorRef},
        error::ActorStopReason,
    };
    use tokio::sync::watch;
    use ts_keys::NodeState;
    use ts_portmapper::{Protocol, test_router::TestRouter};

    use super::*;
    use crate::{Config, Runtime, test_control::TestControl, test_util};

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(123, 123, 123, 123);
    const PORT: u16 = 41641;

    /// Shows what is published last.
    #[derive(kameo::Actor)]
    struct Recorder(watch::Sender<Option<PortMapped>>);

    impl Message<PortMapped> for Recorder {
        type Reply = ();

        async fn handle(&mut self, msg: PortMapped, _: &mut Context<Self, Self::Reply>) {
            self.0.send_replace(Some(msg));
        }
    }

    /// Has the actor as a child, as the runtime does.
    struct Parent(Mappings);

    impl kameo::Actor for Parent {
        type Args = (Env, Mappings, Connect);
        type Error = crate::Error;

        async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            let mappings = args.1.clone();
            PortMapper::supervise(&slf, args).spawn().await;
            Ok(Self(mappings))
        }

        async fn on_stop(
            &mut self,
            _: WeakActorRef<Self>,
            _: ActorStopReason,
        ) -> Result<(), Self::Error> {
            self.0.ended().await;
            Ok(())
        }
    }

    struct Setup {
        env: Env,
        router: Arc<TestRouter>,
        parent: ActorRef<Parent>,
        published: watch::Receiver<Option<PortMapped>>,
        /// For which routers and ports there was a client.
        targets: Arc<Mutex<Vec<(HomeRouter, u16)>>>,
    }

    impl Setup {
        async fn new(protocols: &[Protocol]) -> Self {
            let env = Env::new(NodeState::generate());
            let router = Arc::new(TestRouter::start(protocols, PUBLIC).await);
            let targets = Arc::new(Mutex::new(vec![]));
            let connect = {
                let (router, targets) = (router.clone(), targets.clone());
                move |home: HomeRouter, port: NonZeroU16| {
                    targets.lock().unwrap().push((home, port.get()));
                    router.mapper(port)
                }
            };
            let parent = Parent::spawn((env.clone(), Mappings::default(), Arc::new(connect)));
            parent.wait_for_startup().await;
            let (sender, published) = watch::channel(None);
            let recorder = Recorder::spawn(Recorder(sender));
            env.subscribe::<PortMapped>(&recorder).await.unwrap();
            Self {
                env,
                router,
                parent,
                published,
                targets,
            }
        }

        async fn start(protocols: &[Protocol]) -> Self {
            let setup = Self::new(protocols).await;
            setup.port(PORT).await;
            setup.network(Some("192.168.1.1")).await;
            setup
        }

        async fn port(&self, port: u16) {
            self.env.publish(LocalPort(port)).await.unwrap();
        }

        async fn network(&self, router: Option<&str>) {
            let mut state = test_util::network(&["192.168.1.2/24"]);
            if let Some(router) = router {
                test_util::add_default_route(&mut state, router);
            }
            self.env.publish(Arc::new(state)).await.unwrap();
        }

        /// Waits until this outside port is published. That can take a second try: on a busy machine, an answer may
        /// come later than the client waits for it.
        async fn wait_for(&mut self, port: Option<u16>) -> PortMapped {
            let external = port.map(|port| SocketAddrV4::new(PUBLIC, port));
            let is_there =
                |now: &Option<PortMapped>| now.is_some_and(|now| now.external == external);
            let found = timeout(MIN_RETRY * 2, self.published.wait_for(is_there));
            found.await.expect("not published").unwrap().unwrap()
        }
    }

    /// Lets time pass for the actor, but not for the router's answers.
    async fn advance(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn the_mapping_ends_with_the_runtime() {
        let mut setup = Setup::start(&[Protocol::Upnp]).await;
        let mapped = setup.wait_for(Some(PORT)).await;
        let expected = Protocols {
            upnp: true,
            ..Default::default()
        };
        assert_eq!(mapped.protocols, expected);
        assert_eq!(setup.router.mapped(), [(PORT, PORT)]);
        let home = HomeRouter {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            own_ip: Ipv4Addr::new(192, 168, 1, 2),
        };
        assert_eq!(*setup.targets.lock().unwrap(), [(home, PORT)]);

        setup.parent.stop_gracefully().await.unwrap();
        setup.parent.wait_for_shutdown_with_result(|_| ()).await;
        assert_eq!(setup.router.mapped(), []);
        setup.wait_for(None).await;
    }

    /// As when the device is dropped or the shutdown takes too long.
    #[tokio::test]
    async fn the_mapping_ends_even_if_the_runtime_is_killed() {
        let mut setup = Setup::start(&[Protocol::NatPmp]).await;
        setup.wait_for(Some(PORT)).await;
        setup.parent.kill();
        setup.wait_for(None).await;
        timeout(Duration::from_secs(5), async {
            while !setup.router.mapped().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn another_network_or_port_is_another_mapping() {
        let mut setup = Setup::start(&[Protocol::Pcp]).await;
        setup.wait_for(Some(PORT)).await;

        // The same again is no news.
        setup.port(PORT).await;
        setup.network(Some("192.168.1.1")).await;
        setup.port(PORT + 1).await;
        setup.wait_for(Some(PORT + 1)).await;
        assert_eq!(setup.router.mapped(), [(PORT + 1, PORT + 1)]);

        setup.network(None).await;
        setup.wait_for(None).await;

        // Faster than the old one can end.
        for (router, targets) in [("192.168.1.1", 3), ("192.168.1.3", 4)] {
            setup.network(Some(router)).await;
            // Otherwise the bus would pass on only the newest network.
            while setup.targets.lock().unwrap().len() < targets {
                tokio::task::yield_now().await;
            }
        }
        tokio::time::sleep(2 * SECOND).await;
        setup.wait_for(Some(PORT + 1)).await;
        let targets = setup.targets.lock().unwrap().clone();
        let targets = targets
            .iter()
            .map(|(home, port)| (home.ip.octets()[3], *port));
        let expected = [(1, PORT), (1, PORT + 1), (1, PORT + 1), (3, PORT + 1)];
        assert_eq!(targets.collect::<Vec<_>>(), expected);
        assert_eq!(setup.router.mapped(), [(PORT + 1, PORT + 1)]);
    }

    #[tokio::test]
    async fn a_mapping_is_renewed_and_forgotten_after_its_end() {
        let mut setup = Setup::start(&[Protocol::NatPmp]).await;
        setup.wait_for(Some(PORT)).await;
        setup.router.forget();
        advance(600 * SECOND).await;
        timeout(MIN_RETRY * 2, async {
            while setup.router.mapped().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("not renewed");
        // The answer has to arrive before time passes again, as the mapping's time counts from then.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The router is gone, and the mapping stays until its time is over.
        setup.router.set_protocols(&[]);
        advance(600 * SECOND).await;
        tokio::time::sleep(2 * SECOND).await;
        assert!(setup.published.borrow().unwrap().external.is_some());

        // Not much longer either, even if the next try would be later. It was renewed after ten minutes, and
        // two tries from now are a minute apart.
        advance(2 * 60 * 60 * SECOND - 630 * SECOND).await;
        tokio::time::sleep(2 * SECOND).await;
        assert!(setup.published.borrow().unwrap().external.is_some());
        advance(30 * SECOND).await;
        let mapped = setup.wait_for(None).await;
        assert_eq!(mapped.protocols, Protocols::default());
    }

    #[tokio::test]
    async fn a_router_is_asked_again_and_only_changes_are_logged() {
        let (log, _guard) = test_util::capture_log(LOG_TARGET);
        let mut setup = Setup::start(&[]).await;
        setup.wait_for(None).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("the router can't map ports"), "{lines:?}");

        // Twice as long each time.
        advance(30 * SECOND).await;
        tokio::time::sleep(2 * SECOND).await;
        setup.router.set_protocols(&[Protocol::NatPmp]);
        advance(30 * SECOND).await;
        tokio::time::sleep(SECOND).await;
        assert_eq!(setup.router.mapped(), []);
        advance(30 * SECOND).await;
        setup.wait_for(Some(PORT)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("external=41641"), "{lines:?}");
        assert!(!lines[0].contains("123.123"), "{lines:?}");
    }

    /// The whole runtime with a real router. `ts_portmapper/tests/miniupnpd.sh` runs this.
    #[tokio::test]
    #[ignore = "needs a router"]
    async fn a_real_router_maps_the_port_of_the_runtime() {
        let control = TestControl::start().await;
        let runtime = Runtime::spawn(Config {
            control_config: ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            auth_key: None,
            keys: NodeState::generate(),
            udp_buffer_size: ts_netstack_smoltcp::netcore::UDP_BUFFER_SIZE,
            udp_message_count: ts_netstack_smoltcp::netcore::UDP_MESSAGE_COUNT,
            tcp: Default::default(),
            udp_port: PORT,
            port_mapping: true,
            allowed_users: None,
        });
        timeout(Duration::from_secs(20), async {
            while control.net_info()["HavePortMap"] != true {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the port is not mapped");
        // The script looks at the router now, and again when the runtime has stopped.
        println!("mapped");
        tokio::time::sleep(2 * SECOND).await;
        timeout(2 * SECOND, Runtime::stop(&runtime)).await.unwrap();
    }
}
