use std::{convert::Infallible, io, sync::Arc, time::Duration};

use futures::{
    FutureExt,
    future::{Fuse, FusedFuture},
};
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use smol_str::SmolStr;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, watch},
    time::Instant,
};
use ts_control::DerpRegion;
use ts_dataplane::async_tokio::Arrivals;
use ts_derp::RegionId;
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, DynEndpoint, UnderlayTransport, UnderlayTransportId};

use crate::{
    Task,
    backoff::Backoff,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    env::Env,
    error::Sent as _,
    home_region::home_region,
    kv,
    multiderp::{
        Multiderp, SetRegionTransportId,
        send_queue::{InFlight, SendQueue},
    },
    netmon::{NetworkChanges, NetworkWatch},
    outbox::{BusMessage, Waiting},
    task::ErasedTask,
};

#[derive(Clone)]
pub struct Args {
    pub region_id: RegionId,
    pub region: DerpRegion,
    pub env: Env,
}

/// Single-region derp client.
pub struct Uniderp {
    /// Current state to spawn a runner task.
    ///
    /// Retained here because we may need to kill and restart the runner if we get updated region
    /// info.
    runner_state: Runner,

    /// The transport id this region is responsible for.
    transport_id: UnderlayTransportId,

    /// The task runner handling the transport for this region.
    task: ActorRef<ErasedTask>,

    home_derp_tx: watch::Sender<bool>,

    env: Env,
}

impl Uniderp {
    pub fn name(region_id: RegionId) -> SmolStr {
        smol_str::format_smolstr!("derp_region:{region_id}")
    }
}

#[kameo::messages]
impl Uniderp {
    #[message]
    pub fn transport_id(&self) -> Option<UnderlayTransportId> {
        Some(self.transport_id)
    }

    /// When the server has last sent something, which may have been on an earlier connection.
    #[message]
    pub fn last_heard(&self) -> Option<Instant> {
        let last_frame = self.runner_state.last_frame.lock().unwrap();
        last_frame.as_ref().map(|at| *at.borrow())
    }
}

async fn start_runner(mut runner: Runner, env: Env) {
    let mut backoff = Backoff::default();
    let mut network = runner.network.changes();

    loop {
        let started = Instant::now();
        let Err(e) = runner.run(&mut network).await;
        let mut queue = runner.queue.lock().await;
        queue.set_connected(false);
        runner.connected_tx.send_replace(false);
        if env.stopping() {
            tracing::debug!(error = %e, region_id = %runner.region_id, "derp client ended with the node");
        } else {
            tracing::error!(error = %e, region_id = %runner.region_id, "derp client failed, will reconnect");
        }
        tokio::select! {
            () = backoff.wait(started.elapsed()) => {}
            // What failed may work from here.
            () = network.next() => backoff = Backoff::default(),
            never = queue.keep_filling() => match never {},
        }
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("uniderp");

/// Whether the connection to this node's home DERP region is up: whether peers can be reached through DERP, as far as
/// this node can tell. Retained; until a region is home and has connected, there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HomeDerpConnected(pub bool);

impl BusMessage for HomeDerpConnected {
    const WAITING: Waiting = Waiting::Merge;
}

/// Publishes whether this region's connection is up while the region is home. Once it is no longer home, the new
/// home region says.
async fn tell_home_derp(
    env: Env,
    mut home: watch::Receiver<bool>,
    mut connected: watch::Receiver<bool>,
) {
    let mut told = None;
    loop {
        let now = *connected.borrow_and_update();
        if *home.borrow_and_update() && told != Some(now) {
            told = Some(now);
            if env.publish(HomeDerpConnected(now)).await.is_err() {
                // The bus is gone: the node stops.
                return;
            }
        }
        tokio::select! {
            Ok(()) = home.changed() => {}
            Ok(()) = connected.changed() => {}
            else => return,
        }
        if !*home.borrow() {
            told = None;
        }
    }
}

impl kameo::Actor for Uniderp {
    type Args = Args;
    type Error = crate::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env.subscribe_store::<kv::HomeRegion>(&slf, KV_OWNER);

        let (home_derp_tx, home_derp_rx) = watch::channel(false);
        let (connected_tx, connected_rx) = watch::channel(false);

        let (transport_id, from_dataplane, to_dataplane) = args
            .env
            .ask::<DataplaneActor, _>(
                Option::<SmolStr>::None,
                NewUnderlayTransport {
                    backpressure: ts_dataplane::async_tokio::Backpressure::Drop,
                },
                true,
            )
            .await?;

        args.env
            .ask::<Multiderp, _>(
                None,
                SetRegionTransportId(args.region_id, Some(transport_id)),
                true,
            )
            .await?;

        let runner = Runner {
            region_id: args.region_id,
            region: args.region,
            transport_id,
            home_derp_rx: home_derp_rx.clone(),
            connected_tx: connected_tx.clone(),
            to_dataplane,
            keys: args.env.keys.node_keys.clone(),
            queue: Arc::new(Mutex::new(SendQueue::new(from_dataplane))),
            last_frame: Default::default(),
            network: args.env.network.clone(),
        };

        let task =
            Task::spawn_link(&slf, start_runner(runner.clone(), args.env.clone()).boxed()).await;
        Task::spawn_link(
            &slf,
            tell_home_derp(args.env.clone(), home_derp_rx, connected_rx).boxed(),
        )
        .await;

        args.env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        args.env
            .register(Some(Self::name(args.region_id)), &slf)
            .await?;

        Ok(Self {
            runner_state: runner,
            transport_id,
            home_derp_tx,
            task,
            env: args.env,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        // A link doesn't end it when the supervisor stops this.
        self.task.kill();
        let gone = SetRegionTransportId(self.runner_state.region_id, None);
        self.env
            .tell::<Multiderp, _>(None, gone)
            .await
            .sent(&self.env, "saying that a DERP region's connection is gone");

        Ok(())
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Uniderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_home_region(&notifications) {
                    let preferred = home_region(self.env.kv_store(), KV_OWNER);
                    self.home_derp_tx.send_if_modified(|x| {
                        let new_val = preferred == Some(self.runner_state.region_id);
                        let changed = new_val != *x;
                        *x = new_val;

                        changed
                    });
                }

                if kv::has_derp_map(&notifications) {
                    let Some(region) = self
                        .env
                        .kv_store()
                        .DerpMap
                        .get(KV_OWNER, &self.runner_state.region_id)
                    else {
                        tracing::debug!(
                            region_id = ?self.runner_state.region_id,
                            "derp region disappeared from map, stopping"
                        );
                        ctx.stop();
                        return;
                    };

                    if self.runner_state.region != region {
                        tracing::debug!(id = %self.runner_state.region_id, "region changed, restarting task");
                        self.runner_state.region = region;

                        self.task.unlink(ctx.actor_ref()).await;
                        self.task.stop_gracefully().await.unwrap();
                        self.task
                            .wait_for_shutdown_with_result(|e| {
                                if let Err(e) = e {
                                    tracing::error!(error = ?e, "shutting down derp task on region update");
                                }
                            })
                            .await;

                        self.task = Task::spawn_link(
                            ctx.actor_ref(),
                            start_runner(self.runner_state.clone(), self.env.clone()).boxed(),
                        )
                        .await;
                    }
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

#[derive(Clone)]
struct Runner {
    region_id: RegionId,
    region: DerpRegion,
    transport_id: UnderlayTransportId,
    home_derp_rx: watch::Receiver<bool>,
    /// Whether the connection to the server is up.
    connected_tx: watch::Sender<bool>,
    to_dataplane: Arrivals,
    queue: Arc<Mutex<SendQueue>>,
    keys: NodeKeyPair,
    /// When the server has last sent something on the last connection.
    last_frame: Arc<std::sync::Mutex<Option<watch::Receiver<Instant>>>>,
    network: NetworkWatch,
}

impl Runner {
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long connecting may take in all: a server that accepts and then says nothing would hold it up for
    /// good.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    /// How long writing one batch of packets to the server may take. A server that takes longer is treated
    /// as gone.
    const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
    /// How many bytes of packets are written at once, or the last one of them more.
    const WRITE_SIZE: usize = 8 << 10;
    /// How long the server may take to answer after a change of the network, as in Go.
    const PING_TIMEOUT: Duration = Duration::from_secs(3);

    /// How long the connection still reads, once [`Self::PING_TIMEOUT`] is due, before it is given up for no
    /// answer: after a stall of the process, the timer and the answer are both there, and the answer must be
    /// read first.
    const ANSWER_GRACE: Duration = Duration::from_millis(100);

    #[tracing::instrument(skip_all, fields(region_id = %self.region_id))]
    async fn run(&mut self, network: &mut NetworkChanges) -> Result<Infallible, ts_derp::Error> {
        loop {
            self.wait_for_activity().await;
            let Some(transport) = network.dial(self.connect()).await else {
                tracing::info!(region_id = %self.region_id, "the network has changed, dialing again");
                continue;
            };
            let transport = transport?;
            self.run_transport(transport, network).await?;
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn wait_for_activity(&mut self) {
        tracing::trace!("waiting for packet activity or for this to become home derp");

        let mut queue = self.queue.lock().await;
        queue.set_connected(false);
        self.connected_tx.send_replace(false);

        while !*self.home_derp_rx.borrow_and_update() && queue.is_empty() {
            tokio::select! {
                Ok(()) = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                more = queue.fill() => {
                    tracing::trace!("received packet to send");
                    if !more {
                        return;
                    }
                }
            }
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn connect(&self) -> Result<ts_derp::DefaultClient, ts_derp::Error> {
        tracing::trace!("establishing derp connection");

        let connect = ts_derp::DefaultClient::connect(&self.region.servers, &self.keys);
        let connect = tokio::time::timeout(Self::CONNECT_TIMEOUT, connect);
        let transport = tokio::select! {
            transport = connect => transport.map_err(io::Error::from)??,
            never = async { self.queue.lock().await.keep_filling().await } => match never {},
        };
        *self.last_frame.lock().unwrap() = Some(transport.last_frame());

        Ok(transport)
    }

    #[tracing::instrument(skip_all, fields(transport_id = ?self.transport_id), level = "trace")]
    async fn run_transport(
        &mut self,
        transport: ts_derp::Client<impl AsyncRead + AsyncWrite + Send>,
        network: &mut NetworkChanges,
    ) -> Result<(), ts_derp::Error> {
        let mut last_activity = Instant::now();
        let last_frame = transport.last_frame();
        // When the server was asked for a sign of life.
        let mut pinged: Option<Instant> = None;
        // When the answer to that was due, and the server was asked; then it still reads for a moment.
        let mut overdue: Option<(Instant, Instant)> = None;
        let mut queue = self.queue.lock().await;
        queue.set_connected(true);
        self.connected_tx.send_replace(true);

        // One at a time, and little enough that what is urgent doesn't wait for long. Meanwhile, packets are
        // received, and those that wait grow old.
        let send = |packets: Vec<(DynEndpoint, [PacketMut; 1])>, in_flight: InFlight| {
            let transport = &transport;
            async move {
                let sent = tokio::time::timeout(Self::WRITE_TIMEOUT, transport.send(packets));
                sent.await.map_err(io::Error::from)??;
                in_flight.sent();
                Ok::<_, ts_derp::Error>(())
            }
        };
        let mut sending = std::pin::pin!(Fuse::terminated());
        // A ping after a network change, polled beside `sending` rather than awaited in place: it waits for the
        // write that `sending` may be in, which goes on only while it is polled.
        let mut pinging = std::pin::pin!(Fuse::terminated());

        loop {
            let span = tracing::trace_span!("derp_loop");

            if sending.is_terminated() {
                let mut size = 0;
                let next = std::iter::from_fn(|| {
                    let (to, packet) = (size < Self::WRITE_SIZE).then(|| queue.pop())??;
                    size += packet.len();
                    Some((to, [packet]))
                });
                let next = next.collect::<Vec<_>>();
                if !next.is_empty() {
                    tracing::trace!(parent: &span, packets = next.len(), "packets to derp server");
                    let in_flight = queue.in_flight(next.len());
                    sending.set(send(next, in_flight).fuse());
                }
            }

            let inactivity_timeout =
                (!*self.home_derp_rx.borrow()).then(|| last_activity + Self::INACTIVITY_TIMEOUT);

            tokio::select! {
                from_derp = transport.recv() => {
                    last_activity = Instant::now();

                    for ret in from_derp.batch_iter() {
                        let (ep, pkts) = ret?;
                        let pkts = pkts.into_iter().collect::<Vec<_>>();

                        tracing::trace!(parent: &span, ?ep, len = pkts.len(), "packets from derp server");

                        let Ok(()) = self.to_dataplane.send((self.transport_id, ep, pkts)).await else {
                            tracing::error!(parent: &span, "underlay receive channel closed");
                            break;
                        };
                    }
                },

                more = queue.fill() => {
                    last_activity = Instant::now();
                    if !more {
                        tracing::warn!(parent: &span, "transport queue closed");
                        // An error, so that the next attempt waits.
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
                    }
                },

                sent = &mut sending => {
                    last_activity = Instant::now();
                    // A connection that takes nothing more, such as one whose server is gone without a word,
                    // is given up: the next one may work.
                    sent?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*self.home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        return Ok(());
                    }
                },

                Ok(()) = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                () = network.next() => {
                    if transport.addrs().is_some_and(|addrs| !network.carries(&addrs)) {
                        tracing::info!(parent: &span, "the network has changed, reconnecting");
                        return Ok(());
                    }
                    // The same address may be in another network.
                    if pinging.is_terminated() {
                        pinging.set(transport.ping().fuse());
                    }
                },

                sent = &mut pinging => {
                    sent?;
                    pinged = Some(Instant::now());
                },

                _ = option_timeout(pinged.map(|at| at + Self::PING_TIMEOUT)) => {
                    if let Some(at) = pinged.take() {
                        overdue = Some((Instant::now() + Self::ANSWER_GRACE, at));
                    }
                },

                _ = option_timeout(overdue.map(|(by, _)| by)) => {
                    if overdue.take().is_some_and(|(_, at)| *last_frame.borrow() < at) {
                        tracing::info!(
                            parent: &span,
                            "no answer since the network has changed, reconnecting"
                        );
                        return Ok(());
                    }
                },
            }
        }
    }
}

/// Carries a node's packets for region 1 over `client`, a connection to a DERP server that a test made, as
/// [`Uniderp`] does once it has dialed: with the same queue and the same limits. Ends with the connection.
#[cfg(test)]
pub(crate) async fn connect_for_test(
    env: &Env,
    client: ts_derp::Client<impl AsyncRead + AsyncWrite + Send + 'static>,
) -> tokio::task::JoinHandle<Result<(), ts_derp::Error>> {
    let region_id = RegionId(1.try_into().unwrap());
    let (transport_id, from_dataplane, to_dataplane) = env
        .ask::<DataplaneActor, _>(
            Option::<SmolStr>::None,
            NewUnderlayTransport {
                backpressure: ts_dataplane::async_tokio::Backpressure::Drop,
            },
            true,
        )
        .await
        .unwrap();
    env.ask::<Multiderp, _>(
        None,
        SetRegionTransportId(region_id, Some(transport_id)),
        true,
    )
    .await
    .unwrap();
    let info = ts_derp::RegionInfo {
        name: "Test".into(),
        code: "test".into(),
        no_measure_no_home: false,
    };
    let mut runner = Runner {
        region_id,
        region: DerpRegion {
            info,
            servers: vec![],
        },
        transport_id,
        // Home, so that it is never closed for want of traffic.
        home_derp_rx: watch::channel(true).1,
        connected_tx: watch::channel(false).0,
        to_dataplane,
        keys: env.keys.node_keys.clone(),
        queue: Arc::new(Mutex::new(SendQueue::new(from_dataplane))),
        last_frame: Default::default(),
        network: env.network.clone(),
    };
    tokio::spawn(async move {
        let network = runner.network.clone();
        let mut changes = network.changes();
        runner.run_transport(client, &mut changes).await
    })
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur).await,
        None => core::future::pending().await,
    }
}

/// Pretends that the server has just sent something.
#[cfg(test)]
pub struct Heard;

#[cfg(test)]
impl Message<Heard> for Uniderp {
    type Reply = ();

    async fn handle(&mut self, _: Heard, _: &mut Context<Self, Self::Reply>) {
        let now = watch::Sender::new(tokio::time::Instant::now());
        *self.runner_state.last_frame.lock().unwrap() = Some(now.subscribe());
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        task::JoinHandle,
        time::timeout,
    };
    use ts_dataplane::{
        async_tokio::{Backpressure, DataPlane, ToUnderlay, Tx},
        queue,
    };
    use ts_derp::frame::{Ping, Pong};

    use super::*;
    use crate::{
        netmon,
        test_derp::{self, ServerEnd},
        test_util,
    };

    /// A connection to a DERP server, whose task ends when it is time to connect again.
    struct Connected {
        server: ServerEnd,
        network: NetworkWatch,
        _to_server: Tx<ToUnderlay>,
        ends: JoinHandle<Result<(), ts_derp::Error>>,
    }

    impl Connected {
        /// Starts on a network with these addresses.
        async fn start(addrs: &[&str]) -> Self {
            let network = NetworkWatch::default();
            network.set(&Arc::new(test_util::network(addrs)));
            let keys = NodeKeyPair::random();
            let (client, server) = test_derp::connect(&keys).await;
            let (mut runner, to_server) = runner(keys, network.clone()).await;
            let mut changes = network.changes();
            let ends =
                tokio::spawn(async move { runner.run_transport(client, &mut changes).await });
            Self {
                server,
                network,
                _to_server: to_server,
                ends,
            }
        }

        fn change(&self, state: netmon::State) {
            self.network.set(&Arc::new(state));
        }

        async fn asked_for_a_sign_of_life(&mut self) -> Ping {
            let frame = timeout(Duration::from_secs(2), self.server.frames.next()).await;
            let frame = frame.expect("no ping").unwrap().unwrap();
            let (&ping, _) = frame.get().as_type::<Ping>().expect("another frame");
            ping
        }
    }

    /// On a node whose home region this is, and what takes packets for its server.
    /// Its dataplane is gone, as nothing here looks at what it would take.
    async fn runner(keys: NodeKeyPair, network: NetworkWatch) -> (Runner, Tx<ToUnderlay>) {
        let (dataplane, ..) = DataPlane::new(keys.clone());
        let (_, _, to_dataplane) = dataplane.new_underlay_transport(Backpressure::Drop).await;
        let (to_server, from_dataplane) = queue::channel("test", 4 << 20);
        let info = ts_derp::RegionInfo {
            name: "Test".into(),
            code: "test".into(),
            no_measure_no_home: false,
        };
        let runner = Runner {
            region_id: RegionId(1.try_into().unwrap()),
            region: DerpRegion {
                info,
                servers: vec![],
            },
            transport_id: UnderlayTransportId(0),
            home_derp_rx: watch::channel(true).1,
            connected_tx: watch::channel(false).0,
            to_dataplane,
            queue: Arc::new(Mutex::new(SendQueue::new(from_dataplane))),
            keys,
            last_frame: Default::default(),
            network,
        };
        (runner, to_server)
    }

    /// A connection that fails is an error, but not once the node stops: then the server or our own end may be gone
    /// first (#71).
    #[tokio::test]
    async fn a_failed_connection_is_an_error_unless_the_node_stops() {
        let env = Env::new(ts_keys::NodeState::generate());
        for (stopping, level) in [(false, "ERROR"), (true, "DEBUG")] {
            if stopping {
                env.begin_stop();
            }
            // Its region has no server, so it fails at once.
            let (runner, _to_server) = runner(NodeKeyPair::random(), NetworkWatch::default()).await;
            let log = test_util::logged(tracing::Level::DEBUG, async {
                let running = start_runner(runner, env.clone());
                let running = timeout(Duration::from_millis(200), running).await;
                running.expect_err("it goes on");
            })
            .await;
            let said: Vec<_> = log.lines().filter(|l| l.contains("derp client")).collect();
            assert!(!said.is_empty(), "{log}");
            assert!(
                said.iter().all(|l| l.contains(level)),
                "stopping: {stopping}, {said:?}"
            );
        }
    }

    /// Without its address, nothing of the connection arrives any more, which would take two minutes to notice.
    #[tokio::test]
    async fn a_connection_without_its_address_is_made_again() {
        let connected = Connected::start(&["127.0.0.1/8"]).await;
        connected.change(test_util::network(&["192.0.2.1/24"]));
        let ended = timeout(Duration::from_secs(2), connected.ends).await;
        ended.expect("it goes on").unwrap().unwrap();
    }

    /// Another address, as of a container's bridge, does not end it, if the server still answers.
    #[tokio::test]
    async fn a_connection_that_works_outlives_a_change() {
        let mut connected = Connected::start(&["127.0.0.1/8"]).await;
        for third in 0..2 {
            let other = format!("192.0.2.{third}/32");
            connected.change(test_util::network(&["127.0.0.1/8", &other]));
            let ping = connected.asked_for_a_sign_of_life().await;
            connected.server.send(&Pong::from(ping), &[]).await;
        }
        tokio::time::sleep(Runner::PING_TIMEOUT + Duration::from_secs(1)).await;
        assert!(!connected.ends.is_finished());
        connected.ends.abort();
    }

    /// A stall of the process longer than the wait for an answer, with the answer already there: both are
    /// due when the task goes on, and the answer must count. In real time, as the answer comes over TCP, and
    /// three times, as which of the two it took first was chance: without reading on, nine in ten failed.
    #[tokio::test]
    async fn an_answer_that_came_during_a_stall_counts() {
        let mut connected = Connected::start(&["127.0.0.1/8"]).await;
        for third in 0..3 {
            let other = format!("192.0.2.{third}/32");
            connected.change(test_util::network(&["127.0.0.1/8", &other]));
            let ping = connected.asked_for_a_sign_of_life().await;
            connected.server.send(&Pong::from(ping), &[]).await;
            // Nothing else on this runtime's one thread runs until the answer is overdue.
            std::thread::sleep(Runner::PING_TIMEOUT + Duration::from_millis(200));
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(
                !connected.ends.is_finished(),
                "given up after stall {third}"
            );
        }
        connected.ends.abort();
    }

    /// The same address can be in another network, from where the server hears nothing of it.
    #[tokio::test]
    async fn a_connection_without_an_answer_after_a_change_is_made_again() {
        let mut connected = Connected::start(&["127.0.0.1/8"]).await;
        connected.change(test_util::network(&["127.0.0.1/8", "192.0.2.1/32"]));
        connected.asked_for_a_sign_of_life().await;
        let limit = Runner::PING_TIMEOUT + Duration::from_secs(2);
        let ended = timeout(limit, connected.ends).await;
        ended.expect("it goes on").unwrap().unwrap();
    }

    /// Passes on what comes at a relay's rate, in bytes per millisecond.
    async fn slow_link(
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        rate: usize,
    ) {
        let mut buf = vec![0; rate];
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        while let Ok(read @ 1..) = from.read(&mut buf).await {
            tick.tick().await;
            if to.write_all(&buf[..read]).await.is_err() {
                return;
            }
        }
    }

    /// When four times as much is sent as the relay's 5 Mbit/s, what arrives is recent, handshakes don't wait, and
    /// the relay is still used in full.
    #[tokio::test(start_paused = true)]
    async fn a_slow_relay_holds_nothing_up_for_long() {
        const RATE: usize = 625;
        const SIZE: usize = 1250;
        let keys = NodeKeyPair::random();
        let (node, link_in) = tokio::io::duplex(16 << 10);
        let (link_out, server) = tokio::io::duplex(16 << 10);
        let (from_node, to_node) = tokio::io::split(link_in);
        let (from_server, to_server) = tokio::io::split(link_out);
        tokio::spawn(slow_link(from_node, to_server, RATE));
        tokio::spawn(slow_link(from_server, to_node, RATE));
        let (client, mut server) = test_derp::handshake(&keys, node, server).await;

        let network = NetworkWatch::default();
        let (mut runner, queue) = runner(keys, network.clone()).await;
        let ends =
            tokio::spawn(async move { runner.run_transport(client, &mut network.changes()).await });

        let start = Instant::now();
        let length = Duration::from_secs(5);
        let sender = tokio::spawn(async move {
            let to = DynEndpoint::derp(NodeKeyPair::random().public);
            let mut tick = tokio::time::interval(Duration::from_millis(2));
            for n in 0.. {
                tick.tick().await;
                if start.elapsed() > length {
                    break;
                }
                let sent = start.elapsed().as_micros() as u64;
                let packet = |typ: u8, size: usize| {
                    let mut packet = vec![0; size];
                    packet[0] = typ;
                    packet[4..12].copy_from_slice(&sent.to_be_bytes());
                    PacketMut::from(&packet[..])
                };
                let mut packets = vec![packet(4, SIZE); 4];
                if n % 100 == 0 {
                    packets.push(packet(1, 148));
                }
                queue.send_or_drop((to.clone(), packets)).unwrap();
            }
            queue
        });

        let (mut traffic, mut handshakes) = (vec![], vec![]);
        while start.elapsed() < length {
            let frame = timeout(length, server.frames.next()).await.unwrap();
            let frame = frame.unwrap().unwrap();
            let (_, packet) = frame.get().as_type::<ts_derp::frame::SendPacket>().unwrap();
            let sent = u64::from_be_bytes(packet[4..12].try_into().unwrap());
            let waited = start.elapsed() - Duration::from_micros(sent);
            match packet[0] {
                4 => traffic.push(waited),
                _ => handshakes.push(waited),
            }
        }
        let used = traffic.len() * SIZE * 100 / (RATE * length.as_millis() as usize);
        let worst = |waited: &[Duration]| waited.iter().max().copied();
        let (n, traffic, handshakes) = (
            handshakes.len(),
            worst(&traffic).unwrap(),
            worst(&handshakes),
        );
        println!("traffic {traffic:?}, {n} handshakes {handshakes:?}, {used} % used");
        assert!(
            traffic < Duration::from_millis(200),
            "traffic waited {traffic:?}"
        );
        assert!(n >= 24, "{n} of 25 handshakes");
        assert!(
            handshakes < Some(Duration::from_millis(100)),
            "{handshakes:?}"
        );
        assert!(used > 90, "{used} % of the relay used");
        assert!(!ends.is_finished());
        ends.abort();
        drop(sender);
    }

    /// A network change while a write to a slow relay waits: the ping after it waits for that write, which goes on
    /// meanwhile. Awaited in place, it held the write up until it gave up after 10 s, and the connection with it.
    #[tokio::test(start_paused = true)]
    async fn a_ping_after_a_change_holds_no_write_up() {
        const RATE: usize = 625;
        let keys = NodeKeyPair::random();
        let (node, link_in) = tokio::io::duplex(16 << 10);
        let (link_out, server) = tokio::io::duplex(16 << 10);
        let (from_node, to_node) = tokio::io::split(link_in);
        let (from_server, to_server) = tokio::io::split(link_out);
        tokio::spawn(slow_link(from_node, to_server, RATE));
        tokio::spawn(slow_link(from_server, to_node, RATE));
        let (client, mut server) = test_derp::handshake(&keys, node, server).await;

        let network = NetworkWatch::default();
        let (mut runner, queue) = runner(keys, network.clone()).await;
        let mut changes = network.changes();
        let ends = tokio::spawn(async move { runner.run_transport(client, &mut changes).await });

        // Four times what the relay takes, so that a write always waits.
        let sender = tokio::spawn(async move {
            let to = DynEndpoint::derp(NodeKeyPair::random().public);
            let mut tick = tokio::time::interval(Duration::from_millis(2));
            loop {
                tick.tick().await;
                let packets = vec![PacketMut::from(&[4u8; 1250][..]); 4];
                if queue.send_or_drop((to.clone(), packets)).is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        let mut changed = false;
        let (mut last, mut gap, mut ponged) = (start, Duration::ZERO, false);
        while start.elapsed() < Duration::from_secs(13) {
            if !changed && start.elapsed() > Duration::from_secs(1) {
                network.set(&Arc::new(test_util::network(&["192.0.2.1/32"])));
                changed = true;
            }
            let Ok(Some(frame)) = timeout(Duration::from_millis(500), server.frames.next()).await
            else {
                continue;
            };
            let frame = frame.unwrap();
            gap = gap.max(last.elapsed());
            last = Instant::now();
            if let Some((&ping, _)) = frame.get().as_type::<Ping>() {
                server.send(&Pong::from(ping), &[]).await;
                ponged = true;
            }
        }
        assert!(changed && ponged, "the ping after the change came");
        assert!(gap < Duration::from_secs(2), "nothing came for {gap:?}");
        assert!(!ends.is_finished(), "{:?}", ends.await);
        ends.abort();
        sender.abort();
    }
}
