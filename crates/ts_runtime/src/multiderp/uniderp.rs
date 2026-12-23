use std::{
    convert::Infallible,
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::FutureExt;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use smol_str::SmolStr;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, watch},
};
use ts_control::DerpRegion;
use ts_dataplane::async_tokio::{FromUnderlay, Rx, ToUnderlay, Tx};
use ts_derp::RegionId;
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, DynEndpoint, UnderlayTransport, UnderlayTransportId};

use crate::{
    Task,
    backoff::Backoff,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    env::Env,
    home_region::home_region,
    kv,
    multiderp::{Multiderp, SetRegionTransportId},
    netmon::{NetworkChanges, NetworkWatch},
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
    pub fn last_heard(&self) -> Option<tokio::time::Instant> {
        let last_frame = self.runner_state.last_frame.lock().unwrap();
        last_frame.as_ref().map(|at| *at.borrow())
    }
}

async fn start_runner(mut runner: Runner) {
    let mut backoff = Backoff::default();
    let mut network = runner.network.changes();

    loop {
        let started = Instant::now();
        let Err(e) = runner.run(&mut network).await;
        tracing::error!(error = %e, region_id = %runner.region_id, "derp client failed, will reconnect");
        tokio::select! {
            () = backoff.wait(started.elapsed()) => {}
            // What failed may work from here.
            () = network.next() => backoff = Backoff::default(),
        }
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("uniderp");

impl kameo::Actor for Uniderp {
    type Args = Args;
    type Error = crate::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env.subscribe_store::<kv::HomeRegion>(&slf, KV_OWNER);

        let (home_derp_tx, home_derp_rx) = watch::channel(false);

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
            home_derp_rx,
            to_dataplane,
            keys: args.env.keys.node_keys.clone(),
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
            last_frame: Default::default(),
            network: args.env.network.clone(),
        };

        let task = Task::spawn_link(&slf, start_runner(runner.clone()).boxed()).await;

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
        self.env
            .tell::<Multiderp, _>(
                None,
                SetRegionTransportId(self.runner_state.region_id, None),
            )
            .await?;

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
                            start_runner(self.runner_state.clone()).boxed(),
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
    to_dataplane: Tx<FromUnderlay>,
    from_dataplane: Arc<Mutex<Rx<ToUnderlay>>>,
    keys: NodeKeyPair,
    /// When the server has last sent something on the last connection.
    last_frame: Arc<std::sync::Mutex<Option<watch::Receiver<tokio::time::Instant>>>>,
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
    /// How long the server may take to answer after a change of the network, as in Go.
    const PING_TIMEOUT: Duration = Duration::from_secs(3);

    #[tracing::instrument(skip_all, fields(region_id = %self.region_id))]
    async fn run(&mut self, network: &mut NetworkChanges) -> Result<Infallible, ts_derp::Error> {
        loop {
            let pending = self.wait_for_activity().await;
            let transport = self.connect(pending).await?;
            self.run_transport(transport, network).await?;
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn wait_for_activity(&mut self) -> Option<(DynEndpoint, Vec<PacketMut>)> {
        tracing::trace!("waiting for packet activity or for this to become home derp");

        let mut from_dataplane = self.from_dataplane.lock().await;

        while !*self.home_derp_rx.borrow_and_update() {
            tokio::select! {
                _ = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                from_net = from_dataplane.recv() => {
                    tracing::trace!("received packet to send");
                    return from_net;
                }
            }
        }

        None
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn connect(
        &self,
        pending: Option<(DynEndpoint, Vec<PacketMut>)>,
    ) -> Result<ts_derp::DefaultClient, ts_derp::Error> {
        tracing::trace!("establishing derp connection");

        let connect = ts_derp::DefaultClient::connect(&self.region.servers, &self.keys);
        let transport = tokio::time::timeout(Self::CONNECT_TIMEOUT, connect)
            .await
            .map_err(io::Error::from)??;
        *self.last_frame.lock().unwrap() = Some(transport.last_frame());

        if let Some((info, pending)) = pending {
            tracing::trace!("sending queued packet");
            transport.send([(info, pending)]).await?;
        }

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
        let mut from_dataplane = self.from_dataplane.lock().await;

        loop {
            let span = tracing::trace_span!("derp_loop");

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

                from_net = from_dataplane.recv() => {
                    last_activity = Instant::now();

                    let Some((ep, pkts)) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        // An error, so that the next attempt waits.
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
                    };

                    tracing::trace!(parent: &span, ?ep, packets = pkts.len(), "packets to derp server");

                    // A connection that takes nothing more, such as one whose server is gone without a word,
                    // is given up: the next one may work.
                    let packets = pkts.len();
                    let sent = tokio::time::timeout(Self::WRITE_TIMEOUT, transport.send([(ep, pkts)])).await;
                    let Ok(sent) = sent else {
                        tracing::warn!(parent: &span, packets, "derp server takes nothing, reconnecting");
                        from_dataplane.dropped().add(packets);
                        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
                    };
                    sent?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*self.home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        return Ok(());
                    }
                },

                _ = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                () = network.next() => {
                    if transport.addrs().is_some_and(|addrs| !network.carries(&addrs)) {
                        tracing::info!(parent: &span, "the network has changed, reconnecting");
                        return Ok(());
                    }
                    // The same address may be in another network.
                    transport.ping().await?;
                    pinged = Some(Instant::now());
                },

                _ = option_timeout(pinged.map(|at| at + Self::PING_TIMEOUT)) => {
                    if pinged.take().is_some_and(|at| last_frame.borrow().into_std() < at) {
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

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur.into()).await,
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
    use tokio::{task::JoinHandle, time::timeout};
    use ts_dataplane::queue;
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
            let (mut runner, to_server) = runner(keys, network.clone());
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
    fn runner(keys: NodeKeyPair, network: NetworkWatch) -> (Runner, Tx<ToUnderlay>) {
        let (to_dataplane, _) = queue::channel("test", 1 << 20);
        let (to_server, from_dataplane) = queue::channel("test", 1 << 20);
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
            to_dataplane,
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
            keys,
            last_frame: Default::default(),
            network,
        };
        (runner, to_server)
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
}
