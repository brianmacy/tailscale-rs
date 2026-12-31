use core::net::{Ipv4Addr, Ipv6Addr};
use std::{
    net::UdpSocket,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures::{StreamExt, stream::BoxStream};
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::SendError,
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::task::AbortOnDropHandle;
use ts_control::{
    AppInfo, ControlDialer, DialPlan, Endpoint, Error as ControlError, HostFacts, NetInfo, Node,
    PeerUpdate, RegistrationError, Service, ServiceProto, StateUpdate,
    client::{HttpConn, MapStreamError, handle_ping, map_stream, send_map_request},
};
use ts_http_util::ConnAddrs;
use ts_netcheck::Report;

use crate::{
    Task,
    backoff::Backoff,
    direct,
    env::Env,
    error::{ResultExt as _, Sent as _},
    home_region::home_region,
    kept_map, kv,
    netmon::NetworkChanges,
    outbox::{BusMessage, Waiting},
    port_mapper::PortMapped,
    tailnet_lock,
};

/// How often to ask control again while the node waits for an admin to approve it. Go learns of the
/// approval from the map poll; registering again gets the same answer without a netmap.
const APPROVAL_POLL: Duration = Duration::from_secs(10);

/// How long to wait for control to answer a request.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long control has to answer a registration that doesn't wait on a sign-in URL.
#[cfg(not(test))]
const REGISTER_TIMEOUT: Duration = ANSWER_TIMEOUT;
#[cfg(test)]
const REGISTER_TIMEOUT: Duration = Duration::from_secs(2);

/// Why signing out fails just when the sign-in has finished.
const SIGN_IN_ENDS: &str = "the sign-in has just finished; try again";

/// How long to wait before asking control for Tailnet Lock's chain again, at first and at most.
#[cfg(not(test))]
const TAILNET_LOCK_RETRY: (Duration, Duration) =
    (Duration::from_secs(10), Duration::from_secs(300));
#[cfg(test)]
const TAILNET_LOCK_RETRY: (Duration, Duration) =
    (Duration::from_millis(50), Duration::from_millis(200));

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    params: Params,
    state: RegState,

    endpoints: Vec<Endpoint>,

    /// The stream of updates from control, if we have asked for it.
    updates: Option<Updates>,

    /// What we know about the network, without the DERP regions.
    net_info: NetInfo<'static>,
    /// The latency to DERP regions, with the keys that control expects.
    derp_latency: Vec<(String, f64)>,

    /// Runs while control has asked to wait, and has the actor reconnect after that.
    waiting: Option<AbortOnDropHandle<()>>,
    /// Has the actor reconnect when the network has changed so that the connection is lost.
    lost: Option<AbortOnDropHandle<()>>,
    /// The port of this node's PeerAPI, advertised as its services.
    peerapi_port: Option<u16>,
    /// When this connection brought its first update.
    updates_since: Option<Instant>,
    /// Reaches the task that signs in, until it has finished.
    signing_in: mpsc::Sender<SignOut>,
    /// What the task that signs in needs, here so that it goes with this actor.
    _sign_in: Option<Arc<SignIn>>,
    /// Signed out during the sign-in: what the task that signed in still says comes too late.
    signed_out: bool,
    /// Brings Tailnet Lock's chain in step with control, which can take long.
    tailnet_lock_sync: Option<AbortOnDropHandle<()>>,
    /// Writes the kept network map once it is due again, at the time it says.
    kept_map_write: Option<(Instant, AbortOnDropHandle<()>)>,
    /// Looks whether the kept network map has become too old to use.
    kept_map_expiry: Option<AbortOnDropHandle<()>>,
    /// The next copy of the kept network map to write, for the task that writes it.
    kept_map_jobs: watch::Sender<Option<Arc<KeptMapJob>>>,
    /// The task that writes the kept network map, one copy at a time.
    _kept_map_writer: Option<AbortOnDropHandle<()>>,
}

/// What outlives a restart of the [`ControlRunner`], which is how it reconnects.
#[derive(Default)]
struct Kept {
    self_node: Option<Node>,
    /// The last DNS configuration control sent: a map response without one leaves it as it was.
    dns_config: Option<ts_control::DnsConfig>,
    /// The last rules for SSH connections that control sent, likewise.
    ssh_policy: Option<ts_control::SshPolicy>,
    /// Whether the tailnet uses Tailnet Lock, once control has sent a map.
    tailnet_lock: Option<bool>,
    pending_node_requests: Vec<PendingNodeRequest>,
    /// What we have told others last, see [`ControlConnected`].
    connected: Option<bool>,
    /// The delays between connections that don't bring an update.
    backoff: Backoff,
    /// What control says is wrong with this node in this map session, as Go keeps it per session: a new
    /// connection starts without, and control sends what still holds.
    control_messages: ts_control::ControlMessages,
    /// Whether the next update is the first of a new connection.
    new_session: bool,
    /// The messages to show for [`ControlMessages`], which the application can wait on.
    shown: watch::Sender<Arc<ShownMessages>>,
    /// The network map that control has sent, to keep in [`Config::kept_netmap_file`], if there is one.
    ///
    /// [`Config::kept_netmap_file`]: ts_control::Config::kept_netmap_file
    netmap: kept_map::Map,
    /// When control was last heard, a map or a keepalive: the kept map is used for a day after.
    netmap_heard: Option<jiff::Timestamp>,
    /// Whether the kept map has changed since it was last written, whether only `netmap_heard` has, and when it was
    /// last written.
    netmap_dirty: bool,
    heard_dirty: bool,
    netmap_written: Option<Instant>,
    /// Whether the kept map was read, once at the start.
    netmap_loaded: bool,
    /// Whether the node runs on the kept map, until control's first map.
    on_kept_map: bool,
    /// While it does, when the kept map stops being used by the clock that stands still while the machine sleeps.
    /// The wall clock's time, [`kept_map::Map::usable_until`], counts as well: the sooner of the two.
    kept_map_until: Option<Instant>,
    /// Whether control's updates are kept: not after a sign-out or a refusal.
    keeping: Keeping,
    /// Whether the last write of the kept map failed.
    netmap_write_failing: bool,
    /// How often the kept map was forgotten. A copy taken before is not written.
    netmap_forgotten: u64,
    /// Held while the file is written or removed: how often the map had been forgotten when it last was removed.
    netmap_file: Arc<Mutex<u64>>,
    /// How far tests set this node's clock ahead, to age the kept map without waiting.
    #[cfg(test)]
    clock_ahead: jiff::SignedDuration,
    /// Has the task that signs in panic, once.
    #[cfg(test)]
    sign_in_panics: bool,
    /// How long tests make each write of the kept map take, as a slow disk would.
    #[cfg(test)]
    write_delay: Duration,
    /// How many writes of the kept map were asked for.
    #[cfg(test)]
    writes_asked: u64,
}

/// Whether control's updates go into the kept network map.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Keeping {
    #[default]
    Yes,
    /// Again from control's next whole map: a sign-out failed, or the node signed in again.
    AfterWholeMap,
    /// Not now: the node signed out, or control refused it.
    No,
}

/// Control's messages about this node to show the user, by ID.
pub type ShownMessages = std::collections::BTreeMap<String, ts_control::DisplayMessage>;

impl Kept {
    /// A first map that says nothing means that Tailnet Lock is off. After a reconnect one that was on stays on, until
    /// control says otherwise.
    fn note_tailnet_lock(&mut self, sent: Option<bool>) -> bool {
        let locked = sent.or(self.tailnet_lock).unwrap_or(false);
        if locked && self.tailnet_lock != Some(true) {
            tracing::info!("the tailnet uses Tailnet Lock");
        }
        self.tailnet_lock = Some(locked);
        locked
    }
}

/// The number of a stream of updates. It tells whether the end of a stream that is reported is that of
/// the current one, as messages in the mailbox outlive a restart of the actor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpdatesId(u64);

type BoxedUpdates = BoxStream<'static, Arc<StateUpdate>>;
pub(crate) type UpdateMessage = StreamMessage<Arc<StateUpdate>, (), UpdatesId>;

/// An update says what has changed, so none may be skipped. Those who get them don't wait for the
/// [`ControlRunner`]: they only write to the store and publish what can be merged.
impl BusMessage for Arc<StateUpdate> {
    const WAITING: Waiting = Waiting::Block;
}

/// Forwards the updates from control to the actor. This ends with the actor's state: if it went on
/// after a restart, control would end one of the two streams, which would make us reconnect again.
struct Updates {
    id: UpdatesId,
    _forwarder: AbortOnDropHandle<Result<BoxedUpdates, SendError<UpdateMessage>>>,
}

/// Whether control sends us netmaps, so that it can tell peers about us.
#[derive(Clone, Copy)]
pub struct ControlConnected(pub bool);

impl BusMessage for ControlConnected {
    const WAITING: Waiting = Waiting::Merge;
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// The device is not authorized because the key was rejected.
    ///
    /// Interactive auth is impossible (control server doesn't supply a URL in this case).
    KeyRejected,
    /// Control refused the registration, and said why. Retrying won't change that.
    Rejected(String),
    /// Control says the node key has expired.
    NodeKeyExpired,
    /// The user signed in; the node waits for an admin to approve it.
    ApprovalRequired,
}

/// The response to [`Logout`].
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum LoggedOut {
    /// Control expired the node key, or there was none to expire.
    Yes,
    /// Signing out failed, for this reason, written for the user.
    Failed(String),
}

enum RegState {
    NotRegistered {
        pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    },
    AuthRequired(url::Url),
    Registered(Dialed),
    AuthKeyRejected,
    /// Waiting for an admin to approve the node.
    AwaitingApproval,
    /// Registration failed for a reason that control gave. Always an [`AuthResponse`] error.
    Failed(AuthResponse),
    /// Signed out during a sign-in, which is over, but control did not confirm that the key expired.
    SignedOut,
}

impl RegState {
    /// Update this to `new_state`, sending `value_for_pending` to any pending auth
    /// requests.
    fn update(&mut self, new_state: Self, value_for_pending: AuthResponse) {
        let old_state = core::mem::replace(self, new_state);

        if let RegState::NotRegistered {
            pending_auth_requests,
        } = old_state
        {
            for req in pending_auth_requests {
                req.send(value_for_pending.clone());
            }
        }
    }
}

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,

    /// The routes this node offers. Shared, so that a change outlives restarts of the actor;
    /// `config.advertise_routes` only gives their first value.
    pub(crate) advertise_routes: Arc<Mutex<Vec<ipnet::IpNet>>>,

    /// What the application says of itself, shared in the same way.
    pub(crate) app_info: Arc<Mutex<AppInfo>>,

    /// Where the files of the system are: `/` but in tests.
    host_root: PathBuf,

    kept: Arc<Mutex<Kept>>,

    /// Tailnet Lock: the chain, and the peers it lets in. Held only between requests to control.
    tailnet_lock: Arc<tokio::sync::Mutex<tailnet_lock::TailnetLock>>,
}

impl Params {
    pub(crate) fn new(config: ts_control::Config, auth_key: Option<String>, env: Env) -> Self {
        let advertise_routes = Arc::new(Mutex::new(config.advertise_routes.clone()));
        let app_info = Arc::new(Mutex::new(config.app_info.clone()));
        let tailnet_lock = tailnet_lock::TailnetLock::open(config.tailnet_lock_dir.clone());
        Self {
            config,
            auth_key,
            env,
            advertise_routes,
            app_info,
            host_root: "/".into(),
            kept: Default::default(),
            tailnet_lock: Arc::new(tokio::sync::Mutex::new(tailnet_lock)),
        }
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        lock(&self.kept)
    }

    /// The time now, for the kept map: in tests, as far ahead as they set it.
    fn now(&self) -> jiff::Timestamp {
        let now = jiff::Timestamp::now();
        #[cfg(test)]
        let now = now.checked_add(self.kept().clock_ahead).unwrap_or(now);
        now
    }

    /// Tells the others whether control is connected, if they don't know.
    async fn tell_connected(&self, connected: bool) -> Result<(), crate::Error> {
        if self.kept().connected.replace(connected) == Some(connected) {
            return Ok(());
        }
        self.env.publish(ControlConnected(connected)).await
    }

    /// The config, with the routes and all that describes this node as they are now.
    fn current_config(&self) -> ts_control::Config {
        ts_control::Config {
            advertise_routes: lock(&self.advertise_routes).clone(),
            app_info: lock(&self.app_info).clone(),
            host: HostFacts::read(&self.host_root),
            ..self.config.clone()
        }
    }
}

/// Lock what outlives the actor. A writer that panicked left whole values, so a poisoned lock is
/// still good to read.
pub(crate) fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The routes this node offers, or something else that describes it, have changed: tell control.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NodeChanged;

impl Message<NodeChanged> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: NodeChanged, ctx: &mut Context<Self, Self::Reply>) {
        self.update_map_request(ctx).await;
    }
}

/// Replaces something that describes this node, and tells control if that is news.
pub(crate) async fn change<T: PartialEq>(
    env: &Env,
    shared: &Mutex<T>,
    new: T,
) -> Result<(), crate::Error> {
    {
        let mut current = lock(shared);
        if *current == new {
            return Ok(());
        }
        *current = new;
    }
    // While control is out of reach the actor is restarting, and it registers with everything as it is now; it needs
    // no message then.
    env.tell::<ControlRunner, _>(None, NodeChanged).await
}

#[cfg(target_os = "linux")]
impl Message<StreamMessage<NodeChanged, (), ()>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        message: StreamMessage<NodeChanged, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let StreamMessage::Next(NodeChanged) = message {
            self.update_map_request(ctx).await;
        }
    }
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("control");

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

#[derive(Clone)]
struct AuthRequired(url::Url);

struct RegisterResult(Result<Dialed, RegistrationError>);

/// The time that control asked to wait is over, or the connection is lost.
struct Reconnect;

/// A connection to control, and what tells when it is lost.
#[derive(Clone)]
struct Dialed {
    conn: HttpConn,
    addrs: ConnAddrs,
    /// Those since before the connection was made.
    network: NetworkChanges,
}

/// Control did not answer a request.
enum Unanswered {
    /// In [`ANSWER_TIMEOUT`].
    InTime,
    /// The network has changed, and the connection is gone with the old one.
    Lost,
}

impl core::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InTime => "there was no answer in time",
            Self::Lost => "the network has changed",
        })
    }
}

impl Dialed {
    /// Waits until the network has changed so that nothing gets through any more, which would otherwise take
    /// minutes to notice.
    async fn lost(&self) {
        self.network.clone().lost(&self.addrs).await;
    }

    /// Waits for the answer to a request on this connection.
    async fn answer<T>(&self, request: impl Future<Output = T>) -> Result<T, Unanswered> {
        tokio::select! {
            answer = request => Ok(answer),
            () = tokio::time::sleep(ANSWER_TIMEOUT) => Err(Unanswered::InTime),
            () = self.lost() => Err(Unanswered::Lost),
        }
    }
}

/// Ends the task that signs in, so that a sign-in in the browser that is finished later has no effect here,
/// and has control expire the node key, as Go's `TryLogout` does in every state: control may know
/// the key already, or hold a sign-in URL for it.
struct SignOut {
    done: oneshot::Sender<LoggedOut>,
}

/// What the task that signs in needs, also when its supervisor starts it again.
///
/// The supervisor keeps the closure that makes the task's future, which holds this weakly. Holding `runner` there
/// would be a cycle: a kameo reference to an actor, even a weak one, keeps what the actor supervises, and with it the
/// closure. All of this would then stay in memory after the node has stopped.
struct SignIn {
    runner: WeakActorRef<ControlRunner>,
    params: Params,
    sign_outs: tokio::sync::Mutex<mpsc::Receiver<SignOut>>,
}

/// Control knows the node but an admin has not approved it yet.
struct ApprovalRequired;

/// What the registration task does after a register request.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Tell the runner, and stop registering.
    Report,
    /// Interactive auth is needed: tell the runner, then wait on this URL.
    Followup(url::Url),
    /// Signed in, waiting for an admin (Go's `NeedsMachineAuth`): tell the runner, then ask again.
    AwaitApproval,
    /// Waiting on a sign-in URL failed, as when control drops the URL (`410 Gone`): start over.
    Afresh,
    /// Control asked to wait this long (`429`, or `503` with `Retry-After`): then ask the same again.
    Wait(Duration),
}

/// Decides what follows a register request. `waited` says it was a followup on a sign-in URL.
fn next_step<T>(result: &Result<T, RegistrationError>, waited: bool, auth_key: bool) -> Next {
    match result {
        Ok(_) => Next::Report,
        Err(RegistrationError::MachineNotAuthorized(Some(u))) => Next::Followup(u.clone()),
        // Without an auth key, control says neither yes nor where to sign in only while it waits
        // for an admin. With one, the key was refused.
        Err(RegistrationError::MachineNotAuthorized(None)) if !auth_key => Next::AwaitApproval,
        Err(RegistrationError::MachineNotAuthorized(None))
        | Err(RegistrationError::Rejected(_))
        | Err(RegistrationError::NodeKeyExpired) => Next::Report,
        Err(RegistrationError::RateLimited(wait)) => Next::Wait(*wait),
        Err(_) if waited => Next::Afresh,
        Err(_) => Next::Report,
    }
}

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        params.tell_connected(false).await?;

        // Before signing in, so that the kept map comes first. After a restart of the actor, its timers again.
        let (mut kept_map_write, mut kept_map_expiry, mut kept_map_writer) = (None, None, None);
        let mut kept_map_jobs = watch::channel(None).0;
        let mut load_kept_map = false;
        if params.config.kept_netmap_file.is_some() {
            let (jobs, writer) = start_kept_map_writer(slf.downgrade());
            (kept_map_jobs, kept_map_writer) = (jobs, Some(writer));
            let mut kept = params.kept();
            if !std::mem::replace(&mut kept.netmap_loaded, true) {
                load_kept_map = true;
            } else {
                if kept.netmap_dirty || kept.heard_dirty {
                    let due = Instant::now() + WRITE_KEPT_MAP_EVERY;
                    let tell = tell_after(slf.downgrade(), WRITE_KEPT_MAP_EVERY, WriteKeptMap);
                    kept_map_write = Some((due, tell));
                }
                if kept.on_kept_map {
                    kept_map_expiry =
                        Some(tell_after(slf.downgrade(), Duration::ZERO, KeptMapCheck));
                }
            }
        }
        if load_kept_map {
            slf.tell(UseKeptMap)
                .await
                .with_actor_info(&slf)
                .sent(&params.env, "could not ask for the kept network map");
        }

        // In a task, also the dialing: until this function is done, the actor neither answers nor can be
        // stopped.
        let (signing_in, sign_outs) = mpsc::channel::<SignOut>(1);
        let to_sign_in = Arc::new(SignIn {
            runner: slf.downgrade(),
            params: params.clone(),
            sign_outs: tokio::sync::Mutex::new(sign_outs),
        });
        Task::supervise_with(&slf, {
            let to_sign_in = Arc::downgrade(&to_sign_in);

            move || {
                let to_sign_in = to_sign_in.upgrade();

                async move {
                    // Without it, the actor has stopped.
                    let Some(to_sign_in) = to_sign_in else {
                        return;
                    };
                    let SignIn {
                        runner,
                        params,
                        sign_outs,
                    } = &*to_sign_in;
                    let mut sign_outs = sign_outs.lock().await;
                    #[cfg(test)]
                    if std::mem::take(&mut params.kept().sign_in_panics) {
                        // Not in the actor's `on_start`, so that it is the running actor that starts the task again.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        panic!("the test has the sign-in panic");
                    }
                    let mut client = None;
                    let signing_in = async {
                        let client = client.insert(dial(params).await);
                        let result = sign_in(params, client, runner).await;
                        result.map(|r| r.map(|()| client.clone()))
                    };
                    let result = tokio::select! {
                        biased;
                        Some(sign_out) = sign_outs.recv() => Err(sign_out),
                        result = signing_in => Ok(result),
                    };
                    // From here on it is too late. Those that just came hear that, as `done` is dropped.
                    sign_outs.close();
                    while sign_outs.try_recv().is_ok() {}
                    match result {
                        Ok(result) => {
                            if let Some(result) = result
                                && let Some(runner) = runner.upgrade()
                            {
                                drop(runner.tell(RegisterResult(result)).await);
                            }
                        }
                        // Whatever control answers, the sign-in is over.
                        Err(sign_out) => {
                            tracing::info!("signing out, which ends the sign-in");
                            let answer = match client {
                                Some(client) => expire_key(params, &client.conn).await,
                                None => expire_key_dialing(params).await,
                            };
                            if sign_out.done.send(answer).is_err() {
                                tracing::debug!("nobody waits for the sign-out any more");
                            }
                        }
                    }
                }
            }
        })
        .restart_policy(RestartPolicy::Transient)
        .spawn()
        .await;

        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params.env.subscribe::<Arc<Report>>(&slf).await?;
        params.env.subscribe::<PortMapped>(&slf).await?;
        params.env.subscribe::<crate::PeerApiPort>(&slf).await?;
        params.env.subscribe_store::<kv::HomeRegion>(&slf, KV_OWNER);
        #[cfg(target_os = "linux")]
        match crate::host_watch::changes(params.host_root.clone()) {
            Ok(changes) => drop(slf.attach_stream(changes, (), ())),
            Err(error) => {
                tracing::warn!(%error, "control hears of an upgrade of the system only with other news");
            }
        }

        params.env.register(None, &slf).await?;

        Ok(Self {
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params,
            endpoints: Default::default(),
            updates: None,
            net_info: Default::default(),
            derp_latency: vec![],
            waiting: None,
            lost: None,
            peerapi_port: None,
            updates_since: None,
            signing_in,
            _sign_in: Some(to_sign_in),
            signed_out: false,
            tailnet_lock_sync: None,
            kept_map_write,
            kept_map_expiry,
            kept_map_jobs,
            _kept_map_writer: kept_map_writer,
        })
    }
}

impl ControlRunner {
    /// Asks control to expire the node key, or ends the sign-in under way: see [`ControlRunner::logout`].
    async fn sign_out(&mut self) -> LoggedOut {
        let answer = match &self.state {
            RegState::Registered(dialed) => return expire_key(&self.params, &dialed.conn).await,
            RegState::NotRegistered { .. }
            | RegState::AuthRequired(_)
            | RegState::AwaitingApproval => {
                let (done, answer) = oneshot::channel();
                let asked = self.signing_in.try_send(SignOut { done });
                let Some(answer) = asked.ok().map(|()| answer) else {
                    return LoggedOut::Failed(SIGN_IN_ENDS.to_owned());
                };
                self.signed_out = true;
                answer
                    .await
                    .unwrap_or_else(|_| LoggedOut::Failed(SIGN_IN_ENDS.to_owned()))
            }
            // A sign-out that control did not hear of.
            RegState::SignedOut => expire_key_dialing(&self.params).await,
            RegState::AuthKeyRejected | RegState::Failed(_) => {
                tracing::info!("not registered, so there is no key to expire");
                return LoggedOut::Yes;
            }
        };
        let state = match answer {
            LoggedOut::Yes => RegState::Failed(AuthResponse::NodeKeyExpired),
            LoggedOut::Failed(_) => RegState::SignedOut,
        };
        self.state.update(state, AuthResponse::NodeKeyExpired);
        answer
    }
}

/// Has control expire the node key now, over a new connection: none is up.
async fn expire_key_dialing(params: &Params) -> LoggedOut {
    let dial = DialNext {
        url: params.config.server_url.clone(),
    };
    let dialed = params.env.ask::<DialerActor, _>(None, dial, true);
    match tokio::time::timeout(ANSWER_TIMEOUT, dialed).await {
        Ok(Ok(dialed)) => expire_key(params, &dialed.conn).await,
        Ok(Err(error)) => {
            tracing::warn!(%error, "signing out: control can't be reached");
            LoggedOut::Failed("there is no connection to the control server".to_owned())
        }
        Err(_) => LoggedOut::Failed("the control server did not answer".to_owned()),
    }
}

/// Has control expire the node key now.
async fn expire_key(params: &Params, conn: &HttpConn) -> LoggedOut {
    let config = params.current_config();
    let logout = ts_control::logout(&config, &config.server_url, &params.env.keys, conn);
    match tokio::time::timeout(ANSWER_TIMEOUT, logout).await {
        Ok(Ok(())) => {
            tracing::info!("signed out: control expired the node key");
            LoggedOut::Yes
        }
        Err(_) => LoggedOut::Failed("the control server did not answer".to_owned()),
        Ok(Err(error)) => {
            tracing::warn!(%error, "signing out failed");
            LoggedOut::Failed(error.to_string())
        }
    }
}

/// Registers the node, and waits as long as the user or an admin takes. `None` if the runner is gone. When the network
/// changes so that the connection is lost, this makes another one and goes on.
async fn sign_in(
    params: &Params,
    client: &mut Dialed,
    runner: &WeakActorRef<ControlRunner>,
) -> Option<Result<(), RegistrationError>> {
    let mut followup = None;
    let mut backoff = Backoff::default();

    loop {
        let waited = followup.is_some();
        let asked = Instant::now();
        let config = params.current_config();
        let register = ts_control::register(
            &config,
            &params.config.server_url,
            params.auth_key.as_deref(),
            followup.clone(),
            &params.env.keys,
            &client.conn,
            REGISTER_TIMEOUT,
        );
        let result = tokio::select! {
            result = register => result,
            () = client.lost() => {
                tracing::info!("the network has changed: signing in over a new connection");
                *client = dial(params).await;
                continue;
            }
            // Control holds a request that waits on a sign-in URL until the user has signed in; it answers others
            // soon.
            () = tokio::time::sleep(REGISTER_TIMEOUT), if !waited => {
                tracing::warn!(
                    after = ?REGISTER_TIMEOUT,
                    "control did not answer the registration; registering again over a new connection"
                );
                backoff.wait(Duration::ZERO).await;
                *client = dial(params).await;
                continue;
            }
        };

        match next_step(&result, waited, params.auth_key.is_some()) {
            Next::Report => return Some(result.map(|_| ())),
            Next::Followup(u) => {
                tracing::warn!(auth_url = %u, "machine not authorized");
                followup = Some(u.clone());
                let alive = runner.upgrade()?;
                alive
                    .tell(AuthRequired(u))
                    .await
                    .with_actor_info(&alive)
                    .sent(&params.env, "failed to tell control runner required auth");
            }
            Next::AwaitApproval => {
                let alive = runner.upgrade()?;
                alive
                    .tell(ApprovalRequired)
                    .await
                    .with_actor_info(&alive)
                    .sent(
                        &params.env,
                        "failed to tell control runner approval is needed",
                    );
                followup = None;
                tokio::time::sleep(APPROVAL_POLL).await;
            }
            // Still waiting on the sign-in URL, if there is one.
            Next::Wait(wait) => tokio::time::sleep(wait).await,
            Next::Afresh => {
                tracing::warn!(
                    error = ?result.err(),
                    "waiting for the sign-in failed; registering again"
                );
                followup = None;
                // Control holds the request while it waits, so one that lasted worked, and the delay starts over.
                backoff.wait(asked.elapsed()).await;
            }
        }
    }
}

/// Connects to control, however many attempts it takes.
async fn dial(params: &Params) -> Dialed {
    let mut backoff = Backoff::default();
    let mut network = params.env.network.changes();
    loop {
        let dial = DialNext {
            url: params.config.server_url.clone(),
        };
        match params.env.ask::<DialerActor, _>(None, dial, true).await {
            Ok(client) => return client,
            Err(e) => tracing::error!(error = %e, "could not reach control, will retry"),
        }
        tokio::select! {
            () = backoff.wait(Duration::ZERO) => {}
            // What failed may work from here.
            () = network.next() => backoff = Backoff::default(),
        }
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Sign out: ask control to expire this node's key now (Go's `TryLogout`), and end a sign-in
    /// that is under way, whatever control answers, so that finishing it later has no effect here.
    /// This fails if control can't be reached, as the key may well be good; asking again tries
    /// again.
    #[message]
    pub async fn logout(&mut self) -> LoggedOut {
        self.forget_kept_map().await;
        let answer = self.sign_out().await;
        if matches!(answer, LoggedOut::Failed(_)) && self.params.config.kept_netmap_file.is_some() {
            tracing::info!("signing out failed: control's next whole map is kept again");
            self.params.kept().keeping = Keeping::AfterWholeMap;
        }
        answer
    }

    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if let Some(node) = &self.params.kept().self_node
            && let Some(ipv4) = node.tailnet_address.ipv4
        {
            return ctx.reply(Some(ipv4.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.params
                .kept()
                .pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if let Some(node) = &self.params.kept().self_node
            && let Some(ipv6) = node.tailnet_address.ipv6
        {
            return ctx.reply(Some(ipv6.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.params
                .kept()
                .pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if let Some(node) = &self.params.kept().self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.params
                .kept()
                .pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// What control says is wrong with this node, to show the user, such as why it has no addresses
    /// (brianmacy/tailscale-rs#59): it changes as control sends updates, so wait on it rather than ask again.
    #[message]
    pub fn control_messages(&mut self) -> watch::Receiver<Arc<ShownMessages>> {
        self.params.kept().shown.subscribe()
    }

    /// The tailnet's DNS configuration, if control has sent one yet.
    #[message]
    pub fn dns_config(&mut self) -> Option<ts_control::DnsConfig> {
        self.params.kept().dns_config.clone()
    }

    /// The tailnet's rules for incoming SSH connections, if control has sent any yet.
    #[message]
    pub fn ssh_policy(&mut self) -> Option<ts_control::SshPolicy> {
        self.params.kept().ssh_policy.clone()
    }

    /// Whether the tailnet uses Tailnet Lock, if control has sent a map yet.
    #[message]
    pub fn tailnet_lock(&mut self) -> Option<bool> {
        self.params.kept().tailnet_lock
    }

    /// The kept network map this node runs on, while it does: from the start until control's first map, and
    /// for no more than a day after control was last heard.
    #[message]
    pub fn kept_network_map(&mut self) -> Option<KeptMapState> {
        let kept = self.params.kept();
        let heard = kept.netmap_heard.filter(|_| kept.on_kept_map)?;
        Some(KeptMapState {
            heard,
            until: kept.netmap.usable_until(heard),
        })
    }

    /// What Tailnet Lock is doing on this node.
    #[message]
    pub async fn tailnet_lock_status(&mut self) -> tailnet_lock::TailnetLockState {
        tailnet_lock::TailnetLockState {
            public_key: self.params.env.keys.network_lock_keys.public,
            ..self.params.tailnet_lock.lock().await.status()
        }
    }

    /// The connection with control and its URL, while the node is registered. For requests that may take
    /// minutes, which must not hold up this actor.
    #[message]
    pub fn control_connection(&mut self) -> Option<(HttpConn, url::Url)> {
        match &self.state {
            RegState::Registered(dialed) => {
                Some((dialed.conn.clone(), self.params.config.server_url.clone()))
            }
            _ => None,
        }
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        match &mut self.state {
            RegState::Registered(..) => ctx.reply(AuthResponse::Authorized),
            RegState::AuthRequired(u) => {
                ctx.reply(AuthResponse::InteractiveAuthRequired(u.clone()))
            }
            RegState::NotRegistered {
                pending_auth_requests,
            } => {
                let (deleg, replier) = ctx.reply_sender();
                if let Some(replier) = replier {
                    pending_auth_requests.push(replier);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
            RegState::AwaitingApproval => ctx.reply(AuthResponse::ApprovalRequired),
            RegState::Failed(response) => ctx.reply(response.clone()),
            RegState::SignedOut => ctx.reply(AuthResponse::NodeKeyExpired),
        }
    }
}

impl ControlRunner {
    /// Call `f` with a map request built from the current control actor state.
    ///
    /// `stream` dictates whether the request is built for a streaming netmap response or as a
    /// request to update to this node's fields in control.
    ///
    /// This takes a closure rather than returning the built request for lifetime reasons.
    async fn with_map_request<T>(
        &self,
        stream: bool,
        f: impl AsyncFnOnce(ts_control::MapRequest) -> T,
    ) -> T {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.params.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(self.endpoints.clone());
        mrb = mrb.net_info(self.net_info.clone());

        let store = self.params.env.kv_store();
        if let Some(id) = home_region(store, KV_OWNER) {
            mrb = mrb.preferred_derp(id);
        }

        if !self.derp_latency.is_empty() {
            mrb = mrb.derp_latencies(self.derp_latency.clone());
        }

        let config = self.params.current_config();
        let tka_head = self.params.tailnet_lock.lock().await.head();
        let tka_head = tka_head.map(|head| head.to_string()).unwrap_or_default();

        let mut request = mrb.build();
        request.tka_head = &tka_head;
        let net_info = request.host_info.take().and_then(|info| info.net_info);
        let host_info = request.host_info.insert(config.host_info());
        host_info.net_info = net_info;
        if let Some(port) = self.peerapi_port {
            let mut services = vec![
                (ServiceProto::PeerApi4, port),
                (ServiceProto::PeerApi6, port),
            ];
            // The DNS proxy, version 1, which Go's clients look for when they use a node as their exit node. Go
            // (`peerAPIServicesLocked`) always adds it on Linux and macOS, also where it would answer nobody.
            let routes = lock(&self.params.advertise_routes);
            if routes.iter().any(|route| route.prefix_len() == 0) {
                services.push((ServiceProto::PeerApiDnsProxy, 1));
            }
            drop(routes);
            let services = services.into_iter().map(|(proto, port)| Service {
                proto,
                port,
                description: Default::default(),
            });
            host_info.services = Some(services.collect());
        }

        f(request).await
    }

    /// Tells control about the network if that is news.
    async fn update_net_info(&mut self, new: NetInfo<'static>, ctx: &mut Context<Self, ()>) {
        if self.net_info != new {
            self.net_info = new;
            self.update_map_request(ctx).await;
        }
    }

    /// Tell control about a change to this node. Stops the actor, so that it reconnects, if that
    /// fails.
    async fn update_map_request(&mut self, ctx: &mut Context<Self, ()>) {
        if self.waiting.is_some() {
            tracing::debug!("control asked to wait: it hears of the change when we reconnect");
            return;
        }
        let RegState::Registered(dialed) = &self.state else {
            tracing::debug!("attempt to update map request while not registered");
            return;
        };

        let answer = self.map_request(false, dialed).await;
        self.updated(answer.map(|answer| answer.map(drop)), ctx);
    }

    /// Sends control a map request, for the netmap stream or to tell it of this node.
    async fn map_request(
        &self,
        stream: bool,
        dialed: &Dialed,
    ) -> Result<Result<impl tokio::io::AsyncRead + 'static + use<>, MapStreamError>, Unanswered>
    {
        self.with_map_request(stream, async |req| {
            let map_url = self.params.config.server_url.join("machine/map").unwrap();
            let request = send_map_request(req, &map_url, &dialed.conn);
            dialed.answer(request).await
        })
        .await
    }

    /// Reconnects if control didn't take what it was told of this node.
    fn updated(
        &mut self,
        answer: Result<Result<(), MapStreamError>, Unanswered>,
        ctx: &mut Context<Self, ()>,
    ) {
        match answer {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(error = %e, "could not update control, will reconnect");
                self.reconnect_after(&e, ctx);
            }
            Err(why) => {
                tracing::error!(%why, "could not update control, will reconnect");
                ctx.stop();
            }
        }
    }

    /// Reconnects after a map request failed: after a pause, or after as long as control asked to
    /// wait.
    fn reconnect_after(&mut self, error: &MapStreamError, ctx: &mut Context<Self, ()>) {
        match *error {
            MapStreamError::RateLimited(wait) => self.reconnect_in(wait, ctx),
            _ => self.reconnect(ctx),
        }
    }

    /// Reconnects after a pause, which gets longer while connections bring no update or soon end.
    fn reconnect(&mut self, ctx: &mut Context<Self, ()>) {
        if self.waiting.is_none() {
            let worked_for = self.updates_since.map_or(Duration::ZERO, |at| at.elapsed());
            let pause = self.params.kept().backoff.next_delay(worked_for);
            let params = self.params.clone();
            let mut network = params.env.network.changes();
            let now = async move {
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    // What failed may work from here.
                    () = network.next() => params.kept().backoff = Backoff::default(),
                }
            };
            self.wait_until(now, ctx);
        }
    }

    /// Reconnects after this time, by stopping the actor.
    ///
    /// That can be minutes, which the actor does not sleep through: it could neither answer nor be
    /// stopped meanwhile.
    fn reconnect_in(&mut self, wait: Duration, ctx: &mut Context<Self, ()>) {
        if self.waiting.is_some() {
            return;
        }
        self.wait_until(tokio::time::sleep(wait), ctx);
    }

    /// Reconnects once `now` is done, and not before, whatever the network does.
    fn wait_until(
        &mut self,
        now: impl Future<Output = ()> + Send + 'static,
        ctx: &mut Context<Self, ()>,
    ) {
        self.lost = None;
        self.waiting = Some(reconnect_when(now, ctx));
    }
}

/// Stops the actor, so that it reconnects, once `now` is done.
fn reconnect_when(
    now: impl Future<Output = ()> + Send + 'static,
    ctx: &mut Context<ControlRunner, ()>,
) -> AbortOnDropHandle<()> {
    let actor = ctx.actor_ref().downgrade();
    AbortOnDropHandle::new(tokio::spawn(async move {
        now.await;
        if let Some(actor) = actor.upgrade()
            && let Err(error) = actor.tell(Reconnect).await
        {
            tracing::debug!(%error, "the control runner has stopped");
        }
    }))
}

impl Message<Reconnect> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: Reconnect, ctx: &mut Context<Self, Self::Reply>) {
        ctx.stop();
    }
}

impl Message<AuthRequired> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        AuthRequired(auth_url): AuthRequired,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.signed_out || !matches!(self.state, RegState::NotRegistered { .. }) {
            tracing::warn!("got duplicate or late authrequired message");
            return;
        }
        let RegState::NotRegistered {
            pending_auth_requests,
        } = core::mem::replace(&mut self.state, RegState::AuthRequired(auth_url.clone()))
        else {
            tracing::warn!("got duplicate authrequired message");
            return;
        };

        for req in pending_auth_requests.into_iter() {
            req.send(AuthResponse::InteractiveAuthRequired(auth_url.clone()));
        }
        // Control answered, and doesn't let the node in: the kept map gives way, as for a rejected key.
        self.leave_kept_map("control asks for a sign-in").await;
    }
}

impl Message<ApprovalRequired> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: ApprovalRequired, _ctx: &mut Context<Self, Self::Reply>) {
        if self.signed_out {
            return;
        }
        if !matches!(self.state, RegState::AwaitingApproval) {
            tracing::warn!("this node waits for an admin to approve it");
        }
        self.state
            .update(RegState::AwaitingApproval, AuthResponse::ApprovalRequired);
        self.leave_kept_map("this node waits for an admin to approve it")
            .await;
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(result = ?msg.0.as_ref().map(|dialed| &dialed.conn)))]
    async fn handle(&mut self, msg: RegisterResult, ctx: &mut Context<Self, Self::Reply>) {
        if self.signed_out {
            tracing::info!("signed out: the end of the sign-in comes too late");
            return;
        }
        if matches!(self.state, RegState::Registered(..)) {
            tracing::warn!("got register result after already in registered state");
            return;
        }

        let dialed = match msg.0 {
            Ok(dialed) => dialed,
            Err(RegistrationError::MachineNotAuthorized(None)) => {
                tracing::error!("auth key rejected");
                self.forget_kept_map().await;
                self.state
                    .update(RegState::AuthKeyRejected, AuthResponse::KeyRejected);

                return;
            }
            Err(RegistrationError::Rejected(message)) => {
                tracing::error!(%message, "control rejected the registration");
                self.forget_kept_map().await;
                let response = AuthResponse::Rejected(message);
                self.state
                    .update(RegState::Failed(response.clone()), response);

                return;
            }
            Err(RegistrationError::NodeKeyExpired) => {
                tracing::error!("control says the node key has expired");
                self.forget_kept_map().await;
                self.state.update(
                    RegState::Failed(AuthResponse::NodeKeyExpired),
                    AuthResponse::NodeKeyExpired,
                );

                return;
            }
            Err(e) => {
                tracing::error!(error = %e, "unable to register with control server, will retry");
                self.reconnect(ctx);
                return;
            }
        };
        // Signed in again after it was refused or signed out: control's next whole map is kept.
        {
            let mut kept = self.params.kept();
            if kept.keeping == Keeping::No {
                kept.keeping = Keeping::AfterWholeMap;
            }
        }

        self.state.update(
            RegState::Registered(dialed.clone()),
            AuthResponse::Authorized,
        );

        // Control ignores what the request for the stream says of this node (`MapRequest.Stream` in Go's `tailcfg`).
        // It may not know yet what changed while we were not registered, so it is told at the same time, as in Go.
        let (reader, told) = tokio::join!(
            self.map_request(true, &dialed),
            self.map_request(false, &dialed)
        );
        let reader = match reader {
            Ok(Ok(reader)) => reader,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "could not get the netmap, will reconnect");
                self.reconnect_after(&e, ctx);
                return;
            }
            Err(why) => {
                tracing::error!(%why, "control did not send the netmap, will reconnect");
                match why {
                    Unanswered::InTime => self.reconnect(ctx),
                    Unanswered::Lost => ctx.stop(),
                }
                return;
            }
        };

        let lost = async move {
            dialed.lost().await;
            tracing::info!("the network has changed: connecting to control again");
        };
        self.lost = Some(reconnect_when(lost, ctx));

        let stream = map_stream(reader).map(Arc::new);
        self.params.kept().new_session = true;

        let id = UpdatesId(rand::random());
        let forwarder = ctx.actor_ref().attach_stream(stream.boxed(), (), id);
        self.updates = Some(Updates {
            id,
            _forwarder: AbortOnDropHandle::new(forwarder),
        });
        let connected = self.params.tell_connected(true).await;
        if let Err(error) = connected {
            tracing::error!(%error, "could not tell that control is connected");
        }
        self.updated(told.map(|answer| answer.map(drop)), ctx);
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

impl Message<UpdateMessage> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: UpdateMessage, ctx: &mut Context<Self, Self::Reply>) {
        let msg = match msg {
            StreamMessage::Started(_) => {
                tracing::trace!("started listening to state updates");
                return;
            }

            StreamMessage::Next(msg) => msg,

            StreamMessage::Finished(id) => {
                if self.updates.as_ref().is_none_or(|updates| updates.id != id) {
                    tracing::debug!("an earlier state update stream terminated");
                    return;
                }
                tracing::error!("state update stream terminated, will reconnect");
                self.params
                    .tell_connected(false)
                    .await
                    .sent(&self.params.env, "could not tell that control is gone");
                self.reconnect(ctx);
                return;
            }
        };

        let first = self.updates_since.is_none();
        self.updates_since.get_or_insert_with(Instant::now);
        let mut msg = msg;
        self.keep_map(&mut msg);
        self.take_update(msg, ctx).await;
        self.write_kept_map(first, ctx);
    }
}

impl ControlRunner {
    /// Passes on an update, from control or from the kept map, once it has been checked.
    async fn take_update(&mut self, msg: Arc<StateUpdate>, ctx: &mut Context<Self, ()>) {
        if let RegState::Registered(dialed) = &self.state {
            let pong = handle_ping(&msg, &self.params.config.server_url, &dialed.conn);
            match dialed.answer(pong).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "answering a ping of control"),
                Err(why) => tracing::warn!(%why, "control did not take the answer to its ping"),
            }
        }

        if let Some(dial_plan) = &msg.dial_plan
            && self
                .params
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
                .unwrap()
        {
            tracing::trace!(new_dial_plan = ?dial_plan);
        }

        if let Some(dns_config) = &msg.dns_config {
            self.params.kept().dns_config = Some(dns_config.clone());
        }

        if let Some(ssh_policy) = &msg.ssh_policy {
            self.params.kept().ssh_policy = Some(ssh_policy.clone());
        }

        let locked = self.params.kept().note_tailnet_lock(msg.tailnet_lock);

        if let Some(node) = msg.node.as_ref() {
            let mut kept = self.params.kept();
            let had = kept
                .self_node
                .as_ref()
                .map(|node| node.tailnet_address.clone());
            if node.tailnet_address.is_empty() && had.as_ref() != Some(&node.tailnet_address) {
                tracing::warn!(
                    "control sent this node without addresses: it carries no traffic until it does"
                );
            }
            kept.self_node = Some(node.clone());
        }
        self.note_control_messages(&msg);

        let mut msg = msg;
        self.apply_tailnet_lock(&mut msg, locked, ctx).await;

        if let Some(derp_map) = &msg.derp {
            let mut txn = self.params.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            txn.commit().unwrap();
        }

        self.params
            .env
            .publish(msg)
            .await
            .sent(&self.params.env, "publishing netmap update");

        let kept = &mut *self.params.kept();
        if let Some(node) = &kept.self_node {
            // A request for an address that the node doesn't have yet waits for it.
            let address = &node.tailnet_address;
            let mut waiting = vec![];
            for req in kept.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => match address.ipv4 {
                        Some(ipv4) => sender.send(Some(ipv4.addr())),
                        None => waiting.push(PendingNodeRequest::Ipv4(sender)),
                    },
                    PendingNodeRequest::Ipv6(sender) => match address.ipv6 {
                        Some(ipv6) => sender.send(Some(ipv6.addr())),
                        None => waiting.push(PendingNodeRequest::Ipv6(sender)),
                    },
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
            kept.pending_node_requests = waiting;
        }
    }
}

/// The kept network map is written at most this often, unless control has just connected.
const WRITE_KEPT_MAP_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(10)
};

/// When only the time control was last heard has changed, as after a keepalive, the kept map is written at most this
/// often: a `heard` that is older than it could be errs on the safe side.
const WRITE_HEARD_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(1500)
} else {
    Duration::from_secs(600)
};

/// While the node runs on the kept map, it looks this often whether it has become too old, so that a machine that
/// slept, or a clock set ahead, stops using it within this time.
const CHECK_KEPT_MAP_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(60)
};

/// The kept network map that a node runs on until control's first map, see
/// [`ts_control::Config::kept_netmap_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptMapState {
    /// When control was last heard, a map or a keepalive, before the map was kept.
    pub heard: jiff::Timestamp,
    /// When the node stops using it: a day after `heard`, or when its own node key expires, if that is sooner.
    pub until: jiff::Timestamp,
}

/// Read the kept network map, and start from it if it may be used.
struct UseKeptMap;

/// Sets the clock of the kept map this far ahead of the real one, to age it in a test without waiting.
#[cfg(test)]
pub(crate) struct SetClockAhead(pub(crate) jiff::SignedDuration);

/// Makes each write of the kept map take this long, as on a slow disk.
#[cfg(test)]
pub(crate) struct SetWriteDelay(pub(crate) Duration);

/// How many writes of the kept map were asked for.
#[cfg(test)]
pub(crate) struct WritesAsked;

#[cfg(test)]
impl Message<WritesAsked> for ControlRunner {
    type Reply = u64;

    async fn handle(&mut self, _: WritesAsked, _: &mut Context<Self, u64>) -> u64 {
        self.params.kept().writes_asked
    }
}

/// Write the kept network map, if it has changed.
struct WriteKeptMap;

/// Look whether the kept network map has become too old to use.
struct KeptMapCheck;

/// How writing the kept network map went, after it had been forgotten this many times: the error, if it failed.
struct KeptMapWritten {
    forgotten: u64,
    error: Option<String>,
}

/// A copy of the kept network map to write.
struct KeptMapJob {
    path: PathBuf,
    owner: kept_map::Owner,
    heard: jiff::Timestamp,
    map: kept_map::Map,
    /// How often the map had been forgotten when it was copied: if it has been since, it is not written.
    forgotten: u64,
    file: Arc<Mutex<u64>>,
    #[cfg(test)]
    delay: Duration,
}

/// Starts the task that writes the kept network map: one copy at a time, the newest when there are more, and none of
/// those taken before the map was forgotten.
fn start_kept_map_writer(
    actor: WeakActorRef<ControlRunner>,
) -> (
    watch::Sender<Option<Arc<KeptMapJob>>>,
    AbortOnDropHandle<()>,
) {
    let (jobs, mut next) = watch::channel::<Option<Arc<KeptMapJob>>>(None);
    let task = tokio::spawn(async move {
        while next.changed().await.is_ok() {
            let Some(job) = next.borrow_and_update().clone() else {
                continue;
            };
            let forgotten = job.forgotten;
            let written = tokio::task::spawn_blocking(move || write_kept_map_job(&job)).await;
            let error = match written {
                Ok(Ok(true)) => None,
                Ok(Ok(false)) => {
                    tracing::debug!("the kept network map was forgotten before it was written");
                    continue;
                }
                Ok(Err(error)) => Some(error.to_string()),
                Err(error) => Some(error.to_string()),
            };
            if let Some(actor) = actor.upgrade()
                && let Err(error) = actor.tell(KeptMapWritten { forgotten, error }).await
            {
                tracing::debug!(%error, "the control runner has stopped");
            }
        }
    });
    (jobs, AbortOnDropHandle::new(task))
}

/// Writes a copy of the kept map, unless it was forgotten meanwhile. Whether it was written.
fn write_kept_map_job(job: &KeptMapJob) -> std::io::Result<bool> {
    let bytes = kept_map::serialize(&job.owner, job.heard, &job.map);
    let removed_at = lock(&job.file);
    if *removed_at != job.forgotten {
        return Ok(false);
    }
    #[cfg(test)]
    std::thread::sleep(job.delay);
    kept_map::write(&job.path, &bytes)?;
    Ok(true)
}

/// Tells the actor `msg` after `wait`, unless dropped first.
fn tell_after<M>(
    actor: WeakActorRef<ControlRunner>,
    wait: Duration,
    msg: M,
) -> AbortOnDropHandle<()>
where
    ControlRunner: Message<M>,
    M: Send + 'static,
{
    AbortOnDropHandle::new(tokio::spawn(async move {
        tokio::time::sleep(wait).await;
        if let Some(actor) = actor.upgrade()
            && let Err(error) = actor.tell(msg).await
        {
            tracing::debug!(%error, "the control runner has stopped");
        }
    }))
}

/// How long the kept map may still be used: until `until` by the wall clock, which is `now`, and until `steady_until`
/// by the clock that stands still while the machine sleeps, which is `steady_now`. The sooner counts, so that neither
/// a sleep nor a clock set back makes it longer.
fn kept_map_left(
    until: jiff::Timestamp,
    now: jiff::Timestamp,
    steady_until: Option<Instant>,
    steady_now: Instant,
) -> Duration {
    let wall = until.duration_since(now).try_into().unwrap_or_default();
    steady_until.map_or(wall, |steady| {
        wall.min(steady.saturating_duration_since(steady_now))
    })
}

/// Whether an update from control is a map, which replaces the kept one: it has our node, peers or a packet filter.
fn is_map(update: &StateUpdate) -> bool {
    update.node.is_some() || update.peer_update.is_some() || update.packetfilter.is_some()
}

/// Whether control sends its whole map: our node and all peers.
fn is_whole_map(update: &StateUpdate) -> bool {
    update.node.is_some() && matches!(update.peer_update, Some(PeerUpdate::Full(_)))
}

/// The update that takes away what the kept map gave: no peers, and a packet filter that lets nothing in.
fn without_kept_map() -> StateUpdate {
    StateUpdate {
        peer_update: Some(PeerUpdate::Full(vec![])),
        packetfilter: Some((
            None,
            [(ts_packetfilter::CLEAR_MAP_KEY.to_owned(), None)].into(),
        )),
        ..Default::default()
    }
}

/// Control's first map replaces the kept one in whole: what it leaves out, the kept map doesn't give.
fn replace_kept_map(update: &mut StateUpdate) {
    match update.peer_update.take() {
        Some(PeerUpdate::Full(peers)) => update.peer_update = Some(PeerUpdate::Full(peers)),
        Some(PeerUpdate::Delta { upsert, .. }) => {
            tracing::warn!(
                "control's first map has only changes: its new peers replace the kept ones"
            );
            update.peer_update = Some(PeerUpdate::Full(upsert));
        }
        None => update.peer_update = Some(PeerUpdate::Full(vec![])),
    }
    if update.packetfilter.is_none() {
        update.packetfilter = without_kept_map().packetfilter;
    }
}

impl ControlRunner {
    /// What the kept network map must belong to.
    fn kept_map_owner(&self) -> kept_map::Owner {
        kept_map::Owner {
            control_url: self.params.config.server_url.clone(),
            machine_key: self.params.env.keys.machine_keys.public,
            node_key: self.params.env.keys.node_keys.public,
        }
    }

    /// Takes an update from control into the kept network map, before it is checked. Control's first map after the
    /// kept one replaces it in whole.
    fn keep_map(&mut self, msg: &mut Arc<StateUpdate>) {
        if self.params.config.kept_netmap_file.is_none() {
            return;
        }
        let now = self.params.now();
        let mut kept = self.params.kept();
        match kept.keeping {
            Keeping::Yes => {}
            Keeping::AfterWholeMap if is_whole_map(msg) => {
                tracing::debug!("control's whole map: keeping the network map again");
                kept.keeping = Keeping::Yes;
            }
            Keeping::AfterWholeMap | Keeping::No => return,
        }
        if kept.on_kept_map && !is_map(msg) {
            // A keepalive, or something else that is no map: the kept map stays in use, a day from now.
            kept.netmap.apply(msg);
            kept.netmap_heard = Some(now);
            kept.heard_dirty = true;
            let left = kept_map_left(kept.netmap.usable_until(now), now, None, Instant::now());
            kept.kept_map_until = Some(Instant::now() + left);
            return;
        }
        if std::mem::take(&mut kept.on_kept_map) {
            let Some(update) = Arc::get_mut(msg) else {
                unreachable!("a state update from control is shared before it is checked");
            };
            replace_kept_map(update);
            kept.kept_map_until = None;
            self.kept_map_expiry = None;
            tracing::info!("control's network map replaces the kept one");
        }
        if kept.netmap.apply(msg) {
            kept.netmap_dirty = true;
        } else {
            kept.heard_dirty = true;
        }
        kept.netmap_heard = Some(now);
    }

    /// Has the kept network map written now, or once it is due if `now` is false: after a change, at most every
    /// [`WRITE_KEPT_MAP_EVERY`], and when only `heard` changed, every [`WRITE_HEARD_EVERY`]. The writing itself is
    /// done by another task, so that a slow disk holds up nothing here.
    fn write_kept_map(&mut self, now: bool, ctx: &mut Context<Self, ()>) {
        let Some(path) = self.params.config.kept_netmap_file.clone() else {
            return;
        };
        let owner = self.kept_map_owner();
        let job = {
            let mut kept = self.params.kept();
            let Some(heard) = kept.netmap_heard.filter(|_| kept.keeping == Keeping::Yes) else {
                return;
            };
            let every = match (kept.netmap_dirty, kept.heard_dirty) {
                // A write that failed is tried again seldom: it may fail for good, as on a full disk.
                (true, _) if kept.netmap_write_failing => WRITE_HEARD_EVERY,
                (true, _) => WRITE_KEPT_MAP_EVERY,
                (false, true) => WRITE_HEARD_EVERY,
                (false, false) => return,
            };
            let due = kept.netmap_written.map(|at| at + every);
            if let Some(due) = due.filter(|due| !now && *due > Instant::now()) {
                if self.kept_map_write.as_ref().is_none_or(|(at, _)| *at > due) {
                    let tell = tell_after(
                        ctx.actor_ref().downgrade(),
                        due - Instant::now(),
                        WriteKeptMap,
                    );
                    self.kept_map_write = Some((due, tell));
                }
                return;
            }
            kept.netmap_dirty = false;
            kept.heard_dirty = false;
            kept.netmap_written = Some(Instant::now());
            #[cfg(test)]
            {
                kept.writes_asked += 1;
            }
            KeptMapJob {
                path,
                owner,
                heard,
                map: kept.netmap.clone(),
                forgotten: kept.netmap_forgotten,
                file: kept.netmap_file.clone(),
                #[cfg(test)]
                delay: kept.write_delay,
            }
        };
        self.kept_map_write = None;
        self.kept_map_jobs.send_replace(Some(Arc::new(job)));
    }

    /// Removes the kept network map as on a sign-out, because control answered that the node may not use it: `why`. If
    /// the node runs on it, a peer that it alone let in is cut off at once; if not, a later start won't use it either.
    async fn leave_kept_map(&mut self, why: &str) {
        if self.params.kept().on_kept_map {
            tracing::warn!(why, "the kept network map is no longer used");
        }
        self.forget_kept_map().await;
    }

    /// Removes the kept network map: the node signed out, or control refused it. Takes away what it gave, and keeps
    /// nothing more until the node is signed in again. A write under way is waited for, and one not yet begun is not
    /// done.
    async fn forget_kept_map(&mut self) {
        if self.params.config.kept_netmap_file.is_none() {
            return;
        }
        let on_kept_map = {
            let mut kept = self.params.kept();
            kept.netmap = Default::default();
            kept.netmap_heard = None;
            kept.netmap_dirty = false;
            kept.heard_dirty = false;
            kept.kept_map_until = None;
            kept.keeping = Keeping::No;
            kept.netmap_forgotten += 1;
            std::mem::take(&mut kept.on_kept_map)
        };
        self.kept_map_write = None;
        self.kept_map_expiry = None;
        self.kept_map_jobs.send_replace(None);
        self.remove_kept_map().await;
        if on_kept_map {
            self.withdraw_kept_map().await;
        }
    }

    async fn withdraw_kept_map(&self) {
        if let Err(error) = self.params.env.publish(Arc::new(without_kept_map())).await {
            tracing::error!(%error, "taking away the kept network map");
        }
    }

    /// Removes the file, once a write under way is done.
    async fn remove_kept_map(&self) {
        let Some(path) = self.params.config.kept_netmap_file.clone() else {
            return;
        };
        let (file, forgotten) = {
            let kept = self.params.kept();
            (kept.netmap_file.clone(), kept.netmap_forgotten)
        };
        let removed = tokio::task::spawn_blocking(move || {
            let mut removed_at = lock(&file);
            *removed_at = forgotten;
            kept_map::remove(&path)
        })
        .await;
        match removed {
            Ok(Ok(())) => tracing::debug!("removed the kept network map"),
            Ok(Err(error)) => tracing::warn!(%error, "could not remove the kept network map"),
            Err(error) => tracing::error!(%error, "removing the kept network map"),
        }
    }
}

impl Message<UseKeptMap> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: UseKeptMap, ctx: &mut Context<Self, Self::Reply>) {
        let Some(path) = self.params.config.kept_netmap_file.clone() else {
            return;
        };
        if self.params.config.old_node_key.is_some() {
            tracing::info!("a new node key: the kept network map is not used");
            self.remove_kept_map().await;
            return;
        }
        let owner = self.kept_map_owner();
        let read = path.clone();
        let now = self.params.now();
        let loaded = tokio::task::spawn_blocking(move || kept_map::load(&read, &owner, now)).await;
        let kept = match loaded {
            Ok(Ok(kept)) => kept,
            Ok(Err(kept_map::Unused::None)) => return,
            Ok(Err(why @ kept_map::Unused::Other)) => {
                tracing::info!(%why, "not using the kept network map, and removing it");
                self.remove_kept_map().await;
                return;
            }
            Ok(Err(why)) => {
                tracing::warn!(path = %path.display(), %why, "not using the kept network map");
                return;
            }
            Err(error) => {
                tracing::error!(%error, "reading the kept network map");
                return;
            }
        };
        if self.updates_since.is_some() {
            tracing::debug!("control's map came first: the kept one is not used");
            return;
        }
        tracing::info!(
            peers = kept.map.peers(),
            heard = %kept.heard,
            "starting from the kept network map, until control's comes"
        );
        let left = kept_map_left(kept.map.usable_until(kept.heard), now, None, Instant::now());
        {
            let mut params = self.params.kept();
            params.on_kept_map = true;
            params.netmap = kept.map.clone();
            params.netmap_heard = Some(kept.heard);
            params.kept_map_until = Some(Instant::now() + left);
        }
        self.kept_map_expiry = Some(tell_after(
            ctx.actor_ref().downgrade(),
            left.min(CHECK_KEPT_MAP_EVERY),
            KeptMapCheck,
        ));
        self.take_update(Arc::new(kept.map.to_update()), ctx).await;
    }
}

impl Message<WriteKeptMap> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: WriteKeptMap, ctx: &mut Context<Self, Self::Reply>) {
        self.kept_map_write = None;
        self.write_kept_map(true, ctx);
    }
}

impl Message<KeptMapWritten> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, written: KeptMapWritten, ctx: &mut Context<Self, ()>) {
        {
            let mut kept = self.params.kept();
            let failing =
                std::mem::replace(&mut kept.netmap_write_failing, written.error.is_some());
            match (&written.error, failing) {
                (None, false) => tracing::trace!("kept the network map"),
                (None, true) => tracing::info!("the network map is kept again"),
                (Some(error), false) => {
                    tracing::warn!(%error, "could not keep the network map; trying again every 10 min")
                }
                (Some(error), true) => tracing::debug!(%error, "could not keep the network map"),
            }
            if written.error.is_none()
                || kept.netmap_forgotten != written.forgotten
                || kept.keeping != Keeping::Yes
            {
                return;
            }
            kept.netmap_dirty = true;
        }
        self.write_kept_map(false, ctx);
    }
}

#[cfg(test)]
impl Message<SetClockAhead> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, SetClockAhead(ahead): SetClockAhead, _: &mut Context<Self, ()>) {
        self.params.kept().clock_ahead = ahead;
    }
}

#[cfg(test)]
impl Message<SetWriteDelay> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, SetWriteDelay(delay): SetWriteDelay, _: &mut Context<Self, ()>) {
        self.params.kept().write_delay = delay;
    }
}

impl Message<KeptMapCheck> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: KeptMapCheck, ctx: &mut Context<Self, Self::Reply>) {
        self.kept_map_expiry = None;
        let now = self.params.now();
        let left = {
            let kept = self.params.kept();
            let Some(heard) = kept.netmap_heard.filter(|_| kept.on_kept_map) else {
                return;
            };
            let until = kept.netmap.usable_until(heard);
            kept_map_left(until, now, kept.kept_map_until, Instant::now())
        };
        if !left.is_zero() {
            self.kept_map_expiry = Some(tell_after(
                ctx.actor_ref().downgrade(),
                left.min(CHECK_KEPT_MAP_EVERY),
                KeptMapCheck,
            ));
            return;
        }
        let was_on = {
            let mut kept = self.params.kept();
            kept.kept_map_until = None;
            std::mem::take(&mut kept.on_kept_map)
        };
        if was_on {
            tracing::warn!(
                "control has not been heard for a day, or our node key has expired: the kept network map is no longer used"
            );
            self.withdraw_kept_map().await;
        }
    }
}

impl ControlRunner {
    /// Takes in what control says is wrong with this node, and passes on what changes for the user.
    fn note_control_messages(&mut self, msg: &StateUpdate) {
        let kept = &mut *self.params.kept();
        if std::mem::take(&mut kept.new_session) {
            kept.control_messages = Default::default();
        }
        if let Some(update) = &msg.control_messages {
            kept.control_messages.apply(update);
        }
        let shown = kept.control_messages.messages();
        let changed = kept.shown.send_if_modified(|last| {
            let changed = **last != shown;
            if changed {
                *last = Arc::new(shown.clone());
            }
            changed
        });
        if changed {
            for message in shown.values() {
                tracing::warn!(title = %message.title, text = %message.text, "control reports a problem");
            }
            if shown.is_empty() {
                tracing::info!("control reports no problems any more");
            }
        }
    }

    /// Leave out of `msg` the peers that Tailnet Lock does not let in, and start bringing the chain
    /// in step with what `msg` says.
    async fn apply_tailnet_lock(
        &mut self,
        msg: &mut Arc<StateUpdate>,
        locked: bool,
        ctx: &mut Context<Self, ()>,
    ) {
        let Some(update) = Arc::get_mut(msg) else {
            // The stream hands each update to this actor alone.
            unreachable!("a state update from control is shared before it is checked");
        };
        let self_node = self.params.kept().self_node.clone();
        let mut tka = self.params.tailnet_lock.lock().await;
        // As in Go, every netmap is a chance to sync: a full one, or one that says something of the lock.
        let netmap = matches!(update.peer_update, Some(PeerUpdate::Full(_)))
            || update.tailnet_lock.is_some();
        if let Some(head) = &update.tailnet_lock_head {
            tka.control_head = Some(head.clone());
        }
        if !locked {
            tka.control_head = None;
        }
        tka.note_wanted(locked);
        tka.check_self(self_node.as_ref());
        update.peer_update = tka.filter(update.peer_update.take());
        let needs_sync = tka.needs_sync();
        drop(tka);
        if netmap && needs_sync {
            self.sync_tailnet_lock(self_node, ctx);
        }
    }

    /// Bring Tailnet Lock's chain in step with control, apart from this actor: control may take
    /// long to answer, and updates must not wait for it (brianmacy/tailscale-rs#23). Until this
    /// node has the chain of a locked tailnet, it asks again, less and less often.
    fn sync_tailnet_lock(&mut self, self_node: Option<Node>, ctx: &mut Context<Self, ()>) {
        let RegState::Registered(dialed) = &self.state else {
            return;
        };
        let control = tailnet_lock::Control {
            node_key: self.params.env.keys.node_keys.public,
            url: self.params.config.server_url.clone(),
            conn: dialed.conn.clone(),
        };
        let lock = self.params.tailnet_lock.clone();
        let actor = ctx.actor_ref().downgrade();
        // A sync that is under way gives way to one with what control said last.
        self.tailnet_lock_sync = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut wait, longest) = TAILNET_LOCK_RETRY;
            loop {
                let head_changed = tailnet_lock::sync(&lock, self_node.as_ref(), &control).await;
                let Some(actor) = actor.upgrade() else {
                    return;
                };
                if let Err(error) = actor.tell(TailnetLockSynced { head_changed }).await {
                    tracing::debug!(%error, "the control runner has stopped");
                    return;
                }
                drop(actor);
                if !lock.lock().await.waiting_for_chain() {
                    return;
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(longest);
            }
        })));
    }
}

/// A sync of Tailnet Lock's chain has ended.
struct TailnetLockSynced {
    head_changed: bool,
}

impl Message<TailnetLockSynced> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: TailnetLockSynced, ctx: &mut Context<Self, Self::Reply>) {
        let self_node = self.params.kept().self_node.clone();
        let mut tka = self.params.tailnet_lock.lock().await;
        tka.check_self(self_node.as_ref());
        let peer_update = tka.filter(None);
        drop(tka);
        if peer_update.is_some() {
            let update = StateUpdate {
                peer_update,
                ..Default::default()
            };
            if let Err(e) = self.params.env.publish(Arc::new(update)).await {
                tracing::error!(error = %e, "publishing the peers that tailnet lock lets in");
            }
        }
        if msg.head_changed {
            // Control learns of our head from map requests.
            self.update_map_request(ctx).await;
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, ctx: &mut Context<Self, Self::Reply>) {
        if self.endpoints == msg.0.as_ref() {
            return;
        }

        self.endpoints = msg.0.to_vec();
        self.update_map_request(ctx).await;
    }
}

impl Message<Arc<Report>> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, report: Arc<Report>, ctx: &mut Context<Self, Self::Reply>) {
        let net_info = NetInfo {
            mapping_varies_by_dest_ip: report.mapping_varies_by_dest_ip,
            working_ipv6: Some(report.ipv6()),
            os_has_ipv6: Some(UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()),
            working_udp: Some(report.udp()),
            ..self.net_info.clone()
        };
        // This alone is not worth an update, as each report has other ones.
        self.derp_latency = report.latency_map().collect();
        self.update_net_info(net_info, ctx).await;
    }
}

impl Message<crate::PeerApiPort> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: crate::PeerApiPort, ctx: &mut Context<Self, Self::Reply>) {
        if self.peerapi_port != msg.0 {
            self.peerapi_port = msg.0;
            self.update_map_request(ctx).await;
        }
    }
}

impl Message<PortMapped> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, mapped: PortMapped, ctx: &mut Context<Self, Self::Reply>) {
        let net_info = NetInfo {
            have_port_map: Some(mapped.external.is_some()),
            upnp: Some(mapped.protocols.upnp),
            pmp: Some(mapped.protocols.nat_pmp),
            pcp: Some(mapped.protocols.pcp),
            ..self.net_info.clone()
        };
        self.update_net_info(net_info, ctx).await;
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_home_region(&notifications) {
                    self.update_map_request(ctx).await;
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, resubscribing");
                self.params
                    .env
                    .subscribe_store::<kv::HomeRegion>(ctx.actor_ref(), KV_OWNER);
            }
            _ => {}
        }
    }
}

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(&mut self, url: url::Url) -> Result<Dialed, ts_control::Error> {
        let mut network = self.env.network.changes();
        let keys = &self.env.keys.machine_keys;
        let conn = loop {
            let dial = self.dialer.full_connect_next(&url, keys);
            match network.dial(dial).await {
                Some(dialed) => break dialed?,
                None => tracing::info!("the network has changed: dialing control again"),
            }
        };
        let addrs = self.dialer.last_addrs();
        Ok(Dialed {
            conn,
            addrs: addrs.expect("those of the connection that was just made"),
            network,
        })
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}

#[cfg(test)]
#[kameo::messages]
impl ControlRunner {
    /// The PeerAPI port that control is told.
    #[message]
    fn advertised_peer_api(&self) -> Option<u16> {
        self.peerapi_port
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use kameo::error::Infallible;
    use ts_control::{Endpoint, EndpointType};
    use ts_keys::NodeState;

    use super::*;
    use crate::{
        home_region, netmon,
        test_control::{Requests, Silent, TestControl, TkaAnswers},
        test_node::{Relay, TestNode, free_port},
        test_util,
    };

    /// The parent of the actors, which starts them again when they stop.
    struct Node;

    impl kameo::Actor for Node {
        type Args = Params;
        type Error = Infallible;

        async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            let env = params.env.clone();
            DialerActor::supervise(&slf, env).spawn().await;
            ControlRunner::supervise(&slf, params)
                .restart_limit(u32::MAX, Duration::MAX)
                .spawn()
                .await;
            Ok(Self)
        }
    }

    /// A node that is connected to a control server. It stops when the reference to it is dropped.
    async fn start() -> (ActorRef<Node>, Env, TestControl) {
        let control = TestControl::start().await;
        let env = Env::new(NodeState::generate());
        let node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            None,
            env.clone(),
        ));
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        (node, env, control)
    }

    /// Endpoints of this node that differ with the port.
    fn endpoints(port: u16) -> direct::NewEndpoints {
        direct::NewEndpoints(Arc::new([Endpoint {
            endpoint: ([192, 0, 2, 1], port).into(),
            ty: EndpointType::Local,
        }]))
    }

    /// Puts another home region into the store.
    fn move_home(env: &Env, region: u32) {
        let mut txn = env.kv_store().begin_transaction(home_region::KV_OWNER);
        txn.HomeRegion
            .insert((), ts_derp::RegionId(region.try_into().unwrap()));
        txn.commit().unwrap();
    }

    /// Writes down whether control was connected.
    struct Recorder(Arc<Mutex<Vec<bool>>>);

    impl kameo::Actor for Recorder {
        type Args = (Env, Arc<Mutex<Vec<bool>>>);
        type Error = crate::Error;

        async fn on_start(
            (env, seen): Self::Args,
            slf: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            env.subscribe::<ControlConnected>(&slf).await?;
            Ok(Self(seen))
        }
    }

    impl Message<ControlConnected> for Recorder {
        type Reply = ();

        async fn handle(&mut self, msg: ControlConnected, _: &mut Context<Self, Self::Reply>) {
            self.0.lock().unwrap().push(msg.0);
        }
    }

    /// Control takes nothing about the node from the request for the netmap stream. So the node says on its own what
    /// changed before it was registered: at the start, and while it had no connection.
    #[tokio::test]
    async fn control_hears_what_changed_before_the_registration() {
        let control = TestControl::start().await;
        control.keep_silent(1, Silent::Any);
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env.clone()));
        control.wait_for(|requests| requests.registers == 1).await;
        env.publish(endpoints(1)).await.unwrap();
        control.wait_for_endpoint(1).await;

        control.keep_silent(1, Silent::Any);
        control.end_stream();
        control.wait_for(|requests| requests.registers == 3).await;
        env.publish(endpoints(2)).await.unwrap();
        control.wait_for_endpoint(2).await;
    }

    #[tokio::test]
    async fn others_hear_whether_control_is_connected() {
        let (_node, env, control) = start().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // It hears of the last one at once.
        let seen = Arc::new(Mutex::new(vec![]));
        let recorder = Recorder::spawn((env, seen.clone()));
        recorder.wait_for_startup().await;
        control.end_stream();
        control.wait_for(|requests| requests.streams == 2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*seen.lock().unwrap(), [true, false, true]);
    }

    /// The state of a network where we have this address.
    fn network(addr: &str) -> Arc<netmon::State> {
        Arc::new(test_util::network(&[addr]))
    }

    /// Without its address, nothing of the connection arrives any more, which would take two minutes to notice.
    /// Other changes don't matter.
    #[tokio::test]
    async fn a_connection_without_its_address_is_made_again() {
        let (_node, env, control) = start().await;
        let ours = Arc::new(test_util::network(&["127.0.0.1/8", "192.0.2.1/24"]));
        for state in [network("127.0.0.1/8"), ours] {
            env.network.set(&state);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(control.requests().streams, 1);

        env.network.set(&network("192.0.2.1/24"));
        let start = tokio::time::Instant::now();
        control.wait_for(|requests| requests.streams == 2).await;
        assert!(start.elapsed() < Duration::from_secs(2));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(control.requests().streams, 2, "once is enough");
    }

    /// That goes for a request that waits for its answer, too.
    #[tokio::test]
    async fn a_request_ends_with_the_network() {
        let (_node, env, control) = start().await;
        control.answer_updates(false);
        env.publish(endpoints(1)).await.unwrap();
        control.wait_for(|requests| requests.updates == 2).await;
        env.network.set(&network("127.0.0.1/8"));
        env.network.set(&network("192.0.2.1/24"));
        let start = tokio::time::Instant::now();
        control.wait_for(|requests| requests.streams == 2).await;
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    /// The user can still finish a sign-in that they began on another network.
    #[tokio::test]
    async fn a_sign_in_outlives_the_network() {
        let control = TestControl::start().await;
        control.hold_sign_ins();
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env.clone()));
        control.wait_for(|requests| requests.followups == 1).await;
        env.network.set(&network("127.0.0.1/8"));
        env.network.set(&network("192.0.2.1/24"));
        let requests = control.wait_for(|requests| requests.followups == 2).await;
        assert_eq!(requests.registers, 3, "it asked for another URL");
    }

    /// A registration that control takes and never answers is given up after a while, and made again over a new
    /// connection.
    #[tokio::test]
    async fn a_registration_that_control_does_not_answer_is_made_again() {
        let control = TestControl::start().await;
        control.keep_silent(1, Silent::Any);
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env));
        let requests = control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        assert_eq!(requests.registers, 2);
    }

    /// While the node waits on a sign-in URL, control holds the request until the user has signed in, which takes
    /// longer than control may take for an answer otherwise.
    #[tokio::test]
    async fn a_sign_in_that_takes_long_is_waited_for() {
        let control = TestControl::start().await;
        control.finish_sign_ins_after(REGISTER_TIMEOUT * 3);
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env));
        let requests = control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        assert_eq!(requests.followups, 1, "the sign-in was given up");
        assert_eq!(requests.registers, 2);
    }

    /// The request that sends a re-signed Tailnet Lock signature has a limit of its own, also when the one before
    /// waited on a sign-in URL as long as the user took.
    #[tokio::test]
    async fn a_re_signed_registration_that_control_does_not_answer_is_made_again() {
        let old = NodeState::generate();
        let control = TestControl::start().await;
        control.hold_node_key_signature(&signature_of(&old).0.encode());
        control.finish_sign_ins_after(Duration::ZERO);
        control.keep_silent(1, Silent::ReSignedFollowups);
        let mut new = old.clone();
        new.node_keys = ts_keys::NodeKeyPair::random();
        let _node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                old_node_key: Some(old.node_keys.public),
                ..Default::default()
            },
            None,
            Env::new(new),
        ));
        let requests = control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        assert_eq!(requests.followups, 1, "the silent one isn't counted");
    }

    /// A node that was offline for long is back soon after there is a network again.
    #[tokio::test]
    async fn a_new_network_ends_the_wait_between_attempts() {
        // Held all along, but it refuses connections until it listens.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: format!("http://{addr}").parse().unwrap(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env.clone()));
        // The attempts come after about 0, 1, 3 and 7 s, or up to a half later.
        tokio::time::sleep(Duration::from_millis(4800)).await;
        let listener = socket.listen(8).unwrap();
        env.network.set(&network("127.0.0.1/8"));
        let dialed = tokio::time::timeout(Duration::from_secs(1), listener.accept());
        dialed.await.expect("no attempt").unwrap();
    }

    /// The old connection must not live on, as control ends its stream in favor of the new one.
    #[tokio::test]
    async fn a_refused_update_takes_one_reconnect() {
        let (_node, env, control) = start().await;

        control.refuse_an_update();
        env.publish(endpoints(1)).await.unwrap();
        control.wait_for(|requests| requests.streams == 2).await;

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(control.requests().streams, 2);
    }

    /// Control asking to wait, on registering and on the stream, is waited out, and then the
    /// node carries on (capability versions 137 and 147).
    #[tokio::test]
    async fn waits_as_long_as_control_asks() {
        let control = TestControl::start().await;
        control.ask_to_wait(1, 1, "2");
        let env = Env::new(NodeState::generate());
        let started = tokio::time::Instant::now();
        let _node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            None,
            env.clone(),
        ));

        let registered = control.wait_for(|requests| requests.registers == 2).await;
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(2),
            "registered again after {waited:?}"
        );
        assert_eq!(registered.streams, 0);

        control.wait_for(|requests| requests.streams == 1).await;
        let waited = started.elapsed();
        // Each wait is 2 s; a wait it made up would be 5 s or more.
        assert!(
            (Duration::from_secs(4)..Duration::from_secs(9)).contains(&waited),
            "the stream after {waited:?}"
        );
    }

    /// While waiting on the sign-in URL keeps failing, the node asks for a new one ever less often.
    #[tokio::test]
    async fn failing_sign_ins_are_tried_less_and_less_often() {
        let control = TestControl::start().await;
        control.fail_sign_ins();
        let _node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            None,
            Env::new(NodeState::generate()),
        ));

        // Each try is two requests: for the URL, and the wait on it.
        control.wait_for(|requests| requests.registers == 1).await;
        let started = tokio::time::Instant::now();
        control.wait_for(|requests| requests.registers == 7).await;
        let waited = started.elapsed();
        // 1 s, 2 s, then 4 s.
        assert!(
            waited >= Duration::from_secs(7),
            "a fourth try after {waited:?}"
        );
    }

    /// A control server that can't be reached doesn't hold up the node, and signing out doesn't
    /// pretend to have worked.
    #[tokio::test]
    async fn without_control_the_node_answers_and_stops() {
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            // Nobody listens there.
            server_url: "http://127.0.0.1:9".parse().unwrap(),
            ..Default::default()
        };
        let node = Node::spawn(Params::new(config, None, env.clone()));
        let soon = Duration::from_secs(5);
        let asked = env.ask::<ControlRunner, _>(None, Logout, true);
        let answer = tokio::time::timeout(soon, asked).await.unwrap().unwrap();
        assert!(matches!(answer, LoggedOut::Failed(_)), "{answer:?}");

        node.stop_gracefully().await.unwrap();
        tokio::time::timeout(soon, node.wait_for_shutdown())
            .await
            .expect("the node did not stop while it dials");
    }

    /// Control must hear of the PeerAPI also after a reconnect, when nobody says it again.
    #[tokio::test]
    async fn a_reconnect_keeps_what_the_bus_has_said() {
        let (_node, env, control) = start().await;
        env.publish(crate::PeerApiPort(Some(4242))).await.unwrap();
        control.wait_for(|requests| requests.updates == 2).await;
        control.end_stream();
        control.wait_for(|requests| requests.streams == 2).await;
        // The first request of the new connection or an update after it has the port.
        let port = env.ask::<ControlRunner, _>(None, AdvertisedPeerApi, true);
        assert_eq!(port.await.unwrap(), Some(4242));
    }

    /// Whether the tailnet is locked stays known until control says otherwise.
    #[tokio::test]
    async fn tailnet_lock_is_told() {
        let (_node, env, control) = start().await;
        let locked = async || {
            let locked = env.ask::<ControlRunner, _>(None, TailnetLock, true);
            locked.await.unwrap()
        };
        let becomes = async |expected| {
            let waited = tokio::time::timeout(Duration::from_secs(10), async {
                while locked().await != expected {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            waited.await.expect("control's word did not arrive");
        };
        control.send(&serde_json::json!({}));
        becomes(Some(false)).await;
        control.send(&serde_json::json!({"TKAInfo": {"Head": "EXAMPLE"}}));
        becomes(Some(true)).await;
        control.send(&serde_json::json!({}));
        control.send(&serde_json::json!({"TKAInfo": {"Disabled": true}}));
        becomes(Some(false)).await;
    }

    fn tka_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../control_plane/ts_tka/tests/fixtures/go_vectors.json"
        ))
        .unwrap()
    }

    fn unhex(s: &serde_json::Value) -> Vec<u8> {
        let s = s.as_str().unwrap();
        let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
        (0..s.len()).step_by(2).map(byte).collect()
    }

    /// A node with Tailnet Lock's chain kept in `dir`, on a tailnet that Go's "linear" chain locks,
    /// with a signed peer 2 and an unsigned peer 3, where control answers Tailnet Lock's requests
    /// as `answers` says.
    async fn locked_tailnet(
        dir: Option<std::path::PathBuf>,
        answers: TkaAnswers,
    ) -> (ActorRef<Node>, Env, TestControl) {
        let vectors = tka_vectors();
        let linear = &vectors["inform"][0];
        let direct = vectors["sigs"].as_array().unwrap().iter();
        let direct = direct.clone().find(|s| s["name"] == "direct").unwrap();

        let control = TestControl::start().await;
        control.lock_tailnet(&unhex(&linear["genesis"]), b"secret-one");
        control.answer_tailnet_lock(answers);
        let env = Env::new(NodeState::generate());
        let node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                tailnet_lock_dir: dir,
                ..Default::default()
            },
            None,
            env.clone(),
        ));
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;

        let node_json = |id: u8, key: String, sig: Option<String>| {
            let addresses = [
                format!("100.64.0.{id}/32"),
                format!("fd7a:115c:a1e0::{id}/128"),
            ];
            serde_json::json!({
                "ID": id,
                "StableID": format!("n{id}"),
                "Name": format!("node{id}.example.ts.net."),
                "User": 1,
                "Key": key,
                "KeySignature": sig,
                "Addresses": addresses,
                "AllowedIPs": addresses,
                "CapMap": {"https://tailscale.com/cap/tailnet-lock": []},
            })
        };
        let signed_key = format!("nodekey:{}", &direct["node_key"].as_str().unwrap()[4..]);
        let signature = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            unhex(&direct["sig"]),
        );
        let other_key = format!("nodekey:{}", "77".repeat(32));
        let us = serde_json::to_value(env.keys.node_keys.public).unwrap();
        let us = us.as_str().unwrap().to_owned();
        control.send(&serde_json::json!({
            "Node": node_json(1, us, None),
            "Peers": [node_json(2, signed_key, Some(signature)), node_json(3, other_key, None)],
            "TKAInfo": {"Head": control.tailnet_lock_head()},
        }));
        (node, env, control)
    }

    async fn lock_status(env: &Env) -> tailnet_lock::TailnetLockState {
        let status = env.ask::<ControlRunner, _>(None, TailnetLockStatus, true);
        status.await.unwrap()
    }

    /// Wait until Tailnet Lock's status is `wanted`.
    async fn lock_status_until(
        env: &Env,
        what: &str,
        wanted: impl Fn(&tailnet_lock::TailnetLockState) -> bool,
    ) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            while !wanted(&lock_status(env).await) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        if waited.await.is_err() {
            panic!("{what} did not come: {:?}", lock_status(env).await);
        }
    }

    fn filtered(status: &tailnet_lock::TailnetLockState) -> Vec<ts_control::NodeId> {
        status.filtered_peers.iter().map(|p| p.id).collect()
    }

    /// If control fails to hand over the chain of a locked tailnet, every peer that needs a
    /// signature is left out, and the node asks again until it has it (brianmacy/tailscale-rs#21).
    #[tokio::test]
    async fn tailnet_lock_without_the_chain_lets_no_peer_in() {
        let dir = tempfile::tempdir().unwrap();
        let (_node, env, control) =
            locked_tailnet(Some(dir.path().join("tka")), TkaAnswers::Fail).await;
        lock_status_until(&env, "the failure", |s| {
            s.enabled
                && s.problem
                    .as_deref()
                    .is_some_and(|p| p.contains("bootstrap"))
                && filtered(s) == [2, 3]
        })
        .await;
        let asked = control.requests().tailnet_lock;
        control.wait_for(|r| r.tailnet_lock > asked).await;

        // Control answers again: without another netmap, the node gets the chain.
        control.answer_tailnet_lock(TkaAnswers::Right);
        let head = control.tailnet_lock_head();
        lock_status_until(&env, "the chain", |s| {
            s.head == head && s.problem.is_none() && filtered(s) == [3]
        })
        .await;
    }

    /// Without a directory to keep the chain in, a restart would trust whatever chain control
    /// hands out then, so the lock is not started at all (brianmacy/tailscale-rs#22).
    #[tokio::test]
    async fn tailnet_lock_needs_a_directory() {
        let (_node, env, _control) = locked_tailnet(None, TkaAnswers::Right).await;
        lock_status_until(&env, "the refusal", |s| {
            s.enabled
                && s.head.is_none()
                && s.problem
                    .as_deref()
                    .is_some_and(|p| p.contains("tailnet_lock_dir"))
                && filtered(s) == [2, 3]
        })
        .await;
    }

    /// Control's Tailnet Lock requests can take long: updates do not wait for them
    /// (brianmacy/tailscale-rs#23).
    #[tokio::test]
    async fn tailnet_lock_requests_do_not_hold_up_updates() {
        let dir = tempfile::tempdir().unwrap();
        let (_node, env, control) =
            locked_tailnet(Some(dir.path().join("tka")), TkaAnswers::Hang).await;
        control.wait_for(|r| r.tailnet_lock > 0).await;
        control.send(&serde_json::json!({"SSHPolicy": {"rules": [{}]}}));
        let rules = async || {
            let policy = env.ask::<ControlRunner, _>(None, SshPolicy, true);
            policy.await.unwrap().map(|policy| policy.rules.len())
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while rules().await != Some(1) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        waited.await.expect("the update waited for tailnet lock");
        // Meanwhile, no peer that needs a signature is let in.
        let status = lock_status(&env).await;
        assert_eq!(filtered(&status), [2, 3]);
        // And the status names this node's own key, for a signing node to sign it with.
        assert_eq!(status.public_key, env.keys.network_lock_keys.public);
    }

    /// An answer too large to be a chain is refused before it is read whole
    /// (brianmacy/tailscale-rs#23).
    #[tokio::test]
    async fn a_huge_tailnet_lock_answer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let huge = TkaAnswers::Huge(ts_control::TKA_MAX_ANSWER as usize + 1000);
        let (_node, env, _control) = locked_tailnet(Some(dir.path().join("tka")), huge).await;
        lock_status_until(&env, "the refusal", |s| {
            s.problem
                .as_deref()
                .is_some_and(|p| p.contains("too large"))
        })
        .await;
    }

    /// Tailnet Lock end to end: the node takes the chain from control, keeps it in step and on disk, leaves out
    /// peers without a good signature, and turns the lock off only with control's secret.
    #[tokio::test]
    async fn tailnet_lock_checks_peers() {
        let vectors = tka_vectors();
        let linear = &vectors["inform"][0];
        let dir = tempfile::tempdir().unwrap();
        let chain = dir.path().join("tka");
        let (_node, env, control) = locked_tailnet(Some(chain.clone()), TkaAnswers::Right).await;
        let status = async || lock_status(&env).await;
        let until = async |what: &str, wanted: &dyn Fn(&tailnet_lock::TailnetLockState) -> bool| {
            lock_status_until(&env, what, wanted).await
        };
        let head = control.tailnet_lock_head();
        // Until the chain is there, every peer is left out; then only those it does not let in.
        until("the chain", &|s| {
            s.enabled && s.head == head && s.filtered_peers.len() == 1
        })
        .await;
        let now = status().await;
        assert_eq!(now.trusted_keys.len(), 2);
        let filtered: Vec<_> = now.filtered_peers.iter().map(|p| p.id).collect();
        assert_eq!(filtered, [3]);
        assert_eq!(now.filtered_peers[0].reason, "missing signature");
        assert!(now.locked_out, "our own key is not signed");
        assert!(chain.join("aums").read_dir().unwrap().count() > 0);

        // Control's chain moves on: the node follows, and tells control its head.
        let step = &linear["steps"][0];
        let updates: Vec<_> = step["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(unhex)
            .collect();
        control.update_tailnet_lock(&updates);
        let head = control.tailnet_lock_head();
        assert_eq!(head.as_deref(), step["head"].as_str());
        control.send(&serde_json::json!({"TKAInfo": {"Head": head}}));
        until("the next head", &|s| {
            s.head == head && s.trusted_keys.len() == 3
        })
        .await;
        let told =
            control.wait_for(|_| control.node_tailnet_lock_head() == head.as_deref().unwrap());
        tokio::time::timeout(Duration::from_secs(10), told)
            .await
            .unwrap();

        // Control turns the lock off, and gives its secret.
        control.unlock_tailnet();
        control.send(&serde_json::json!({"TKAInfo": {"Disabled": true}}));
        until("the lock off", &|s| {
            !s.enabled && s.filtered_peers.is_empty()
        })
        .await;
        assert!(!chain.exists());
        assert!(control.requests().tailnet_lock >= 4);
    }

    /// The rules for SSH stay until control sends others, also when the node reconnects. Control may take
    /// long to decide about a connection, and answers other requests meanwhile.
    #[tokio::test]
    async fn ssh_rules_are_kept_and_control_can_be_asked() {
        let (_node, env, control) = start().await;
        let rules = async || {
            let policy = env.ask::<ControlRunner, _>(None, SshPolicy, true);
            policy.await.unwrap().map(|policy| policy.rules.len())
        };
        assert_eq!(rules().await, None);
        control.send(&serde_json::json!({"SSHPolicy": {"rules": [{}, {}]}}));
        control.send(&serde_json::json!({}));
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            while rules().await != Some(2) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        waited.await.expect("the rules did not arrive");
        control.end_stream();
        control.wait_for(|requests| requests.streams == 2).await;
        assert_eq!(rules().await, Some(2));

        let connection = env.ask::<ControlRunner, _>(None, ControlConnection, true);
        let (conn, control_url) = connection.await.unwrap().expect("connected");
        control.answer_updates(false);
        let url = "https://unused/machine/ssh/action/7?user=root"
            .parse()
            .unwrap();
        let mut action = Box::pin(ts_control::ssh_action(&url, &control_url, &conn));
        let early = tokio::time::timeout(Duration::from_millis(200), &mut action);
        assert!(early.await.is_err(), "control had not decided yet");
        let logout = env.ask::<ControlRunner, _>(None, Logout, true);
        let logout = tokio::time::timeout(Duration::from_secs(10), logout);
        assert_eq!(logout.await.unwrap().unwrap(), LoggedOut::Yes);

        control.answer_updates(true);
        let action = action.await.unwrap();
        assert!(action.accept);
        assert_eq!(action.message, "7?user=root");
    }

    /// The cert domains arrive with the DNS settings, and control can be asked to publish the record of an ACME
    /// challenge for one, as `tailscale cert` does.
    #[tokio::test]
    async fn control_publishes_an_acme_record() {
        let (_node, env, control) = start().await;
        control.send(&serde_json::json!({"DNSConfig": {"CertDomains": ["node.example.ts.net"]}}));
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let config = env.ask::<ControlRunner, _>(None, DnsConfig, true);
                if let Some(config) = config.await.unwrap() {
                    return config.cert_domains;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let domains = waited.await.expect("the DNS settings did not arrive");
        assert_eq!(domains, ["node.example.ts.net"]);

        let connection = env.ask::<ControlRunner, _>(None, ControlConnection, true);
        let (conn, control_url) = connection.await.unwrap().expect("connected");
        let node_key = ts_keys::NodeState::generate().node_keys.public;
        let name = format!("_acme-challenge.{}", domains[0]);
        ts_control::set_dns(node_key, &name, "TXT", "digest", &control_url, &conn)
            .await
            .unwrap();
        let records = control.dns_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["Name"], name.as_str());
        assert_eq!(records[0]["Type"], "TXT");
        assert_eq!(records[0]["Value"], "digest");
        assert_eq!(records[0]["NodeKey"], node_key.to_string());

        let refused = ts_control::set_dns(
            node_key,
            "node.example.ts.net",
            "TXT",
            "x",
            &control_url,
            &conn,
        );
        match refused.await {
            Err(ts_control::SetDnsError::Status(400, body)) => assert_eq!(body, "not allowed"),
            other => panic!("control should refuse a name that is no challenge: {other:?}"),
        }
        assert_eq!(control.dns_records().len(), 1);
    }

    /// Signing out asks control, once, to expire the node key now.
    #[tokio::test]
    async fn signing_out_expires_the_key() {
        let (_node, env, control) = start().await;
        assert_eq!(control.requests().logouts, 0);

        let logged_out = env.ask::<ControlRunner, _>(None, Logout, true).await;
        assert_eq!(logged_out.unwrap(), LoggedOut::Yes);
        assert_eq!(control.requests().logouts, 1);
    }

    /// The task that signs in starts again after a panic, with all it needs, and can still be told to end.
    #[tokio::test]
    async fn a_sign_in_that_panics_starts_again() {
        for signs_out in [false, true] {
            let control = TestControl::start().await;
            if signs_out {
                control.fail_sign_ins();
            }
            let env = Env::new(NodeState::generate());
            let config = ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            };
            let params = Params::new(config, None, env.clone());
            params.kept().sign_in_panics = true;
            let _node = Node::spawn(params.clone());
            if signs_out {
                control.wait_for(|requests| requests.registers >= 2).await;
                let logged_out = env.ask::<ControlRunner, _>(None, Logout, true).await;
                assert_eq!(logged_out.unwrap(), LoggedOut::Yes);
                assert_eq!(control.requests().logouts, 1);
            } else {
                control
                    .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
                    .await;
            }
            assert!(!params.kept().sign_in_panics, "it did not panic");
        }
    }

    /// Signing out while the user could still sign in ends that: the node does not ask control again.
    #[tokio::test]
    async fn signing_out_ends_a_sign_in() {
        let control = TestControl::start().await;
        control.fail_sign_ins();
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env.clone()));
        control.wait_for(|requests| requests.registers >= 2).await;
        let state = async || {
            env.ask::<ControlRunner, _>(None, AuthUrl, true)
                .await
                .unwrap()
        };
        assert!(matches!(
            state().await,
            AuthResponse::InteractiveAuthRequired(_)
        ));

        assert_eq!(control.requests().logouts, 0);
        let logged_out = env.ask::<ControlRunner, _>(None, Logout, true).await;
        assert_eq!(logged_out.unwrap(), LoggedOut::Yes);
        assert_eq!(state().await, AuthResponse::NodeKeyExpired);
        // Control hears of it, so that the sign-in URL it handed out is no good (brianmacy/tailscale-rs#9).
        assert_eq!(control.requests().logouts, 1);
        let registers = control.requests().registers;
        // Without that, it would have asked again after 1 to 1.5 s.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(control.requests().registers, registers);
    }

    /// Signing out before control has answered the first registration ends the sign-in too, and
    /// has control expire the key; if control refuses that, asking again tries again
    /// (brianmacy/tailscale-rs#9).
    #[tokio::test]
    async fn signing_out_before_control_answers_ends_the_sign_in() {
        let control = TestControl::start().await;
        // The registration, and then the first sign-out, are asked to wait.
        control.ask_to_wait(2, 0, "300");
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let _node = Node::spawn(Params::new(config, None, env.clone()));
        control
            .wait_for(|requests| requests.asked_to_wait == 1)
            .await;

        let logout = async || {
            let asked = env.ask::<ControlRunner, _>(None, Logout, true);
            tokio::time::timeout(Duration::from_secs(10), asked)
                .await
                .unwrap()
                .unwrap()
        };
        assert!(matches!(logout().await, LoggedOut::Failed(_)));
        assert_eq!(logout().await, LoggedOut::Yes);
        assert_eq!(control.requests().logouts, 1);
        let state = env.ask::<ControlRunner, _>(None, AuthUrl, true);
        assert_eq!(state.await.unwrap(), AuthResponse::NodeKeyExpired);
        let registers = control.requests().registers;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            control.requests().registers,
            registers,
            "the sign-in is over"
        );
    }

    /// While the node waits as long as control asked, it still answers, sends control nothing and
    /// can be stopped.
    #[tokio::test]
    async fn a_wait_for_control_does_not_hold_up_the_node() {
        let control = TestControl::start().await;
        control.ask_to_wait(0, 1, "300");
        let env = Env::new(NodeState::generate());
        let node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            None,
            env.clone(),
        ));
        control
            .wait_for(|requests| requests.asked_to_wait == 1 && requests.updates == 1)
            .await;

        let answer = env.ask::<ControlRunner, _>(None, AuthUrl, true);
        let answer = tokio::time::timeout(Duration::from_secs(5), answer).await;
        assert_eq!(
            answer.expect("no answer while it waits").unwrap(),
            AuthResponse::Authorized
        );

        // Not even another network is a reason to come back earlier.
        env.network.set(&network("127.0.0.1/8"));
        env.network.set(&network("192.0.2.1/24"));
        env.publish(endpoints(1)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(control.requests().registers, 1);
        // The one that went out with the request that control refused.
        assert_eq!(control.requests().updates, 1);
        assert_eq!(control.requests().streams, 0);

        node.stop_gracefully().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), node.wait_for_shutdown())
            .await
            .expect("the node did not stop while it waits");
    }

    #[tokio::test]
    async fn reconnects_do_not_multiply_the_updates() {
        let (_node, env, control) = start().await;
        for streams in 2..=6 {
            control.end_stream();
            control
                .wait_for(|requests| requests.streams == streams && requests.updates == streams)
                .await;
        }

        let Requests { updates, .. } = control.requests();
        move_home(&env, 2);
        control
            .wait_for(|requests| requests.updates > updates)
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(control.requests().updates, updates + 1);
    }

    /// The control runner both gets messages from the bus and publishes to it. When it has more to
    /// do than fits into the queues, the two must not wait for each other.
    #[tokio::test]
    async fn the_bus_survives_a_slow_control_server() {
        const CHANGES: u16 = 200;

        let (_node, env, control) = start().await;
        let Requests { updates, .. } = control.requests();

        // While the first update waits for its answer, a netmap gets in line, and then more from the
        // bus than the queues hold. It comes from several tasks, as many actors publish to the bus.
        control.answer_updates(false);
        env.publish(endpoints(1)).await.unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 1)
            .await;
        control.send(&serde_json::json!({"KeepAlive": true}));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for port in 2..=CHANGES {
            let env = env.clone();
            tokio::spawn(async move { env.publish(endpoints(port)).await.unwrap() });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        // What waits is merged, so control hears of the last change, but not of each one.
        control.answer_updates(true);
        let last = env.publish(endpoints(CHANGES + 1));
        let last = tokio::time::timeout(Duration::from_secs(10), last).await;
        last.expect("the bus waits").unwrap();
        control.wait_for_endpoint(CHANGES + 1).await;
    }

    /// Neither a sleep, in which the steady clock stands still, nor a wall clock set back lengthens the kept map's
    /// day: the sooner of the two clocks counts.
    #[test]
    fn the_kept_map_ends_by_the_sooner_clock() {
        let steady = Instant::now();
        let now = jiff::Timestamp::now();
        let hour = Duration::from_secs(3600);
        let until = now + jiff::SignedDuration::from_hours(2);
        assert_eq!(
            kept_map_left(until, now, Some(steady + 2 * hour), steady),
            2 * hour
        );
        // After a sleep of an hour: the wall clock has moved on, the steady one hasn't.
        let woken = now + jiff::SignedDuration::from_hours(1);
        assert_eq!(
            kept_map_left(until, woken, Some(steady + 2 * hour), steady),
            hour
        );
        // The wall clock set back an hour: the steady clock still counts down.
        let back = now - jiff::SignedDuration::from_hours(1);
        let later = steady + hour;
        assert_eq!(
            kept_map_left(until, back, Some(steady + 2 * hour), later),
            hour
        );
        // Past either: nothing is left.
        assert_eq!(
            kept_map_left(until, now, Some(steady), steady),
            Duration::ZERO
        );
        assert_eq!(kept_map_left(now, now, None, steady), Duration::ZERO);
    }

    #[test]
    fn what_follows_a_register_request() {
        let url: url::Url = "https://login.example/a/1".parse().unwrap();
        let not_authorized =
            |u: Option<url::Url>| Err::<(), _>(RegistrationError::MachineNotAuthorized(u));
        let http = || Err::<(), _>(RegistrationError::NetworkError);

        assert_eq!(next_step(&Ok(()), true, false), Next::Report);
        assert_eq!(
            next_step(&not_authorized(Some(url.clone())), false, false),
            Next::Followup(url)
        );
        // Signed in without a key, not yet approved; with a key, the key was refused.
        assert_eq!(
            next_step(&not_authorized(None), true, false),
            Next::AwaitApproval
        );
        assert_eq!(next_step(&not_authorized(None), false, true), Next::Report);
        // A failed wait on a sign-in URL starts over; a failed first request is reported.
        // Asked to wait, it waits, keeping a sign-in URL it waits on.
        for waited in [false, true] {
            assert_eq!(
                next_step(
                    &Err::<(), _>(RegistrationError::RateLimited(Duration::from_secs(3))),
                    waited,
                    false
                ),
                Next::Wait(Duration::from_secs(3))
            );
        }
        assert_eq!(next_step(&http(), true, false), Next::Afresh);
        assert_eq!(next_step(&http(), false, false), Next::Report);
        // What control said stands, waiting or not.
        assert_eq!(
            next_step(
                &Err::<(), _>(RegistrationError::NodeKeyExpired),
                true,
                false
            ),
            Next::Report
        );
        assert_eq!(
            next_step(
                &Err::<(), _>(RegistrationError::Rejected("no".into())),
                true,
                false
            ),
            Next::Report
        );
    }

    #[tokio::test]
    async fn control_hears_of_the_peerapi_port() {
        let control = TestControl::start().await;
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let params = Params::new(config, None, env.clone());
        let advertise_routes = params.advertise_routes.clone();
        let _node = Node::spawn(params);
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        let mut updates = control.requests().updates;

        // The DNS proxy is only for those who may use this node as their exit node.
        for (port, exit_node, services) in [
            (
                Some(4321),
                false,
                serde_json::json!([
                    {"Proto": "peerapi4", "Port": 4321},
                    {"Proto": "peerapi6", "Port": 4321},
                ]),
            ),
            (
                Some(4322),
                true,
                serde_json::json!([
                    {"Proto": "peerapi4", "Port": 4322},
                    {"Proto": "peerapi6", "Port": 4322},
                    {"Proto": "peerapi-dns-proxy", "Port": 1},
                ]),
            ),
            (None, true, serde_json::Value::Null),
        ] {
            let routes = if exit_node {
                vec!["0.0.0.0/0".parse().unwrap()]
            } else {
                vec![]
            };
            *lock(&advertise_routes) = routes;
            env.publish(crate::PeerApiPort(port)).await.unwrap();
            updates += 1;
            control
                .wait_for(|requests| requests.updates == updates)
                .await;
            assert_eq!(control.host_info()["Services"], services);
        }

        // The same port again is no news.
        env.publish(crate::PeerApiPort(None)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(control.requests().updates, updates);
    }

    #[tokio::test]
    async fn control_hears_of_changes_of_the_network() {
        let (_node, env, control) = start().await;
        let mut updates = control.requests().updates;

        let region = ts_derp::RegionId(1.try_into().unwrap());
        let mut report = Report::default();
        report.latency_v4.insert(region, Duration::from_millis(10));
        for varies in [false, true] {
            report.mapping_varies_by_dest_ip = Some(varies);
            env.publish(Arc::new(report.clone())).await.unwrap();
            updates += 1;
            control
                .wait_for(|requests| requests.updates == updates)
                .await;
            let net_info = control.net_info();
            assert_eq!(net_info["MappingVariesByDestIP"], varies);
            assert_eq!(net_info["WorkingUDP"], true);
            let rtt = report.latency_v4[&region].as_secs_f64();
            assert_eq!(net_info["DERPLatency"], serde_json::json!({"1-v4": rtt}));
            assert_eq!(net_info["WorkingIPv6"], false);

            // Each report has another latency. That is no news.
            *report.latency_v4.get_mut(&region).unwrap() *= 2;
            env.publish(Arc::new(report.clone())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(control.requests().updates, updates);
        }
    }

    /// Routes this node offers go to control in every map request, as Go's `Hostinfo` does.
    #[tokio::test]
    async fn control_hears_of_the_advertised_routes() {
        let control = TestControl::start().await;
        let routes: Vec<ipnet::IpNet> = ["0.0.0.0/0", "::/0"]
            .map(|route| route.parse().unwrap())
            .into();
        let _node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                advertise_routes: routes,
                ..Default::default()
            },
            None,
            Env::new(NodeState::generate()),
        ));
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        assert_eq!(
            control.host_info()["RoutableIPs"],
            serde_json::json!(["0.0.0.0/0", "::/0"])
        );
    }

    #[tokio::test]
    async fn control_hears_when_the_routes_change() {
        let control = TestControl::start().await;
        let env = Env::new(NodeState::generate());
        let params = Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                advertise_routes: vec!["0.0.0.0/0".parse().unwrap()],
                ..Default::default()
            },
            None,
            env.clone(),
        );
        let routes = params.advertise_routes.clone();
        let _node = Node::spawn(params);
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        let updates = control.requests().updates;

        // Withdrawn: Go leaves the field out.
        lock(&routes).clear();
        env.tell::<ControlRunner, _>(None, NodeChanged)
            .await
            .unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 1)
            .await;
        assert!(control.host_info()["RoutableIPs"].is_null());

        // Offered again.
        *lock(&routes) = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        env.tell::<ControlRunner, _>(None, NodeChanged)
            .await
            .unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 2)
            .await;
        assert_eq!(
            control.host_info()["RoutableIPs"],
            serde_json::json!(["0.0.0.0/0", "::/0"])
        );
    }

    /// What a node without an application's version reports as its own.
    fn library_version() -> String {
        format!("tailscale-rs-{}", ts_control::PKG_VERSION)
    }

    /// Both requests describe the node in the same way: as the system and the application do.
    #[tokio::test]
    async fn control_hears_what_the_node_is() {
        let control = TestControl::start().await;
        let env = Env::new(NodeState::generate());
        let params = Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                client_name: Some("Example".to_owned()),
                app_info: AppInfo {
                    version: Some("1.2.3".to_owned()),
                    package: Some("homebrew".to_owned()),
                    allows_update: true,
                    state_encrypted: Some(false),
                },
                ..Default::default()
            },
            None,
            env.clone(),
        );
        let app_info = params.app_info.clone();
        let _node = Node::spawn(params);
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;

        let facts = HostFacts::read("/".as_ref());
        assert!(!facts.os.is_empty());
        let or_null = |fact: &str| match fact {
            "" => serde_json::Value::Null,
            fact => fact.into(),
        };
        for told in [control.registered_host_info(), control.host_info()] {
            for (name, fact) in [
                ("OS", &facts.os),
                ("OSVersion", &facts.os_version),
                ("Distro", &facts.distro),
                ("DistroVersion", &facts.distro_version),
                ("DistroCodeName", &facts.distro_code_name),
                ("Machine", &facts.machine),
                ("DeviceModel", &facts.device_model),
            ] {
                assert_eq!(told[name], or_null(fact), "{name}");
            }
            assert_eq!(told["App"], "tailscale-rs (Example 1.2.3)");
            assert_eq!(told["IPNVersion"], "example-1.2.3");
            assert_eq!(told["Package"], "homebrew");
            assert_eq!(told["AllowsUpdate"], true);
            assert_eq!(told["StateEncrypted"], false);
        }

        // Taken back.
        let updates = control.requests().updates;
        change(&env, &app_info, AppInfo::default()).await.unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 1)
            .await;
        let told = control.host_info();
        assert_eq!(told["App"], "tailscale-rs (Example)");
        assert_eq!(told["IPNVersion"], library_version());
        for name in ["Package", "AllowsUpdate", "StateEncrypted"] {
            assert!(told[name].is_null(), "{name}");
        }
    }

    /// An application that says nothing of itself has nothing said for it, only what the system says.
    #[tokio::test]
    async fn an_application_that_says_nothing_adds_nothing() {
        let (_node, _env, control) = start().await;
        let hostname = ts_control::Config::default().hostname;
        for told in [control.registered_host_info(), control.host_info()] {
            let mut told = told.as_object().unwrap().clone();
            for fact in [
                "OS",
                "OSVersion",
                "Distro",
                "DistroVersion",
                "DistroCodeName",
                "Machine",
                "DeviceModel",
            ] {
                told.remove(fact);
            }
            told.remove("NetInfo");
            assert_eq!(
                serde_json::Value::Object(told),
                serde_json::json!({
                    "App": "tailscale-rs",
                    "Hostname": hostname,
                    "IPNVersion": library_version(),
                })
            );
        }
    }

    /// Control hears of a change once, and of none if it is the same again. It outlives the connection.
    #[tokio::test]
    async fn control_hears_once_what_an_application_changes() {
        let control = TestControl::start().await;
        let env = Env::new(NodeState::generate());
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let params = Params::new(config, None, env.clone());
        let app_info = params.app_info.clone();
        let _node = Node::spawn(params);
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        let before = control.requests();

        let mut info = AppInfo {
            allows_update: true,
            state_encrypted: Some(true),
            ..Default::default()
        };
        for _ in 0..3 {
            change(&env, &app_info, info.clone()).await.unwrap();
        }
        control
            .wait_for(|requests| requests.updates > before.updates)
            .await;
        assert_eq!(control.host_info()["AllowsUpdate"], true);
        // The next change is the next update, so there was none in between.
        info.allows_update = false;
        change(&env, &app_info, info).await.unwrap();
        control
            .wait_for(|requests| requests.updates > before.updates + 1)
            .await;
        assert!(control.host_info()["AllowsUpdate"].is_null());
        assert_eq!(control.requests().updates, before.updates + 2);

        control.end_stream();
        control
            .wait_for(|requests| requests.streams == before.streams + 1)
            .await;
        assert_eq!(control.requests().registers, before.registers + 1);
        for told in [control.registered_host_info(), control.host_info()] {
            assert_eq!(told["StateEncrypted"], true);
            assert!(told["AllowsUpdate"].is_null());
        }
    }

    /// As Go's client answers where it can't update itself.
    #[tokio::test]
    async fn an_update_that_control_asks_for_is_not_supported() {
        let (_node, _env, control) = start().await;
        for (request, status, body) in [
            (
                "POST /update?force=true HTTP/1.1\r\nHost: \r\nContent-Length: 0\r\n\r\n",
                "200 OK",
                r#"{"Err":"not supported","Enabled":false,"Supported":false,"Started":false}"#,
            ),
            (
                "GET /update HTTP/1.1\r\nHost: \r\n\r\n",
                "200 OK",
                r#"{"Enabled":false,"Supported":false,"Started":false}"#,
            ),
            (
                "PUT /update HTTP/1.1\r\nHost: \r\n\r\n",
                "405 Method Not Allowed",
                "bad method",
            ),
            (
                "POST /echo HTTP/1.1\r\nHost: \r\nContent-Length: 5\r\n\r\nhello",
                "200 OK",
                "hello",
            ),
            (
                "GET /none HTTP/1.1\r\nHost: \r\n\r\n",
                "400 Bad Request",
                "unknown c2n path",
            ),
        ] {
            let answer = control.ask_node(request).await;
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                "{answer}"
            );
            assert!(answer.ends_with(&format!("\r\n\r\n{body}")), "{answer}");
        }
    }

    /// The application says something new of itself while its node runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_application_can_change_what_it_says_of_itself() {
        let relay = Relay::default();
        let port = free_port().await;
        let node = TestNode::start(1, NodeState::generate(), port, &relay).await;
        let control = &node.control;
        assert!(control.host_info()["AllowsUpdate"].is_null());

        for allows_update in [true, false] {
            let info = AppInfo {
                allows_update,
                state_encrypted: Some(true),
                ..Default::default()
            };
            node.runtime.ask(crate::SetAppInfo(info)).await.unwrap();
            let told = |_: &Requests| {
                let told = control.host_info();
                told["StateEncrypted"] == true && (told["AllowsUpdate"] == true) == allows_update
            };
            control.wait_for(told).await;
        }
    }

    /// A distribution's upgrade puts new files in the place of the old ones, while the node runs.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn control_hears_of_an_upgrade_of_the_system() {
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        let write = |file: &str, text: &str| {
            let new = etc.join("new");
            std::fs::write(&new, text).unwrap();
            std::fs::rename(new, etc.join(file)).unwrap();
        };
        write("os-release", "ID=debian\nVERSION_ID=\"12\"\n");
        write("debian_version", "12.5\n");

        let control = TestControl::start().await;
        let config = ts_control::Config {
            server_url: control.url.clone(),
            ..Default::default()
        };
        let mut params = Params::new(config, None, Env::new(NodeState::generate()));
        params.host_root = root.path().into();
        let _node = Node::spawn(params);
        control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;
        assert_eq!(control.host_info()["DistroVersion"], "12.5");
        let updates = control.requests().updates;

        // Nothing new in these.
        write("hosts", "");
        write("os-release", "ID=debian\nVERSION_ID=\"12\"\n");
        write("debian_version", "12.6\n");
        control
            .wait_for(|requests| requests.updates > updates)
            .await;
        assert_eq!(control.requests().updates, updates + 1);
        assert_eq!(control.host_info()["DistroVersion"], "12.6");
    }

    #[tokio::test]
    async fn control_hears_of_the_port_mapping() {
        let (_node, env, control) = start().await;
        let updates = control.requests().updates;
        assert!(control.net_info()["HavePortMap"].is_null());

        let mut mapped = PortMapped {
            external: Some("1.2.3.4:5".parse().unwrap()),
            ..Default::default()
        };
        mapped.protocols.upnp = true;
        env.publish(mapped).await.unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 1)
            .await;
        env.publish(mapped).await.unwrap();

        // Neither of the two forgets what the other one says.
        let mut report = Report::default();
        report.mapping_varies_by_dest_ip = Some(true);
        env.publish(Arc::new(report)).await.unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 2)
            .await;
        let net_info = control.net_info();
        for (name, expected) in [
            ("HavePortMap", true),
            ("UPnP", true),
            ("PMP", false),
            ("PCP", false),
            ("MappingVariesByDestIP", true),
        ] {
            assert_eq!(net_info[name], expected, "{name}");
        }
        env.publish(PortMapped::default()).await.unwrap();
        control
            .wait_for(|requests| requests.updates == updates + 3)
            .await;
        let net_info = control.net_info();
        assert_eq!(net_info["HavePortMap"], false);
        assert_eq!(net_info["MappingVariesByDestIP"], true);
    }

    #[tokio::test]
    async fn map_requests_have_the_tags() {
        let runner = ControlRunner {
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params: Params::new(
                ts_control::Config {
                    tags: ["tag:web", "tag:db"].map(String::from).into(),
                    ..Default::default()
                },
                None,
                Env::new(ts_keys::NodeState::generate()),
            ),
            endpoints: vec![],
            updates: None,
            net_info: Default::default(),
            derp_latency: vec![],
            waiting: None,
            lost: None,
            peerapi_port: None,
            updates_since: None,
            signing_in: mpsc::channel(1).0,
            _sign_in: None,
            signed_out: false,
            tailnet_lock_sync: None,
            kept_map_write: None,
            kept_map_expiry: None,
            kept_map_jobs: watch::channel(None).0,
            _kept_map_writer: None,
        };

        for stream in [false, true] {
            let tags = runner
                .with_map_request(stream, async |request| {
                    let host_info = request.host_info.unwrap();
                    host_info.request_tags.map(|tags| tags.join(" "))
                })
                .await;
            assert_eq!(tags.as_deref(), Some("tag:db tag:web"));
        }
    }

    /// A node moving to a new node key on a locked tailnet keeps its signature: control hands back
    /// the old key's signature, and the node registers again with a rotation signature, made with
    /// its own Tailnet Lock key, that authorizes the new key under the same trusted key.
    #[tokio::test]
    async fn a_new_node_key_keeps_its_tailnet_lock_signature() {
        use ts_keys::ExportableKey;

        let old = NodeState::generate();
        let (first, trusted) = signature_of(&old);

        let control = TestControl::start().await;
        control.hold_node_key_signature(&first.encode());
        let mut new = old.clone();
        new.node_keys = ts_keys::NodeKeyPair::random();
        let new_key = new.node_keys.public.export();
        let _node = Node::spawn(Params::new(
            ts_control::Config {
                server_url: control.url.clone(),
                old_node_key: Some(old.node_keys.public),
                ..Default::default()
            },
            None,
            Env::new(new),
        ));
        let requests = control
            .wait_for(|requests| requests.streams == 1 && requests.updates == 1)
            .await;

        assert_eq!(requests.registers, 2);
        let held = control.node_key_signature().unwrap();
        let details = ts_tka::node_key_authorized(&trusted, new_key.as_bytes(), &held)
            .unwrap()
            .unwrap();
        assert_eq!(
            details.prev_node_keys,
            [ts_tka::node_key_bytes(
                old.node_keys.public.export().as_bytes()
            )]
        );
        assert_eq!(details.initial, first);
    }

    /// A Tailnet Lock signature of `node`'s node key, made directly by a trusted key, and the state that trusts it.
    fn signature_of(node: &NodeState) -> (ts_tka::NodeKeySignature, ts_tka::State) {
        use ts_keys::ExportableKey;

        let authority = ts_keys::NetworkLockKeyPair::random();
        let mut signature = ts_tka::NodeKeySignature {
            kind: ts_tka::SigKind::DIRECT,
            key_id: authority.public.to_bytes().to_vec(),
            pubkey: ts_tka::node_key_bytes(node.node_keys.public.export().as_bytes()),
            wrapping_pubkey: node.network_lock_keys.public.to_bytes().to_vec(),
            ..Default::default()
        };
        signature.signature = authority.sign(&signature.sig_hash()).to_vec();
        let trusted = ts_tka::State {
            keys: Some(vec![ts_tka::Key {
                kind: ts_tka::KEY_25519,
                votes: 1,
                public: Some(authority.public.to_bytes().to_vec()),
                meta: None,
            }]),
            ..Default::default()
        };
        (signature, trusted)
    }

    /// Control may send this node without addresses and say why in `Health`, as it does when the node's OS changed
    /// since its last connection (brianmacy/tailscale-rs#59). The node takes it, stays connected and passes the reason
    /// on; it has no addresses until control sends them. A peer without addresses doesn't end the stream either.
    #[tokio::test]
    async fn a_node_without_addresses_stays_connected_and_hears_why() {
        const WHY: &str = "node OS changed since last connection";
        let (_node, env, control) = start().await;
        let mut messages = env
            .ask::<ControlRunner, _>(None, ControlMessages, true)
            .await
            .unwrap();
        let node_json = |id: u8, key: String, addresses: serde_json::Value| {
            serde_json::json!({
                "ID": id,
                "StableID": format!("n{id}"),
                "Name": format!("node{id}.example.ts.net."),
                "User": 1,
                "Key": key,
                "Addresses": addresses,
            })
        };
        let us = serde_json::to_value(env.keys.node_keys.public).unwrap();
        let us = us.as_str().unwrap().to_owned();
        let peer = |id: u8| format!("nodekey:{}", format!("{id:02x}").repeat(32));
        control.send(&serde_json::json!({
            "Node": node_json(1, us.clone(), serde_json::Value::Null),
            "Peers": [
                node_json(2, peer(2), serde_json::Value::Null),
                node_json(3, peer(3), serde_json::json!(["100.64.0.3/32"])),
                node_json(4, peer(4), serde_json::json!(["100.64.0.4/32", "fd7a:115c:a1e0::4/128"])),
            ],
            "Health": [WHY],
        }));

        let heard = tokio::time::timeout(
            Duration::from_secs(10),
            messages.wait_for(|messages| !messages.is_empty()),
        );
        let heard = heard.await.expect("control's reason").unwrap().clone();
        let texts = heard.values().map(|m| m.text.as_str()).collect::<Vec<_>>();
        assert!(texts.iter().any(|text| text.contains(WHY)), "{texts:?}");

        // Connected, with no address yet.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(control.requests().streams, 1);
        let ipv4 = env.ask::<ControlRunner, _>(None, Ipv4, true);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), ipv4)
                .await
                .is_err(),
            "no address yet"
        );

        // Once control sends them, the node has them, and the reason is gone.
        let addresses = serde_json::json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
        control.send(&serde_json::json!({"Node": node_json(1, us, addresses), "Health": []}));
        let ipv4 = env.ask::<ControlRunner, _>(None, Ipv4, true);
        let ipv4 = tokio::time::timeout(Duration::from_secs(10), ipv4).await;
        assert_eq!(ipv4.unwrap().unwrap(), Some(Ipv4Addr::new(100, 64, 0, 1)));
        let cleared = tokio::time::timeout(
            Duration::from_secs(10),
            messages.wait_for(|messages| messages.is_empty()),
        );
        cleared.await.expect("the reason cleared").unwrap();
        assert_eq!(control.requests().streams, 1);
    }

    /// As in Go, control's messages belong to a map session: after a reconnect, those that control doesn't send
    /// again are gone.
    #[tokio::test]
    async fn control_messages_end_with_the_session() {
        let (_node, env, control) = start().await;
        let mut messages = env
            .ask::<ControlRunner, _>(None, ControlMessages, true)
            .await
            .unwrap();
        control.send(&serde_json::json!({"Health": ["something is wrong"]}));
        let heard = messages.wait_for(|messages| !messages.is_empty());
        tokio::time::timeout(Duration::from_secs(10), heard)
            .await
            .expect("control's message")
            .unwrap();

        control.end_stream();
        control.wait_for(|requests| requests.streams == 2).await;
        control.send(&serde_json::json!({}));
        let cleared = messages.wait_for(|messages| messages.is_empty());
        tokio::time::timeout(Duration::from_secs(10), cleared)
            .await
            .expect("the message gone with the session")
            .unwrap();
    }
}
