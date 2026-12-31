//! Direct UDP transport actor.
//!
//! This is an involved wrapper around a [`UdpSocket`] to make it function as an underlay transport.
//! Technically, it's actually two sockets, an IPv4 and an IPv6 (if available). Both are bound
//! to the unspecified address for their network type (`0.0.0.0` or `::`), and the socket to use to
//! send a packet is determined by its address type.
//!
//! The primary function of this actor is just to bridge UDP tx/rx to its dataplane queues. But
//! also, because it's the actor that holds the UDP socket(s) (and hence knows the ports each is
//! bound on), it's additionally responsible for reporting this node's UDP endpoints on the bus (the
//! control actor reports these to control, and the path discovery actor uses this to set its
//! `CallMeMaybe` endpoints). It just aggregates the netmon and stun discovered addresses to
//! (combining the netmon addresses with the local port) to make this report.
//!
//! If a send fails because the system has closed the socket, the actor opens it again, see
//! [`DirectActor::rebind`]. If it only blocks the way to one address, that gets a socket of its own, see
//! [`DirectActor::repair`]. macOS does not always report that it blocks an address, so one that leaves
//! our disco messages unanswered gets such a socket on trial, see [`DirectActor::try_silent`].
//!
//! No disco concerns are directly handled by this actor; these are done in [`disco`][crate::disco]
//! (incoming `CallMeMaybe` and `Ping`s from peers) and [`path_discoverer`][crate::path_discoverer]
//! (PD for outgoing traffic). Other parts of the system can trigger underlay packets to be sent
//! by this actor directly via [`dataplane::SendUnderlay`][crate::dataplane::SendUnderlay] (only to
//! be used when absolutely necessary, i.e. disco).

use std::{
    collections::{HashMap, HashSet},
    io,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use bytes::BytesMut;
use futures_util::StreamExt;
use itertools::{Either, Itertools};
use kameo::{
    actor::{ActorRef, WeakActorRef},
    error::ActorStopReason,
    mailbox::{MailboxReceiver, Signal},
    message::{Context, Message},
};
use kameo_actors::scheduler::SetInterval;
use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;
use ts_bart::RoutingTable;
use ts_control::{Endpoint, EndpointType};
use ts_dataplane::{
    GeneveHeader,
    async_tokio::{Arrivals, ToUnderlay},
};
use ts_disco_protocol::MessageType;
use ts_keys::DiscoPublicKey;
use ts_netcheck::Report;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    dataplane::{self, DataplaneActor},
    disco::SendDisco,
    disco_lines::ToDirect,
    endpoint_tracker::EndpointTracker,
    env::Env,
    error::Sent as _,
    netmon::{self, Network, is_tailscale},
    outbox::{BusMessage, Waiting},
    port_mapper::PortMapped,
    udp,
};

/// The minimum time between rebinds, and between repairs for the same address. As in Go
/// (`errRebindInterval`).
const REBIND_INTERVAL: Duration = Duration::from_secs(5);

/// How many addresses can have a socket of their own.
const MAX_REPAIRS: usize = 8;

/// The longest that sending a batch of packets may get nowhere, if the system lets us write to the socket that
/// slowly or never. One that goes on, however slowly, as over a slow link, is sent whole.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// How often a batch that takes long to send is looked at: whether it gets on, which the dataplane is told, so
/// that it doesn't take the path to be stuck. Well within its 50 ms.
const LOOK_AT_SENDING: Duration = Duration::from_millis(10);

/// When the socket of an address is closed if we send nothing there.
const REPAIR_TIMEOUT: Duration = Duration::from_secs(60);

/// How many packets are read at once. As in wireguard-go (`IdealBatchSize`).
const MAX_BATCH: usize = 128;

/// No more packets are added to a batch of this many bytes. With 128 KiB, the batches that GRO fills on
/// Linux were cut short often enough to cost 4 % of a UDP flood.
const MAX_BATCH_BYTES: usize = 256 << 10;

/// How often we look for such sockets.
const REPAIR_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// An address that we send this many bytes within [`BUSY_WINDOW`], or that sends us as many, gets a socket of its
/// own on macOS: the system sends from a connected socket with less work, and takes a whole batch from `sendmsg_x`
/// at once (#41). What it sends us then fills that socket's buffer, not the shared one, which everyone else's
/// packets come to.
const BUSY_BYTES: usize = 1 << 20;

/// See [`BUSY_BYTES`].
const BUSY_WINDOW: Duration = Duration::from_secs(1);

/// How many busy addresses can have a socket of their own. The rest share the shared one.
const MAX_BUSY: usize = 16;

/// How long an address counts as a peer's after a peer last answered our ping from there or pinged us from there (see
/// [`Answered`] and [`Pinged`]). While a path is used, pings go over it every few seconds.
const PROVEN_FOR: Duration = Duration::from_secs(60);

/// The most addresses that count as a peer's at a time.
const MAX_PROVEN: usize = 256;

/// The most addresses that count as one peer's: one that pings us from more takes the place of its own oldest, not of
/// another peer's.
const MAX_PROVEN_PER_PEER: usize = 8;

/// How many addresses the bytes are counted of within [`BUSY_WINDOW`], in each task: the others aren't counted until
/// the next. What comes to the shared socket is counted before anyone knows who sent it, from any address.
const MAX_COUNTED: usize = 256;

/// How long an address must have left our disco messages unanswered before it gets a socket of its own
/// on trial. A pong takes far less; the next ping to the address, 5 s after the first, is usually the one
/// that opens it.
const SILENT_TIME: Duration = Duration::from_secs(2);

/// How long a socket on trial waits for anything from its address: three more pings.
const TRIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// The pause before an address that stayed silent gets a second trial. It doubles with each further one,
/// up to [`MAX_TRIAL_BACKOFF`], so that an address that can't be reached costs next to nothing.
const TRIAL_BACKOFF: Duration = Duration::from_secs(60);

/// The longest pause between two trials of the same address.
const MAX_TRIAL_BACKOFF: Duration = Duration::from_secs(600);

/// The pause after an error in receiving.
const RECEIVE_AGAIN: Duration = Duration::from_secs(1);

/// The most sockets on trial at a time. They count towards [`MAX_REPAIRS`], too.
const MAX_TRIALS: usize = 4;

/// The most addresses whose silence is kept track of: peers name their own addresses.
const MAX_SILENT: usize = 64;

pub struct DirectActor {
    /// The port to use if it is free, or 0 for any.
    port: u16,

    sock4: Socket,
    sock6: Option<Socket>,
    /// When we last replaced the IPv6 and the IPv4 socket.
    rebound: [Option<Instant>; 2],
    /// Addresses that the system has blocked for the sockets above.
    repairs: HashMap<SocketAddr, Repair>,
    /// Busy addresses with a socket of their own, or none if that could not be opened or failed: then none until
    /// the next look at idle ones. At most [`MAX_BUSY`].
    busy: HashMap<SocketAddr, Option<Socket>>,
    /// Busy addresses whose socket of their own never sent to them, as they only send to us and are no peer's that we
    /// know of: strangers'. Behind a Mac that blocks all incoming connections, nothing comes in on such a socket, so a
    /// stranger's flood doesn't reach the shared one; elsewhere it fills its own buffer. Nobody sends from one: once
    /// we send to its address, or it proves to be a peer's, it gets a new socket that sends first, as one that got
    /// anything before it sent stays blocked (#67). Each makes room for those.
    quiet: HashSet<SocketAddr>,
    /// Addresses that are busy only with what they send us, and found no room for a socket of their own: they get one
    /// once we send to them. At most [`MAX_BUSY`], until the next look at idle sockets.
    waiting: HashSet<SocketAddr>,
    /// When a peer last answered our ping from each address, or pinged us from it, and which one: see
    /// [`PROVEN_FOR`]. At most [`MAX_PROVEN`], and [`MAX_PROVEN_PER_PEER`] of each peer.
    proven: HashMap<SocketAddr, (Instant, DiscoPublicKey)>,
    /// Addresses that have not answered our disco messages; at most [`MAX_SILENT`].
    silent: HashMap<SocketAddr, Silent>,
    /// Tells whether the system has closed a socket. A field because tests can't make it do so.
    is_defunct: fn(&UdpSocket) -> bool,
    /// How long each send through the actor takes in a test: a path at a crawl.
    #[cfg(test)]
    crawl: Duration,
    /// How many looks at idle sockets there were, for tests that the first one, as the actor starts, mustn't meet.
    #[cfg(test)]
    looks: usize,
    network: Network,

    /// What the tasks that receive need, the copy of our state included.
    receiving: Receiving,
    /// The task that sends what the dataplane has for us.
    sender: JoinHandle<()>,

    /// Our addresses as others see them, and those before that may still be good.
    outside: Vec<Endpoint>,
    tracker: EndpointTracker,
    /// The outside address that the router has given us.
    mapped: Option<Endpoint>,
    /// What we have told the others last.
    published: Option<Arc<[Endpoint]>>,
    addrs_v4: Vec<Endpoint>,
    addrs_v6: Vec<Endpoint>,

    reachable: ts_bart::Table<()>,

    env: Env,
}

/// An address from which a peer answered a ping of ours, as a pong that its disco key sealed shows: it is not
/// blocked. Anything else that comes from an address, which anyone can send from, says nothing of the kind.
///
/// The actor must hear of each: one lost leaves an address that answered on trial, on a socket of its own. So none is
/// dropped. These come only from pongs to our own pings. With the disco key of the peer that answered.
#[derive(Clone, Copy, Debug)]
pub struct Answered(pub SocketAddr, pub DiscoPublicKey);

/// The system refuses to send to this endpoint, whose address may be a peer's or a relay server's: nothing goes out
/// there for now, however fresh the last pong from it is. Each peer that is reached through it leaves the path (#68).
#[derive(Clone, Debug)]
pub struct SendFailed(pub DynEndpoint);

impl BusMessage for SendFailed {
    const WAITING: Waiting = Waiting::Merge;

    fn can_merge(&self, newer: &Self) -> bool {
        self.0 == newer.0
    }
}

/// The port of the IPv4 socket.
#[derive(Clone, Copy, Debug)]
pub struct LocalPort(pub u16);

impl BusMessage for LocalPort {
    const WAITING: Waiting = Waiting::Merge;
}

#[derive(Clone, Debug)]
pub struct NewEndpoints(pub Arc<[Endpoint]>);

impl BusMessage for NewEndpoints {
    const WAITING: Waiting = Waiting::Merge;
}

/// The task that passes a socket's packets on to the dataplane.
type Receiver = JoinHandle<()>;

/// What the tasks that send and receive need to know of the actor's state: a copy that the actor replaces
/// whenever it changes, so that they never wait for the actor.
#[derive(Default)]
struct Paths {
    v4: Option<Path>,
    v6: Option<Path>,
    /// The open sockets of addresses with one of their own, busy or repaired: the sending task sends from them.
    own: HashMap<SocketAddr, Path>,
    /// Addresses that need a socket of their own: unless it is open, the actor sends to them.
    repaired: HashSet<SocketAddr>,
    /// Addresses that send us much and get a socket of their own, or a new one, once we send to them: see
    /// [`DirectActor::waiting`] and [`DirectActor::quiet`].
    waiting: HashSet<SocketAddr>,
}

impl Paths {
    fn shared(&self, ipv4: bool) -> Option<&Path> {
        if ipv4 {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }
}

/// A socket, as the tasks that send and receive have it.
#[derive(Clone)]
struct Path {
    sock: Arc<UdpSocket>,
    batch: Arc<udp::Batch>,
    /// Cancelled when the actor replaces or closes the socket: whoever sends from it then lets go of it at once, so
    /// that its port is free for the new one.
    replaced: CancellationToken,
    /// Set by whoever sends from it, cleared by the actor's look at idle sockets.
    used: Arc<AtomicBool>,
}

type SharedPaths = Arc<std::sync::RwLock<Arc<Paths>>>;

fn current(paths: &SharedPaths) -> Arc<Paths> {
    // Nobody panics while holding it: it is only read and replaced.
    paths.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Says that the dataplane is gone: an error while the node runs, as it has broken; only at debug level once the
/// node stops, when it goes with all the others (#71).
fn dataplane_gone(env: &Env) {
    if env.stopping() {
        tracing::debug!("the dataplane is gone: the node stops");
    } else {
        tracing::error!("the dataplane is gone, starting again");
    }
}

/// What a receiving task needs.
#[derive(Clone)]
struct Receiving {
    transport_id: UnderlayTransportId,
    tx: Arrivals,
    paths: SharedPaths,
    actor: WeakActorRef<DirectActor>,
    /// To tell a dataplane that stopped with the node from one that broke.
    env: Env,
    /// In a test, the one address from which datagrams are taken, as behind a firewall: see [`OnlyFrom`].
    #[cfg(test)]
    only_from: Arc<std::sync::RwLock<Option<SocketAddr>>>,
}

/// Makes the node take datagrams from this address only, as a firewall would that lets nothing else in. No
/// direct path to a peer works then, only one through a peer relay at this address.
#[cfg(test)]
pub(crate) struct OnlyFrom(pub SocketAddr);

#[cfg(test)]
impl Message<OnlyFrom> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: OnlyFrom, _: &mut Context<Self, Self::Reply>) {
        let mut only_from = self
            .receiving
            .only_from
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *only_from = Some(msg.0);
    }
}

struct Socket {
    sock: Arc<UdpSocket>,
    batch: Arc<udp::Batch>,
    receiver: Receiver,
    /// Cancelled when it is replaced or stopped.
    replaced: CancellationToken,
    /// See [`Path::used`].
    used: Arc<AtomicBool>,
    /// Set by its receiving task when something came, cleared by the actor's look at idle sockets: a peer that
    /// only sends to us uses its socket too.
    received: Arc<AtomicBool>,
}

/// A socket with what it needs to receive several datagrams at once.
fn batched(sock: UdpSocket) -> (Arc<UdpSocket>, Arc<udp::Batch>) {
    let batch = Arc::new(udp::Batch::new(&sock));
    (Arc::new(sock), batch)
}

impl Socket {
    /// Binds to the first of the ports that is free, otherwise to one that the system chooses.
    async fn bind(ip: IpAddr, ports: &[u16], receiving: &Receiving) -> io::Result<Self> {
        let (sock, batch) = batched(Self::open(ip, ports).await?);
        tracing::debug!(local_addr = ?sock.local_addr(), "direct udp socket bound");
        let received = Arc::<AtomicBool>::default();
        let receiver = Self::receive(&sock, batch.clone(), receiving, true, received.clone());
        Ok(Self {
            sock,
            batch,
            receiver,
            replaced: CancellationToken::new(),
            used: Default::default(),
            received,
        })
    }

    async fn open(ip: IpAddr, ports: &[u16]) -> io::Result<UdpSocket> {
        for &port in ports.iter().filter(|&&port| port != 0) {
            match udp::bind_again(ip, port).await {
                Ok(sock) => return Ok(sock),
                Err(error) => tracing::warn!(%ip, port, %error, "can't use this udp port"),
            }
        }
        udp::bind(ip, 0)
    }

    /// Opens a socket for a single address on the port of this one, which sends to it first if `send_first`: see
    /// [`udp::connect_from`].
    fn connect(
        &self,
        addr: SocketAddr,
        receiving: &Receiving,
        send_first: bool,
    ) -> io::Result<Self> {
        let (sock, batch) = batched(udp::connect_from(&self.sock, addr, send_first)?);
        // If it fails, we go back to the shared socket. That has to outlive errors, this one doesn't.
        let received = Arc::<AtomicBool>::default();
        let receiver = Self::receive(&sock, batch.clone(), receiving, false, received.clone());
        Ok(Self {
            sock,
            batch,
            receiver,
            replaced: CancellationToken::new(),
            used: Default::default(),
            received,
        })
    }

    fn receive(
        sock: &Arc<UdpSocket>,
        batch: Arc<udp::Batch>,
        receiving: &Receiving,
        shared: bool,
        received: Arc<AtomicBool>,
    ) -> Receiver {
        tokio::spawn(receive(
            sock.clone(),
            batch,
            receiving.clone(),
            shared,
            received,
        ))
    }

    /// Stops receiving, and sending from it. The system closes the socket once nobody has it any more.
    async fn stop(&mut self) {
        self.replaced.cancel();
        self.receiver.abort();
        if let Err(error) = (&mut self.receiver).await
            && !error.is_cancelled()
        {
            tracing::error!(%error, "receiving from the old udp socket");
        }
    }

    /// Opens the socket again, if possible on the preferred port or the one it has.
    async fn reopen(
        &mut self,
        ip: IpAddr,
        preferred: u16,
        receiving: &Receiving,
    ) -> io::Result<()> {
        let current = self.sock.local_addr().map_or(0, |addr| addr.port());
        let mut ports = vec![preferred, current];
        ports.dedup();

        // The old one has to be closed first. In case that no new one can be had, there is one to keep.
        let spare = udp::bind(ip, 0)?;
        self.stop().await;
        self.replaced.cancel();
        self.replaced = CancellationToken::new();
        self.sock = Arc::new(spare);

        match Self::open(ip, &ports).await {
            Ok(sock) => self.sock = Arc::new(sock),
            Err(error) => tracing::error!(%ip, %error, "opening a udp socket"),
        }
        self.batch = Arc::new(udp::Batch::new(&self.sock));
        self.receiver = Self::receive(
            &self.sock,
            self.batch.clone(),
            receiving,
            true,
            self.received.clone(),
        );
        Ok(())
    }
}

/// A socket for one address that the system blocks for the shared one.
struct Repair {
    /// None if it could not be opened.
    socket: Option<Socket>,
    /// Whether it was opened only because the address did not answer, and nothing has come from there
    /// since.
    trial: bool,
    opened: Instant,
    /// When we last sent something to the address.
    used: Instant,
}

impl Repair {
    /// The socket, if it still receives.
    fn socket(&self) -> Option<&UdpSocket> {
        self.open().map(|socket| &*socket.sock)
    }

    fn open(&self) -> Option<&Socket> {
        let socket = self.socket.as_ref()?;
        (!socket.receiver.is_finished()).then_some(socket)
    }
}

/// An address that leaves our disco messages unanswered.
struct Silent {
    /// When the first of them went out.
    since: Instant,
    /// When the last one did.
    last: Instant,
    /// How many sockets of its own it has had on trial.
    trials: u32,
    /// It gets no other one before this.
    next_trial: Instant,
}

/// Packets by the address they came from.
type ByPeerAddr = HashMap<SocketAddr, Vec<PacketMut>>;

impl DirectActor {
    /// Gives the tasks that send and receive a new copy of what they need to know.
    fn publish_paths(&self) {
        self.publish_paths_without(None);
    }

    /// The same, but without the IPv4 or the IPv6 socket, which then nobody else has: closing it frees its
    /// port.
    fn publish_paths_without(&self, ipv4: Option<bool>) {
        let shared = |socket: &Socket| Path {
            sock: socket.sock.clone(),
            batch: socket.batch.clone(),
            replaced: socket.replaced.clone(),
            used: socket.used.clone(),
        };
        let repaired = self
            .repairs
            .iter()
            .filter_map(|(&addr, repair)| Some((addr, repair.open()?)));
        // Nobody sends from a stranger's socket.
        let busy = self
            .busy
            .iter()
            .filter(|(addr, _)| !self.quiet.contains(addr))
            .filter_map(|(&addr, socket)| Some((addr, socket.as_ref()?)));
        let own = repaired
            .chain(busy)
            .filter(|(addr, _)| ipv4 != Some(addr.is_ipv4()))
            .map(|(addr, socket)| (addr, shared(socket)))
            .collect();
        let paths = Paths {
            v4: (ipv4 != Some(true)).then(|| shared(&self.sock4)),
            v6: self
                .sock6
                .as_ref()
                .map(shared)
                .filter(|_| ipv4 != Some(false)),
            own,
            repaired: self.repairs.keys().copied().collect(),
            waiting: self.waiting.union(&self.quiet).copied().collect(),
        };
        *self
            .receiving
            .paths
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(paths);
    }

    /// Tells the others our addresses, if they are other ones than before.
    async fn publish_endpoints(&mut self) -> Result<(), crate::Error> {
        let outside = self.mapped.iter().chain(&self.outside);
        let local = self.addrs_v4.iter().chain(&self.addrs_v6);
        let endpoints: Arc<[_]> = outside
            .chain(local)
            .copied()
            .unique_by(|ep| ep.endpoint)
            .collect();

        let same = self.published.as_ref().is_some_and(|old| {
            old.len() == endpoints.len() && endpoints.iter().all(|ep| old.contains(ep))
        });
        if same {
            return Ok(());
        }
        self.published = Some(endpoints.clone());
        self.env.publish(NewEndpoints(endpoints)).await
    }

    fn socket(&self, ipv4: bool) -> Option<&Socket> {
        if ipv4 {
            Some(&self.sock4)
        } else {
            self.sock6.as_ref()
        }
    }

    fn sock(&self, ipv4: bool) -> Option<&UdpSocket> {
        self.socket(ipv4).map(|socket| socket.sock.as_ref())
    }

    /// Sends a packet, if necessary from a new socket.
    async fn send(&mut self, buf: &[u8], addr: SocketAddr) -> io::Result<()> {
        // Even a sleep of no time takes 1 ms, for each send.
        #[cfg(test)]
        if !self.crawl.is_zero() {
            tokio::time::sleep(self.crawl).await;
        }
        // Disco goes this way too: a pong that answers what floods us is the send that it waits for.
        if self.waiting.contains(&addr) || self.quiet.contains(&addr) {
            self.open_busy(addr, true).await;
        }
        let error = match self.try_send(buf, addr).await {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if !matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::NotConnected
        ) {
            return Err(error);
        }
        let Some(shared) = self.sock(addr.is_ipv4()) else {
            return Err(error);
        };

        // macOS reports a closed pipe in two cases. It may have closed the socket during sleep. Or it blocks all
        // incoming connections and has got a packet from that address before we sent one there.
        let dead = (self.is_defunct)(shared);
        let last = if dead {
            self.rebound[usize::from(addr.is_ipv4())]
        } else {
            self.repairs.get(&addr).map(|repair| repair.opened)
        };
        if last.is_some_and(|last| last.elapsed() < REBIND_INTERVAL) {
            return Err(error);
        }

        if dead {
            tracing::info!(%addr, %error, "opening a new udp socket");
            self.rebind(addr.is_ipv4()).await?;
        } else {
            tracing::info!(%addr, %error, "opening a udp socket for a blocked address");
            self.repair(addr).await?;
        }
        // At once, so that the system takes what the peer sends for an answer.
        self.try_send(buf, addr).await
    }

    /// Sends a packet from the address's own socket if it has one, otherwise from the shared one.
    async fn try_send(&mut self, buf: &[u8], addr: SocketAddr) -> io::Result<()> {
        if let Some(repair) = self.repairs.get_mut(&addr) {
            repair.used = Instant::now();
            if let Some(sock) = repair.socket() {
                udp::called();
                return match sock.send(buf).await {
                    // About an earlier packet. The shared socket does not hear of that at all.
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                        udp::called();
                        sock.send(buf).await.map(|_| ())
                    }
                    result => result.map(|_| ()),
                };
            }
        }
        let Some(sock) = self.sock(addr.is_ipv4()) else {
            return Err(ErrorKind::AddrNotAvailable.into());
        };
        udp::called();
        sock.send_to(buf, addr).await.map(|_| ())
    }

    /// Opens a socket for a single address that macOS blocks for the shared one.
    ///
    /// It has the same port, so that the peer's firewall still knows it. Opening the shared one again would
    /// also help, but then the same would happen to every other peer that sends before we do.
    async fn repair(&mut self, addr: SocketAddr) -> io::Result<()> {
        self.open_repair(addr, false).await
    }

    /// Opens a socket for a single address, on trial or because the system blocks it for sure.
    async fn open_repair(&mut self, addr: SocketAddr, trial: bool) -> io::Result<()> {
        // Two sockets on the same port can't be connected to the same address.
        self.close_repair(addr).await;
        self.close_busy(|busy, _| busy == addr).await;
        // Those on trial go first, then the one that was unused for longest.
        if self.repairs.len() >= MAX_REPAIRS
            && let Some((&oldest, _)) = self
                .repairs
                .iter()
                .min_by_key(|(_, repair)| (!repair.trial, repair.used))
        {
            self.close_repair(oldest).await;
        }

        let socket = match self.socket(addr.is_ipv4()) {
            Some(shared) => shared.connect(addr, &self.receiving, true),
            None => Err(ErrorKind::AddrNotAvailable.into()),
        };
        let now = Instant::now();
        let (socket, result) = match socket {
            Ok(socket) => (Some(socket), Ok(())),
            Err(error) => (None, Err(error)),
        };
        self.repairs.insert(
            addr,
            Repair {
                socket,
                trial,
                opened: now,
                used: now,
            },
        );
        self.publish_paths();
        result
    }

    /// Gives an address a socket of its own on trial if it has left our disco messages unanswered for
    /// [`SILENT_TIME`].
    ///
    /// macOS blocks an address for the shared socket if a packet from there arrives before we have sent
    /// one. Usually the next send fails, which [`Self::send`] repairs. But sometimes it reports success
    /// and drops the packet, time after time. Then all that shows is the silence, which an address that is
    /// offline or out of reach has too. So the socket is only on trial: without an answer it is closed
    /// after [`TRIAL_TIMEOUT`], and the address has to wait ever longer for the next one. At most
    /// [`MAX_TRIALS`] are open at a time, and none takes the place of a socket that an address needs for
    /// sure.
    async fn try_silent(&mut self, addr: SocketAddr) {
        // Other systems don't block single addresses.
        if !cfg!(target_os = "macos") || self.repairs.contains_key(&addr) {
            return;
        }
        let Some(silent) = self.silent.get_mut(&addr) else {
            return;
        };
        let now = Instant::now();
        if now < silent.since + SILENT_TIME || now < silent.next_trial {
            return;
        }
        let trials = self.repairs.values().filter(|repair| repair.trial).count();
        if trials >= MAX_TRIALS || self.repairs.len() >= MAX_REPAIRS {
            return;
        }

        let pause = TRIAL_BACKOFF
            .saturating_mul(1 << silent.trials.min(16))
            .min(MAX_TRIAL_BACKOFF);
        silent.trials += 1;
        silent.next_trial = now + TRIAL_TIMEOUT + pause;
        tracing::debug!(%addr, trial = silent.trials, "opening a udp socket for an address that does not answer");
        if let Err(error) = self.open_repair(addr, true).await {
            tracing::debug!(%addr, %error, "no udp socket for an address that does not answer");
        }
    }

    /// Notes a disco message that the system took for an address, which now has to answer.
    fn sent_disco(&mut self, addr: SocketAddr) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let now = Instant::now();
        if !self.silent.contains_key(&addr)
            && self.silent.len() >= MAX_SILENT
            && let Some((&oldest, _)) = self.silent.iter().min_by_key(|(_, silent)| silent.last)
        {
            self.silent.remove(&oldest);
        }
        let new = !self.silent.contains_key(&addr);
        let silent = self.silent.entry(addr).or_insert(Silent {
            since: now,
            last: now,
            trials: 0,
            next_trial: now,
        });
        silent.last = now;
        if new {
            self.publish_paths();
        }
    }

    /// Notes that something has come from an address: it is not blocked, or no longer.
    fn heard_from(&mut self, addr: SocketAddr) {
        self.silent.remove(&addr);
        if let Some(repair) = self.repairs.get_mut(&addr)
            && core::mem::take(&mut repair.trial)
        {
            tracing::info!(%addr, "an address that did not answer does from a udp socket of its own");
        }
    }

    async fn close_repair(&mut self, addr: SocketAddr) {
        if let Some(Repair {
            socket: Some(mut socket),
            ..
        }) = self.repairs.remove(&addr)
        {
            socket.stop().await;
        }
        self.publish_paths();
    }

    /// Closes the sockets of busy addresses that `which` picks.
    async fn close_busy(&mut self, which: impl Fn(SocketAddr, Option<&Socket>) -> bool) {
        let addrs: Vec<_> = self
            .busy
            .iter()
            .filter(|&(&addr, socket)| which(addr, socket.as_ref()))
            .map(|(&addr, _)| addr)
            .collect();
        if addrs.is_empty() {
            return;
        }
        for addr in addrs {
            self.quiet.remove(&addr);
            if let Some(Some(mut socket)) = self.busy.remove(&addr) {
                socket.stop().await;
            }
        }
        self.publish_paths();
    }

    /// Gives a busy address a socket of its own. Only on macOS, where that helps: elsewhere the shared socket sends
    /// whole batches too, and the system shares a port between sockets in another way.
    ///
    /// One that sends to it first if `we_send` to it or it is a peer's, which may take a stranger's place; otherwise a
    /// quiet one in a free place (see [`Self::quiet`]), or none until we send to it (see [`Self::waiting`]). If that
    /// first send fails, as to the Mac's own addresses other than loopback, it stays on the shared socket until the
    /// next look at idle ones.
    async fn open_busy(&mut self, addr: SocketAddr, we_send: bool) {
        if !cfg!(target_os = "macos") || self.repairs.contains_key(&addr) {
            return;
        }
        let send_first = we_send || self.is_proven(addr);
        if self.busy.contains_key(&addr) {
            if !(send_first && self.quiet.remove(&addr)) {
                return;
            }
            // A socket that got anything from its address before it sent there stays blocked.
            tracing::debug!(%addr, "a stranger's udp socket is replaced, as we send to it");
            if let Some(Some(mut socket)) = self.busy.remove(&addr) {
                socket.stop().await;
            }
        }
        let was_waiting = self.waiting.remove(&addr);
        if self.busy.len() >= MAX_BUSY && !(send_first && self.make_room().await) {
            if !send_first && !was_waiting && self.waiting.len() < MAX_BUSY {
                self.waiting.insert(addr);
                tracing::debug!(%addr, "a busy address waits for us to send to it");
            }
            self.publish_paths();
            return;
        }
        let Some(shared) = self.socket(addr.is_ipv4()) else {
            self.publish_paths();
            return;
        };
        let socket = shared
            .connect(addr, &self.receiving, send_first)
            .inspect_err(|error| {
                tracing::debug!(%addr, %error, "no udp socket of its own for a busy address");
            })
            .ok();
        if let Some(socket) = &socket {
            tracing::debug!(%addr, send_first, "a udp socket of its own for a busy address");
            // Not closed as idle before anything could go.
            socket.used.store(true, Relaxed);
            if !send_first {
                self.quiet.insert(addr);
            }
        }
        self.busy.insert(addr, socket);
        self.publish_paths();
    }

    /// Closes a stranger's socket, to make room for an address that we send to or a peer's. Says whether there was
    /// one.
    async fn make_room(&mut self) -> bool {
        let Some(&addr) = self.quiet.iter().next() else {
            return false;
        };
        tracing::debug!(%addr, "a stranger's udp socket makes room");
        self.close_busy(|other, _| other == addr).await;
        true
    }

    /// Whether a peer answered our ping from `addr` lately: see [`PROVEN_FOR`].
    fn is_proven(&self, addr: SocketAddr) -> bool {
        self.proven
            .get(&addr)
            .is_some_and(|(answered, _)| answered.elapsed() < PROVEN_FOR)
    }

    /// Notes that `peer` answered our ping from `addr`, or pinged us from there, and gives its stranger's socket, if it
    /// has one, a new one that sends first.
    async fn proven(&mut self, addr: SocketAddr, peer: DiscoPublicKey) {
        if !cfg!(target_os = "macos") {
            return;
        }
        if self
            .proven
            .get(&addr)
            .is_none_or(|(_, other)| *other != peer)
        {
            let oldest = |proven: &HashMap<SocketAddr, (Instant, DiscoPublicKey)>,
                          of: Option<DiscoPublicKey>| {
                proven
                    .iter()
                    .filter(|(_, (_, other))| of.is_none_or(|of| *other == of))
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(&addr, _)| addr)
            };
            let peers = self
                .proven
                .values()
                .filter(|(_, other)| *other == peer)
                .count();
            let full = if peers >= MAX_PROVEN_PER_PEER {
                oldest(&self.proven, Some(peer))
            } else if self.proven.len() >= MAX_PROVEN {
                oldest(&self.proven, None)
            } else {
                None
            };
            if let Some(full) = full {
                self.proven.remove(&full);
            }
        }
        self.proven.insert(addr, (Instant::now(), peer));
        if self.quiet.contains(&addr) {
            self.open_busy(addr, true).await;
        }
    }

    /// Closes a busy address's socket, which failed, and gives it none until the next look at idle ones.
    async fn busy_failed(&mut self, addr: SocketAddr) {
        if let Some(entry) = self.busy.get_mut(&addr)
            && let Some(mut socket) = entry.take()
        {
            tracing::debug!(%addr, "the udp socket of a busy address failed, closing it");
            self.quiet.remove(&addr);
            socket.stop().await;
            self.publish_paths();
        }
    }

    async fn close_repairs(&mut self, which: impl Fn(SocketAddr, &Repair) -> bool) {
        let addrs: Vec<_> = self
            .repairs
            .iter()
            .filter(|&(&addr, repair)| which(addr, repair))
            .map(|(&addr, _)| addr)
            .collect();
        for addr in addrs {
            self.close_repair(addr).await;
        }
    }

    /// Opens the sockets again that the system has closed, but not all the time.
    async fn rebind_dead(&mut self) {
        for ipv4 in [true, false] {
            let dead = self.sock(ipv4).is_some_and(self.is_defunct);
            let last = self.rebound[usize::from(ipv4)];
            if !dead || last.is_some_and(|last| last.elapsed() < REBIND_INTERVAL) {
                continue;
            }
            tracing::info!(ipv4, "opening a new udp socket");
            if let Err(error) = self.rebind(ipv4).await {
                tracing::error!(%error, "opening a new udp socket");
            }
        }
    }

    /// Opens a socket again, as the Go client does.
    ///
    /// It keeps its port, so that peers and their firewalls still know it.
    async fn rebind(&mut self, ipv4: bool) -> io::Result<()> {
        self.rebound[usize::from(ipv4)] = Some(Instant::now());
        // They have the port that the new one needs.
        self.close_repairs(|addr, _| addr.is_ipv4() == ipv4).await;
        self.close_busy(|addr, _| addr.is_ipv4() == ipv4).await;
        // The new one is blocked for nobody.
        self.silent.retain(|addr, _| addr.is_ipv4() != ipv4);
        self.waiting.retain(|addr| addr.is_ipv4() != ipv4);
        // Only this actor may have the old one, so that its port is free when it is closed: a send from it that
        // is under way stops.
        self.publish_paths_without(Some(ipv4));
        if let Some(socket) = self.socket(ipv4) {
            socket.replaced.cancel();
        }
        let ip: IpAddr = if ipv4 {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let sock = if ipv4 {
            Some(&mut self.sock4)
        } else {
            self.sock6.as_mut()
        };
        let Some(sock) = sock else {
            return Err(ErrorKind::AddrNotAvailable.into());
        };
        let reopened = sock.reopen(ip, self.port, &self.receiving).await;
        let port = sock.sock.local_addr().map(|addr| addr.port());
        // The tasks that send and receive use the new one at once.
        self.publish_paths();
        reopened?;
        let port = port?;
        let addrs = if ipv4 {
            &mut self.addrs_v4
        } else {
            &mut self.addrs_v6
        };

        if ipv4 {
            self.env
                .publish(LocalPort(port))
                .await
                .sent(&self.env, "publishing the port of a new socket");
        }
        if addrs.iter().all(|addr| addr.endpoint.port() == port) {
            return Ok(());
        }
        for addr in addrs {
            addr.endpoint.set_port(port);
        }
        self.outside.retain(|ep| ep.endpoint.is_ipv4() != ipv4);
        self.tracker.retain(|addr| addr.is_ipv4() != ipv4);
        if let Err(error) = self.publish_endpoints().await {
            tracing::error!(%error, "publishing the endpoints of a new socket");
        }
        Ok(())
    }
}

impl kameo::Actor for DirectActor {
    /// The port is the one for traffic with peers, or 0 for any.
    type Args = (Env, u16);
    type Error = crate::Error;

    /// Sends the disco messages that wait in their line, between its other messages.
    async fn next(
        &mut self,
        _: WeakActorRef<Self>,
        mailbox: &mut MailboxReceiver<Self>,
    ) -> Result<Option<Signal<Self>>, Self::Error> {
        loop {
            let msg = tokio::select! {
                signal = mailbox.recv() => return Ok(signal),
                msg = self.env.disco_lines.to_direct.next() => msg,
            };
            match msg {
                ToDirect::Send(msg) => self.send_disco(msg).await,
                ToDirect::Answered(msg) => self.answered(msg).await,
            }
        }
    }

    async fn on_start((env, port): Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (id, rx, tx) = env
            .ask::<DataplaneActor, _>(
                None,
                crate::dataplane::NewUnderlayTransport {
                    backpressure: ts_dataplane::async_tokio::Backpressure::Wait,
                },
                true,
            )
            .await?;

        let unsent = rx.dropped();
        let receiving = Receiving {
            transport_id: id,
            tx,
            paths: Default::default(),
            actor: slf.downgrade(),
            env: env.clone(),
            #[cfg(test)]
            only_from: Default::default(),
        };
        let sock4 = Socket::bind(Ipv4Addr::UNSPECIFIED.into(), &[port], &receiving)
            .await
            .unwrap();
        let sock6 = Socket::bind(Ipv6Addr::UNSPECIFIED.into(), &[port], &receiving)
            .await
            .ok();
        if sock6.is_none() {
            tracing::debug!("could not bind ipv6 direct");
        }

        env.subscribe::<Arc<Report>>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<PortMapped>(&slf).await?;
        env.publish(LocalPort(sock4.sock.local_addr().unwrap().port()))
            .await?;

        env.scheduler
            .tell(
                SetInterval::new(slf.downgrade(), REPAIR_CHECK_INTERVAL, CloseIdle)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .await?;

        env.register(None, &slf).await?;

        let sender = tokio::spawn(send(rx, receiving.paths.clone(), slf.downgrade(), unsent));
        let slf = Self {
            port,
            sock4,
            sock6,
            rebound: [None; 2],
            repairs: HashMap::new(),
            busy: HashMap::new(),
            quiet: HashSet::new(),
            waiting: HashSet::new(),
            proven: HashMap::new(),
            silent: HashMap::new(),
            is_defunct: udp::is_defunct,
            #[cfg(test)]
            crawl: Duration::ZERO,
            #[cfg(test)]
            looks: 0,
            network: Network::default(),
            env,
            outside: vec![],
            tracker: Default::default(),
            mapped: None,
            published: None,
            addrs_v4: vec![],
            addrs_v6: vec![],
            reachable: Default::default(),
            receiving,
            sender,
        };
        slf.publish_paths();
        Ok(slf)
    }

    /// Closes the sockets, so that the actor gets the same port when it is started again.
    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        // It has the sockets until it is gone, and the next actor needs their ports.
        self.sender.abort();
        if let Err(error) = (&mut self.sender).await
            && !error.is_cancelled()
        {
            tracing::error!(%error, "sending on the udp sockets");
        }
        self.close_repairs(|_, _| true).await;
        self.close_busy(|_, _| true).await;
        self.sock4.stop().await;
        if let Some(sock6) = &mut self.sock6 {
            sock6.stop().await;
        }
        Ok(())
    }
}

#[kameo::messages]
impl DirectActor {
    #[message]
    pub async fn send_stun(&self, buf: BytesMut, ep: SocketAddr) -> io::Result<()> {
        let Some(sock) = self.sock(ep.is_ipv4()) else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };

        udp::called();
        sock.send_to(&buf, ep).await.map(|_| ())
    }
}

/// Waits until there are packets, and takes as many as there are, within limits: [`MAX_BATCH`] datagrams
/// and [`MAX_BATCH_BYTES`], or one datagram if it is larger. What one system call read past them is kept in
/// `left`, for the next batch: with GRO, a call can return 32 times 64 KiB.
async fn receive_batch(
    sock: &UdpSocket,
    batch: &udp::Batch,
    buf: &mut udp::Slabs,
    left: &mut Vec<(SocketAddr, PacketMut)>,
) -> io::Result<ByPeerAddr> {
    let mut received = core::mem::take(left);
    if received.is_empty() {
        sock.readable().await?;
    }
    // Room for a whole batch at once, rather than grown a packet at a time (#35).
    received.reserve(MAX_BATCH.saturating_sub(received.len()));

    // Batch receive: try to read as many as possible until we exhaust the underlying buffer and see a
    // wouldblock. It needs a limit, as packets can come faster than they are read.
    let mut bytes = received.iter().map(|(_, p)| p.len()).sum::<usize>();
    while received.len() < MAX_BATCH && bytes < MAX_BATCH_BYTES {
        match batch.try_recv(sock, buf, MAX_BATCH - received.len(), &mut received) {
            Ok(n) => bytes += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                break;
            }
            // A connected socket reports that nobody listens there. That may change.
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                continue;
            }
            // What was read before comes with the next batch.
            Err(e) => {
                *left = received;
                return Err(e);
            }
        }
    }

    let (mut count, mut bytes) = (0, 0);
    let within = received
        .iter()
        .take_while(|(_, p)| {
            count += 1;
            bytes += p.len();
            count == 1 || (count <= MAX_BATCH && bytes <= MAX_BATCH_BYTES)
        })
        .count();
    *left = received.split_off(within);

    tracing::trace!(n_pkts = received.len(), left = left.len(), "udp rx batch");

    // Usually all from one address: then one vector of the right size, not one grown a packet at a time.
    if let Some(&(first, _)) = received.first()
        && received.iter().all(|(from, _)| *from == first)
    {
        return Ok(HashMap::from([(
            first,
            received.into_iter().map(|(_, packet)| packet).collect(),
        )]));
    }
    Ok(received.into_iter().into_group_map())
}

/// A hand-over that took this long waited for room: then the socket's buffer may have filled meanwhile.
const WAITED: Duration = Duration::from_millis(1);

/// Receives from a socket and passes what comes on to the dataplane, until the socket is replaced. A socket of
/// one address's own stops at the first error, as the shared one serves the address then.
async fn receive(
    sock: Arc<UdpSocket>,
    batch: Arc<udp::Batch>,
    to: Receiving,
    shared: bool,
    arrived: Arc<AtomicBool>,
) {
    // Packets are received into it, and are slices of it. Each datagram has room for the largest there is, as
    // anything smaller may drop data with a large MTU or a large fragmented packet.
    let mut buf = batch.buffer();
    let mut left = vec![];
    let mut drops = udp::BufferDrops::of(&sock);
    // On a shared socket, to find who sends much: see BUSY_BYTES.
    let mut recent = (shared && cfg!(target_os = "macos")).then(Recent::new);
    loop {
        let received = match receive_batch(&sock, &batch, &mut buf, &mut left).await {
            Ok(received) => received,
            Err(_) if !shared => return,
            Err(error) => {
                let Some(actor) = to.actor.upgrade() else {
                    return;
                };
                if actor.tell(ReceiveFailed(error)).await.is_err() {
                    return;
                }
                // It goes on after an error, as when the network was gone for a moment, but not at once.
                tokio::time::sleep(RECEIVE_AGAIN).await;
                continue;
            }
        };

        arrived.store(true, Relaxed);
        let started = Instant::now();
        for (addr, pkts) in received {
            tracing::trace!(who = %addr, n_pkts = pkts.len(), "udp rx batch (by sender)");
            #[cfg(test)]
            if to
                .only_from
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_some_and(|only| only != addr)
            {
                continue;
            }
            if let Some(recent) = &mut recent
                && recent.add(addr, pkts.iter().map(|p| p.len()).sum())
                && let Some(actor) = to.actor.upgrade()
                && let Err(error) = actor
                    .tell(BusyAddress {
                        addr,
                        we_send: false,
                    })
                    .try_send()
            {
                // It is asked again after as much more.
                tracing::debug!(%addr, %error, "the actor can't take a busy address now");
            }
            // While the peer's lane is full, as when the cores that open packets or a packet tunnel are behind,
            // it waits, as long as room is freed now and then: so the system's socket buffer holds what comes
            // meanwhile, rather than what was read being dropped. Only a dataplane that frees none for 50 ms
            // gets the rest dropped and counted. Sending is another task's, and doesn't wait for this.
            for (ep, pkts) in by_relay_endpoint(addr, pkts) {
                let pkts = (to.transport_id, ep, pkts);
                if to.tx.receive_waiting(pkts).await.is_err() {
                    // Started again, the actor gets the new one.
                    dataplane_gone(&to.env);
                    if let Some(actor) = to.actor.upgrade() {
                        let _ = actor.stop_gracefully().await;
                    }
                    return;
                }
            }
        }
        // What came while it waited may not have fitted in the socket's buffer.
        let waited = started.elapsed() >= WAITED;
        let dropped = drops.since(&sock, waited);
        if dropped > 0 {
            to.tx.dropped_in_socket(dropped);
        }
        // Handing over never waits, and under a flood the socket is never empty, so this is where the task
        // lets the others on its thread run.
        tokio::task::coop::consume_budget().await;
    }
}

/// What came from `addr`, by where it came from: packets that came through a peer relay server at that address
/// (#38) belong to the endpoint on it that the Geneve header's VNI names, with the header skipped; the rest are the
/// address's own. Neither WireGuard nor disco starts with a zero byte, a Geneve header does, so what doesn't is
/// not looked at further, and a batch from one place, the usual, is handed on whole.
fn by_relay_endpoint(
    addr: SocketAddr,
    mut pkts: Vec<PacketMut>,
) -> impl Iterator<Item = (DynEndpoint, Vec<PacketMut>)> {
    let relayed = |pkt: &PacketMut| {
        if pkt.first() != Some(&0) {
            return None;
        }
        GeneveHeader::relayed(pkt).map(|header| header.vni())
    };
    let endpoint = |vni: Option<u32>| match vni {
        Some(vni) => DynEndpoint::udp_relay(addr, vni),
        None => DynEndpoint::udp(addr),
    };
    let first = pkts.first().and_then(relayed);
    if pkts.iter().all(|pkt| relayed(pkt) == first) {
        if first.is_some() {
            for pkt in &mut pkts {
                pkt.truncate_front(GeneveHeader::LEN);
            }
        }
        return Either::Left(core::iter::once((endpoint(first), pkts)));
    }
    let mut groups = vec![];
    // Several endpoints of one server at once, or a relay server that also sends us something else: in runs, in
    // the order they came.
    let mut run: Option<(Option<u32>, Vec<PacketMut>)> = None;
    for mut pkt in pkts {
        let vni = relayed(&pkt);
        if vni.is_some() {
            pkt.truncate_front(GeneveHeader::LEN);
        }
        match &mut run {
            Some((of, run)) if *of == vni => run.push(pkt),
            _ => {
                if let Some((of, done)) = run.replace((vni, vec![pkt])) {
                    groups.push((endpoint(of), done));
                }
            }
        }
    }
    if let Some((of, done)) = run {
        groups.push((endpoint(of), done));
    }
    Either::Right(groups.into_iter())
}

/// What a task sent to each address lately, or received from it, to find the busy ones.
struct Recent {
    since: Instant,
    bytes: HashMap<SocketAddr, usize>,
}

impl Recent {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            bytes: HashMap::new(),
        }
    }

    /// Counts a batch for `addr`, and says whether that makes it busy: [`BUSY_BYTES`] within [`BUSY_WINDOW`]. Only
    /// the first [`MAX_COUNTED`] addresses of a window are counted.
    fn add(&mut self, addr: SocketAddr, bytes: usize) -> bool {
        if self.since.elapsed() >= BUSY_WINDOW {
            self.bytes.clear();
            self.since = Instant::now();
        }
        if self.bytes.len() >= MAX_COUNTED && !self.bytes.contains_key(&addr) {
            return false;
        }
        let sum = self.bytes.entry(addr).or_default();
        let before = *sum;
        *sum += bytes;
        before < BUSY_BYTES && *sum >= BUSY_BYTES
    }
}

/// Sends what the dataplane has for this transport: from an address's own socket if it has one open, otherwise
/// from the shared sockets. What goes to an address that needs a socket of its own and has none open, and what
/// the system refuses in a way that a new socket may mend, goes through the actor. On macOS, a busy address is
/// given a socket of its own.
async fn send(
    rx: ts_dataplane::async_tokio::Rx<ToUnderlay>,
    shared: SharedPaths,
    actor: WeakActorRef<DirectActor>,
    unsent: Arc<ts_dataplane::queue::Dropped>,
) {
    let progress = rx.progress();
    let mut recent = Recent::new();
    // The addresses that the system refused last time, so that the log says so once.
    // And since when, with nothing sent there in between.
    let mut refusing = HashMap::new();
    let mut batches = core::pin::pin!(dataplane::stream(rx));
    // The batch counts in the dataplane's queue until it has gone.
    while let Some(((ep, mut pkts), _space)) = batches.next().await {
        if pkts.is_empty() {
            continue;
        }
        let addr = match (ep.as_udp(), ep.as_udp_relay()) {
            (Some(addr), _) => addr,
            // To a peer through a relay server (#38): the Geneve header goes in the room in front, which the
            // tunnel leaves, so nothing is copied.
            (None, Some(relay)) => {
                let header =
                    GeneveHeader::encode(GeneveHeader::PROTO_WIREGUARD, relay.vni(), false);
                for pkt in &mut pkts {
                    pkt.extend_front_from_slice(&header);
                }
                relay.server()
            }
            (None, None) => {
                tracing::warn!(?ep, "invalid endpoint info for udp direct");
                continue;
            }
        };
        // Only the socket that it sends from, and only until it is replaced.
        let (own, path, repaired, waiting) = {
            let paths = current(&shared);
            let own = paths.own.get(&addr).cloned();
            let repaired = paths.repaired.contains(&addr);
            let waiting = paths.waiting.contains(&addr);
            (
                own.is_some(),
                own.or_else(|| paths.shared(addr.is_ipv4()).cloned()),
                repaired,
                waiting,
            )
        };
        let Some(Path {
            sock,
            batch: _batch,
            replaced,
            used,
        }) = path
        else {
            tracing::debug!("trying to send ipv6 traffic without ipv6 connectivity");
            continue;
        };
        tracing::trace!(%addr, n_pkts = pkts.len(), own, "udp tx batch");
        if own {
            used.store(true, Relaxed);
        } else if cfg!(target_os = "macos")
            && !repaired
            && (waiting || recent.add(addr, pkts.iter().map(|p| p.len()).sum()))
            && let Some(actor) = actor.upgrade()
            && let Err(error) = actor
                .tell(BusyAddress {
                    addr,
                    we_send: true,
                })
                .try_send()
        {
            // It is asked again after as much more.
            tracing::debug!(%addr, %error, "the actor can't take a busy address now");
        }

        let mut by_actor = (repaired && !own).then_some(0);
        // How many went, or were given up on. It is known only after a batch call returns, so if the socket is
        // replaced during one, what it sent before is counted as unsent too.
        let done = AtomicUsize::new(0);
        let mut refusals = Refusals::default();
        let sending = async {
            if by_actor.is_some() {
                return;
            }
            // Connected to the address, and in batches on any system. On an error, the rest goes through the
            // actor, which closes it and sends from the shared socket.
            if own {
                match _batch.send_connected(&sock, &pkts, &done).await {
                    Ok(0) => {}
                    // Too long, or the interface's queue full: the socket stays (see `udp::GivenUp`).
                    Ok(dropped) => {
                        tracing::debug!(%addr, dropped, "the system took not all from a udp socket of its own");
                        unsent.add(dropped);
                    }
                    Err((sent, error)) => {
                        tracing::debug!(%addr, %error, sent, "sending from a udp socket of its own");
                        by_actor = Some(sent);
                    }
                }
                return;
            }
            let rest = &pkts[..];
            #[cfg(any(
                target_os = "linux",
                all(target_os = "macos", feature = "apple-private-batching")
            ))]
            let rest = match _batch.send(&sock, rest, addr, &done).await {
                Ok(()) => &[],
                Err((sent, error)) => {
                    tracing::debug!(%error, sent, "sending a batch of packets");
                    &rest[sent..]
                }
            };
            let mut at = 0;
            while let Some(pkt) = rest.get(at) {
                udp::called();
                let sent = sock.send_to(pkt, addr).await.map(|_| ());
                if let Err(error) = &sent
                    && matches!(
                        error.kind(),
                        ErrorKind::BrokenPipe | ErrorKind::NotConnected
                    )
                {
                    by_actor = Some(done.load(Relaxed));
                    return;
                }
                let dropped = refusals.dropped(sent, rest.len() - at);
                if dropped > 0 {
                    unsent.count(dropped);
                }
                at += dropped.max(1);
                done.fetch_add(dropped.max(1), Relaxed);
            }
        };
        // A socket that the system never lets us write to again, as on an interface that is gone, mustn't
        // hold up sending: the dataplane already passes it over after a moment.
        let sent_or_stuck = async {
            if !until_stuck(sending, &done, &progress, SEND_TIMEOUT).await {
                let unsent_now = pkts.len() - done.load(Relaxed);
                tracing::warn!(%addr, packets = unsent_now, "udp socket takes nothing, dropping packets");
                unsent.add(unsent_now);
                done.store(pkts.len(), Relaxed);
            }
        };
        tokio::select! {
            biased;
            () = replaced.cancelled() => {
                // The actor opens it again on the same port, which this mustn't keep.
                let unsent_now = pkts.len() - done.load(Relaxed);
                tracing::debug!(%addr, packets = unsent_now, "udp socket replaced, dropping packets");
                unsent.add(unsent_now);
            }
            () = sent_or_stuck => {}
        }
        // The actor may replace the socket, which it can't free while this has it.
        drop((sock, _batch, used));

        if let Some(from) = by_actor {
            let mut pkts = pkts.split_off(from);
            let Some(actor) = actor.upgrade() else {
                return;
            };
            // In pieces of at most SEND_TIMEOUT each, so that the actor gets to its other messages between them;
            // given up only when one gets nothing at all sent.
            while !pkts.is_empty() {
                let before = pkts.len();
                let ask = actor.ask(SendSlowly {
                    addr,
                    pkts,
                    progress: progress.clone(),
                });
                let Ok(SentSlowly { rest, refused }) = ask.await else {
                    return;
                };
                unsent.count(refused.packets);
                refusals.packets += refused.packets;
                refusals.path = refused.path;
                if rest.len() == before {
                    tracing::warn!(%addr, packets = before, "udp socket takes nothing, dropping packets");
                    unsent.add(before);
                    break;
                }
                pkts = rest;
            }
        }

        if let Some(error) = refusals.path {
            if refusing.len() >= MAX_COUNTED {
                refusing.clear();
            }
            let now = Instant::now();
            let since = *refusing.entry(addr).or_insert(now);
            if since == now {
                tracing::warn!(%addr, %error, packets = refusals.packets, "the system refuses to send there, dropping packets");
            } else {
                tracing::debug!(%addr, %error, packets = refusals.packets, "the system still refuses to send there");
            }
            // The path needn't wait for its trust to run out (#68). But one refusal may be for the moment only (#78).
            if now - since >= REFUSED_FOR
                && let Some(actor) = actor.upgrade()
                && let Err(error) = actor.tell(SendFailed(ep)).try_send()
            {
                // It is told again with the next batch.
                tracing::debug!(%addr, %error, "the actor can't take a failed path now");
            }
        } else if refusals.packets > 0 {
            tracing::debug!(%addr, packets = refusals.packets, "the system took not all from the shared udp socket");
        } else if !refusing.is_empty() {
            refusing.remove(&addr);
        }
    }
    tracing::warn!("udp tx stream shut down, closing");
    if let Some(actor) = actor.upgrade() {
        let _ = actor.stop_gracefully().await;
    }
}

/// How long the system must have refused all that we send to an address before its path is given up. Until then, what
/// is refused is lost, which a tunnel's connections make good; a direct path that is given up too soon costs more.
const REFUSED_FOR: Duration = Duration::from_millis(100);

/// What the system refused of a batch that is sent packet by packet.
#[derive(Debug, Default)]
struct Refusals {
    /// How many packets it refused, or were given up on after that.
    packets: usize,
    /// How many it refused one after the other, for a reason that lies in the path.
    in_a_row: usize,
    /// Why the path takes nothing, unless it took a packet since.
    path: Option<io::Error>,
}

impl Refusals {
    /// Notes how a send went, with `left` packets to send, this one included. Returns how many of them are dropped:
    /// this one, or all when more tries are no use. That is so with the interface's queue full (see
    /// [`udp::GivenUp`]), and when the path refuses a second one in a row. The first alone may be about a packet
    /// sent earlier.
    fn dropped(&mut self, sent: io::Result<()>, left: usize) -> usize {
        let Err(error) = sent else {
            self.in_a_row = 0;
            self.path = None;
            return 0;
        };
        let dropped = match udp::GivenUp::of(&error) {
            Some(udp::GivenUp::This) => 1,
            Some(udp::GivenUp::Rest) => left,
            None => {
                self.in_a_row += 1;
                self.path = Some(error);
                if self.in_a_row > 1 { left } else { 1 }
            }
        };
        self.packets += dropped;
        dropped
    }
}

/// An address to which the sending task sends much, or one that waits and that it sends to; or that sends much to
/// the shared socket: see [`BUSY_BYTES`].
struct BusyAddress {
    addr: SocketAddr,
    /// Whether we send to it, not only it to us.
    we_send: bool,
}

impl Message<BusyAddress> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: BusyAddress, _: &mut Context<Self, Self::Reply>) {
        self.open_busy(msg.addr, msg.we_send).await;
    }
}

/// From the sending task: tells the path discoverer.
impl Message<SendFailed> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: SendFailed, _: &mut Context<Self, Self::Reply>) {
        if let Err(error) = self.env.publish_noretain(msg).await {
            tracing::debug!(%error, "telling of a path that can't send");
        }
    }
}

/// Packets that the actor sends one at a time, as they may need a new socket. It tells the dataplane of each, and
/// gives back those that it didn't get to within SEND_TIMEOUT: it has other work.
struct SendSlowly {
    addr: SocketAddr,
    pkts: Vec<PacketMut>,
    progress: ts_dataplane::queue::Progress,
}

/// What became of the packets of a [`SendSlowly`].
#[derive(Debug, kameo::Reply)]
struct SentSlowly {
    /// Those that the actor didn't get to.
    rest: Vec<PacketMut>,
    /// Those that the system refused, which nobody has counted yet.
    refused: Refusals,
}

impl Message<SendSlowly> for DirectActor {
    type Reply = SentSlowly;

    async fn handle(&mut self, msg: SendSlowly, _: &mut Context<Self, Self::Reply>) -> SentSlowly {
        let SendSlowly {
            addr,
            mut pkts,
            progress,
        } = msg;
        // Its own socket failed, if it has one: these go from the shared one.
        self.busy_failed(addr).await;
        let until = tokio::time::Instant::now() + SEND_TIMEOUT;
        let mut done = 0;
        let mut refused = Refusals::default();
        while let Some(pkt) = pkts.get(done) {
            let Ok(sent) = tokio::time::timeout_at(until, self.send(pkt, addr)).await else {
                break;
            };
            done += refused.dropped(sent, pkts.len() - done).max(1);
            progress.made();
        }
        SentSlowly {
            rest: pkts.split_off(done),
            refused,
        }
    }
}

/// Runs `sending` until it ends, and says so; or until `sent` stays the same for `limit`, and says that it got
/// stuck. Each time it looks and `sent` grew, it tells `progress`.
async fn until_stuck(
    sending: impl Future<Output = ()>,
    sent: &AtomicUsize,
    progress: &ts_dataplane::queue::Progress,
    limit: Duration,
) -> bool {
    let mut sending = core::pin::pin!(sending);
    let (mut seen, mut since) = (sent.load(Relaxed), tokio::time::Instant::now());
    loop {
        tokio::select! {
            biased;
            () = &mut sending => return true,
            () = tokio::time::sleep(LOOK_AT_SENDING) => {
                let now = sent.load(Relaxed);
                if now != seen {
                    (seen, since) = (now, tokio::time::Instant::now());
                    progress.made();
                } else if since.elapsed() >= limit {
                    return false;
                }
            }
        }
    }
}

impl DirectActor {
    async fn answered(&mut self, Answered(addr, peer): Answered) {
        self.heard_from(addr);
        self.proven(addr, peer).await;
        self.publish_paths();
    }
}

/// These come over the [line][crate::disco_lines] instead. The tests wait until they are handled.
#[cfg(test)]
impl Message<Answered> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Answered, _: &mut Context<Self, Self::Reply>) {
        self.answered(msg).await;
    }
}

/// See [`Answered`].
#[cfg(test)]
impl Message<SendDisco> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
        self.send_disco(msg).await;
    }
}

/// An error in receiving from a shared socket.
struct ReceiveFailed(io::Error);

impl Message<ReceiveFailed> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        ReceiveFailed(e): ReceiveFailed,
        _: &mut Context<Self, Self::Reply>,
    ) {
        const ACCEPTABLE_ERR: &[io::ErrorKind] = {
            use io::ErrorKind::*;
            &[NetworkDown, NetworkUnreachable, HostUnreachable, TimedOut]
        };
        if ACCEPTABLE_ERR.contains(&e.kind()) {
            tracing::error!(error = %e, "udp receive error");
        } else {
            // Receiving goes on after a moment. That helps unless the socket itself is done for.
            tracing::error!(error = %e, "unexpected udp receive error");
            self.rebind_dead().await;
        }
    }
}

impl DirectActor {
    async fn send_disco(&mut self, msg: SendDisco) {
        // The peer pinged us from there. We send there anyway, so the empty datagram that the address's own socket
        // sends first tells someone who repeats a ping nothing new. Over a relay, the address is the relay's.
        let pinged = (msg.ty == MessageType::Pong).then(|| msg.ep.as_udp().zip(msg.peer));
        self.send_message(msg).await;
        // After the pong, which would otherwise wait for it.
        if let Some((addr, peer)) = pinged.flatten() {
            self.proven(addr, peer).await;
        }
    }

    async fn send_message(&mut self, SendDisco { ep, buf, asks, .. }: SendDisco) {
        let (ep, buf) = match (ep.as_udp(), ep.as_udp_relay()) {
            (Some(ep), _) => (ep, buf),
            // To a peer through a relay server (#38), in a Geneve header. Disco is small and rare: copied.
            (None, Some(relay)) => {
                let header = GeneveHeader::encode(GeneveHeader::PROTO_DISCO, relay.vni(), false);
                let mut relayed = bytes::BytesMut::with_capacity(header.len() + buf.len());
                relayed.extend_from_slice(&header);
                relayed.extend_from_slice(&buf);
                (relay.server(), relayed.freeze())
            }
            (None, None) => return,
        };

        if self.sock(ep.is_ipv4()).is_none() {
            tracing::trace!(?ep, "can't send disco, no ipv6");
            return;
        }

        self.try_silent(ep).await;
        let sent = self.send(&buf, ep).await;
        match &sent {
            Ok(()) if asks => self.sent_disco(ep),
            Ok(()) => {}
            // The system says why nothing comes back from there.
            Err(_) => drop(self.silent.remove(&ep)),
        }
        match sent {
            Ok(()) => tracing::trace!(?ep, "sent disco msg"),
            // Peers usually have addresses that can't be reached from here, and we try them every few seconds.
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable
                ) =>
            {
                tracing::debug!(?ep, error = %e, "sending disco msg");
            }
            Err(e) => tracing::warn!(?ep, error = %e, "sending disco msg"),
        }
    }
}

impl Message<Arc<netmon::State>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _ctx: &mut Context<Self, Self::Reply>) {
        let network = Network::from(&*msg);
        if self.network != network {
            self.network = network;
            // A connected socket keeps the address from which it sends.
            self.close_repairs(|_, _| true).await;
            self.close_busy(|_, _| true).await;
            // What did not answer may do so from here.
            self.silent.clear();
        }

        self.addrs_v4.clear();
        self.addrs_v6.clear();
        self.reachable.clear();

        for (_id, addr) in msg.up_addrs() {
            let ip = addr.addr();

            let invalid = match ip {
                IpAddr::V4(v4) => {
                    v4.is_broadcast()
                        || v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_documentation()
                        || v4.is_multicast()
                }
                IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified() || v6.is_loopback(),
            };

            if invalid {
                continue;
            }

            // NOTE(npry): this might be overly defensive -- while it probably makes sense to avoid
            // nesting our traffic through a VPN tun device if possible, this does cut off a
            // potential connectivity path, and we don't actually know for sure that it's tailscale.
            // Notionally, it's better to connect through another tailnet (via tailscaled) or a
            // 3rd-party VPN than not at all, but it may also make debugging horrible and this is
            // likely an edge case, so skip for the time being.
            if is_tailscale(&ip) {
                continue;
            }

            let Some(port) = self
                .sock(ip.is_ipv4())
                .map(|x| x.local_addr().unwrap().port())
            else {
                continue;
            };

            let sockaddr = SocketAddr::new(ip, port);

            let ty = match ip {
                IpAddr::V4(x) => {
                    if x.is_link_local() || x.is_private() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
                IpAddr::V6(x) => {
                    if x.is_unique_local() || x.is_unicast_link_local() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
            };

            let ep = Endpoint {
                ty,
                endpoint: sockaddr,
            };

            if ep.endpoint.is_ipv4() {
                self.addrs_v4.push(ep);
            } else if self.sock6.is_some() {
                self.addrs_v6.push(ep);
            }

            self.reachable.insert(addr, ());
        }

        self.publish_endpoints()
            .await
            .sent(&self.env, "publishing our endpoints");
    }
}

impl Message<PortMapped> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: PortMapped, _: &mut Context<Self, Self::Reply>) {
        self.mapped = msg.external.map(|addr| Endpoint {
            endpoint: addr.into(),
            ty: EndpointType::PortMapped,
        });
        self.publish_endpoints()
            .await
            .sent(&self.env, "publishing our endpoints");
    }
}

/// Closes the sockets of addresses to which we no longer send.
#[derive(Clone, Copy)]
struct CloseIdle;

impl Message<CloseIdle> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, _: CloseIdle, _: &mut Context<Self, Self::Reply>) {
        #[cfg(test)]
        {
            self.looks += 1;
        }
        // The sending task sends to them, not this.
        let now = Instant::now();
        for repair in self.repairs.values_mut() {
            if repair
                .socket
                .as_ref()
                .is_some_and(|socket| socket.used.swap(false, Relaxed))
            {
                repair.used = now;
            }
        }
        // One that still sends us much is back within a BUSY_WINDOW.
        if !self.waiting.is_empty() {
            self.waiting.clear();
            self.publish_paths();
        }
        self.proven
            .retain(|_, (answered, _)| answered.elapsed() < PROVEN_FOR);
        // Unused since the last look, in neither direction, or failed; or none could be had, which may change.
        self.close_busy(|_, socket| {
            socket.is_none_or(|socket| {
                let sent = socket.used.swap(false, Relaxed);
                let received = socket.received.swap(false, Relaxed);
                !(sent || received) || socket.receiver.is_finished()
            })
        })
        .await;
        self.close_repairs(|_, repair| {
            repair.used.elapsed() >= REPAIR_TIMEOUT
                || (repair.trial && repair.opened.elapsed() >= TRIAL_TIMEOUT)
        })
        .await;
    }
}

impl Message<Arc<Report>> for DirectActor {
    type Reply = ();

    /// As Go's `determineEndpoints`.
    async fn handle(&mut self, report: Arc<Report>, _ctx: &mut Context<Self, Self::Reply>) {
        let endpoint = |endpoint, ty| Endpoint { endpoint, ty };
        let mut found: Vec<_> = report
            .global_addrs()
            .map(|addr| endpoint(addr, EndpointType::Stun))
            .collect();

        // If the router uses another port for each destination, somebody with a fixed port may have
        // made a rule for it in the router.
        let local_port = self.sock4.sock.local_addr().map(|addr| addr.port());
        let is_fixed = self.port != 0 && local_port.is_ok_and(|port| port == self.port);
        if is_fixed
            && report.mapping_varies_by_dest_ip == Some(true)
            && let Some(first) = found.iter().find(|ep| ep.endpoint.is_ipv4())
        {
            let addr = (first.endpoint.ip(), self.port).into();
            if found.iter().all(|ep| ep.endpoint != addr) {
                found.push(endpoint(addr, EndpointType::Stun4LocalPort));
            }
        }

        self.outside = self.tracker.update(&found);
        self.publish_endpoints()
            .await
            .sent(&self.env, "publishing our endpoints");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        borrow::Borrow,
        net::{Shutdown, SocketAddrV4, TcpStream},
        os::fd::AsFd,
    };

    use bytes::Bytes;
    use futures::Stream;
    use kameo::actor::Spawn;
    use tokio::sync::mpsc;
    use ts_keys::NodeState;

    use super::*;
    use crate::{
        dataplane::IncomingStunMsg,
        test_util::{self, arrives},
    };

    /// A dataplane that is gone while the node runs has broken, which is an error; one that is gone because the
    /// node stops is not (#71).
    #[tokio::test]
    async fn a_dataplane_gone_is_an_error_unless_the_node_stops() {
        let env = Env::new(NodeState::generate());
        let count = |log: &str, level: &str| {
            log.lines()
                .filter(|line| line.contains(level) && line.contains("the dataplane is gone"))
                .count()
        };
        let running =
            test_util::logged(tracing::Level::DEBUG, async { dataplane_gone(&env) }).await;
        assert_eq!(
            (count(&running, "ERROR"), count(&running, "DEBUG")),
            (1, 0),
            "{running}"
        );
        env.begin_stop();
        let stopping =
            test_util::logged(tracing::Level::DEBUG, async { dataplane_gone(&env) }).await;
        assert_eq!(
            (count(&stopping, "ERROR"), count(&stopping, "DEBUG")),
            (0, 1),
            "{stopping}"
        );
    }

    /// A batch that goes on slowly is sent whole, however long it takes, and the dataplane hears that it gets
    /// on; one that gets nowhere is given up after the limit. Before, one second was the most that any batch
    /// could take: at 1 Mbit/s, about 90 full packets.
    #[tokio::test(start_paused = true)]
    async fn only_a_send_that_gets_nowhere_is_given_up() {
        let (tx, rx) = ts_dataplane::queue::channel::<ToUnderlay>("test", 1 << 20);
        let progress = rx.progress();
        let sent = AtomicUsize::new(0);
        // One packet each 100 ms, 5 s in all.
        let slowly = async {
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                sent.fetch_add(1, Relaxed);
            }
        };
        let start = tokio::time::Instant::now();
        assert!(until_stuck(slowly, &sent, &progress, SEND_TIMEOUT).await);
        assert!(start.elapsed() >= Duration::from_secs(5));
        assert!(tx.taken() >= 45, "the dataplane heard of {}", tx.taken());

        let start = tokio::time::Instant::now();
        let nowhere = core::future::pending();
        assert!(!until_stuck(nowhere, &sent, &progress, SEND_TIMEOUT).await);
        let took = start.elapsed();
        assert!(
            took >= SEND_TIMEOUT && took <= SEND_TIMEOUT + LOOK_AT_SENDING,
            "{took:?}"
        );
    }

    struct UdpRx(io::Result<ByPeerAddr>);

    fn udp_rx(sock: impl Borrow<UdpSocket>, batch: Arc<udp::Batch>) -> impl Stream<Item = UdpRx> {
        // Reused for incoming packets. Each datagram has room for the largest there is, as anything smaller may
        // drop data with a large MTU or a large fragmented packet.
        let buf = batch.buffer();

        futures_util::stream::unfold(
            (sock, batch, buf, vec![], false),
            async |(sock, batch, mut buf, mut left, failed)| {
                // It goes on after an error, as when the network was gone for a moment, but not at once.
                if failed {
                    tokio::time::sleep(RECEIVE_AGAIN).await;
                }
                let received = receive_batch(sock.borrow(), &batch, &mut buf, &mut left).await;
                let failed = received.is_err();
                Some((UdpRx(received), (sock, batch, buf, left, failed)))
            },
        )
    }

    /// What came through a peer relay goes on as from its endpoint there, without the Geneve header; the rest as
    /// before. A batch of one kind stays one batch (#38).
    #[test]
    fn relayed_packets_are_sorted_by_endpoint() {
        let addr: SocketAddr = "192.0.2.1:7777".parse().unwrap();
        let wireguard = [4u8, 0, 0, 0, 9];
        let relayed = |vni: u32| {
            let mut pkt = GeneveHeader::encode(GeneveHeader::PROTO_WIREGUARD, vni, false).to_vec();
            pkt.extend_from_slice(&wireguard);
            PacketMut::from(pkt)
        };
        let direct = || PacketMut::from(wireguard.to_vec());
        let sorted = |pkts: Vec<PacketMut>| {
            by_relay_endpoint(addr, pkts)
                .map(|(ep, pkts)| {
                    let all_wireguard = pkts.iter().all(|pkt| pkt.as_ref() == wireguard);
                    assert!(all_wireguard, "{ep:?}");
                    (ep, pkts.len())
                })
                .collect::<Vec<_>>()
        };
        let through = |vni| DynEndpoint::udp_relay(addr, vni);

        assert_eq!(
            sorted(vec![direct(), direct()]),
            [(DynEndpoint::udp(addr), 2)]
        );
        assert_eq!(sorted(vec![relayed(5), relayed(5)]), [(through(5), 2)]);
        assert_eq!(
            sorted(vec![
                relayed(5),
                relayed(6),
                relayed(6),
                direct(),
                relayed(5)
            ]),
            [
                (through(5), 1),
                (through(6), 2),
                (DynEndpoint::udp(addr), 1),
                (through(5), 1)
            ]
        );
        // A disco message with the control bit is the server's own, and stays relayed too.
        let mut challenge = GeneveHeader::encode(GeneveHeader::PROTO_DISCO, 5, true).to_vec();
        challenge.extend_from_slice(b"TS");
        let (ep, pkts) = by_relay_endpoint(addr, vec![PacketMut::from(challenge)])
            .next()
            .unwrap();
        assert_eq!((ep, pkts[0].as_ref()), (through(5), &b"TS"[..]));
        // WireGuard with the control bit is not something a server sends.
        let mut odd = GeneveHeader::encode(GeneveHeader::PROTO_WIREGUARD, 5, true).to_vec();
        odd.extend_from_slice(&wireguard);
        assert_eq!(first_endpoint(addr, odd), DynEndpoint::udp(addr));
    }

    /// The endpoint that a lone packet is handed on as.
    fn first_endpoint(addr: SocketAddr, pkt: Vec<u8>) -> DynEndpoint {
        by_relay_endpoint(addr, vec![PacketMut::from(pkt)])
            .next()
            .unwrap()
            .0
    }

    /// Makes each send through the actor take this long.
    struct Crawl(Duration);

    impl Message<Crawl> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, msg: Crawl, _: &mut Context<Self, Self::Reply>) {
            self.crawl = msg.0;
        }
    }

    /// A path at a crawl holds the actor for no more than SEND_TIMEOUT per message, and gives back what it
    /// didn't get to, so that the actor answers its other messages in between. Before, it held it until all
    /// was sent: here 6 s.
    #[tokio::test]
    async fn a_crawling_send_lets_the_actor_get_on() {
        let setup = Setup::new().await;
        let crawl = Duration::from_millis(300);
        setup.direct.ask(Crawl(crawl)).await.unwrap();
        let (_tx, rx) = ts_dataplane::queue::channel::<ToUnderlay>("test", 1 << 20);
        let addr = setup.peer.local_addr().unwrap();
        let pkts: Vec<_> = (0..20).map(|_| PacketMut::from(&[0; 100][..])).collect();

        let start = tokio::time::Instant::now();
        let rest = setup
            .direct
            .ask(SendSlowly {
                addr,
                pkts,
                progress: rx.progress(),
            })
            .await
            .unwrap()
            .rest;
        let took = start.elapsed();
        assert!(took <= SEND_TIMEOUT + crawl / 2, "{took:?}");
        let sent = 20 - rest.len();
        let most = usize::try_from(SEND_TIMEOUT.as_millis() / crawl.as_millis()).unwrap();
        assert!((1..=most).contains(&sent), "{sent} sent");

        // Meanwhile, others get answers.
        let answered = tokio::time::timeout(crawl, setup.direct.ask(Crawl(Duration::ZERO))).await;
        answered.expect("the actor answers").unwrap();
    }

    /// Makes all sends from the IPv4 socket fail, as if the system had closed it, or only blocked the addresses.
    struct Break {
        defunct: bool,
    }

    impl Message<Break> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, msg: Break, _: &mut Context<Self, Self::Reply>) {
            shut_down(&self.sock4.sock).await;
            self.is_defunct = if msg.defunct { |_| true } else { |_| false };
        }
    }

    async fn shut_down(sock: &UdpSocket) {
        // Only a connected socket can be shut down.
        let nobody = SocketAddr::new(
            match sock.local_addr().unwrap() {
                SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
            },
            9,
        );
        sock.connect(nobody).await.unwrap();
        let fd = sock.as_fd().try_clone_to_owned().unwrap();
        TcpStream::from(fd).shutdown(Shutdown::Write).unwrap();
    }

    /// The same for IPv4 and IPv6, and no new socket is opened for a while either: a network on which nothing goes
    /// out.
    struct BreakForAWhile;

    impl Message<BreakForAWhile> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, _: BreakForAWhile, _: &mut Context<Self, Self::Reply>) {
            for ipv4 in [true, false] {
                if self.sock(ipv4).is_none() {
                    continue;
                }
                // A new one on the same port: on macOS, the one that a whole node has used still sends after a
                // shutdown, for a reason that we don't know. The refusal is the system's own.
                self.rebind(ipv4).await.unwrap();
                self.publish_paths_without(Some(ipv4));
                let sock = self.sock(ipv4).unwrap();
                shut_down(sock).await;
                let sent = sock.send(b"").await;
                assert_eq!(sent.unwrap_err().kind(), ErrorKind::BrokenPipe);
                self.publish_paths();
            }
            self.is_defunct = |_| true;
            self.rebound = [Some(Instant::now()); 2];
        }
    }

    /// The IPv4 socket works again after a [`BreakForAWhile`].
    struct Mend;

    impl Message<Mend> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, _: Mend, _: &mut Context<Self, Self::Reply>) {
            self.is_defunct = udp::is_defunct;
            self.rebind(true).await.unwrap();
            self.publish_paths();
        }
    }

    /// Reports the endpoints to which nothing can be sent.
    #[derive(kameo::Actor)]
    struct Failures(mpsc::UnboundedSender<DynEndpoint>);

    impl Message<SendFailed> for Failures {
        type Reply = ();

        async fn handle(&mut self, msg: SendFailed, _: &mut Context<Self, Self::Reply>) {
            self.0.send(msg.0).unwrap();
        }
    }

    /// What the sending task has: tests start one of their own with it, fed by a queue of theirs.
    struct Sending;

    impl Message<Sending> for DirectActor {
        type Reply = SharedPaths;

        async fn handle(&mut self, _: Sending, _: &mut Context<Self, Self::Reply>) -> SharedPaths {
            self.receiving.paths.clone()
        }
    }

    /// A sending task of the actor's, fed by the queue returned.
    async fn sender(setup: &Setup) -> ts_dataplane::queue::Tx<ToUnderlay> {
        let (tx, rx) = ts_dataplane::queue::channel::<ToUnderlay>("test", 16 << 20);
        let paths = setup.direct.ask(Sending).await.unwrap();
        let unsent = rx.dropped();
        tokio::spawn(send(rx, paths, setup.direct.downgrade(), unsent));
        tx
    }

    /// The endpoints to which nothing can be sent, as the path discoverer hears of them.
    async fn failures(setup: &Setup) -> mpsc::UnboundedReceiver<DynEndpoint> {
        let (tx, failures) = mpsc::unbounded_channel();
        let to = Failures::spawn(Failures(tx));
        setup.env.subscribe::<SendFailed>(&to).await.unwrap();
        failures
    }

    /// Sends datagrams of these lengths as one batch, and waits until the sending task has dropped `dropped` in all.
    async fn send_batch(
        tx: &ts_dataplane::queue::Tx<ToUnderlay>,
        ep: &DynEndpoint,
        lengths: &[usize],
        dropped: u64,
    ) {
        let pkts = lengths
            .iter()
            .map(|&len| PacketMut::from(vec![7; len]))
            .collect();
        tx.send((ep.clone(), pkts)).await.unwrap();
        let counted = async {
            while tx.dropped() < dropped {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(ARRIVAL, counted)
            .await
            .unwrap_or_else(|_| panic!("{} counted as dropped, not {dropped}", tx.dropped()));
    }

    /// What the system refuses for an address, as a firewall or a missing route does, is counted as dropped, with only
    /// a few system calls for a whole batch; and the path discoverer hears of it (#68). It refuses broadcasts
    /// from a socket that hasn't asked for them.
    #[tokio::test]
    async fn what_the_system_refuses_is_counted_and_told() {
        let setup = Setup::new().await;
        let mut failures = failures(&setup).await;
        let tx = sender(&setup).await;
        let ep = DynEndpoint::udp((Ipv4Addr::BROADCAST, 9).into());

        let before = udp::calls();
        send_batch(&tx, &ep, &[100; 60], 60).await;
        let calls = udp::calls() - before;
        assert!(calls < 10, "{calls} system calls");
        // Once may be for the moment only. The direct path stays for that.
        assert!(tokio::time::timeout(WAIT, failures.recv()).await.is_err());
        send_batch(&tx, &ep, &[100], 61).await;
        let told = tokio::time::timeout(ARRIVAL, failures.recv()).await;
        assert_eq!(told.expect("nobody was told"), Some(ep.clone()));

        // Others get theirs.
        let peer = DynEndpoint::udp(setup.peer.local_addr().unwrap());
        send_batch(&tx, &peer, &[20], 61).await;
        assert!(receive(&setup.peer).await.is_some());
        assert_eq!(tx.dropped(), 61);
    }

    /// A datagram that is too long is counted as dropped, those around it arrive, and it says nothing of the path
    /// (#68).
    #[tokio::test]
    async fn a_datagram_that_is_too_long_is_only_counted() {
        let setup = Setup::new().await;
        let mut failures = failures(&setup).await;
        let tx = sender(&setup).await;
        let peer = DynEndpoint::udp(setup.peer.local_addr().unwrap());

        send_batch(&tx, &peer, &[20, 65_530, 21], 1).await;
        for len in [20, 21] {
            let (msg, _) = receive(&setup.peer).await.expect("it goes on");
            assert_eq!(msg.len(), len);
        }
        // Alone, too, with nothing after it that would show that the path is good.
        send_batch(&tx, &peer, &[65_530], 2).await;
        assert_eq!(tx.dropped(), 2);
        assert!(tokio::time::timeout(WAIT, failures.recv()).await.is_err());
    }

    /// The same through the actor, which has the packets when the socket itself fails. If it can mend that, nothing is
    /// lost and the path is good; otherwise they are counted, and the path discoverer hears of the path: one
    /// through a relay server here, not the server's address (#68).
    #[tokio::test]
    async fn what_fails_through_the_actor_is_counted_and_told() {
        let setup = Setup::new().await;
        let mut failures = failures(&setup).await;
        let tx = sender(&setup).await;
        let ep = DynEndpoint::udp_relay(setup.peer.local_addr().unwrap(), 5);

        setup.direct.ask(Break { defunct: true }).await.unwrap();
        send_batch(&tx, &ep, &[20; 3], 0).await;
        for _ in 0..3 {
            assert!(receive(&setup.peer).await.is_some(), "a new socket sends");
        }
        assert_eq!(tx.dropped(), 0);
        assert!(tokio::time::timeout(WAIT, failures.recv()).await.is_err());

        setup.direct.ask(BreakForAWhile).await.unwrap();
        send_batch(&tx, &ep, &[20; 3], 3).await;
        tokio::time::sleep(REFUSED_FOR).await;
        send_batch(&tx, &ep, &[20; 3], 6).await;
        let told = tokio::time::timeout(ARRIVAL, failures.recv()).await;
        assert_eq!(told.expect("nobody was told"), Some(ep));
        assert_eq!(tx.dropped(), 6);
    }

    /// Refusals with a packet that went out between them are no reason to leave the path, however far apart they are
    /// (brianmacy/tailscale-rs#78).
    #[tokio::test]
    async fn refusals_for_a_moment_keep_the_path() {
        let setup = Setup::new().await;
        let mut failures = failures(&setup).await;
        let tx = sender(&setup).await;
        let ep = DynEndpoint::udp(setup.peer.local_addr().unwrap());
        for refused in 1..=3 {
            setup.direct.ask(BreakForAWhile).await.unwrap();
            send_batch(&tx, &ep, &[20], refused).await;
            setup.direct.ask(Mend).await.unwrap();
            send_batch(&tx, &ep, &[20], refused).await;
            assert!(receive(&setup.peer).await.is_some(), "it goes on");
            tokio::time::sleep(REFUSED_FOR).await;
        }
        assert_eq!(tx.dropped(), 3);
        assert!(tokio::time::timeout(WAIT, failures.recv()).await.is_err());
    }

    /// When nothing goes out on the direct path any more, the packets go through DERP at once, not only when the
    /// path's trust runs out; and directly again once that works (#68).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn traffic_leaves_a_path_that_cannot_send() {
        use crate::{
            dataplane::DroppedPackets,
            path_discoverer::{PathDiscoverer, PeerPath, PeerPaths},
            test_node::{ECHO_PORT, Relay, TestNode, free_port},
        };

        let relay = Relay::default();
        let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
        let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
        a.knows(&b);
        b.knows(&a);
        let socket = a.bind(1000).await;
        // Only one way: B's answers would go to A's broken socket until B's own trust in the path runs out.
        let at_b = b.bind(ECHO_PORT).await;
        // How long it takes until a packet arrives, with one each 20 ms.
        let arrival = async || {
            let start = Instant::now();
            let sending = async {
                loop {
                    let to = (b.address(), ECHO_PORT).into();
                    socket.send_to(to, b"hello").await.unwrap();
                    let packet = at_b.recv_from_bytes();
                    if let Ok(packet) =
                        tokio::time::timeout(Duration::from_millis(20), packet).await
                    {
                        packet.unwrap();
                        return start.elapsed();
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(30), sending)
                .await
                .expect("nothing arrives")
        };
        let env = a.env().await;
        let path = async || {
            let paths = env.ask::<PathDiscoverer, _>(None, PeerPaths, true).await;
            paths.unwrap().pop().map(|(_, path)| path)
        };
        let until_direct = async || {
            let waiting = async {
                while !matches!(path().await, Some(PeerPath::Direct(_))) {
                    arrival().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(30), waiting)
                .await
                .expect("no direct path");
        };
        until_direct().await;
        arrival().await;

        let dropped = async || a.runtime.ask(DroppedPackets).await.unwrap().0.to_underlay;
        let before = dropped().await;
        env.ask::<DirectActor, _>(None, BreakForAWhile, true)
            .await
            .unwrap();
        // Earlier packets may still come: one that is sent now has to arrive.
        while tokio::time::timeout(Duration::from_millis(20), at_b.recv_from_bytes())
            .await
            .is_ok()
        {}
        let took = arrival().await;
        // The path would be trusted for some seconds more. This leaves room for a busy machine.
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(matches!(path().await, Some(PeerPath::Relay(_))));
        assert!(dropped().await > before, "the drop is not counted");

        until_direct().await;
    }

    /// Returns a copy of the IPv4 socket, which keeps the port taken. A process that is being started has those.
    struct Copy;

    impl Message<Copy> for DirectActor {
        type Reply = io::Result<std::net::UdpSocket>;

        async fn handle(&mut self, _: Copy, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
            Ok(self.sock4.sock.as_fd().try_clone_to_owned()?.into())
        }
    }

    /// Reports what the actor receives.
    #[derive(kameo::Actor)]
    struct Reports(mpsc::UnboundedSender<IncomingStunMsg>);

    impl Message<IncomingStunMsg> for Reports {
        type Reply = ();

        async fn handle(&mut self, msg: IncomingStunMsg, _: &mut Context<Self, Self::Reply>) {
            self.0.send(msg).unwrap();
        }
    }

    /// Reports what the actor says about itself.
    #[derive(kameo::Actor)]
    struct News(
        mpsc::UnboundedSender<u16>,
        mpsc::UnboundedSender<Arc<[Endpoint]>>,
    );

    impl Message<LocalPort> for News {
        type Reply = ();

        async fn handle(&mut self, msg: LocalPort, _: &mut Context<Self, Self::Reply>) {
            self.0.send(msg.0).unwrap();
        }
    }

    impl Message<NewEndpoints> for News {
        type Reply = ();

        async fn handle(&mut self, msg: NewEndpoints, _: &mut Context<Self, Self::Reply>) {
            self.1.send(msg.0).unwrap();
        }
    }

    struct Setup {
        env: Env,
        direct: ActorRef<DirectActor>,
        received: mpsc::UnboundedReceiver<IncomingStunMsg>,
        peer: UdpSocket,
    }

    impl Setup {
        async fn new() -> Self {
            Self::with_port(0).await
        }

        async fn with_port(port: u16) -> Self {
            let env = Env::new(NodeState::generate());
            let (received_tx, received) = mpsc::unbounded_channel();
            let reports = Reports::spawn(Reports(received_tx));
            env.subscribe::<IncomingStunMsg>(&reports).await.unwrap();
            DataplaneActor::spawn(env.clone()).wait_for_startup().await;
            let direct = DirectActor::spawn((env.clone(), port));
            direct.wait_for_startup().await;

            Self {
                env,
                direct,
                received,
                peer: local_peer().await,
            }
        }

        /// Sends a message to the peer and returns the port from which it arrived, if it did.
        async fn send(&self) -> Option<u16> {
            self.send_to(&self.peer).await
        }

        async fn send_to(&self, peer: &UdpSocket) -> Option<u16> {
            self.send_within(peer, ARRIVAL).await
        }

        /// Whether nothing arrives at the peer. Waits only briefly, as that is the slow case.
        async fn sends_nothing_to(&self, peer: &UdpSocket) -> bool {
            self.send_within(peer, WAIT).await.is_none()
        }

        async fn send_within(&self, peer: &UdpSocket, wait: Duration) -> Option<u16> {
            let ep = DynEndpoint::udp(peer.local_addr().unwrap());
            let buf = Bytes::from_static(b"ping");
            self.direct
                .ask(SendDisco {
                    ep,
                    buf,
                    ty: MessageType::Ping,
                    asks: true,
                    peer: None,
                })
                .await
                .unwrap();
            let (msg, from) = receive_within(peer, wait).await?;
            assert_eq!(msg, b"ping");
            Some(from.port())
        }

        /// Whether a message from the peer arrives.
        async fn receives_from(&mut self, peer: &UdpSocket, to: SocketAddr) -> bool {
            // The dataplane passes on STUN messages without asking who sent them. One that came too late for an
            // earlier check must not count for this one.
            let (_, msg) = ts_netcheck::stun::new_txn();
            peer.send_to(&msg, to).await.unwrap();
            let this_one = async {
                while let Some(received) = self.received.recv().await {
                    if received.pkt[..] == msg[..] {
                        return true;
                    }
                }
                false
            };
            let came = tokio::time::timeout(ARRIVAL, this_one)
                .await
                .unwrap_or(false);
            // What a peer's path discoverer says once a pong shows that it was an answer.
            if came {
                self.answered(peer.local_addr().unwrap()).await;
            }
            came
        }

        /// As a peer's path discoverer does with a pong from `from` that answered a ping.
        async fn answered(&self, from: SocketAddr) {
            self.direct.ask(Answered(from, a_peer())).await.unwrap();
        }
    }

    /// How long a check waits for what should not come.
    const WAIT: Duration = Duration::from_millis(300);
    /// How long a check waits for what should come. A busy machine, like a CI runner while other tests run, can
    /// take much longer than usual.
    const ARRIVAL: Duration = Duration::from_secs(5);

    /// The port from which a message arrives at `peer`, in a few tries. A busy Mac loses some.
    async fn sends_in_a_few_tries(setup: &Setup, peer: &UdpSocket) -> Option<u16> {
        for _ in 0..5 {
            if let Some(from) = setup.send_to(peer).await {
                return Some(from);
            }
        }
        None
    }

    /// A peer's disco key.
    fn a_peer() -> DiscoPublicKey {
        ts_keys::DiscoKeyPair::random().public
    }

    /// Our answer to a ping that `peer` sent from there.
    #[cfg(target_os = "macos")]
    fn pong_to(addr: SocketAddr, peer: DiscoPublicKey) -> SendDisco {
        SendDisco {
            ep: DynEndpoint::udp(addr),
            ty: MessageType::Pong,
            buf: Bytes::from_static(b"pong"),
            asks: false,
            peer: Some(peer),
        }
    }

    /// With the buffers that our sockets have. The system's are too small for the larger tests: past them, it drops
    /// datagrams.
    async fn local_peer() -> UdpSocket {
        udp::bind(Ipv4Addr::LOCALHOST.into(), 0).unwrap()
    }

    async fn receive(sock: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
        receive_within(sock, ARRIVAL).await
    }

    /// What arrives at `sock` next, past the empty datagram that a new socket of ours sends first.
    async fn receive_within(sock: &UdpSocket, wait: Duration) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0; 64];
        let arrival = async {
            loop {
                let (len, from) = sock.recv_from(&mut buf).await.unwrap();
                if len > 0 {
                    return (buf[..len].to_vec(), from);
                }
            }
        };
        tokio::time::timeout(wait, arrival).await.ok()
    }

    /// Otherwise it would never end while packets come faster than they are read.
    #[tokio::test]
    async fn a_batch_has_a_limit() {
        // Empty datagrams too, which hold no bytes: they count as packets.
        for (size, packets) in [
            (0, MAX_BATCH),
            (10, MAX_BATCH),
            (9000, MAX_BATCH_BYTES / 9000),
        ] {
            let (sock, peer) = (Arc::new(local_peer().await), local_peer().await);
            let batch = Arc::new(udp::Batch::new(&sock));
            let mut received = udp_rx(sock.clone(), batch).boxed();
            // As many as the system has space for.
            for _ in 0..2 * packets {
                peer.send_to(&vec![0; size], sock.local_addr().unwrap())
                    .await
                    .unwrap();
            }
            // The system needs a moment for them. If it takes longer, the batches are smaller.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let batch = arrives(&sock, received.next()).await.unwrap();
            let batch = batch.unwrap().0.unwrap();
            let read = batch.values().map(Vec::len).sum::<usize>();
            assert!((1..=packets).contains(&read), "{read} packets");
        }
    }

    /// An error from the socket loses nothing that was read before it: it comes with the next batch.
    #[tokio::test]
    async fn what_was_read_is_kept_on_an_error() {
        use std::os::fd::OwnedFd;

        // Readable, with a connection waiting, but receiving from it fails.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let sock = std::net::UdpSocket::from(OwnedFd::from(listener));
        let sock = UdpSocket::from_std(sock).unwrap();
        sock.readable().await.unwrap();

        let from = SocketAddr::from((Ipv4Addr::LOCALHOST, 41641));
        let mut left = vec![(from, PacketMut::from(&[7u8; 100]))];
        let batch = udp::Batch::single();
        let mut buf = batch.buffer();
        receive_batch(&sock, &batch, &mut buf, &mut left)
            .await
            .unwrap_err();
        assert_eq!(left.len(), 1);
    }

    /// With GRO, one system call can read 32 times 64 KiB. A batch still keeps to the limits, and what was
    /// read past them comes in the next one, in order.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn joined_datagrams_keep_to_the_limit() {
        let (sock, peer) = (Arc::new(local_peer().await), local_peer().await);
        let batch = Arc::new(udp::Batch::new(&sock));
        let mut received = udp_rx(sock.clone(), batch).boxed();
        let packets = (0..200u16)
            .map(|i| {
                let mut p = vec![0; 1200];
                p[..2].copy_from_slice(&i.to_be_bytes());
                p
            })
            .collect::<Vec<_>>();
        udp::Batch::new(&peer)
            .send(
                &peer,
                &packets,
                sock.local_addr().unwrap(),
                &Default::default(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut all = vec![];
        let arrival = async {
            while all.len() < packets.len() {
                let batch = received.next().await.unwrap().0.unwrap();
                let read = batch.values().map(Vec::len).sum::<usize>();
                let bytes = batch.values().flatten().map(|p| p.len()).sum::<usize>();
                assert!(
                    read <= MAX_BATCH && bytes <= MAX_BATCH_BYTES,
                    "{read} packets, {bytes} bytes"
                );
                all.extend(numbers(&batch));
            }
        };
        if let Err(state) = arrives(&sock, arrival).await {
            let missing = (0..200).filter(|i| !all.contains(i)).collect::<Vec<_>>();
            panic!("{missing:?} are missing: {state}");
        }
        assert_eq!(all, (0..200).collect::<Vec<_>>());
    }

    /// Sends `n` datagrams to `sock`, each with its number, and waits for the system to have them.
    async fn numbered(sock: &UdpSocket, n: u16) {
        let peer = local_peer().await;
        for i in 0..n {
            peer.send_to(&i.to_be_bytes().repeat(600), sock.local_addr().unwrap())
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// The numbers of the datagrams in a batch, in order.
    fn numbers(batch: &ByPeerAddr) -> Vec<u16> {
        let packets = batch.values().exactly_one().ok().unwrap();
        packets
            .iter()
            .map(|p| {
                let p = p.as_ref();
                assert_eq!(p.len(), 1200);
                u16::from_be_bytes([p[0], p[1]])
            })
            .collect()
    }

    #[tokio::test]
    async fn datagrams_come_whole_and_in_order() {
        for batch in [udp::Batch::new, |_: &UdpSocket| udp::Batch::single()] {
            let sock = local_peer().await;
            let batch = batch(&sock);
            numbered(&sock, 64).await;
            let mut buf = batch.buffer();
            let mut left = vec![];
            let received = receive_batch(&sock, &batch, &mut buf, &mut left);
            let received = arrives(&sock, received).await.unwrap().unwrap();
            assert_eq!(numbers(&received), (0..64).collect::<Vec<_>>());
        }
    }

    /// What a batch costs on its way from the socket to the dataplane, which doesn't depend on the machine: the
    /// same few allocations whatever its size, and system calls only as the socket's way of receiving takes them,
    /// one more where the slab ends and one to find the socket empty (#35).
    #[tokio::test]
    async fn a_received_batch_costs_the_same_whatever_its_size() {
        for (name, batch) in [
            ("batched", udp::Batch::new as fn(&UdpSocket) -> udp::Batch),
            ("one at a time", |_: &UdpSocket| udp::Batch::single()),
        ] {
            let sock = local_peer().await;
            let batch = batch(&sock);
            let mut buf = batch.buffer();
            let mut costs = vec![];
            // The first makes the slab.
            for n in [16u16, 16, 64] {
                numbered(&sock, n).await;
                let (calls, allocations) = (udp::calls(), crate::counting_alloc::allocations());
                let mut left = vec![];
                let received = receive_batch(&sock, &batch, &mut buf, &mut left)
                    .await
                    .unwrap();
                costs.push((
                    n,
                    udp::calls() - calls,
                    crate::counting_alloc::allocations() - allocations,
                ));
                assert_eq!(numbers(&received), (0..n).collect::<Vec<_>>());
            }
            eprintln!("{name}: (packets, calls, allocations): {costs:?}");
            let (_, small, large) = (costs[0], costs[1], costs[2]);
            assert_eq!(small.2, large.2, "{name}: allocations grow with the batch");
            assert!(small.2 <= RECEIVED_BATCH, "{name}: {} allocations", small.2);
            #[cfg(target_os = "linux")]
            let most = if name == "batched" {
                64usize.div_ceil(udp::Batch::PER_CALL) + 2
            } else {
                64 + 1
            };
            #[cfg(not(target_os = "linux"))]
            let most = 64 + 1;
            assert!(large.1 <= most, "{name}: {} calls for 64", large.1);
        }
    }

    /// The most allocations that a received batch costs: the map by address and the vector for it.
    const RECEIVED_BATCH: usize = 2;

    /// With `recvmmsg`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn one_system_call_takes_several_datagrams() {
        let sock = local_peer().await;
        let batch = udp::Batch::new(&sock);
        numbered(&sock, 64).await;
        let (mut buf, mut into) = (batch.buffer(), vec![]);
        batch.try_recv(&sock, &mut buf, 64, &mut into).unwrap();
        assert_eq!(into.len(), udp::Batch::PER_CALL);
    }

    /// Keeps the actor busy, as opening a socket or a slow disco send does.
    struct Busy(Duration);

    impl Message<Busy> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, msg: Busy, _: &mut Context<Self, Self::Reply>) {
            tokio::time::sleep(msg.0).await;
        }
    }

    /// Received packets go to the dataplane past the actor, which neither waits for them nor holds them up.
    #[tokio::test]
    async fn packets_are_received_while_the_actor_is_busy() {
        let mut setup = Setup::new().await;
        let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
        setup.direct.tell(Busy(ARRIVAL * 2)).await.unwrap();

        let peer = local_peer().await;
        let to = (Ipv4Addr::LOCALHOST, port).into();
        assert!(setup.receives_from(&peer, to).await);
    }

    #[tokio::test]
    async fn a_closed_socket_is_replaced() {
        let mut setup = Setup::new().await;
        let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();

        setup.direct.ask(Break { defunct: true }).await.unwrap();
        // The message itself arrives too, and from the same port.
        assert_eq!(setup.send().await, Some(port));

        // Answers are received.
        let peer = local_peer().await;
        let to = (Ipv4Addr::LOCALHOST, port).into();
        assert!(setup.receives_from(&peer, to).await);

        // Not again and again, in case that it does not help.
        setup.direct.ask(Break { defunct: true }).await.unwrap();
        assert!(setup.sends_nothing_to(&setup.peer).await);
    }

    #[tokio::test]
    async fn the_port_is_kept_though_it_is_taken_for_a_moment() {
        let setup = Setup::new().await;
        let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
        let copy = setup.direct.ask(Copy).await.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(copy);
        });

        setup.direct.ask(Break { defunct: true }).await.unwrap();
        // Once: the send that meets the break sends again at once, and that this arrives is the point.
        assert_eq!(setup.send().await, Some(port));
    }

    /// The IPv4 socket as the tasks that send have it.
    struct SharedV4;

    impl Message<SharedV4> for DirectActor {
        type Reply = Option<Path>;

        async fn handle(&mut self, _: SharedV4, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
            current(&self.receiving.paths).v4.clone()
        }
    }

    /// A send that is under way when its socket is replaced lets go of it, as the sending task does, so the new
    /// socket gets the port. A send to a peer on this machine can't be made to block, so this holds the socket
    /// as one that blocks would.
    #[tokio::test]
    async fn a_send_under_way_lets_go_of_a_replaced_socket() {
        let setup = Setup::new().await;
        let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
        let stuck = setup.direct.ask(SharedV4).await.unwrap().unwrap();
        let replaced = stuck.replaced.clone();
        let sending = tokio::spawn(async move {
            stuck.replaced.cancelled().await;
            drop(stuck);
        });

        setup.direct.ask(Break { defunct: true }).await.unwrap();
        // Once: the send that meets the break sends again at once, and that this arrives is the point.
        assert_eq!(setup.send().await, Some(port));
        assert!(replaced.is_cancelled());
        sending.await.unwrap();
        let now = setup.direct.ask(SharedV4).await.unwrap().unwrap();
        assert!(
            !now.replaced.is_cancelled(),
            "the new socket's is cancelled"
        );
    }

    /// The tasks that send and receive are gone when the actor is, and the port is free at once.
    #[tokio::test]
    async fn a_stopped_actor_leaves_its_port_free() {
        let setup = Setup::new().await;
        let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
        setup.direct.stop_gracefully().await.unwrap();
        setup.direct.wait_for_shutdown().await;
        std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
    }

    /// A socket on a port that no other test gets by chance, because systems choose higher ones.
    async fn peer_on_low_port() -> (UdpSocket, u16) {
        loop {
            let port = rand::random_range(20_000..30_000);
            if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await {
                return (sock, port);
            }
        }
    }

    async fn free_port() -> u16 {
        peer_on_low_port().await.1
    }

    #[tokio::test]
    async fn the_preferred_port_is_used() {
        let port = free_port().await;
        let setup = Setup::with_port(port).await;
        assert_eq!(sends_in_a_few_tries(&setup, &setup.peer).await, Some(port));

        // IPv6 has the same one.
        let peer = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        assert_eq!(sends_in_a_few_tries(&setup, &peer).await, Some(port));

        setup.direct.ask(Break { defunct: true }).await.unwrap();
        // Once: the send that meets the break sends again at once, and that this arrives is the point.
        assert_eq!(setup.send().await, Some(port));
    }

    #[tokio::test]
    async fn a_taken_port_is_used_later() {
        let (other, port) = peer_on_low_port().await;
        let setup = Setup::with_port(port).await;
        let instead = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
        assert_ne!(instead, port);

        drop(other);
        setup.direct.ask(Break { defunct: true }).await.unwrap();
        // Once: the send that meets the break sends again at once, and that this arrives is the point.
        assert_eq!(setup.send().await, Some(port));
    }

    async fn next<T>(news: &mut mpsc::UnboundedReceiver<T>) -> Option<T> {
        let next = tokio::time::timeout(Duration::from_secs(5), news.recv());
        next.await.expect("no news")
    }

    #[tokio::test]
    async fn others_hear_the_port_and_the_mapped_address() {
        let (other, port) = peer_on_low_port().await;
        let setup = Setup::with_port(port).await;
        let (ports_tx, mut ports) = mpsc::unbounded_channel();
        let (endpoints_tx, mut endpoints) = mpsc::unbounded_channel();
        let news = News::spawn(News(ports_tx, endpoints_tx));
        setup.env.subscribe::<LocalPort>(&news).await.unwrap();
        setup.env.subscribe::<NewEndpoints>(&news).await.unwrap();
        assert_eq!(
            next(&mut ports).await,
            sends_in_a_few_tries(&setup, &setup.peer).await
        );
        drop(other);
        setup.direct.ask(Break { defunct: true }).await.unwrap();
        assert_eq!(sends_in_a_few_tries(&setup, &setup.peer).await, Some(port));
        assert_eq!(next(&mut ports).await, Some(port));

        // Our own address can be the same.
        let network = Arc::new(test_util::network(&["1.2.3.4/24"]));
        setup.direct.ask(network).await.unwrap();
        let external = SocketAddrV4::new([1, 2, 3, 4].into(), port);
        let endpoint = |ty| Endpoint {
            endpoint: external.into(),
            ty,
        };
        assert_eq!(
            *next(&mut endpoints).await.unwrap(),
            [endpoint(EndpointType::Unknown)]
        );
        for (external, ty) in [
            (Some(external), EndpointType::PortMapped),
            (None, EndpointType::Unknown),
        ] {
            let mapped = PortMapped {
                external,
                ..Default::default()
            };
            setup.direct.ask(mapped).await.unwrap();
            assert_eq!(*next(&mut endpoints).await.unwrap(), [endpoint(ty)]);
        }
    }

    /// Stands in for the runtime, which starts the actor again after a crash.
    #[derive(kameo::Actor)]
    struct Supervisor;

    struct Crash;

    impl Message<Crash> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, _: Crash, _: &mut Context<Self, Self::Reply>) {
            panic!("crash on purpose");
        }
    }

    #[tokio::test]
    async fn the_port_survives_a_crash() {
        let env = Env::new(NodeState::generate());
        DataplaneActor::spawn(env.clone()).wait_for_startup().await;
        let supervisor = Supervisor::spawn(Supervisor);
        let port = free_port().await;
        let direct = DirectActor::supervise(&supervisor, (env, port))
            .spawn()
            .await;
        direct.wait_for_startup().await;
        assert!(direct.ask(Crash).await.is_err());

        let peer = local_peer().await;
        let ep = DynEndpoint::udp(peer.local_addr().unwrap());
        let mut answer = None;
        for _ in 0..20 {
            let buf = Bytes::from_static(b"ping");
            // Fails until the new one has started.
            let _sent = direct
                .ask(SendDisco {
                    ep: ep.clone(),
                    buf,
                    ty: MessageType::Ping,
                    asks: true,
                    peer: None,
                })
                .await;
            answer = receive(&peer).await;
            if answer.is_some() {
                break;
            }
        }
        assert_eq!(answer.unwrap().1.port(), port);
    }

    #[cfg(target_os = "macos")]
    mod macos {
        use std::process::Command;

        use super::*;
        use crate::test_util;

        /// The addresses that have a socket of their own.
        struct Repaired;

        impl Message<Repaired> for DirectActor {
            type Reply = Vec<SocketAddr>;

            async fn handle(
                &mut self,
                _: Repaired,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                let open = |repair: &Repair| repair.socket().is_some();
                let repaired = self.repairs.iter().filter(|(_, repair)| open(repair));
                repaired.map(|(&addr, _)| addr).collect()
            }
        }

        fn addr(sock: &UdpSocket) -> SocketAddr {
            sock.local_addr().unwrap()
        }

        /// Keeps the actor busy until the sender is dropped.
        struct Stall(tokio::sync::oneshot::Receiver<()>);

        impl Message<Stall> for DirectActor {
            type Reply = ();

            async fn handle(&mut self, msg: Stall, _: &mut Context<Self, Self::Reply>) {
                drop(msg.0.await);
            }
        }

        /// How many addresses are kept track of because they have not answered.
        struct Silenced;

        impl Message<Silenced> for DirectActor {
            type Reply = usize;

            async fn handle(
                &mut self,
                _: Silenced,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                self.silent.len()
            }
        }

        /// Lets time pass for the actor, but not while the test waits for packets.
        async fn later(time: Duration) {
            tokio::time::pause();
            tokio::time::advance(time).await;
            tokio::time::resume();
        }

        async fn ping(setup: &Setup, to: SocketAddr) {
            let ep = DynEndpoint::udp(to);
            let buf = Bytes::from_static(b"ping");
            setup
                .direct
                .ask(SendDisco {
                    ep,
                    buf,
                    ty: MessageType::Ping,
                    asks: true,
                    peer: None,
                })
                .await
                .unwrap();
        }

        async fn repaired(setup: &Setup) -> Vec<SocketAddr> {
            let mut repaired = setup.direct.ask(Repaired).await.unwrap();
            repaired.sort();
            repaired
        }

        /// The busy addresses with a socket of their own.
        struct BusyOpen;

        impl Message<BusyOpen> for DirectActor {
            type Reply = Vec<SocketAddr>;

            async fn handle(
                &mut self,
                _: BusyOpen,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                let mut open: Vec<_> = self
                    .busy
                    .iter()
                    .filter(|(_, socket)| socket.is_some())
                    .map(|(&addr, _)| addr)
                    .collect();
                open.sort();
                open
            }
        }

        /// How many looks at idle sockets the actor has taken.
        struct Looks;

        impl Message<Looks> for DirectActor {
            type Reply = usize;

            async fn handle(
                &mut self,
                _: Looks,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                self.looks
            }
        }

        /// Waits for the actor's own first look at idle sockets, which it takes as it starts: the next comes only
        /// after REPAIR_CHECK_INTERVAL.
        async fn after_the_first_look(setup: &Setup) {
            let wait = async {
                while setup.direct.ask(Looks).await.unwrap() == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(ARRIVAL, wait)
                .await
                .expect("the actor took no look at idle sockets");
        }

        /// Whether an address counts as a peer's.
        struct IsProven(SocketAddr);

        impl Message<IsProven> for DirectActor {
            type Reply = bool;

            async fn handle(
                &mut self,
                IsProven(addr): IsProven,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                self.is_proven(addr)
            }
        }

        /// How many addresses count as peers'.
        struct ProvenCount;

        impl Message<ProvenCount> for DirectActor {
            type Reply = usize;

            async fn handle(
                &mut self,
                _: ProvenCount,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                self.proven.len()
            }
        }

        /// The busy addresses that have no socket of their own until the next look at idle ones.
        struct BusyNone;

        impl Message<BusyNone> for DirectActor {
            type Reply = Vec<SocketAddr>;

            async fn handle(
                &mut self,
                _: BusyNone,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                let mut none: Vec<_> = self
                    .busy
                    .iter()
                    .filter(|(_, socket)| socket.is_none())
                    .map(|(&addr, _)| addr)
                    .collect();
                none.sort();
                none
            }
        }

        /// Makes sends from a busy address's own socket fail.
        struct BreakBusy(SocketAddr);

        impl Message<BreakBusy> for DirectActor {
            type Reply = ();

            async fn handle(&mut self, msg: BreakBusy, _: &mut Context<Self, Self::Reply>) {
                let socket = self.busy[&msg.0].as_ref().unwrap();
                let fd = socket.sock.as_fd().try_clone_to_owned().unwrap();
                TcpStream::from(fd).shutdown(Shutdown::Write).unwrap();
            }
        }

        const DATAGRAM: usize = 1000;

        /// Sends `count` datagrams to `peer` in batches of 64, and returns the port from which they all arrived.
        async fn flood(
            tx: &ts_dataplane::queue::Tx<ToUnderlay>,
            peer: &UdpSocket,
            count: usize,
        ) -> u16 {
            let to = DynEndpoint::udp(addr(peer));
            let reading = async {
                let mut buf = [0; 2 * DATAGRAM];
                let mut ports = HashSet::new();
                let mut came = 0;
                while came < count {
                    let (len, from) = peer.recv_from(&mut buf).await.unwrap();
                    // Not the empty datagram that a new socket of ours sends first.
                    if len > 0 {
                        came += 1;
                    }
                    ports.insert(from.port());
                }
                ports
            };
            let sending = async {
                for start in (0..count).step_by(64) {
                    let n = 64.min(count - start);
                    let pkts = (0..n)
                        .map(|_| PacketMut::from(&[7; DATAGRAM][..]))
                        .collect();
                    tx.send((to.clone(), pkts)).await.unwrap();
                }
            };
            let (ports, ()) =
                tokio::time::timeout(ARRIVAL, async { tokio::join!(reading, sending) })
                    .await
                    .expect("all arrive");
            assert_eq!(ports.len(), 1, "{ports:?}");
            ports.into_iter().next().unwrap()
        }

        /// Waits until the busy addresses with a socket of their own are these.
        async fn busy_are(setup: &Setup, expected: &[SocketAddr]) {
            let wait = async {
                while setup.direct.ask(BusyOpen).await.unwrap() != expected {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(ARRIVAL, wait)
                .await
                .expect("not the busy addresses expected");
        }

        /// An address that we send much gets a socket of its own, on the same port, from which its packets go and
        /// to which its packets come.
        #[tokio::test]
        async fn a_busy_address_gets_a_socket_of_its_own() {
            let mut setup = Setup::new().await;
            let tx = sender(&setup).await;
            let peer = local_peer().await;
            let port = flood(&tx, &peer, 100).await;
            assert!(
                setup.direct.ask(BusyOpen).await.unwrap().is_empty(),
                "not busy yet"
            );

            flood(&tx, &peer, BUSY_BYTES.div_ceil(DATAGRAM)).await;
            busy_are(&setup, &[addr(&peer)]).await;
            assert_eq!(flood(&tx, &peer, 1000).await, port);
            let us = SocketAddr::new(addr(&peer).ip(), port);
            assert!(setup.receives_from(&peer, us).await);
            let paths = current(&setup.direct.ask(Sending).await.unwrap());
            assert!(
                paths.own.contains_key(&addr(&peer)),
                "the sending task has it"
            );
        }

        /// The port of the actor's IPv4 socket.
        async fn our_port(setup: &Setup) -> u16 {
            let paths = current(&setup.direct.ask(Sending).await.unwrap());
            paths.v4.as_ref().unwrap().sock.local_addr().unwrap().port()
        }

        /// Waits until the sending task has a socket of its own for `addr`.
        async fn sent_from_its_own(setup: &Setup, addr: SocketAddr) {
            let wait = async {
                while !current(&setup.direct.ask(Sending).await.unwrap())
                    .own
                    .contains_key(&addr)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(ARRIVAL, wait)
                .await
                .expect("the sending task doesn't have its socket");
        }

        /// A peer's address that sends us much gets a socket of its own at once, also if we don't send to it, as in
        /// a one-way flow: so its flood fills that socket's buffer and not the shared one, which everyone else's
        /// packets come to. The socket sends it an empty datagram first, so that a Mac that blocks all incoming
        /// connections takes what comes next for answers (#67). Before, it waited on the shared socket until we
        /// sent to it, and one-way UDP lost about 5 %.
        #[tokio::test]
        async fn a_peers_address_that_sends_much_gets_a_socket_of_its_own_at_once() {
            let setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let peer = local_peer().await;
            setup
                .direct
                .ask(Answered(addr(&peer), a_peer()))
                .await
                .unwrap();
            let busy = BusyAddress {
                addr: addr(&peer),
                we_send: false,
            };
            setup.direct.ask(busy).await.unwrap();
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);
            sent_from_its_own(&setup, addr(&peer)).await;
            assert!(an_empty_datagram_from(&peer, our_port(&setup).await).await);
        }

        /// The same for an address from which a peer pinged us, and which we answered there, but which none of our
        /// pings went to lately: as when each side takes another way to the other, and we ping only the way that we
        /// send. Before, it counted as a stranger's after a minute, and its quiet socket would drop its flood and
        /// the peer's pings behind a firewall that blocks all incoming connections.
        #[tokio::test]
        async fn an_address_that_a_peer_pinged_us_from_gets_a_socket_that_sends_first() {
            let setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let peer = local_peer().await;
            setup
                .direct
                .ask(pong_to(addr(&peer), a_peer()))
                .await
                .unwrap();
            let busy = BusyAddress {
                addr: addr(&peer),
                we_send: false,
            };
            setup.direct.ask(busy).await.unwrap();
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);
            sent_from_its_own(&setup, addr(&peer)).await;
            assert!(an_empty_datagram_from(&peer, our_port(&setup).await).await);
        }

        /// A peer that pings us from more addresses than count as one peer's takes the place of its own oldest,
        /// not of another peer's.
        #[tokio::test]
        async fn a_peer_with_many_addresses_leaves_another_peers_proven() {
            let setup = Setup::new().await;
            let (one, many) = (a_peer(), a_peer());
            let ones = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
            setup.direct.ask(pong_to(ones, one)).await.unwrap();
            for port in 2..2 + 2 * MAX_PROVEN as u16 {
                let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                setup.direct.ask(pong_to(at, many)).await.unwrap();
            }
            assert!(setup.direct.ask(IsProven(ones)).await.unwrap());
            assert_eq!(
                setup.direct.ask(ProvenCount).await.unwrap(),
                1 + MAX_PROVEN_PER_PEER
            );
        }

        /// A stranger's address that sends us much gets a quiet socket of its own, which never sends to it: so its
        /// flood fills that socket's buffer, or a Mac that blocks all incoming connections drops it, and it gets no
        /// answer from us. Once we send to it, or a peer answers our ping from there, it gets a new socket, which
        /// sends first. Before, it stayed on the shared socket, and a peer's pings during its flood had a p99 5
        /// times as long.
        #[tokio::test]
        async fn a_strangers_address_that_sends_much_gets_a_quiet_socket() {
            for proven in [false, true] {
                let setup = Setup::new().await;
                after_the_first_look(&setup).await;
                let port = our_port(&setup).await;
                let stranger = local_peer().await;
                let busy = BusyAddress {
                    addr: addr(&stranger),
                    we_send: false,
                };
                setup.direct.ask(busy).await.unwrap();
                assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&stranger)]);
                let paths = current(&setup.direct.ask(Sending).await.unwrap());
                assert!(!paths.own.contains_key(&addr(&stranger)), "it is sent from");
                assert!(paths.waiting.contains(&addr(&stranger)), "it isn't watched");
                assert!(
                    receive_within(&stranger, WAIT).await.is_none(),
                    "it got an answer"
                );

                // Kept to the end: once it is dropped, the sending task stops, and with it the actor.
                let tx = sender(&setup).await;
                if proven {
                    setup
                        .direct
                        .ask(Answered(addr(&stranger), a_peer()))
                        .await
                        .unwrap();
                } else {
                    flood(&tx, &stranger, 1).await;
                }
                sent_from_its_own(&setup, addr(&stranger)).await;
                assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&stranger)]);
                assert!(an_empty_datagram_from(&stranger, port).await);
            }
        }

        /// The sending task sends to an address with a socket of its own, a repaired one too, without the
        /// actor. Before, a repaired address's packets went through the actor one at a time, here 300 ms each.
        #[tokio::test]
        async fn an_own_socket_is_sent_from_without_the_actor() {
            let setup = Setup::new().await;
            let peer = local_peer().await;
            let port = setup.send_to(&peer).await.unwrap();
            assert_eq!(setup.send_to(&peer).await, Some(port));
            later(SILENT_TIME).await;
            assert_eq!(setup.send_to(&peer).await, Some(port));
            assert_eq!(repaired(&setup).await, [addr(&peer)]);

            let tx = sender(&setup).await;
            setup
                .direct
                .ask(Crawl(Duration::from_millis(300)))
                .await
                .unwrap();
            assert_eq!(flood(&tx, &peer, 640).await, port);
        }

        /// A socket of its own that is no longer used is closed, and what comes after goes from the shared one.
        #[tokio::test]
        async fn an_idle_busy_socket_is_closed() {
            let setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let tx = sender(&setup).await;
            let peer = local_peer().await;
            let port = flood(&tx, &peer, BUSY_BYTES.div_ceil(DATAGRAM)).await;
            busy_are(&setup, &[addr(&peer)]).await;

            // Used since the last look, which the actor also takes every REPAIR_CHECK_INTERVAL; then not.
            assert_eq!(flood(&tx, &peer, 100).await, port);
            setup.direct.ask(CloseIdle).await.unwrap();
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);
            setup.direct.ask(CloseIdle).await.unwrap();
            assert!(setup.direct.ask(BusyOpen).await.unwrap().is_empty());
            assert_eq!(flood(&tx, &peer, 100).await, port);
        }

        /// No more than MAX_BUSY addresses have one.
        #[tokio::test]
        async fn busy_sockets_have_a_limit() {
            let setup = Setup::new().await;
            let mut peers = vec![];
            for _ in 0..=MAX_BUSY {
                let peer = local_peer().await;
                let busy = BusyAddress {
                    addr: addr(&peer),
                    we_send: true,
                };
                setup.direct.ask(busy).await.unwrap();
                peers.push(peer);
            }
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap().len(), MAX_BUSY);
        }

        /// Strangers' sockets take only free places, and make room for a peer's address or one that we send to;
        /// a stranger that finds none waits. Before, a stranger got no socket at all.
        #[tokio::test]
        async fn strangers_make_room_for_peers_and_addresses_we_send_to() {
            let setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let busy = |peer: &UdpSocket, we_send| BusyAddress {
                addr: addr(peer),
                we_send,
            };
            let mut strangers = vec![];
            for _ in 0..MAX_BUSY {
                let stranger = local_peer().await;
                setup.direct.ask(busy(&stranger, false)).await.unwrap();
                strangers.push(stranger);
            }
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap().len(), MAX_BUSY);

            let late = local_peer().await;
            setup.direct.ask(busy(&late, false)).await.unwrap();
            assert!(
                !setup
                    .direct
                    .ask(BusyOpen)
                    .await
                    .unwrap()
                    .contains(&addr(&late))
            );
            let paths = current(&setup.direct.ask(Sending).await.unwrap());
            assert!(paths.waiting.contains(&addr(&late)), "it doesn't wait");

            let ours = local_peer().await;
            setup.direct.ask(busy(&ours, true)).await.unwrap();
            let peers = local_peer().await;
            setup
                .direct
                .ask(Answered(addr(&peers), a_peer()))
                .await
                .unwrap();
            setup.direct.ask(busy(&peers, false)).await.unwrap();
            let open = setup.direct.ask(BusyOpen).await.unwrap();
            assert_eq!(open.len(), MAX_BUSY);
            assert!(open.contains(&addr(&ours)) && open.contains(&addr(&peers)));
            let strangers_open = strangers.iter().filter(|s| open.contains(&addr(s)));
            assert_eq!(strangers_open.count(), MAX_BUSY - 2);
        }

        /// An address that the first datagram can't be sent to, as the Mac's own addresses other than the loopback
        /// behind a firewall that blocks all incoming connections, stays on the shared socket, and isn't tried
        /// again until the next look at idle sockets. Here a broadcast, which a socket may not send to, but may be
        /// connected to: a stranger's quiet socket opens, and its replacement fails.
        #[tokio::test]
        async fn an_address_that_the_first_send_fails_to_stays_on_the_shared_socket() {
            let setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let broadcast = SocketAddr::from((Ipv4Addr::BROADCAST, 9));
            let busy = |we_send| BusyAddress {
                addr: broadcast,
                we_send,
            };
            setup.direct.ask(busy(false)).await.unwrap();
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [broadcast]);
            for _ in 0..2 {
                setup.direct.ask(busy(true)).await.unwrap();
                assert!(setup.direct.ask(BusyOpen).await.unwrap().is_empty());
                assert_eq!(setup.direct.ask(BusyNone).await.unwrap(), [broadcast]);
                let paths = current(&setup.direct.ask(Sending).await.unwrap());
                assert!(!paths.own.contains_key(&broadcast));
                assert!(
                    !paths.waiting.contains(&broadcast),
                    "the sending task asks again"
                );
            }
            setup.direct.ask(CloseIdle).await.unwrap();
            assert!(setup.direct.ask(BusyNone).await.unwrap().is_empty());
        }

        /// Whether an empty datagram comes to `peer` from our `port`, past anything else.
        async fn an_empty_datagram_from(peer: &UdpSocket, port: u16) -> bool {
            let mut buf = [0; 2 * DATAGRAM];
            let empty = async {
                loop {
                    let (len, from) = peer.recv_from(&mut buf).await.unwrap();
                    if len == 0 {
                        return from.port() == port;
                    }
                }
            };
            tokio::time::timeout(ARRIVAL, empty).await.unwrap_or(false)
        }

        /// Only so many addresses are counted at a time, so that a flood from ever new addresses keeps nothing for
        /// each; an address counted first still becomes busy.
        #[test]
        fn the_byte_count_has_a_limit() {
            let mut recent = Recent::new();
            let first: SocketAddr = "192.0.2.1:1".parse().unwrap();
            assert!(!recent.add(first, 1));
            for port in 0..4 * MAX_COUNTED {
                let other = SocketAddr::from(([198, 51, 100, 1], u16::try_from(port).unwrap()));
                assert!(!recent.add(other, BUSY_BYTES - 1));
            }
            assert_eq!(recent.bytes.len(), MAX_COUNTED);
            assert!(recent.add(first, BUSY_BYTES));
        }

        /// A peer that only sends to us since it got its socket uses it too, and keeps it. Before, the look at
        /// idle sockets closed it, with what waited in it, as we hadn't sent from it (#41).
        #[tokio::test]
        async fn what_comes_keeps_a_socket_in_use() {
            let mut setup = Setup::new().await;
            after_the_first_look(&setup).await;
            let peer = local_peer().await;
            let port = setup.send_to(&peer).await.unwrap();
            let us = SocketAddr::new(addr(&peer).ip(), port);
            let busy = BusyAddress {
                addr: addr(&peer),
                we_send: true,
            };
            setup.direct.ask(busy).await.unwrap();
            busy_are(&setup, &[addr(&peer)]).await;
            setup.direct.ask(CloseIdle).await.unwrap();

            // A keepalive, which comes to its own socket.
            let keepalive = ts_netcheck::stun::new_txn().1.to_vec();
            peer.send_to(&keepalive, us).await.unwrap();
            let arrived =
                async { while setup.received.recv().await.unwrap().pkt[..] != keepalive[..] {} };
            tokio::time::timeout(ARRIVAL, arrived)
                .await
                .expect("it arrives");
            setup.direct.ask(CloseIdle).await.unwrap();
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);

            // Nothing more: then it is idle.
            setup.direct.ask(CloseIdle).await.unwrap();
            assert!(setup.direct.ask(BusyOpen).await.unwrap().is_empty());
        }

        /// A datagram too long for the path doesn't close its socket: the rest go from it, and so does what
        /// comes next. Before, any error closed it until the next look at idle ones (#41).
        #[tokio::test]
        async fn a_datagram_too_long_keeps_the_socket() {
            let setup = Setup::new().await;
            let tx = sender(&setup).await;
            let peer = local_peer().await;
            let port = flood(&tx, &peer, BUSY_BYTES.div_ceil(DATAGRAM)).await;
            busy_are(&setup, &[addr(&peer)]).await;

            let pkts = vec![
                PacketMut::from(&[1; 100][..]),
                PacketMut::from(&[2; 70_000][..]),
                PacketMut::from(&[3; 100][..]),
            ];
            tx.send((DynEndpoint::udp(addr(&peer)), pkts))
                .await
                .unwrap();
            let mut buf = [0; 2000];
            for first in [1, 3] {
                let (n, from) = loop {
                    let (n, from) = tokio::time::timeout(ARRIVAL, peer.recv_from(&mut buf))
                        .await
                        .expect("it arrives")
                        .unwrap();
                    // Past the empty datagram that its socket sent first.
                    if n > 0 {
                        break (n, from);
                    }
                };
                assert_eq!((buf[0], n, from.port()), (first, 100, port));
            }
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);
            assert_eq!(flood(&tx, &peer, 100).await, port);
        }

        /// When its own socket fails, what goes to the address goes from the shared one, and the socket is closed.
        #[tokio::test]
        async fn a_failed_busy_socket_falls_back_to_the_shared_one() {
            let setup = Setup::new().await;
            let tx = sender(&setup).await;
            let peer = local_peer().await;
            let port = flood(&tx, &peer, BUSY_BYTES.div_ceil(DATAGRAM)).await;
            busy_are(&setup, &[addr(&peer)]).await;

            setup.direct.ask(BreakBusy(addr(&peer))).await.unwrap();
            assert_eq!(flood(&tx, &peer, 100).await, port);
            assert!(setup.direct.ask(BusyOpen).await.unwrap().is_empty());
        }

        /// What a peer sends while its packets move to the new socket is not lost: some come from the shared
        /// one, the rest from its own.
        #[tokio::test]
        async fn nothing_is_lost_while_a_peer_moves_to_its_own_socket() {
            let mut setup = Setup::new().await;
            let peer = local_peer().await;
            let port = setup.send_to(&peer).await.unwrap();
            let us = SocketAddr::new(addr(&peer).ip(), port);
            const COUNT: usize = 2000;
            let messages: Vec<_> = (0..COUNT)
                .map(|_| ts_netcheck::stun::new_txn().1.to_vec())
                .collect();
            let mut arrivals = Arriving::new(&messages);
            for (i, msg) in messages.iter().enumerate() {
                peer.send_to(msg, us).await.unwrap();
                if i == COUNT / 2 {
                    let busy = BusyAddress {
                        addr: addr(&peer),
                        we_send: true,
                    };
                    setup.direct.ask(busy).await.unwrap();
                }
                arrivals.all_but(UNDER_WAY, i + 1, &mut setup).await;
            }
            arrivals.all_but(0, COUNT, &mut setup).await;
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [addr(&peer)]);
        }

        /// On a Mac that blocks all incoming connections, what a peer floods us with from an address that we
        /// don't send to keeps coming: its socket of its own sends to it first, so the system takes the rest for
        /// answers (#67). Before .38, that socket never sent, and nothing more came.
        #[tokio::test]
        async fn behind_a_firewall_a_peers_flood_keeps_coming() {
            flood_behind_a_firewall(Proof::Answered).await;
        }

        /// The same where the peer pinged us from there, and we answered, but our pings go elsewhere.
        #[tokio::test]
        async fn behind_a_firewall_the_flood_of_a_peer_that_pinged_us_keeps_coming() {
            flood_behind_a_firewall(Proof::Pinged).await;
        }

        /// On such a Mac, what a stranger floods us with from an address that we sent to once stops at its quiet
        /// socket, which the system lets nothing in on, and what everyone else sends to the shared socket comes as
        /// before. Once we send to it, it gets a new socket, whose first datagram lets the rest in. Before, all of
        /// its flood came to the shared socket.
        #[tokio::test]
        async fn behind_a_firewall_a_strangers_flood_stops_until_we_send_to_it() {
            flood_behind_a_firewall(Proof::None).await;
        }

        /// What shows that an address is a peer's.
        #[derive(PartialEq)]
        enum Proof {
            /// A pong to our ping from there.
            Answered,
            /// A ping from there, which we answered.
            Pinged,
            None,
        }

        /// Over this Mac's own address, as the firewall lets everything through on the loopback; where it doesn't
        /// block incoming connections, as on GitHub's Macs, this says so and checks nothing.
        async fn flood_behind_a_firewall(proof: Proof) {
            let Some(ip) = an_address_the_firewall_guards() else {
                return;
            };
            let mut setup = Setup::new().await;
            let us = SocketAddr::new(ip, our_port(&setup).await);

            // What we send first reaches nobody, as the other hasn't sent to us: so it answers from a socket of its
            // own, which sends first, as a repaired one of ours does.
            let shared = udp::bind(ip, 0).unwrap();
            let them = addr(&shared);
            let tx = sender(&setup).await;
            let first = vec![PacketMut::from(&[7; DATAGRAM][..])];
            tx.send((DynEndpoint::udp(them), first)).await.unwrap();
            tokio::time::sleep(WAIT).await;
            let other = udp::connect_from(&shared, us, true).unwrap();
            match proof {
                Proof::Answered => setup.direct.ask(Answered(them, a_peer())).await.unwrap(),
                Proof::Pinged => setup.direct.ask(pong_to(them, a_peer())).await.unwrap(),
                Proof::None => {}
            }

            let keepalives = |count| -> Vec<Vec<u8>> {
                (0..count)
                    .map(|_| ts_netcheck::stun::new_txn().1.to_vec())
                    .collect()
            };
            // Half of them come after the receiving task says that it sends much.
            let flood = keepalives(2000);
            let mut arrivals = Arriving::new(&flood);
            for (i, msg) in flood.iter().enumerate() {
                other.send(msg).await.unwrap();
                if i == flood.len() / 2 {
                    let busy = BusyAddress {
                        addr: them,
                        we_send: false,
                    };
                    setup.direct.ask(busy).await.unwrap();
                }
                if proof != Proof::None {
                    arrivals.all_but(UNDER_WAY, i + 1, &mut setup).await;
                } else if i % 50 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(setup.direct.ask(BusyOpen).await.unwrap(), [them]);
            if proof != Proof::None {
                arrivals.all_but(0, flood.len(), &mut setup).await;
                return;
            }
            let arrived = arrived_of(&mut setup, &flood).await;
            assert!(
                arrived < flood.len() * 3 / 4,
                "{arrived} of {} arrived",
                flood.len()
            );

            // We send to it: now it gets a new socket, and what it sends right after comes.
            let next = vec![PacketMut::from(&[7; DATAGRAM][..])];
            tx.send((DynEndpoint::udp(them), next)).await.unwrap();
            sent_from_its_own(&setup, them).await;
            let after = keepalives(200);
            let mut arrivals = Arriving::new(&after);
            for (i, msg) in after.iter().enumerate() {
                other.send(msg).await.unwrap();
                arrivals.all_but(UNDER_WAY, i + 1, &mut setup).await;
            }
            arrivals.all_but(0, after.len(), &mut setup).await;
        }

        /// How many of `sent` come to the actor's sockets until nothing more comes for a moment.
        async fn arrived_of(setup: &mut Setup, sent: &[Vec<u8>]) -> usize {
            let sent: HashSet<_> = sent.iter().cloned().collect();
            let mut seen = HashSet::new();
            while let Ok(Some(msg)) = tokio::time::timeout(WAIT, setup.received.recv()).await {
                if sent.contains(&msg.pkt[..]) {
                    seen.insert(msg.pkt.to_vec());
                }
            }
            seen.len()
        }

        /// How many messages of a flood are under way at most where all of them have to arrive. The bus drops what an
        /// actor doesn't take in time, here the one that tells the test, and a busy Mac's loopback loses some of what is
        /// sent faster than it is read.
        const UNDER_WAY: usize = 50;

        /// Which of a flood's messages have come to the actor's sockets.
        struct Arriving<'a> {
            sent: &'a [Vec<u8>],
            missing: HashSet<&'a [u8]>,
        }

        impl<'a> Arriving<'a> {
            fn new(sent: &'a [Vec<u8>]) -> Self {
                let missing = sent.iter().map(Vec::as_slice).collect();
                Self { sent, missing }
            }

            /// Waits until all but `under_way` of the first `count` have come.
            async fn all_but(&mut self, under_way: usize, count: usize, setup: &mut Setup) {
                let to_come = self.sent.len() - count;
                while self.missing.len() > to_come + under_way {
                    let Ok(msg) = tokio::time::timeout(ARRIVAL, setup.received.recv()).await else {
                        let sent = self.sent[..count].iter();
                        let lost = sent.positions(|msg| self.missing.contains(&msg[..]));
                        panic!(
                            "of {count} sent, these didn't arrive: {:?}",
                            lost.collect::<Vec<_>>()
                        );
                    };
                    self.missing.remove(&msg.unwrap().pkt[..]);
                }
            }
        }

        /// This Mac's address towards the outside, if its firewall blocks all incoming connections, which this
        /// only reads; otherwise it says why the test checks nothing.
        fn an_address_the_firewall_guards() -> Option<IpAddr> {
            let state =
                std::process::Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
                    .arg("--getblockall")
                    .output();
            let blocks = state
                .as_ref()
                .is_ok_and(|state| String::from_utf8_lossy(&state.stdout).contains("blocking all"));
            if !blocks {
                eprintln!(
                    "checks nothing: the firewall doesn't block all incoming connections ({state:?})"
                );
                return None;
            }
            // Connecting a UDP socket sends nothing.
            let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            let ip = probe
                .connect((Ipv4Addr::new(192, 0, 2, 1), 9))
                .and_then(|()| probe.local_addr())
                .map(|local| local.ip())
                .ok()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
            if ip.is_none() {
                eprintln!("checks nothing: this Mac has no address but the loopback");
            }
            ip
        }

        /// macOS can drop what we send to an address that it blocks without any error. All that shows
        /// then is that the address never answers, although no local peer does that here either.
        #[tokio::test]
        async fn a_silent_address_gets_its_own_socket() {
            let peers = [
                local_peer().await,
                UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap(),
            ];
            for peer in peers {
                let mut setup = Setup::new().await;
                // Each send once: what counts is how many went unanswered.
                let port = setup.send_to(&peer).await.unwrap();
                // Not at once: it had no time to answer.
                assert_eq!(setup.send_to(&peer).await, Some(port));
                assert!(repaired(&setup).await.is_empty());

                // The next message goes out from a socket of its own, on the same port.
                later(SILENT_TIME).await;
                assert_eq!(setup.send_to(&peer).await, Some(port));
                assert_eq!(repaired(&setup).await, [addr(&peer)]);

                // Then it answers, so the socket stays for as long as it is used.
                let us = SocketAddr::new(addr(&peer).ip(), port);
                assert!(setup.receives_from(&peer, us).await);
                assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 0);
                later(TRIAL_TIMEOUT).await;
                setup.direct.ask(CloseIdle).await.unwrap();
                assert_eq!(repaired(&setup).await, [addr(&peer)]);
                assert_eq!(setup.send_to(&peer).await, Some(port));
            }
        }

        /// Anyone can send from a peer's address, so what comes from one on trial ends no trial: only an answer
        /// that its peer sealed does.
        #[tokio::test]
        async fn what_comes_from_a_silent_address_is_no_answer() {
            let setup = Setup::new().await;
            let peer = local_peer().await;
            let port = setup.send_to(&peer).await.unwrap();
            assert_eq!(setup.send_to(&peer).await, Some(port));
            later(SILENT_TIME).await;
            assert_eq!(setup.send_to(&peer).await, Some(port));
            assert_eq!(repaired(&setup).await, [addr(&peer)]);

            let us = SocketAddr::new(addr(&peer).ip(), port);
            peer.send_to(b"not an answer", us).await.unwrap();
            tokio::time::sleep(WAIT).await;
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 1);

            setup.answered(addr(&peer)).await;
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 0);
        }

        /// Each answer counts, even while many wait for the actor: one that was lost would leave an address that
        /// answered on trial, on a socket of its own.
        #[tokio::test]
        async fn no_answer_is_lost_while_many_wait() {
            let setup = Setup::new().await;
            let silent = addr(&local_peer().await);
            ping(&setup, silent).await;
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 1);

            let (release, stalled) = tokio::sync::oneshot::channel();
            setup.direct.tell(Stall(stalled)).await.unwrap();
            let peer = a_peer();
            let answered = |addr| Answered(addr, peer);
            // Behind what fills the mailbox, among more than can wait.
            for port in 1..=500 {
                let other = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port));
                setup.env.disco_lines.answered(answered(other));
                if port == 100 {
                    setup.env.disco_lines.answered(answered(silent));
                }
            }
            tokio::time::sleep(WAIT).await;
            drop(release);
            let heard = async {
                while setup.direct.ask(Silenced).await.unwrap() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(ARRIVAL, heard)
                .await
                .expect("the answer was lost");
        }

        /// Nobody answers an answer.
        #[tokio::test]
        async fn an_address_that_got_only_answers_is_not_silent() {
            let setup = Setup::new().await;
            // Open while it counts, as a peer's would be.
            let peer = local_peer().await;
            let ep = DynEndpoint::udp(addr(&peer));
            let buf = Bytes::from_static(b"pong");
            let pong = SendDisco {
                ep,
                buf,
                ty: MessageType::Pong,
                asks: false,
                peer: None,
            };
            setup.direct.ask(pong).await.unwrap();
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 0);
        }

        #[tokio::test]
        async fn an_address_that_answers_stays_with_the_shared_socket() {
            let mut setup = Setup::new().await;
            let peer = local_peer().await;
            let port = setup.send_to(&peer).await.unwrap();
            let us = (Ipv4Addr::LOCALHOST, port).into();
            for _ in 0..3 {
                assert!(setup.receives_from(&peer, us).await);
                later(SILENT_TIME).await;
                assert_eq!(setup.send_to(&peer).await, Some(port));
            }
            assert!(repaired(&setup).await.is_empty());
        }

        /// A peer that is offline or can't be reached at an address looks the same as a blocked one.
        #[tokio::test]
        async fn an_address_that_stays_silent_is_tried_ever_more_rarely() {
            let setup = Setup::new().await;
            let peer = addr(&setup.peer);
            let on_trial = async || {
                ping(&setup, peer).await;
                !repaired(&setup).await.is_empty()
            };
            let given_up = async || {
                later(TRIAL_TIMEOUT).await;
                setup.direct.ask(CloseIdle).await.unwrap();
                repaired(&setup).await.is_empty()
            };

            assert!(!on_trial().await);
            later(SILENT_TIME).await;
            assert!(on_trial().await);
            // The trial ends without an answer, and the next one has to wait.
            assert!(given_up().await);
            assert!(!on_trial().await);
            later(TRIAL_BACKOFF - Duration::from_secs(1)).await;
            assert!(!on_trial().await);
            later(Duration::from_secs(1)).await;
            assert!(on_trial().await);

            // The one after that waits twice as long.
            assert!(given_up().await);
            later(TRIAL_BACKOFF).await;
            assert!(!on_trial().await);
            later(TRIAL_BACKOFF).await;
            assert!(on_trial().await);

            // But never longer than the longest pause.
            for _ in 0..6 {
                assert!(given_up().await);
                later(MAX_TRIAL_BACKOFF).await;
                assert!(on_trial().await);
            }
        }

        #[tokio::test]
        async fn only_some_silent_addresses_are_on_trial() {
            let setup = Setup::new().await;
            let mut peers = vec![];
            for _ in 0..=MAX_TRIALS {
                peers.push(local_peer().await);
            }
            for _ in 0..2 {
                for peer in &peers {
                    ping(&setup, addr(peer)).await;
                }
                later(SILENT_TIME).await;
            }
            assert_eq!(repaired(&setup).await.len(), MAX_TRIALS);
        }

        /// A socket on trial never takes the place of one that an address needs for sure, but gives way
        /// to it.
        #[tokio::test]
        async fn sockets_on_trial_give_way_to_those_of_blocked_addresses() {
            let setup = Setup::new().await;
            // Each peer's socket stays open for the whole test, so that no two get the same port.
            let mut peers = vec![];
            let mut blocked = vec![];
            for _ in 0..MAX_REPAIRS - 1 {
                let peer = local_peer().await;
                setup.direct.ask(RepairNow(addr(&peer))).await.unwrap();
                blocked.push(addr(&peer));
                peers.push(peer);
            }
            let silent_peers = [local_peer().await, local_peer().await];
            let silent: Vec<_> = silent_peers.iter().map(addr).collect();
            for _ in 0..2 {
                for &peer in &silent {
                    ping(&setup, peer).await;
                }
                later(SILENT_TIME).await;
            }
            // There was room for one.
            let all = repaired(&setup).await;
            assert_eq!(all.len(), MAX_REPAIRS);
            assert!(blocked.iter().all(|addr| all.contains(addr)));

            let peer = local_peer().await;
            setup.direct.ask(RepairNow(addr(&peer))).await.unwrap();
            blocked.push(addr(&peer));
            blocked.sort();
            assert_eq!(repaired(&setup).await, blocked);
        }

        /// The system says so if it can't send to an address. That is not the silence of a blocked one.
        #[tokio::test]
        async fn an_address_that_cant_be_sent_to_is_not_silent() {
            let setup = Setup::new().await;
            // Not allowed without asking for it.
            let broadcast = SocketAddr::from((Ipv4Addr::BROADCAST, 9));
            for _ in 0..2 {
                ping(&setup, broadcast).await;
                later(SILENT_TIME).await;
            }
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 0);
            assert!(repaired(&setup).await.is_empty());
        }

        /// Peers name their own addresses, so what is kept of them has a limit.
        #[tokio::test]
        async fn the_silent_addresses_kept_track_of_are_bounded() {
            let setup = Setup::new().await;
            let peers: Vec<_> = (0..MAX_SILENT as u16 + 10)
                .map(|i| SocketAddr::from((Ipv4Addr::LOCALHOST, 20000 + i)))
                .collect();
            for &peer in &peers {
                ping(&setup, peer).await;
            }
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), MAX_SILENT);

            // A change of network forgets them: the new one may reach them.
            let mut state = test_util::network(&[]);
            setup.direct.ask(Arc::new(state.clone())).await.unwrap();
            let interface = state.interfaces.keys().next().cloned();
            state.default_route_interface_v4 = interface;
            setup.direct.ask(Arc::new(state)).await.unwrap();
            assert_eq!(setup.direct.ask(Silenced).await.unwrap(), 0);
        }

        #[tokio::test]
        async fn a_blocked_address_gets_its_own_socket() {
            let mut setup = Setup::new().await;
            let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
            setup.direct.ask(Break { defunct: false }).await.unwrap();

            // Each one at once, and from the port that everybody knows.
            let other = local_peer().await;
            assert_eq!(setup.send().await, Some(port));
            assert_eq!(setup.send_to(&other).await, Some(port));
            let mut repaired = setup.direct.ask(Repaired).await.unwrap();
            repaired.sort();
            let mut expected = [addr(&setup.peer), addr(&other)];
            expected.sort();
            assert_eq!(repaired, expected);

            let to = (Ipv4Addr::LOCALHOST, port).into();
            assert!(setup.receives_from(&other, to).await);

            // It stays in use.
            assert_eq!(sends_in_a_few_tries(&setup, &other).await, Some(port));
            assert_eq!(setup.direct.ask(Repaired).await.unwrap().len(), 2);
        }

        #[tokio::test]
        async fn a_peer_that_stopped_listening_can_come_back() {
            let setup = Setup::new().await;
            let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
            setup.direct.ask(Break { defunct: false }).await.unwrap();
            let peer = local_peer().await;
            let peer_addr = addr(&peer);
            // Once: the send that meets the break sends again at once, and that this arrives is the point.
            assert_eq!(setup.send_to(&peer).await, Some(port));

            drop(peer);
            for _ in 0..5 {
                let ep = DynEndpoint::udp(peer_addr);
                let buf = Bytes::from_static(b"lost");
                setup
                    .direct
                    .ask(SendDisco {
                        ep,
                        buf,
                        ty: MessageType::Ping,
                        asks: true,
                        peer: None,
                    })
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let peer = UdpSocket::bind(peer_addr).await.unwrap();
            // Once: that the first packet reaches the peer that came back is the point.
            assert_eq!(setup.send_to(&peer).await, Some(port));
        }

        #[tokio::test]
        async fn only_some_addresses_get_a_socket() {
            let setup = Setup::new().await;
            setup.direct.ask(Break { defunct: false }).await.unwrap();
            let mut peers = vec![];
            for _ in 0..=MAX_REPAIRS {
                let peer = local_peer().await;
                // Once: the send that meets the break sends again at once, and that this arrives is the point.
                assert!(setup.send_to(&peer).await.is_some());
                peers.push(peer);
            }

            // The one that was unused for longest had to go.
            let repaired = setup.direct.ask(Repaired).await.unwrap();
            assert_eq!(repaired.len(), MAX_REPAIRS);
            assert!(!repaired.contains(&addr(&peers[0])));
        }

        #[tokio::test]
        async fn unused_sockets_are_closed() {
            let setup = Setup::new().await;
            setup.direct.ask(Break { defunct: false }).await.unwrap();
            let other = local_peer().await;
            // Once: the send that meets the break sends again at once, and that this arrives is the point.
            assert!(setup.send().await.is_some());
            assert!(setup.send_to(&other).await.is_some());

            tokio::time::pause();
            tokio::time::advance(REPAIR_TIMEOUT / 2).await;
            let ep = DynEndpoint::udp(addr(&other));
            let buf = Bytes::from_static(b"ping");
            setup
                .direct
                .ask(SendDisco {
                    ep,
                    buf,
                    ty: MessageType::Ping,
                    asks: true,
                    peer: None,
                })
                .await
                .unwrap();
            setup.direct.ask(CloseIdle).await.unwrap();
            assert_eq!(setup.direct.ask(Repaired).await.unwrap().len(), 2);

            tokio::time::advance(REPAIR_TIMEOUT / 2).await;
            setup.direct.ask(CloseIdle).await.unwrap();
            assert_eq!(setup.direct.ask(Repaired).await.unwrap(), [addr(&other)]);
        }

        #[tokio::test]
        async fn a_change_of_network_closes_them() {
            let setup = Setup::new().await;
            let mut state = test_util::network(&[]);
            setup.direct.ask(Arc::new(state.clone())).await.unwrap();
            setup.direct.ask(Break { defunct: false }).await.unwrap();
            // Once: the send that meets the break sends again at once, and that this arrives is the point.
            assert!(setup.send().await.is_some());

            // The same network again.
            setup.direct.ask(Arc::new(state.clone())).await.unwrap();
            assert_eq!(setup.direct.ask(Repaired).await.unwrap().len(), 1);

            let interface = state.interfaces.keys().next().cloned();
            state.default_route_interface_v4 = interface;
            setup.direct.ask(Arc::new(state)).await.unwrap();
            assert!(setup.direct.ask(Repaired).await.unwrap().is_empty());
        }

        /// Opens a socket for the address, as if it were blocked.
        struct RepairNow(SocketAddr);

        impl Message<RepairNow> for DirectActor {
            type Reply = io::Result<()>;

            async fn handle(
                &mut self,
                msg: RepairNow,
                _: &mut Context<Self, Self::Reply>,
            ) -> Self::Reply {
                self.repair(msg.0).await
            }
        }

        #[tokio::test]
        async fn the_port_stays_ours() {
            let mut setup = Setup::new().await;
            let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
            setup
                .direct
                .ask(RepairNow(addr(&setup.peer)))
                .await
                .unwrap();

            let sock =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            sock.set_reuse_port(true).unwrap();
            let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
            let error = sock.bind(&any.into()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::AddrInUse);

            // The shared socket still gets everything from others, and is the one that sends to them.
            let other = local_peer().await;
            assert!(
                setup
                    .receives_from(&other, (Ipv4Addr::LOCALHOST, port).into())
                    .await
            );
            assert_eq!(sends_in_a_few_tries(&setup, &other).await, Some(port));
            assert_eq!(
                setup.direct.ask(Repaired).await.unwrap(),
                [addr(&setup.peer)]
            );
        }

        #[tokio::test]
        async fn it_works_over_ipv6() {
            let mut setup = Setup::new().await;
            let peer = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
            let port = sends_in_a_few_tries(&setup, &peer).await.unwrap();
            setup.direct.ask(RepairNow(addr(&peer))).await.unwrap();

            assert_eq!(sends_in_a_few_tries(&setup, &peer).await, Some(port));
            assert!(
                setup
                    .receives_from(&peer, (Ipv6Addr::LOCALHOST, port).into())
                    .await
            );
            assert_eq!(setup.direct.ask(Repaired).await.unwrap(), [addr(&peer)]);
        }

        /// The Mac's address in its network, if macOS blocks all incoming connections. That applies between
        /// two sockets with this address too, but not between ones with 127.0.0.1.
        async fn blocking_address() -> Option<IpAddr> {
            let firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw";
            let state = Command::new(firewall).arg("--getblockall").output().ok()?;
            if !String::from_utf8_lossy(&state.stdout).contains("is blocking all") {
                return None;
            }
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
            // Only looks up the route.
            sock.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).await.ok()?;
            Some(addr(&sock).ip())
        }

        /// Tries `check` a few times, as a busy Mac's firewall loses some packets that it should let in.
        macro_rules! in_a_few_tries {
            ($check:expr) => {
                async {
                    for _ in 0..5 {
                        if $check {
                            return true;
                        }
                    }
                    false
                }
                .await
            };
        }

        /// The real thing, on Macs whose firewall is set to block all.
        ///
        /// On a busy Mac, the firewall decides late about the first packets of a socket: some that it should keep
        /// out get in, and some that it should let in get lost. So each step is tried a few times, and a peer
        /// that macOS did not block is replaced with a new one.
        #[tokio::test]
        async fn the_firewall_blocks_one_peer_and_the_others_stay() {
            let Some(ip) = blocking_address().await else {
                eprintln!("skipped: macOS does not block all incoming connections here");
                return;
            };
            let mut setup = Setup::new().await;
            let port = sends_in_a_few_tries(&setup, &setup.peer).await.unwrap();
            let us = SocketAddr::new(ip, port);

            // We send to the one first. Its own socket is blocked then, so it needs a new one.
            let mut other = None;
            for _ in 0..5 {
                let sock = UdpSocket::bind((ip, 0)).await.unwrap();
                if setup.sends_nothing_to(&sock).await {
                    other = Some(addr(&sock));
                    break;
                }
            }
            let other = UdpSocket::bind(other.expect("never blocked"))
                .await
                .unwrap();
            assert!(in_a_few_tries!(setup.receives_from(&other, us).await));
            assert_eq!(sends_in_a_few_tries(&setup, &other).await, Some(port));

            // The peer sends first, and is blocked. So our first message needs a new socket, and opens the way
            // in both directions. Whether macOS blocked it shows only in that: a peer whose message got in, or was
            // lost on the way, needs no new socket, and another one is tried.
            let mut rounds = 0..10;
            let (peer, from) = loop {
                assert!(rounds.next().is_some(), "never blocked");
                let peer = UdpSocket::bind((ip, 0)).await.unwrap();
                let (_, hello) = ts_netcheck::stun::new_txn();
                peer.send_to(&hello, us).await.unwrap();
                // Time for it to arrive or be kept out.
                tokio::time::sleep(WAIT).await;
                let from = sends_in_a_few_tries(&setup, &peer).await;
                if setup
                    .direct
                    .ask(Repaired)
                    .await
                    .unwrap()
                    .contains(&addr(&peer))
                {
                    break (peer, from);
                }
            };
            assert_eq!(from, Some(port));
            assert!(in_a_few_tries!(setup.receives_from(&peer, us).await));

            // The other one still gets through, in both directions. (On a busy Mac, macOS can come to block it too;
            // then it gets a socket of its own as well.)
            assert!(in_a_few_tries!(setup.receives_from(&other, us).await));
            assert_eq!(sends_in_a_few_tries(&setup, &other).await, Some(port));
        }
    }
}
