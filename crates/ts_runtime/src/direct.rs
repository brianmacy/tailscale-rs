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
//! If a send fails because the system has closed the socket or blocks the way to a peer, the actor
//! opens a new one on the same port, see [`DirectActor::rebind`].
//!
//! No disco concerns are directly handled by this actor; these are done in [`disco`][crate::disco]
//! (incoming `CallMeMaybe` and `Ping`s from peers) and [`path_discoverer`][crate::path_discoverer]
//! (PD for outgoing traffic). Other parts of the system can trigger underlay packets to be sent
//! by this actor directly via [`dataplane::SendUnderlay`][crate::dataplane::SendUnderlay] (only to
//! be used when absolutely necessary, i.e. disco).

use std::{
    borrow::Borrow,
    collections::HashMap,
    io,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;
use futures::Stream;
use futures_util::{StreamExt, stream::BoxStream};
use itertools::Itertools;
use kameo::{
    actor::ActorRef,
    error::SendError,
    message::{Context, Message, StreamMessage},
};
use tokio::{net::UdpSocket, task::JoinHandle, time::Instant};
use tokio_stream::wrappers::UnboundedReceiverStream;
use ts_bart::RoutingTable;
use ts_control::{Endpoint, EndpointType};
use ts_dataplane::async_tokio::{FromUnderlay, ToUnderlay, Tx};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    dataplane::DataplaneActor, disco::SendDisco, env::Env, netmon, path_discoverer::BestPaths,
    stunner::StunAddress,
};

/// The minimum time between rebinds. As in Go (`errRebindInterval`).
const REBIND_INTERVAL: Duration = Duration::from_secs(5);

pub struct DirectActor {
    transport_id: UnderlayTransportId,

    sock4: Socket,
    sock6: Option<Socket>,
    /// When we last replaced a socket.
    rebound: Option<Instant>,
    /// Whether any peer is reached directly.
    has_direct_path: bool,

    tx: Tx<FromUnderlay>,

    stun_addr: Option<SocketAddr>,
    addrs_v4: Vec<Endpoint>,
    addrs_v6: Vec<Endpoint>,

    reachable: ts_bart::Table<()>,

    env: Env,
}

#[derive(Clone, Debug)]
pub struct NewEndpoints(pub Arc<[Endpoint]>);

/// The task that passes received packets on to the actor.
type Receiver =
    JoinHandle<Result<BoxStream<'static, UdpRx>, SendError<StreamMessage<UdpRx, (), ()>>>>;

struct Socket {
    sock: Arc<UdpSocket>,
    receiver: Receiver,
}

impl Socket {
    /// Binds to a port that the system chooses.
    async fn bind(ip: IpAddr, actor: &ActorRef<DirectActor>) -> io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind((ip, 0)).await?);
        tracing::debug!(local_addr = ?sock.local_addr(), "direct udp socket bound");
        let receiver = Self::receive(&sock, actor);
        Ok(Self { sock, receiver })
    }

    fn receive(sock: &Arc<UdpSocket>, actor: &ActorRef<DirectActor>) -> Receiver {
        actor.attach_stream(udp_rx(sock.clone()).boxed(), (), ())
    }

    /// Opens the socket again, if possible on the same port.
    async fn reopen(&mut self, ip: IpAddr, actor: &ActorRef<DirectActor>) -> io::Result<()> {
        let port = self.sock.local_addr().map_or(0, |addr| addr.port());
        // In case that the port can't be had again.
        let spare = UdpSocket::bind((ip, 0)).await?;

        // The old one has to be closed first. It is once nobody has it any more.
        self.receiver.abort();
        if let Err(error) = (&mut self.receiver).await
            && !error.is_cancelled()
        {
            tracing::error!(%error, "receiving from the old udp socket");
        }
        self.sock = Arc::new(spare);

        match UdpSocket::bind((ip, port)).await {
            Ok(sock) => self.sock = Arc::new(sock),
            Err(error) => tracing::warn!(port, %error, "the new udp socket needs another port"),
        }
        self.receiver = Self::receive(&self.sock, actor);
        Ok(())
    }
}

struct UdpRx(io::Result<HashMap<SocketAddr, Vec<PacketMut>>>);
struct UdpTx(ToUnderlay);

impl DirectActor {
    async fn publish_endpoints(&self) -> Result<(), crate::Error> {
        self.env
            .publish(NewEndpoints(
                self.addrs_v4
                    .iter()
                    .copied()
                    .chain(self.addrs_v6.iter().copied())
                    .chain(self.stun_addr.into_iter().map(|addr| Endpoint {
                        endpoint: addr,
                        ty: EndpointType::Stun,
                    }))
                    .collect(),
            ))
            .await
    }

    fn sock(&self, ipv4: bool) -> Option<&UdpSocket> {
        if ipv4 {
            Some(self.sock4.sock.as_ref())
        } else {
            self.sock6.as_ref().map(|sock6| sock6.sock.as_ref())
        }
    }

    /// Sends a packet, if necessary from a new socket.
    async fn send(
        &mut self,
        buf: &[u8],
        addr: SocketAddr,
        actor: &ActorRef<Self>,
    ) -> io::Result<()> {
        let Some(sock) = self.sock(addr.is_ipv4()) else {
            return Err(ErrorKind::AddrNotAvailable.into());
        };
        let error = match sock.send_to(buf, addr).await {
            Ok(_) => return Ok(()),
            Err(error) => error,
        };
        if !self.should_rebind(&error) {
            return Err(error);
        }

        tracing::info!(%addr, %error, "opening a new udp socket");
        self.rebind(addr.is_ipv4(), actor).await?;
        // At once, so that the system takes what the peer sends for an answer.
        if let Some(sock) = self.sock(addr.is_ipv4()) {
            sock.send_to(buf, addr).await?;
        }
        Ok(())
    }

    /// Whether a new socket may help, and harms nobody.
    ///
    /// macOS reports a closed pipe in two cases. It may have closed the socket during sleep. Or it blocks
    /// all incoming connections and has got a packet from that peer before we sent one. Then the socket
    /// still works for other peers, so it stays as long as any of them is reached directly.
    fn should_rebind(&self, error: &io::Error) -> bool {
        let closed = matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::NotConnected
        );
        closed
            && !self.has_direct_path
            && self
                .rebound
                .is_none_or(|rebound| rebound.elapsed() >= REBIND_INTERVAL)
    }

    /// Opens a socket again, as the Go client does.
    ///
    /// It keeps its port, so that peers and their firewalls still know it.
    async fn rebind(&mut self, ipv4: bool, actor: &ActorRef<Self>) -> io::Result<()> {
        self.rebound = Some(Instant::now());
        let (sock, ip, addrs): (_, IpAddr, _) = if ipv4 {
            let ip = Ipv4Addr::UNSPECIFIED.into();
            (Some(&mut self.sock4), ip, &mut self.addrs_v4)
        } else {
            let ip = Ipv6Addr::UNSPECIFIED.into();
            (self.sock6.as_mut(), ip, &mut self.addrs_v6)
        };
        let Some(sock) = sock else {
            return Err(ErrorKind::AddrNotAvailable.into());
        };
        sock.reopen(ip, actor).await?;

        let port = sock.sock.local_addr()?.port();
        if addrs.iter().all(|addr| addr.endpoint.port() == port) {
            return Ok(());
        }
        for addr in addrs {
            addr.endpoint.set_port(port);
        }
        self.stun_addr
            .take_if(|stun_addr| stun_addr.is_ipv4() == ipv4);
        if let Err(error) = self.publish_endpoints().await {
            tracing::error!(%error, "publishing the endpoints of a new socket");
        }
        Ok(())
    }
}

impl kameo::Actor for DirectActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (id, rx, tx) = env
            .ask::<DataplaneActor, _>(None, crate::dataplane::NewUnderlayTransport, true)
            .await?;

        let sock4 = Socket::bind(Ipv4Addr::UNSPECIFIED.into(), &slf)
            .await
            .unwrap();
        let sock6 = Socket::bind(Ipv6Addr::UNSPECIFIED.into(), &slf).await.ok();
        if sock6.is_none() {
            tracing::debug!("could not bind ipv6 direct");
        }

        slf.attach_stream(UnboundedReceiverStream::new(rx).map(UdpTx), (), ());

        env.subscribe::<StunAddress>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<SendDisco>(&slf).await?;
        env.subscribe::<BestPaths>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            transport_id: id,
            sock4,
            sock6,
            rebound: None,
            has_direct_path: false,
            env,
            stun_addr: None,
            addrs_v4: vec![],
            addrs_v6: vec![],
            reachable: Default::default(),
            tx,
        })
    }
}

#[kameo::messages]
impl DirectActor {
    #[message]
    pub async fn send_stun(&self, buf: BytesMut, ep: SocketAddr) -> io::Result<()> {
        let Some(sock) = self.sock(ep.is_ipv4()) else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };

        sock.send_to(&buf, ep).await.map(|_| ())
    }
}

fn udp_rx(sock: impl Borrow<UdpSocket>) -> impl Stream<Item = UdpRx> {
    // Required capacity to receive a UDP datagram. Any smaller and data may technically be dropped
    // with a large MTU or a large fragmented packet. The receive buffer below always has this size.
    const REQUIRED_CAPACITY: usize = u16::MAX as _;

    // Receive buffer continuously reused for incoming packets.
    let buf = vec![0u8; REQUIRED_CAPACITY];

    futures_util::stream::try_unfold((sock, buf), async |(sock, mut buf)| {
        let mut v = vec![];

        // Batch receive: wait until any packets are available from the socket, then try
        // to read as many as possible until we exhaust the underlying buffer and see a wouldblock.
        {
            let sock = sock.borrow();
            sock.readable().await?;

            loop {
                let (n, who) = match sock.try_recv_from(&mut buf) {
                    Ok((n, who)) => (n, who),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        break;
                    }
                    Err(e) => return Err(e),
                };

                v.push((who, PacketMut::from(&buf[..n])));
            }
        };

        tracing::trace!(n_pkts = v.len(), "udp rx batch");

        Ok(Some((v.into_iter().into_group_map(), (sock, buf))))
    })
    .map(UdpRx)
}

impl Message<SendDisco> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        SendDisco { ep, buf }: SendDisco,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(ep) = ep.as_udp() else {
            return;
        };

        if self.sock(ep.is_ipv4()).is_none() {
            tracing::trace!(?ep, "can't send disco, no ipv6");
            return;
        }

        match self.send(&buf, ep, ctx.actor_ref()).await {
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

const CGNAT_RANGE: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
const TS_IP6_ULA: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(v4),
        IpAddr::V6(v6) => TS_IP6_ULA.contains(v6),
    }
}

impl Message<Arc<netmon::State>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _ctx: &mut Context<Self, Self::Reply>) {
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

        self.publish_endpoints().await.unwrap()
    }
}

impl Message<BestPaths> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, paths: BestPaths, _ctx: &mut Context<Self, Self::Reply>) {
        self.has_direct_path = paths.0.values().any(|(_, ep)| ep.as_udp().is_some());
    }
}

impl Message<StunAddress> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: StunAddress, _ctx: &mut Context<Self, Self::Reply>) {
        self.stun_addr = Some(msg.addr);
        self.publish_endpoints().await.unwrap()
    }
}

impl Message<StreamMessage<UdpTx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpTx, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (ep_info, pkts) = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp tx stream shut down, closing");
                ctx.stop();
                return;
            }
            _ => return,
        };

        if pkts.is_empty() {
            return;
        }

        let Some(addr) = ep_info.as_udp() else {
            tracing::warn!(?ep_info, "invalid endpoint info for udp direct");
            return;
        };

        if self.sock(addr.is_ipv4()).is_none() {
            tracing::debug!("trying to send ipv6 traffic without ipv6 connectivity");
            return;
        }

        tracing::trace!(?ep_info, selected_addr = %addr, n_pkts = pkts.len(), "udp tx batch");

        for pkt in pkts {
            if let Err(e) = self.send(&pkt, addr, ctx.actor_ref()).await {
                tracing::error!(error = %e, "sending packet");
            }
        }
    }
}

impl Message<StreamMessage<UdpRx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpRx, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let msg = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp rx stream shut down, closing");
                return;
            }
            _ => return,
        };

        const ACCEPTABLE_ERR: &[io::ErrorKind] = {
            use io::ErrorKind::*;
            &[NetworkDown, NetworkUnreachable, HostUnreachable, TimedOut]
        };

        match msg {
            Ok(mp) => {
                for (ep, pkts) in mp {
                    tracing::trace!(who = %ep, n_pkts = pkts.len(), "udp rx batch (by sender)");

                    self.tx
                        .send((self.transport_id, DynEndpoint::udp(ep), pkts))
                        .unwrap();
                }
            }
            Err(e) if ACCEPTABLE_ERR.contains(&e.kind()) => {
                tracing::error!(error = %e, "udp receive error");
            }
            Err(e) => {
                tracing::error!(error = %e, "unrecoverable error, die");
                panic!()
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        net::{Shutdown, TcpStream},
        os::fd::AsFd,
    };

    use kameo::actor::Spawn;
    use tokio::sync::mpsc;
    use ts_keys::NodeState;
    use ts_transport::PeerId;

    use super::*;
    use crate::dataplane::IncomingStunMsg;

    /// Makes sends fail as if the system had closed the IPv4 socket.
    struct Break;

    impl Message<Break> for DirectActor {
        type Reply = ();

        async fn handle(&mut self, _: Break, _: &mut Context<Self, Self::Reply>) {
            let sock = &self.sock4.sock;
            // Only a connected socket can be shut down.
            sock.connect((Ipv4Addr::LOCALHOST, 9)).await.unwrap();
            let fd = sock.as_fd().try_clone_to_owned().unwrap();
            TcpStream::from(fd).shutdown(Shutdown::Write).unwrap();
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

    struct Setup {
        direct: ActorRef<DirectActor>,
        received: mpsc::UnboundedReceiver<IncomingStunMsg>,
        peer: UdpSocket,
    }

    impl Setup {
        async fn new() -> Self {
            let env = Env::new(NodeState::generate());
            let (received_tx, received) = mpsc::unbounded_channel();
            let reports = Reports::spawn(Reports(received_tx));
            env.subscribe::<IncomingStunMsg>(&reports).await.unwrap();
            DataplaneActor::spawn(env.clone()).wait_for_startup().await;
            let direct = DirectActor::spawn(env.clone());
            direct.wait_for_startup().await;

            Self {
                direct,
                received,
                peer: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            }
        }

        /// Sends a message to the peer and returns the port from which it arrived, if it did.
        async fn send(&self) -> Option<u16> {
            let ep = DynEndpoint::udp(self.peer.local_addr().unwrap());
            let buf = bytes::Bytes::from_static(b"ping");
            self.direct.ask(SendDisco { ep, buf }).await.unwrap();

            let mut buf = [0; 8];
            let arrival = self.peer.recv_from(&mut buf);
            let (len, from) = tokio::time::timeout(Duration::from_millis(200), arrival)
                .await
                .ok()?
                .unwrap();
            assert_eq!(&buf[..len], b"ping");
            Some(from.port())
        }

        async fn publish_path(&self, ep: Option<DynEndpoint>) {
            let paths = ep.map(|ep| (PeerId(1), (UnderlayTransportId(1), ep)));
            let paths = BestPaths(Arc::new(paths.into_iter().collect()));
            self.direct.ask(paths).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_broken_socket_is_replaced() {
        let mut setup = Setup::new().await;
        let port = setup.send().await.unwrap();

        setup.direct.ask(Break).await.unwrap();
        // The message itself arrives too, and from the same port.
        assert_eq!(setup.send().await, Some(port));

        // Answers are received.
        let (_, answer) = ts_netcheck::stun::new_txn();
        setup
            .peer
            .send_to(&answer, (Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), setup.received.recv());
        assert!(received.await.unwrap().is_some());

        // Not again and again, in case that it does not help.
        setup.direct.ask(Break).await.unwrap();
        assert_eq!(setup.send().await, None);
    }

    #[tokio::test]
    async fn a_socket_with_a_direct_path_stays() {
        let setup = Setup::new().await;
        let peer = DynEndpoint::udp((Ipv4Addr::new(192, 0, 2, 1), 1).into());
        setup.publish_path(Some(peer)).await;
        setup.direct.ask(Break).await.unwrap();
        assert_eq!(setup.send().await, None);

        setup.publish_path(None).await;
        assert!(setup.send().await.is_some());
    }
}
