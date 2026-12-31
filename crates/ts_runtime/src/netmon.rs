use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    ops::Range,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use futures::StreamExt;
use ipnet::IpNet;
use kameo::{
    Actor,
    actor::ActorRef,
    message::{Context, Message, StreamMessage},
};
use smol_str::ToSmolStr;
use tokio::{sync::watch, time::Instant};
use ts_http_util::ConnAddrs;
use ts_netcheck::IpVersions;
use ts_netmon::{Event, Family, InterfaceId, Netmon};

use crate::{
    env::Env,
    error::Sent as _,
    outbox::{BusMessage, Waiting},
};

pub struct NetmonActor {
    mon: Arc<dyn Netmon>,
    state: State,
    env: Env,
    _id: Id,
}

/// Map from the unique part of a route to its metric.
pub type Routes = HashMap<ts_netmon::RouteUnique, usize>;

/// The unique id of a [`NetmonActor`] instance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id {
    pub ty: ts_netmon::MonType,
    pub id: usize,
}

impl Id {
    fn new(ty: ts_netmon::MonType) -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);

        Self {
            ty,
            id: ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        }
    }
}

/// Netmon state at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The id of the [`NetmonActor`] that generated this [`State`].
    pub id: Id,

    /// Interfaces detected on a [`Netmon`].
    pub interfaces: HashMap<InterfaceId, ts_netmon::Interface>,

    /// Routes per interface.
    pub routes: HashMap<InterfaceId, Routes>,

    /// Addresses per interface.
    ///
    /// To recover the full address with the prefix len, use key's `addr()` as the address
    /// and the value as the prefix len.
    ///
    /// The representation is split this way to support [`Netmon::interface_unique_addrs`].
    pub addrs: HashMap<InterfaceId, HashMap<ipnet::IpNet, u8>>,

    /// The interface that has the IPv4 default route, if any.
    pub default_route_interface_v4: Option<InterfaceId>,

    /// The interface that has the IPv6 default route, if any.
    pub default_route_interface_v6: Option<InterfaceId>,
}

impl BusMessage for Arc<State> {
    const WAITING: Waiting = Waiting::Merge;
}

impl State {
    /// Iterate the addresses on all interfaces in the `up` state.
    pub fn up_addrs(&self) -> impl Iterator<Item = (InterfaceId, ipnet::IpNet)> {
        self.addrs
            .iter()
            .filter_map(|(id, addrs)| {
                let interface = self.interfaces.get(id)?;
                if !interface.up {
                    return None;
                }

                Some(
                    addrs
                        .iter()
                        .map(|(ipn, &pfx)| (id.clone(), ipnet::IpNet::new_assert(ipn.addr(), pfx))),
                )
            })
            .flatten()
    }

    /// Iterate the routes on all interfaces in the `up` state.
    ///
    /// Like [`routes`][State::routes], the final element of the tuple is the full per-route
    /// metric including the interface metric (if present).
    pub fn up_routes(&self) -> impl Iterator<Item = (InterfaceId, ts_netmon::Route, usize)> {
        self.routes()
            .filter(|(iid, ..)| self.interfaces.get(iid).is_some_and(|iface| iface.up))
    }

    /// Iterate all known routes.
    ///
    /// The final element of the tuple is the full per-route metric including the interface
    /// metric (if there is one).
    ///
    /// Includes routes on down interfaces.
    pub fn routes(&self) -> impl Iterator<Item = (InterfaceId, ts_netmon::Route, usize)> {
        self.routes
            .iter()
            .filter_map(|(id, routes)| {
                let interface = self.interfaces.get(id)?;

                Some(routes.iter().map(|((dst, gws), &metric)| {
                    (
                        id.clone(),
                        ts_netmon::Route {
                            gateway: gws.clone(),
                            metric,
                            dst: *dst,
                        },
                        metric
                            + if dst.addr().is_ipv4() {
                                interface.metric_v4
                            } else {
                                interface.metric_v6
                            },
                    )
                }))
            })
            .flatten()
    }
}

/// The router of a private network, and our address there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomeRouter {
    pub ip: Ipv4Addr,
    pub own_ip: Ipv4Addr,
}

impl State {
    /// The router through which IPv4 packets go to the internet, if it has a private address. As Go's
    /// `LikelyHomeRouterIP`.
    pub fn home_router(&self) -> Option<HomeRouter> {
        let id = self.default_route_interface_v4.as_ref()?;
        let gateways = self.routes.get(id)?.iter().filter_map(|(route, metric)| {
            let (IpNet::V4(dst), [IpAddr::V4(gateway), ..]) = (route.0, route.1.as_slice()) else {
                return None;
            };
            (dst.prefix_len() == 0 && gateway.is_private()).then_some((metric, *gateway))
        });
        let (_, ip) = gateways.min()?;
        let own_ip = self.up_addrs().find_map(|(of, addr)| match addr {
            IpNet::V4(addr) if of == *id && addr.contains(&ip) => Some(addr.addr()),
            _ => None,
        })?;
        Some(HomeRouter { ip, own_ip })
    }
}

/// What decides from which of our addresses a packet leaves.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Network {
    addrs: HashSet<IpAddr>,
    default_v4: Option<InterfaceId>,
    default_v6: Option<InterfaceId>,
}

impl From<&State> for Network {
    fn from(state: &State) -> Self {
        Self {
            addrs: state.up_addrs().map(|(_, addr)| addr.addr()).collect(),
            default_v4: state.default_route_interface_v4.clone(),
            default_v6: state.default_route_interface_v6.clone(),
        }
    }
}

impl Network {
    /// The IP versions that could work, as far as our addresses tell.
    pub fn ip_versions(&self) -> IpVersions {
        let usable = |ip: &&IpAddr| !ip.is_loopback() && !is_tailscale(ip);
        let mut addrs = self.addrs.iter().filter(usable);
        IpVersions {
            ipv4: addrs
                .clone()
                .any(|ip| matches!(ip, IpAddr::V4(ip) if !ip.is_link_local())),
            ipv6: addrs.any(|ip| matches!(ip, IpAddr::V6(ip) if !ip.is_unicast_link_local())),
        }
    }
}

const CGNAT_RANGE: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
const TS_IP6_ULA: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

/// Whether the address is in a range that Tailscale uses.
pub fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(v4),
        IpAddr::V6(v6) => TS_IP6_ULA.contains(v6),
    }
}

/// How long after a change connections are checked. Several changes often come together, and nodes that lost the same
/// network shouldn't all reconnect at once, so it differs by chance.
const SETTLE: Range<Duration> = Duration::from_millis(100)..Duration::from_millis(500);
/// How long an attempt to connect has when the network changes meanwhile.
const DIAL_AT_LEAST: Duration = Duration::from_secs(2);

/// The network as it is now, for tasks that hold connections.
#[derive(Clone, Default)]
pub struct NetworkWatch(watch::Sender<Known>);

/// What is known of the network.
#[derive(Debug, Default)]
struct Known {
    state: Option<Arc<State>>,
    /// The addresses that we have or had.
    had: HashSet<IpAddr>,
}

impl NetworkWatch {
    /// Notes the state. Only another [`Network`] counts as a change.
    pub fn set(&self, state: &Arc<State>) {
        self.0.send_if_modified(|known| {
            known
                .had
                .extend(state.up_addrs().map(|(_, addr)| addr.addr()));
            let known = known.state.replace(state.clone());
            known.is_none_or(|known| Network::from(&*known) != Network::from(&**state))
        });
    }

    /// The changes from now on.
    pub fn changes(&self) -> NetworkChanges {
        NetworkChanges {
            known: self.0.subscribe(),
            due: None,
        }
    }
}

/// Changes of the network. A copy has those that this one hasn't told of yet.
#[derive(Debug, Clone)]
pub struct NetworkChanges {
    known: watch::Receiver<Known>,
    /// When to tell of the change that has come.
    due: Option<Instant>,
}

impl NetworkChanges {
    /// Waits until the network has changed, and a little longer. Nothing is lost if this is cancelled.
    pub async fn next(&mut self) {
        let due = match self.due {
            Some(due) => due,
            None => {
                if self.known.changed().await.is_err() {
                    // The node is stopping.
                    return std::future::pending().await;
                }
                let settle = rand::random_range(SETTLE);
                *self.due.insert(Instant::now() + settle)
            }
        };
        tokio::time::sleep_until(due).await;
        self.due = None;
        self.known.mark_unchanged();
    }

    /// Makes a connection, or returns `None` if the network changes meanwhile: nothing arrives any more on one
    /// that is made from an address that is gone. An attempt has at least [`DIAL_AT_LEAST`], so that a network
    /// that keeps changing doesn't end them all.
    pub async fn dial<T>(&mut self, dial: impl Future<Output = T>) -> Option<T> {
        let at_least = Instant::now() + DIAL_AT_LEAST;
        let mut dial = std::pin::pin!(dial);
        tokio::select! {
            dialed = &mut dial => return Some(dialed),
            () = self.next() => {}
        }
        let dialed = tokio::time::timeout_at(at_least, dial).await.ok();
        if dialed.is_some() {
            // Whether the connection outlived the change is still to be checked.
            self.due = Some(Instant::now());
        }
        dialed
    }

    /// Waits until a change leaves this connection without its way to the other end.
    pub async fn lost(&mut self, conn: &ConnAddrs) {
        loop {
            self.next().await;
            if !self.carries(conn) {
                return;
            }
        }
    }

    /// Whether packets of this connection still leave from the address that it was made from, as far as we know.
    pub fn carries(&self, conn: &ConnAddrs) -> bool {
        let known = self.known.borrow();
        let local = conn.local.ip();
        // While the node starts, the state is not complete yet.
        if !known.had.contains(&local) {
            return true;
        }
        let source = source_address(conn.remote);
        known.state.as_ref().is_none_or(|state| {
            let source = source.inspect_err(|error| {
                tracing::debug!(%error, remote = %conn.remote, "no way to the other end of a connection");
            });
            state.carries(local, source.ok())
        })
    }
}

/// The address from which the system would send to `remote` now, with the node's mark, as its
/// own connections would go. This sends nothing.
fn source_address(remote: SocketAddr) -> io::Result<IpAddr> {
    let any = match remote {
        SocketAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    ts_netns::prepare(&socket)?;
    socket.connect(remote)?;
    Ok(socket.local_addr()?.ip())
}

impl State {
    /// Whether a connection from our address `local` can go on, now that the system would make a new one to the
    /// same place from `source`, if it has a way there at all.
    ///
    /// It can't when we don't have its address any more. When another interface leads there now, as after a cable
    /// was plugged in, it is better made again too, as in Go (`maybeCloseDERPsOnRebind`). Another address of the
    /// same interface changes nothing: IPv6 has new ones all the time. Nor does Tailscale's: our own connections
    /// don't belong into the tunnel.
    fn carries(&self, local: IpAddr, source: Option<IpAddr>) -> bool {
        let interface = |ip: IpAddr| {
            let mut addrs = self.up_addrs().filter(|(_, addr)| addr.addr() == ip);
            addrs.next().map(|(id, _)| id)
        };
        let Some(ours) = interface(local) else {
            return false;
        };
        let source = source.filter(|ip| !is_tailscale(ip));
        source.and_then(interface).is_none_or(|new| new == ours)
    }
}

impl Actor for NetmonActor {
    type Args = (Env, Arc<dyn Netmon>);
    type Error = io::Error;

    async fn on_start((env, mon): Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let id = Id::new(mon.ty());

        slf.attach_stream(
            {
                use tokio_stream::StreamExt;

                mon.with_default_route_events()?
                    .chunks_timeout(256, Duration::from_millis(100))
                    .boxed()
            },
            (),
            (),
        );

        env.register(Some(mon.ty().as_ref().to_smolstr()), &slf)
            .await
            .map_err(io::Error::other)?;

        Ok(Self {
            env,
            mon,
            state: State {
                id: id.clone(),
                addrs: Default::default(),
                routes: Default::default(),
                interfaces: Default::default(),
                default_route_interface_v4: None,
                default_route_interface_v6: None,
            },
            _id: id,
        })
    }
}

impl Message<StreamMessage<Vec<io::Result<Event>>, (), ()>> for NetmonActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<Vec<io::Result<Event>>, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let events = match msg {
            StreamMessage::Started(_) | StreamMessage::Finished(_) => {
                return;
            }
            StreamMessage::Next(val) => val,
        };

        if events.is_empty() {
            tracing::warn!("empty netmon event");
            return;
        }

        let mut modified = false;

        for event in &events {
            let event_modified = self.handle_event(event);
            if event_modified {
                tracing::trace!(mutating_netmon_event = ?event);
            }

            modified = modified || event_modified;
        }

        if !modified {
            return;
        }

        tracing::debug!(n_coalesced_events = events.len(), "netmon mutation");

        let state = Arc::new(self.state.clone());
        self.env.network.set(&state);
        self.env
            .publish(state)
            .await
            .sent(&self.env, "publishing the network's state");
    }
}

impl NetmonActor {
    fn handle_event(&mut self, event: &io::Result<Event>) -> bool {
        let event = match event {
            Ok(event) => event,
            Err(e) => {
                tracing::error!(error = %e, "netmon error");
                return false;
            }
        };

        let mut modified = false;

        match &event {
            Event::RouteUpsert(interface, route) => {
                let old = self
                    .state
                    .routes
                    .entry(interface.clone())
                    .or_default()
                    .insert(route.unique(), route.metric);

                modified = old.is_none_or(|old| old != route.metric);
            }
            Event::RouteRemoved(interface, route) => {
                let mut empty = false;

                self.state.routes.entry(interface.clone()).and_modify(|r| {
                    modified = r.remove(&route.unique()).is_some();
                    empty = r.is_empty();
                });

                if empty {
                    self.state.routes.remove(interface);
                }
            }
            Event::AddrUpsert(interface, addr) => {
                let (addr, pfx_len) = self.split_interface_addr(addr);

                let old = self
                    .state
                    .addrs
                    .entry(interface.clone())
                    .or_default()
                    .insert(addr, pfx_len);

                modified = old.is_none_or(|old| old != pfx_len);
            }
            Event::AddrRemoved(interface, addr) => {
                let mut empty = false;
                let (addr, _pfx_len) = self.split_interface_addr(addr);

                self.state.addrs.entry(interface.clone()).and_modify(|e| {
                    modified = e.remove(&addr).is_some();
                    empty = e.is_empty();
                });

                if empty {
                    self.state.addrs.remove(interface);
                }
            }
            Event::InterfaceUpsert(interface) => {
                let old = self
                    .state
                    .interfaces
                    .insert(interface.id.clone(), interface.clone());

                modified = old.is_none_or(|old| &old != interface);
            }
            Event::InterfaceRemoved(interface) => {
                self.state.interfaces.retain(|x, _| {
                    let ret = x != interface;
                    if !ret {
                        modified = true;
                    }

                    ret
                });

                // NOTE(npry): the below modification of routes and addrs on link deletion is due to
                // divergence in platform behavior:
                //
                // - rtnetlink has a strongly-consistent event ordering model (as it's a single
                //   reliable socket) that orders route and address deletion events before link
                //   deletions, but it doesn't seem to _guarantee_ individual deletions for all
                //   routes and addresses related to a link when it's deleted; the link deletion
                //   itself seems to be intended to clean those up.
                // - Win32 notify APIs are, on the other hand, free to race between route, address,
                //   and link modifications, but are ordered within each logical resource stream and
                //   appear to exhaustively issue deletion events for all routes and addresses _at
                //   some point_ when a link is deleted. The link deletion event, however, may issue
                //   in an arbitrary order wrt. the other events. The implication of this is that we
                //   technically shouldn't proactively delete the other resources when the link is
                //   removed, since we could be deleting routes and addresses related to a future
                //   generation of the link in a race condition.
                //
                // This logic is meant to rectify that and make our state reflect what the platform
                // has told us it should be regardless of the underlying consistency model.
                if self.mon.strong_delete_consistency() {
                    modified = modified || self.state.routes.remove(interface).is_some();
                    modified = modified || self.state.addrs.remove(interface).is_some();
                }
            }
            Event::DefaultRouteInterface(iface, family) => {
                let pre_v4 = self.state.default_route_interface_v4.clone();
                let pre_v6 = self.state.default_route_interface_v6.clone();

                match family {
                    Family::Ipv4 => self.state.default_route_interface_v4 = iface.clone(),
                    Family::Ipv6 => self.state.default_route_interface_v6 = iface.clone(),
                }

                if pre_v4 != self.state.default_route_interface_v4
                    || pre_v6 != self.state.default_route_interface_v6
                {
                    modified = true;
                }
            }
        }

        if !modified {
            tracing::trace!(?event, "netmon event with no delta");
        }

        modified
    }

    /// Split the interface addr according to [`Netmon::interface_unique_addrs`]:
    ///
    /// - If interface addresses are unique, returns (addr/0, prefix_len)
    /// - If interface addresses are not unique, returns (addr/prefix_len, prefix_len)
    fn split_interface_addr(&self, addr: &ipnet::IpNet) -> (ipnet::IpNet, u8) {
        if self.mon.interface_unique_addrs() {
            (ipnet::IpNet::new_assert(addr.addr(), 0), addr.prefix_len())
        } else {
            (*addr, addr.prefix_len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util;

    /// When a node is dropped as it starts, its registry can be gone first. That is no reason to panic.
    #[tokio::test]
    async fn starting_without_the_registry_is_an_error_not_a_panic() {
        use kameo::actor::Spawn;

        let env = Env::new(ts_keys::NodeState::generate());
        env.registry.stop_gracefully().await.unwrap();
        env.registry.wait_for_shutdown().await;
        let mon = ts_netmon::platform_mon().expect("a monitor on this system");
        let netmon = NetmonActor::spawn((env, Arc::new(mon)));
        netmon
            .wait_for_startup_with_result(|started| {
                let error = started.expect_err("it has no registry");
                assert!(
                    matches!(error, kameo::error::HookError::Error(_)),
                    "{error}"
                );
            })
            .await;
    }

    #[test]
    fn only_addresses_that_reach_the_internet_count() {
        let check = |addrs: &[&str], ipv4, ipv6| {
            let versions = Network::from(&test_util::network(addrs)).ip_versions();
            assert_eq!(versions, IpVersions { ipv4, ipv6 }, "{addrs:?}");
        };
        check(&[], false, false);
        check(&["127.0.0.1/8", "::1/128", "169.254.1.1/16"], false, false);
        // Those that Tailscale itself has.
        check(&["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], false, false);
        check(&["192.0.2.1/24", "fe80::1/64"], true, false);
        check(&["192.0.2.1/24", "2001:db8::1/64"], true, true);
    }

    /// The state with one more interface, that has this address.
    fn add_interface(state: &mut State, addr: &str) -> InterfaceId {
        let first = state.interfaces.values().next().unwrap().clone();
        let id = InterfaceId::new(state.id.ty.clone(), 2);
        let addr: IpNet = addr.parse().unwrap();
        let interface = ts_netmon::Interface {
            id: id.clone(),
            ..first
        };
        state.interfaces.insert(id.clone(), interface);
        let addrs = [(addr.addr().into(), addr.prefix_len())];
        state.addrs.insert(id.clone(), addrs.into());
        id
    }

    #[test]
    fn a_connection_lasts_while_its_way_does() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut state = test_util::network(&["192.0.2.1/24", "2001:db8::1/64", "2001:db8::2/64"]);
        let wired = add_interface(&mut state, "192.0.2.9/24");
        let tunnel = "100.64.0.1/10".parse::<IpNet>().unwrap();
        let addrs = state.addrs.get_mut(&wired).unwrap();
        addrs.insert(tunnel.addr().into(), 10);

        for (local, source, carries) in [
            ("192.0.2.1", Some("192.0.2.1"), true),
            ("192.0.2.1", Some("192.0.2.9"), false),
            ("192.0.2.1", Some("100.64.0.1"), true),
            // It may come back.
            ("192.0.2.1", None, true),
            ("192.0.2.5", Some("192.0.2.1"), false),
            ("192.0.2.5", None, false),
            // The system prefers a newer address of the same interface.
            ("2001:db8::1", Some("2001:db8::2"), true),
        ] {
            let carried = state.carries(ip(local), source.map(ip));
            assert_eq!(carried, carries, "from {local}, now {source:?}");
        }
        state.interfaces.get_mut(&wired).unwrap().up = false;
        assert!(!state.carries(ip("192.0.2.9"), None));
    }

    #[test]
    fn the_system_tells_the_source_address() {
        let remote: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert_eq!(source_address(remote).unwrap(), remote.ip());
    }

    /// The state is put together from many events, so the first ones can lack addresses that we have, above all
    /// while the system is busy.
    #[test]
    fn an_address_that_was_never_there_is_not_gone() {
        let watch = NetworkWatch::default();
        let conn = ConnAddrs {
            local: "127.0.0.1:1".parse().unwrap(),
            remote: "127.0.0.1:2".parse().unwrap(),
        };
        let changes = watch.changes();
        let carries = |addrs: &[&str]| {
            watch.set(&Arc::new(test_util::network(addrs)));
            changes.carries(&conn)
        };
        assert!(carries(&[]));
        assert!(carries(&["192.0.2.1/24"]));
        assert!(carries(&["192.0.2.1/24", "127.0.0.1/8"]));
        assert!(!carries(&["192.0.2.1/24"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_ends_a_dial_that_takes_long() {
        let watch = NetworkWatch::default();
        let mut changes = watch.changes();
        let change = |addr| watch.set(&Arc::new(test_util::network(&[addr])));
        let sleep = |secs| tokio::time::sleep(Duration::from_secs(secs));
        let start = Instant::now();

        change("192.0.2.1/24");
        assert!(changes.dial(sleep(1)).await.is_some(), "it has 2 s");
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        changes.next().await;
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1),
            "and is checked then"
        );

        assert!(changes.dial(sleep(10)).await.is_some(), "nothing changes");
        change("192.0.2.2/24");
        assert!(changes.dial(sleep(10)).await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(11) + DIAL_AT_LEAST);
    }

    #[tokio::test(start_paused = true)]
    async fn only_another_network_is_a_change() {
        let watch = NetworkWatch::default();
        let mut state = test_util::network(&["192.0.2.1/24"]);
        watch.set(&Arc::new(state.clone()));
        let mut changes = watch.changes();
        let start = Instant::now();
        let within = Duration::from_secs(60);

        test_util::add_default_route(&mut state, "192.0.2.254");
        state.default_route_interface_v4 = None;
        watch.set(&Arc::new(state.clone()));
        assert!(tokio::time::timeout(within, changes.next()).await.is_err());

        // A change isn't lost when the wait for it is cancelled, and two at once are told once.
        add_interface(&mut state, "192.0.2.9/24");
        watch.set(&Arc::new(state.clone()));
        let soon = SETTLE.start / 2;
        assert!(tokio::time::timeout(soon, changes.next()).await.is_err());
        state.addrs.clear();
        watch.set(&Arc::new(state));
        changes.next().await;
        let waited = start.elapsed() - within;
        assert!(SETTLE.start <= waited && waited <= SETTLE.end, "{waited:?}");
        assert!(tokio::time::timeout(within, changes.next()).await.is_err());
    }

    #[test]
    fn the_home_router_has_a_private_address() {
        let check = |addr: &str, router: &str, expected: bool| {
            let mut state = test_util::network(&[addr, "fe80::1/64", "10.9.9.9/32"]);
            assert_eq!(state.home_router(), None);
            test_util::add_default_route(&mut state, router);
            let home = HomeRouter {
                ip: router.parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
                own_ip: addr.parse::<ipnet::Ipv4Net>().unwrap().addr(),
            };
            assert_eq!(state.home_router(), expected.then_some(home), "{addr}");

            let id = state.default_route_interface_v4.clone().unwrap();
            state.interfaces.get_mut(&id).unwrap().up = false;
            assert_eq!(state.home_router(), None);
        };
        check("192.168.1.2/24", "192.168.1.1", true);
        check("172.20.10.2/28", "172.20.10.1", true);
        check("192.168.1.2/24", "192.168.2.1", false);
        check("203.0.113.2/24", "203.0.113.1", false);
        // That is no home's, but a provider's or Tailscale.
        check("100.64.0.2/10", "100.64.0.1", false);
        check("192.168.1.2/24", "fe80::1", false);
    }

    #[test]
    fn the_best_default_route_counts() {
        let mut state = test_util::network(&["192.168.1.2/24"]);
        test_util::add_default_route(&mut state, "192.168.1.5");
        let id = state.default_route_interface_v4.clone().unwrap();
        let routes = state.routes.get_mut(&id).unwrap();
        for (dst, gateway, metric) in [
            ("0.0.0.0/0", "192.168.1.9", 5),
            ("0.0.0.0/0", "192.168.1.8", 10),
            ("10.0.0.0/8", "192.168.1.4", 0),
        ] {
            let gateway = [gateway.parse().unwrap()].into();
            routes.insert((dst.parse().unwrap(), gateway), metric);
        }
        let first = |state: &State| state.home_router().unwrap().ip.octets()[3];
        assert_eq!(first(&state), 5);
        for metric in state.routes.get_mut(&id).unwrap().values_mut() {
            *metric = if *metric == 0 { 20 } else { *metric };
        }
        assert_eq!(first(&state), 9);
    }
}
