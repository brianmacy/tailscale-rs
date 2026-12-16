use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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
use ts_netcheck::IpVersions;
use ts_netmon::{Event, Family, InterfaceId, Netmon};

use crate::{
    env::Env,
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
            .unwrap();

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

        self.env
            .publish(Arc::new(self.state.clone()))
            .await
            .unwrap();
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
