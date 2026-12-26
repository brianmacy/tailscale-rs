//! BSD network monitor implementation.
//!
//! There are two means of accessing routing and interface info: the `PF_ROUTE` socket, which
//! broadcasts routing and interface changes, and the `CTL_NET/PF_ROUTE` `sysctl` which can dump the
//! current route or interface table.
//!
//! We monitor the socket interface for changes using [`RouteSocket`], but it unfortunately doesn't
//! provide sufficient information in-band to fully determine system state: on macOS (at least), new
//! route notifications are issued before the corresponding interface is determined, so the
//! interface index is set to zero. You can ask the kernel to resolve the route completely, but this
//! requires superuser permissions, which we don't have in the general case. macOS also doesn't have
//! `RTA_IFANNOUNCE` as other BSDs do, so interface changes never appear on the socket other than
//! indirectly (via subsequent address and route assignments).
//!
//! For these reasons, we mirror the Go implementation and use the `PF_ROUTE` socket as a stream of
//! notifications of possible events of interest, which are themselves discarded, but trigger
//! updates via `sysctl` dumps (which are fully resolved, atomic snapshots of system state). We
//! still can't grab simultaneous snapshots of both the interface and route states, but we'll just
//! have to live with that minor potential for a race.

use core::net::IpAddr;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, TryStreamExt};
use ipnet::IpNet;
use nom::Parser;
use ts_util::futures::DebounceExt;

mod message;
pub mod net_table;
mod route_socket;

pub use message::Message;
use net_table::{MessageHeader, MessageType};
pub use route_socket::{MsgStream, RouteSocket};

use crate::{
    BoxStream, Event, FamilyOrBoth, Interface, InterfaceId, MonType, Netmon, Route, RouteUnique,
    bsd::net_table::DumpType,
};

/// Canonical platform [`Netmon`] for BSD based on `PF_ROUTE` sockets.
pub struct PfRouteMon;

/// Whether this message indicates an update to the network interface state or the route
/// state.
enum UpdateKind {
    Interface,
    Route,
    /// A message that can't be read: anything may have changed.
    Unknown,
}

/// Aggregated network state we've seen so far.
///
/// Used to compute deltas to hand through the event stream interface.
#[derive(Default)]
struct State {
    routes: HashMap<(InterfaceId, RouteUnique), Route>,
    interfaces: HashMap<InterfaceId, (Interface, HashSet<IpNet>)>,
}

impl Netmon for PfRouteMon {
    fn ty(&self) -> MonType {
        MonType::PF_ROUTE
    }

    fn strong_delete_consistency(&self) -> bool {
        false
    }

    fn event_stream(&self) -> std::io::Result<BoxStream<std::io::Result<Event>>> {
        let sock = Arc::new(RouteSocket::new()?);
        let stream = MsgStream::new(sock);

        let socket_updates = stream.try_filter_map(process_raw_socket_msg).fold_debounce(
            Duration::from_millis(50),
            |acc: &mut Option<std::io::Result<(bool, bool)>>, x| {
                let Ok((iface, rt)) = acc.get_or_insert(Ok((false, false))) else {
                    return;
                };

                match x {
                    Ok(UpdateKind::Interface) => *iface = true,
                    Ok(UpdateKind::Route) => *rt = true,
                    Ok(UpdateKind::Unknown) => (*iface, *rt) = (true, true),
                    Err(e) => *acc = Some(Err(e)),
                }
            },
        );

        // Force an update to both interfaces and routes to start, then chain updates from the
        // PF_ROUTE socket.
        let stream = futures_util::stream::once(async move { Ok((true, true)) })
            .chain(socket_updates)
            .and_then(|(iface, rt)| {
                tracing::trace!(iface, rt, "update triggered");

                async move {
                    let rt_dump = rt
                        .then(|| net_table::dump(FamilyOrBoth::Both, DumpType::Route2, 0))
                        .transpose()?;

                    let if_dump = iface
                        .then(|| net_table::dump(FamilyOrBoth::Both, DumpType::Interface2, 0))
                        .transpose()?;

                    Ok((rt_dump, if_dump)) as std::io::Result<(OptDump, OptDump)>
                }
            })
            .scan(State::default(), |state, x| {
                let events = update_state(state, x);

                async move { Some(futures_util::stream::iter(events)) }
            })
            .flatten();

        Ok(Box::pin(stream))
    }
}

/// Decode a message from the socket, rejecting irrelevant updates and reporting what
/// kind of update this represents ([`UpdateKind::Route`] or [`UpdateKind::Interface`]).
/// The relevant kind of update will eventually trigger a [`net_table::dump`] to update the
/// [`State`].
///
/// A message that can't be read ends neither the stream nor the updates: it is logged, and both
/// tables are dumped again.
async fn process_raw_socket_msg(msg: bytes::BytesMut) -> std::io::Result<Option<UpdateKind>> {
    Ok(socket_msg_kind(msg.as_ref()))
}

fn socket_msg_kind(msg: &[u8]) -> Option<UpdateKind> {
    let msg = match Message::parse(msg) {
        Ok((_rest, msg)) => msg,
        Err(error) => {
            tracing::warn!(%error, len = msg.len(), "a PF_ROUTE message that can't be read");
            return Some(UpdateKind::Unknown);
        }
    };

    // Reject don't-care message types (RTM_MISS, RTM_LOCK, RTM_RESOLVE, RTM_REDIRECT), etc.
    if !matches!(
        msg.header.header().ty,
        MessageType::Add
            | MessageType::Change
            | MessageType::Delete
            | MessageType::NewAddr
            | MessageType::DelAddr
            | MessageType::Get
            | MessageType::Get2
    ) {
        tracing::trace!(ty = ?msg.header.header().ty, "irrelevant message type");
        return None;
    }

    if msg.ignored_interface_name() {
        tracing::trace!(
            name = %msg.interface_name().unwrap().name,
            "ignored interface"
        );

        return None;
    }

    let dst = msg.dest_addr();
    if matches!(
        msg.header,
        MessageHeader::Route(..) | MessageHeader::Route2(..)
    ) && let Some(dst) = dst
        && is_unicast_link_local(dst.addr())
    {
        tracing::trace!("ignore unicast link local");
        return None;
    }

    // Explicitly reject multicast address updates. Following the Go, IfInfo
    // messages are also discarded (only care about routes and unicast addr changes).
    match msg.header {
        MessageHeader::MulticastAddr(..)
        | MessageHeader::MulticastAddr2(..)
        | MessageHeader::Interface(..)
        | MessageHeader::Interface2(..) => {
            tracing::trace!("ignore socket msg type");
            None
        }
        MessageHeader::InterfaceAddr(_) => Some(UpdateKind::Interface),
        MessageHeader::Route(_) | MessageHeader::Route2(_) => Some(UpdateKind::Route),
    }
}

type OptDump = Option<Vec<u8>>;

/// The messages of a dump, each split off by its own length. One that can't be read is skipped and
/// logged. The second value says whether all were read: if not, what the dump left out is unknown.
fn read_dump(mut input: &[u8]) -> (Vec<Message<'_>>, bool) {
    let mut messages = vec![];
    let mut complete = true;
    while !input.is_empty() {
        let Some((chunk, rest)) = net_table::split_msg(input) else {
            tracing::warn!(
                left = input.len(),
                "the rest of a routing dump can't be read"
            );
            return (messages, false);
        };
        input = rest;
        match Message::parse.parse_complete(chunk) {
            Ok((_, msg)) => messages.push(msg),
            Err(error) => {
                tracing::warn!(%error, len = chunk.len(), "skipping a routing message that can't be read");
                complete = false;
            }
        }
    }
    (messages, complete)
}

/// Process [`net_table::dump`]s, updating the current [`State`] and producing [`Event`]s
/// based on the delta.
fn update_state(
    state: &mut State,
    x: std::io::Result<(OptDump, OptDump)>,
) -> Vec<std::io::Result<Event>> {
    let mut events = vec![];

    let (rt_dump, if_dump) = match x {
        Ok(x) => x,
        Err(e) => return vec![Err(e)],
    };

    if let Some(rt_dump) = rt_dump {
        update_rt(state, &rt_dump, &mut events);
    }

    if let Some(if_dump) = if_dump {
        update_iface(state, &if_dump, &mut events);
    }

    events
}

/// Reconcile the route state with a new route dump, adding any deltas to the event vec.
///
/// If a message of the dump can't be read, no route is taken for removed: it may have been in that
/// one.
fn update_rt(state: &mut State, input: &[u8], events: &mut Vec<std::io::Result<Event>>) {
    let mut routes_maybe_deleted = state.routes.keys().cloned().collect::<HashSet<_>>();

    let (messages, complete) = read_dump(input);
    if !complete {
        routes_maybe_deleted.clear();
    }
    for msg in messages {
        tracing::trace!(?msg);

        let Some(evt) = msg.as_event() else {
            continue;
        };

        tracing::trace!(?evt);

        match evt {
            Event::RouteUpsert(iid, rt) => {
                let key = (iid.clone(), rt.unique());

                routes_maybe_deleted.remove(&key);

                if let Some(cur_rt) = state.routes.get(&key) {
                    if cur_rt == &rt {
                        continue;
                    }

                    tracing::debug!(old_rt = ?cur_rt, new_rt = ?rt, "update rt");
                }

                events.push(Ok(Event::RouteUpsert(iid, rt.clone())));
                state.routes.insert(key.clone(), rt);
            }

            other => tracing::warn!(?other, "not a route, in a route dump"),
        }
    }

    for (iid, rtu) in routes_maybe_deleted {
        state.routes.remove(&(iid.clone(), rtu.clone()));

        events.push(Ok(Event::RouteRemoved(
            iid,
            Route {
                dst: rtu.0,
                gateway: rtu.1,
                metric: 0,
            },
        )));
    }
}

/// Reconcile the interface state with a new interface dump, adding any deltas to the event vec.
///
/// If a message of the dump can't be read, no interface or address is taken for removed: it may
/// have been in that one.
fn update_iface(state: &mut State, input: &[u8], events: &mut Vec<std::io::Result<Event>>) {
    let mut new_interface_state =
        HashMap::<InterfaceId, (Option<Interface>, HashSet<IpNet>)>::default();

    let (messages, complete) = read_dump(input);
    for msg in messages {
        tracing::trace!(?msg);

        let Some(evt) = msg.as_event() else {
            continue;
        };

        tracing::trace!(?evt);

        match evt {
            Event::InterfaceUpsert(iface) => {
                let (iface_entry, _addrs) = new_interface_state
                    .entry(iface.id.clone())
                    .or_insert_with(|| (None, Default::default()));

                *iface_entry = Some(iface);
            }

            Event::AddrUpsert(iid, inet) => {
                let (_iface, addrs) = new_interface_state
                    .entry(iid)
                    .or_insert_with(|| (None, Default::default()));

                addrs.insert(inet);
            }

            other => tracing::warn!(?other, "not an interface, in an interface dump"),
        }
    }

    new_interface_state.retain(|_iid, (iface, _addrs)| iface.is_some());

    let old_iids = state
        .interfaces
        .keys()
        .cloned()
        .collect::<HashSet<InterfaceId>>();
    let new_iids = new_interface_state
        .keys()
        .cloned()
        .collect::<HashSet<InterfaceId>>();

    if complete {
        for deleted in old_iids.difference(&new_iids) {
            events.push(Ok(Event::InterfaceRemoved(deleted.clone())));
            state.interfaces.remove(deleted);
        }
    }

    for (added, (iface, mut addrs)) in new_interface_state {
        // Kept by the retain above.
        let Some(iface) = iface else {
            continue;
        };

        match state.interfaces.get_mut(&added) {
            Some((old_iface, old_addrs)) => {
                // Reconcile addrs
                {
                    if complete {
                        for &deleted in old_addrs.difference(&addrs) {
                            events.push(Ok(Event::AddrRemoved(iface.id.clone(), deleted)));
                        }
                    } else {
                        addrs.extend(old_addrs.iter().copied());
                    }

                    for &added in addrs.difference(old_addrs) {
                        events.push(Ok(Event::AddrUpsert(iface.id.clone(), added)));
                    }

                    *old_addrs = addrs;
                }

                if old_iface != &iface {
                    events.push(Ok(Event::InterfaceUpsert(iface.clone())));
                    *old_iface = iface;
                }
            }
            // New interface: kept, so that the next dump compares with it.
            None => {
                for &addr in &addrs {
                    events.push(Ok(Event::AddrUpsert(iface.id.clone(), addr)));
                }

                events.push(Ok(Event::InterfaceUpsert(iface.clone())));
                state.interfaces.insert(added, (iface, addrs));
            }
        }
    }
}

fn iid(index: impl Into<u64>) -> InterfaceId {
    InterfaceId::new(MonType::PF_ROUTE, index.into())
}

/// Report whether we should ignore route and interface changes related to the given interface name.
///
/// These interface names typically specify interfaces which do not provide meaningful underlay
/// routing opportunities.
///
/// See <https://github.com/tailscale/tailscale/tree/2767100/net/netmon/netmon_darwin.go#L134>
pub fn ignore_interface_name(name: &str) -> bool {
    regex::regex!(r#"^(:?llw|awdl|ipsec|gif|XHC|anpi|lo|utun)\d*$"#).is_match(name)
}

fn is_unicast_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const ROUTES: &[u8] = include_bytes!("../../tests/macos_rt2_san.dat");
    const INTERFACES: &[u8] = include_bytes!("../../tests/macos_if2_san.dat");

    /// The start of each message of a dump.
    fn starts(mut dump: &[u8]) -> Vec<usize> {
        let mut at = vec![];
        let len = dump.len();
        while let Some((msg, rest)) = net_table::split_msg(dump) {
            at.push(len - dump.len());
            assert!(!msg.is_empty());
            dump = rest;
        }
        at
    }

    fn removed(events: &[std::io::Result<Event>]) -> usize {
        let removed = |e: &&std::io::Result<Event>| {
            matches!(
                e,
                Ok(Event::RouteRemoved(..) | Event::InterfaceRemoved(..) | Event::AddrRemoved(..))
            )
        };
        events.iter().filter(removed).count()
    }

    /// Of a dump with a message that can't be read in the middle, the others still count, and
    /// nothing is taken for removed, as it may have been in that one.
    #[test]
    fn a_bad_message_in_a_dump_removes_nothing() {
        type Update = fn(&mut State, &[u8], &mut Vec<std::io::Result<Event>>);
        let samples: [(&str, &[u8], Update); 2] = [
            ("routes", ROUTES, update_rt),
            ("interfaces", INTERFACES, update_iface),
        ];
        for (name, dump, update) in samples {
            let mut state = State::default();
            let mut events = vec![];
            update(&mut state, dump, &mut events);
            let known = state.routes.len() + state.interfaces.len();
            assert!(known > 0, "{name}");

            let starts = starts(dump);
            let middle = starts[starts.len() / 2];
            // An unknown message type, and a length that ends the dump.
            for (offset, value) in [(3, 0xee), (0, 0), (0, 1)] {
                let mut bad = dump.to_vec();
                bad[middle + offset] = value;
                let mut events = vec![];
                update(&mut state, &bad, &mut events);
                assert_eq!(removed(&events), 0, "{name}: byte {offset} = {value}");
                assert_eq!(
                    state.routes.len() + state.interfaces.len(),
                    known,
                    "{name}: byte {offset} = {value}"
                );
            }

            // Read in full again, nothing has changed.
            let mut events = vec![];
            update(&mut state, dump, &mut events);
            assert!(events.is_empty(), "{name}: {events:?}");
        }
    }

    /// A message on the socket that can't be read has both tables dumped again.
    #[test]
    fn an_unreadable_socket_message_dumps_both() {
        for msg in [
            &[][..],
            &[0, 0, 5, 1],
            &[8, 0, 5, 0xee, 0, 0, 0, 0],
            &[200, 0, 5, 1],
        ] {
            assert!(matches!(socket_msg_kind(msg), Some(UpdateKind::Unknown)));
        }
    }

    /// Nothing the kernel could send panics: arbitrary bytes, and each byte of each message of the
    /// samples set to a few values.
    #[test]
    fn no_bytes_panic() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let len = (next() % 300) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if len >= 4 {
                bytes[..2].copy_from_slice(&(len as u16).to_ne_bytes());
                bytes[2] = 5;
                bytes[3] = (next() % 20) as u8;
            }
            std::hint::black_box(socket_msg_kind(&bytes));
            std::hint::black_box(read_dump(&bytes));
        }

        for dump in [ROUTES, INTERFACES] {
            let starts = starts(dump);
            for (i, &start) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(dump.len());
                let mut msg = dump[start..end].to_vec();
                for at in 0..msg.len() {
                    let was = msg[at];
                    for value in [0, 1, 2, 0x1e, 0x80, 0xff] {
                        msg[at] = value;
                        std::hint::black_box(socket_msg_kind(&msg));
                        std::hint::black_box(read_dump(&msg));
                    }
                    msg[at] = was;
                }
            }
        }
    }
}
