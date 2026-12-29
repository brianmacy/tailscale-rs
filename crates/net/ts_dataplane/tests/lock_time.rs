//! How long the dataplane's lock, which packets wait for, is held by the changes that the runtime makes, with
//! 1,000 peers (#36): the time from taking it to letting it go, publishing included. A measurement, to run in
//! release mode:
//!
//! `cargo test --release -p ts_dataplane --test lock_time -- --ignored --nocapture`

#![cfg(feature = "async_tokio")]

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    async_tokio::{Backpressure, DataPlane},
    overlay_router::outbound,
};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

const PEERS: u32 = 1000;
const ROUNDS: usize = 50;

/// What the runtime sends the dataplane for its peers' routes (`PeerRouteUpdate`), made beside the path.
struct Routes {
    overlay_out: std::sync::Arc<ts_bart::Table<outbound::RouteAction>>,
    underlay: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
    addresses: HashMap<SocketAddr, ts_tunnel::PeerId>,
}

fn address(i: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x6440_0000 + i + 2)
}

fn peers() -> Vec<(PeerId, NodeKeyPair)> {
    (0..PEERS)
        .map(|i| (PeerId(i + 1), NodeKeyPair::random()))
        .collect()
}

fn routes(peers: &[(PeerId, NodeKeyPair)], underlay: UnderlayTransportId) -> Routes {
    let mut overlay_out = ts_bart::Table::default();
    let mut routes = HashMap::new();
    let mut addresses = HashMap::new();
    for (i, (id, _)) in (0..).zip(peers) {
        let addr = IpNet::from(IpAddr::V4(address(i)));
        overlay_out.insert(addr, outbound::RouteAction::Wireguard(*id));
        let endpoint = SocketAddr::from((address(i), 41641));
        routes.insert(*id, (underlay, DynEndpoint::udp(endpoint)));
        addresses.insert(endpoint, ts_tunnel::PeerId(id.0));
    }
    Routes {
        overlay_out: overlay_out.into(),
        underlay: routes,
        addresses,
    }
}

/// How long `change` holds the lock, from taking it to letting it go.
async fn held(dp: &DataPlane, change: impl FnOnce(&mut ts_dataplane::DataPlane)) -> Duration {
    let start = Instant::now();
    {
        let mut inner = dp.inner().await;
        change(&mut inner);
    }
    start.elapsed()
}

/// The median and the longest of `times`.
fn spread(mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort();
    (times[times.len() / 2], times[times.len() - 1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement; run it in release mode"]
async fn lock_time_with_a_thousand_peers() {
    let peers = peers();
    let mut first_peers = vec![];
    let mut first_routes = vec![];
    let mut all_routes = vec![];
    let mut one_peer = vec![];
    let mut one_field = vec![];
    for _ in 0..ROUNDS {
        let (dp, ..) = DataPlane::new(NodeKeyPair::random());
        let (underlay, _sent, _arrivals) = dp.new_underlay_transport(Backpressure::Wait).await;
        let routes = routes(&peers, underlay);

        // The first netmap: WireGuard's peers, as `apply_peers` gives them, then the routes.
        first_peers.push(
            held(&dp, |dp| {
                for (id, key) in &peers {
                    dp.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
                        ts_tunnel::PeerId(id.0),
                        key.public,
                        [0; 32],
                    ));
                }
            })
            .await,
        );
        // As a `PeerRouteUpdate` does: its tables made before the lock, and put in place under it.
        let route_update = || {
            let (overlay, underlay, retries, addresses) = (
                routes.overlay_out.clone(),
                routes.underlay.clone(),
                routes.underlay.clone(),
                routes.addresses.clone(),
            );
            move |dp: &mut ts_dataplane::DataPlane| {
                dp.or_out.set(overlay);
                dp.set_underlay_routes(underlay);
                dp.ur_out.handshake_retries = retries;
                dp.wireguard.set_peer_addresses(addresses);
            }
        };
        first_routes.push(held(&dp, route_update()).await);
        // Any later change to one peer's way, which sends all the routes again.
        all_routes.push(held(&dp, route_update()).await);
        // One peer with a new key.
        let (id, _) = peers[PEERS as usize / 2];
        let key = NodeKeyPair::random().public;
        one_peer.push(
            held(&dp, |dp| {
                dp.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
                    ts_tunnel::PeerId(id.0),
                    key,
                    [0; 32],
                ));
            })
            .await,
        );
        // A change of one field, as of the PeerAPI addresses.
        one_field.push(held(&dp, |dp| dp.peer_api = vec![]).await);
    }
    for (what, times) in [
        ("first netmap, wireguard's peers", first_peers),
        ("first netmap, routes", first_routes),
        ("routes again", all_routes),
        ("one peer's key", one_peer),
        ("one field", one_field),
    ] {
        let (median, longest) = spread(times);
        println!("{PEERS} peers, {what}: median {median:?}, longest {longest:?} of {ROUNDS}");
    }
}
