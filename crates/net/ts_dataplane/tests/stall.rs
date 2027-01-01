//! An underlay that is waited for and stops taking packets for a moment is passed over meanwhile; once it takes
//! them again, packets from overlays wait for it again, rather than being sealed and then dropped.

#![cfg(feature = "async_tokio")]

use std::{net::IpAddr, sync::Arc, time::Duration};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    async_tokio::{Arrivals, Backpressure, DataPlane, FromOverlay, Rx, ToUnderlay, Tx},
    overlay_router::{inbound, outbound},
};
use ts_packet::PacketMut;
use ts_packetfilter::{BTreeFilter, DstMatch, IpProto, Rule, SrcMatch};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

struct Node {
    dp: Arc<DataPlane>,
    key: NodeKeyPair,
    addr: IpNet,
    underlay: UnderlayTransportId,
    overlay_id: OverlayTransportId,
    up: Tx<FromOverlay>,
    from_net: Arrivals,
}

async fn node(addr: &str) -> (Node, Rx<ToUnderlay>) {
    let key = NodeKeyPair::random();
    let (dp, ..) = DataPlane::new(key.clone());
    let dp = Arc::new(dp);
    let (underlay, sent, from_net) = dp.new_underlay_transport(Backpressure::Wait).await;
    let (overlay_id, up, down) = dp.new_overlay_transport().await;
    // What arrives is not looked at.
    tokio::spawn(async move {
        let mut down = down;
        while down.recv().await.is_some() {}
    });
    let node = Node {
        dp,
        key,
        addr: addr.parse().unwrap(),
        underlay,
        overlay_id,
        up,
        from_net,
    };
    (node, sent)
}

async fn configure(node: &Node, peer: &Node) {
    let mut inner = node.dp.inner().await;
    let id = PeerId(1);
    inner.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
        ts_tunnel::PeerId(id.0),
        peer.key.public,
        [0u8; 32],
    ));
    let mut out = ts_bart::Table::default();
    out.insert(peer.addr, outbound::RouteAction::Wireguard(id));
    let mut src = ts_bart::Table::default();
    src.insert(peer.addr, id);
    let mut inb = ts_bart::Table::default();
    inb.insert(node.addr, inbound::RouteAction::ToOverlay(node.overlay_id));
    inner
        .ur_out
        .table
        .insert(id, (node.underlay, DynEndpoint::derp(peer.key.public)));
    inner.or_out.swap(out);
    inner.or_in.swap(inb);
    inner.set_source_filter(Arc::new(src));
    let mut filter = BTreeFilter::new();
    filter.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: vec![peer.addr],
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec![node.addr],
            }],
        }],
    );
    inner.packet_filter = Arc::new(filter);
}

fn packet(src: &Node, dst: &Node) -> PacketMut {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.addr.addr(), dst.addr.addr()) else {
        unreachable!("v4");
    };
    let builder = etherparse::PacketBuilder::ipv4(s.octets(), d.octets(), 64).udp(40000, 53000);
    let payload = [7u8; 1200];
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();
    PacketMut::from(&out[..])
}

/// Takes up to 16 packets a millisecond from `sent`, for `time`.
async fn read_for(sent: &mut Rx<ToUnderlay>, time: Duration) {
    let end = tokio::time::Instant::now() + time;
    while tokio::time::Instant::now() < end {
        let mut taken = 0;
        while taken < 16 {
            let Ok(Some((_, packets))) =
                tokio::time::timeout(Duration::from_millis(1), sent.recv()).await
            else {
                break;
            };
            taken += packets.len();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A floods B over an underlay that is waited for. Its reader stops for 80 ms, longer than A waits for it, and
/// then takes 16 packets a millisecond, slower than A could seal them. Once it goes on, A waits for it again:
/// nothing more is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_stall_the_underlay_is_waited_for_again() {
    let ((a, mut a_sent), (b, mut b_sent)) =
        (node("100.64.0.1/32").await, node("100.64.0.2/32").await);
    configure(&a, &b).await;
    configure(&b, &a).await;
    tokio::spawn(a.dp.clone().run());
    tokio::spawn(b.dp.clone().run());
    {
        let (to_a, a_underlay, from_b) = (a.from_net.clone(), a.underlay, b.key.public);
        tokio::spawn(async move {
            while let Some((_, packets)) = b_sent.recv().await {
                to_a.receive((a_underlay, DynEndpoint::derp(from_b), packets))
                    .unwrap();
            }
        });
    }
    // A's packets reach B until the session is up; then they are only taken, as by a socket.
    a.up.send((a.overlay_id, vec![packet(&a, &b)]))
        .await
        .unwrap();
    while let Some((_, packets)) = a_sent.recv().await {
        let data = packets.iter().any(|p| p.as_ref().first() == Some(&4));
        b.from_net
            .receive((b.underlay, DynEndpoint::derp(a.key.public), packets))
            .unwrap();
        if data {
            break;
        }
    }
    let flood = {
        let (up, id) = (a.up.clone(), a.overlay_id);
        let batch: Vec<_> = (0..64).map(|_| packet(&a, &b)).collect();
        tokio::spawn(async move {
            loop {
                up.send((id, batch.clone())).await.unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;

    // The stall, and a little after it.
    tokio::time::sleep(Duration::from_millis(80)).await;
    read_for(&mut a_sent, Duration::from_millis(100)).await;
    let after_stall = a.dp.dropped().await.to_underlay;
    read_for(&mut a_sent, Duration::from_millis(1000)).await;
    let dropped = a.dp.dropped().await.to_underlay - after_stall;
    flood.abort();
    assert_eq!(dropped, 0, "dropped while the underlay takes packets again");
}
