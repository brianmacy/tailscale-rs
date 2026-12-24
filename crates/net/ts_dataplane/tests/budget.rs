//! What the dataplane costs a batch on its way through, counted: allocations, and whether a packet's bytes
//! were moved. A batch costs a few allocations in each direction, the same whatever its size: none per packet.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    net::IpAddr,
    sync::Arc,
};

use ipnet::IpNet;
use ts_bart::RoutingTable;
use ts_dataplane::{
    DataPlane,
    overlay_router::{inbound, outbound},
};
use ts_packet::{HEAD_ROOM, PacketMut, Slabs, TAIL_ROOM};
use ts_packetfilter::{BTreeFilter, DstMatch, IpProto, Rule, SrcMatch};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

/// Counts the allocations made on each thread.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn count() {
    let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: passes everything on to the system's allocator, and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: as the caller promised.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The allocations that `f` makes on this thread.
fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATIONS.with(Cell::get);
    let out = f();
    (out, ALLOCATIONS.with(Cell::get) - before)
}

const PEER: PeerId = PeerId(1);
const OVERLAY: OverlayTransportId = OverlayTransportId(1);
const UNDERLAY: UnderlayTransportId = UnderlayTransportId(1);

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

/// A dataplane as `me`, with one peer: `them`, through UNDERLAY.
fn node(key: NodeKeyPair, me: IpNet, them: IpNet, their_key: &NodeKeyPair) -> DataPlane {
    let mut dp = DataPlane::new(key);
    dp.wireguard.upsert_peer(ts_tunnel::PeerConfig::new(
        ts_tunnel::PeerId(PEER.0),
        their_key.public,
        [0u8; 32],
    ));
    let (mut out, mut src, mut inb) = (
        ts_bart::Table::default(),
        ts_bart::Table::default(),
        ts_bart::Table::default(),
    );
    out.insert(them, outbound::RouteAction::Wireguard(PEER));
    src.insert(them, PEER);
    inb.insert(me, inbound::RouteAction::ToOverlay(OVERLAY));
    dp.or_out.swap(out);
    dp.or_in.swap(inb);
    dp.src_filter_in = Arc::new(src);
    dp.ur_out
        .table
        .insert(PEER, (UNDERLAY, DynEndpoint::derp(their_key.public)));
    let mut filter = BTreeFilter::new();
    filter.insert(
        ts_packetfilter::DEFAULT_RULESET_NAME.into(),
        vec![Rule {
            src: SrcMatch {
                pfxs: vec![them],
                caps: vec![],
            },
            protos: vec![IpProto::UDP],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec![me],
            }],
        }],
    );
    dp.packet_filter = Arc::new(filter);
    dp
}

/// A UDP packet of 1280 bytes from A to B, numbered, cut from `slabs` as `PacketSender::buffer` does.
fn packet(slabs: &mut Slabs, i: u16) -> PacketMut {
    sized(slabs, i, 1280)
}

/// The same, of `len` bytes, at least 30.
fn sized(slabs: &mut Slabs, i: u16, len: usize) -> PacketMut {
    let (src, dst): (IpAddr, IpAddr) =
        ("100.64.0.1".parse().unwrap(), "100.64.0.2".parse().unwrap());
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) else {
        unreachable!()
    };
    let payload: Vec<u8> = i.to_be_bytes().into_iter().cycle().take(len - 28).collect();
    let builder = etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64).udp(40000, 53000);
    let mut packet = slabs.packet(HEAD_ROOM, builder.size(payload.len()) + TAIL_ROOM);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, &payload).unwrap();
    packet.extend_from_slice(&bytes);
    packet
}

/// What A sends to B, as B receives it.
fn to_b(a: &mut DataPlane, packets: Vec<PacketMut>) -> Vec<PacketMut> {
    a.process_outbound(packets)
        .to_peers
        .into_values()
        .flatten()
        .collect()
}

/// Two dataplanes with a session between them, A to B.
fn connected() -> (DataPlane, DataPlane, DynEndpoint) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a_net, b_net) = (net("100.64.0.1/32"), net("100.64.0.2/32"));
    let mut a = node(a_key.clone(), a_net, b_net, &b_key);
    let mut b = node(b_key.clone(), b_net, a_net, &a_key);
    let (from_a, from_b) = (
        DynEndpoint::derp(a_key.public),
        DynEndpoint::derp(b_key.public),
    );
    let mut slabs = Slabs::new(256 << 10, 4);
    for _ in 0..4 {
        let sent = to_b(&mut a, vec![packet(&mut slabs, 0)]);
        let back = b.process_inbound(&from_a, sent);
        let answer: Vec<_> = back.to_peers.into_values().flatten().collect();
        let back = a.process_inbound(&from_b, answer);
        if !back.to_local.is_empty() {
            break;
        }
    }
    let sent = to_b(&mut a, vec![packet(&mut slabs, 0)]);
    assert!(
        !b.process_inbound(&from_a, sent).to_local.is_empty(),
        "no session"
    );
    (a, b, from_a)
}

/// `sealed` as UDP receive hands it on: side by side in a slab, each a slice of it.
fn as_received(slabs: &mut Slabs, sealed: Vec<PacketMut>) -> Vec<PacketMut> {
    let total = sealed.iter().map(|p| p.len()).sum();
    let slab = slabs.room(total).expect("a free slab");
    let mut at = 0;
    for packet in &sealed {
        slab[at..at + packet.len()].copy_from_slice(packet);
        at += packet.len();
    }
    sealed
        .iter()
        .map(|packet| PacketMut::from(slab.split_to(packet.len())))
        .collect()
}

/// Sends a batch of `n` from A to B, checks that it arrives whole and that no packet moved on the way, and
/// says how many allocations each side made.
fn through(a: &mut DataPlane, b: &mut DataPlane, from_a: &DynEndpoint, n: u16) -> (usize, usize) {
    let mut slabs = Slabs::new(256 << 10, 4);
    let packets: Vec<_> = (0..n).map(|i| packet(&mut slabs, i)).collect();
    let made: Vec<_> = packets.iter().map(|p| p.as_ptr() as usize).collect();

    let (sent, sending) = allocations(|| a.process_outbound(packets).to_peers);
    let sent: Vec<_> = sent.into_values().flatten().collect();
    assert_eq!(sent.len(), n as usize);
    let mut received = Slabs::new(32 * 65535, 4);
    for (packet, at) in sent.iter().zip(&made) {
        assert_eq!(packet.as_ptr() as usize, at - 16, "moved on the way out");
    }

    let sent = as_received(&mut received, sent);
    let arrived: Vec<_> = sent.iter().map(|p| p.as_ptr() as usize).collect();
    let (received, receiving) = allocations(|| b.process_inbound(from_a, sent).to_local);
    let received: Vec<_> = received.into_values().flatten().collect();
    assert_eq!(received.len(), n as usize);
    for (i, (packet, at)) in received.iter().zip(&arrived).enumerate() {
        assert_eq!(packet.as_ptr() as usize, at + 16, "moved on the way in");
        assert_eq!(&packet[28..30], (i as u16).to_be_bytes());
    }
    (sending, receiving)
}

/// The most allocations that a batch may cost on its way out, whatever its size: the routers' maps and
/// vectors, the tunnel's, and a map that grows once in a while.
const OUT: usize = 10;

/// The same on its way in.
const IN: usize = 11;

#[test]
fn a_batch_costs_no_allocation_per_packet() {
    let (mut a, mut b, from_a) = connected();
    let counts: Vec<_> = [16, 64, 250, 1000]
        .into_iter()
        .map(|n| through(&mut a, &mut b, &from_a, n))
        .collect();
    eprintln!("allocations (out, in) for 16, 64, 250 and 1000 packets: {counts:?}");
    assert!(
        counts.iter().all(|&(out, inb)| out <= OUT && inb <= IN),
        "{counts:?}"
    );
}

/// The largest packet that an embedder sends: the tunnel's MTU, or a common Ethernet one.
const MTU: usize = 1500;

/// A packet from `PacketSender::buffer(len)`, filled to `len`, is padded and sealed where it is, at no
/// allocation of its own, for every length up to the MTU.
#[test]
fn a_buffer_of_any_size_is_sealed_where_it_is() {
    let (mut a, _b, _) = connected();
    let mut slabs = Slabs::default();
    let lens: Vec<usize> = (30..=MTU).collect();
    let packets: Vec<_> = lens.iter().map(|&len| sized(&mut slabs, 0, len)).collect();
    let made: Vec<_> = packets.iter().map(|p| p.as_ptr() as usize).collect();

    let (sent, allocated) = allocations(|| a.process_outbound(packets).to_peers);
    let sent: Vec<_> = sent.into_values().flatten().collect();
    assert_eq!(sent.len(), lens.len());
    for ((packet, at), len) in sent.iter().zip(&made).zip(&lens) {
        assert_eq!(packet.as_ptr() as usize, at - 16, "{len} bytes moved");
        assert_eq!(
            packet.len(),
            16 + len.next_multiple_of(16) + 16,
            "{len} bytes"
        );
    }
    assert!(allocated <= OUT, "{allocated}");
}
