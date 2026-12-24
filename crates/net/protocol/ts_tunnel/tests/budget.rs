//! What sealing and opening a batch costs, counted: allocations, and whether a packet's bytes were moved.
//! Packets made with room for the tunnel ([`PacketMut::for_tunnel`]) are sealed and opened where they are,
//! and a batch costs a few allocations, not some per packet.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    net::SocketAddr,
    time::Instant,
};

use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId, Source};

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

/// The most allocations that sealing a batch may cost, whatever its size: none per packet.
const TO_SEAL: usize = 2;

/// The same for opening one: its maps and vectors.
const TO_OPEN: usize = 6;

const PEER: PeerId = PeerId(1);

fn addr(port: u16) -> Source {
    Source::Udp(SocketAddr::from(([192, 0, 2, 1], port)))
}

/// Two endpoints with a session between them, A to B.
fn connected() -> (Endpoint, Endpoint) {
    let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (mut a, mut b) = (Endpoint::new(a_key.clone()), Endpoint::new(b_key.clone()));
    a.upsert_peer(PeerConfig::new(PEER, b_key.public, [0; 32]));
    b.upsert_peer(PeerConfig::new(PEER, a_key.public, [0; 32]));
    let now = Instant::now();

    let mut to_b = a
        .send(now, [(PEER, vec![PacketMut::from(b"first")])])
        .to_peers;
    for _ in 0..4 {
        let from_a = to_b.remove(&PEER).unwrap_or_default();
        let to_a = b.recv(now, addr(1), from_a).to_peers;
        let from_b = to_a.get(&PEER).cloned().unwrap_or_default();
        to_b = a.recv(now, addr(2), from_b).to_peers;
    }
    // Until B has seen data on the session, as it confirms it.
    let sealed = a
        .send(now, [(PEER, vec![PacketMut::from(b"second")])])
        .to_peers;
    let delivered = b
        .recv(now, addr(1), sealed.into_values().flatten())
        .to_local;
    assert!(delivered.contains_key(&PEER), "no session");
    (a, b)
}

fn batch(n: usize) -> Vec<PacketMut> {
    (0..n)
        .map(|i| {
            let mut packet = PacketMut::for_tunnel(1280);
            // An IPv4 header's version and length, so that the padding comes off on arrival.
            packet.extend_from_slice(&[0x45, 0, 0x05, 0x00]);
            packet.extend_from_slice(&[i as u8; 1276]);
            packet
        })
        .collect()
}

/// `sealed` as UDP receive hands it on: side by side in a slab, each a slice of it.
fn as_received(slabs: &mut ts_packet::Slabs, sealed: Vec<PacketMut>) -> Vec<PacketMut> {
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

/// Seals and opens a batch of `n` packets, checks that none moved, and says how many allocations each took.
/// They are opened as UDP receive hands them on.
fn seal_and_open(
    a: &mut Endpoint,
    b: &mut Endpoint,
    slabs: &mut ts_packet::Slabs,
    n: usize,
) -> (usize, usize) {
    let packets = batch(n);
    let sent: Vec<_> = packets.iter().map(|p| p.as_ptr() as usize).collect();
    let now = Instant::now();

    let (sealed, sealing) = allocations(|| a.send(now, [(PEER, packets)]).to_peers);
    let sealed = sealed.into_values().flatten().collect::<Vec<_>>();
    assert_eq!(sealed.len(), n);
    for (packet, at) in sealed.iter().zip(&sent) {
        assert_eq!(packet.as_ptr() as usize, at - 16, "moved to be sealed");
        assert_eq!(packet.len(), 16 + 1280 + 16);
    }
    let sealed = as_received(slabs, sealed);
    let arrived: Vec<_> = sealed.iter().map(|p| p.as_ptr() as usize).collect();

    let (opened, opening) = allocations(|| b.recv(now, addr(1), sealed).to_local);
    let opened = opened.into_values().flatten().collect::<Vec<_>>();
    assert_eq!(opened.len(), n);
    for (i, (packet, at)) in opened.iter().zip(&arrived).enumerate() {
        assert_eq!(packet.as_ptr() as usize, at + 16, "moved to be opened");
        assert_eq!(&packet[4..], &[i as u8; 1276]);
    }
    (sealing, opening)
}

/// Whatever the size of a batch, it costs the same few allocations: none per packet.
#[test]
fn a_batch_is_sealed_and_opened_in_place() {
    let (mut a, mut b) = connected();
    let mut slabs = ts_packet::Slabs::new(32 * 65535, 4);
    let counts: Vec<_> = [16, 64, 250]
        .into_iter()
        .map(|n| seal_and_open(&mut a, &mut b, &mut slabs, n))
        .collect();
    eprintln!("allocations (seal, open) for 16, 64 and 250 packets: {counts:?}");
    assert!(
        counts
            .iter()
            .all(|&(seal, open)| seal <= TO_SEAL && open <= TO_OPEN),
        "{counts:?}"
    );
}

/// Packets that arrive side by side in one buffer, as GRO's slices of a slab do, are opened with at least 16
/// bytes of room in front: enough for a TUN's own header (a 10-byte virtio header, macOS's 4 bytes). Growing
/// into it never touches the packet before; growing past it moves the packet instead.
#[test]
fn an_opened_packet_has_room_in_front_of_its_own() {
    let (mut a, mut b) = connected();
    let now = Instant::now();
    let sealed: Vec<_> = a
        .send(now, [(PEER, batch(8))])
        .to_peers
        .into_values()
        .flatten()
        .collect();
    let mut slab = bytes::BytesMut::new();
    for packet in &sealed {
        slab.extend_from_slice(packet);
    }
    let arrived: Vec<_> = sealed
        .iter()
        .map(|packet| PacketMut::from(slab.split_to(packet.len())))
        .collect();

    let mut opened: Vec<_> = b
        .recv(now, addr(1), arrived)
        .to_local
        .into_values()
        .flatten()
        .collect();
    assert_eq!(opened.len(), 8);
    for packet in &opened {
        assert!(packet.headroom() >= 16, "{}", packet.headroom());
    }
    let before: Vec<Vec<u8>> = opened.iter().map(|p| p.as_ref().to_vec()).collect();

    for i in (1..opened.len()).step_by(2) {
        let at = opened[i].as_ptr();
        opened[i].grow_front(16);
        assert_eq!(
            opened[i].as_ptr(),
            at.wrapping_sub(16),
            "moved to grow into its room"
        );
        assert_eq!(&opened[i][..16], &[0; 16]);
        assert_eq!(&opened[i][16..], before[i].as_slice());
        assert_eq!(
            opened[i - 1].as_ref(),
            before[i - 1].as_slice(),
            "the one before changed"
        );
    }
    // Past its room: moved, and the one before is untouched.
    let at = opened[2].as_ptr();
    opened[2].grow_front(17);
    assert_ne!(opened[2].as_ptr(), at.wrapping_sub(17));
    assert_eq!(&opened[2][17..], before[2].as_slice());
    assert_eq!(opened[1][16..], before[1][..]);
}
