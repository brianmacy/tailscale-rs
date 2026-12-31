//! Packets for a peer whose direct path takes small packets only (brianmacy/tailscale-rs#69): such a path carries
//! 1280 bytes on the wire, not a full tunnel packet, so what goes into the tunnel to that peer is kept to
//! [`SMALL_PATH_INNER`] bytes, and the path stays direct rather than going through DERP.
//!
//! - A TCP SYN, in either direction, gets an MSS that fits, so that new connections need no splitting. It also makes
//!   the peer send small segments, Go's peers too.
//! - A larger packet is split with plain IP fragmentation before it is sealed, the first fragment first; the
//!   receiving system puts it together, so the peer needs to know nothing of this. Over IPv4, a packet keeps its
//!   identification, unless it says "don't fragment": its own then may be 0 (RFC 6864), so it gets one of ours.
//!   Over IPv6, every split packet gets an identification of ours. Ours count for each peer on their own, see [`Ids`].
//! - We split rather than answer with ICMP "too big": to the system, the tunnel is a link of 1280 bytes, and QUIC can't
//!   go below 1200 bytes of UDP payload, more than fits; an IPv6 host ignores a "too big" below 1280 (RFC 8200).
//! - What can't be split cleanly goes whole: an IPv4 packet with options, an IPv6 packet with extension headers
//!   before its payload, or one whose lengths don't add up; and all if the limit has no room for a piece. It is never
//!   sent broken.

use std::{
    hash::{BuildHasher, RandomState},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

use ts_packet::PacketMut;

/// The largest packet in the tunnel to a peer whose path takes small packets only: 1280 bytes on the wire over IPv6,
/// less 48 bytes of IP and UDP and 32 of WireGuard. A multiple of 16, so that the padding doesn't add to it.
pub const SMALL_PATH_INNER: u16 = 1200;

/// WireGuard pads what it seals to a multiple of this, as wireguard-go does.
const PAD_ALIGN: usize = 16;

const TCP: u8 = 6;
const FRAGMENT_V6: u8 = 44;
/// The IPv6 extension headers that come before a fragment header, in the part that every fragment repeats. A packet
/// with one of these goes whole.
const UNFRAGMENTABLE_V6: [u8; 9] = [0, 43, 51, 60, 135, 139, 140, 253, 254];

/// IPv4 flags and offset: "don't fragment", "more fragments", and the offset in blocks of 8 bytes.
const DF: u16 = 0x4000;
const MF: u16 = 0x2000;
const OFFSET: u16 = 0x1fff;

/// Pads `packets` for one peer, and if its path takes small packets only, `small` set to the limit and the peer's
/// identifications, fits them to it first. On a path that takes full packets this costs what padding did before, and
/// nothing per packet more. Returns whether one was larger than [`SMALL_PATH_INNER`], for [`crate::SizeWatch`].
pub(crate) fn fit(packets: &mut Vec<PacketMut>, small: Option<(u16, &Ids)>) -> bool {
    let split = small.is_some_and(|(limit, ids)| fit_to(packets, usize::from(limit), ids));
    pad(packets) || split
}

/// Pads each packet to a multiple of [`PAD_ALIGN`], and returns whether one was larger than [`SMALL_PATH_INNER`].
pub(crate) fn pad(packets: &mut [PacketMut]) -> bool {
    let mut large = false;
    for p in packets {
        large |= p.len() > usize::from(SMALL_PATH_INNER);
        let m = p.len() % PAD_ALIGN;
        if m != 0 {
            p.grow_back(PAD_ALIGN - m);
        }
    }
    large
}

/// Lowers the MSS of TCP SYNs, and splits what is larger than `limit`, in order. Returns whether one was split.
fn fit_to(packets: &mut Vec<PacketMut>, limit: usize, ids: &Ids) -> bool {
    for packet in packets.iter_mut() {
        clamp_mss(packet, limit);
    }
    if packets.iter().all(|packet| packet.len() <= limit) {
        return false;
    }
    let mut out = Vec::with_capacity(packets.len() * 2);
    for mut packet in packets.drain(..) {
        if packet.len() <= limit {
            out.push(packet);
            continue;
        }
        let rest = split(&mut packet, limit, ids);
        out.push(packet);
        out.extend(rest);
    }
    *packets = out;
    true
}

/// Lowers the MSS option of a TCP SYN in `packet`, an IP packet, so that its segments fit packets of `limit` bytes.
/// Anything else is left as it is.
pub(crate) fn clamp_mss(packet: &mut [u8], limit: usize) {
    let (ip_header, tcp) = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0xf) * 4;
            let whole = u16::from_be_bytes([packet[6], packet[7]]) & (MF | OFFSET) == 0;
            if packet[9] != TCP || !whole || header < 20 {
                return;
            }
            (header, header)
        }
        Some(6) if packet.len() >= 40 && packet[6] == TCP => (40, 40),
        _ => return,
    };
    let Some(segment) = packet.get_mut(tcp..) else {
        return;
    };
    if segment.len() < 20 || segment[13] & 0x02 == 0 {
        return;
    }
    let options_end = (usize::from(segment[12] >> 4) * 4).min(segment.len());
    let Some(mss) = u16::try_from(limit.saturating_sub(ip_header + 20)).ok() else {
        return;
    };
    let mut at = 20;
    while at < options_end {
        match segment[at] {
            0 => return,
            1 => at += 1,
            kind => {
                let Some(&len) = segment.get(at + 1) else {
                    return;
                };
                let len = usize::from(len);
                if len < 2 || at + len > options_end {
                    return;
                }
                if kind == 2 && len == 4 {
                    let old = u16::from_be_bytes([segment[at + 2], segment[at + 3]]);
                    if old > mss {
                        segment[at + 2..at + 4].copy_from_slice(&mss.to_be_bytes());
                        let sum = u16::from_be_bytes([segment[16], segment[17]]);
                        segment[16..18]
                            .copy_from_slice(&adjust_checksum(sum, old, mss).to_be_bytes());
                    }
                    return;
                }
                at += len;
            }
        }
    }
}

/// A checksum after one of its 16-bit words changed from `old` to `new` (RFC 1624, equation 3).
fn adjust_checksum(sum: u16, old: u16, new: u16) -> u16 {
    let mut acc = u32::from(!sum) + u32::from(!old) + u32::from(new);
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// The IPv4 header checksum of `header`, whose checksum field is zero.
fn header_checksum(header: &[u8]) -> u16 {
    let mut acc: u32 = header
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)])))
        .sum();
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Identifications of our own for the packets that we split for one peer: a counter that starts at random. One for
/// each peer, so that a peer's receiver, which tells packets apart by their addresses and identification, sees ours
/// come round only after 65536 of its own over IPv4, not of all peers'.
pub struct Ids(AtomicU32);

impl Ids {
    pub fn new() -> Self {
        Self(AtomicU32::new(RandomState::new().hash_one(0u8) as u32))
    }

    fn next(&self) -> u32 {
        self.0.fetch_add(1, Relaxed)
    }
}

impl Default for Ids {
    fn default() -> Self {
        Self::new()
    }
}

/// The same peer's only if the same counter.
impl PartialEq for Ids {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

/// Splits `packet`, which is larger than `limit`, into IP fragments of at most `limit` bytes: `packet` becomes the
/// first, and the rest are returned in order. A packet that can't be split cleanly is left whole, and nothing is
/// returned.
fn split(packet: &mut PacketMut, limit: usize, ids: &Ids) -> Vec<PacketMut> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => split_v4(packet, limit, ids),
        Some(6) => split_v6(packet, limit, ids),
        _ => Vec::new(),
    }
}

fn split_v4(packet: &mut PacketMut, limit: usize, ids: &Ids) -> Vec<PacketMut> {
    const HEADER: usize = 20;
    if packet.len() < HEADER
        || packet[0] & 0xf != 5
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return Vec::new();
    }
    let field = u16::from_be_bytes([packet[6], packet[7]]);
    if field & DF != 0 {
        if field & (MF | OFFSET) != 0 {
            return Vec::new();
        }
        packet[4..6].copy_from_slice(&(ids.next() as u16).to_be_bytes());
    }
    let more = field & MF != 0;
    let start = field & OFFSET;
    let chunk = limit.saturating_sub(HEADER) & !7;
    let payload_len = packet.len() - HEADER;
    if chunk == 0 || usize::from(start) * 8 + payload_len > 0xffff {
        return Vec::new();
    }
    let set = |header: &mut [u8], at: usize, len: usize, last: bool| {
        let offset = start + (at / 8) as u16;
        let flags = if last && !more { 0 } else { MF };
        header[2..4].copy_from_slice(&((HEADER + len) as u16).to_be_bytes());
        header[6..8].copy_from_slice(&(flags | offset).to_be_bytes());
        header[10..12].copy_from_slice(&[0, 0]);
        let sum = header_checksum(&header[..HEADER]);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
    };
    let mut rest = Vec::new();
    let mut at = chunk;
    while at < payload_len {
        let len = chunk.min(payload_len - at);
        let mut fragment = PacketMut::for_tunnel(HEADER + len);
        fragment.extend_from_slice(&packet[..HEADER]);
        fragment.extend_from_slice(&packet[HEADER + at..HEADER + at + len]);
        set(&mut fragment, at, len, at + len == payload_len);
        rest.push(fragment);
        at += len;
    }
    packet.truncate(HEADER + chunk);
    set(packet, 0, chunk, false);
    rest
}

fn split_v6(packet: &mut PacketMut, limit: usize, ids: &Ids) -> Vec<PacketMut> {
    const BASE: usize = 40;
    const FRAGMENT: usize = 8;
    if packet.len() < BASE
        || BASE + usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len()
    {
        return Vec::new();
    }
    let next = packet[6];
    let chunk = limit.saturating_sub(BASE + FRAGMENT) & !7;
    if chunk == 0 || UNFRAGMENTABLE_V6.contains(&next) {
        return Vec::new();
    }
    // Already a fragment: its pieces keep its identification, and the last keeps its "more fragments".
    let (proto, start, more, id, payload) = if next == FRAGMENT_V6 {
        let Some(header) = packet.get(BASE..BASE + FRAGMENT) else {
            return Vec::new();
        };
        let field = u16::from_be_bytes([header[2], header[3]]);
        let id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        (header[0], field >> 3, field & 1 != 0, id, BASE + FRAGMENT)
    } else {
        // Room for the fragment header in front of the first piece, without moving its payload.
        if packet.headroom() < FRAGMENT {
            return Vec::new();
        }
        packet.grow_front(FRAGMENT);
        packet.copy_within(FRAGMENT..FRAGMENT + BASE, 0);
        (next, 0, false, ids.next(), BASE + FRAGMENT)
    };
    let payload_len = packet.len() - payload;
    let set = |out: &mut [u8], at: usize, len: usize, last: bool| {
        let offset = start + (at / 8) as u16;
        let field = (offset << 3) | u16::from(!last || more);
        out[4..6].copy_from_slice(&((FRAGMENT + len) as u16).to_be_bytes());
        out[6] = FRAGMENT_V6;
        out[BASE] = proto;
        out[BASE + 1] = 0;
        out[BASE + 2..BASE + 4].copy_from_slice(&field.to_be_bytes());
        out[BASE + 4..BASE + 8].copy_from_slice(&id.to_be_bytes());
    };
    let mut rest = Vec::new();
    let mut at = chunk;
    while at < payload_len {
        let len = chunk.min(payload_len - at);
        let mut fragment = PacketMut::for_tunnel(payload + len);
        fragment.extend_from_slice(&packet[..payload]);
        fragment.extend_from_slice(&packet[payload + at..payload + at + len]);
        set(&mut fragment, at, len, at + len == payload_len);
        rest.push(fragment);
        at += len;
    }
    packet.truncate(payload + chunk);
    set(packet, 0, chunk, false);
    rest
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;
    use crate::header::{Header, Transport};

    const LIMIT: usize = SMALL_PATH_INNER as usize;

    fn packet(bytes: &[u8]) -> PacketMut {
        PacketMut::copy_for_tunnel(bytes)
    }

    fn udp_v4(len: usize, flags: u16) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
            .udp(4000, 5000)
            .write(&mut out, &vec![7; len])
            .unwrap();
        out[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        out[6..8].copy_from_slice(&flags.to_be_bytes());
        out[10..12].copy_from_slice(&[0, 0]);
        let sum = header_checksum(&out[..20]);
        out[10..12].copy_from_slice(&sum.to_be_bytes());
        out
    }

    fn udp_v6(len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv6([0xfd; 16], [0xfe; 16], 64)
            .udp(4000, 5000)
            .write(&mut out, &(0..len).map(|i| i as u8).collect::<Vec<_>>())
            .unwrap();
        out
    }

    fn tcp_syn(v6: bool, mss: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let builder = if v6 {
            PacketBuilder::ipv6([0xfd; 16], [0xfe; 16], 64)
        } else {
            PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
        };
        builder
            .tcp(4000, 443, 1, 65535)
            .syn()
            .options(&[
                etherparse::TcpOptionElement::MaximumSegmentSize(mss),
                etherparse::TcpOptionElement::Noop,
                etherparse::TcpOptionElement::WindowScale(7),
            ])
            .unwrap()
            .write(&mut out, &[])
            .unwrap();
        out
    }

    /// Puts IPv4 fragments together again, checking each header on the way.
    fn reassemble_v4(fragments: &[PacketMut]) -> Vec<u8> {
        let mut payload = Vec::new();
        for (i, f) in fragments.iter().enumerate() {
            assert!(f.len() <= LIMIT, "fragment {i} is {} bytes", f.len());
            assert_eq!(
                header_checksum(&f[..20]),
                0,
                "header checksum of fragment {i}"
            );
            assert_eq!(usize::from(u16::from_be_bytes([f[2], f[3]])), f.len());
            let field = u16::from_be_bytes([f[6], f[7]]);
            assert_eq!(field & DF, 0);
            assert_eq!(
                usize::from(field & OFFSET) * 8,
                payload.len(),
                "fragment {i} in order"
            );
            assert_eq!(field & MF != 0, i + 1 < fragments.len());
            assert_eq!(&f[4..6], &fragments[0][4..6], "one identification");
            payload.extend_from_slice(&f[20..]);
        }
        payload
    }

    /// Our filter takes the first fragment by its ports, and the later ones as later fragments.
    fn filter_reads(fragments: &[PacketMut]) {
        let first = Header::of(&fragments[0]).unwrap();
        assert!(matches!(
            first.transport,
            Transport::Datagram { dst_port: 5000, .. }
        ));
        for later in &fragments[1..] {
            let header = Header::of(later).unwrap();
            assert_eq!(header.transport, Transport::LaterFragment);
            assert_eq!(header.fragment, first.fragment);
        }
    }

    #[test]
    fn ipv4_is_split_in_order_and_put_together_again() {
        let bytes = udp_v4(3000, 0);
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 3);
        assert_eq!(reassemble_v4(&packets), bytes[20..]);
        assert_eq!(
            &packets[0][4..6],
            &0x1234u16.to_be_bytes(),
            "keeps its identification"
        );
        filter_reads(&packets);
    }

    #[test]
    fn ipv4_that_says_dont_fragment_is_split_with_an_identification_of_ours() {
        let bytes = udp_v4(1300, DF);
        let ids = Ids::new();
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &ids);
        assert_eq!(packets.len(), 2);
        assert_eq!(reassemble_v4(&packets), bytes[20..]);
        let mut again = vec![packet(&bytes)];
        fit_to(&mut again, LIMIT, &ids);
        assert_ne!(&again[0][4..6], &packets[0][4..6], "a new one each time");
    }

    /// Each peer's identifications count on their own: what is split for one doesn't use up another's.
    #[test]
    fn each_peer_has_its_own_identifications() {
        let bytes = udp_v4(1300, DF);
        let id = |packets: &[PacketMut]| u16::from_be_bytes([packets[0][4], packets[0][5]]);
        let (a, b) = (Ids::new(), Ids::new());
        let split = |ids: &Ids| {
            let mut packets = vec![packet(&bytes)];
            fit_to(&mut packets, LIMIT, ids);
            id(&packets)
        };
        let first = split(&a);
        for _ in 0..10 {
            split(&b);
        }
        assert_eq!(split(&a), first.wrapping_add(1));
    }

    #[test]
    fn an_ipv4_fragment_is_split_into_pieces_of_itself() {
        // The middle piece of a larger packet: offset 200 blocks, more to come.
        let bytes = udp_v4(2000, MF | 200);
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 2);
        let last = u16::from_be_bytes([packets[1][6], packets[1][7]]);
        assert_eq!(last & MF, MF, "the packet it was a piece of goes on");
        let first = u16::from_be_bytes([packets[0][6], packets[0][7]]);
        assert_eq!(first & OFFSET, 200);
        assert_eq!(usize::from(last & OFFSET), 200 + (LIMIT - 20) / 8);
        let joined: Vec<u8> = packets.iter().flat_map(|p| p[20..].to_vec()).collect();
        assert_eq!(joined, bytes[20..]);
    }

    #[test]
    fn ipv4_with_options_or_wrong_lengths_goes_whole() {
        let mut with_options = udp_v4(1300, 0);
        with_options[0] = 0x46;
        let mut wrong_length = udp_v4(1300, 0);
        wrong_length[2..4].copy_from_slice(&999u16.to_be_bytes());
        for bytes in [with_options, wrong_length] {
            let mut packets = vec![packet(&bytes)];
            fit_to(&mut packets, LIMIT, &Ids::new());
            assert_eq!(packets.len(), 1);
            assert_eq!(&packets[0][..], &bytes[..]);
        }
    }

    /// Puts IPv6 fragments together again, checking each header on the way.
    fn reassemble_v6(fragments: &[PacketMut]) -> (u8, Vec<u8>) {
        let mut payload = Vec::new();
        let id = &fragments[0][44..48];
        for (i, f) in fragments.iter().enumerate() {
            assert!(f.len() <= LIMIT, "fragment {i} is {} bytes", f.len());
            assert_eq!(usize::from(u16::from_be_bytes([f[4], f[5]])) + 40, f.len());
            assert_eq!(f[6], FRAGMENT_V6);
            let field = u16::from_be_bytes([f[42], f[43]]);
            assert_eq!(
                usize::from(field >> 3) * 8,
                payload.len(),
                "fragment {i} in order"
            );
            assert_eq!(field & 1 != 0, i + 1 < fragments.len());
            assert_eq!(&f[44..48], id);
            payload.extend_from_slice(&f[48..]);
        }
        (fragments[0][40], payload)
    }

    #[test]
    fn ipv6_is_split_with_a_fragment_header_and_put_together_again() {
        let bytes = udp_v6(2500);
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 3);
        assert_eq!(reassemble_v6(&packets), (17, bytes[40..].to_vec()));
        assert_eq!(
            &packets[0][..4],
            &bytes[..4],
            "version, class and flow label stay"
        );
        assert_eq!(&packets[0][8..40], &bytes[8..40], "the addresses stay");
        filter_reads(&packets);
    }

    #[test]
    fn an_ipv6_fragment_is_split_into_pieces_of_itself() {
        let whole = udp_v6(3000);
        // The first piece of a larger packet, 2000 bytes of payload, as its sender split it.
        let mut bytes = whole[..40].to_vec();
        bytes[4..6].copy_from_slice(&(8u16 + 2000).to_be_bytes());
        bytes[6] = FRAGMENT_V6;
        bytes.extend_from_slice(&[17, 0, 0, 1, 0xab, 0xcd, 0xef, 0x01]);
        bytes.extend_from_slice(&whole[40..40 + 2000]);
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 2);
        for p in &packets {
            assert_eq!(
                &p[44..48],
                &[0xab, 0xcd, 0xef, 0x01],
                "keeps its identification"
            );
        }
        let last = u16::from_be_bytes([packets[1][42], packets[1][43]]);
        assert_eq!(last & 1, 1, "the packet it was a piece of goes on");
        let joined: Vec<u8> = packets.iter().flat_map(|p| p[48..].to_vec()).collect();
        assert_eq!(joined, whole[40..40 + 2000]);
    }

    #[test]
    fn ipv6_with_extension_headers_goes_whole() {
        let udp = udp_v6(1300);
        // A destination options header (60) of 8 bytes in front of the UDP payload.
        let mut bytes = udp[..40].to_vec();
        bytes[4..6].copy_from_slice(&(u16::from_be_bytes([udp[4], udp[5]]) + 8).to_be_bytes());
        bytes[6] = 60;
        bytes.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
        bytes.extend_from_slice(&udp[40..]);
        let mut packets = vec![packet(&bytes)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 1);
        assert_eq!(&packets[0][..], &bytes[..]);
    }

    /// A limit that leaves no room for a piece of 8 bytes behind the headers splits nothing: the packets go whole
    /// (brianmacy/tailscale-rs#74).
    #[test]
    fn a_limit_without_room_for_a_piece_leaves_packets_whole() {
        for (bytes, headers) in [(udp_v4(1300, 0), 20), (udp_v6(1300), 48)] {
            for limit in [0, 1, headers - 1, headers, headers + 7] {
                let mut packets = vec![packet(&bytes)];
                fit_to(&mut packets, limit, &Ids::new());
                assert_eq!(packets.len(), 1, "limit {limit}");
                assert_eq!(&packets[0][..], &bytes[..], "limit {limit}");
            }
            let mut packets = vec![packet(&bytes)];
            fit_to(&mut packets, headers + 8, &Ids::new());
            assert!(
                packets.len() > 100
                    && packets
                        .iter()
                        .all(|p| p.len() == headers + 8 || p.len() < headers + 8)
            );
        }
    }

    #[test]
    fn small_packets_and_their_order_are_left_as_they_are() {
        let small = udp_v4(100, 0);
        let large = udp_v4(1500, 0);
        let mut packets = vec![packet(&small), packet(&large), packet(&small)];
        fit_to(&mut packets, LIMIT, &Ids::new());
        assert_eq!(packets.len(), 4);
        assert_eq!(&packets[0][..], &small[..]);
        assert_eq!(&packets[3][..], &small[..]);
        assert_eq!(reassemble_v4(&packets[1..3]), large[20..]);
    }

    /// The MSS of a SYN, and whether its TCP checksum still holds.
    fn mss_of(bytes: &[u8]) -> (u16, bool) {
        let sliced = etherparse::SlicedPacket::from_ip(bytes).unwrap();
        let Some(etherparse::TransportSlice::Tcp(tcp)) = sliced.transport else {
            panic!("not TCP");
        };
        let mss = tcp
            .options_iterator()
            .find_map(|option| match option {
                Ok(etherparse::TcpOptionElement::MaximumSegmentSize(mss)) => Some(mss),
                _ => None,
            })
            .unwrap();
        let sum = match sliced.net {
            Some(etherparse::NetSlice::Ipv4(ip)) => tcp
                .to_header()
                .calc_checksum_ipv4(&ip.header().to_header(), tcp.payload())
                .unwrap(),
            Some(etherparse::NetSlice::Ipv6(ip)) => tcp
                .to_header()
                .calc_checksum_ipv6(&ip.header().to_header(), tcp.payload())
                .unwrap(),
            _ => panic!("not IP"),
        };
        (mss, sum == tcp.checksum())
    }

    #[test]
    fn a_syn_gets_an_mss_that_fits_and_a_checksum_that_holds() {
        for (v6, mss) in [(false, 1160), (true, 1140)] {
            let mut bytes = tcp_syn(v6, 1460);
            clamp_mss(&mut bytes, LIMIT);
            assert_eq!(mss_of(&bytes), (mss, true), "IPv6 {v6}");
            // One that is small enough already stays.
            let mut small = tcp_syn(v6, 1000);
            clamp_mss(&mut small, LIMIT);
            assert_eq!(mss_of(&small), (1000, true));
        }
    }

    #[test]
    fn only_a_syn_is_clamped() {
        let mut bytes = tcp_syn(false, 1460);
        // An ACK with the same options, which a SYN alone carries.
        bytes[20 + 13] = 0x10;
        let before = bytes.clone();
        clamp_mss(&mut bytes, LIMIT);
        assert_eq!(bytes, before);
    }

    #[test]
    fn without_a_limit_packets_are_only_padded() {
        let large = udp_v4(1500, 0);
        let mut packets = vec![packet(&large)];
        assert!(fit(&mut packets, None), "a large packet is told");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len() % PAD_ALIGN, 0);
        assert_eq!(&packets[0][..large.len()], &large[..]);
        let mut small = vec![packet(&large)];
        assert!(
            fit(&mut small, Some((SMALL_PATH_INNER, &Ids::new()))),
            "a split packet is told"
        );
        let mut tiny = vec![packet(&udp_v4(100, 0))];
        assert!(!fit(&mut tiny, None));
        assert!(
            small
                .iter()
                .all(|p| p.len() <= LIMIT && p.len() % PAD_ALIGN == 0)
        );
    }
}
