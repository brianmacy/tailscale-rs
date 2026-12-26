//! Which packets go ahead of bulk data in the queues that have an express side (see
//! [`express_channel`][crate::queue::express_channel]): a ping, or another flow's acknowledgement, shouldn't wait
//! behind megabytes of a download. They are picked in the queue from the overlays, by [`plain`], and what went
//! ahead there goes ahead in the queue to its underlay too, once sealed.

/// The room of the express side of a queue. Its packets are small, so this is a lot of them.
pub(crate) const LIMIT: u32 = 256 << 10;

/// How many sealed packets one that goes ahead may overtake: half of the replay window that both ends keep (8128
/// packets, here and in wireguard-go), so that none of those it overtakes arrives too late for the window.
pub(crate) const SEALED_OVERTAKES: usize = 4064;

/// Whether a packet from an overlay goes ahead of the rest of its batch and of the queue: ICMP, and TCP without
/// data, flags other than FIN and RST, or fragments. None of these can overtake data of its own flow that the other
/// end needs first. Anything else, IPv6 with extension headers too, keeps its order.
pub(crate) fn plain(packet: &[u8]) -> bool {
    const ICMP: u8 = 1;
    const TCP: u8 = 6;
    const ICMPV6: u8 = 58;
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0xf) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            // The flag "more fragments" and the offset.
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            match packet[9] {
                _ if fragment || header < 20 => false,
                ICMP => true,
                TCP => tcp_without_data(packet.get(header..total)),
                _ => false,
            }
        }
        Some(6) if packet.len() >= 40 => {
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            match packet[6] {
                ICMPV6 => true,
                TCP => tcp_without_data(packet.get(40..40 + payload)),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Whether a TCP segment, header and data, carries no data, and neither FIN nor RST, which come after the data.
fn tcp_without_data(segment: Option<&[u8]>) -> bool {
    const FIN: u8 = 0x01;
    const RST: u8 = 0x04;
    let Some(segment) = segment.filter(|s| s.len() >= 20) else {
        return false;
    };
    let header = usize::from(segment[12] >> 4) * 4;
    segment.len() == header && segment[13] & (FIN | RST) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 packet of `protocol` with `payload`.
    fn ipv4(protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total = u16::try_from(20 + payload.len()).unwrap();
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0];
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        packet.extend(payload);
        packet
    }

    /// An IPv6 packet whose next header is `next`, with `payload`.
    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).unwrap();
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend(length.to_be_bytes());
        packet.extend([next, 64]);
        packet.extend([0xfd; 32]);
        packet.extend(payload);
        packet
    }

    /// A TCP segment with `flags` and `data`, and 12 bytes of options, as timestamps.
    fn tcp(flags: u8, data: &[u8]) -> Vec<u8> {
        let mut segment = vec![0; 32];
        segment[12] = 8 << 4;
        segment[13] = flags;
        segment.extend(data);
        segment
    }

    const ACK: u8 = 0x10;

    #[test]
    fn pings_and_bare_acknowledgements_go_ahead() {
        assert!(plain(&ipv4(1, &[8, 0, 0, 0, 0, 1, 0, 1])));
        assert!(plain(&ipv6(58, &[128, 0, 0, 0, 0, 1, 0, 1])));
        assert!(plain(&ipv4(6, &tcp(ACK, &[]))));
        assert!(plain(&ipv6(6, &tcp(ACK, &[]))));
        // A new connection.
        assert!(plain(&ipv4(6, &tcp(0x02, &[]))));
    }

    #[test]
    fn data_and_the_end_of_a_connection_keep_their_order() {
        for flags in [ACK, ACK | 0x01, ACK | 0x04, 0x04] {
            let data: &[u8] = if flags == ACK { &[1] } else { &[] };
            assert!(
                !plain(&ipv4(6, &tcp(flags, data))),
                "IPv4, flags {flags:#x}"
            );
            assert!(
                !plain(&ipv6(6, &tcp(flags, data))),
                "IPv6, flags {flags:#x}"
            );
        }
        // UDP, an IPv6 extension header, a fragment, and what isn't IP at all.
        assert!(!plain(&ipv4(17, &[0; 8])));
        assert!(!plain(&ipv6(0, &[6, 0, 0, 0, 0, 0, 0, 0])));
        let mut fragment = ipv4(1, &[8, 0, 0, 0, 0, 1, 0, 1]);
        fragment[6] = 0x20;
        assert!(!plain(&fragment));
        assert!(!plain(&[]) && !plain(&[0x45; 10]));
        // A TCP header that says it's longer than the packet.
        let mut short = ipv4(6, &tcp(ACK, &[]));
        short[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert!(!plain(&short));
    }
}
