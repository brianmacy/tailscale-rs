//! Which of an overlay's queues a packet goes to: the same for every packet of a flow, so that a flow keeps its
//! order, and keyed with a value of this process's own, so that a sender can't pick flows that all land in one
//! queue.

use std::{
    hash::{BuildHasher, RandomState},
    sync::LazyLock,
};

use crate::header::{Header, Transport};

/// Random for each process.
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// The queue of `packet`, of `queues`: by its addresses and protocol, and its ports where it has them. A
/// fragment has no ports, so that all fragments of a packet go the same way. What isn't a whole IP packet goes
/// to the first.
pub(crate) fn queue_of(packet: &[u8], queues: usize) -> usize {
    if queues <= 1 {
        return 0;
    }
    let Some(header) = Header::of(packet) else {
        return 0;
    };
    let ports = match header.transport {
        Transport::Tcp {
            src_port, dst_port, ..
        }
        | Transport::Datagram { src_port, dst_port }
            if header.fragment.is_none() =>
        {
            (src_port, dst_port)
        }
        _ => (0, 0),
    };
    let hash = KEY.hash_one((header.src, header.dst, header.proto, ports));
    (hash % queues as u64) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(src_port: u16, dst_port: u16) -> Vec<u8> {
        let builder = etherparse::PacketBuilder::ipv4([100, 64, 0, 2], [100, 64, 0, 1], 64)
            .udp(src_port, dst_port);
        let mut out = Vec::with_capacity(builder.size(10));
        builder.write(&mut out, &[0; 10]).unwrap();
        out
    }

    /// A flow always goes to the same queue, and many flows are spread over all of them.
    #[test]
    fn a_flow_keeps_its_queue_and_flows_are_spread() {
        const QUEUES: usize = 4;
        let mut seen = [0usize; QUEUES];
        for port in 0..4000 {
            let packet = udp(40000 + port, 53);
            let queue = queue_of(&packet, QUEUES);
            assert_eq!(
                queue,
                queue_of(&packet, QUEUES),
                "the same flow, the same queue"
            );
            seen[queue] += 1;
        }
        // About 1000 each.
        assert!(seen.iter().all(|&n| (800..1200).contains(&n)), "{seen:?}");
    }

    /// With one queue, or for what isn't an IP packet, it is the first.
    #[test]
    fn one_queue_or_no_header_is_the_first() {
        assert_eq!(queue_of(&udp(1, 2), 1), 0);
        assert_eq!(queue_of(&[0xff; 40], 4), 0);
        assert_eq!(queue_of(&[], 4), 0);
    }

    /// The key is this process's own: another key spreads the same flows differently. As
    /// `RandomState` gives each instance other keys, two of them stand in for two processes.
    #[test]
    fn the_key_decides() {
        let other = RandomState::new();
        let differs = (0..64u16).any(|port| {
            let packet = udp(port, 53);
            let header = Header::of(&packet).unwrap();
            let key = (header.src, header.dst, header.proto, (port, 53u16));
            KEY.hash_one(key) % 4 != other.hash_one(key) % 4
        });
        assert!(differs);
    }
}
