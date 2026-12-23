use std::{
    cmp::min,
    collections::{VecDeque, vec_deque},
};

use ts_packet::PacketMut;

const MAX_QUEUED_PER_PEER: usize = 32;

/// A bounded packet queue that drops oldest packets when full.
#[derive(Default)]
pub struct Queue {
    packets: VecDeque<PacketMut>,
    /// How many packets it dropped, cleared included.
    dropped: u64,
}

impl Queue {
    /// Append packets to the queue, dropping older packets as needed.
    pub fn append(&mut self, packets: Vec<PacketMut>) {
        let new_packets = min(packets.len(), MAX_QUEUED_PER_PEER);
        let drop_incoming = packets.len() - new_packets;
        let keep_queued = MAX_QUEUED_PER_PEER - new_packets;
        let drop_queued = self.packets.len().saturating_sub(keep_queued);
        self.packets.drain(..drop_queued);
        self.packets.extend(packets.into_iter().skip(drop_incoming));
        self.dropped += (drop_incoming + drop_queued) as u64;
    }

    /// Drop all packets in the queue.
    ///
    /// The queue's memory footprint is shrunk to its minimum, on the assumption that
    /// it is unlikely to be used again soon.
    pub fn clear(&mut self) {
        self.dropped += self.packets.len() as u64;
        self.empty();
    }

    fn empty(&mut self) {
        self.packets.clear();
        self.packets.shrink_to_fit();
    }

    /// How many packets it dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Drain all packets from the queue into a `Vec`.
    ///
    /// The queue's memory footprint is shrunk to its minimum, on the assumption that
    /// it is unlikely to be used again soon.
    pub fn drain(&mut self) -> Vec<PacketMut> {
        let ret = self.packets.drain(..).collect();
        self.empty();
        ret
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

impl IntoIterator for Queue {
    type Item = PacketMut;
    type IntoIter = vec_deque::IntoIter<PacketMut>;

    fn into_iter(self) -> Self::IntoIter {
        self.packets.into_iter()
    }
}

impl From<Queue> for Vec<PacketMut> {
    fn from(queue: Queue) -> Self {
        queue.packets.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packets(n: usize) -> Vec<PacketMut> {
        vec![PacketMut::from(&[0u8; 100][..]); n]
    }

    /// What it drops counts, whether it doesn't fit or is cleared, but not what is taken out to send.
    #[test]
    fn what_is_dropped_counts() {
        let mut queue = Queue::default();
        queue.append(packets(MAX_QUEUED_PER_PEER + 8));
        assert_eq!(queue.dropped(), 8);
        queue.append(packets(10));
        assert_eq!(queue.dropped(), 18);
        assert_eq!(queue.drain().len(), MAX_QUEUED_PER_PEER);
        assert_eq!(queue.dropped(), 18);
        queue.append(packets(5));
        queue.clear();
        assert_eq!(queue.dropped(), 23);
    }
}
