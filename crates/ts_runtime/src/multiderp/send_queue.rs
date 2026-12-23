//! What waits to be sent to a DERP server.
//!
//! A relay is often slower than what is sent through it, so the time that packets wait is limited, not only
//! their number: at 5 Mbit/s, the 4 MiB that fit into the dataplane's queue would take 7 s. The oldest go
//! first, as in CoDel, so that TCP inside the tunnel soon hears of the loss, and what arrives is recent.

use std::{collections::VecDeque, convert::Infallible, sync::Arc, time::Duration};

use tokio::time::Instant;
use ts_dataplane::{
    async_tokio::{Rx, Space, ToUnderlay},
    queue::Dropped,
};
use ts_packet::PacketMut;
use ts_transport::DynEndpoint;

/// How long traffic may wait while the server is connected.
const MAX_WAIT: Duration = Duration::from_millis(100);
/// How long anything may wait otherwise: as long as WireGuard waits before it starts another handshake.
const MAX_AGE: Duration = Duration::from_secs(5);
/// How many packets wait for a connection. As many as in Go (`derpWriteQueueDepth`).
const UNCONNECTED: usize = 32;

/// A packet that waits. Its batch counts in the dataplane's queue until all of its packets are gone.
struct Waiting {
    since: Instant,
    to: DynEndpoint,
    packet: PacketMut,
    _space: Arc<Space>,
}

/// Packets on their way to the server. They count as dropped if the connection ends first.
pub struct InFlight {
    packets: usize,
    dropped: Arc<Dropped>,
}

impl InFlight {
    pub fn sent(mut self) {
        self.packets = 0;
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.packets > 0 {
            self.dropped.add(self.packets);
        }
    }
}

/// The packets for one DERP server, from the dataplane.
pub struct SendQueue {
    from_dataplane: Rx<ToUnderlay>,
    /// Disco messages and handshakes. Without them there is no way to or no session with a peer, and they are
    /// few, so traffic never holds them up.
    urgent: VecDeque<Waiting>,
    traffic: VecDeque<Waiting>,
    /// Since when there is a connection, if there is one.
    connected: Option<Instant>,
}

impl SendQueue {
    pub fn new(from_dataplane: Rx<ToUnderlay>) -> Self {
        Self {
            from_dataplane,
            urgent: VecDeque::new(),
            traffic: VecDeque::new(),
            connected: None,
        }
    }

    /// Says whether there is a connection now. What has waited for one gets a little time to leave.
    pub fn set_connected(&mut self, connected: bool) {
        self.connected = connected.then(Instant::now);
    }

    /// Receives the next batch from the dataplane, and returns whether there may be more. Nothing is lost if this
    /// is cancelled.
    pub async fn fill(&mut self) -> bool {
        let Some(((to, packets), space)) = self.from_dataplane.recv_with_space().await else {
            return false;
        };
        let space = Arc::new(space);
        let since = Instant::now();
        for packet in packets {
            let queue = match is_urgent(&packet) {
                true => &mut self.urgent,
                false => &mut self.traffic,
            };
            queue.push_back(Waiting {
                since,
                to: to.clone(),
                packet,
                _space: space.clone(),
            });
        }
        self.drop_old();
        true
    }

    /// Goes on receiving from the dataplane, so that the queue has the newest packets.
    pub async fn keep_filling(&mut self) -> Infallible {
        while self.fill().await {}
        std::future::pending().await
    }

    /// Takes the next packet to send.
    pub fn pop(&mut self) -> Option<(DynEndpoint, PacketMut)> {
        self.drop_old();
        let next = self.urgent.pop_front().or_else(|| self.traffic.pop_front());
        next.map(|waiting| (waiting.to, waiting.packet))
    }

    /// Whether something waits that is still worth sending.
    pub fn is_empty(&mut self) -> bool {
        self.drop_old();
        self.urgent.is_empty() && self.traffic.is_empty()
    }

    /// Counts these packets, which were taken, as dropped unless they are [sent](InFlight::sent).
    pub fn in_flight(&self, packets: usize) -> InFlight {
        InFlight {
            packets,
            dropped: self.from_dataplane.dropped(),
        }
    }

    fn drop_old(&mut self) {
        let now = Instant::now();
        let connected = self.connected;
        let mut dropped = 0;
        let mut trim = |queue: &mut VecDeque<Waiting>, wait, most| {
            while queue.front().is_some_and(|front| {
                let since = connected.map_or(front.since, |at| at.max(front.since));
                now - since > wait || queue.len() > most
            }) {
                queue.pop_front();
                dropped += 1;
            }
        };
        let (wait, most) = match connected {
            Some(_) => (MAX_WAIT, usize::MAX),
            None => (MAX_AGE, UNCONNECTED),
        };
        trim(&mut self.urgent, MAX_AGE, most);
        trim(&mut self.traffic, wait, most);
        if dropped > 0 {
            self.from_dataplane.dropped().add(dropped);
        }
    }
}

/// Whether this is anything but a WireGuard data packet that has data in it.
fn is_urgent(packet: &[u8]) -> bool {
    /// A data packet without any, which keeps the session alive.
    const EMPTY: usize = 32;
    !packet.starts_with(&[4, 0, 0, 0]) || packet.len() <= EMPTY
}

#[cfg(test)]
mod tests {
    use ts_dataplane::{async_tokio::Tx, queue};
    use ts_keys::NodeKeyPair;

    use super::*;

    const HANDSHAKE: u8 = 1;
    const DATA: u8 = 4;

    /// A WireGuard packet with this number.
    fn packet(typ: u8, number: u8) -> PacketMut {
        let mut packet = [0; 100];
        packet[0] = typ;
        packet[99] = number;
        PacketMut::from(&packet[..])
    }

    fn queue() -> (Tx<ToUnderlay>, SendQueue) {
        let (tx, rx) = queue::channel("test", 1 << 20);
        (tx, SendQueue::new(rx))
    }

    async fn put(tx: &Tx<ToUnderlay>, queue: &mut SendQueue, packets: Vec<PacketMut>) {
        let to = DynEndpoint::derp(NodeKeyPair::random().public);
        tx.send_or_drop((to, packets)).unwrap();
        assert!(queue.fill().await);
    }

    /// The numbers of the packets, in the order in which they are sent.
    fn drain(queue: &mut SendQueue) -> Vec<u8> {
        std::iter::from_fn(|| queue.pop().map(|(_, packet)| packet[99])).collect()
    }

    #[test]
    fn only_data_can_wait() {
        assert!(is_urgent(&packet(HANDSHAKE, 0)));
        assert!(is_urgent(&packet(DATA, 0)[..32]));
        assert!(is_urgent("TS💬 and more, as disco has it".as_bytes()));
        assert!(!is_urgent(&packet(DATA, 0)));
    }

    #[tokio::test(start_paused = true)]
    async fn old_traffic_goes_and_handshakes_pass_it() {
        let (tx, mut queue) = queue();
        queue.set_connected(true);
        let old = vec![packet(DATA, 1), packet(HANDSHAKE, 2), packet(DATA, 3)];
        put(&tx, &mut queue, old).await;
        tokio::time::sleep(MAX_WAIT * 3 / 4).await;
        put(&tx, &mut queue, vec![packet(DATA, 4)]).await;
        tokio::time::sleep(MAX_WAIT / 2).await;
        put(&tx, &mut queue, vec![packet(DATA, 5), packet(HANDSHAKE, 6)]).await;
        assert_eq!(drain(&mut queue), [2, 6, 4, 5]);
        assert_eq!(tx.dropped(), 2);
        assert!(tx.has_room(1 << 20), "the space of all is free again");
    }

    /// The first packets for a server wait until it is connected, which takes longer than they could otherwise wait.
    #[tokio::test(start_paused = true)]
    async fn the_newest_wait_for_a_connection() {
        let (tx, mut queue) = queue();
        for number in 0..40 {
            put(&tx, &mut queue, vec![packet(DATA, number)]).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        queue.set_connected(true);
        assert_eq!(drain(&mut queue), (8..40).collect::<Vec<_>>());

        // They don't wait for good: nobody wants them any more.
        queue.set_connected(false);
        put(&tx, &mut queue, vec![packet(DATA, 1), packet(HANDSHAKE, 2)]).await;
        tokio::time::sleep(MAX_AGE * 2).await;
        assert!(queue.is_empty());
    }
}
