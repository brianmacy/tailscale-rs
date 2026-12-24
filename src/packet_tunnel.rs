//! Raw IP packets to and from the tailnet, for a TUN device or a platform's packet tunnel.

use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
use ts_packet::PacketMut;
use ts_transport::OverlayTransportId;

use crate::{Error, InternalErrorKind};

/// Both directions of a packet tunnel; see [`Device::packet_tunnel`](crate::Device::packet_tunnel).
pub struct PacketTunnel {
    /// Sends packets from this device into the tailnet.
    pub sender: PacketSender,
    /// Receives packets from the tailnet for this device.
    pub receiver: PacketReceiver,
}

/// A packet tunnel with several receivers, for as many readers, such as a TUN device's queues; see
/// [`Device::packet_tunnel_queues`](crate::Device::packet_tunnel_queues).
pub struct PacketTunnelQueues {
    /// Sends packets from this device into the tailnet. It can be cloned, for each queue's reader.
    pub sender: PacketSender,
    /// Receive packets from the tailnet for this device: each packet comes to one of them, the same for
    /// all packets of a flow (its addresses, protocol and ports), so that a flow keeps its order. Which one
    /// is decided with a key of this process's own, so that a sender can't aim its flows at one of them.
    pub receivers: Vec<PacketReceiver>,
}

/// Sends IPv4 and IPv6 packets from this device into the tailnet.
///
/// Each packet is routed by its destination address, as the netstack's packets are, and
/// dropped if no peer has that address.
#[derive(Clone)]
pub struct PacketSender {
    id: OverlayTransportId,
    tx: Tx<FromOverlay>,
}

/// Receives IPv4 and IPv6 packets from the tailnet for this device's own addresses. They have
/// passed WireGuard, the peer's source address check and the packet filter.
///
/// While it has no room, the packets for it wait, back to the socket they came from, rather than
/// being dropped: so read it as fast as the device can take them, and the tailnet slows down to
/// that. One that isn't read for 50 ms is passed over, and what is for it is dropped and counted in
/// [`DroppedPackets::to_overlay`](crate::DroppedPackets::to_overlay), until it is read again. Meanwhile, and
/// whatever it does, handshakes, disco and sending go on.
pub struct PacketReceiver {
    rx: Rx<ToOverlay>,
}

impl PacketTunnel {
    pub(crate) fn new((id, tx, rx): ts_runtime::PacketTunnelChannels) -> Self {
        Self {
            sender: PacketSender { id, tx },
            receiver: PacketReceiver { rx },
        }
    }
}

impl PacketTunnelQueues {
    pub(crate) fn new((id, tx, rxs): ts_runtime::PacketTunnelQueues) -> Self {
        Self {
            sender: PacketSender { id, tx },
            receivers: rxs.into_iter().map(|rx| PacketReceiver { rx }).collect(),
        }
    }
}

impl PacketSender {
    /// An empty packet for up to `len` bytes, with room in front for the WireGuard header and behind
    /// for padding and the tag, so that it is sealed where it is. Fill it with
    /// [`PacketMut::extend_from_slice`], or read into it as a [`bytes::BufMut`]. Bytes taken off its
    /// front with [`PacketMut::truncate_front`], such as a TUN device's virtio header, become room
    /// too.
    ///
    /// It is cut from a slab that this thread keeps, and costs no allocation once the packets cut before
    /// are gone. It shows nothing of what was in the slab before.
    pub fn buffer(&self, len: usize) -> PacketMut {
        PacketMut::for_tunnel(len)
    }

    /// Sends a batch of packets without copying them, and waits while the tailnet's side is full.
    /// Packets from [`Self::buffer`] are sealed in place; others may be moved once to make room.
    /// Fails only when the device has shut down.
    pub async fn send_packets(&self, packets: Vec<PacketMut>) -> Result<(), Error> {
        self.tx.send((self.id, packets)).await.map_err(|_| closed())
    }

    /// As [`Self::send_packets`], but drops the batch if the tailnet's side is full, as the network
    /// would. Fails only when the device has shut down.
    pub fn send_packets_or_drop(&self, packets: Vec<PacketMut>) -> Result<(), Error> {
        self.tx
            .send_or_drop((self.id, packets))
            .map_err(|_| closed())
    }

    /// Sends a batch of packets, copying each once, and waits while the tailnet's side is full, as a TUN device's reader
    /// does. Fails only when the device has shut down.
    pub async fn send<P: AsRef<[u8]>>(
        &self,
        packets: impl IntoIterator<Item = P>,
    ) -> Result<(), Error> {
        let batch = self.batch(packets);
        self.tx.send(batch).await.map_err(|_| closed())
    }

    /// Sends a batch of packets, or drops it if the tailnet's side is full, as the network would.
    /// Fails only when the device has shut down.
    pub fn send_or_drop<P: AsRef<[u8]>>(
        &self,
        packets: impl IntoIterator<Item = P>,
    ) -> Result<(), Error> {
        let batch = self.batch(packets);
        self.tx.send_or_drop(batch).map_err(|_| closed())
    }

    fn batch<P: AsRef<[u8]>>(
        &self,
        packets: impl IntoIterator<Item = P>,
    ) -> (OverlayTransportId, Vec<PacketMut>) {
        let packets = packets
            .into_iter()
            .map(|packet| {
                let packet = packet.as_ref();
                let mut buf = self.buffer(packet.len());
                buf.extend_from_slice(packet);
                buf
            })
            .collect();
        (self.id, packets)
    }
}

fn closed() -> Error {
    Error::Internal(InternalErrorKind::InternalChannelClosed)
}

impl PacketReceiver {
    /// Waits for the next batch of packets, and hands them over as they are, without a copy. `None`
    /// once the device has shut down, or another packet tunnel has replaced this one.
    pub async fn recv_packets(&mut self) -> Option<Vec<PacketMut>> {
        self.rx.recv().await
    }

    /// As [`Self::recv_packets`], with each packet copied into a `Vec`.
    pub async fn recv(&mut self) -> Option<Vec<Vec<u8>>> {
        let batch = self.rx.recv().await?;
        Some(
            batch
                .iter()
                .map(|packet| packet.as_ref().to_vec())
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use ts_dataplane::queue;
    use ts_packet::{HEAD_ROOM, TAIL_ROOM};

    use super::*;

    fn tunnel() -> (PacketTunnel, Rx<FromOverlay>, Tx<ToOverlay>) {
        let (up, from_tunnel) = queue::channel("from tunnel", 1 << 20);
        let (to_tunnel, down) = queue::channel("to tunnel", 1 << 20);
        let tunnel = PacketTunnel::new((OverlayTransportId::from(7), up, down));
        (tunnel, from_tunnel, to_tunnel)
    }

    /// A packet from `buffer` reaches the dataplane as it is, with room for the tunnel's header and tag: no
    /// copy, and none to come when it is sealed.
    #[tokio::test]
    async fn an_owned_packet_is_sent_as_it_is() {
        let (tunnel, mut from_tunnel, _to_tunnel) = tunnel();
        let mut packet = tunnel.sender.buffer(1280);
        packet.extend_from_slice(&[0x45; 1280]);
        let at = packet.as_ptr();

        tunnel.sender.send_packets(vec![packet]).await.unwrap();
        let (id, mut batch) = from_tunnel.recv().await.unwrap();
        assert_eq!(id, OverlayTransportId::from(7));
        let packet = batch.pop().unwrap();
        assert_eq!(packet.as_ptr(), at);
        assert!(packet.headroom() >= 16);
        assert!(packet.capacity() >= packet.len() + 32);
    }

    /// Buffers are cut one after another from one slab, and the slab is used again once they are gone.
    #[test]
    fn buffers_come_from_a_slab_that_is_used_again() {
        let (tunnel, _from_tunnel, _to_tunnel) = tunnel();
        // Starts a slab of its own, on this test's thread.
        let first = tunnel.sender.buffer((256 << 10) - HEAD_ROOM - TAIL_ROOM);
        let at = first.as_ptr();
        drop(first);

        let (a, b) = (tunnel.sender.buffer(1280), tunnel.sender.buffer(1280));
        assert_eq!(a.as_ptr(), at, "the same slab, used again");
        assert_eq!(b.as_ptr(), at.wrapping_add(1280 + TAIL_ROOM + HEAD_ROOM));
    }

    /// The bytes of a packet sent the old way are copied once, into a packet with the same room.
    #[tokio::test]
    async fn a_borrowed_packet_is_copied_into_room() {
        let (tunnel, mut from_tunnel, _to_tunnel) = tunnel();
        tunnel.sender.send([[0x45u8; 100]]).await.unwrap();
        let (_, batch) = from_tunnel.recv().await.unwrap();
        assert_eq!(batch[0].as_ref(), &[0x45; 100]);
        assert!(batch[0].headroom() >= 16);
        assert!(batch[0].capacity() >= 100 + 32);
    }

    /// A received packet is handed over as it is.
    #[tokio::test]
    async fn a_packet_is_received_as_it_is() {
        let (mut tunnel, _from_tunnel, to_tunnel) = tunnel();
        let packet = PacketMut::from(&[0x45; 60]);
        let at = packet.as_ptr();
        to_tunnel.send(vec![packet]).await.unwrap();
        let batch = tunnel.receiver.recv_packets().await.unwrap();
        assert_eq!(batch[0].as_ptr(), at);

        to_tunnel
            .send(vec![PacketMut::from(&[1, 2])])
            .await
            .unwrap();
        assert_eq!(tunnel.receiver.recv().await.unwrap(), vec![vec![1, 2]]);
    }
}
