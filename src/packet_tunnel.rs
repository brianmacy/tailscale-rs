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

impl PacketSender {
    /// Sends a batch of packets, and waits while the tailnet's side is full, as a TUN device's reader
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
                let mut buf = PacketMut::with_capacity(packet.as_ref().len());
                buf.extend_from_slice(packet.as_ref());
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
    /// Waits for the next batch of packets. `None` once the device has shut down, or another
    /// packet tunnel has replaced this one.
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
