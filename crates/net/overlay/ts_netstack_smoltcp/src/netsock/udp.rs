use alloc::vec::Vec;
use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
    num::NonZeroUsize,
};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;

use crate::{
    netcore,
    netcore::{DisplayExt, HasChannel, Response, udp},
    try_response_as,
};

/// A UDP socket.
pub struct UdpSocket {
    pub(crate) sender: netcore::Channel,
    pub(crate) handle: SocketHandle,

    pub(crate) local: SocketAddr,
}

impl Debug for UdpSocket {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UdpSocket")
            .field("handle", &self.handle.as_display_debug())
            .field("local_endpoint", &self.local)
            .finish()
    }
}

impl UdpSocket {
    /// Send a packet to the given endpoint with the provided data.
    pub fn send_to_blocking(
        &self,
        endpoint: SocketAddr,
        data: &[u8],
    ) -> Result<(), netcore::Error> {
        self.request_blocking(udp::Command::Send {
            endpoint,
            buf: Bytes::copy_from_slice(data),
        })?
        .to_ok()
    }

    /// Send a packet to the given endpoint with the provided data.
    pub async fn send_to(&self, endpoint: SocketAddr, data: &[u8]) -> Result<(), netcore::Error> {
        self.request(udp::Command::Send {
            endpoint,
            buf: Bytes::copy_from_slice(data),
        })
        .await?
        .to_ok()
    }

    /// Send several packets to the given endpoint with one request to the netstack.
    ///
    /// Each has `segment` bytes of `contents`, the last one maybe fewer. This waits until the socket has taken all of
    /// them, however many it has room for at a time, and drops none.
    pub fn send_many_blocking(
        &self,
        endpoint: SocketAddr,
        contents: Bytes,
        segment: usize,
    ) -> Result<(), netcore::Error> {
        self.request_blocking(send_many(endpoint, contents, segment)?)?
            .to_ok()
    }

    /// Send several packets to the given endpoint with one request to the netstack.
    ///
    /// Each has `segment` bytes of `contents`, the last one maybe fewer. This waits until the socket has taken all of
    /// them, however many it has room for at a time, and drops none. If the future is dropped before that, the rest is
    /// not sent.
    pub async fn send_many(
        &self,
        endpoint: SocketAddr,
        contents: Bytes,
        segment: usize,
    ) -> Result<(), netcore::Error> {
        self.request(send_many(endpoint, contents, segment)?)
            .await?
            .to_ok()
    }

    /// Receive a packet into the given buffer.
    pub fn recv_from_blocking(
        &self,
        buf: &mut [u8],
    ) -> Result<(SocketAddr, usize), netcore::Error> {
        if buf.is_empty() {
            return Err(netcore::Error::zero_buffer());
        }

        let resp = self.request_blocking(udp::Command::Recv { max_len: None })?;

        self._udp_recv(resp, buf)
    }

    /// Receive a packet bytes buffer.
    pub fn recv_from_bytes_blocking(&self) -> Result<(SocketAddr, Bytes), netcore::Error> {
        let resp = self.request_blocking(udp::Command::Recv { max_len: None })?;
        self._udp_recv_bytes(resp)
    }

    /// Receive a packet into the given buffer.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(SocketAddr, usize), netcore::Error> {
        if buf.is_empty() {
            return Err(netcore::Error::zero_buffer());
        }

        // Without a limit: if this is given up, the next one gets the packet, and may have a larger buffer.
        let resp = self.request(udp::Command::Recv { max_len: None }).await?;

        self._udp_recv(resp, buf)
    }

    /// Asynchronously receive a packet bytes buffer.
    pub async fn recv_from_bytes(&self) -> Result<(SocketAddr, Bytes), netcore::Error> {
        let resp = self.request(udp::Command::Recv { max_len: None }).await?;

        self._udp_recv_bytes(resp)
    }

    /// Receive all packets that are there, but `most` at most, with one request to the netstack.
    ///
    /// If there is none, this waits for one. They share their memory, which is free again once all of them are dropped:
    /// copy one that is kept for long.
    pub fn recv_many_blocking(
        &self,
        most: usize,
    ) -> Result<Vec<(SocketAddr, Bytes)>, netcore::Error> {
        let resp = self.request_blocking(recv_many(most)?)?;
        try_response_as!(resp, udp::Response::RecvMany(packets));
        Ok(packets)
    }

    /// Receive all packets that are there, but `most` at most, with one request to the netstack.
    ///
    /// If there is none, this waits for one. They share their memory, which is free again once all of them are dropped:
    /// copy one that is kept for long. If the future is dropped, no packet is lost: the next one who receives gets them.
    pub async fn recv_many(&self, most: usize) -> Result<Vec<(SocketAddr, Bytes)>, netcore::Error> {
        let resp = self.request(recv_many(most)?).await?;
        try_response_as!(resp, udp::Response::RecvMany(packets));
        Ok(packets)
    }

    fn _udp_recv(
        &self,
        resp: Response,
        buf: &mut [u8],
    ) -> Result<(SocketAddr, usize), netcore::Error> {
        let (remote, ret) = self._udp_recv_bytes(resp)?;

        let n_copied = ret.len().min(buf.len());
        if n_copied < ret.len() {
            tracing::warn!(len = ret.len(), n_copied, "udp recv truncated");
        }

        buf[..n_copied].copy_from_slice(&ret[..n_copied]);

        Ok((remote, n_copied))
    }

    fn _udp_recv_bytes(&self, resp: Response) -> Result<(SocketAddr, Bytes), netcore::Error> {
        try_response_as!(
            resp,
            udp::Response::RecvFrom {
                remote,
                buf: ret,
                truncated,
            }
        );

        if let Some(truncated) = truncated {
            tracing::warn!(truncated, "udp recv truncated");
        }

        Ok((remote, ret))
    }

    /// Report the local endpoint to which this socket is bound.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    socket_requestor_impl!();
}

fn send_many(
    endpoint: SocketAddr,
    buf: Bytes,
    segment: usize,
) -> Result<udp::Command, netcore::Error> {
    let segment = NonZeroUsize::new(segment).ok_or_else(netcore::Error::zero_buffer)?;
    Ok(udp::Command::SendMany {
        endpoint,
        buf,
        segment,
    })
}

fn recv_many(most: usize) -> Result<udp::Command, netcore::Error> {
    let most = NonZeroUsize::new(most).ok_or_else(netcore::Error::zero_buffer)?;
    Ok(udp::Command::RecvMany { most })
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Err(e) = self
            .sender
            .request_nonblocking(Some(self.handle), udp::Command::Close)
        {
            tracing::warn!(err = %e, "possible socket leak");
        }
    }
}
