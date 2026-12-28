//! Commands for UDP sockets.

use alloc::vec::Vec;
use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
    num::NonZeroUsize,
};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;

use crate::netcore::command;

/// Commands driving UDP sockets.
pub enum Command {
    /// Bind a new socket to the given endpoint.
    Bind {
        /// The endpoint to bind to.
        ///
        /// The port on this endpoint may not be unspecified.
        endpoint: SocketAddr,
    },

    /// Send a message to the given endpoint.
    Send {
        /// The endpoint to send the message to.
        endpoint: SocketAddr,
        /// The message payload.
        buf: Bytes,
    },

    /// Send several messages to the given endpoint.
    ///
    /// It is answered once all of them have been put into the socket's buffer. Until then, those that don't fit yet wait
    /// for room.
    SendMany {
        /// The endpoint to send the messages to.
        endpoint: SocketAddr,
        /// The payloads of the messages, one after the other.
        buf: Bytes,
        /// The size of each payload. That of the last may be smaller.
        segment: NonZeroUsize,
    },

    /// Receive a packet incoming on the socket.
    Recv {
        /// If `Some`, limit the length of the received packet to at most the contained
        /// value.
        ///
        /// If the actual received length of the packet was longer, this may lead to
        /// payload truncation, indicated by the presence of the
        /// [`Response::RecvFrom::truncated`] field.
        ///
        /// For use in emulating an API like `recv_from(&mut [u8])`, where the caller
        /// supplies the buffer.
        max_len: Option<NonZeroUsize>,
    },

    /// Receive the packets that are there, or the next one if there is none.
    RecvMany {
        /// How many packets to receive at most.
        most: NonZeroUsize,
    },

    /// Close the socket.
    Close,
}

impl Debug for Command {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bind { endpoint } => f.debug_struct("Bind").field("endpoint", endpoint).finish(),
            Self::Send { endpoint, buf } => f
                .debug_struct("Send")
                .field("endpoint", endpoint)
                .field("buf_len", &buf.len())
                .finish(),
            Self::SendMany {
                endpoint,
                buf,
                segment,
            } => f
                .debug_struct("SendMany")
                .field("endpoint", endpoint)
                .field("buf_len", &buf.len())
                .field("segment", segment)
                .finish(),
            Self::RecvMany { most } => f.debug_struct("RecvMany").field("most", most).finish(),
            Self::Recv { max_len } => f.debug_struct("Recv").field("max_len", max_len).finish(),
            Self::Close => f.debug_struct("Close").finish(),
        }
    }
}

impl From<Command> for command::Command {
    fn from(value: Command) -> Self {
        command::Command::Udp(value)
    }
}

/// UDP response messages.
pub enum Response {
    /// Socket was bound successfully.
    Bound {
        /// The bound socket's handle.
        handle: SocketHandle,
        /// The local endpoint to which the socket was bound.
        local: SocketAddr,
    },
    /// A packet was received.
    RecvFrom {
        /// The remote address that sent the packet.
        remote: SocketAddr,

        /// The packet payload.
        buf: Bytes,

        /// If present, indicates that the packet held more data than is in the `buf` field,
        /// which was truncated because [`Command::Recv::max_len`] was set.
        ///
        /// The contained value is the original length of the packet before truncation.
        truncated: Option<usize>,
    },
    /// Packets were received: the remote address that sent each, and its payload.
    RecvMany(Vec<(SocketAddr, Bytes)>),
}

impl From<Response> for command::Response {
    fn from(value: Response) -> Self {
        Self::Udp(value)
    }
}

impl Debug for Response {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bound { handle, local } => f
                .debug_struct("Bound")
                .field("handle", handle)
                .field("local", local)
                .finish(),
            Self::RecvFrom {
                remote,
                buf,
                truncated,
            } => f
                .debug_struct("RecvFrom")
                .field("remote", remote)
                .field("buf_len", &buf.len())
                .field("truncated", truncated)
                .finish(),
            Self::RecvMany(packets) => f
                .debug_struct("RecvMany")
                .field("packets", &packets.len())
                .finish(),
        }
    }
}
