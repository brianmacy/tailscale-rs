use alloc::vec::Vec;
use core::num::NonZeroUsize;

use bytes::Bytes;
use smoltcp::{iface::SocketHandle, socket::Socket};

use super::{
    Command, Netstack, Response,
    command::{Answer, Position},
    raw, tcp, udp,
};

impl Netstack {
    /// Takes back the answers that nobody took: data is there to be received again, a connection to be accepted, and a
    /// new socket is closed.
    pub(super) fn take_returned(&mut self) {
        while let Ok(answer) = self.returned.try_recv() {
            let Answer {
                response,
                handle,
                listener,
                position,
            } = answer;
            tracing::trace!(?response, "nobody took the answer");

            match response {
                Response::TcpStream(tcp::stream::Response::Recv { .. })
                | Response::Udp(udp::Response::RecvFrom { .. })
                | Response::Raw(raw::Response::Recv { .. }) => {
                    if let Some(handle) = handle.filter(|&handle| self.is_open(handle)) {
                        let unread = self.unread.entry(handle).or_default();
                        unread.insert(position, response);
                        self.blocked_on_sockets.changed(handle);
                    }
                }
                Response::Udp(udp::Response::RecvMany(packets)) => {
                    if let Some(handle) = handle.filter(|&handle| self.is_open(handle)) {
                        let unread = self.unread.entry(handle).or_default();
                        let (read, first) = position;
                        for (i, (remote, buf)) in packets.into_iter().enumerate() {
                            let packet = udp::Response::RecvFrom {
                                remote,
                                buf,
                                truncated: None,
                            };
                            unread.insert((read, first + i), packet.into());
                        }
                        self.blocked_on_sockets.changed(handle);
                    }
                }
                Response::TcpStream(tcp::stream::Response::Connected { handle }) => {
                    self.abort_tcp(handle);
                }
                Response::TcpListen(tcp::listen::Response::Accepted { handle, .. }) => {
                    self.unaccept(listener, handle);
                }
                Response::TcpListen(tcp::listen::Response::Listening { handle }) => {
                    self.process_tcp_listen(tcp::listen::Command::Close { handle }, None);
                }
                Response::Udp(udp::Response::Bound { handle, .. })
                | Response::Raw(raw::Response::Opened { handle }) => self.remove_socket(handle),
                _ => {}
            }
        }
    }

    /// Answers `command` with data that came back, if it wants to receive and there is some.
    pub(super) fn read_again(
        &mut self,
        handle: SocketHandle,
        command: &Command,
    ) -> Option<(Position, Response)> {
        if let Command::Udp(udp::Command::RecvMany { most }) = command {
            return self.read_many_again(handle, *most);
        }
        let max_len = match command {
            Command::TcpStream(tcp::stream::Command::Recv { max_len }) => *max_len,
            Command::Udp(udp::Command::Recv { max_len })
            | Command::Raw(raw::Command::Recv { max_len }) => max_len.map(usize::from),
            _ => return None,
        };
        let unread = self.unread.get_mut(&handle)?;
        let (position, mut response) = unread.pop_first()?;

        let limit = |buf: &mut Bytes| {
            let rest = buf.split_off(buf.len().min(max_len.unwrap_or(usize::MAX)));
            (!rest.is_empty()).then_some(rest)
        };
        match &mut response {
            Response::TcpStream(tcp::stream::Response::Recv { buf }) => {
                if let Some(rest) = limit(buf) {
                    let (read, start) = position;
                    let rest = tcp::stream::Response::Recv { buf: rest };
                    unread.insert((read, start + buf.len()), rest.into());
                }
            }
            // The rest of a datagram is dropped, as always.
            Response::Udp(udp::Response::RecvFrom { buf, truncated, .. })
            | Response::Raw(raw::Response::Recv { buf, truncated }) => {
                let len = buf.len();
                if limit(buf).is_some() {
                    truncated.get_or_insert(len);
                }
            }
            _ => unreachable!("only received data is kept"),
        }
        if unread.is_empty() {
            self.unread.remove(&handle);
        }
        Some((position, response))
    }

    /// Takes the datagrams that came back, up to `most` of them. Those that are still in the socket are for the next one
    /// who wants to receive.
    ///
    /// It stops where some are missing, as another has them: if all came back again, they would take each other's place.
    fn read_many_again(
        &mut self,
        handle: SocketHandle,
        most: NonZeroUsize,
    ) -> Option<(Position, Response)> {
        let unread = self.unread.get_mut(&handle)?;
        let (&(read, first), _) = unread.first_key_value()?;
        let mut packets = Vec::with_capacity(unread.len().min(most.get()));
        while packets.len() < most.get()
            && let Some(response) = unread.remove(&(read, first + packets.len()))
        {
            let Response::Udp(udp::Response::RecvFrom { remote, buf, .. }) = response else {
                unreachable!("a UDP socket receives only datagrams")
            };
            packets.push((remote, buf));
        }
        if unread.is_empty() {
            self.unread.remove(&handle);
        }
        Some(((read, first), udp::Response::RecvMany(packets).into()))
    }

    /// Whether someone may still use the socket. This is `O(n)` in the number of sockets.
    fn is_open(&self, handle: SocketHandle) -> bool {
        let closing = &self.pending_tcp_closes;
        self.socket_set.iter().any(|(it, _)| it == handle)
            && !closing.iter().any(|closing| closing.handle() == handle)
    }

    /// Drops a UDP or raw socket, with all that waits for it.
    pub(super) fn remove_socket(&mut self, handle: SocketHandle) {
        self.unread.remove(&handle);
        self.blocked_on_sockets.remove(handle);
        self.dropped_before += dropped(&self.socket_set.remove(handle));
    }
}

/// How many datagrams a socket dropped because its buffer was full.
pub(super) fn dropped(socket: &Socket<'_>) -> u64 {
    match socket {
        Socket::Udp(socket) => socket.dropped(),
        Socket::Raw(socket) => socket.dropped(),
        Socket::Icmp(_) | Socket::Tcp(_) => 0,
    }
}
