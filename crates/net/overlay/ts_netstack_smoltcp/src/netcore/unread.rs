use bytes::Bytes;
use smoltcp::iface::SocketHandle;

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

    /// Whether someone may still use the socket. This is `O(n)` in the number of sockets.
    fn is_open(&self, handle: SocketHandle) -> bool {
        let closing = &self.pending_tcp_closes;
        self.socket_set.iter().any(|(it, _)| it == handle)
            && !closing.iter().any(|closing| closing.handle() == handle)
    }

    /// Drops a UDP or raw socket, with all that waits for it.
    pub(super) fn remove_socket(&mut self, handle: SocketHandle) {
        self.unread.remove(&handle);
        self.blocked_commands
            .retain(|request| request.handle != Some(handle));
        self.socket_set.remove(handle);
    }
}
