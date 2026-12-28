use core::sync::atomic::Ordering;

use bytes::{Buf, Bytes, BytesMut};
use smoltcp::{
    iface::SocketHandle,
    socket::tcp,
    time::{Duration, Instant},
};

use crate::netcore::{
    Netstack, WARN_PENDING_CLOSES,
    command::{
        Error, Response,
        tcp::stream::{Command as TcpStreamCommand, Response as TcpStreamResponse},
    },
};

/// How long a closing socket may go without getting more of its data to the remote before it is
/// aborted. The remote may be gone for good, or never close its side; Linux gives up on the latter
/// (`tcp_fin_timeout`) after this time too.
///
/// This is not [`tcp::Socket::set_timeout`], which counts from the remote's last packet: a
/// connection that was idle before it is closed would be aborted at once.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Until when a connection has to be established.
#[derive(Debug)]
pub(crate) enum Deadline {
    /// This long after the netstack is next polled: only then it is told the time.
    In(Duration),
    At(Instant),
    /// It wasn't in time.
    Passed,
}

/// A TCP socket that no one holds anymore, kept until it has closed.
pub(crate) struct ClosingSocket {
    handle: SocketHandle,
    /// How much data the remote had yet to acknowledge when that last changed, and when that was.
    unsent: Option<(usize, Instant)>,
}

impl ClosingSocket {
    pub(crate) fn handle(&self) -> SocketHandle {
        self.handle
    }
}

impl From<SocketHandle> for ClosingSocket {
    fn from(handle: SocketHandle) -> Self {
        Self {
            handle,
            unsent: None,
        }
    }
}

impl Netstack {
    /// Process a TCP stream command.
    #[tracing::instrument(skip_all, fields(?cmd, ?handle), level = "debug")]
    pub(crate) fn process_tcp_stream(
        &mut self,
        cmd: TcpStreamCommand,
        handle: Option<SocketHandle>,
    ) -> Response {
        match cmd {
            TcpStreamCommand::Connect {
                remote_endpoint,
                local_endpoint,
            } => {
                if remote_endpoint.is_ipv4() != local_endpoint.is_ipv4() {
                    return Response::Error(Error::wrong_ip_version());
                }

                // Only occurs if we're polling a `WouldBlock`.
                if let Some(handle) = handle {
                    return self.check_conn(
                        handle,
                        TcpStreamCommand::Connect {
                            local_endpoint,
                            remote_endpoint,
                        },
                    );
                }

                let mut sock = super::tcp_socket(&self.config, &self.tcp_memory);

                if let Err(e) = sock.connect(self.iface.context(), remote_endpoint, local_endpoint)
                {
                    tracing::error!(error = %e, "tcp connect");
                    return Response::Error(e.into());
                }

                let handle = self.socket_set.add(sock);
                if let Some(timeout) = self.config.tcp.connect_timeout {
                    self.connecting.insert(handle, Deadline::In(timeout.into()));
                }

                Response::WouldBlock {
                    handle: Some(handle),
                    command: TcpStreamCommand::Connect {
                        local_endpoint,
                        remote_endpoint,
                    }
                    .into(),
                }
            }

            TcpStreamCommand::Send { buf } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match sock.send_slice(&buf) {
                    Ok(0) => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Send { buf }.into(),
                    },
                    Ok(n) => TcpStreamResponse::Sent { n }.into(),
                    Err(tcp::SendError::InvalidState) if sock.state() == tcp::State::Closed => {
                        Response::Error(Error::ConnectionReset)
                    }
                    Err(tcp::SendError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for send");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Write { mut buf } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                let sent = if buf.is_empty() && sock.may_send() {
                    Ok(0)
                } else {
                    sock.send_slice(&buf)
                };
                match sent {
                    Ok(n) => {
                        buf.advance(n);
                        let room = sock.send_capacity() - sock.send_queue();
                        if buf.is_empty() && room > 0 {
                            TcpStreamResponse::Writable { room }.into()
                        } else {
                            Response::WouldBlock {
                                handle: Some(handle),
                                command: TcpStreamCommand::Write { buf }.into(),
                            }
                        }
                    }
                    Err(tcp::SendError::InvalidState) if sock.state() == tcp::State::Closed => {
                        Response::Error(Error::ConnectionReset)
                    }
                    Err(tcp::SendError::InvalidState) => {
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Recv { max_len } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match recv_all(sock, max_len.unwrap_or(usize::MAX)) {
                    Ok(buf) if buf.is_empty() => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Recv { max_len }.into(),
                    },
                    Ok(buf) => TcpStreamResponse::Recv { buf }.into(),
                    Err(tcp::RecvError::Finished) => TcpStreamResponse::Finished.into(),
                    Err(tcp::RecvError::InvalidState) if sock.state() == tcp::State::Closed => {
                        Response::Error(Error::ConnectionReset)
                    }
                    Err(tcp::RecvError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for recv");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Drop { abort, dropped } => {
                if dropped.swap(true, Ordering::AcqRel) {
                    return Response::Ok;
                }

                let handle = handle.unwrap();

                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);
                if abort {
                    sock.abort();
                } else {
                    sock.close();
                }
                self.unread.remove(&handle);
                self.pending_tcp_closes.push(handle.into());
                Response::Ok
            }

            TcpStreamCommand::Shutdown => {
                let handle = handle.unwrap();
                self.socket_set.get_mut::<tcp::Socket>(handle).close();
                Response::Ok
            }
        }
    }

    /// Drop all TCP sockets that have finished closing, and abort those that don't get there.
    #[tracing::instrument(skip_all, level = "trace")]
    pub(crate) fn drain_tcp_closes(&mut self, now: Instant) {
        self.pending_tcp_closes
            .retain_mut(|ClosingSocket { handle, unsent }| {
                let sock = self.socket_set.get_mut::<tcp::Socket>(*handle);

                // An aborted socket has an endpoint until it has sent its `RST`.
                if sock.state() == tcp::State::Closed && sock.remote_endpoint().is_none() {
                    self.blocked_on_sockets.remove(*handle);
                    self.socket_set.remove(*handle);
                    return false;
                }

                let queued = sock.send_queue();
                match unsent {
                    Some((last, since)) if *last == queued => {
                        if now >= *since + CLOSE_TIMEOUT {
                            tracing::debug!(state = %sock.state(), "socket does not close, aborting");
                            sock.abort();
                        }
                    }
                    _ => *unsent = Some((queued, now)),
                }

                true
            });

        // Only log a single warning when we exceed the threshold, and don't reset the warning flag
        // until we've dropped below half the warning threshold. This prevents spamming the logs
        // with warnings any time we cross the threshold, or when the number of pending closes
        // repeatedly crosses the threshold and dips below it.
        let num_pending_closes = self.pending_tcp_closes.len();
        if num_pending_closes > WARN_PENDING_CLOSES && !self.excessive_pending_warned {
            tracing::warn!(num_pending_closes, "excessive number of pending tcp closes");
            self.excessive_pending_warned = true;
        } else if self.excessive_pending_warned && num_pending_closes < (WARN_PENDING_CLOSES / 2) {
            self.excessive_pending_warned = false;
        }
    }

    /// When the next closing socket is to be aborted, if none of them makes progress.
    pub(crate) fn next_tcp_abort(&self) -> Option<Instant> {
        self.pending_tcp_closes
            .iter()
            .filter_map(|closing| Some(closing.unsent?.1 + CLOSE_TIMEOUT))
            .min()
    }

    /// Resets the connections that are not established in time, so that their callers get an error.
    pub(crate) fn end_late_connects(&mut self, now: Instant) {
        for (handle, deadline) in &mut self.connecting {
            match *deadline {
                Deadline::In(timeout) => *deadline = Deadline::At(now + timeout),
                Deadline::At(at) if now >= at => {
                    let sock = self.socket_set.get_mut::<tcp::Socket>(*handle);
                    if matches!(sock.state(), tcp::State::SynSent | tcp::State::SynReceived) {
                        tracing::debug!(remote = ?sock.remote_endpoint(), "no answer, giving up");
                        sock.abort();
                        *deadline = Deadline::Passed;
                    }
                }
                Deadline::At(_) | Deadline::Passed => {}
            }
        }
    }

    /// When the next connection that isn't established by then is given up.
    pub(crate) fn next_connect_timeout(&self) -> Option<Instant> {
        let deadlines = self.connecting.values();
        deadlines
            .filter_map(|deadline| match *deadline {
                Deadline::At(at) => Some(at),
                Deadline::In(_) | Deadline::Passed => None,
            })
            .min()
    }

    /// Reset a connection that no one holds.
    pub(crate) fn abort_tcp(&mut self, handle: SocketHandle) {
        self.connecting.remove(&handle);
        self.socket_set.get_mut::<tcp::Socket>(handle).abort();
        self.pending_tcp_closes.push(handle.into());
    }

    fn check_conn(&mut self, handle: SocketHandle, orig_cmd: TcpStreamCommand) -> Response {
        let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

        match sock.state() {
            // CLOSE-WAIT means the peer sent a FIN after the handshake completed, but there may be
            // data to read from the connection, so return Connected.
            tcp::State::Established | tcp::State::CloseWait => {
                tracing::trace!("connection succeeded");
                self.connecting.remove(&handle);
                super::watch_peer(sock, &self.config.tcp);
                TcpStreamResponse::Connected { handle }.into()
            }

            tcp::State::SynReceived | tcp::State::SynSent => Response::WouldBlock {
                handle: Some(handle),
                command: orig_cmd.into(),
            },

            _ => {
                let error = match self.connecting.remove(&handle) {
                    Some(Deadline::Passed) => Error::TimedOut,
                    _ => Error::ConnectionReset,
                };
                tracing::warn!(%error, "connecting socket was closed");
                self.pending_tcp_closes.push(handle.into());
                Response::Error(error)
            }
        }
    }
}

/// Takes all that has arrived out of `sock`, up to `max_len` bytes, also if it goes on at the start of the ring.
fn recv_all(sock: &mut tcp::Socket<'_>, max_len: usize) -> Result<Bytes, tcp::RecvError> {
    let len = sock.recv_queue().min(max_len);
    let mut data = BytesMut::with_capacity(len);
    loop {
        sock.recv(|part| {
            let part = &part[..part.len().min(len - data.len())];
            data.extend_from_slice(part);
            (part.len(), ())
        })?;
        if data.len() == len {
            return Ok(data.freeze());
        }
    }
}
