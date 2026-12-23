use core::sync::atomic::Ordering;

use bytes::Bytes;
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

/// A TCP socket that no one holds anymore, kept until it has closed.
pub(crate) struct ClosingSocket {
    handle: SocketHandle,
    /// How much data the remote had yet to acknowledge when that last changed, and when that was.
    unsent: Option<(usize, Instant)>,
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

                let mut sock = tcp::Socket::new(self.tcp_buffer(), self.tcp_buffer());

                if let Err(e) = sock.connect(self.iface.context(), remote_endpoint, local_endpoint)
                {
                    tracing::error!(error = %e, "tcp connect");
                    return Response::Error(e.into());
                }

                let handle = self.socket_set.add(sock);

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
                    Err(tcp::SendError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for send");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Recv { max_len } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match sock.recv(|buf| {
                    let mut len = buf.len();

                    if let Some(max_len) = max_len {
                        len = len.min(max_len);
                    }

                    (len, Bytes::copy_from_slice(&buf[..len]))
                }) {
                    Ok(buf) if buf.is_empty() => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Recv { max_len }.into(),
                    },
                    Ok(buf) => TcpStreamResponse::Recv { buf }.into(),
                    Err(tcp::RecvError::Finished) => TcpStreamResponse::Finished.into(),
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

    /// Reset a connection that no one holds.
    pub(crate) fn abort_tcp(&mut self, handle: SocketHandle) {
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
                TcpStreamResponse::Connected { handle }.into()
            }

            tcp::State::SynReceived | tcp::State::SynSent => Response::WouldBlock {
                handle: Some(handle),
                command: orig_cmd.into(),
            },

            _ => {
                tracing::warn!("connecting socket was reset or closed");
                self.pending_tcp_closes.push(handle.into());
                Response::Error(Error::ConnectionReset)
            }
        }
    }
}
