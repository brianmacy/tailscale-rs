use alloc::{vec, vec::Vec};
use core::net::SocketAddr;

use bytes::{Buf, Bytes, BytesMut};
use smoltcp::{iface::SocketHandle, socket::udp, wire::IpVersion};

use crate::{
    netcore,
    netcore::command::{
        Error, Response,
        udp::{Command as UdpCommand, Response as UdpResponse},
    },
};

impl netcore::Netstack {
    /// Process a UDP socket command.
    #[tracing::instrument(skip_all, fields(?handle, ?cmd), level = "debug")]
    pub(crate) fn process_udp(
        &mut self,
        cmd: UdpCommand,
        handle: Option<SocketHandle>,
    ) -> Response {
        match cmd {
            UdpCommand::Bind { endpoint } => {
                let mut sock = udp::Socket::new(self.udp_buffer(), self.udp_buffer());

                if endpoint.port() == 0 {
                    tracing::error!(?endpoint, "udp bind: zero port");
                    return Response::Error(Error::unaddressable());
                }

                // The two possible failure cases for `bind` are that the port is zero or the socket
                // was already open. Those are handled, so failure is impossible here.
                sock.bind(endpoint).unwrap();

                let handle = self.socket_set.add(sock);

                UdpResponse::Bound {
                    local: endpoint,
                    handle,
                }
                .into()
            }
            UdpCommand::Send { endpoint, buf } => {
                let handle = handle.unwrap();

                let sock = self.socket_set.get_mut::<udp::Socket>(handle);
                if let Err(error) = check_send(sock, endpoint, buf.len()) {
                    return Response::Error(error);
                }

                match sock.send_slice(&buf, endpoint) {
                    Ok(_n) => Response::Ok,
                    // This means that the _current_ buffer is too full, but since we checked if we
                    // had send capacity, it should be available in the future, so just punt and
                    // wouldblock until then.
                    Err(udp::SendError::BufferFull) => Response::WouldBlock {
                        command: UdpCommand::Send { buf, endpoint }.into(),
                        handle: Some(handle),
                    },
                    Err(udp::SendError::Unaddressable) => {
                        tracing::error!(?endpoint, "invalid endpoint");
                        Response::Error(Error::unaddressable())
                    }
                }
            }
            UdpCommand::SendMany {
                endpoint,
                mut buf,
                segment,
            } => {
                let handle = handle.unwrap();

                let sock = self.socket_set.get_mut::<udp::Socket>(handle);
                if let Err(error) = check_send(sock, endpoint, segment.get().min(buf.len())) {
                    return Response::Error(error);
                }

                while !buf.is_empty() {
                    let len = segment.get().min(buf.len());
                    match sock.send_slice(&buf[..len], endpoint) {
                        Ok(()) => buf.advance(len),
                        // There will be room, as for a single one.
                        Err(udp::SendError::BufferFull) => {
                            return Response::WouldBlock {
                                command: UdpCommand::SendMany {
                                    endpoint,
                                    buf,
                                    segment,
                                }
                                .into(),
                                handle: Some(handle),
                            };
                        }
                        Err(udp::SendError::Unaddressable) => {
                            tracing::error!(?endpoint, "invalid endpoint");
                            return Response::Error(Error::unaddressable());
                        }
                    }
                }

                Response::Ok
            }
            UdpCommand::RecvMany { most } => {
                let sock = self
                    .socket_set
                    .get_mut::<udp::Socket>(unwrap_handle!(handle));

                let queued = sock.recv_queue();
                let Ok((first, _)) = sock.peek() else {
                    return Response::WouldBlock {
                        command: UdpCommand::RecvMany { most }.into(),
                        handle,
                    };
                };
                // One allocation for the contents of all, if they are of about the same size.
                let size = first.len().saturating_mul(most.get()).min(queued);
                let mut contents = BytesMut::with_capacity(size);
                let mut packets = Vec::new();
                while packets.len() < most.get()
                    && let Ok((payload, meta)) = sock.recv()
                {
                    contents.extend_from_slice(payload);
                    let remote = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                    packets.push((remote, contents.split().freeze()));
                }

                UdpResponse::RecvMany(packets).into()
            }
            UdpCommand::Recv { max_len } => {
                let sock = self
                    .socket_set
                    .get_mut::<udp::Socket>(unwrap_handle!(handle));

                match sock.recv() {
                    Ok((b, meta)) => {
                        let mut len = b.len();
                        let mut truncated = None;

                        if let Some(max_len) = max_len {
                            let max_len = max_len.get();

                            if len > max_len {
                                truncated = Some(len);
                                tracing::warn!(len, max_len, "udp read truncated");
                            }

                            len = max_len.min(len);
                        }

                        UdpResponse::RecvFrom {
                            remote: SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port),
                            buf: Bytes::copy_from_slice(&b[..len]),
                            truncated,
                        }
                        .into()
                    }
                    Err(udp::RecvError::Exhausted) => Response::WouldBlock {
                        command: UdpCommand::Recv { max_len }.into(),
                        handle,
                    },
                    Err(udp::RecvError::Truncated) => {
                        // this can't occur for recv() as we have a view into the backing
                        // socketbuffer storage. truncated only occurs for recv_slice().
                        unreachable!()
                    }
                }
            }
            UdpCommand::Close => {
                // NOTE(npry): smoltcp supports socket reuse via `socket.close()`, which puts the
                // socket in a valid state to re-bound. We don't support that for API simplicity,
                // but we could in principle if there was a motivating reason.
                self.remove_socket(unwrap_handle!(handle));

                Response::Ok
            }
        }
    }

    fn udp_buffer(&self) -> udp::PacketBuffer<'static> {
        udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.config.udp_message_count],
            vec![0; self.config.udp_buffer_size],
        )
    }
}

/// Checks that `sock` can send messages of up to `len` bytes to `endpoint`, at least once it has room.
fn check_send(sock: &udp::Socket<'_>, endpoint: SocketAddr, len: usize) -> Result<(), Error> {
    let sock_is_v4 = sock
        .endpoint()
        .addr
        .is_some_and(|ep| ep.version() == IpVersion::Ipv4);

    if endpoint.is_ipv4() != sock_is_v4 {
        return Err(Error::wrong_ip_version());
    }

    if len > sock.payload_send_capacity() {
        tracing::error!(
            len,
            socket_capacity = sock.payload_send_capacity(),
            "requested message size overflows socket capacity",
        );

        return Err(Error::big_packet());
    }

    Ok(())
}
