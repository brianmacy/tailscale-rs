use alloc::sync::Arc;
use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(any(feature = "tokio", feature = "futures-io"))]
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;

use crate::{
    netcore,
    netcore::{DisplayExt, HasChannel, Response, tcp},
    try_response_as,
};

#[cfg(any(feature = "tokio", feature = "futures-io"))]
type PinBoxFut<T> = core::pin::Pin<alloc::boxed::Box<dyn Future<Output = T> + Send>>;

#[cfg(any(feature = "tokio", feature = "futures-io"))]
#[derive(Default)]
struct StreamFutures {
    /// A read, and how much it asked for.
    read: Option<(usize, PinBoxFut<Result<Response, netcore::Error>>)>,
    /// How much the netstack has room for. It keeps that room, as nobody else sends.
    room: usize,
    /// Tells how much there's room for after the last write.
    writable: Option<PinBoxFut<Result<Response, netcore::Error>>>,
    shutdown: Option<PinBoxFut<Result<(), netcore::Error>>>,
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
fn lock(futures: &Mutex<StreamFutures>) -> std::sync::MutexGuard<'_, StreamFutures> {
    // A panic elsewhere leaves nothing half done here.
    futures.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
fn get_mut(futures: &mut Mutex<StreamFutures>) -> &mut StreamFutures {
    futures.get_mut().unwrap_or_else(PoisonError::into_inner)
}

/// How much is copied for one command to send at most. More would not fit in the socket's buffer anyway.
const MAX_SEND: usize = 64 * 1024;

/// How much a blocking `write_all` copies at once. Each copy serves several commands; with [`MAX_SEND`] it takes more
/// commands, and was a tenth slower.
#[cfg(feature = "std")]
const WRITE_ALL_COPY: usize = 4 * MAX_SEND;

/// A TCP stream.
pub struct TcpStream {
    sender: netcore::Channel,
    handle: SocketHandle,

    local: SocketAddr,
    remote: SocketAddr,

    /// Indicates if a `TcpStream` should gracefully close (`FIN`) or abort (`RST`) the connection
    /// when dropped.
    ///
    /// On drop, a `TcpStream` may be established/communicating with their peer, half-closed,
    /// already fully closed, or in the process of gracefully closing (`CLOSING`/`TIME_WAIT`/etc.)
    /// or aborting (sending a `RST`). By default, the netstack takes ownership of a dropped
    /// `TcpStream`'s underlying `SocketHandle` and gracefully closes the underlying connection, as
    /// if `close()/close_blocking()` had been called before the stream was dropped. See
    /// [`Netstack::pending_tcp_closes`][1] and [`Netstack::drain_tcp_closes()`][2] for details.
    ///
    /// This works for every case except when [`TcpStream::abort()`] is canceled before the netstack
    /// processes the [`Command::Drop`][3]. To ensure the abort is honored (we send `RST` instead
    /// of `FIN`), `abort()` sets this flag to `true` when called, so the subsequent drop of the
    /// stream knows to abort rather than close gracefully. See the related comment in
    /// [`TcpStream::abort()`] for details.
    ///
    /// [1]: netcore::Netstack::pending_tcp_closes
    /// [2]: netcore::Netstack::drain_tcp_closes
    /// [3]: tcp::stream::Command::Drop
    abort_on_drop: bool,

    /// Set to `true` once the netstack processes a `Drop` command for this `TcpStream`. Prevents a
    /// potential panic or close/abort of the incorrect socket due to a double-delivery of a `Drop`
    /// command for the same `TcpStream`.
    ///
    /// ## Details
    /// A `Drop` command can be delivered to the netstack twice if the future owning the `TcpStream`
    /// is canceled/dropped while the `TcpStream` is in the middle of an abort or close.
    ///
    /// 1. Either [`TcpStream::abort()`] or [`TcpStream::close()`] is called, which sends the
    ///    first `Drop` command to the netstack, which is successfully enqueued.
    /// 2. The netstack processes the first `Drop` command, closing/aborting the socket and
    ///    adding it to pending closes.
    /// 3. The future owning the `TcpStream` is dropped before it processes the response from
    ///    the netstack indicating the `Drop` was processed.
    /// 4. The `TcpStream` itself is dropped because its owning future was dropped; its [`Drop`]
    ///    implementation sends a _second_ `Drop` command to the netstack for the same socket.
    /// 5. The netstack begins processing the second `Drop` command. The result depends on
    ///    timing:
    ///     - If the socket HAS already been removed from `Netstack::pending_tcp_closes` and the
    ///       socket set, and the slot HASN'T been reused, panic on attempting to get an empty slot.
    ///     - If the socket HAS already been removed from `Netstack::pending_tcp_closes` and the
    ///       socket set, and the slot HAS been reused by a TCP socket, we close/abort the unrelated
    ///       socket that happens to be in that slot.
    ///     - If the socket HAS already been removed from `Netstack::pending_tcp_closes` and the
    ///       socket set, and the slot HAS been reused by a UDP/raw socket, we panic trying to
    ///       convert the socket to a TCP socket.
    ///     - If the socket HASN'T already been removed from `Netstack::pending_tcp_closes`, we add
    ///       the same socket to it again, and `Netstack::drain_tcp_closes()` panics when it
    ///       processes the second entry for the same socket.
    ///
    /// By setting this flag to `true` when it processes a `Drop` command, the netstack can skip
    /// processing more than one `Drop` command for a single `TcpStream`.
    dropped: Arc<AtomicBool>,

    /// Holds the futures of in-flight commands (if any) on this `TcpStream`, such as reads, writes,
    /// and shutdowns.
    ///
    /// Boxed so `TcpStream` can be used as/in an `Err`-variant, such as `Result<(), TcpStream>`.
    /// Without boxing, `TcpStream` exceeds 128 bytes in size, which takes up a lot of space on the
    /// stack and has knock-on performance impacts related to copying and embedding errors in
    /// higher-level error variants. For details, see the
    /// [clippy's `result_large_err` lint.](https://clippy.rust-lang.org/stable/index.html#result_large_err)
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    futures: alloc::boxed::Box<Mutex<StreamFutures>>,
}

impl TcpStream {
    pub(crate) fn new(
        sender: netcore::Channel,
        handle: SocketHandle,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Self {
        Self {
            sender,
            handle,
            remote,
            local,
            abort_on_drop: Default::default(),
            dropped: Default::default(),

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            futures: Default::default(),
        }
    }
}

impl Debug for TcpStream {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpStream")
            .field("handle", &self.handle.as_display_debug())
            .field("local_endpoint", &self.local)
            .field("remote_endpoint", &self.remote)
            .field("abort_on_drop", &self.abort_on_drop)
            .field("dropped", &self.dropped)
            .finish()
    }
}

impl TcpStream {
    /// Report the local endpoint to which this stream is connected.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Report the remote endpoint to which this stream is connected.
    pub const fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent.
    pub fn send_blocking(&self, b: &[u8]) -> Result<usize, netcore::Error> {
        if b.is_empty() {
            return Ok(0);
        }
        self.forget_room();
        let resp = self.request_blocking(tcp::stream::Command::Send {
            buf: Bytes::copy_from_slice(&b[..b.len().min(MAX_SEND)]),
        })?;

        self._send(resp)
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent. If the future is dropped, a part of `b` may have been sent or not.
    pub async fn send(&self, b: &[u8]) -> Result<usize, netcore::Error> {
        if b.is_empty() {
            return Ok(0);
        }
        self.forget_room();
        let resp = self
            .request(tcp::stream::Command::Send {
                buf: Bytes::copy_from_slice(&b[..b.len().min(MAX_SEND)]),
            })
            .await?;

        self._send(resp)
    }

    fn _send(&self, resp: Response) -> Result<usize, netcore::Error> {
        try_response_as!(resp, tcp::stream::Response::Sent { n });
        Ok(n)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_blocking(&self, b: &mut [u8]) -> Result<usize, netcore::Error> {
        if b.is_empty() {
            return Ok(0);
        }
        self.give_up_read();
        let resp = self.request_blocking(tcp::stream::Command::Recv {
            max_len: Some(b.len()),
        })?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote into the supplied buffer.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one). If the future is dropped,
    /// nothing is lost.
    pub async fn recv(&self, b: &mut [u8]) -> Result<usize, netcore::Error> {
        if b.is_empty() {
            return Ok(0);
        }
        self.give_up_read();
        let resp = self
            .request(tcp::stream::Command::Recv {
                max_len: Some(b.len()),
            })
            .await?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_bytes_blocking(&self) -> Result<Bytes, netcore::Error> {
        self.give_up_read();
        let resp = self.request_blocking(tcp::stream::Command::Recv { max_len: None })?;

        self._recv_bytes(resp)
    }

    /// Receive bytes from the remote. If the future is dropped, nothing is lost.
    pub async fn recv_bytes(&self) -> Result<Bytes, netcore::Error> {
        self.give_up_read();
        let resp = self
            .request(tcp::stream::Command::Recv { max_len: None })
            .await?;

        self._recv_bytes(resp)
    }

    fn _recv(&self, resp: Response, b: &mut [u8]) -> Result<usize, netcore::Error> {
        let buf = self._recv_bytes(resp)?;

        let n = buf.len().min(b.len());
        b[..n].copy_from_slice(&buf[..n]);

        Ok(n)
    }

    fn _recv_bytes(&self, resp: Response) -> Result<Bytes, netcore::Error> {
        if matches!(resp, Response::TcpStream(tcp::stream::Response::Finished)) {
            return Ok(Bytes::new());
        }

        try_response_as!(resp, tcp::stream::Response::Recv { buf });
        Ok(buf)
    }

    /// Closes the write-half of the stream. Bytes can still be received from the remote, but cannot
    /// be sent to the remote.
    ///
    /// This is also known as a "half-closed" connection. After calling this method, subsequent
    /// calls to [`TcpStream::send`] and [`TcpStream::send_blocking`] will always fail with an
    /// error.
    pub fn shutdown_blocking(&self) -> Result<(), netcore::Error> {
        self.forget_room();
        self.request_blocking(tcp::stream::Command::Shutdown)?
            .to_ok()
    }

    /// Closes the write-half of the stream. Bytes can still be received from the remote, but cannot
    /// be sent to the remote.
    ///
    /// This is also known as a "half-closed" connection. After calling this method, subsequent
    /// calls to [`TcpStream::send`] and [`TcpStream::send_blocking`] will always fail with an
    /// error.
    pub async fn shutdown(&self) -> Result<(), netcore::Error> {
        self.forget_room();
        self.request(tcp::stream::Command::Shutdown).await?.to_ok()
    }

    /// Gracefully closes the stream. Any queued bytes are sent to the remote, followed by sending a
    /// `FIN` and stepping through the closing states.
    ///
    /// Explicitly calling this method is optional: dropping a stream does the same. This one returns once the netstack
    /// has begun to close it.
    pub fn close_blocking(self) -> Result<(), netcore::Error> {
        self.give_up_read();
        self.request_blocking(tcp::stream::Command::Drop {
            abort: false,
            dropped: self.dropped.clone(),
        })?
        .to_ok()
    }

    /// Gracefully closes the stream. Any queued bytes are sent to the remote, followed by sending a
    /// `FIN` and stepping through the closing states.
    ///
    /// Explicitly calling this method is optional: dropping a stream does the same. This one returns once the netstack
    /// has begun to close it.
    pub async fn close(self) -> Result<(), netcore::Error> {
        self.give_up_read();
        self.request(tcp::stream::Command::Drop {
            abort: false,
            dropped: self.dropped.clone(),
        })
        .await?
        .to_ok()
    }

    /// Aborts the stream. Sends a `RST` and discards any data queued in either direction.
    pub fn abort_blocking(mut self) -> Result<(), netcore::Error> {
        self.abort_on_drop = true;
        self.give_up_read();
        self.request_blocking(tcp::stream::Command::Drop {
            abort: true,
            dropped: self.dropped.clone(),
        })?
        .to_ok()
    }

    /// Aborts the stream. Sends a `RST` and discards any data queued in either direction.
    pub fn abort(mut self) -> impl Future<Output = Result<(), netcore::Error>> {
        // Implementing this as a sync method that returns an async block ensures abort_on_drop is
        // always set before this method returns. If abort() were implemented as an async method,
        // abort_on_drop is set on the first poll of the future, which never happens if the future
        // that owns the TcpStream is dropped before the executor polls it. In that case,
        // TcpStream's drop implementation would see abort_on_drop as false and initiate a graceful
        // close, despite abort() having been called before the owning future was dropped.
        self.abort_on_drop = true;
        async move {
            self.give_up_read();
            self.request(tcp::stream::Command::Drop {
                abort: true,
                dropped: self.dropped.clone(),
            })
            .await?
            .to_ok()
        }
    }

    /// Gives up the read that [`Self::poll_read`] began, if there is one. The next one gets what it would have got.
    fn give_up_read(&self) {
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        lock(&self.futures).read.take();
    }

    /// Forgets how much [`Self::poll_write`] may send, as another way to send may use up the room.
    fn forget_room(&self) {
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        {
            let mut futures = lock(&self.futures);
            futures.room = 0;
            futures.writable = None;
        }
    }

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return core::task::Poll::Ready(Ok(0));
        }

        let this = &mut *self;
        let read = &mut get_mut(&mut this.futures).read;

        // What was asked for may not fit now. If it has been read already, the netstack gets it back.
        read.take_if(|(max_len, _)| *max_len > buf.len());
        let (_, response) = read.get_or_insert_with(|| {
            let max_len = buf.len();
            let command = tcp::stream::Command::Recv {
                max_len: Some(max_len),
            };
            let request = netcore::request(&this.sender, Some(this.handle), command);
            (max_len, alloc::boxed::Box::pin(request))
        });

        let result = core::task::ready!(response.as_mut().poll(cx));
        *read = None;
        let data = match result?.try_into()? {
            tcp::stream::Response::Recv { buf } => buf,
            tcp::stream::Response::Finished => Bytes::new(),
            _ => return core::task::Poll::Ready(Err(netcore::Error::wrong_type().into())),
        };
        buf[..data.len()].copy_from_slice(&data);
        core::task::Poll::Ready(Ok(data.len()))
    }

    /// Learns how much can be written, once the netstack has taken what was written before.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_writable(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<usize>> {
        let futures = get_mut(&mut self.futures);
        while futures.room == 0 {
            let writable = futures.writable.get_or_insert_with(|| {
                let command = tcp::stream::Command::Write { buf: Bytes::new() };
                let request = netcore::request_now(&self.sender, Some(self.handle), command);
                alloc::boxed::Box::pin(request)
            });

            let result = core::task::ready!(writable.as_mut().poll(cx));
            futures.writable = None;
            futures.room = match result?.try_into()? {
                tcp::stream::Response::Writable { room } => room,
                _ => return core::task::Poll::Ready(Err(netcore::Error::wrong_type().into())),
            };
        }
        core::task::Poll::Ready(Ok(futures.room))
    }

    /// Takes as much of `buf` as there is room for in the netstack, so that a write that isn't ready has sent nothing.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return core::task::Poll::Ready(Ok(0));
        }

        let room = core::task::ready!(self.poll_writable(cx))?;
        let len = buf.len().min(room).min(MAX_SEND);

        let this = &mut *self;
        let command = tcp::stream::Command::Write {
            buf: Bytes::copy_from_slice(&buf[..len]),
        };
        let request = netcore::request_now(&this.sender, Some(this.handle), command);
        let futures = get_mut(&mut this.futures);
        futures.room = 0;
        futures.writable = Some(alloc::boxed::Box::pin(request));
        core::task::Poll::Ready(Ok(len))
    }

    /// Reports if what was written last could not be sent, as far as that is known.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_flush(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        let has_written = get_mut(&mut self.futures).writable.is_some();
        core::task::Poll::Ready(match has_written.then(|| self.poll_writable(cx)) {
            Some(core::task::Poll::Ready(Err(error))) => Err(error),
            _ => Ok(()),
        })
    }

    /// Half-closes the stream (the `AsyncWrite` notion of shutdown): sends `FIN` after any
    /// queued data. Reads stay open.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_shutdown(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        let handle = self.handle;
        self.forget_room();

        loop {
            match &mut get_mut(&mut self.futures).shutdown {
                None => {
                    let sender = self.sender.clone();

                    let _ret = get_mut(&mut self.futures)
                        .shutdown
                        .insert(alloc::boxed::Box::pin(async move {
                            sender
                                .request(Some(handle), tcp::stream::Command::Shutdown)
                                .await?
                                .to_ok()
                        }));
                }

                Some(x) => {
                    let poll_result = x.as_mut().poll(cx);
                    let ret = core::task::ready!(poll_result);

                    get_mut(&mut self.futures).shutdown.take();

                    ret?;

                    break core::task::Poll::Ready(Ok(()));
                }
            }
        }
    }

    socket_requestor_impl!();
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        // This prevents enqueueing a second `Drop` command if one has already been processed;
        // self.dropped is set by the netstack once it's processed a `Drop` command for this
        // `TcpStream`.
        if self.dropped.load(Ordering::Acquire) {
            return;
        }

        // Before the socket is closed, so that the netstack knows the socket that its data goes back to.
        self.give_up_read();

        if let Err(e) = self.sender.request_nonblocking(
            Some(self.handle),
            tcp::stream::Command::Drop {
                abort: self.abort_on_drop,
                dropped: self.dropped.clone(),
            },
        ) {
            tracing::warn!(err = %e, "possible socket leak");
        }
    }
}

#[cfg(feature = "std")]
impl std::io::Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_blocking(buf).map_err(netcore::Error::into)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.send_blocking(buf).map_err(netcore::Error::into)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.forget_room();

        for part in buf.chunks(WRITE_ALL_COPY) {
            let mut part = Bytes::copy_from_slice(part);
            while !part.is_empty() {
                let resp =
                    self.request_blocking(tcp::stream::Command::Send { buf: part.clone() })?;
                try_response_as!(resp, tcp::stream::Response::Sent { n });
                let _consumed = part.split_to(n);
            }
        }

        Ok(())
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> core::task::Poll<tokio::io::Result<()>> {
        let n = core::task::ready!(self.poll_read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);

        core::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }

    fn poll_shutdown(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.poll_shutdown(cx)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_read(cx, buf)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }

    fn poll_close(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        // NOTE (dylan): tokio's AsyncWrite has a poll_shutdown(), futures_io's AsyncWrite has a
        //      poll_close(). I'm interpreting both as a half-close of the stream (as in, closed for
        //      writes but still able to read), considering these trait methods are only present on
        //      AsyncWrite, and tokio-util::compat forwards futures_io::AsyncWrite::poll_close()
        //      directly to tokio::io::AsyncWrite::poll_shutdown().
        //      See: https://github.com/tokio-rs/tokio/blob/d64421a1fcd56d17b6a6347935246fbd22052b74/tokio-util/src/compat.rs#L344
        self.poll_shutdown(cx)
    }
}
