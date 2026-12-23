//! A TCP connection that keeps little unsent data in the system.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

/// How much unsent data the system may have before it takes no more. What is sent and not acknowledged
/// doesn't count, so this doesn't limit the rate.
const UNSENT: u32 = 16 << 10;

/// A connection that takes data only when most of what it has is sent. Whoever writes can then still decide what
/// goes next, and drop what is too old. Otherwise, hundreds of kilobytes wait in the system for a slow relay.
pub struct ShortBuffer(TcpStream);

impl ShortBuffer {
    pub fn new(conn: TcpStream) -> Self {
        // It works without, only with longer delays.
        if let Err(error) = limit_unsent(&conn) {
            tracing::warn!(%error, "cannot limit the unsent data of a derp connection");
        }
        Self(conn)
    }

    /// Waits until the system has less unsent data than [`UNSENT`].
    #[cfg(target_os = "macos")]
    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Here, the limit only holds for whoever asks whether the socket is writable, and tokio doesn't ask
        // before the socket's buffer is full.
        loop {
            ready!(self.0.poll_write_ready(cx))?;
            match self
                .0
                .try_io(tokio::io::Interest::WRITABLE, || is_writable(&self.0))
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn poll_room(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn limit_unsent(conn: &TcpStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    #[cfg(target_os = "linux")]
    const TCP_NOTSENT_LOWAT: libc::c_int = libc::TCP_NOTSENT_LOWAT;
    /// From `netinet/tcp.h`.
    #[cfg(target_os = "macos")]
    const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;

    // SAFETY: the descriptor is open as long as `conn`, and the value is a `u32` of the size given.
    let result = unsafe {
        libc::setsockopt(
            conn.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&UNSENT as *const u32).cast(),
            size_of_val(&UNSENT) as libc::socklen_t,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn limit_unsent(_conn: &TcpStream) -> io::Result<()> {
    Ok(())
}

/// Returns `WouldBlock` if the socket isn't writable now.
#[cfg(target_os = "macos")]
fn is_writable(conn: &TcpStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let mut fd = libc::pollfd {
        fd: conn.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: this is one valid `pollfd`, and the call doesn't wait.
    match unsafe { libc::poll(&mut fd, 1, 0) } {
        0 => Err(io::ErrorKind::WouldBlock.into()),
        // Errors as well: the write that follows returns them.
        1 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

impl AsyncRead for ShortBuffer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShortBuffer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_room(cx))?;
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_room(cx))?;
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::time::{Duration, Instant};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpSocket,
        time::timeout,
    };

    use super::*;

    /// A connection to a server that has a small buffer.
    async fn connect() -> (TcpStream, TcpStream) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 << 10).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let conn = TcpStream::connect(listener.local_addr().unwrap());
        let (conn, server) = tokio::join!(conn, listener.accept());
        (conn.unwrap(), server.unwrap().0)
    }

    /// How much the connection takes while the server reads nothing.
    async fn takes(conn: &mut (impl AsyncWrite + Unpin)) -> usize {
        let mut taken = 0;
        while let Ok(result) = timeout(Duration::from_millis(200), conn.write(&[0; 1400])).await {
            taken += result.unwrap();
        }
        taken
    }

    #[tokio::test]
    async fn little_waits_in_the_system() {
        let (mut plain, _server) = connect().await;
        let plain = takes(&mut plain).await;
        let (conn, mut server) = connect().await;
        let mut conn = ShortBuffer::new(conn);
        let short = takes(&mut conn).await;
        println!("{short} bytes, {plain} without the limit");
        assert!(short + (64 << 10) < plain, "{short} bytes, {plain} without");

        // It goes on once the server reads.
        let read = tokio::spawn(async move {
            let mut buf = vec![0; 1 << 20];
            let mut total = 0;
            while let read @ 1.. = server.read(&mut buf).await.unwrap() {
                total += read;
            }
            total
        });
        let start = Instant::now();
        let sent = 256 << 20;
        let buf = vec![0; 8 << 10];
        for _ in 0..sent / buf.len() {
            timeout(Duration::from_secs(10), conn.write_all(&buf))
                .await
                .expect("it goes on")
                .unwrap();
        }
        conn.shutdown().await.unwrap();
        assert_eq!(read.await.unwrap(), short + sent);
        println!(
            "{:.0} MB/s",
            sent as f64 / 1e6 / start.elapsed().as_secs_f64()
        );
    }
}
