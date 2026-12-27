#![doc = include_str!("../README.md")]

use std::net::SocketAddr;

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE};
pub use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header::HOST,
};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use tokio::net::{TcpSocket, TcpStream};

mod client;
mod error;
pub mod http1;
pub mod http2;

pub use client::{Client, ClientExt};
pub use error::Error;
pub use http1::Http1;
pub use http2::Http2;
pub use hyper::upgrade::on as upgrade;
pub use sealed::ResponseExt;

/// The body of an HTTP [`Request`] or [`Response`] that's always empty; i.e., the body will always
/// be zero bytes in length.
pub type EmptyBody = Empty<Bytes>;

/// The body of an HTTP [`Request`] or [`Response`] that may contain one or more bytes; i.e., a body
/// may be present.
pub type BytesBody = Full<Bytes>;

/// A connection that has been upgraded from HTTP/1.1 to a different protocol, such as HTTP/2 or
/// DERP, via HTTP/1.1's upgrade mechanism.protocol upgrade
pub type Upgraded = hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>;

/// Upgrade a [`Response`] from HTTP/1.1 to the requested protocol.
pub async fn do_upgrade(resp: Response<Incoming>) -> hyper::Result<Upgraded> {
    let upgraded = hyper::upgrade::on(resp).await?;
    Ok(hyper_util::rt::TokioIo::new(upgraded))
}

/// The largest response body that [`ResponseExt::collect_bytes`] reads, 1 MiB. Go caps control's
/// responses the same way since tailscale/tailscale 8344d9705, so that a malicious or broken server
/// can't make us buffer without end. Streams, such as the map stream, have limits of their own.
pub const MAX_RESPONSE_BODY: usize = 1 << 20;

mod sealed {
    use futures::TryStreamExt;
    use http_body_util::BodyExt;
    use tokio::io::AsyncRead;
    use tokio_util::io::StreamReader;

    use crate::Error;

    /// Helper methods for [`http::Response`].
    pub trait ResponseExt {
        /// Collect the response body into a [`bytes::Bytes`]. A body larger than
        /// [`MAX_RESPONSE_BODY`][crate::MAX_RESPONSE_BODY] is an [`Error::InvalidResponse`].
        fn collect_bytes(self) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Convert the response body into an [`AsyncRead`].
        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static;
    }

    impl<B> ResponseExt for http::Response<B>
    where
        B: hyper::body::Body + Send + Unpin + 'static,
        B::Data: Send + 'static,
        B::Error: core::error::Error + Send + Sync + 'static,
    {
        async fn collect_bytes(self) -> Result<bytes::Bytes, Error> {
            let buf = http_body_util::Limited::new(self.into_body(), crate::MAX_RESPONSE_BODY)
                .collect()
                .await
                .map_err(|e| {
                    if e.is::<http_body_util::LengthLimitError>() {
                        tracing::warn!(
                            limit = crate::MAX_RESPONSE_BODY,
                            "response body is too large"
                        );
                        return Error::InvalidResponse;
                    }
                    tracing::error!(error = %e, "collecting response body");
                    Error::Io
                })?
                .to_bytes();

            Ok(buf)
        }

        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static {
            StreamReader::new(
                self.into_body()
                    .into_data_stream()
                    .map_err(tokio::io::Error::other),
            )
        }
    }
}

/// Create a [`Request`] to upgrade from HTTP/1.1 to the given `protocol`, which can be sent to the
/// server via an [`Http1`] client to start the [HTTP/1.1 protocol upgrade] process.
///
/// Some protocols, such as TS2021, require additional headers in the initial request to
/// successfully upgrade; these can be provided via `extra_headers`.
///
/// [HTTP/1.1 protocol upgrade]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Protocol_upgrade_mechanism
pub fn make_upgrade_req(
    u: &url::Url,
    protocol: &str,
    extra_headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
) -> Result<Request<EmptyBody>, Error> {
    // Use POST for the upgrade request. Some server implementations accept both
    // GET and POST, but others (e.g. Go's testcontrol) only accept POST. POST
    // is what Go's controlhttp client sends, so use it for widest compatibility.
    let mut req = Request::post(u.as_str())
        .header(HOST, u.host_str().ok_or(Error::InvalidInput)?)
        .header(UPGRADE, protocol)
        .header(CONNECTION, "Upgrade")
        .body(EmptyBody::new())
        .map_err(|e| {
            tracing::error!(error = %e, "creating upgrade request");
            Error::InvalidInput
        })?;

    req.headers_mut().extend(extra_headers);

    Ok(req)
}

/// Produce a `Host` header for the given URL.
///
/// Returns `None` if `u.host_str()` is `None` or includes non-ascii-printable characters.
pub fn host_header(u: &url::Url) -> Option<(HeaderName, HeaderValue)> {
    Some((HOST, HeaderValue::from_str(u.host_str()?).ok()?))
}

/// Opens a TCP connection to `host` (a name or an address) that sends small packets at once
/// (`TCP_NODELAY`), as Go's do, from a socket with the node's mark. The name is looked up as
/// [`ts_netns::lookup`] does.
///
/// Otherwise, the system holds each back until the one before is acknowledged, which takes a round trip.
pub async fn connect_tcp(host: &str, port: u16) -> std::io::Result<TcpStream> {
    connect_tcp_to(&ts_netns::lookup(host, port).await?).await
}

/// As [`connect_tcp`], to the first of `addrs` that answers, in turn, as [`TcpStream::connect`]
/// does; the last one's error is returned.
pub async fn connect_tcp_to(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    connect_each(addrs, connect_marked).await
}

/// A connection to `addr` from a new socket with the node's mark.
async fn connect_marked(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    ts_netns::prepare(&socket)?;
    let conn = socket.connect(addr).await?;
    conn.set_nodelay(true)?;
    Ok(conn)
}

/// The connection that `connect` opens to the first of `addrs` that it can. Each failure is that
/// address's, also a socket that can't be made or marked, as an IPv6 one on a host whose kernel
/// has no IPv6: the next address is tried.
async fn connect_each<F>(
    addrs: &[SocketAddr],
    connect: impl Fn(SocketAddr) -> F,
) -> std::io::Result<TcpStream>
where
    F: Future<Output = std::io::Result<TcpStream>>,
{
    let mut last = None;
    for &addr in addrs {
        match connect(addr).await {
            Ok(conn) => return Ok(conn),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

/// The two ends of a TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnAddrs {
    /// Our end.
    pub local: SocketAddr,
    /// The other one.
    pub remote: SocketAddr,
}

impl ConnAddrs {
    /// Those of this connection.
    pub fn of(conn: &TcpStream) -> std::io::Result<Self> {
        Ok(Self {
            local: conn.local_addr()?,
            remote: conn.peer_addr()?,
        })
    }
}

async fn dial_tcp(url: &url::Url) -> Result<TcpStream, Error> {
    let conn = connect_tcp(
        url.host_str().ok_or(Error::InvalidInput)?,
        url.port_or_known_default()
            .ok_or(Error::InvalidInput)
            .inspect_err(|_err| tracing::error!("unknown url port"))?,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %url, "dialing tcp");
        Error::Io
    })?;

    Ok(conn)
}

async fn dial_tls(
    url: &url::Url,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> Result<ts_tls_util::TlsStream<TcpStream>, Error> {
    let server_name = ts_tls_util::server_name(url)
        .ok_or_else(|| {
            tracing::error!(%url, "parsing server name");
            Error::InvalidInput
        })?
        .to_owned();

    let conn = dial_tcp(url).await?;

    ts_tls_util::connect_alpn(server_name, conn, alpn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "dialing tls connection");

            Error::Io
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connections to control and DERP come from sockets with the node's mark, and to the first
    /// address that answers.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN, in a process of its own (nextest)"]
    async fn connections_have_the_mark() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conn = connect_tcp("127.0.0.1", port).await.unwrap();
        assert_eq!(ts_netns::mark_of(&conn).unwrap(), Some(0));
        ts_netns::set_mark(0x80000).unwrap();
        let conn = connect_tcp("127.0.0.1", port).await.unwrap();
        assert_eq!(ts_netns::mark_of(&conn).unwrap(), Some(0x80000));
        assert!(conn.nodelay().unwrap());
    }

    /// A name is looked up by the resolver that the embedder set.
    #[tokio::test]
    async fn names_are_looked_up_by_the_embedder_s_resolver() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        ts_netns::set_resolver(Some(std::sync::Arc::new(|name: String| {
            Box::pin(async move {
                match name.as_str() {
                    "control.test" => Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
                    _ => Err(std::io::Error::other("unknown")),
                }
            })
        })));
        let conn = connect_tcp("control.test", port).await;
        let unknown = connect_tcp("localhost", port).await;
        ts_netns::set_resolver(None);
        assert_eq!(
            conn.unwrap().peer_addr().unwrap(),
            listener.local_addr().unwrap()
        );
        assert!(unknown.is_err());
    }

    /// Of several addresses, the first that answers is taken; with none answering, the last error
    /// comes back.
    #[tokio::test]
    async fn the_first_address_that_answers_is_taken() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let conn = connect_tcp_to(&[closed, open]).await.unwrap();
        assert_eq!(conn.peer_addr().unwrap(), open);
        let error = connect_tcp_to(&[closed]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        let error = connect_tcp_to(&[]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// A socket that can't be made for one address, as an IPv6 one where the kernel has no IPv6,
    /// counts as that address's failure: the next address is tried. (A seam for making the socket:
    /// a kernel without IPv6 isn't at hand in the tests.)
    #[tokio::test]
    async fn an_address_without_a_socket_gives_way_to_the_next() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let without_ipv6 = async |addr: SocketAddr| match addr {
            SocketAddr::V6(_) => Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            SocketAddr::V4(_) => connect_marked(addr).await,
        };
        let conn = connect_each(&[v6, open], without_ipv6).await.unwrap();
        assert_eq!(conn.peer_addr().unwrap(), open);
        let error = connect_each(&[v6], without_ipv6).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    fn response(len: usize) -> http::Response<Full<Bytes>> {
        http::Response::new(Full::new(Bytes::from(vec![b'x'; len])))
    }

    /// A body of up to the limit is read whole; a larger one is refused.
    #[tokio::test]
    async fn a_body_past_the_limit_is_refused() {
        let at_limit = response(MAX_RESPONSE_BODY).collect_bytes().await.unwrap();
        assert_eq!(at_limit.len(), MAX_RESPONSE_BODY);
        assert_eq!(
            response(MAX_RESPONSE_BODY + 1).collect_bytes().await,
            Err(Error::InvalidResponse)
        );
    }
}
