//! Logic for connecting to a derp server.

use core::net::IpAddr;
use std::{io, time::Duration};

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinSet,
};
use ts_http_util::{ConnAddrs, connect_tcp, connect_tcp_to};
use ts_tls_util::ServerName;

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig, short_buffer::ShortBuffer};

/// How long a server has to answer before the next one of its region is tried as well. As long as Go gives each
/// (`dialNodeTimeout`), but here the first one may still win.
const SERVER_HEAD_START: Duration = Duration::from_millis(1500);

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (see [`dial_region_tcp`] for the order).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Currently, self-signed server certs are unsupported, so servers with that configuration
/// are filtered out of the server set.
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        ConnAddrs,
    )>,
    Error,
> {
    let Some((conn, server)) = dial_region_tcp(servers).await else {
        return Ok(None);
    };
    let addrs = ConnAddrs::of(&conn)?;
    let conn = ShortBuffer::new(conn);

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(common_name.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { .. } => {
            // These should be filtered out in `dial_region_tcp`, so we want this to panic.
            unimplemented!("self-signed derp server certs are currently unsupported");
        }
    };

    Ok(Some((tls_conn, server, addrs)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted in order: the next one when the one before fails, or has not answered
/// after 1.5 s. That one may still answer then, and the first connection is used. Both IPv4 and IPv6
/// connections are concurrently attempted for each server (if respectively enabled in the
/// [`ServerConnInfo`]). There is no time limit for all of them together: that is up to the caller.
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
/// As a temporary measure, a self-signed TLS certificate configuration also causes server
/// disablement, as this is unsupported.
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    let mut servers = servers.into_iter().filter(|server| can_dial(server));
    let mut dials = FuturesUnordered::new();
    let mut more = true;

    loop {
        // Not taken before its turn: the caller may go on with those that are left.
        if more {
            match servers.next() {
                Some(server) => dials.push(async move { (server, dial_server(server).await) }),
                None => more = false,
            }
        }

        let dialed = tokio::select! {
            dialed = dials.next() => dialed,
            () = tokio::time::sleep(SERVER_HEAD_START), if more => continue,
        };
        let (server, result) = dialed?;
        match result {
            Ok(Some(conn)) => {
                tracing::trace!(
                    remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
                    %server.hostname,
                    "derp tcp dial ok",
                );
                return Some((conn, server));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
            }
        }
    }
}

/// Whether we can connect to the server at all.
fn can_dial(server: &ServerConnInfo) -> bool {
    if server.stun_only {
        tracing::trace!(%server.hostname, "server is stun only, skip");
        return false;
    }

    // TODO(npry): self-signed certs
    if matches!(
        server.tls_validation_config,
        TlsValidationConfig::SelfSigned { .. }
    ) {
        tracing::warn!(
            %server.hostname,
            "self-signed derp server certs are currently unsupported, skipping server",
        );
        return false;
    }

    // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.
    true
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(server: &ServerConnInfo) -> Result<Option<TcpStream>, Error> {
    let mut js = JoinSet::new();

    // TODO(npry): respect ipv6 preference. The go client just adds a flat 200ms sleep to
    //  the ipv4 sample in this case.

    js.spawn(dial_by_ipusage(
        server.ipv4,
        server.hostname.clone(),
        server.https_port,
    ));
    js.spawn(dial_by_ipusage(
        server.ipv6,
        server.hostname.clone(),
        server.https_port,
    ));

    let mut last_error = None;

    while let Some(task) = js.join_next().await {
        let Some(result) = finished(task) else {
            continue;
        };
        match result {
            Ok(Some(stream)) => return Ok(Some(stream)),
            Ok(None) => {
                continue;
            }
            Err(e) => {
                last_error = Some(e);
                continue;
            }
        }
    }

    if let Some(e) = last_error {
        Err(e.into())
    } else {
        Ok(None)
    }
}

/// The result of a dialing task, or `None` if it was cancelled, as the runtime does with every task
/// when it shuts down in the middle of a dial. A panic in the task is passed on.
fn finished<T>(task: Result<T, tokio::task::JoinError>) -> Option<T> {
    match task {
        Ok(result) => Some(result),
        Err(e) if e.is_cancelled() => None,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    ip: IpUsage<impl Into<IpAddr>>,
    hostname: String,
    port: u16,
) -> io::Result<Option<TcpStream>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => {
            let ip = ip.into();

            connect_tcp_to(&[(ip, port).into()]).await.map(Some)
        }
        IpUsage::UseDns => connect_tcp(&hostname, port).await.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Instant};

    use tokio::net::{TcpListener, TcpSocket};

    use super::*;

    fn server_at(addr: SocketAddr) -> ServerConnInfo {
        let IpAddr::V4(ip) = addr.ip() else {
            panic!("not IPv4");
        };
        ServerConnInfo {
            hostname: "derp.example.com".to_owned(),
            ipv4: IpUsage::FixedAddr(ip),
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "derp.example.com".to_owned(),
            },
            https_port: addr.port(),
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        }
    }

    /// A server that answers no new connection, as a host that is gone, and what keeps it so.
    async fn dead_server() -> (SocketAddr, (TcpListener, Vec<TcpStream>)) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        // The system drops connections beyond those that wait to be accepted.
        let listener = socket.listen(1).unwrap();
        let mut waiting = Vec::new();
        let within = Duration::from_millis(200);
        while let Ok(conn) = tokio::time::timeout(within, TcpStream::connect(addr)).await {
            waiting.push(conn.unwrap());
            assert!(waiting.len() < 1000, "the listener takes them all");
        }
        (addr, (listener, waiting))
    }

    /// Small packets leave at once, instead of when the one before is acknowledged.
    #[tokio::test]
    async fn the_connection_holds_no_small_packets_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = server_at(listener.local_addr().unwrap());
        let conn = dial_server(&server).await.unwrap().unwrap();
        assert!(conn.nodelay().unwrap());
    }

    #[tokio::test]
    async fn a_dead_server_does_not_hold_up_the_next_one() {
        let (dead, _keep) = dead_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive = listener.local_addr().unwrap();
        let servers = [server_at(dead), server_at(dead), server_at(alive)];

        let start = Instant::now();
        let dial = tokio::time::timeout(Duration::from_secs(15), dial_region_tcp(&servers));
        let (conn, server) = dial.await.expect("in time").expect("a connection");
        assert_eq!(conn.peer_addr().unwrap(), alive);
        assert_eq!(server, &servers[2]);
        let elapsed = start.elapsed();
        assert!(elapsed >= 2 * SERVER_HEAD_START, "{elapsed:?}");
        assert!(elapsed < 3 * SERVER_HEAD_START, "{elapsed:?}");
    }

    /// The next one is tried at once when a server refuses, and `None` says that none is left.
    #[tokio::test]
    async fn a_server_that_refuses_takes_no_time() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refuses = listener.local_addr().unwrap();
        drop(listener);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive = listener.local_addr().unwrap();

        let start = Instant::now();
        let servers = [server_at(refuses), server_at(alive), server_at(alive)];
        let mut left = servers.iter();
        let (_, server) = dial_region_tcp(&mut left).await.expect("a connection");
        assert_eq!(server, &servers[1]);
        assert_eq!(left.len(), 1, "the caller can go on with it");
        assert!(dial_region_tcp(&servers[..1]).await.is_none());
        assert!(start.elapsed() < SERVER_HEAD_START);
    }

    /// One that is slow, as over a satellite, is still used when no other answers.
    #[tokio::test]
    async fn a_slow_server_is_not_given_up() {
        let (slow, (listener, _waiting)) = dead_server().await;
        let accepting = tokio::spawn(async move {
            tokio::time::sleep(2 * SERVER_HEAD_START).await;
            loop {
                listener.accept().await.unwrap();
            }
        });
        let servers = [server_at(slow)];
        let dial = tokio::time::timeout(Duration::from_secs(15), dial_region_tcp(&servers));
        assert!(dial.await.expect("in time").is_some());
        accepting.abort();
    }

    #[tokio::test]
    async fn a_cancelled_dial_is_no_result() {
        let mut js = JoinSet::new();
        js.spawn(std::future::pending::<()>());
        js.abort_all();
        let task = js.join_next().await.expect("the task");
        assert_eq!(finished(task), None);
    }

    #[tokio::test]
    #[should_panic(expected = "dial went wrong")]
    async fn a_panic_in_a_dial_is_passed_on() {
        let mut js = JoinSet::new();
        js.spawn(async { panic!("dial went wrong") });
        let task = js.join_next().await.expect("the task");
        finished::<()>(task);
    }
}
