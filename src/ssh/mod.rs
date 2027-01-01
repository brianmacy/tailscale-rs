//! Support for tailnet-native, in-process SSH servers.
//!
//! # Overview
//!
//! This module (`tailscale::ssh`) holds helpers for running SSH servers on the tailnet
//! using [`russh`]. They delegate their functionality to the [`Handler`] trait, which is
//! `russh`'s notion of a _connection_ handler, i.e. a single incoming TCP connection gets
//! a single instance of [`Handler`].
//!
//! ## Channels
//!
//! SSH has a nested notion of channels, which are multiplexed over a single connection.
//! The terminal session you open over a normal machine-to-machine ssh connection runs in a
//! channel, and in principle, you can have multiple channels open on the same connection.
//!
//! The `channel_server` module provides a [`ChannelServer`] type that separates out the
//! per-channel handler logic from `russh`'s monolithic [`Handler`]. Channel handler logic
//! is supported here by [`ChannelHandler`], which is passed into [`ChannelServer`] and
//! processes a [`ChannelEvent`] stream for each channel that's opened.
//!
//! ## Terminal applications
//!
//! Support for building per-channel terminal application is provided by [`RatatuiTerm`],
//! which implements [`ChannelHandler`] to drive a
//! [`ratatui::Terminal`][::ratatui::Terminal]. The user provides an implementation of
//! [`RatatuiApp`] that consumes input data and supports draws to the screen, and the
//! [`RatatuiTerm`] drives it automatically.

pub extern crate russh;

use std::{
    fmt::Debug,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use russh::server::Handler;
use tokio::io::{AsyncRead, AsyncWrite};

mod channel_server;
mod channel_write;
mod connections;
mod ratatui;

pub use channel_server::{ChannelEvent, ChannelHandler, ChannelServer};
use connections::Connections;
pub use ratatui::{RatatuiApp, RatatuiEnv, RatatuiTerm};

/// How long a client may take to say which version of SSH it speaks, the first thing that each side sends. OpenSSH's
/// clients do so at once.
const HELLO_WITHIN: Duration = Duration::from_secs(30);

/// Trait to construct a new [`Handler`] from a Tailscale [`Device`][crate::Device] and
/// the address of a connecting client.
///
/// Rephrasing of [`russh::server::Server`] that includes the Tailscale device as an
/// argument and skips the support for off-tailnet IP and Unix sockets.
pub trait TailnetServer {
    /// Construct a new handler.
    fn new_client(dev: crate::Device, addr: SocketAddr) -> Self;
}

/// Whose connections are counted together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Client {
    /// Those of the peer with this stable id.
    Peer(String),
    /// Those from an address that is no peer's.
    Addr(IpAddr),
}

/// Serves one client until it has gone.
async fn serve_client<H>(
    config: Arc<russh::server::Config>,
    conn: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    handler: H,
) where
    H: Handler + Send + 'static,
    H::Error: Debug,
{
    let start = russh::server::run_stream(config, conn, handler);
    let sess = match tokio::time::timeout(HELLO_WITHIN, start).await {
        Ok(Ok(sess)) => sess,
        Ok(Err(e)) => {
            tracing::error!(error = ?e, "establishing session");
            return;
        }
        Err(_) => {
            tracing::warn!("an ssh client said nothing, closing its connection");
            return;
        }
    };

    if let Err(e) = sess.await {
        tracing::error!(error = ?e, "running ssh session");
    }
}

impl crate::Device {
    /// Serve an ssh service on the given TCP address.
    ///
    /// This is a minimal helper that just wires up the relevant pieces. All the
    /// authentication and actual SSH server logic must be implemented by the caller in
    /// the `TailnetServer` (`H`) and configured by `config`.
    ///
    /// At most 512 connections are served at once, and 64 of one peer, whichever of its addresses or routes they come
    /// from; any more are closed at once. So is one whose client says nothing for 30 s at the start. After that, `config`
    /// says how long a client may be idle ([`inactivity_timeout`][russh::server::Config::inactivity_timeout], ten
    /// minutes by default), logged in or not.
    ///
    /// Each connection holds a clone of `self` and outlives the returned future. To shut down the
    /// device while clients may be connected, use [`Device::force_shutdown`][crate::Device::force_shutdown]
    /// since [`Device::shutdown`][crate::Device::shutdown] will leave the device until the clients
    /// disconnect.
    pub async fn serve_ssh<H>(
        &self,
        config: russh::server::Config,
        listen_addr: SocketAddr,
    ) -> Result<(), crate::Error>
    where
        H: TailnetServer + Handler + Send + 'static,
        H::Error: Debug,
    {
        let config = Arc::new(config);
        let listener = self.tcp_listen(listen_addr).await?;

        let connections = Connections::default();

        tracing::info!(%listen_addr, "ssh server listening");

        loop {
            let conn = listener.accept().await?;

            let remote = conn.remote_addr();
            let Some(place) = connections.take(self.ssh_client(remote.ip()).await) else {
                continue;
            };
            let handler = H::new_client(self.clone(), remote);
            let config = config.clone();

            tokio::task::spawn(async move {
                serve_client(config, conn, handler).await;
                drop(place);
            });
        }
    }

    /// Whose connection one from `addr` is: that of the peer with this address or a route to it, or of the address if
    /// there is none.
    async fn ssh_client(&self, addr: IpAddr) -> Client {
        let peer = match self.peer_by_tailnet_ip(addr).await {
            Ok(Some(peer)) => Ok(Some(peer)),
            Ok(None) => self
                .peers_with_route(addr)
                .await
                .map(|peers| peers.into_iter().next()),
            Err(e) => Err(e),
        };
        match peer {
            Ok(Some(peer)) => Client::Peer(peer.stable_id.0),
            Ok(None) => Client::Addr(addr),
            Err(e) => {
                tracing::warn!(error = %e, "looking up the peer of an ssh connection");
                Client::Addr(addr)
            }
        }
    }

    /// Serve an SSH TUI service on the given TCP address.
    ///
    /// Wrapper around [`serve_ssh`][crate::Device::serve_ssh] to specifically use
    /// [`ChannelServer`] around a [`RatatuiTerm`] using `App`.
    ///
    /// Each connection holds a clone of `self` and outlives the returned future. To shut down the
    /// device while clients may be connected, use [`Device::force_shutdown`][crate::Device::force_shutdown]
    /// since [`Device::shutdown`][crate::Device::shutdown] will leave the device until the clients
    /// disconnect.
    pub async fn serve_ssh_tui<App>(
        &self,
        config: russh::server::Config,
        listen_addr: SocketAddr,
    ) -> Result<(), crate::Error>
    where
        App: RatatuiApp + Default + Send + 'static,
    {
        self.serve_ssh::<ChannelServer<RatatuiTerm<App>>>(config, listen_addr)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handler that refuses everyone.
    struct NoOne;

    impl Handler for NoOne {
        type Error = russh::Error;
    }

    /// A client that connects and says nothing doesn't keep its place (brianmacy/tailscale-rs#82).
    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_let_go() {
        let (_client, conn) = tokio::io::duplex(1024);
        let start = tokio::time::Instant::now();
        serve_client(Default::default(), conn, NoOne).await;
        assert_eq!(start.elapsed().as_secs(), HELLO_WITHIN.as_secs());
    }
}
