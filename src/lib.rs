//! A work-in-progress [Tailscale](https://tailscale.com/blog/how-tailscale-works) library.
//!
//! `tailscale` allows Rust programs to connect to a tailnet and exchange traffic with peers over
//! TCP and UDP. It can communicate with other `tailscale`-based peers, `tailscaled` (the Tailscale
//! Go client), `tsnet`, and `libtailscale` via public DERP servers.
//!
//! <div class="warning">
//! `tailscale` is unstable and insecure.
//!
//! We welcome enthusiasm and interest, but please **do not** build production software using these
//! libraries or rely on it for data privacy until we have a chance to batten down some hatches and
//! complete a third-party audit.
//!
//! See the [Caveats section](#caveats) for more details.
//! </div>
//!
//! For language bindings, see the following crates:
//!
//! - C: [ts_ffi](https://docs.rs/ts_ffi)
//! - Python: [ts_python](https://docs.rs/ts_python)
//! - Elixir: [ts_elixir](https://docs.rs/ts_elixir)
//!
//! For instructions on how to run tests, lints, etc., see [CONTRIBUTING.md]. For the high-level
//! architecture and repository layout, see [ARCHITECTURE.md].
//!
//! ## Code Sample
//!
//! A simple UDP client that periodically sends messages to a tailnet peer at `100.64.0.1:5678`:
//!
//! ```no_run
//! # use std::{
//! #     time::Duration,
//! #     net::Ipv4Addr,
//! #     error::Error,
//! # };
//! #
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn Error>> {
//! // Open a new connection to the tailnet
//! let dev = tailscale::Device::new(
//!     &tailscale::Config::default_with_key_file("tsrs_keys.json").await?,
//!     Some("YOUR_AUTH_KEY_HERE".to_owned()),
//! ).await?;
//!
//! // Bind a UDP socket on our tailnet IP, port 1234
//! let sock = dev.udp_bind((dev.ipv4_addr().await?, 1234).into()).await?;
//!
//! // Send a packet containing "hello, world!" to 100.64.0.1:5678 once per second
//! loop {
//!     sock.send_to((Ipv4Addr::new(100, 64, 0, 1), 5678).into(), b"hello, world!").await?;
//!     tokio::time::sleep(Duration::from_secs(1)).await;
//! }
//! # }
//! ```
//!
//! Additional examples of using the `tailscale` crate can be found in the [`examples/`] directory.
//!
//! ## Using `tailscale`
//!
//! Under the hood, we use Tokio for our async runtime. You must also use Tokio, any kind and most
//! configurations of Tokio runtimes should work, but there must be one available when you call any
//! async API functions. The easiest way to do this is to use `#[tokio::main]`, see the
//! [Tokio docs](https://docs.rs/tokio) for more information. In the future, we would like to limit
//! our reliance on Tokio so that there are alternatives for users of other async runtimes.
//!
//! ## Caveats
//!
//! This software is still a work-in-progress! We are providing it in the open at this stage out of
//! a belief in open-source and to see where the community runs with it, but please be aware of a
//! few important considerations:
//!
//! - This implementation contains unaudited cryptography and hasn't undergone a comprehensive
//!   security analysis. Conservatively, assume there could be a critical security hole meaning
//!   anything you send or receive could be in the clear on the public Internet.
//! - There are no compatibility guarantees at the moment. This is early-days software - we may
//!   break dependent code in order to get things right.
//! - We currently rely on DERP relays for all communication. Direct connections via NAT
//!   holepunching will be a seamless upgrade in the future, but for now, this puts a cap on data
//!   throughput.
//!
//! ## Feature Flags
//!
//! - `axum`: enables the [`axum`] module, which enables you to run an [`axum` HTTP server] on top
//!   of a [`netstack::TcpListener`].
//! - `classical-fallback`: also connects to peers that don't have the hybrid post-quantum WireGuard
//!   handshake, which are those with a client older than version 1.106. Without it, they can't
//!   connect. Cargo turns a feature on for the whole program as soon as one crate asks for it.
//! - `post-quantum-only`: does nothing, because that is the default now. It will go away.
//!
//! ## Platform Support
//!
//! `tailscale` currently supports the following platforms:
//!
//! - Linux (x86_64 and ARM64)
//! - macOS (ARM64)
//!
//! ## Component crates
//!
//! The following crates are part of the tailscale-rs project and are dependencies of this one. For
//! many tasks, just this crate should be sufficient and these other crates are an implementation detail.
//! There are other crates too, see [ARCHITECTURE.md]
//! or the [GitHub repo](https://github.com/tailscale/tailscale-rs).
//!
//! - [ts_runtime](https://docs.rs/ts_runtime): for each API-level `Device`, the runtime uses an actor
//!   architecture to manage the lifecycle of the control client, data plane components, netstack, etc.
//!   A message bus passes updates and communications between these top-level actors.
//! - [ts_netcheck](https://docs.rs/ts_netcheck): checks network availability and reports latency to
//!   DERP servers in different regions.
//! - [ts_netstack_smoltcp](https://docs.rs/ts_netstack_smoltcp): a [smoltcp](https://docs.rs/smoltcp)-based
//!   network stack that processes Layer 3+ packets to/from the overlay network.
//! - [ts_control](https://docs.rs/ts_control): control plane client that handles registration,
//!   authorization/authentication, configuration, and streaming updates.
//! - [ts_dataplane](https://docs.rs/ts_dataplane): wires all the individual data plane functions together,
//!   flowing inbound and outbound packets through the components in the correct order.
//! - [ts_tunnel](https://docs.rs/ts_tunnel): a partial implementation of the WireGuard specification
//!   that protects all data plane traffic, and is interoperable with other WireGuard clients, including Tailscale clients.
//! - [ts_cli_util](https://docs.rs/ts_cli_util): helpers for writing command line tools and initializing
//!   logging, used in examples.
//! - [ts_disco_protocol](https://docs.rs/ts_disco_protocol): incomplete implementation of Tailscale's
//!   discovery protocol (disco).
//!
//! [ARCHITECTURE.md]: https://github.com/tailscale/tailscale-rs/blob/main/ARCHITECTURE.md
//! [CONTRIBUTING.md]: https://github.com/tailscale/tailscale-rs/blob/main/CONTRIBUTING.md
//! [`examples/`]: https://github.com/tailscale/tailscale-rs/blob/main/examples/README.md
//! [open an issue]: https://github.com/tailscale/tailscale-rs/issues
//! [`axum` HTTP server]: https://docs.rs/axum/latest/axum/

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[doc(inline)]
pub use config::{AppInfo, Config};
#[doc(inline)]
pub use error::{Error, InternalErrorKind};
pub use packet_tunnel::{PacketReceiver, PacketSender, PacketTunnel, PacketTunnelQueues};
#[doc(inline)]
pub use ts_control::{
    DisplayMessage, DisplayMessageAction, Node as NodeInfo, TailnetAddress, UserId, UserProfile,
};
pub use ts_control::{
    DnsConfig, DnsRecord, DnsResolver, DnsResolverAddr, SshAction, SshPolicy, SshPrincipal, SshRule,
};
#[doc(inline)]
pub use ts_control::{NodeLastSeen, NodeStatus};
#[doc(inline)]
pub use ts_control::{RoutePrefs, StableNodeId};
/// Marks the node's own sockets (Linux's `SO_MARK`) from now on, or none with 0: those that
/// carry the tunnel and reach control, DERP, STUN servers and the router's port mapping. Then a
/// host that routes its traffic into the tunnel, as one that uses an exit node, can let these
/// out past it with a rule for the mark, as Go's Tailscale does with its `0x80000`. It is the
/// process's, for every device, and is best set before the first one is made. Setting a mark
/// takes `CAP_NET_ADMIN`, or a socket can't be made. Names are looked up by the system's
/// resolver, whose sockets are not marked, unless [`set_resolver`] gives another.
///
/// # Errors
///
/// Only Linux has marks: elsewhere, a mark other than 0 is refused.
pub use ts_netns::set_mark as set_socket_mark;
/// Looks the node's own names up (control's, and DERP's and STUN's where the DERP map gives no
/// address) with a function of the embedder's, or the system's resolver again with `None`. The
/// system's resolver sends its queries without the socket mark ([`set_socket_mark`]): a host that
/// routes its traffic into the tunnel can give one here that sends them past it. It is the
/// process's, as the mark is.
pub use ts_netns::{Resolver, set_resolver};
use ts_netstack_smoltcp::{
    CreateSocket,
    netcore::{Channel, NetstackControl},
};
/// A packet that can be sealed in place; see [`PacketSender::buffer`].
pub use ts_packet::PacketMut;
/// Whether the classical WireGuard handshake was left out, as it is unless the `classical-fallback`
/// feature is on: then only peers with hybrid post-quantum handshakes can connect. An embedder that must
/// never use the classical handshake can check it at compile time: `const { assert!(tailscale::POST_QUANTUM_ONLY) }`.
pub use ts_runtime::POST_QUANTUM_ONLY;
pub use ts_runtime::netstack_restarts_after_panic;
/// A control server and whole nodes, for tests of programs built on this crate (feature `test-util`).
/// Never for a program.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use ts_runtime::testing;
#[doc(inline)]
pub use ts_runtime::{FilteredPeer, KeptMapState, TailnetLockState, TrustedKey};
#[doc(inline)]
pub use ts_runtime::{NetworkReport, RegionId, RegionLatency};
#[doc(inline)]
pub use ts_runtime::{PeerHealth, PeerPath, PendingHandshake};
use ts_runtime::{Spawn, control_runner::AuthResponse};

#[cfg(feature = "axum")]
pub mod axum;
pub mod config;
mod error;
mod packet_tunnel;
#[cfg(feature = "ssh")]
pub mod ssh;

/// How a program connects to a tailnet and communicates with peers.
///
/// The `Device` connects to the control plane, registers itself with the tailnet, and communicates
/// with tailnet peers. Its tailnet identity is determined by the key state provided at
/// construction-time.
///
/// Cloning a `Device` creates another handle to one logical device rather than creating a new
/// runtime.
///
/// If all clones of a `Device` (including the original instance) are dropped then the underlying
/// tailscale runtime is shutdown. That means any sockets, streams, or listeners will stop working.
/// You must hold at least one `Device` instance for the lifetime of any sockets, etc. that you
/// want to keep alive.
///
/// [`Device::shutdown`] and [`Device::force_shutdown`] operate in the same way, the only difference
/// being whether other `Device`s will keep the runtime alive. That shutdown process is different to
/// the shutdown process on drop: the explicit shutdown methods first attempt a graceful shut down, then
/// if a timeout is specified, after the timeout expires, the runtime is shut down abruptly (no
/// timeout means trying graceful shutdown forever). Implicit shutdown on drop never tries to abruptly
/// shut down the runtime and does not wait for shutdown to succeed. Furthermore, there are some
/// subtle differences in the semantics of message handling. Both shutdown mechanisms allow the actor
/// to finish processing the current message and any messages received by the actor before shutdown.
/// However, the explicit shutdown allows for messages to continue to be sent to the actor (without
/// being processed) until shutdown is complete (i.e., all messages before shutdown are processed).
/// Abrupt shutdown will stop processing messages at the next `await` point, i.e., not even the
/// current message may be fully processed.
///
/// All forms of shutdown are memory-safe and should not cause internal errors. However, abrupt
/// shutdown could leave data in unexpected states. Explicit, graceful shutdown is most likely to
/// leave the system in good condition.
#[derive(Clone)]
pub struct Device {
    /// Marks the runtime as stopping when the last clone goes, before its last reference: it is dropped first.
    _stop_mark: Arc<ts_runtime::StopMark>,
    runtime: ts_runtime::ActorRef<ts_runtime::Runtime>,
    shutting_down: Arc<AtomicBool>,
}

/// Whether this node is authorized to join the tailnet.
pub enum AuthState {
    /// The node has successfully registered with the control server.
    Authorized,

    /// The node has contacted the control server but was not authorized to register. The user
    /// should visit the contained URL in a browser to interactively authorize the machine.
    ///
    /// Authorization failure occurs when the control server doesn't recognize the node's keys
    /// and no valid auth token was provided. This can happen in a previously-working configuration
    /// if the node's authorization has expired, or if it was registered as ephemeral and has been
    /// offline long enough to be deleted.
    NotAuthorized(url::Url),

    /// The user signed in, and the node now waits for an admin of the tailnet to approve it (Go's
    /// `NeedsMachineAuth`). The device keeps asking control and registers once approved.
    NeedsApproval,
}

impl TryFrom<AuthResponse> for AuthState {
    type Error = Error;

    fn try_from(value: AuthResponse) -> Result<Self, Error> {
        match value {
            AuthResponse::InteractiveAuthRequired(url) => Ok(AuthState::NotAuthorized(url)),
            AuthResponse::Authorized => Ok(AuthState::Authorized),
            AuthResponse::KeyRejected => Err(Error::AuthKeyRejected),
            AuthResponse::Rejected(message) => Err(Error::RegistrationRejected(message)),
            AuthResponse::NodeKeyExpired => Err(Error::NodeKeyExpired),
            AuthResponse::ApprovalRequired => Ok(AuthState::NeedsApproval),
        }
    }
}

impl Device {
    /// Create a device from the given [`Config`] and auth key.
    ///
    /// Internally, this will spawn multiple asynchronous actors onto a Tokio runtime.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use tailscale::*;
    /// let dev = Device::new(
    ///     &Config::default_with_key_file("tsrs_keys.json").await?,
    ///     Some("MY_AUTH_KEY".to_string()),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn new(config: &Config, auth_key: Option<String>) -> Result<Self, Error> {
        tracing::warn!(
            "tailscale-rs is early software in active development, expect more bugs and missing features than usual."
        );

        let keys = (&config.key_state).into();
        let rt = ts_runtime::Runtime::spawn(ts_runtime::Config {
            control_config: config.into(),
            auth_key,
            keys,
            udp_buffer_size: config.udp_buffer_size,
            udp_message_count: config.udp_message_count,
            tcp: config.tcp.clone(),
            udp_port: config.udp_port,
            port_mapping: config.port_mapping,
            allowed_users: config.allowed_users.clone(),
        });

        rt.wait_for_startup_result()
            .await
            .map_err(ts_runtime::Error::from)?;

        let stop_mark = rt
            .ask(ts_runtime::GetStopMark)
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(Self {
            _stop_mark: Arc::new(stop_mark),
            runtime: rt,
            shutting_down: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Report whether this node has been authorized to join the tailnet.
    ///
    /// If the node is not authorized, the returned [`AuthState::NotAuthorized`] contains a URL the
    /// user can visit in the browser to interactively authorize the node.
    ///
    /// The future waits until the control server has been successfully contacted before returning,
    /// i.e. it will remain pending in a network-down scenario.
    pub async fn is_authorized(&self) -> Result<AuthState, Error> {
        self.runtime()?
            .ask(ts_runtime::control_runner::AuthUrl)
            .await
            .map_err(ts_runtime::Error::from)?
            .try_into()
    }

    /// Get this [`Device`]'s IPv4 tailnet address.
    pub async fn ipv4_addr(&self) -> Result<Ipv4Addr, Error> {
        self.runtime()?
            .ask(ts_runtime::Ipv4)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Get this [`Device`]'s IPv6 tailnet address.
    pub async fn ipv6_addr(&self) -> Result<Ipv6Addr, Error> {
        self.runtime()?
            .ask(ts_runtime::Ipv6)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// Bind a UDP socket to the specified [`SocketAddr`].
    pub async fn udp_bind(&self, socket_addr: SocketAddr) -> Result<netstack::UdpSocket, Error> {
        self.channel()
            .await?
            .udp_bind(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Bind a TCP listener to the specified [`SocketAddr`].
    pub async fn tcp_listen(
        &self,
        socket_addr: SocketAddr,
    ) -> Result<netstack::TcpListener, Error> {
        self.channel()
            .await?
            .tcp_listen(socket_addr)
            .await
            .map_err(Into::into)
    }

    /// Connect to a TCP socket at the remote address.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<netstack::TcpStream, Error> {
        let ip: IpAddr = match remote.is_ipv4() {
            true => self.ipv4_addr().await?.into(),
            false => self.ipv6_addr().await?.into(),
        };

        // TODO(npry): collision checking
        let ephemeral_port = rand::random_range(49152..=u16::MAX);

        self.channel()
            .await?
            .tcp_connect((ip, ephemeral_port).into(), remote)
            .await
            .map_err(Into::into)
    }

    /// Choose which of the peers' routes this device uses: an exit node's default routes, and
    /// other peers' subnet routes. Peers' own addresses are always used. Until this is called,
    /// [`RoutePrefs::default`] applies: no exit node, subnet routes used.
    pub async fn set_route_prefs(&self, prefs: RoutePrefs) -> Result<(), Error> {
        self.runtime()?
            .ask(ts_runtime::SetRoutePrefs(prefs))
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(())
    }

    /// Offer these routes to the tailnet in place of those in [`Config::advertise_routes`] or
    /// given here before, and tell control. An empty list withdraws them all, so that clients
    /// stop choosing this node as an exit node while it cannot forward.
    pub async fn set_advertised_routes(&self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        self.runtime()?
            .ask(ts_runtime::SetAdvertisedRoutes(routes))
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(())
    }

    /// Replace what the application says of itself, first given in [`Config::app_info`], and tell control if that is
    /// news: for example when the user turns automatic updates on or off.
    ///
    /// The tailnet's device posture rules on these fields go by what is said here; nothing checks it.
    pub async fn set_app_info(&self, info: AppInfo) -> Result<(), Error> {
        self.runtime()?
            .ask(ts_runtime::SetAppInfo(info))
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(())
    }

    /// Advertise this device's PeerAPI, the HTTP server through which peers send it files
    /// (Taildrop), on `port` of its tailnet addresses, or advertise none. Peers see it as
    /// [`NodeInfo::peerapi_port`]. The caller runs the server; none is advertised until this is
    /// called. A peer can connect to it if the tailnet's rules let it reach `port` here, or the
    /// internet on port 53 (see [`Device::allows_tcp`]); Go lets every peer connect.
    pub async fn set_peerapi_port(&self, port: Option<u16>) -> Result<(), Error> {
        self.runtime()?
            .ask(ts_runtime::PeerApiPort(port))
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(())
    }

    /// Whether the tailnet's rules let `src` open a TCP connection to `port` at `dst`, as Go's
    /// `Filter.CheckTCP`. A peer API ([`Device::set_peerapi_port`]) asks it who may use what: Go's
    /// exit nodes answer DNS queries of peers that may reach `0.0.0.0` (`2000::` for IPv6) on
    /// port 53, that is, the internet.
    pub async fn allows_tcp(&self, src: IpAddr, dst: IpAddr, port: u16) -> Result<bool, Error> {
        self.runtime()?
            .ask(ts_runtime::AllowsTcp { src, dst, port })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Whether this node, as an exit node's DNS proxy, may answer queries for `name`: false for
    /// the names in the netmap's `DNSConfig.ExitNodeFilteredSet` (Go's
    /// `allowExitNodeDNSProxyToServeName`), and for every name until control has sent a
    /// netmap. A peer API answers a refused name with `REFUSED`, as Go does.
    pub async fn exit_node_dns_allows(&self, name: &str) -> Result<bool, Error> {
        self.runtime()?
            .ask(ts_runtime::ExitNodeDnsAllows {
                name: name.to_owned(),
            })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Carry this device's tailnet traffic as raw IP packets, for a TUN device or a platform's
    /// packet tunnel, instead of through the netstack.
    ///
    /// From then on, packets for this device's own tailnet addresses arrive at the returned
    /// [`PacketReceiver`], and sockets of the netstack ([`Device::udp_bind`] and others) no longer
    /// receive anything. Calling it again replaces the earlier tunnel.
    pub async fn packet_tunnel(&self) -> Result<PacketTunnel, Error> {
        let channels = self
            .runtime()?
            .ask(ts_runtime::NewPacketTunnel)
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(PacketTunnel::new(channels))
    }

    /// As [`Self::packet_tunnel`], with `queues` receivers, one for each reader, such as each queue of a
    /// TUN device with several. Each packet comes to one of them by its flow, so that a flow keeps its
    /// order; see [`PacketTunnelQueues::receivers`].
    pub async fn packet_tunnel_queues(
        &self,
        queues: core::num::NonZeroUsize,
    ) -> Result<PacketTunnelQueues, Error> {
        let channels = self
            .runtime()?
            .ask(ts_runtime::NewPacketTunnelQueues(queues))
            .await
            .map_err(ts_runtime::Error::from)?;

        Ok(PacketTunnelQueues::new(channels))
    }

    /// The tailnet's DNS configuration: MagicDNS, split DNS and resolvers. `None` until control
    /// has sent one.
    pub async fn dns_config(&self) -> Result<Option<DnsConfig>, Error> {
        self.runtime()?
            .ask(ts_runtime::DnsConfig)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The tailnet's rules for incoming SSH connections (the `ssh` section of its policy). `None` until control
    /// has sent them, which it does for a node that announces SSH host keys
    /// ([`Config::ssh_host_keys`](config::Config::ssh_host_keys)). An SSH server has to apply them itself.
    pub async fn ssh_policy(&self) -> Result<Option<SshPolicy>, Error> {
        self.runtime()?
            .ask(ts_runtime::control_runner::SshPolicy)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Whether the tailnet uses Tailnet Lock. `None` until control has sent a first map.
    ///
    /// This node checks the signatures that Tailnet Lock requires of peers, and leaves out peers without a good one:
    /// see [`Device::tailnet_lock_status`].
    pub async fn tailnet_lock(&self) -> Result<Option<bool>, Error> {
        self.runtime()?
            .ask(ts_runtime::control_runner::TailnetLock)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// What Tailnet Lock is doing on this node: whether it checks peers, the keys it trusts, the head of its chain,
    /// the peers it leaves out and why, and whether this node's own key is unsigned, so that other nodes leave it
    /// out.
    ///
    /// The chain is kept in [`Config::tailnet_lock_dir`], so that a restart does not trust control afresh. If that
    /// chain can't be used, [`TailnetLockState::problem`] says why, and every peer that needs a signature is left out.
    pub async fn tailnet_lock_status(&self) -> Result<TailnetLockState, Error> {
        self.runtime()?
            .ask(ts_runtime::control_runner::TailnetLockStatus)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The kept network map this device runs on, while it does: see [`Config::kept_netmap_file`]. It starts from
    /// that map while control doesn't answer, until control's first map replaces it, and for no more than a day
    /// after control was last heard. `None` while it runs on control's map, or on none.
    pub async fn kept_network_map(&self) -> Result<Option<KeptMapState>, Error> {
        self.runtime()?
            .ask(ts_runtime::KeptNetworkMap)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Ask control for the next action of an SSH connection, at an [`SshAction::hold_and_delegate`] with its
    /// variables filled in. Control answers once the user has signed in again, which may take minutes. Go
    /// asks again when this fails.
    pub async fn ssh_action(&self, url: &url::Url) -> Result<SshAction, Error> {
        let connection = self
            .runtime()?
            .ask(ts_runtime::control_runner::ControlConnection)
            .await
            .map_err(ts_runtime::Error::from)?;
        let Some((conn, control_url)) = connection else {
            return Err(Error::SshAction(
                "there is no connection to the control server".to_owned(),
            ));
        };
        ts_control::ssh_action(url, &control_url, &conn)
            .await
            .map_err(|error| Error::SshAction(error.to_string()))
    }

    /// Ask control to add a DNS record for this node, as `tailscale cert` does to get a TLS
    /// certificate: for an ACME DNS-01 challenge, `name` is `_acme-challenge.` and one of
    /// [`DnsConfig::cert_domains`], `ty` is `TXT` and `value` is the challenge's key authorization
    /// digest. Control answers once the record is published, which can take a while.
    ///
    /// The tailnet has to have HTTPS certificates turned on, or there are no cert domains and control
    /// refuses.
    pub async fn set_dns(&self, name: &str, ty: &str, value: &str) -> Result<(), Error> {
        let node_key = self.self_node().await?.node_key;
        let connection = self
            .runtime()?
            .ask(ts_runtime::control_runner::ControlConnection)
            .await
            .map_err(ts_runtime::Error::from)?;
        let Some((conn, control_url)) = connection else {
            return Err(Error::SetDns(
                "there is no connection to the control server".to_owned(),
            ));
        };
        ts_control::set_dns(node_key, name, ty, value, &control_url, &conn)
            .await
            .map_err(|error| Error::SetDns(error.to_string()))
    }

    /// Get our node info.
    pub async fn self_node(&self) -> Result<NodeInfo, Error> {
        self.runtime()?
            .ask(ts_runtime::SelfNode)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::Internal(InternalErrorKind::Actor))
    }

    /// All peers in the tailnet that this device can see, sorted by name, with their status
    /// (online, last seen), addresses and routes.
    ///
    /// Waits until the control server has sent the first list of peers.
    pub async fn peers(&self) -> Result<Vec<NodeInfo>, Error> {
        Ok(self
            .runtime()?
            .ask(ts_runtime::AllPeers)
            .await
            .map_err(ts_runtime::Error::from)?)
    }

    /// A count that goes up each time the peers change: one is added, removed or changed (its
    /// status, addresses, routes or expiry). Wait for it to change, then read [`Device::peers`]
    /// again, instead of polling. It starts at 0, before the first list of peers.
    pub async fn peer_changes(&self) -> Result<tokio::sync::watch::Receiver<u64>, Error> {
        Ok(self
            .runtime
            .ask(ts_runtime::peer_tracker::PeerChanges)
            .await
            .map_err(ts_runtime::Error::from)?)
    }

    /// What control says is wrong with this device, to show the user: such as that it sent the device without
    /// addresses because its OS changed since its last connection, and what to do about it. By an ID for each kind
    /// of problem; empty while there are none. Wait for it to change instead of polling.
    ///
    /// A device without addresses stays connected to control and carries no traffic until control sends them;
    /// [`Device::ipv4_addr`] and [`Device::ipv6_addr`] wait until then.
    pub async fn control_messages(
        &self,
    ) -> Result<
        tokio::sync::watch::Receiver<Arc<std::collections::BTreeMap<String, DisplayMessage>>>,
        Error,
    > {
        Ok(self
            .runtime()?
            .ask(ts_runtime::ControlMessages)
            .await
            .map_err(ts_runtime::Error::from)?)
    }

    /// Look up a peer by name.
    pub async fn peer_by_name(&self, name: &str) -> Result<Option<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByName {
                name: name.to_string(),
            })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up a peer by ip.
    pub async fn peer_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByTailnetIp { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The profile of a user, by id, such as [`NodeInfo::user_id`] of this node or a peer.
    /// `None` if control has not told us about the user.
    pub async fn user(&self, id: UserId) -> Result<Option<UserProfile>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::UserById { id })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// How each peer with recent traffic is reached now: directly at an address, or through a DERP
    /// region. Idle peers are left out.
    pub async fn peer_paths(&self) -> Result<Vec<(keys::NodePublicKey, PeerPath)>, Error> {
        self.runtime()?
            .ask(ts_runtime::PeerPaths)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// How the tunnel to each peer is doing: when the peer was last heard from, whether it leaves data or a handshake
    /// unanswered, and how it is reached. For peers with a session or a handshake under way, and those whose last
    /// handshake was given up; nothing is said about the others.
    pub async fn peer_health(&self) -> Result<Vec<(keys::NodePublicKey, PeerHealth)>, Error> {
        self.runtime()?
            .ask(ts_runtime::GetPeerHealth)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// A number that goes up when a peer's [`PeerHealth`] changes in a way that matters, for one or more peers at once.
    /// Wait for it to change, then read [`Device::peer_health`] again, instead of polling.
    ///
    /// It changes when a handshake starts, is repeated (about every 5 s), completes or is given up; when nothing has come
    /// back for 15 s, and when something does again after that; when the path changes; and when the peer goes. It doesn't
    /// when only [`last_received`](PeerHealth::last_received) or [`last_sent`](PeerHealth::last_sent) moves on, nor when
    /// [`unanswered_since`](PeerHealth::unanswered_since) comes and goes with ordinary traffic, nor when the session of an
    /// idle peer ends.
    pub async fn peer_health_changes(&self) -> Result<tokio::sync::watch::Receiver<u64>, Error> {
        Ok(self
            .runtime()?
            .ask(ts_runtime::PeerHealthChanges)
            .await
            .map_err(ts_runtime::Error::from)?)
    }

    /// What this node last found out about the network it is in, as `tailscale netcheck` shows: whether
    /// UDP works, our outside addresses, port mappings and the latency to the DERP regions. The node
    /// measures this by itself all the time, so this only reads the result.
    pub async fn network_report(&self) -> Result<NetworkReport, Error> {
        self.runtime()?
            .ask(ts_runtime::GetNetworkReport)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up the user that the peer with the given ip acts as.
    ///
    /// Returns `None` if there is no such peer, if its key has expired, if it is tagged (it then
    /// acts as its tags, not as a user), or if its user is unknown. Use this to decide who
    /// is on the other end of a connection.
    pub async fn user_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<UserProfile>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::UserByTailnetIp { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Sign out: ask control to expire this node's key now, as `tailscale logout` does. Peers stop
    /// accepting the key. To join again, the node needs a new node key
    /// ([`PersistState::renew_node_key`](keys::PersistState::renew_node_key)) and a sign-in; this
    /// device stays as it is, so it is usually shut down next.
    ///
    /// A sign-in that is under way, also one that has not reached control yet, ends whatever control
    /// answers: finishing it in the browser later has no effect on this device. Control is asked to
    /// expire the key in every case, so that a sign-in URL it handed out for the key is no good;
    /// renew the node key all the same. While control can't be reached, this fails, and asking
    /// again tries again.
    pub async fn logout(&self) -> Result<(), Error> {
        let logged_out = self
            .runtime()?
            .ask(ts_runtime::control_runner::Logout)
            .await
            .map_err(ts_runtime::Error::from)?;
        match logged_out {
            ts_runtime::control_runner::LoggedOut::Yes => Ok(()),
            ts_runtime::control_runner::LoggedOut::Failed(message) => Err(Error::Logout(message)),
        }
    }

    /// Look up the peer(s) with the most-specific route matches for `ip`.
    pub async fn peers_with_route(&self, ip: IpAddr) -> Result<Vec<NodeInfo>, Error> {
        self.runtime()?
            .ask(ts_runtime::peer_tracker::PeerByAcceptedRoute { ip })
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The packets that this device dropped since it was created, by why.
    pub async fn dropped_packets(&self) -> Result<DroppedPackets, Error> {
        let (dropped,) = self
            .runtime()?
            .ask(ts_runtime::DroppedPackets)
            .await
            .map_err(ts_runtime::Error::from)?;
        let channel = self.channel().await?;
        let tcp_memory = channel.tcp_memory().await?;
        let udp_sockets = channel.dropped_datagrams().await?;

        Ok(DroppedPackets {
            to_underlay: dropped.to_underlay,
            to_overlay: dropped.to_overlay,
            from_underlay: dropped.from_underlay,
            disco: dropped.disco,
            stun: dropped.stun,
            without_session: dropped.without_session,
            in_socket: dropped.in_socket,
            tcp_memory: tcp_memory.dropped as u64,
            udp_sockets,
        })
    }

    /// Attempt to gracefully shut down this device's runtime.
    ///
    /// If this device is unique, the device will be shut down. If there are other references
    /// to this device, then the ref count is decremented but the device is not shut down, and the
    /// method returns [`ShutdownStatus::InUse`].
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out (and this function will never return
    /// [`ShutdownStatus::TimedOut`]).
    pub async fn shutdown(self, timeout: Option<Duration>) -> ShutdownStatus {
        if Arc::into_inner(self.shutting_down).is_some() {
            stop_runtime(&self.runtime, timeout).await
        } else {
            ShutdownStatus::InUse
        }
    }

    /// Attempt to gracefully shut down this device's runtime, even if there are other live references
    /// to this device.
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out (and this function will never return
    /// [`ShutdownStatus::TimedOut`]).
    ///
    /// Will never return [`ShutdownStatus::InUse`].
    pub async fn force_shutdown(&self, timeout: Option<Duration>) -> ShutdownStatus {
        self.shutting_down.store(true, Ordering::Relaxed);
        stop_runtime(&self.runtime, timeout).await
    }

    /// Get the runtime, or [`Error::DeviceShutdown`] if this device has been shut down.
    fn runtime(&self) -> Result<&ts_runtime::ActorRef<ts_runtime::Runtime>, Error> {
        self.check_shutdown()?;
        Ok(&self.runtime)
    }

    /// Get the netstack channel, or [`Error::DeviceShutdown`] if this device has been shut down. If the netstack has
    /// failed, this waits for the one that replaces it, and fails if none does.
    async fn channel(&self) -> Result<Channel, Error> {
        loop {
            let (channel,) = self
                .runtime()?
                .ask(ts_runtime::GetChannel)
                .await
                .map_err(ts_runtime::Error::from)?;
            if !channel.is_closed() {
                return Ok(channel);
            }
            // Either comes within milliseconds.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Prefer using [`Device::runtime`] and [`Device::channel`] to calling this directly.
    ///
    /// This is only to give the caller a better error; the device may still be shut down after the
    /// check.
    fn check_shutdown(&self) -> Result<(), Error> {
        if self.shutting_down.load(Ordering::Relaxed) {
            Err(Error::DeviceShutdown)
        } else {
            Ok(())
        }
    }
}

/// Shutdown a runtime.
async fn stop_runtime(
    runtime: &ts_runtime::ActorRef<ts_runtime::Runtime>,
    timeout: Option<Duration>,
) -> ShutdownStatus {
    match timeout {
        Some(timeout) => {
            if tokio::time::timeout(timeout, ts_runtime::Runtime::stop(runtime))
                .await
                .is_err()
            {
                runtime.kill();

                return ShutdownStatus::TimedOut;
            }

            ShutdownStatus::Success
        }
        None => {
            ts_runtime::Runtime::stop(runtime).await;

            ShutdownStatus::Success
        }
    }
}

/// The packets that a device dropped since it was created, as [`Device::dropped_packets`] tells them. Versions to
/// come may count more.
///
/// Packets that the packet filter or WireGuard refuses are not losses, and those that no peer has a route for are not
/// counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedPackets {
    /// Packets for peers, encrypted, that waited too long to be sent, over UDP or DERP. Without what the system drops
    /// after it took them, and what is lost on the way.
    pub to_underlay: u64,
    /// Packets from peers, decrypted, that the netstack or the [`PacketTunnel`] didn't take in time. Without what the
    /// netstack drops itself: that is [`Self::tcp_memory`] and [`Self::udp_sockets`].
    pub to_overlay: u64,
    /// Packets from peers, still encrypted, that arrived faster than they could be decrypted. Without what the system
    /// drops because its socket buffer is full, before the device sees it: that is [`Self::in_socket`].
    pub from_underlay: u64,
    /// Messages of peers for finding a direct path, which arrived faster than they could be answered. They are
    /// repeated.
    pub disco: u64,
    /// Answers of STUN servers, with which the device learns its public address. They are asked again.
    pub stun: u64,
    /// Packets for peers that had no WireGuard session yet, or no way to the peer: beyond the few that wait for its
    /// handshake or a way, and those when the handshake failed or no way came in time.
    pub without_session: u64,
    /// Datagrams from peers that the system dropped in a direct UDP socket's buffer before the device read them, as
    /// when it was behind. Only Linux tells: elsewhere this stays 0. Datagrams that the system had joined into one
    /// count as one.
    pub in_socket: u64,
    /// TCP segments of peers for the netstack, for which its connections' buffers had no memory left, see
    /// [`netstack::TcpOptions::buffer_memory`]. The peers send them again.
    pub tcp_memory: u64,
    /// Datagrams of peers that arrived while the buffer of their UDP or raw socket was full, see
    /// [`Config::udp_buffer_size`].
    pub udp_sockets: u64,
}

/// The effect of trying to shut down.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ShutdownStatus {
    /// The device was shut down successfully.
    Success,
    /// Shutdown timed out and was forced.
    TimedOut,
    /// The ref count of the device was decremented, but since there are other references, it was not shut down.
    InUse,
}

/// Command-channel-driven userspace network stack.
///
/// This is an opinionated wrapper around [smoltcp](https://docs.rs/smoltcp) that provides an
/// easier-to-integrate, more-portable API.
pub mod netstack {
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::Error;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::InternalErrorKind;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::TcpOptions;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netsock::{TcpListener, TcpStream, UdpSocket};
}

/// Tailscale cryptographic key types.
pub mod keys {
    #[doc(inline)]
    pub use ts_keys::{
        DiscoKeyPair, DiscoPrivateKey, DiscoPublicKey, Export, MachineKeyPair, MachinePrivateKey,
        MachinePublicKey, NetworkLockKeyPair, NetworkLockPrivateKey, NetworkLockPublicKey,
        NodeKeyPair, NodePrivateKey, NodePublicKey, NodeState, PersistState,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_failures_say_what_control_said() {
        let rejected = AuthResponse::Rejected("invalid key: expired".into());
        assert!(matches!(
            AuthState::try_from(rejected),
            Err(Error::RegistrationRejected(message)) if message == "invalid key: expired"
        ));
        assert!(matches!(
            AuthState::try_from(AuthResponse::NodeKeyExpired),
            Err(Error::NodeKeyExpired)
        ));
        assert!(matches!(
            AuthState::try_from(AuthResponse::KeyRejected),
            Err(Error::AuthKeyRejected)
        ));
    }

    #[test]
    fn waiting_for_approval_is_a_state_not_an_error() {
        assert!(matches!(
            AuthState::try_from(AuthResponse::ApprovalRequired),
            Ok(AuthState::NeedsApproval)
        ));
    }
}
