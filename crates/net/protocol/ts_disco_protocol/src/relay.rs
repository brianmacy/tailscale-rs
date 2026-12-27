//! The messages of peer relays: a node of the tailnet that forwards UDP between two peers that have no direct
//! path. Laid out as Tailscale's Go client lays them out (`disco/disco.go`).
//!
//! A client asks a relay server for an endpoint over DERP ([`AllocateUdpRelayEndpointRequest`], answered by
//! [`AllocateUdpRelayEndpointResponse`]), offers it to the peer over DERP ([`CallMeMaybeVia`]), and both bind to it
//! at the server in three steps ([`BindUdpRelayEndpoint`], [`BindUdpRelayEndpointChallenge`],
//! [`BindUdpRelayEndpointAnswer`]), each in a Geneve header that carries the endpoint's VNI.

use core::fmt::{Debug, Formatter};
#[cfg(feature = "alloc")]
use core::time::Duration;

use ts_keys::DiscoPublicKey;
use zerocopy::{NetworkEndian, U32, U64};

use crate::{Endpoint, Message, MessageType};

/// The length of the challenge in the bind handshake.
pub const CHALLENGE_LEN: usize = 32;

macro_rules! bind_message {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// All three messages of the handshake have the same fields, and the same VNI, generation and remote key
        /// throughout one handshake.
        #[derive(
            zerocopy::Immutable,
            zerocopy::FromBytes,
            zerocopy::IntoBytes,
            zerocopy::Unaligned,
            zerocopy::KnownLayout,
        )]
        #[repr(C, packed)]
        pub struct $name {
            /// The Geneve header's Virtual Network Identifier, sealed here so that a changed header shows.
            pub vni: U32<NetworkEndian>,
            /// The handshake's generation: the client sets a new one, not zero, for each handshake.
            pub generation: U32<NetworkEndian>,
            /// The disco key of the peer at the other end of the endpoint.
            pub remote_key: DiscoPublicKey,
            /// Set by the server in its challenge, and given back in the answer; padding in the first message.
            pub challenge: [u8; CHALLENGE_LEN],
            /// What a later version may add, which is left alone.
            pub rest: [u8],
        }

        impl Message for $name {
            const TYPE: MessageType = MessageType::$name;
        }

        impl $name {
            /// The size of the message, as it is sent.
            pub const SIZE: usize = 4 + 4 + size_of::<DiscoPublicKey>() + CHALLENGE_LEN;
        }

        impl Debug for &$name {
            fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("vni", &self.vni.get())
                    .field("generation", &self.generation.get())
                    .field("remote_key", &self.remote_key)
                    .finish_non_exhaustive()
            }
        }

        impl PartialEq for &$name {
            fn eq(&self, other: &Self) -> bool {
                self.vni == other.vni
                    && self.generation == other.generation
                    && self.remote_key == other.remote_key
                    && self.challenge == other.challenge
            }
        }
    };
}

bind_message!(
    /// The first message of the handshake, from a client to the relay server.
    BindUdpRelayEndpoint
);
bind_message!(
    /// The server's answer to [`BindUdpRelayEndpoint`], with a challenge.
    BindUdpRelayEndpointChallenge
);
bind_message!(
    /// The client's answer to [`BindUdpRelayEndpointChallenge`], which gives the challenge back.
    BindUdpRelayEndpointAnswer
);

/// Asks a relay server, over DERP only, for an endpoint between two peers.
#[derive(
    zerocopy::Immutable,
    zerocopy::FromBytes,
    zerocopy::IntoBytes,
    zerocopy::Unaligned,
    zerocopy::KnownLayout,
)]
#[repr(C, packed)]
pub struct AllocateUdpRelayEndpointRequest {
    /// The disco keys of the two peers that may bind to the endpoint.
    pub client_disco: [DiscoPublicKey; 2],
    /// Given back in the answer, to match it to the request.
    pub generation: U32<NetworkEndian>,
    /// What a later version may add, which is left alone.
    pub rest: [u8],
}

impl Message for AllocateUdpRelayEndpointRequest {
    const TYPE: MessageType = MessageType::AllocateUdpRelayEndpointRequest;
}

impl AllocateUdpRelayEndpointRequest {
    /// The size of the message, as it is sent.
    pub const SIZE: usize = 2 * size_of::<DiscoPublicKey>() + 4;
}

impl Debug for &AllocateUdpRelayEndpointRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AllocateUdpRelayEndpointRequest")
            .field("client_disco", &self.client_disco)
            .field("generation", &self.generation.get())
            .finish_non_exhaustive()
    }
}

impl PartialEq for &AllocateUdpRelayEndpointRequest {
    fn eq(&self, other: &Self) -> bool {
        self.client_disco == other.client_disco && self.generation == other.generation
    }
}

/// An endpoint on a relay server, as [`CallMeMaybeVia`] and [`AllocateUdpRelayEndpointResponse`] carry it.
#[derive(Clone, PartialEq, Eq)]
#[cfg(feature = "alloc")]
pub struct RelayEndpoint {
    /// The relay server's disco key.
    pub server_disco: DiscoPublicKey,
    /// The disco keys of the two peers that may bind to it.
    pub client_disco: [DiscoPublicKey; 2],
    /// Orders the endpoints of one server: a later one has a larger number.
    pub lamport_id: u64,
    /// The Geneve header's Virtual Network Identifier for it.
    pub vni: u32,
    /// How long the server waits for both peers to bind.
    pub bind_lifetime: Duration,
    /// How long it is kept once both are bound and nothing passes.
    pub steady_state_lifetime: Duration,
    /// Where the server can be reached, at least one.
    pub addresses: alloc::vec::Vec<core::net::SocketAddr>,
}

#[cfg(feature = "alloc")]
impl Debug for RelayEndpoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RelayEndpoint")
            .field("server_disco", &self.server_disco)
            .field("lamport_id", &self.lamport_id)
            .field("vni", &self.vni)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

macro_rules! endpoint_message {
    ($(#[$doc:meta])* $name:ident { $($(#[$fdoc:meta])* $field:ident: $fty:ty,)* }) => {
        $(#[$doc])*
        #[derive(
            zerocopy::Immutable,
            zerocopy::FromBytes,
            zerocopy::IntoBytes,
            zerocopy::Unaligned,
            zerocopy::KnownLayout,
        )]
        #[repr(C, packed)]
        pub struct $name {
            $($(#[$fdoc])* pub $field: $fty,)*
            /// See [`RelayEndpoint::server_disco`].
            pub server_disco: DiscoPublicKey,
            /// See [`RelayEndpoint::client_disco`].
            pub client_disco: [DiscoPublicKey; 2],
            /// See [`RelayEndpoint::lamport_id`].
            pub lamport_id: U64<NetworkEndian>,
            /// See [`RelayEndpoint::vni`].
            pub vni: U32<NetworkEndian>,
            /// See [`RelayEndpoint::bind_lifetime`], in nanoseconds.
            pub bind_lifetime: U64<NetworkEndian>,
            /// See [`RelayEndpoint::steady_state_lifetime`], in nanoseconds.
            pub steady_state_lifetime: U64<NetworkEndian>,
            /// See [`RelayEndpoint::addresses`].
            pub addresses: [Endpoint],
        }

        impl Message for $name {
            const TYPE: MessageType = MessageType::$name;
        }

        impl $name {
            /// The size of the message with `n` addresses.
            pub const fn size_for_addresses(n: usize) -> usize {
                0 $(+ size_of::<$fty>())* + 3 * size_of::<DiscoPublicKey>() + 8 + 4 + 8 + 8
                    + n * size_of::<Endpoint>()
            }

            /// The endpoint, if it has an address, as Go requires.
            #[cfg(feature = "alloc")]
            pub fn endpoint(&self) -> Option<RelayEndpoint> {
                if self.addresses.is_empty() {
                    return None;
                }
                Some(RelayEndpoint {
                    server_disco: self.server_disco,
                    client_disco: self.client_disco,
                    lamport_id: self.lamport_id.get(),
                    vni: self.vni.get(),
                    bind_lifetime: Duration::from_nanos(self.bind_lifetime.get()),
                    steady_state_lifetime: Duration::from_nanos(self.steady_state_lifetime.get()),
                    addresses: self.addresses.iter().map(|a| a.socket_addr()).collect(),
                })
            }

            /// Sets the fields from `endpoint`, in a message made for as many addresses.
            #[cfg(feature = "alloc")]
            pub fn set_endpoint(&mut self, endpoint: &RelayEndpoint) {
                self.server_disco = endpoint.server_disco;
                self.client_disco = endpoint.client_disco;
                self.lamport_id.set(endpoint.lamport_id);
                self.vni.set(endpoint.vni);
                self.bind_lifetime.set(nanos(endpoint.bind_lifetime));
                self.steady_state_lifetime.set(nanos(endpoint.steady_state_lifetime));
                for (to, from) in self.addresses.iter_mut().zip(&endpoint.addresses) {
                    *to = (*from).into();
                }
            }
        }

        impl Debug for &$name {
            fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($field), &self.$field))*
                    .field("server_disco", &self.server_disco)
                    .field("lamport_id", &self.lamport_id.get())
                    .field("vni", &self.vni.get())
                    .field("addresses", &&self.addresses)
                    .finish_non_exhaustive()
            }
        }

        impl PartialEq for &$name {
            fn eq(&self, other: &Self) -> bool {
                zerocopy::IntoBytes::as_bytes(*self) == zerocopy::IntoBytes::as_bytes(*other)
            }
        }
    };
}

/// Go's `time.Duration` is nanoseconds in an `int64`.
#[cfg(feature = "alloc")]
fn nanos(d: Duration) -> u64 {
    const MOST: u64 = i64::MAX.unsigned_abs();
    u64::try_from(d.as_nanos()).map_or(MOST, |n| n.min(MOST))
}

endpoint_message!(
    /// Asks the peer, over DERP only, to open a path to us through a relay server's endpoint. A direct path,
    /// offered with [`CallMeMaybe`](crate::CallMeMaybe), goes first.
    CallMeMaybeVia {}
);

endpoint_message!(
    /// A relay server's answer to [`AllocateUdpRelayEndpointRequest`], over DERP only.
    AllocateUdpRelayEndpointResponse {
        /// The request's generation, given back.
        generation: U32<NetworkEndian>,
    }
);
