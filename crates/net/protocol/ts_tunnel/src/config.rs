use ts_keys::NodePublicKey;

/// A handle for a wireguard peer.
#[derive(Debug, Copy, Clone, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

/// A wireguard symmetric pre-shared key.
pub type Psk = ts_noise::core::Psk;

/// Whether there is only the hybrid post-quantum handshake, so unless the `classical-fallback` feature is on.
pub const POST_QUANTUM_ONLY: bool = cfg!(not(feature = "classical-fallback"));

/// The cryptographic configuration for a wireguard peer.
pub struct PeerConfig {
    /// The ID used to refer to this peer in [`crate::Endpoint`] APIs.
    pub id: PeerId,
    /// The peer's public key.
    pub key: NodePublicKey,
    /// The pre-shared key to use for the peer, for post-quantum resistance.
    pub psk: Psk,
    /// Whether to use the hybrid post-quantum handshake with this peer.
    ///
    /// It keeps traffic that is recorded today safe from a future quantum computer. Both peers must
    /// agree on this setting to communicate: there is no fallback between handshake types.
    ///
    /// It is always used if [`POST_QUANTUM_ONLY`].
    pub hybrid: bool,
}

impl PeerConfig {
    /// Return a [`PeerConfig`] with the given configuration, using the classical handshake unless
    /// [`POST_QUANTUM_ONLY`].
    pub fn new(id: PeerId, key: NodePublicKey, psk: Psk) -> Self {
        Self {
            id,
            key,
            psk,
            hybrid: false,
        }
    }

    /// Whether the handshake with this peer is the hybrid post-quantum one.
    pub(crate) fn is_hybrid(&self) -> bool {
        self.hybrid || POST_QUANTUM_ONLY
    }
}
