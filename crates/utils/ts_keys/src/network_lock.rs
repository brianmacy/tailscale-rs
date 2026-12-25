//! The Tailnet Lock key of a node (Go: `key.TLPrivate` and `key.TLPublic`).
//!
//! Unlike the node's other keys, this one is an ed25519 key: with it the node signs rotation
//! signatures for its own new node keys, and peers check those signatures against the public half,
//! which a signing node put into the node's first signature as its rotation key. The public half is
//! sent to control as `NLKey`.
//!
//! The private half is kept as the 32-byte ed25519 seed (RFC 8032's private key), written
//! `nlpriv:` and 64 hex digits. Go keeps the 64-byte expanded form (seed, then public key) behind
//! the same prefix, so a Go key file is not read here. A key saved by an earlier version of this
//! crate, when this was an X25519 key, loads as an ed25519 seed: the node then has a new, usable
//! Tailnet Lock key, and sends its public half at the next registration.

use ed25519_dalek::{Signer, SigningKey};

#[cfg(any(feature = "serde", test))]
use crate::util::to_hex_string;
use crate::util::{ParseError, parse_hex, random_x25519_private, write_hex};

/// The ed25519 public key of a Tailscale node for use with Tailnet Lock (Go: `key.TLPublic`).
#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    zerocopy::Immutable,
    zerocopy::FromBytes,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
    zerocopy::Unaligned,
)]
#[repr(C)]
pub struct NetworkLockPublicKey([u8; 32]);

const PUBLIC_PREFIX: &str = "nlpub";
const PRIVATE_PREFIX: &str = "nlpriv";

impl NetworkLockPublicKey {
    /// Create a new random public key, whose private half is discarded: for tests.
    pub fn random() -> Self {
        NetworkLockPrivateKey::random().public_key()
    }

    /// Create a key from a raw byte array.
    ///
    /// Use this sparingly, as it makes it easy to convert bytes into the wrong type of key.
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// The key as Tailnet Lock uses it: the 32 bytes of the ed25519 public key, which are also its
    /// key ID (Go: `TLPublic.Verifier` and `TLPublic.KeyID`).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

// TODO: get rid of this default impl, as for the X25519 keys. ts_control_serde's requests use it.
impl Default for NetworkLockPublicKey {
    fn default() -> Self {
        Self::random()
    }
}

impl crate::private::SealedExportable for NetworkLockPublicKey {
    const KEY_PREFIX: &'static str = PUBLIC_PREFIX;

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl core::str::FromStr for NetworkLockPublicKey {
    type Err = ParseError;

    /// Read `nlpub:` and 64 hex digits, or the CLI's `tlpub:` form (Go: `TLPublic.UnmarshalText`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex(s, PUBLIC_PREFIX)
            .or_else(|_| parse_hex(s, "tlpub"))
            .map(Self)
    }
}

impl core::fmt::Debug for NetworkLockPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write_hex(&self.0, PUBLIC_PREFIX, f)
    }
}

impl core::fmt::Display for NetworkLockPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write_hex(&self.0, PUBLIC_PREFIX, f)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NetworkLockPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <&str>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for NetworkLockPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_hex_string(&self.0, PUBLIC_PREFIX))
    }
}

/// The ed25519 private key of a Tailscale node for use with Tailnet Lock (Go: `key.TLPrivate`):
/// its 32-byte seed.
///
/// If you need both the public and private components of the key, use [`NetworkLockKeyPair`] to
/// avoid repeated recomputation of the public key.
#[derive(Clone, Eq, PartialEq, zeroize::ZeroizeOnDrop)]
pub struct NetworkLockPrivateKey([u8; 32]);

impl NetworkLockPrivateKey {
    /// Create a new random private key.
    pub fn random() -> Self {
        // Any 32 random bytes are an ed25519 seed.
        Self(random_x25519_private())
    }

    /// Compute the public key counterpart of this private key.
    pub fn public_key(&self) -> NetworkLockPublicKey {
        NetworkLockPublicKey(SigningKey::from_bytes(&self.0).verifying_key().to_bytes())
    }

    /// Sign a message, as Go's `ed25519.Sign` with this key does: Tailnet Lock signs the hash of a
    /// node-key signature or update this way (Go: `TLPrivate.SignNKS`, `TLPrivate.SignAUM`).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.0).sign(message).to_bytes()
    }
}

impl crate::private::SealedExportable for NetworkLockPrivateKey {
    const KEY_PREFIX: &'static str = PRIVATE_PREFIX;

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl core::str::FromStr for NetworkLockPrivateKey {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex(s, PRIVATE_PREFIX).map(Self)
    }
}

impl core::fmt::Debug for NetworkLockPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{PRIVATE_PREFIX}:[redacted]")
    }
}

impl core::fmt::Display for NetworkLockPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{PRIVATE_PREFIX}:[redacted]")
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NetworkLockPrivateKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <&str>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The ed25519 public/private key pair of a Tailscale node for use with Tailnet Lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkLockKeyPair {
    /// The public half of the key pair.
    pub public: NetworkLockPublicKey,
    /// The private half of the key pair.
    pub private: NetworkLockPrivateKey,
}

impl NetworkLockKeyPair {
    /// Create a new random keypair.
    pub fn random() -> Self {
        NetworkLockPrivateKey::random().into()
    }

    /// Sign a message with the private half; see [`NetworkLockPrivateKey::sign`].
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.private.sign(message)
    }
}

impl crate::private::SealedExportable for NetworkLockKeyPair {
    const KEY_PREFIX: &'static str = PRIVATE_PREFIX;

    fn as_bytes(&self) -> &[u8; 32] {
        self.private.as_bytes()
    }

    fn from_bytes(bytes: [u8; 32]) -> Self {
        NetworkLockPrivateKey(bytes).into()
    }
}

impl core::str::FromStr for NetworkLockKeyPair {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        NetworkLockPrivateKey::from_str(s).map(Self::from)
    }
}

impl From<NetworkLockPrivateKey> for NetworkLockKeyPair {
    fn from(private: NetworkLockPrivateKey) -> Self {
        let public = private.public_key();
        Self { public, private }
    }
}

impl AsRef<NetworkLockPublicKey> for NetworkLockKeyPair {
    fn as_ref(&self) -> &NetworkLockPublicKey {
        &self.public
    }
}

impl AsRef<NetworkLockPrivateKey> for NetworkLockKeyPair {
    fn as_ref(&self) -> &NetworkLockPrivateKey {
        &self.private
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use core::str::FromStr;

    use super::*;
    use crate::private::SealedExportable;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 8032 section 7.1, test 2: the public key and the signature of one byte, `0x72`.
    /// Tailnet Lock checks these keys as ed25519, so an X25519 key here signs nothing a peer
    /// accepts.
    #[test]
    fn is_ed25519_as_in_rfc_8032() {
        let seed = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pair = NetworkLockKeyPair::from_bytes(seed);
        assert_eq!(
            pair.public.to_bytes(),
            hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        );
        let signature = pair.sign(&[0x72]);
        assert_eq!(
            signature[..32],
            hex32("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da")
        );
        assert_eq!(
            signature[32..],
            hex32("085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        );
    }

    #[test]
    fn text_forms() {
        let pair = NetworkLockKeyPair::random();
        let text = pair.public.to_string();
        assert!(text.starts_with("nlpub:"));
        assert_eq!(NetworkLockPublicKey::from_str(&text), Ok(pair.public));
        let cli = text.replacen("nlpub:", "tlpub:", 1);
        assert_eq!(NetworkLockPublicKey::from_str(&cli), Ok(pair.public));
        assert_eq!(pair.private.to_string(), "nlpriv:[redacted]");
        let private = to_hex_string(pair.private.as_bytes(), PRIVATE_PREFIX);
        assert_eq!(NetworkLockKeyPair::from_str(&private), Ok(pair));
    }
}
