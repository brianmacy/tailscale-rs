//! Tailnet Lock, also called the Tailnet Key Authority (TKA): checking that the node keys of
//! peers are signed by keys that the tailnet trusts, rather than trusting control alone.
//!
//! This ports the checking half of Go's `tka` package: decoding updates (AUMs) and node-key
//! signatures from their CBOR wire form, working out the trusted state from the chain of updates
//! (with Go's fork resolution and limits), keeping that chain, synchronizing it with control, and
//! verifying node-key signatures. Of the signing half it has only what a node needs to keep its own
//! signature when its node key changes ([`resign_nks`]); it does not change the authority.

mod aum;
mod authority;
mod cbor;
mod chonk;
pub mod ed25519;
mod key;
mod sig;
mod state;

pub use aum::{Aum, AumHash, AumKind, AumSignature};
pub use authority::{Authority, SyncOffer};
pub use cbor::CborError;
pub use chonk::{Chonk, DirChonk, MemChonk};
pub use key::{KEY_25519, Key, KeyId};
pub use sig::{
    NodeKeySignature, RotationDetails, SigKind, node_key_authorized, node_key_bytes, resign_nks,
};
pub use state::{State, disablement_kdf};

/// Why Tailnet Lock refused something.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes are not an update or signature in the wire form.
    #[error(transparent)]
    Cbor(#[from] CborError),
    /// An update is malformed or cannot be applied.
    #[error("{0}")]
    Invalid(String),
    /// A signature does not verify.
    #[error("{0}")]
    Signature(String),
    /// The state trusts no key with that identifier.
    #[error("key not found")]
    NoSuchKey,
    /// The update is not stored.
    #[error("AUM {0} not found")]
    NotFound(AumHash),
    /// The chain cannot be worked out.
    #[error("{0}")]
    Chain(String),
    /// Storage failed.
    #[error("storage: {0}")]
    Storage(String),
}
