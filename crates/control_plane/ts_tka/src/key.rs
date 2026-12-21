//! Keys that Tailnet Lock trusts (Go: `tka/key.go`).

use std::collections::BTreeMap;

use crate::{
    Error,
    cbor::{self, CborError, Value, Writer},
};

/// The most votes a key may have.
const MAX_VOTES: u64 = 4096;
/// The most bytes of metadata, keys and values together, for a key (Go: `maxMetaBytes`).
const MAX_META_BYTES: usize = 512;

/// The kind of [`Key`] (Go: `KeyKind`).
pub const KEY_25519: u8 = 1;

/// The identifier of a [`Key`]: for an ed25519 key, its 32-byte public key (Go: `tkatype.KeyID`).
pub type KeyId = Vec<u8>;

/// A public key that Tailnet Lock trusts to sign updates and node keys (Go: `tka.Key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The kind of key: [`KEY_25519`] is the only one there is.
    pub kind: u8,
    /// The weight of this key's signatures when two updates compete.
    pub votes: u64,
    /// The public key. `None` is Go's nil slice, which is written differently from an empty one.
    pub public: Option<Vec<u8>>,
    /// Free-form metadata, such as a name.
    pub meta: Option<BTreeMap<String, String>>,
}

impl Key {
    /// The key's identifier (Go: `Key.ID`).
    pub fn id(&self) -> Result<KeyId, Error> {
        match self.kind {
            KEY_25519 => Ok(self.public.clone().unwrap_or_default()),
            kind => Err(Error::Invalid(format!("unknown key kind: {kind}"))),
        }
    }

    /// Check what can be checked without context (Go: `Key.StaticValidate`).
    pub fn static_validate(&self) -> Result<(), Error> {
        if self.votes > MAX_VOTES {
            return Err(Error::Invalid(format!(
                "excessive key weight: {} > {MAX_VOTES}",
                self.votes
            )));
        }
        if self.votes == 0 {
            return Err(Error::Invalid("key votes must be non-zero".into()));
        }
        let meta_bytes: usize = self
            .meta
            .iter()
            .flatten()
            .map(|(k, v)| k.len() + v.len())
            .sum();
        if meta_bytes > MAX_META_BYTES {
            return Err(Error::Invalid(format!(
                "key metadata too big ({meta_bytes} > {MAX_META_BYTES})"
            )));
        }
        if self.kind != KEY_25519 {
            return Err(Error::Invalid(format!(
                "unrecognized key kind: {}",
                self.kind
            )));
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        let meta = self.meta.as_ref().filter(|m| !m.is_empty());
        w.map(3 + usize::from(meta.is_some()));
        w.uint(1);
        w.uint(self.kind.into());
        w.uint(2);
        w.uint(self.votes);
        w.uint(3);
        w.opt_bytes(self.public.as_deref());
        if let Some(meta) = meta {
            w.uint(12);
            w.text_map(meta.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
    }

    pub(crate) fn read(value: Value) -> Result<Key, CborError> {
        let mut key = Key {
            kind: 0,
            votes: 0,
            public: None,
            meta: None,
        };
        for (field, value) in cbor::int_keyed_fields(value, "Key")? {
            match field {
                1 => key.kind = cbor::uint(value, "Key.Kind")?,
                2 => key.votes = cbor::uint(value, "Key.Votes")?,
                3 => key.public = cbor::opt_bytes(value, "Key.Public")?,
                12 => key.meta = read_meta(value, "Key.Meta")?,
                _ => {}
            }
        }
        Ok(key)
    }

    /// The ed25519 public key, if this is one of the right length.
    pub(crate) fn ed25519(&self) -> Result<[u8; 32], Error> {
        if self.kind != KEY_25519 {
            return Err(Error::Signature(format!(
                "unhandled key type: {}",
                self.kind
            )));
        }
        let public = self.public.as_deref().unwrap_or_default();
        public.try_into().map_err(|_| {
            Error::Signature(format!("ed25519 key has wrong length: {}", public.len()))
        })
    }
}

pub(crate) fn read_meta(
    value: Value,
    field: &'static str,
) -> Result<Option<BTreeMap<String, String>>, CborError> {
    Ok(cbor::opt_text_map(value, field)?.map(|pairs| pairs.into_iter().collect()))
}
