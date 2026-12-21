//! Authority Update Messages, the links of Tailnet Lock's chain (Go: `tka/aum.go`).

use std::{collections::BTreeMap, fmt};

use blake2::{Blake2s256, Digest};

use crate::{
    Error, Key, State,
    cbor::{self, CborError, Value, Writer},
    key::{KeyId, read_meta},
};

/// The BLAKE2s hash of an [`Aum`], which identifies it (Go: `tka.AUMHash`). Its text form is
/// base32 without padding, as control sends it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AumHash(pub [u8; 32]);

impl AumHash {
    /// Parse the text form.
    pub fn parse(text: &str) -> Result<AumHash, Error> {
        let bytes = data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .map_err(|e| Error::Invalid(format!("AUM hash: {e}")))?;
        AumHash::try_from(bytes.as_slice())
            .map_err(|_| Error::Invalid(format!("AUM hash: wrong length {}", bytes.len())))
    }
}

impl TryFrom<&[u8]> for AumHash {
    type Error = core::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bytes.try_into().map(AumHash)
    }
}

impl fmt::Display for AumHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&data_encoding::BASE32_NOPAD.encode(&self.0))
    }
}

impl fmt::Debug for AumHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The kind of an [`Aum`] (Go: `AUMKind`). Kinds that this version does not know count as no-ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AumKind(pub u8);

impl AumKind {
    /// Adds a key.
    pub const ADD_KEY: AumKind = AumKind(1);
    /// Removes a key.
    pub const REMOVE_KEY: AumKind = AumKind(2);
    /// Changes nothing.
    pub const NO_OP: AumKind = AumKind(3);
    /// Changes a key's votes or metadata.
    pub const UPDATE_KEY: AumKind = AumKind(4);
    /// States the whole state.
    pub const CHECKPOINT: AumKind = AumKind(5);
}

impl fmt::Display for AumKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            AumKind(0) => f.write_str("invalid"),
            AumKind::ADD_KEY => f.write_str("add-key"),
            AumKind::REMOVE_KEY => f.write_str("remove-key"),
            AumKind::NO_OP => f.write_str("no-op"),
            AumKind::UPDATE_KEY => f.write_str("update-key"),
            AumKind::CHECKPOINT => f.write_str("checkpoint"),
            AumKind(n) => write!(f, "AUM?<{n}>"),
        }
    }
}

/// A signature over an [`Aum`] (Go: `tkatype.Signature`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AumSignature {
    /// The signing key's identifier.
    pub key_id: Option<KeyId>,
    /// The ed25519 signature over [`Aum::sig_hash`].
    pub signature: Option<Vec<u8>>,
}

/// An Authority Update Message (Go: `tka.AUM`). Fields are `None` where Go has nil, as that is
/// written differently from an empty value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Aum {
    /// What the update does.
    pub kind: AumKind,
    /// The hash of the update before it; `None` for the first.
    pub prev_aum_hash: Option<Vec<u8>>,
    /// The key that an add-key update adds.
    pub key: Option<Key>,
    /// The key that a remove-key or update-key update changes.
    pub key_id: Option<KeyId>,
    /// The whole state, for a checkpoint.
    pub state: Option<State>,
    /// The new votes of an update-key update.
    pub votes: Option<u64>,
    /// The new metadata of an update-key update.
    pub meta: Option<BTreeMap<String, String>>,
    /// The signatures over [`sig_hash`](Self::sig_hash).
    pub signatures: Option<Vec<AumSignature>>,
}

impl Aum {
    /// Decode the wire form (Go: `AUM.Unserialize`).
    pub fn decode(data: &[u8]) -> Result<Aum, Error> {
        Ok(Self::read(Value::decode(data)?)?)
    }

    fn read(value: Value) -> Result<Aum, CborError> {
        let mut aum = Aum::default();
        for (field, value) in cbor::int_keyed_fields(value, "AUM")? {
            match field {
                1 => aum.kind = AumKind(cbor::uint(value, "AUM.MessageKind")?),
                2 => aum.prev_aum_hash = cbor::opt_bytes(value, "AUM.PrevAUMHash")?,
                3 => {
                    aum.key = if value.is_null() {
                        None
                    } else {
                        Some(Key::read(value)?)
                    }
                }
                4 => aum.key_id = cbor::opt_bytes(value, "AUM.KeyID")?,
                5 => {
                    aum.state = if value.is_null() {
                        None
                    } else {
                        Some(State::read(value)?)
                    }
                }
                6 => {
                    aum.votes = if value.is_null() {
                        None
                    } else {
                        Some(cbor::uint(value, "AUM.Votes")?)
                    }
                }
                7 => aum.meta = read_meta(value, "AUM.Meta")?,
                23 => {
                    aum.signatures = cbor::opt_array(value, "AUM.Signatures")?
                        .map(|sigs| sigs.into_iter().map(read_signature).collect())
                        .transpose()?;
                }
                _ => {}
            }
        }
        Ok(aum)
    }

    /// The canonical wire form (Go: `AUM.Serialize`).
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(true)
    }

    fn encode_with(&self, signatures: bool) -> Vec<u8> {
        let key_id = self.key_id.as_ref().filter(|k| !k.is_empty());
        let meta = self.meta.as_ref().filter(|m| !m.is_empty());
        let sigs = self
            .signatures
            .as_ref()
            .filter(|s| signatures && !s.is_empty());
        let len = 2
            + usize::from(self.key.is_some())
            + usize::from(key_id.is_some())
            + usize::from(self.state.is_some())
            + usize::from(self.votes.is_some())
            + usize::from(meta.is_some())
            + usize::from(sigs.is_some());
        let mut w = Writer::default();
        w.map(len);
        w.uint(1);
        w.uint(self.kind.0.into());
        w.uint(2);
        w.opt_bytes(self.prev_aum_hash.as_deref());
        if let Some(key) = &self.key {
            w.uint(3);
            key.write(&mut w);
        }
        if let Some(key_id) = key_id {
            w.uint(4);
            w.bytes(key_id);
        }
        if let Some(state) = &self.state {
            w.uint(5);
            state.write(&mut w);
        }
        if let Some(votes) = self.votes {
            w.uint(6);
            w.uint(votes);
        }
        if let Some(meta) = meta {
            w.uint(7);
            w.text_map(meta.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        if let Some(sigs) = sigs {
            w.uint(23);
            w.array(sigs.len());
            for sig in sigs {
                w.map(2);
                w.uint(1);
                w.opt_bytes(sig.key_id.as_deref());
                w.uint(2);
                w.opt_bytes(sig.signature.as_deref());
            }
        }
        w.out
    }

    /// The hash that identifies this update (Go: `AUM.Hash`).
    pub fn hash(&self) -> AumHash {
        AumHash(Blake2s256::digest(self.encode()).into())
    }

    /// The hash that the signatures are over: that of the update without them (Go:
    /// `AUM.SigHash`).
    pub fn sig_hash(&self) -> [u8; 32] {
        Blake2s256::digest(self.encode_with(false)).into()
    }

    /// The hash of the update before this one, if there is one (Go: `AUM.Parent`).
    pub fn parent(&self) -> Option<AumHash> {
        match self.prev_aum_hash.as_deref() {
            Some(prev) if !prev.is_empty() => {
                let mut hash = [0; 32];
                let n = prev.len().min(32);
                hash[..n].copy_from_slice(&prev[..n]);
                Some(AumHash(hash))
            }
            _ => None,
        }
    }

    fn signatures(&self) -> &[AumSignature] {
        self.signatures.as_deref().unwrap_or_default()
    }

    /// Check what can be checked without context (Go: `AUM.StaticValidate`).
    pub fn static_validate(&self) -> Result<(), Error> {
        if let Some(key) = &self.key {
            key.static_validate()?;
        }
        if self.prev_aum_hash.as_ref().is_some_and(Vec::is_empty) {
            return Err(Error::Invalid(
                "absent parent must be represented by a nil slice".into(),
            ));
        }
        for (i, sig) in self.signatures().iter().enumerate() {
            if sig.key_id.as_ref().map_or(0, Vec::len) != 32
                || sig.signature.as_ref().map_or(0, Vec::len) != 64
            {
                return Err(Error::Invalid(format!(
                    "signature {i} has missing keyID or malformed signature"
                )));
            }
        }
        if let Some(state) = &self.state {
            state
                .static_validate_checkpoint()
                .map_err(|e| Error::Invalid(format!("checkpoint state: {e}")))?;
        }
        let only = |ok: bool, what: &str| {
            if ok {
                Ok(())
            } else {
                Err(Error::Invalid(what.into()))
            }
        };
        match self.kind {
            AumKind::ADD_KEY => {
                only(self.key.is_some(), "AddKey AUMs must contain a key")?;
                only(
                    self.key_id.is_none()
                        && self.state.is_none()
                        && self.votes.is_none()
                        && self.meta.is_none(),
                    "AddKey AUMs may only specify a Key",
                )
            }
            AumKind::REMOVE_KEY => {
                only(
                    self.key_id.as_ref().is_some_and(|k| !k.is_empty()),
                    "RemoveKey AUMs must specify a key ID",
                )?;
                only(
                    self.key.is_none()
                        && self.state.is_none()
                        && self.votes.is_none()
                        && self.meta.is_none(),
                    "RemoveKey AUMs may only specify a KeyID",
                )
            }
            AumKind::UPDATE_KEY => {
                only(
                    self.key_id.as_ref().is_some_and(|k| !k.is_empty()),
                    "UpdateKey AUMs must specify a key ID",
                )?;
                only(
                    self.meta.is_some() || self.votes.is_some(),
                    "UpdateKey AUMs must contain an update to votes or key metadata",
                )?;
                only(
                    self.key.is_none() && self.state.is_none(),
                    "UpdateKey AUMs may only specify KeyID, Votes, and Meta",
                )
            }
            AumKind::CHECKPOINT => {
                only(
                    self.state.is_some(),
                    "Checkpoint AUMs must specify the state",
                )?;
                only(
                    self.key_id.is_none()
                        && self.key.is_none()
                        && self.votes.is_none()
                        && self.meta.is_none(),
                    "Checkpoint AUMs may only specify State",
                )
            }
            _ => Ok(()),
        }
    }

    /// The votes of the distinct trusted keys that signed this, which decides between competing
    /// updates (Go: `AUM.Weight`).
    pub fn weight(&self, state: &State) -> u64 {
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut weight = 0;
        for sig in self.signatures() {
            let id = sig.key_id.as_deref().unwrap_or_default();
            let Ok(key) = state.key(id) else {
                continue;
            };
            if seen.contains(&id) {
                continue;
            }
            weight += key.votes;
            seen.push(id);
        }
        weight
    }

    /// Check that this update is well-formed and signed by keys trusted in `state`, the state it
    /// applies to (Go: `aumVerify`).
    pub(crate) fn verify(&self, state: &State, is_genesis: bool) -> Result<(), Error> {
        self.static_validate()
            .map_err(|e| Error::Invalid(format!("invalid: {e}")))?;
        if !is_genesis {
            let Some(parent) = self.parent() else {
                return Err(Error::Invalid("aum has no parent".into()));
            };
            match &state.last_aum_hash {
                None => {
                    return Err(Error::Invalid(
                        "cannot check update parent hash against a state with no previous AUM"
                            .into(),
                    ));
                }
                Some(last) if *last != parent => {
                    return Err(Error::Invalid(format!(
                        "aum with parent {parent} cannot be applied to a state with parent {last}"
                    )));
                }
                Some(_) => {}
            }
        }
        if self.signatures().is_empty() {
            return Err(Error::Signature("unsigned AUM".into()));
        }
        let sig_hash = self.sig_hash();
        for (i, sig) in self.signatures().iter().enumerate() {
            let key = state
                .key(sig.key_id.as_deref().unwrap_or_default())
                .map_err(|e| Error::Signature(format!("bad keyID on signature {i}: {e}")))?;
            let public = key.ed25519()?;
            if !crate::ed25519::verify_zip215(
                &public,
                &sig_hash,
                sig.signature.as_deref().unwrap_or_default(),
            ) {
                return Err(Error::Signature(format!(
                    "signature {i}: invalid signature"
                )));
            }
        }
        if self.kind == AumKind::REMOVE_KEY
            && let [only] = state.keys()
            && only.id().ok() == self.key_id
        {
            return Err(Error::Invalid(
                "cannot remove the last key in the state".into(),
            ));
        }
        Ok(())
    }
}

fn read_signature(value: Value) -> Result<AumSignature, CborError> {
    let mut sig = AumSignature {
        key_id: None,
        signature: None,
    };
    for (field, value) in cbor::int_keyed_fields(value, "Signature")? {
        match field {
            1 => sig.key_id = cbor::opt_bytes(value, "Signature.KeyID")?,
            2 => sig.signature = cbor::opt_bytes(value, "Signature.Signature")?,
            _ => {}
        }
    }
    Ok(sig)
}
