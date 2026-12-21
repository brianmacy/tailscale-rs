//! What Tailnet Lock trusts at one point of its chain, and how updates change it (Go:
//! `tka/state.go`).

use subtle::ConstantTimeEq;

use crate::{
    Aum, AumHash, AumKind, Error, Key,
    cbor::{self, CborError, Value, Writer},
    key::KeyId,
};

/// The most disablement values in a checkpoint (Go: `maxDisablementValues`).
const MAX_DISABLEMENT_VALUES: usize = 32;
/// The most keys in a checkpoint (Go: `maxKeys`).
const MAX_KEYS: usize = 512;
/// The length of a disablement value.
const DISABLEMENT_LENGTH: usize = 32;
/// The salt of the disablement KDF (Go: `disablementSalt`).
const DISABLEMENT_SALT: &[u8] = b"tailscale network-lock disablement salt";

/// The state of a Tailnet Key Authority at one update (Go: `tka.State`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    /// The hash of the last update applied.
    pub last_aum_hash: Option<AumHash>,
    /// Values derived from the secrets that turn Tailnet Lock off.
    pub disablement_values: Option<Vec<Vec<u8>>>,
    /// The trusted keys.
    pub keys: Option<Vec<Key>>,
    /// Fixed for the life of the authority, with [`state_id2`](Self::state_id2).
    pub state_id1: u64,
    /// See [`state_id1`](Self::state_id1).
    pub state_id2: u64,
}

impl State {
    /// The trusted keys.
    pub fn keys(&self) -> &[Key] {
        self.keys.as_deref().unwrap_or_default()
    }

    /// The trusted key with this identifier (Go: `State.GetKey`).
    pub fn key(&self, id: &[u8]) -> Result<&Key, Error> {
        for key in self.keys() {
            if key.id()? == id {
                return Ok(key);
            }
        }
        Err(Error::NoSuchKey)
    }

    /// Whether `secret` is one of the secrets that turn Tailnet Lock off (Go:
    /// `State.checkDisablement`).
    pub fn check_disablement(&self, secret: &[u8]) -> bool {
        let derived = disablement_kdf(secret);
        self.disablement_values
            .iter()
            .flatten()
            .any(|candidate| bool::from(derived.as_slice().ct_eq(candidate)))
    }

    fn clone_for_update(&self, update: &Aum) -> State {
        State {
            last_aum_hash: Some(update.hash()),
            ..self.clone()
        }
    }

    fn parent_matches(&self, update: &Aum) -> bool {
        match &self.last_aum_hash {
            None => true,
            Some(last) => Some(&last.0[..]) == update.prev_aum_hash.as_deref(),
        }
    }

    /// The state after `update`, which must already be checked (Go: `State.applyVerifiedAUM`).
    pub(crate) fn apply_verified(&self, update: &Aum) -> Result<State, Error> {
        if !self.parent_matches(update) {
            return Err(Error::Invalid("parent AUMHash mismatch".into()));
        }
        match update.kind {
            AumKind::CHECKPOINT => {
                let Some(state) = &update.state else {
                    return Err(Error::Invalid("missing checkpoint state".into()));
                };
                if state.state_id1 != self.state_id1 || state.state_id2 != self.state_id2 {
                    return Err(Error::Invalid(
                        "checkpointed state has an incorrect stateID".into(),
                    ));
                }
                Ok(state.clone_for_update(update))
            }
            AumKind::ADD_KEY => {
                let Some(key) = &update.key else {
                    return Err(Error::Invalid("no key to add provided".into()));
                };
                let id = key.id()?;
                if self.key(&id).is_ok() {
                    return Err(Error::Invalid("key already exists".into()));
                }
                let mut out = self.clone_for_update(update);
                out.keys.get_or_insert_default().push(key.clone());
                Ok(out)
            }
            AumKind::UPDATE_KEY => {
                let id = update.key_id.as_deref().unwrap_or_default();
                let mut key = self.key(id)?.clone();
                if let Some(votes) = update.votes {
                    key.votes = votes;
                }
                if let Some(meta) = &update.meta {
                    key.meta = Some(meta.clone());
                }
                key.static_validate()
                    .map_err(|e| Error::Invalid(format!("updated key fails validation: {e}")))?;
                let mut out = self.clone_for_update(update);
                for k in out.keys.iter_mut().flatten() {
                    if k.id()? == id {
                        *k = key.clone();
                    }
                }
                Ok(out)
            }
            AumKind::REMOVE_KEY => {
                let id = update.key_id.as_deref().unwrap_or_default();
                let mut index = None;
                for (i, k) in self.keys().iter().enumerate() {
                    if k.id()? == id {
                        index = Some(i);
                        break;
                    }
                }
                let Some(index) = index else {
                    return Err(Error::NoSuchKey);
                };
                let mut out = self.clone_for_update(update);
                out.keys.get_or_insert_default().remove(index);
                Ok(out)
            }
            // No-ops, and kinds from future versions, which may only add features: older nodes
            // carry on as if they were no-ops.
            _ => Ok(self.clone_for_update(update)),
        }
    }

    /// Check that this is fit to be the state of a checkpoint (Go:
    /// `State.staticValidateCheckpoint`).
    pub(crate) fn static_validate_checkpoint(&self) -> Result<(), Error> {
        if self.last_aum_hash.is_some() {
            return Err(Error::Invalid("cannot specify a parent AUM".into()));
        }
        let values = self.disablement_values.as_deref().unwrap_or_default();
        if values.is_empty() {
            return Err(Error::Invalid(
                "at least one disablement secret required".into(),
            ));
        }
        if values.len() > MAX_DISABLEMENT_VALUES {
            return Err(Error::Invalid(format!(
                "too many disablement values ({}, max {MAX_DISABLEMENT_VALUES})",
                values.len()
            )));
        }
        for (i, value) in values.iter().enumerate() {
            if value.len() != DISABLEMENT_LENGTH {
                return Err(Error::Invalid(format!(
                    "disablement[{i}]: invalid length (got {}, want {DISABLEMENT_LENGTH})",
                    value.len()
                )));
            }
            if let Some(j) = (0..values.len()).find(|&j| j != i && values[j] == *value) {
                return Err(Error::Invalid(format!(
                    "disablement[{i}]: duplicates disablement[{j}]"
                )));
            }
        }
        let keys = self.keys();
        if keys.is_empty() {
            return Err(Error::Invalid("at least one key is required".into()));
        }
        if keys.len() > MAX_KEYS {
            return Err(Error::Invalid(format!(
                "too many keys ({}, max {MAX_KEYS})",
                keys.len()
            )));
        }
        for (i, key) in keys.iter().enumerate() {
            key.static_validate()
                .map_err(|e| Error::Invalid(format!("key[{i}]: {e}")))?;
        }
        let ids = keys
            .iter()
            .map(Key::id)
            .collect::<Result<Vec<KeyId>, _>>()?;
        for (i, id) in ids.iter().enumerate() {
            if let Some(j) = (0..ids.len()).find(|&j| j != i && ids[j] == *id) {
                return Err(Error::Invalid(format!("key[{i}]: duplicates key[{j}]")));
            }
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        let len = 3 + usize::from(self.state_id1 != 0) + usize::from(self.state_id2 != 0);
        w.map(len);
        w.uint(1);
        w.opt_bytes(self.last_aum_hash.as_ref().map(|h| &h.0[..]));
        w.uint(2);
        match &self.disablement_values {
            Some(values) => {
                w.array(values.len());
                for value in values {
                    w.bytes(value);
                }
            }
            None => w.null(),
        }
        w.uint(3);
        match &self.keys {
            Some(keys) => {
                w.array(keys.len());
                for key in keys {
                    key.write(w);
                }
            }
            None => w.null(),
        }
        if self.state_id1 != 0 {
            w.uint(4);
            w.uint(self.state_id1);
        }
        if self.state_id2 != 0 {
            w.uint(5);
            w.uint(self.state_id2);
        }
    }

    pub(crate) fn read(value: Value) -> Result<State, CborError> {
        let mut state = State::default();
        for (field, value) in cbor::int_keyed_fields(value, "State")? {
            match field {
                1 => {
                    state.last_aum_hash = cbor::opt_bytes(value, "State.LastAUMHash")?
                        .map(|b| AumHash::try_from(b.as_slice()))
                        .transpose()
                        .map_err(|_| CborError::Type("State.LastAUMHash"))?;
                }
                2 => {
                    state.disablement_values = cbor::opt_array(value, "State.DisablementValues")?
                        .map(|values| {
                            values
                                .into_iter()
                                .map(|v| {
                                    cbor::opt_bytes(v, "State.DisablementValues")
                                        .map(Option::unwrap_or_default)
                                })
                                .collect::<Result<Vec<_>, _>>()
                        })
                        .transpose()?;
                }
                3 => {
                    state.keys = cbor::opt_array(value, "State.Keys")?
                        .map(|keys| keys.into_iter().map(Key::read).collect())
                        .transpose()?;
                }
                4 => state.state_id1 = cbor::uint(value, "State.StateID1")?,
                5 => state.state_id2 = cbor::uint(value, "State.StateID2")?,
                _ => {}
            }
        }
        Ok(state)
    }
}

/// The public value that a disablement secret is checked against (Go: `DisablementKDF`):
/// Argon2i with Go's parameters.
pub fn disablement_kdf(secret: &[u8]) -> [u8; DISABLEMENT_LENGTH] {
    let params = argon2::Params::new(16 * 1024, 4, 4, Some(DISABLEMENT_LENGTH))
        .expect("the parameters are valid");
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2i, argon2::Version::V0x13, params);
    let mut out = [0; DISABLEMENT_LENGTH];
    argon
        .hash_password_into(secret, DISABLEMENT_SALT, &mut out)
        .expect("the salt and output lengths are valid");
    out
}
