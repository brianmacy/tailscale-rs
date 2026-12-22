//! Signatures that authorize node keys (Go: `tka/sig.go`).

use blake2::{Blake2s256, Digest};

use crate::{
    Error, Key, State,
    cbor::{self, CborError, Value, Writer},
};

/// The prefix of a node key in a signature, as Go's `key.NodePublic.MarshalBinary` writes it.
const NODE_KEY_PREFIX: &[u8] = b"np";

/// The kind of a [`NodeKeySignature`] (Go: `SigKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SigKind(pub u8);

impl SigKind {
    /// Signed by a trusted key.
    pub const DIRECT: SigKind = SigKind(1);
    /// Signed by the rotation key of the nested signature, for a node's new key.
    pub const ROTATION: SigKind = SigKind(2);
    /// Signed by a trusted key, over a key that may sign a node key in turn (wrapped auth keys).
    pub const CREDENTIAL: SigKind = SigKind(3);
}

/// A signature that authorizes a node key (Go: `tka.NodeKeySignature`). Byte fields are empty
/// where Go's are nil: none of them is written then.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeKeySignature {
    /// The kind of signature.
    pub kind: SigKind,
    /// The node key that is authorized, as `np` and its 32 bytes. Not set for credentials.
    pub pubkey: Vec<u8>,
    /// The trusted key that signed, for direct and credential signatures.
    pub key_id: Vec<u8>,
    /// The ed25519 signature over [`sig_hash`](Self::sig_hash).
    pub signature: Vec<u8>,
    /// The signature that a rotation builds on.
    pub nested: Option<Box<NodeKeySignature>>,
    /// The ed25519 key that must sign a signature that nests this one.
    pub wrapping_pubkey: Vec<u8>,
}

/// What a rotation signature says about the keys before it (Go: `tka.RotationDetails`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationDetails {
    /// The node keys that were rotated out, newest first, each as `np` and its 32 bytes.
    pub prev_node_keys: Vec<Vec<u8>>,
    /// The first signature of the chain.
    pub initial: NodeKeySignature,
}

/// A node key as it appears in signatures.
pub fn node_key_bytes(node_key: &[u8; 32]) -> Vec<u8> {
    [NODE_KEY_PREFIX, &node_key[..]].concat()
}

/// A node key from its form in signatures (Go: `key.NodePublic.UnmarshalBinary`).
fn parse_node_key(bytes: &[u8]) -> Result<[u8; 32], Error> {
    let Some(raw) = bytes.strip_prefix(NODE_KEY_PREFIX) else {
        return Err(Error::Signature("missing/incorrect type prefix np".into()));
    };
    raw.try_into().map_err(|_| {
        Error::Signature(format!(
            "incorrect len for NodePublic ({} != 34)",
            bytes.len()
        ))
    })
}

impl NodeKeySignature {
    /// Decode the wire form (Go: `NodeKeySignature.Unserialize`).
    pub fn decode(data: &[u8]) -> Result<NodeKeySignature, Error> {
        Ok(Self::read(Value::decode(data)?)?)
    }

    fn read(value: Value) -> Result<NodeKeySignature, CborError> {
        let mut sig = NodeKeySignature::default();
        let bytes = |v, field| cbor::opt_bytes(v, field).map(Option::unwrap_or_default);
        for (field, value) in cbor::int_keyed_fields(value, "NodeKeySignature")? {
            match field {
                1 => sig.kind = SigKind(cbor::uint(value, "NodeKeySignature.SigKind")?),
                2 => sig.pubkey = bytes(value, "NodeKeySignature.Pubkey")?,
                3 => sig.key_id = bytes(value, "NodeKeySignature.KeyID")?,
                4 => sig.signature = bytes(value, "NodeKeySignature.Signature")?,
                5 => {
                    sig.nested = if value.is_null() {
                        None
                    } else {
                        Some(Box::new(Self::read(value)?))
                    }
                }
                6 => sig.wrapping_pubkey = bytes(value, "NodeKeySignature.WrappingPubkey")?,
                _ => {}
            }
        }
        Ok(sig)
    }

    /// The canonical wire form (Go: `NodeKeySignature.Serialize`).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write(&mut w, true);
        w.out
    }

    fn write(&self, w: &mut Writer, signature: bool) {
        let signature = signature && !self.signature.is_empty();
        let len = 1
            + usize::from(!self.pubkey.is_empty())
            + usize::from(!self.key_id.is_empty())
            + usize::from(signature)
            + usize::from(self.nested.is_some())
            + usize::from(!self.wrapping_pubkey.is_empty());
        w.map(len);
        w.uint(1);
        w.uint(self.kind.0.into());
        for (field, value) in [(2, &self.pubkey), (3, &self.key_id)] {
            if !value.is_empty() {
                w.uint(field);
                w.bytes(value);
            }
        }
        if signature {
            w.uint(4);
            w.bytes(&self.signature);
        }
        if let Some(nested) = &self.nested {
            w.uint(5);
            nested.write(w, true);
        }
        if !self.wrapping_pubkey.is_empty() {
            w.uint(6);
            w.bytes(&self.wrapping_pubkey);
        }
    }

    /// The hash that the signature is over: that of this without its signature (Go:
    /// `NodeKeySignature.SigHash`).
    pub fn sig_hash(&self) -> [u8; 32] {
        let mut w = Writer::default();
        self.write(&mut w, false);
        Blake2s256::digest(w.out).into()
    }

    /// The key that must sign a signature that nests this one (Go: `wrappingPublic`).
    fn wrapping_public(&self) -> Option<&[u8]> {
        if !self.wrapping_pubkey.is_empty() {
            return Some(&self.wrapping_pubkey);
        }
        match (self.kind, &self.nested) {
            (SigKind::ROTATION, Some(nested)) => nested.wrapping_public(),
            _ => None,
        }
    }

    /// The trusted key that this signature rests on (Go: `authorizingKeyID`).
    fn authorizing_key_id(&self) -> Result<&[u8], Error> {
        match self.kind {
            SigKind::DIRECT | SigKind::CREDENTIAL => {
                if self.key_id.is_empty() {
                    return Err(Error::Signature(
                        "invalid signature: no keyID present".into(),
                    ));
                }
                Ok(&self.key_id)
            }
            SigKind::ROTATION => match &self.nested {
                Some(nested) => nested.authorizing_key_id(),
                None => Err(Error::Signature(
                    "invalid signature: rotation signature missing nested signature".into(),
                )),
            },
            SigKind(kind) => Err(Error::Signature(format!(
                "unhandled signature type: {kind}"
            ))),
        }
    }

    /// Check that this is authentic, rests on `key`, and (but for credentials) authorizes
    /// `node_key`, in the form `np` and 32 bytes (Go: `verifySignature`).
    fn verify(&self, node_key: Option<&[u8]>, key: &Key) -> Result<(), Error> {
        if self.kind != SigKind::CREDENTIAL && node_key != Some(self.pubkey.as_slice()) {
            return Err(Error::Signature(
                "signature does not authorize nodeKey".into(),
            ));
        }
        let sig_hash = self.sig_hash();
        match self.kind {
            SigKind::ROTATION => {
                let Some(nested) = &self.nested else {
                    return Err(Error::Signature(
                        "nested signatures must nest a signature".into(),
                    ));
                };
                let Some(rotation) = nested.wrapping_public() else {
                    return Err(Error::Signature("missing rotation key".into()));
                };
                let rotation: &[u8; 32] = rotation.try_into().map_err(|_| {
                    Error::Signature(format!("bad rotation key length: {}", rotation.len()))
                })?;
                if !crate::ed25519::verify_std(rotation, &sig_hash, &self.signature) {
                    return Err(Error::Signature("invalid signature".into()));
                }
                // Credentials certify a key that is not a node key, so there is none to check.
                let nested_key = if nested.kind == SigKind::CREDENTIAL {
                    None
                } else {
                    parse_node_key(&nested.pubkey)
                        .map_err(|e| Error::Signature(format!("nested pubkey: {e}")))?;
                    Some(nested.pubkey.as_slice())
                };
                nested
                    .verify(nested_key, key)
                    .map_err(|e| Error::Signature(format!("nested: {e}")))
            }
            SigKind::DIRECT | SigKind::CREDENTIAL => {
                if self.nested.is_some() {
                    return Err(Error::Signature(format!(
                        "invalid signature: signatures of type {} cannot nest another signature",
                        if self.kind == SigKind::DIRECT {
                            "direct"
                        } else {
                            "credential"
                        }
                    )));
                }
                let public = key.ed25519()?;
                if crate::ed25519::verify_zip215(&public, &sig_hash, &self.signature) {
                    Ok(())
                } else {
                    Err(Error::Signature("invalid signature".into()))
                }
            }
            SigKind(kind) => Err(Error::Signature(format!(
                "unhandled signature type: {kind}"
            ))),
        }
    }

    /// For a rotation signature, the keys it replaced and the signature it began with (Go:
    /// `rotationDetails`).
    fn rotation_details(&self) -> Result<Option<RotationDetails>, Error> {
        if self.kind != SigKind::ROTATION {
            return Ok(None);
        }
        let mut prev_node_keys = Vec::new();
        let mut nested = self.nested.as_deref();
        while let Some(sig) = nested {
            if !sig.pubkey.is_empty() {
                parse_node_key(&sig.pubkey)
                    .map_err(|e| Error::Signature(format!("nested pubkey: {e}")))?;
                prev_node_keys.push(sig.pubkey.clone());
            }
            if sig.kind != SigKind::ROTATION {
                break;
            }
            nested = sig.nested.as_deref();
        }
        // A verified rotation always ends in a direct or credential signature.
        let initial = nested
            .cloned()
            .ok_or_else(|| Error::Signature("rotation without a first signature".into()))?;
        Ok(Some(RotationDetails {
            prev_node_keys,
            initial,
        }))
    }
}

/// Check that `signature`, in its wire form, authorizes `node_key` by a key that `state` trusts,
/// and for a rotation say which keys it replaced (Go: `Authority.NodeKeyAuthorizedWithDetails`).
pub fn node_key_authorized(
    state: &State,
    node_key: &[u8; 32],
    signature: &[u8],
) -> Result<Option<RotationDetails>, Error> {
    let decoded = NodeKeySignature::decode(signature)
        .map_err(|e| Error::Signature(format!("unserialize: {e}")))?;
    if decoded.kind == SigKind::CREDENTIAL {
        return Err(Error::Signature(
            "credential signatures cannot authorize nodes on their own".into(),
        ));
    }
    let key = state
        .key(decoded.authorizing_key_id()?)
        .map_err(|e| Error::Signature(format!("key: {e}")))?;
    decoded.verify(Some(&node_key_bytes(node_key)), key)?;
    decoded.rotation_details()
}

/// The most node keys that a rotation signature may name before the one it authorizes: with the
/// first signature, 15 keys make 16 nested signatures, CBOR's nesting limit (Go: `maxPrevKeys` in
/// `maybeTrimRotationSignatureChain`).
const MAX_PREV_KEYS: usize = 15;

/// Make the signature for a node's new node key from the one for its old key, as Go's `ResignNKS`
/// does: a rotation signature over `node_key` that nests `old_signature`, signed with `sign`, the
/// node's own Tailnet Lock key (`NLKey`). Peers accept it if the first signature in the chain is by
/// a key the authority trusts and names that Tailnet Lock key as its wrapping key, so no signing
/// node is needed for the new key.
///
/// If `old_signature` already authorizes `node_key`, it is returned as it is. A chain that would
/// pass the nesting limit is first cut to the newest keys and signed again
/// (Go: `maybeTrimRotationSignatureChain`).
///
/// `old_signature` comes from control, which Tailnet Lock does not trust, so before anything is
/// signed it must be this node's own (brianmacy/tailscale-rs#26): for `old_node_key`, naming
/// `own_key`, the public half of the key that `sign` signs with, as the wrapping key, and with every
/// rotation in it signed by `own_key`. Otherwise control could hand over a chain of its own keys
/// on top of the node's first signature and have the node sign them when the chain is cut.
pub fn resign_nks(
    sign: impl Fn(&[u8; 32]) -> [u8; 64],
    own_key: &[u8; 32],
    old_node_key: &[u8; 32],
    node_key: &[u8; 32],
    old_signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let old = NodeKeySignature::decode(old_signature)
        .map_err(|e| Error::Signature(format!("decoding NKS: {e}")))?;
    let node_key = node_key_bytes(node_key);
    if node_key == old.pubkey {
        return Ok(old_signature.to_vec());
    }
    check_own_signature(&old, own_key, old_node_key)?;
    let nested = trim_rotation_chain(old, &sign)?;
    let mut new = NodeKeySignature {
        kind: SigKind::ROTATION,
        pubkey: node_key,
        nested: Some(Box::new(nested)),
        ..Default::default()
    };
    new.signature = sign(&new.sig_hash()).to_vec();
    Ok(new.encode())
}

/// Check that `sig` is this node's own signature for `old_node_key`: that it names `own_key` as
/// the wrapping key, and that every rotation in it is signed by `own_key` and names a node key.
/// The first signature, by a key the authority trusts, is left to peers to check, as they do; what
/// matters here is that the node signs no key it hasn't signed before.
fn check_own_signature(
    sig: &NodeKeySignature,
    own_key: &[u8; 32],
    old_node_key: &[u8; 32],
) -> Result<(), Error> {
    if sig.pubkey != node_key_bytes(old_node_key) {
        return Err(Error::Signature(
            "the signature to re-sign is not for the old node key".into(),
        ));
    }
    if sig.wrapping_public() != Some(own_key.as_slice()) {
        return Err(Error::Signature(
            "the signature to re-sign doesn't name this node's Tailnet Lock key".into(),
        ));
    }
    let mut current = sig;
    while current.kind == SigKind::ROTATION {
        parse_node_key(&current.pubkey)
            .map_err(|e| Error::Signature(format!("rotation pubkey: {e}")))?;
        if !crate::ed25519::verify_std(own_key, &current.sig_hash(), &current.signature) {
            return Err(Error::Signature(
                "a rotation in the signature to re-sign is not this node's".into(),
            ));
        }
        current = current.nested.as_deref().ok_or_else(|| {
            Error::Signature("rotation signature missing nested signature".into())
        })?;
    }
    match current.kind {
        SigKind::DIRECT | SigKind::CREDENTIAL => Ok(()),
        SigKind(kind) => Err(Error::Signature(format!(
            "unhandled signature type: {kind}"
        ))),
    }
}

/// Cut a rotation chain to at most [`MAX_PREV_KEYS`] node keys, the newest, re-signing the
/// rotations kept on top of the first signature (Go: `maybeTrimRotationSignatureChain`).
fn trim_rotation_chain(
    sig: NodeKeySignature,
    sign: &impl Fn(&[u8; 32]) -> [u8; 64],
) -> Result<NodeKeySignature, Error> {
    if sig.kind != SigKind::ROTATION {
        return Ok(sig);
    }
    // The node keys, newest first, and the first signature.
    let mut keys = vec![sig.pubkey.clone()];
    let mut nested = sig.nested.as_deref();
    let initial = loop {
        let Some(current) = nested else {
            return Err(Error::Signature(
                "rotation without a first signature".into(),
            ));
        };
        if !current.pubkey.is_empty() {
            keys.push(current.pubkey.clone());
        }
        if current.kind != SigKind::ROTATION {
            break current;
        }
        nested = current.nested.as_deref();
    };
    if keys.len() <= MAX_PREV_KEYS {
        return Ok(sig);
    }
    let mut result = initial.clone();
    for key in keys[..MAX_PREV_KEYS - 1].iter().rev() {
        let mut rotation = NodeKeySignature {
            kind: SigKind::ROTATION,
            pubkey: key.clone(),
            nested: Some(Box::new(result)),
            ..Default::default()
        };
        rotation.signature = sign(&rotation.sig_hash()).to_vec();
        result = rotation;
    }
    Ok(result)
}
