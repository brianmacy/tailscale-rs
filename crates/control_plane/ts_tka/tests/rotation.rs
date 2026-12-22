//! Rotation signatures: a node signing its new node key with its own Tailnet Lock key, nesting the
//! signature of its old one. Ported from Go's `TestSigNested_DeepNesting` and `TestResignNKS` in
//! `tka/sig_test.go` (BSD-3-Clause), with the nesting limit checked from both sides.

use ed25519_dalek::{Signer, SigningKey};
use ts_tka::{
    KEY_25519, Key, NodeKeySignature, SigKind, State, node_key_authorized, node_key_bytes,
    resign_nks,
};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign_with(key: &SigningKey) -> impl Fn(&[u8; 32]) -> [u8; 64] + '_ {
    |hash| key.sign(hash).to_bytes()
}

/// A node key; only its public half is in signatures, so any 32 bytes do.
fn node_key(n: u16) -> [u8; 32] {
    let mut key = [0x40; 32];
    key[..2].copy_from_slice(&n.to_be_bytes());
    key
}

/// The trusted key that signs first, and a state that trusts it.
fn authority() -> (SigningKey, State) {
    let signer = signing_key(1);
    let key = Key {
        kind: KEY_25519,
        votes: 2,
        public: Some(signer.verifying_key().to_bytes().to_vec()),
        meta: None,
    };
    let state = State {
        keys: Some(vec![key]),
        ..State::default()
    };
    (signer, state)
}

/// A direct signature for `node`, by `authority`, naming `rotation` as the key for later rotations,
/// as `tailscale lock sign` makes it with the node's `NLKey`.
fn direct(authority: &SigningKey, node: [u8; 32], rotation: &SigningKey) -> NodeKeySignature {
    let mut sig = NodeKeySignature {
        kind: SigKind::DIRECT,
        key_id: authority.verifying_key().to_bytes().to_vec(),
        pubkey: node_key_bytes(&node),
        wrapping_pubkey: rotation.verifying_key().to_bytes().to_vec(),
        ..Default::default()
    };
    sig.signature = authority.sign(&sig.sig_hash()).to_bytes().to_vec();
    sig
}

/// A rotation to `node` on top of `nested`, signed by `rotation`.
fn rotate(nested: NodeKeySignature, node: [u8; 32], rotation: &SigningKey) -> NodeKeySignature {
    let mut sig = NodeKeySignature {
        kind: SigKind::ROTATION,
        pubkey: node_key_bytes(&node),
        nested: Some(Box::new(nested)),
        ..Default::default()
    };
    sig.signature = rotation.sign(&sig.sig_hash()).to_bytes().to_vec();
    sig
}

/// The public half of `key`, as `resign_nks` takes it.
fn public(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn chain_length(sig: &NodeKeySignature) -> usize {
    1 + sig.nested.as_deref().map_or(0, chain_length)
}

/// Go: `TestSigNested_DeepNesting`. A first signature and 15 rotations are 16 nested maps, CBOR's
/// limit, and are accepted; a bad signature anywhere in the chain is not.
#[test]
fn fifteen_rotations_are_accepted() {
    let (authority, state) = authority();
    let rotation = signing_key(2);
    let first = direct(&authority, node_key(0), &rotation);
    let mut outer = first.clone();
    for n in 1..=15 {
        outer = rotate(outer, node_key(n), &rotation);
    }
    assert_eq!(chain_length(&outer), 16);

    let details = node_key_authorized(&state, &node_key(15), &outer.encode())
        .unwrap()
        .unwrap();
    assert_eq!(details.prev_node_keys.len(), 15);
    assert_eq!(details.prev_node_keys[0], node_key_bytes(&node_key(14)));
    assert_eq!(details.prev_node_keys[14], node_key_bytes(&node_key(0)));
    assert_eq!(details.initial, first);

    // A bad first signature.
    let mut bad = outer.clone();
    let mut inner = &mut bad;
    while let Some(nested) = inner.nested.as_deref_mut() {
        inner = nested;
    }
    inner.signature[..4].copy_from_slice(&[1, 2, 3, 4]);
    assert!(node_key_authorized(&state, &node_key(15), &bad.encode()).is_err());

    // A bad rotation in the middle.
    let mut bad = outer.clone();
    let middle = bad
        .nested
        .as_deref_mut()
        .unwrap()
        .nested
        .as_deref_mut()
        .unwrap();
    middle.signature[..4].copy_from_slice(&[1, 2, 3, 4]);
    assert!(node_key_authorized(&state, &node_key(15), &bad.encode()).is_err());
}

/// One more rotation passes Go's `MaxNestedLevels`, so the signature is refused as it is read.
#[test]
fn sixteen_rotations_are_too_deep() {
    let (authority, state) = authority();
    let rotation = signing_key(2);
    let mut outer = direct(&authority, node_key(0), &rotation);
    for n in 1..=16 {
        outer = rotate(outer, node_key(n), &rotation);
    }
    let encoded = outer.encode();
    assert!(NodeKeySignature::decode(&encoded).is_err());
    assert!(node_key_authorized(&state, &node_key(16), &encoded).is_err());
}

/// Only the key that the first signature names may sign a rotation: the node's own, not another
/// node's, and not even a key that the authority trusts.
#[test]
fn a_rotation_by_another_key_is_refused() {
    let (authority, state) = authority();
    let rotation = signing_key(2);
    let first = direct(&authority, node_key(0), &rotation);
    for other in [signing_key(3), authority.clone()] {
        let outer = rotate(first.clone(), node_key(1), &other);
        assert!(node_key_authorized(&state, &node_key(1), &outer.encode()).is_err());
    }
}

/// A rotation of a key that no trusted key signed is refused, however well the node signs it.
#[test]
fn a_rotation_from_an_untrusted_signature_is_refused() {
    let (_, state) = authority();
    let stranger = signing_key(9);
    let rotation = signing_key(2);
    let first = direct(&stranger, node_key(0), &rotation);
    let outer = rotate(first, node_key(1), &rotation);
    assert!(node_key_authorized(&state, &node_key(1), &outer.encode()).is_err());
}

/// Go: `TestResignNKS`. The new signature is accepted for the new key and names the keys before it,
/// newest first, cut to 15 when the chain would pass the nesting limit.
#[test]
fn resigning_keeps_the_node_signed() {
    let (authority, state) = authority();
    let own = signing_key(2);
    let first = direct(&authority, node_key(0), &own);
    let chain = |rotations: &[u16]| {
        rotations
            .iter()
            .fold(first.clone(), |sig, n| rotate(sig, node_key(*n), &own))
    };

    // The case, the old signature, the old node key, and the keys the new signature names.
    let cases: [(&str, NodeKeySignature, u16, Vec<u16>); 3] = [
        ("first rotation", first.clone(), 0, vec![0]),
        ("second rotation", chain(&[1]), 1, vec![1, 0]),
        (
            "chain cut",
            chain(&(1..=15).collect::<Vec<_>>()),
            15,
            (2..=15).rev().chain([0]).collect(),
        ),
    ];
    for (name, old, old_key, want_prev) in cases {
        let new_key = node_key(100);
        let resigned = resign_nks(
            sign_with(&own),
            &public(&own),
            &node_key(old_key),
            &new_key,
            &old.encode(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let details = node_key_authorized(&state, &new_key, &resigned)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap();
        let want: Vec<_> = want_prev
            .iter()
            .map(|n| node_key_bytes(&node_key(*n)))
            .collect();
        assert_eq!(details.prev_node_keys, want, "{name}");
        assert_eq!(details.initial, first, "{name}");
        let decoded = NodeKeySignature::decode(&resigned).unwrap();
        assert_eq!(chain_length(&decoded), want_prev.len() + 1, "{name}");
    }
}

/// A signature that already authorizes the key is kept as it is (Go: `ResignNKS`).
#[test]
fn resigning_for_the_same_key_changes_nothing() {
    let (authority, _) = authority();
    let own = signing_key(2);
    let old = direct(&authority, node_key(0), &own).encode();
    assert_eq!(
        resign_nks(
            sign_with(&own),
            &public(&own),
            &node_key(9),
            &node_key(0),
            &old
        )
        .unwrap(),
        old
    );
}

/// A node whose first signature names another rotation key can't move its signature on: it signs
/// nothing. This is the case of a node whose `NLKey` is not the key it signs with.
#[test]
fn resigning_with_the_wrong_key_is_refused() {
    let (authority, _) = authority();
    let named = signing_key(2);
    let own = signing_key(3);
    let old = direct(&authority, node_key(0), &named).encode();
    assert!(
        resign_nks(
            sign_with(&own),
            &public(&own),
            &node_key(0),
            &node_key(1),
            &old
        )
        .is_err()
    );
}

#[test]
fn resigning_garbage_fails() {
    let own = signing_key(2);
    let garbage = b"not cbor";
    assert!(
        resign_nks(
            sign_with(&own),
            &public(&own),
            &node_key(0),
            &node_key(1),
            garbage
        )
        .is_err()
    );
}

/// brianmacy/tailscale-rs#26: control answers a key renewal with a chain of its own keys K1..K15,
/// with junk signatures, on top of the node's genuine first signature. Cutting the chain would
/// have the node sign K2..K15 over that first signature, which peers accept. The node signs
/// nothing: the chain is not its own.
#[test]
fn a_chain_from_control_that_isnt_ours_is_not_signed() {
    let (authority, state) = authority();
    let own = signing_key(2);
    let attacker = signing_key(9);
    let first = direct(&authority, node_key(0), &own);
    let forge = |keys: &[u16]| {
        keys.iter()
            .fold(first.clone(), |sig, n| rotate(sig, node_key(*n), &attacker))
    };
    let resign = |old_node_key: u16, old: &NodeKeySignature| {
        resign_nks(
            sign_with(&own),
            &public(&own),
            &node_key(old_node_key),
            &node_key(100),
            &old.encode(),
        )
    };

    // As in the issue: the chain ends in control's key, not the node's old one.
    let forged = forge(&(1..=15).collect::<Vec<_>>());
    let result = resign(0, &forged);
    if let Ok(resigned) = &result {
        // What the attack gets out of it: the innermost rotation, now signed by the node.
        let mut inner = NodeKeySignature::decode(resigned).unwrap();
        while inner
            .nested
            .as_deref()
            .is_some_and(|n| n.kind == SigKind::ROTATION)
        {
            inner = *inner.nested.unwrap();
        }
        assert!(
            node_key_authorized(&state, &node_key(2), &inner.encode()).is_err(),
            "the node signed control's key K2"
        );
    }
    assert!(result.is_err());

    // The same, but ending in the node's old key, so only the forged rotations give it away.
    let forged = forge(&(1..=14).chain([50]).collect::<Vec<_>>());
    assert!(resign(50, &forged).is_err());

    // One forged rotation in a chain that is otherwise the node's own.
    let mixed = rotate(
        rotate(
            rotate(first.clone(), node_key(1), &own),
            node_key(2),
            &attacker,
        ),
        node_key(3),
        &own,
    );
    assert!(resign(3, &mixed).is_err());
    // And the node's own chain is fine.
    let honest = rotate(rotate(first.clone(), node_key(1), &own), node_key(2), &own);
    assert!(resign(2, &honest).is_ok());
}
