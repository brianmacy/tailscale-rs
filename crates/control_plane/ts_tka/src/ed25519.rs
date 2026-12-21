//! The two ways that Go's Tailnet Lock checks ed25519 signatures.
//!
//! Updates, and the signatures of keys that the authority trusts, are checked as
//! `ed25519consensus.Verify` does (ZIP-215: cofactored, and lenient about the encoding of points).
//! The outer signature of a key rotation is checked as Go's `crypto/ed25519.Verify` does
//! (cofactorless, comparing the encoding of `R`). The two differ only for signatures that no honest
//! signer makes, but every node must decide them alike.

use curve25519_dalek::{EdwardsPoint, Scalar, edwards::CompressedEdwardsY, traits::IsIdentity};
use sha2::{Digest, Sha512};

/// The challenge `k = SHA-512(R || A || M)`, reduced.
fn challenge(r: &[u8], public: &[u8; 32], message: &[u8]) -> Scalar {
    let mut hash = Sha512::new();
    hash.update(r);
    hash.update(public);
    hash.update(message);
    Scalar::from_bytes_mod_order_wide(&hash.finalize().into())
}

/// Split a signature into `R` and a canonical `S`.
fn split(signature: &[u8]) -> Option<([u8; 32], Scalar)> {
    let signature: &[u8; 64] = signature.try_into().ok()?;
    let r: [u8; 32] = signature[..32].try_into().ok()?;
    let s: [u8; 32] = signature[32..].try_into().ok()?;
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s))?;
    Some((r, s))
}

/// Check a signature by the rules of ZIP-215, as Go's `ed25519consensus.Verify`.
pub fn verify_zip215(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Some((r, s)) = split(signature) else {
        return false;
    };
    let Some(a) = CompressedEdwardsY(*public).decompress() else {
        return false;
    };
    let Some(r_point) = CompressedEdwardsY(r).decompress() else {
        return false;
    };
    let k = challenge(&r, public, message);
    let r_prime = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-a, &s);
    (r_point - r_prime).mul_by_cofactor().is_identity()
}

/// Check a signature as Go's `crypto/ed25519.Verify`.
pub fn verify_std(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Some((r, s)) = split(signature) else {
        return false;
    };
    let Some(a) = CompressedEdwardsY(*public).decompress() else {
        return false;
    };
    let k = challenge(&r, public, message);
    let r_prime = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-a, &s);
    r_prime.compress().0 == r
}
