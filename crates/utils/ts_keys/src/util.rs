#[cfg(any(feature = "serde", test))]
use alloc::string::String;
use core::{fmt, fmt::Write};

/// Errors that may occur when parsing a string into a key type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Key string was formatted incorrectly.
    #[error("key string was formatted incorrectly")]
    InvalidFormat,

    /// Key was the wrong length.
    #[error("key was the wrong length")]
    WrongLength,

    /// Parsed prefix did not match the key type.
    #[error("parsed prefix did not match the key type")]
    BadPrefix,
}

const X25519_LEN_HEX_STR: usize = 64;

pub const fn key_hex_str_len(prefix: &'static str) -> usize {
    prefix.len() + 1 + X25519_LEN_HEX_STR
}

/// Parse a hex-formatted key into an untyped byte array.
///
/// Keys are in the format `<identifying prefix>:<64 hex digits>`. The key string's
/// prefix must match the provided `want_prefix`.
pub fn parse_hex(s: &str, want_prefix: &'static str) -> Result<[u8; 32], ParseError> {
    if s.len() != key_hex_str_len(want_prefix) {
        return Err(ParseError::WrongLength);
    }

    let mut parts = s.split(':');
    let Some(prefix) = parts.next() else {
        return Err(ParseError::InvalidFormat);
    };
    if prefix != want_prefix {
        return Err(ParseError::BadPrefix);
    }

    let Some(hex_str) = parts.next() else {
        return Err(ParseError::WrongLength);
    };
    if hex_str.len() != X25519_LEN_HEX_STR {
        return Err(ParseError::WrongLength);
    }
    // Hex digits are ASCII; the slices below would cut a wider character apart.
    if !hex_str.is_ascii() {
        return Err(ParseError::InvalidFormat);
    }

    // s.split(':') should only return 2 parts: the prefix and the hex string. If
    // the string contained additional colons, it's malformed and not a valid key
    // string.
    if parts.next().is_some() {
        return Err(ParseError::InvalidFormat);
    }

    let mut key = [0u8; 32];
    for i in (0..X25519_LEN_HEX_STR).step_by(2) {
        let slice = hex_str.get(i..i + 2).unwrap();
        let keyidx = i / 2;
        let x = u8::from_str_radix(slice, 16).map_err(|_| ParseError::InvalidFormat)?;
        key[keyidx] = x;
    }
    Ok(key)
}

/// Write an untyped byte array representing a key to `out`, in tailscale's conventional hex
/// encoding.
///
/// Keys are in the format `<prefix>:<64 hex digits>`.
pub fn write_hex(key: &[u8; 32], prefix: &'static str, out: &mut impl Write) -> fmt::Result {
    write!(out, "{}:", prefix)?;
    for b in key.iter() {
        write!(out, "{b:02x}")?;
    }
    Ok(())
}

#[cfg(any(feature = "serde", test))]
pub fn to_hex_string(key: &[u8; 32], prefix: &'static str) -> String {
    let mut ret = String::with_capacity(key_hex_str_len(prefix));
    write_hex(key, prefix, &mut ret).unwrap();
    ret
}

pub fn random_x25519_private() -> [u8; 32] {
    x25519_dalek::StaticSecret::random().to_bytes()
}

pub fn random_x25519_public() -> [u8; 32] {
    let private = x25519_dalek::StaticSecret::random();
    x25519_dalek::PublicKey::from(&private).to_bytes()
}

/// The Curve25519 u-coordinates, with bit 255 cleared, whose order divides 8 on the curve or its
/// twist, with the non-canonical encodings of 0 and 1 (p and p + 1). X25519 with any clamped scalar
/// gives an all-zero shared secret for these points and for their bit-255-set encodings. The list
/// is Go's `lowOrder25519Points` (tailscale/tailscale `types/key/util.go`, c896e0c27).
const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = {
    const fn high(low: u8) -> [u8; 32] {
        let mut k = [0xff; 32];
        k[0] = low;
        k[31] = 0x7f;
        k
    }
    let mut one = [0; 32];
    one[0] = 1;
    [
        // 0, of order 2.
        [0; 32],
        // 1, of order 4.
        one,
        // The two points of order 8 on Curve25519.
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        // p - 1, of order 4 on the twist.
        high(0xec),
        // p, the non-canonical encoding of 0.
        high(0xed),
        // p + 1, the non-canonical encoding of 1.
        high(0xee),
    ]
};

/// Whether `key` is a low-order Curve25519 point, the all-zero key among them. A Diffie-Hellman
/// exchange with such a key gives an all-zero shared secret, whatever the private key, so anyone
/// can compute it: never use one as a peer's or a server's key.
pub fn is_low_order_x25519(key: &[u8; 32]) -> bool {
    let mut key = *key;
    key[31] &= 0x7f;
    LOW_ORDER_X25519_POINTS.contains(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key of the right length in bytes with a character of more than one byte in it is refused, and doesn't
    /// panic.
    #[test]
    fn a_key_with_a_wide_character_is_refused() {
        for wide in ["é", "€", "💬"] {
            let hex = "0".repeat(X25519_LEN_HEX_STR - wide.len());
            for key in [
                alloc::format!("nodekey:{wide}{hex}"),
                alloc::format!("nodekey:{hex}{wide}"),
            ] {
                assert_eq!(key.len(), key_hex_str_len("nodekey"));
                assert_eq!(
                    parse_hex(&key, "nodekey"),
                    Err(ParseError::InvalidFormat),
                    "{key}"
                );
            }
        }
    }

    /// Each listed point, with bit 255 clear or set, is low order: X25519 with a random private
    /// key gives the all-zero secret, which is what makes them dangerous.
    #[test]
    fn low_order_points_give_an_all_zero_secret() {
        let secret = x25519_dalek::StaticSecret::random();
        for point in LOW_ORDER_X25519_POINTS {
            for high_bit in [0, 0x80] {
                let mut key = point;
                key[31] |= high_bit;
                assert!(is_low_order_x25519(&key), "{key:02x?}");
                let shared = secret.diffie_hellman(&key.into());
                assert!(!shared.was_contributory(), "{key:02x?}");
            }
        }
    }

    /// Ordinary keys are not.
    #[test]
    fn ordinary_keys_are_not_low_order() {
        for _ in 0..64 {
            let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random());
            assert!(!is_low_order_x25519(public.as_bytes()));
        }
    }
}
