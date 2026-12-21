//! The subset of CBOR (RFC 8949) that Tailnet Lock uses, read and written as Go's
//! `fxamacker/cbor` does with the options of Go's `tka` package.
//!
//! Reading is strict like Go's `cborDecOpts`: no indefinite lengths, no tags, no duplicate map
//! keys, at most 16 levels of nesting, 4096 array elements and 1024 map pairs, and nothing after
//! the item. Writing is canonical like Go's `CTAP2EncOptions`: shortest lengths, and map keys
//! sorted by their encoding, shortest first. Hashes and signatures are over that encoding of the
//! decoded value, so both ends must agree on it byte for byte.

/// How deep arrays and maps may nest (Go: `MaxNestedLevels`).
const MAX_NESTED_LEVELS: usize = 16;
/// The most elements in an array (Go: `MaxArrayElements`).
const MAX_ARRAY_ELEMENTS: u64 = 4096;
/// The most pairs in a map (Go: `MaxMapPairs`).
const MAX_MAP_PAIRS: u64 = 1024;

/// Why some bytes are not CBOR that Tailnet Lock accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CborError {
    /// The bytes end inside an item.
    #[error("unexpected end of data")]
    Eof,
    /// There is something after the item.
    #[error("{0} bytes of extraneous data")]
    Extraneous(usize),
    /// The item is not well-formed CBOR.
    #[error("malformed CBOR")]
    Malformed,
    /// Indefinite lengths are not allowed.
    #[error("indefinite-length items are not allowed")]
    Indefinite,
    /// Tags are not allowed.
    #[error("tags are not allowed")]
    Tag,
    /// Too deep.
    #[error("exceeded max nested level {MAX_NESTED_LEVELS}")]
    TooDeep,
    /// An array or map is too large.
    #[error("too many elements")]
    TooLarge,
    /// A map has the same key twice.
    #[error("duplicate map key")]
    DuplicateKey,
    /// A text string is not UTF-8.
    #[error("invalid UTF-8 string")]
    Utf8,
    /// A value has the wrong type for its field.
    #[error("field {0}: wrong type")]
    Type(&'static str),
}

/// A decoded CBOR item.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Uint(u64),
    /// A negative integer: -1 - n.
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    /// `false`, `true`, `null`, `undefined` and other simple values.
    Simple(u8),
    /// A float, kept by its bits so that equality is exact.
    Float(u64),
}

pub(crate) const NULL: u8 = 22;

impl Value {
    /// Decode exactly one item from `data`.
    pub(crate) fn decode(data: &[u8]) -> Result<Value, CborError> {
        let mut reader = Reader { data, pos: 0 };
        let value = reader.item(0)?;
        if reader.pos != data.len() {
            return Err(CborError::Extraneous(data.len() - reader.pos));
        }
        Ok(value)
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Value::Simple(NULL) | Value::Simple(23))
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.data.get(self.pos).ok_or(CborError::Eof)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: u64) -> Result<&[u8], CborError> {
        let n = usize::try_from(n).map_err(|_| CborError::Eof)?;
        let end = self.pos.checked_add(n).ok_or(CborError::Eof)?;
        let out = self.data.get(self.pos..end).ok_or(CborError::Eof)?;
        self.pos = end;
        Ok(out)
    }

    /// The argument of an item whose initial byte had `info` as its low five bits.
    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let len = match info {
            0..=23 => return Ok(info.into()),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Err(CborError::Indefinite),
            _ => return Err(CborError::Malformed),
        };
        Ok(self
            .take(len)?
            .iter()
            .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        let initial = self.byte()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == 7 {
            return match info {
                0..=23 => Ok(Value::Simple(info)),
                24 => match self.byte()? {
                    // Two-byte forms of the one-byte simple values are not well-formed.
                    0..=31 => Err(CborError::Malformed),
                    v => Ok(Value::Simple(v)),
                },
                25..=27 => Ok(Value::Float(self.argument(info)?)),
                31 => Err(CborError::Malformed),
                _ => Err(CborError::Malformed),
            };
        }
        let arg = self.argument(info)?;
        match major {
            0 => Ok(Value::Uint(arg)),
            1 => Ok(Value::Neg(arg)),
            2 => Ok(Value::Bytes(self.take(arg)?.to_vec())),
            3 => {
                let bytes = self.take(arg)?.to_vec();
                String::from_utf8(bytes)
                    .map(Value::Text)
                    .map_err(|_| CborError::Utf8)
            }
            4 => {
                let depth = nested(depth)?;
                if arg > MAX_ARRAY_ELEMENTS {
                    return Err(CborError::TooLarge);
                }
                // Each element takes at least one byte, which bounds what a liar can make us reserve.
                let mut out = Vec::with_capacity(self.capacity(arg));
                for _ in 0..arg {
                    out.push(self.item(depth)?);
                }
                Ok(Value::Array(out))
            }
            5 => {
                let depth = nested(depth)?;
                if arg > MAX_MAP_PAIRS {
                    return Err(CborError::TooLarge);
                }
                let mut out: Vec<(Value, Value)> = Vec::with_capacity(self.capacity(arg));
                for _ in 0..arg {
                    let key = self.item(depth)?;
                    let value = self.item(depth)?;
                    if out.iter().any(|(k, _)| *k == key) {
                        return Err(CborError::DuplicateKey);
                    }
                    out.push((key, value));
                }
                Ok(Value::Map(out))
            }
            6 => Err(CborError::Tag),
            _ => unreachable!("three bits"),
        }
    }

    fn capacity(&self, n: u64) -> usize {
        let left = self.data.len() - self.pos;
        usize::try_from(n).map_or(left, |n| n.min(left))
    }
}

fn nested(depth: usize) -> Result<usize, CborError> {
    let depth = depth + 1;
    if depth > MAX_NESTED_LEVELS {
        return Err(CborError::TooDeep);
    }
    Ok(depth)
}

/// Writes canonical CBOR.
#[derive(Default)]
pub(crate) struct Writer {
    pub(crate) out: Vec<u8>,
}

impl Writer {
    pub(crate) fn head(&mut self, major: u8, n: u64) {
        let major = major << 5;
        if n < 24 {
            self.out.push(major | n as u8);
        } else if n <= u8::MAX.into() {
            self.out.extend([major | 24, n as u8]);
        } else if n <= u16::MAX.into() {
            self.out.push(major | 25);
            self.out.extend((n as u16).to_be_bytes());
        } else if n <= u32::MAX.into() {
            self.out.push(major | 26);
            self.out.extend((n as u32).to_be_bytes());
        } else {
            self.out.push(major | 27);
            self.out.extend(n.to_be_bytes());
        }
    }

    pub(crate) fn uint(&mut self, n: u64) {
        self.head(0, n);
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.head(2, b.len() as u64);
        self.out.extend_from_slice(b);
    }

    /// A byte string, or `null` for Go's nil slice.
    pub(crate) fn opt_bytes(&mut self, b: Option<&[u8]>) {
        match b {
            Some(b) => self.bytes(b),
            None => self.null(),
        }
    }

    pub(crate) fn text(&mut self, s: &str) {
        self.head(3, s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
    }

    pub(crate) fn array(&mut self, len: usize) {
        self.head(4, len as u64);
    }

    pub(crate) fn map(&mut self, len: usize) {
        self.head(5, len as u64);
    }

    pub(crate) fn null(&mut self) {
        self.out.push(0xe0 | NULL);
    }

    /// A map of text to text, with its keys in canonical order.
    pub(crate) fn text_map<'a>(&mut self, entries: impl Iterator<Item = (&'a str, &'a str)>) {
        let mut entries: Vec<(Vec<u8>, &str)> = entries
            .map(|(k, v)| {
                let mut key = Writer::default();
                key.text(k);
                (key.out, v)
            })
            .collect();
        entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
        self.map(entries.len());
        for (key, value) in entries {
            self.out.extend_from_slice(&key);
            self.text(value);
        }
    }
}

/// Reads the fields of a map whose keys are small integers, as Go's `keyasint` structs. Other keys
/// are skipped, as Go skips fields that it does not know.
pub(crate) fn int_keyed_fields(
    value: Value,
    what: &'static str,
) -> Result<Vec<(u64, Value)>, CborError> {
    match value {
        Value::Map(pairs) => Ok(pairs
            .into_iter()
            .filter_map(|(k, v)| match k {
                Value::Uint(k) => Some((k, v)),
                _ => None,
            })
            .collect()),
        _ => Err(CborError::Type(what)),
    }
}

/// An unsigned integer that fits in `T`. `null` is zero, as in Go.
pub(crate) fn uint<T: TryFrom<u64> + Default>(
    value: Value,
    field: &'static str,
) -> Result<T, CborError> {
    match value {
        Value::Uint(n) => T::try_from(n).map_err(|_| CborError::Type(field)),
        v if v.is_null() => Ok(T::default()),
        _ => Err(CborError::Type(field)),
    }
}

/// A byte string, or `None` for `null` (Go's nil slice).
pub(crate) fn opt_bytes(value: Value, field: &'static str) -> Result<Option<Vec<u8>>, CborError> {
    match value {
        Value::Bytes(b) => Ok(Some(b)),
        v if v.is_null() => Ok(None),
        _ => Err(CborError::Type(field)),
    }
}

/// A map of text to text, or `None` for `null`.
pub(crate) fn opt_text_map(
    value: Value,
    field: &'static str,
) -> Result<Option<Vec<(String, String)>>, CborError> {
    match value {
        Value::Map(pairs) => pairs
            .into_iter()
            .map(|pair| match pair {
                (Value::Text(k), Value::Text(v)) => Ok((k, v)),
                _ => Err(CborError::Type(field)),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        v if v.is_null() => Ok(None),
        _ => Err(CborError::Type(field)),
    }
}

/// An array, or `None` for `null`.
pub(crate) fn opt_array(
    value: Value,
    field: &'static str,
) -> Result<Option<Vec<Value>>, CborError> {
    match value {
        Value::Array(items) => Ok(Some(items)),
        v if v.is_null() => Ok(None),
        _ => Err(CborError::Type(field)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_are_shortest() {
        for (n, want) in [
            (0u64, &[0x00][..]),
            (23, &[0x17]),
            (24, &[0x18, 24]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 1, 0]),
            (65536, &[0x1a, 0, 1, 0, 0]),
            (1 << 32, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ] {
            let mut w = Writer::default();
            w.uint(n);
            assert_eq!(w.out, want, "{n}");
            assert_eq!(Value::decode(&w.out), Ok(Value::Uint(n)));
        }
    }

    #[test]
    fn text_maps_sort_shortest_first() {
        let mut w = Writer::default();
        w.text_map([("zz", "1"), ("b", "2"), ("a", "3")].into_iter());
        let Value::Map(pairs) = Value::decode(&w.out).unwrap() else {
            panic!("not a map");
        };
        let keys: Vec<_> = pairs
            .iter()
            .map(|(k, _)| match k {
                Value::Text(t) => t.as_str(),
                _ => panic!(),
            })
            .collect();
        assert_eq!(keys, ["a", "b", "zz"]);
    }

    #[test]
    fn two_byte_simple_values_are_malformed() {
        assert_eq!(Value::decode(&[0xf8, 0x14]), Err(CborError::Malformed));
        assert_eq!(Value::decode(&[0xf8, 0x20]), Ok(Value::Simple(0x20)));
    }
}
