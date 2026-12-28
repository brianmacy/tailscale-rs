//! Fuzz targets that run as plain tests, on stable Rust, in the normal test job (#35): each target gets every input
//! of a committed corpus, the seeds that the test makes itself (real messages, with keys of the test's own), and then
//! a fixed number of inputs made from them by mutation, from a seed that is printed. A target that panics fails the
//! test with the input in hex, which then belongs in the corpus.
//!
//! `TS_FUZZ_SEED` and `TS_FUZZ_COUNT` run a target with another seed, or with more inputs, as a longer search
//! than the test job's.

use std::panic::{AssertUnwindSafe, catch_unwind};

use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};

/// Runs `target` on each line of `corpus`, which holds an input in hex per line (`#` begins a comment), on each of
/// `seeds`, and on `count` inputs mutated from them.
pub fn run(
    name: &str,
    corpus: &str,
    seeds: &[Vec<u8>],
    count: usize,
    mut target: impl FnMut(&[u8]),
) {
    let mut inputs = parse(name, corpus);
    inputs.extend_from_slice(seeds);
    let seed = std::env::var("TS_FUZZ_SEED").map_or_else(
        |_| {
            name.bytes()
                .fold(35u64, |h, b| h.wrapping_mul(31).wrapping_add(b.into()))
        },
        |seed| seed.parse().expect("TS_FUZZ_SEED is a number"),
    );
    let count = std::env::var("TS_FUZZ_COUNT")
        .map_or(count, |n| n.parse().expect("TS_FUZZ_COUNT is a number"));
    eprintln!(
        "fuzz {name}: {} inputs, then {count} mutated with seed {seed}",
        inputs.len()
    );

    let mut rng = StdRng::seed_from_u64(seed);
    let mut check = |i: usize, input: &[u8]| {
        if catch_unwind(AssertUnwindSafe(|| target(input))).is_err() {
            panic!(
                "fuzz {name}: input {i} (seed {seed}) panics: {}",
                hex::encode(input)
            );
        }
    };
    for (i, input) in inputs.iter().enumerate() {
        check(i, input);
    }
    for i in 0..count {
        let input = mutated(&mut rng, &inputs);
        check(inputs.len() + i, &input);
    }
}

/// The inputs of a corpus.
fn parse(name: &str, corpus: &str) -> Vec<Vec<u8>> {
    corpus
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(|line| {
            let hex = line.split_whitespace().collect::<String>();
            hex::decode(&hex).unwrap_or_else(|e| panic!("fuzz {name}: corpus line {line:?}: {e}"))
        })
        .collect()
}

/// Values that are often where parsers go wrong: the ends of each width, and lengths just off.
const INTERESTING: &[u64] = &[
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    u32::MAX as u64,
];

/// One of `inputs`, or nothing, changed in one to four ways.
fn mutated(rng: &mut StdRng, inputs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = if inputs.is_empty() || rng.random_ratio(1, 16) {
        Vec::new()
    } else {
        inputs[rng.random_range(0..inputs.len())].clone()
    };
    for _ in 0..rng.random_range(1..=4) {
        let len = out.len();
        match rng.random_range(0..9) {
            // A bit flipped.
            0 if len > 0 => {
                let at = rng.random_range(0..len);
                out[at] ^= 1 << rng.random_range(0..8);
            }
            // A byte set to an interesting value.
            1 if len > 0 => {
                let at = rng.random_range(0..len);
                out[at] = INTERESTING[rng.random_range(0..INTERESTING.len())] as u8;
            }
            // A field of 2 or 4 bytes, either order, set to an interesting value or to near the length.
            2 if len >= 4 => {
                let width = if rng.random() { 2 } else { 4 };
                let at = rng.random_range(0..=len - width);
                let value = match rng.random_range(0..3) {
                    0 => INTERESTING[rng.random_range(0..INTERESTING.len())],
                    1 => (len as u64)
                        .wrapping_add(rng.random_range(0..3))
                        .wrapping_sub(1),
                    _ => rng.random(),
                };
                let bytes = if rng.random() {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                };
                let field = if rng.random() {
                    &bytes[8 - width..]
                } else {
                    &bytes[..width]
                };
                out[at..at + width].copy_from_slice(field);
            }
            // Cut short.
            3 if len > 0 => out.truncate(rng.random_range(0..len)),
            // A range taken out.
            4 if len > 1 => {
                let at = rng.random_range(0..len);
                let end = rng.random_range(at..=len);
                out.drain(at..end);
            }
            // Random bytes put in.
            5 => {
                let at = rng.random_range(0..=len);
                let mut more = vec![0; rng.random_range(1..=32)];
                rng.fill_bytes(&mut more);
                out.splice(at..at, more);
            }
            // A range repeated.
            6 if len > 0 => {
                let at = rng.random_range(0..len);
                let end = rng.random_range(at + 1..=len.min(at + 64));
                let copy = out[at..end].to_vec();
                out.splice(end..end, copy);
            }
            // The rest of another input after a part of this one.
            7 if !inputs.is_empty() => {
                let other = &inputs[rng.random_range(0..inputs.len())];
                out.truncate(rng.random_range(0..=len));
                out.extend_from_slice(&other[rng.random_range(0..=other.len())..]);
            }
            // Random bytes in place.
            _ => {
                let mut fresh = vec![0; rng.random_range(0..=64)];
                rng.fill_bytes(&mut fresh);
                out.extend_from_slice(&fresh);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_corpus_is_hex_with_comments() {
        let corpus = "# a comment\n00 01 ff # after\n\n  dead beef\n";
        assert_eq!(
            parse("t", corpus),
            vec![vec![0, 1, 0xff], vec![0xde, 0xad, 0xbe, 0xef]]
        );
    }

    #[test]
    fn the_same_seed_makes_the_same_inputs() {
        let made = |seed| {
            let mut rng = StdRng::seed_from_u64(seed);
            (0..100)
                .map(|_| mutated(&mut rng, &[vec![1, 2, 3, 4, 5]]))
                .collect::<Vec<_>>()
        };
        assert_eq!(made(1), made(1));
        assert_ne!(made(1), made(2));
    }

    #[test]
    #[should_panic(expected = "input 0 (seed")]
    fn a_target_that_panics_names_the_input() {
        run("t", "00", &[], 0, |input| assert_ne!(input, [0]));
    }
}
