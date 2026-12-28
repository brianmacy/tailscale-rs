//! Handshakes that came before the peer that sent them was known.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use ts_keys::NodePublicKey;

use crate::{
    handshake::{HANDSHAKE_RETRY_TIMEOUT, ReceivedHandshake},
    load::Source,
};

/// The most that are kept: anyone can send handshakes for keys of their own.
pub const MAX_EARLY: usize = 16;

/// How long one is kept. The sender repeats it after this time, and then takes no answer to the first.
const LIFETIME: Duration = HANDSHAKE_RETRY_TIMEOUT;

/// Keeps the last handshake of each key that is no peer's yet, to be answered once it is.
///
/// Control tells two nodes of each other one after the other, so the first handshake of one may come before the other
/// knows it. Without this, it would be answered only when the sender repeats it.
#[derive(Default)]
pub struct EarlyHandshakes(HashMap<NodePublicKey, Early>);

struct Early {
    handshake: ReceivedHandshake,
    /// Where it came from.
    from: Source,
    /// The host that it came from, see [`Source::host`].
    host: Source,
    at: Instant,
}

impl EarlyHandshakes {
    /// Keeps a handshake from `from`, instead of an earlier one with the same key.
    ///
    /// If there is no room, the oldest goes of those from the address that sent the most. So a stranger with one address
    /// pushes out only its own. One with many can push out others; their senders then repeat them, as they do anyway.
    pub fn keep(&mut self, handshake: ReceivedHandshake, from: Source, now: Instant) {
        self.forget_old(now);
        let key = handshake.peer_static();
        if let Some(kept) = self.0.get(&key)
            && !handshake.is_newer_than(&kept.handshake)
        {
            return;
        }
        let host = from.host();
        self.0.insert(
            key,
            Early {
                handshake,
                from,
                host,
                at: now,
            },
        );
        if self.0.len() > MAX_EARLY {
            let from_host = |host| self.0.values().filter(|it| it.host == host).count();
            let goes = self
                .0
                .iter()
                .max_by_key(|(_, it)| (from_host(it.host), std::cmp::Reverse(it.at)));
            if let Some((&key, _)) = goes {
                tracing::debug!(%key, "too many handshakes of unknown peers, dropping one");
                self.0.remove(&key);
            }
        }
    }

    /// Takes the handshake of `key`, if there is one that its sender still waits for.
    pub fn take(&mut self, key: &NodePublicKey, now: Instant) -> Option<ReceivedHandshake> {
        self.forget_old(now);
        self.0.remove(key).map(|it| it.handshake)
    }

    /// The keys of those that are kept, and where each came from.
    pub fn sources(&self) -> impl Iterator<Item = (&NodePublicKey, Source)> {
        self.0.iter().map(|(key, it)| (key, it.from))
    }

    /// The keys of those that are kept.
    pub fn keys(&self) -> impl Iterator<Item = &NodePublicKey> {
        self.0.keys()
    }

    fn forget_old(&mut self, now: Instant) {
        self.0.retain(|_, it| now < it.at + LIFETIME);
    }
}
