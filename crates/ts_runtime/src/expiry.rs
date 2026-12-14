//! Tracks which peers' node keys have expired, like `expiryManager` in Go.

use std::{collections::HashSet, time::Duration};

use jiff::{SignedDuration, Timestamp};
use ts_transport::PeerId;

use crate::kv;

/// Times from control that are older than this can't be right.
const EPOCH: Timestamp = Timestamp::constant(1_673_373_066, 0);

/// Differences between our clock and control's up to this are ignored.
const MIN_CLOCK_DELTA: SignedDuration = SignedDuration::from_mins(1);

/// Marks peers as expired once control's clock has passed the expiry of their keys. Control marks
/// them as well, but only when it sends them again.
#[derive(Default)]
pub struct ExpiryManager {
    /// What to add to our time to get control's.
    clock_delta: SignedDuration,
    /// The peers that were marked here, and not by control.
    marked: HashSet<PeerId>,
}

impl ExpiryManager {
    /// Control says that it is `control_now`.
    pub fn on_control_time(&mut self, control_now: Timestamp, now: Timestamp) {
        let delta = control_now.duration_since(now);
        self.clock_delta = if delta.abs() > MIN_CLOCK_DELTA {
            delta
        } else {
            SignedDuration::ZERO
        };
    }

    /// Control has sent this peer, and with it whether it has expired.
    pub fn on_upsert(&mut self, id: &PeerId) {
        self.marked.remove(id);
    }

    /// Updates [`Node::expired`][ts_control::Node::expired] of all peers. Returns those that
    /// changed, and how long it takes until the next one expires.
    pub fn mark_expired(
        &mut self,
        txn: &mut kv::Transaction,
        now: Timestamp,
    ) -> (Vec<PeerId>, Option<Duration>) {
        let now = match now.checked_add(self.clock_delta) {
            Ok(now) if now >= EPOCH => now,
            _ => {
                tracing::warn!(clock_delta = ?self.clock_delta, "wrong time, not checking for expired peers");
                return Default::default();
            }
        };

        let mut changed = vec![];
        let mut next: Option<Timestamp> = None;
        self.marked
            .retain(|id| txn.Peers.with(id, |_| ()).is_some());

        for (id, peer) in &txn.Peers {
            match peer.node_key_expiry {
                Some(expiry) if expiry <= now => {
                    if !peer.expired {
                        tracing::debug!(peer = ?peer.stable_id, "node key has expired");
                        self.marked.insert(*id);
                        changed.push(*id);
                    }
                }
                expiry => {
                    if self.marked.remove(id) && peer.expired {
                        changed.push(*id);
                    }
                    next = next.into_iter().chain(expiry).min();
                }
            }
        }

        for id in &changed {
            txn.Peers.with_mut(id, |peer| peer.expired = !peer.expired);
        }

        let next = next.and_then(|next| next.duration_since(now).try_into().ok());
        (changed, next)
    }
}
