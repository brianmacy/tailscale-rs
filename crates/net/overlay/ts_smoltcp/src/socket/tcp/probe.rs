//! Finds out whether the last segments arrived (RFC 8985 section 7).
//!
//! The remote tells of a lost segment only when it gets later ones, and there are none after the last. Without a probe
//! only the retransmission timer finds that, and then the congestion window begins anew. So the last segment is sent
//! again after two round trips, or when that timer expires if that is sooner. If others before it are lost, the answer
//! tells.

use crate::{time::Duration, wire::TcpSeqNumber};

/// How long a remote may delay the ACK for a segment that comes alone. Some delay it for longer, and then the probe is
/// needless, which costs one segment.
const MAX_ACK_DELAY: Duration = Duration::from_millis(50);

/// For what else delays an answer, as timers that aren't exact.
const MARGIN: Duration = Duration::from_millis(10);

/// How long to wait for an answer before the probe.
pub(super) fn wait(round_trip: Duration, is_alone: bool) -> Duration {
    round_trip * 2 + if is_alone { MAX_ACK_DELAY } else { MARGIN }
}

/// A probe that was sent, until it is clear whether what it repeated had been lost.
#[derive(Debug, Clone, Copy)]
pub(super) struct Probe {
    /// The end of what had been sent.
    pub(super) end: TcpSeqNumber,
    /// How much of the congestion window was used.
    pub(super) in_flight: usize,
}

/// What an ACK tells of a [`Probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    /// Nothing yet.
    Unclear,
    /// The remote got the segment twice.
    Needless,
    /// The remote only got the probe.
    Repaired,
}

impl Probe {
    /// `is_repeated` if the ACK carries nothing but what the one before did, and `first_range` is its first selective one.
    pub(super) fn on_ack(
        &self,
        ack: TcpSeqNumber,
        is_repeated: bool,
        first_range: Option<(TcpSeqNumber, TcpSeqNumber)>,
    ) -> Answer {
        if ack < self.end {
            return Answer::Unclear;
        }
        // A range before the ACK is one that the remote got twice (RFC 2883).
        let is_duplicate = first_range.is_some_and(|(start, end)| start < ack && end == self.end);
        if is_duplicate || (ack == self.end && is_repeated) {
            Answer::Needless
        } else if ack == self.end {
            Answer::Unclear
        } else {
            Answer::Repaired
        }
    }
}
