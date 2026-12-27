//! What an endpoint notes of how the tunnel to a peer is doing.

use std::time::Instant;

/// How the tunnel to a peer is doing, see [`crate::Endpoint::peer_health`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Health {
    /// When the last packets from the peer came that could be decrypted: data or keepalives.
    pub last_received: Option<Instant>,
    /// When data was last sent to the peer, sealed for a session. Keepalives and handshakes don't count.
    pub last_sent: Option<Instant>,
    /// When the first data was sent that nothing has come back after, neither data nor a keepalive nor a handshake
    /// message.
    ///
    /// By itself this says little: a peer that has nothing to say answers data only with a keepalive 10 s later. If
    /// still nothing has come after 15 s, a new handshake starts.
    pub unanswered_since: Option<Instant>,
    /// The handshake that this endpoint began and that the peer hasn't answered yet.
    pub handshake_pending: Option<PendingHandshake>,
    /// When a handshake with the peer last completed, whoever began it.
    pub last_handshake: Option<Instant>,
    /// When a handshake was last given up, after 90 s without an answer, if none has completed since.
    pub handshake_failed: Option<Instant>,
}

/// A handshake that waits for the peer's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingHandshake {
    /// When it began: when the first initiation was sent, not the last.
    pub since: Instant,
    /// How many initiations were sent. One is sent about every 5 s.
    pub initiations: u32,
}
