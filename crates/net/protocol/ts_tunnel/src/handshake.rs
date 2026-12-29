use std::time::{Duration, Instant};

use ts_keys::{NodeKeyPair, NodePublicKey};
#[cfg(feature = "classical-fallback")]
use ts_noise::ikpsk2;
use ts_noise::{core::Session as SessionKeys, ikhfs_psk2};
use ts_packet::PacketMut;
use ts_time::{Handle, TimeRange};
use zerocopy::IntoBytes;

use crate::{
    PeerConfig, Psk,
    endpoint::{EndpointState, Event},
    health::PendingHandshake,
    ids::SessionHandle,
    macs::MACSender,
    messages::*,
    session::BidiSession,
    time::TAI64N,
};

const PROLOGUE: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// The Noise part of a received handshake, of either type.
enum ReceivedNoise {
    #[cfg(feature = "classical-fallback")]
    Classical(ikpsk2::ReceivedHandshake),
    Hybrid(ikhfs_psk2::ReceivedHandshake),
}

/// The Noise part of a sent handshake, of either type.
enum SentNoise {
    #[cfg(feature = "classical-fallback")]
    Classical(ikpsk2::SentHandshake<TAI64N>),
    Hybrid(ikhfs_psk2::SentHandshake<TAI64N>),
}

impl SentNoise {
    /// Try to complete the handshake, giving it back if the response isn't a valid completion.
    fn try_finish(
        self,
        response: &mut ResponseMut<'_>,
        my_key: &NodeKeyPair,
        psk: &Psk,
    ) -> Result<SessionKeys, Self> {
        let my_key = my_key.to_x25519_dalek();
        match (self, response) {
            #[cfg(feature = "classical-fallback")]
            (Self::Classical(noise), ResponseMut::Classical(resp)) => noise
                .try_finish(&mut resp.noise, my_key, psk)
                .map_err(Self::Classical),
            (Self::Hybrid(noise), ResponseMut::Hybrid(resp)) => noise
                .try_finish(&mut resp.noise, my_key, psk)
                .map_err(Self::Hybrid),
            #[cfg(feature = "classical-fallback")]
            (noise, _) => {
                tracing::debug!("handshake response has the wrong type");
                Err(noise)
            }
        }
    }
}

/// A partially processed incoming handshake.
///
/// Incoming handshakes have to be decrypted in order to know who the remote peer is, before a reply
/// can be generated. [`ReceivedHandshake`] holds this half-handled incoming handshake until it's
/// dispatched to the correct peer's [`Handshake::respond`] for further processing.
pub struct ReceivedHandshake {
    /// The session ID the initiator wants us to use when sending it packets.
    responder_to_initiator_id: SessionId,
    /// The half-completed Noise handshake with the peer. It is far enough along to provide the
    /// peer's static public key.
    noise: ReceivedNoise,
    /// Whether the initiator marked this as a repeated attempt.
    is_retry: bool,
    /// The packet's anti-replay timestamp.
    timestamp: TAI64N,
}

impl ReceivedHandshake {
    /// Decrypt a handshake initiation, which [`EndpointState::admit`] must have accepted.
    pub fn new(mut pkt: PacketMut, my_static: &NodeKeyPair) -> Option<Self> {
        let Ok(MessageMut::HandshakeInitiation(init)) = MessageMut::try_from(pkt.as_mut()) else {
            tracing::debug!("invalid handshake initiation message");
            return None;
        };

        let my_static = my_static.to_x25519_dalek();
        let (sender_id, is_retry, noise, timestamp) = match init {
            #[cfg(feature = "classical-fallback")]
            InitiationMut::Classical(init) => {
                let (noise, timestamp) =
                    ikpsk2::ReceivedHandshake::new::<TAI64N>(&mut init.noise, PROLOGUE, my_static)?;
                (
                    init.sender_id,
                    false,
                    ReceivedNoise::Classical(noise),
                    *timestamp,
                )
            }
            InitiationMut::Hybrid(init) => {
                let (noise, timestamp) = ikhfs_psk2::ReceivedHandshake::new::<TAI64N>(
                    &mut init.noise,
                    PROLOGUE,
                    my_static,
                )?;
                (
                    init.sender_id,
                    init.flags.is_retry(),
                    ReceivedNoise::Hybrid(noise),
                    *timestamp,
                )
            }
        };

        Some(Self {
            responder_to_initiator_id: sender_id,
            is_retry,
            noise,
            timestamp,
        })
    }

    /// Whether the peer sent this after `other`, by the peer's clock.
    pub fn is_newer_than(&self, other: &Self) -> bool {
        self.timestamp > other.timestamp
    }

    /// Return the peer's static public key.
    pub fn peer_static(&self) -> NodePublicKey {
        let key = match &self.noise {
            #[cfg(feature = "classical-fallback")]
            ReceivedNoise::Classical(noise) => &noise.peer_static_pub,
            ReceivedNoise::Hybrid(noise) => &noise.peer_static_pub,
        };
        NodePublicKey::from_bytes(key.to_bytes())
    }

    fn is_hybrid(&self) -> bool {
        matches!(self.noise, ReceivedNoise::Hybrid(_))
    }
}

/// A partially completed sent handshake.
struct SentHandshake {
    responder_to_initiator_handle: SessionHandle,
    noise: SentNoise,
    // timeout is a handle that cancels a retransmit event when the SentHandshake is abandoned,
    // but is otherwise unused.
    #[allow(dead_code)]
    timeout: Handle<Event>,
    // When the first initiation of this attempt was sent, and how many were.
    since: Instant,
    initiations: u32,
}

/// How long an initiation waits for its answer before the next one is sent: WireGuard's `REKEY_TIMEOUT`.
pub const HANDSHAKE_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const HANDSHAKE_FAILURE_TIMEOUT: Duration = Duration::from_secs(90);

/// The handshake state for a peer.
///
/// Handshake state can be idle, or in-flight. As soon as a handshake completes, it yields a new
/// usable [`BidiSession`] and goes back to being idle.
///
/// When both peers initiate at the same time, each also responds to the other, so there may be one
/// handshake in flight in each role. Whichever completes is used; if both do, the peers may send with
/// different sessions, which works as each still receives with both. Only one of the two sides needs to
/// do this: Go drops its own initiation when it responds, and its response completes ours.
pub struct Handshake {
    cookie_sender: MACSender,
    pub(crate) last_seen_timestamp: Option<TAI64N>,
    /// `last_seen_timestamp` is the endpoint's clock floor, not a handshake's time.
    pub(crate) at_clock_floor: bool,
    /// We are the initiator, awaiting a response.
    initiated: Option<SentHandshake>,
    /// We are the responder, awaiting an initial transport message to confirm the new session.
    responded: Option<Box<BidiSession>>,
    /// When we last sent an initiation or a response.
    last_sent: Option<Instant>,
}

/// Error returned from [`Handshake::timeout`].
#[derive(Copy, Clone, Debug)]
pub enum TimeoutError {
    /// Handshake is not in the initiated state. Likely this means the timeout notification raced
    /// with handshake completion. Either way, no action is required.
    WrongHandshakeState,
    /// The handshake has reached the maximum number of timeout retries, and has permanently failed.
    /// Caller should clear out any state that was waiting for a session (e.g. packet buffers) and
    /// not try another handshake initiation until [`Endpoint::send`] is called again with a new
    /// packet for the peer.
    HandshakeTimeout,
}

impl Handshake {
    pub fn new(peer_key: &NodePublicKey) -> Self {
        let cookie_sender = MACSender::new(peer_key);
        Self {
            cookie_sender,
            last_seen_timestamp: None,
            at_clock_floor: false,
            initiated: None,
            responded: None,
            last_sent: None,
        }
    }

    /// Whether `handshake` is no newer than the last one accepted from this peer, or than the
    /// endpoint's clock floor: a replay, or the peer's clock is behind. [`Handshake::respond`]
    /// refuses it.
    ///
    /// Timestamps are whitened to about 16 ms. One from the same step as the floor is taken: none
    /// was answered at this node after it started, and before it started it was not running.
    pub(crate) fn is_stale(&self, handshake: &ReceivedHandshake) -> bool {
        self.last_seen_timestamp.is_some_and(|last_seen| {
            handshake.timestamp < last_seen
                || (handshake.timestamp == last_seen && !self.at_clock_floor)
        })
    }

    /// Report whether a handshake is currently in flight.
    pub fn is_active(&self) -> bool {
        self.initiated.is_some() || self.responded.is_some()
    }

    /// The handshake that we began and that waits for the peer's answer.
    pub fn pending(&self) -> Option<PendingHandshake> {
        self.initiated.as_ref().map(|sent| PendingHandshake {
            since: sent.since,
            initiations: sent.initiations,
        })
    }

    /// Whether the initiation with `sender_id` is the last one we sent, and its answer is still waited for.
    pub fn awaits_answer_to(&self, sender_id: SessionId) -> bool {
        self.initiated
            .as_ref()
            .is_some_and(|sent| sent.responder_to_initiator_handle.id() == sender_id)
    }

    /// Report whether a handshake in flight may still complete by itself.
    ///
    /// An initiation is repeated until it is answered. A response isn't: if the peer doesn't use its session
    /// soon, the response was lost, or the peer didn't want it.
    pub fn may_complete(&self, now: Instant) -> bool {
        let recent = |sent| now < sent + HANDSHAKE_RETRY_TIMEOUT;
        self.initiated.is_some() || (self.responded.is_some() && self.last_sent.is_some_and(recent))
    }

    /// Report whether [`Handshake::initiate`] makes sense to replace a session that may be dead.
    ///
    /// It doesn't while an initiation is repeated anyway, nor shortly after the last handshake message.
    pub fn can_restart(&self, now: Instant) -> bool {
        let waits = |sent| now < sent + HANDSHAKE_RETRY_TIMEOUT;
        self.initiated.is_none() && !self.last_sent.is_some_and(waits)
    }

    /// Abandon any in-flight handshake, returning to the idle state.
    pub fn abandon(&mut self) {
        self.initiated = None;
        self.responded = None;
    }

    /// Return the session ID of the handshake's tentative session, if one exists.
    ///
    /// Callers wishing to use [`Handshake::confirm`] can use this method to check if it's worth
    /// attempting.
    pub fn session_id(&self) -> Option<SessionId> {
        self.responded.as_ref().map(|session| session.recv_id())
    }

    /// Start a new handshake in the initiator role.
    ///
    /// Starting a new handshake abandons any other that was already in flight in the same role.
    ///
    /// [`Handshake::initiate`] schedules an [`Event::HandshakeTimeout`] event. The caller must call
    /// [`Handshake::timeout`] when that event fires to continue advancing the handshake state machine.
    pub fn initiate(
        &mut self,
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        now: Instant,
    ) -> PacketMut {
        self.initiate_inner(endpoint, peer, now, now, 1)
    }

    /// Process a handshake initiation timeout.
    ///
    /// Returns `Ok(packet)` if the handshake can continue to retry,
    /// `Err(TimeoutError::HandshakeTimeout)` if the maximum number of retries has been reached,
    /// or `Err(TimeoutError::WrongHandshakeState)` if the timeout is no longer applicable.
    pub fn timeout(
        &mut self,
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        now: Instant,
    ) -> Result<PacketMut, TimeoutError> {
        let handshake = self
            .initiated
            .take()
            .ok_or(TimeoutError::WrongHandshakeState)?;

        if now >= handshake.since + HANDSHAKE_FAILURE_TIMEOUT {
            return Err(TimeoutError::HandshakeTimeout);
        }

        let initiations = handshake.initiations + 1;
        Ok(self.initiate_inner(endpoint, peer, now, handshake.since, initiations))
    }

    fn initiate_inner(
        &mut self,
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        now: Instant,
        since: Instant,
        initiations: u32,
    ) -> PacketMut {
        let session_handle = endpoint.ids.allocate_session(peer.id);

        let my_key = endpoint.my_key.to_x25519_dalek();
        let peer_key = peer.key.to_x25519_dalek();
        let timestamp = endpoint.timestamps.now();
        let hybrid = || {
            let mut pkt = HybridInitiation {
                flags: HandshakeFlags::new(initiations > 1),
                sender_id: session_handle.id(),
                ..Default::default()
            };
            let noise = ikhfs_psk2::SentHandshake::new(
                my_key.clone(),
                peer_key,
                PROLOGUE,
                timestamp,
                &mut pkt.noise,
            );
            (SentNoise::Hybrid(noise), PacketMut::from(pkt.as_bytes()))
        };
        #[cfg(feature = "classical-fallback")]
        let classical = || {
            let mut pkt = ClassicalInitiation {
                sender_id: session_handle.id(),
                ..Default::default()
            };
            let noise = ikpsk2::SentHandshake::new(
                my_key.clone(),
                peer_key,
                PROLOGUE,
                timestamp,
                &mut pkt.noise,
            );
            (SentNoise::Classical(noise), PacketMut::from(pkt.as_bytes()))
        };
        #[cfg(feature = "classical-fallback")]
        let (noise, mut pkt) = if peer.is_hybrid() {
            hybrid()
        } else {
            classical()
        };
        #[cfg(not(feature = "classical-fallback"))]
        let (noise, mut pkt) = hybrid();
        self.cookie_sender.write_macs(pkt.as_mut());

        let tr = TimeRange::new_around(now + HANDSHAKE_RETRY_TIMEOUT, Duration::from_millis(500));
        let timeout = endpoint.scheduler.add(tr, Event::HandshakeTimeout(peer.id));

        self.last_sent = Some(now);
        self.initiated = Some(SentHandshake {
            responder_to_initiator_handle: session_handle,
            noise,
            timeout,
            since,
            initiations,
        });

        pkt
    }

    /// Finish a handshake as the initiator, returning the newly established sessions.
    ///
    /// [`EndpointState::admit`] must have accepted the packet.
    ///
    /// The handshake state is unchanged if the handshake cannot complete, either because
    /// it's not in an appropriate state or because the handshake response isn't a valid
    /// completion of the handshake.
    pub fn finish(
        &mut self,
        mut packet: ResponseMut<'_>,
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        now: Instant,
    ) -> Option<BidiSession> {
        if matches!(packet, ResponseMut::Hybrid(_)) != peer.is_hybrid() {
            tracing::debug!(
                expected_hybrid = peer.is_hybrid(),
                "handshake response has the wrong type, ignoring it"
            );
            return None;
        }

        let mut sent_handshake = self.initiated.take()?;

        let session_keys =
            match sent_handshake
                .noise
                .try_finish(&mut packet, &endpoint.my_key, &peer.psk)
            {
                Ok(session_keys) => session_keys,
                Err(handshake) => {
                    sent_handshake.noise = handshake;
                    self.initiated = Some(sent_handshake);
                    return None;
                }
            };

        let session = BidiSession::new_initiator(
            endpoint,
            peer,
            session_keys,
            sent_handshake.responder_to_initiator_handle,
            packet.sender_id(),
            now,
        );

        Some(session)
    }

    /// Respond to a [`ReceivedHandshake`] from the peer.
    ///
    /// The session must be confirmed before it can be used to communicate, by calling
    /// [`Handshake::confirm`] with valid data packets from the initiator.
    ///
    /// Responding abandons any earlier response that was not confirmed, but not our own initiation.
    /// Repeated and older initiations are ignored.
    pub fn respond(
        &mut self,
        handshake: ReceivedHandshake,
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        now: Instant,
    ) -> Option<PacketMut> {
        // Accepting the other type would let an attacker choose the weaker one.
        if handshake.is_hybrid() != peer.is_hybrid() {
            tracing::debug!(
                expected_hybrid = peer.is_hybrid(),
                "handshake initiation has the wrong type, ignoring it"
            );
            return None;
        }

        if self.is_stale(&handshake) {
            tracing::trace!("handshake replay detected, bailing out");
            return None;
        }
        self.last_seen_timestamp = Some(handshake.timestamp);
        self.at_clock_floor = false;

        let session_handle = endpoint.ids.allocate_session(peer.id);
        let (session_keys, mut pkt) = match handshake.noise {
            #[cfg(feature = "classical-fallback")]
            ReceivedNoise::Classical(noise) => {
                let mut response = ClassicalResponse {
                    sender_id: session_handle.id(),
                    receiver_id: handshake.responder_to_initiator_id,
                    ..Default::default()
                };
                let session_keys = noise.finish(&peer.psk, &mut response.noise);
                (session_keys, PacketMut::from(response.as_bytes()))
            }
            ReceivedNoise::Hybrid(noise) => {
                let mut response = HybridResponse {
                    flags: HandshakeFlags::new(handshake.is_retry),
                    sender_id: session_handle.id(),
                    receiver_id: handshake.responder_to_initiator_id,
                    ..Default::default()
                };
                let session_keys = noise.finish(&peer.psk, &mut response.noise);
                (session_keys, PacketMut::from(response.as_bytes()))
            }
        };
        self.cookie_sender.write_macs(pkt.as_mut());

        let session = Box::new(BidiSession::new_responder(
            endpoint,
            peer,
            session_keys,
            session_handle,
            handshake.responder_to_initiator_id,
            now,
        ));

        self.last_sent = Some(now);
        self.responded = Some(session);
        Some(pkt)
    }

    /// Confirm a handshake as responder, using the provided ciphertext packets.
    ///
    /// A tentative session becomes confirmed when it successfully decrypts its first packet.
    ///
    /// The handshake state is unchanged if the handshake cannot be confirmed, either because it's
    /// not in an appropriate state or because no packet successfully decrypted.
    ///
    /// Upon successful confirmation, returns the newly established sessions as well as the one
    /// or more packets that decrypted successfully
    ///
    /// A tentative session that has expired, by either clock (see [`BidiSession::expired`]), is refused
    /// and dropped: data for it may have been recorded and replayed.
    pub fn confirm(
        &mut self,
        mut packets: Vec<PacketMut>,
        now: Instant,
    ) -> Option<(BidiSession, Vec<PacketMut>)> {
        self.cleanup_expired(now);
        let tentative = self.responded.as_mut()?;

        packets = tentative.decrypt(packets);
        if packets.is_empty() {
            return None;
        }

        // The peer uses this session, so ours isn't needed.
        self.initiated = None;
        self.responded.take().map(|session| (*session, packets))
    }

    /// Process a cookie reply packet from the peer.
    ///
    /// If present, the handshake that caused the cookie reply is not changed: processing a cookie
    /// reply merely updates the state that will be used in future handshakes.
    pub fn cookie_reply(&mut self, packet: &CookieReply) {
        self.cookie_sender.receive_cookie(packet);
    }

    /// Makes the tentative session older by the wall clock, as if the node had slept. For tests.
    #[cfg(test)]
    pub(crate) fn age_responded(&mut self, by: Duration) {
        if let Some(tentative) = &mut self.responded {
            tentative.age(by);
        }
    }

    /// clean up expired responded handshake state, if any.
    pub fn cleanup_expired(&mut self, now: Instant) {
        if let Some(tentative) = &self.responded
            && tentative.expired(now)
        {
            tracing::trace!("pending responded handshake expired");
            self.responded = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::NodeKeyPair;

    #[cfg(feature = "classical-fallback")]
    use super::ClassicalResponse as TestResponse;
    #[cfg(not(feature = "classical-fallback"))]
    use super::HybridResponse as TestResponse;
    use super::*;
    use crate::PeerId;

    #[test]
    fn test_handshake() {
        let (a_static, b_static) = (NodeKeyPair::random(), NodeKeyPair::random());
        let psk = rand::random();

        // Peer A sends a handshake initiation...
        let mut a_state = EndpointState::from(a_static.clone());
        let mut a_handshake = Handshake::new(&b_static.public);
        let a_peer = PeerConfig::new(PeerId(1), b_static.public, psk);
        let init_pkt = a_handshake.initiate(&mut a_state, &a_peer, Instant::now());
        // Peer B receives it and responds
        let init_pkt = ReceivedHandshake::new(init_pkt, &b_static)
            .expect("B should parse the initiation message");

        let mut b_handshake = Handshake::new(&a_state.my_key.public);
        let mut b_state = EndpointState::from(b_static);
        let b_peer = PeerConfig::new(PeerId(2), a_static.public, psk);
        let mut response_pkt = b_handshake
            .respond(init_pkt, &mut b_state, &b_peer, Instant::now())
            .expect("B should respond to handshake");

        // Peer A receives response, sends confirmation
        let response_pkt = ResponseMut::parse(response_pkt.as_mut())
            .expect("response_pkt should be a valid handshake response message");
        let Some(mut a_session) =
            a_handshake.finish(response_pkt, &mut a_state, &a_peer, Instant::now())
        else {
            panic!("failed to process handshake response from peer B");
        };
        let a_plaintext = vec![PacketMut::from("xyzzy".as_bytes())];
        let mut packets = a_plaintext.clone();
        a_session.encrypt(packets.iter_mut());

        // Peer B confirms and decrypts packet
        let (b_session, mut packets) = b_handshake
            .confirm(packets, Instant::now())
            .expect("B should confirm");
        assert_eq!(packets, a_plaintext);

        let b_plaintext = vec![PacketMut::from("plover".as_bytes())];
        packets = b_plaintext.clone();
        b_session.encrypt(&mut packets);
        let a_received = a_session.decrypt(packets);
        assert_eq!(a_received, b_plaintext);
    }

    // Regression test for https://github.com/tailscale/tailscale-rs/issues/441
    #[test]
    fn test_repeated_and_older_initiations_ignored() {
        let (a_static, b_static) = (NodeKeyPair::random(), NodeKeyPair::random());
        let psk = rand::random();

        let mut a_state = EndpointState::from(a_static.clone());
        let mut a_handshake = Handshake::new(&b_static.public);
        let a_peer = PeerConfig::new(PeerId(1), b_static.public, psk);
        let older = a_handshake.initiate(&mut a_state, &a_peer, Instant::now());
        let newer = a_handshake.initiate(&mut a_state, &a_peer, Instant::now());

        let mut b_handshake = Handshake::new(&a_static.public);
        let mut b_state = EndpointState::from(b_static.clone());
        let b_peer = PeerConfig::new(PeerId(2), a_static.public, psk);
        let mut responds_to = |packet: &PacketMut| {
            let received = ReceivedHandshake::new(packet.clone(), &b_static)
                .expect("B should parse the initiation message");
            b_handshake
                .respond(received, &mut b_state, &b_peer, Instant::now())
                .is_some()
        };

        assert!(responds_to(&newer));
        assert!(!responds_to(&newer), "repeated initiation");
        assert!(!responds_to(&older), "older initiation");
        assert!(responds_to(&a_handshake.initiate(
            &mut a_state,
            &a_peer,
            Instant::now()
        )));
    }

    // Regression test for https://github.com/tailscale/tailscale-rs/issues/334
    #[test]
    fn test_invalid_response_ignored() {
        let (a_static, b_static) = (NodeKeyPair::random(), NodeKeyPair::random());
        let psk = rand::random();

        // A sends a handshake
        let mut a_state = EndpointState::from(a_static.clone());
        let mut a_handshake = Handshake::new(&b_static.public);
        let a_peer = PeerConfig::new(PeerId(0), b_static.public, psk);
        let init_pkt = a_handshake.initiate(&mut a_state, &a_peer, Instant::now());

        // B receives and responds
        let init_pkt = ReceivedHandshake::new(init_pkt, &b_static)
            .expect("B should parse the initiation message");
        let mut b_handshake = Handshake::new(&a_static.public);
        let mut b_state = EndpointState::from(b_static);
        let b_peer = PeerConfig::new(PeerId(2), a_static.public, psk);

        let mut response_pkt = b_handshake
            .respond(init_pkt, &mut b_state, &b_peer, Instant::now())
            .expect("B responds to handshake");

        // A receives several invalid responses: one that is empty, one with a bad Noise handshake
        let mut unsigned_pkt = PacketMut::from(TestResponse::default().as_bytes());
        assert!(
            a_handshake
                .finish(
                    ResponseMut::parse(unsigned_pkt.as_mut()).unwrap(),
                    &mut a_state,
                    &a_peer,
                    Instant::now()
                )
                .is_none()
        );
        let mut corrupt_pkt = response_pkt.clone();
        corrupt_pkt.as_mut()[15] ^= 1;
        let corrupt_pkt = ResponseMut::parse(corrupt_pkt.as_mut()).unwrap();
        assert!(
            a_handshake
                .finish(corrupt_pkt, &mut a_state, &a_peer, Instant::now())
                .is_none()
        );

        // Finally, A receives the correct response and establishes the session.
        let response_pkt = ResponseMut::parse(response_pkt.as_mut())
            .expect("response_pkt should be a valid handshake response message");
        assert!(
            a_handshake
                .finish(response_pkt, &mut a_state, &a_peer, Instant::now())
                .is_some()
        );
    }
}
