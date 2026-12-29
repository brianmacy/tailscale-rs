use core::time::Duration;
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Instant, SystemTime},
};

use itertools::Itertools;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_time::{Handle, Scheduler, TimeRange};
use zerocopy::{IntoBytes, TryFromBytes};

use crate::{
    config::{PeerConfig, PeerId},
    early::EarlyHandshakes,
    handshake::{HANDSHAKE_RETRY_TIMEOUT, Handshake, ReceivedHandshake, TimeoutError},
    health::Health,
    ids::IdMap,
    load::{LoadDetector, RateLimiter, Source},
    macs::MACReceiver,
    messages::{HandshakeHeader, Message, MessageMut, ResponseMut, SessionId},
    queue::Queue,
    session::{
        Changes, OpenJob, Opened, RecvKey, SESSION_LIFETIME, SealJob, Sender, Session, Until,
    },
    time::{TAI64N, TAI64NClock},
};

/// If an endpoint hasn't sent any packets to a peer for `KEEPALIVE_TIMEOUT` after receiving a
/// packet from that peer, it must send an empty keepalive message so that the peer can distinguish
/// lack of activity from loss of session.
/// See: WireGuard spec, section 6.5
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// If nothing at all comes back for this long after an endpoint has sent data, not even a keepalive,
/// the peer no longer has the session, and the endpoint must start a new handshake.
/// See: WireGuard spec, section 6.2
const NO_ANSWER_TIMEOUT: Duration = KEEPALIVE_TIMEOUT.saturating_add(HANDSHAKE_RETRY_TIMEOUT);

/// At most one handshake per peer in this time is started because the peer sends data for a session
/// that this endpoint doesn't have, so that whoever can send packets from the peer's address gets
/// no more than that out of it.
const UNKNOWN_SESSION_HANDSHAKE_INTERVAL: Duration = HANDSHAKE_RETRY_TIMEOUT;

/// How long the peer must have been sending such data before that. It often starts a handshake by
/// itself with the first of it, and two that cross are one more than needed.
const UNKNOWN_SESSION_GRACE: Duration = Duration::from_millis(250);

/// How long an address that sent a handshake initiation for a key we didn't know yet counts as
/// that key's, should the key turn out to be a peer's: a restarted node hears from its peers before
/// it has their keys.
const INTRODUCTION_TIMEOUT: Duration = Duration::from_secs(30);

/// The most such addresses kept: anyone can send initiations for keys of their own.
const MAX_INTRODUCTIONS: usize = 256;

/// The most removed peers of which something is kept, see [`Removed`].
const MAX_REMOVED_PEERS: usize = 4096;

/// What is kept of a removed peer, in case it comes back.
struct Removed {
    /// The time in its last handshake, so that older ones can't be repeated.
    last_seen: Option<TAI64N>,
    /// See [`Peer::unknown_sessions_until`]: being away gives it no more time.
    unknown_sessions_until: Instant,
}

/// An address as a peer's, without what differs between where it comes from and the netmap: an
/// IPv6 link-local address arrives with the interface it came in on.
fn plain(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => SocketAddr::new((*v6.ip()).into(), v6.port()),
        v4 => v4,
    }
}

struct Peer {
    config: PeerConfig,
    session: Session,
    handshake: Handshake,
    queue: Queue,
    keepalive: Option<Handle<Event>>,
    send_another_keepalive: bool,
    /// Runs since the first data that we have sent after the peer's last packet.
    no_answer: Option<Handle<Event>>,
    /// What is noted for [`Endpoint::peer_health`]; the pending handshake is only in `handshake`. The time of the
    /// peer's last packet is also for data sent without the endpoint: see [`Endpoint::sent_later`].
    health: Health,
    /// Whether [`NO_ANSWER_TIMEOUT`] has passed without an answer, and none has come since.
    silent: bool,
    handshake_on_next_send: bool,
    /// Until when the peer can have a session that we don't: one from before we restarted, or the
    /// last one we agreed on, which we drop if the peer is removed.
    unknown_sessions_until: Instant,
    /// When a handshake was last started because the peer sent data for a session we don't know.
    unknown_session_handshake: Option<Instant>,
    /// Since when the peer has been sending such data without a handshake.
    unknown_session_since: Option<Instant>,
    /// Whether to send what completes the current handshake back where the response came from,
    /// because the handshake was started that way: there may be no route to the peer yet.
    answer_at_source: bool,
    /// The handshakes started in place of a refused one while a session was live, and when the
    /// last was: each waits twice as long as the one before.
    stale_restarts: u32,
    stale_restart_at: Option<Instant>,
    /// Whether there is no way to the peer, see [`Endpoint::set_ways`]: its data waits in `queue`, unsealed, rather
    /// than being sealed for nowhere.
    no_way: bool,
    /// Since when data has waited in `queue` with a session that could seal it, for lack of a way.
    held_since: Option<Instant>,
}

/// The longest wait between handshakes started in place of a refused one while a session is live:
/// about as often as sessions are renewed anyway.
const STALE_RESTART_MAX_WAIT: Duration = Duration::from_secs(180);

impl From<PeerConfig> for Peer {
    fn from(config: PeerConfig) -> Self {
        let handshake = Handshake::new(&config.key);
        Self {
            config,
            handshake,

            session: Default::default(),
            keepalive: None,
            queue: Default::default(),
            send_another_keepalive: false,
            no_answer: None,
            health: Health::default(),
            silent: false,
            handshake_on_next_send: false,
            unknown_sessions_until: Instant::now() + SESSION_LIFETIME,
            unknown_session_handshake: None,
            unknown_session_since: None,
            no_way: false,
            held_since: None,
            answer_at_source: false,
            stale_restarts: 0,
            stale_restart_at: None,
        }
    }
}

impl Peer {
    /// Schedule the answer to packets that were received, unless all of them are keepalives.
    fn keepalive_after(
        &mut self,
        received: &[PacketMut],
        scheduler: &mut Scheduler<Event>,
        now: Instant,
    ) {
        if received.iter().any(|packet| !packet.is_empty()) {
            self.schedule_keepalive(scheduler, now);
        }
    }

    fn schedule_keepalive(&mut self, scheduler: &mut Scheduler<Event>, now: Instant) {
        if self.keepalive.is_some() {
            self.send_another_keepalive = true;
            return;
        }
        let tr = TimeRange::new_around(now + KEEPALIVE_TIMEOUT, Duration::from_secs(1));
        self.keepalive = Some(scheduler.add(tr, Event::MaybeSendKeepalive(self.config.id)));
    }

    /// Note that something authentic came from the peer: it is there.
    fn answered(&mut self, endpoint: &EndpointState) {
        self.no_answer = None;
        self.health.unanswered_since = None;
        if core::mem::take(&mut self.silent) {
            endpoint.health_changes.add();
        }
    }

    /// Note that a handshake with the peer completed.
    fn handshake_done(&mut self, endpoint: &EndpointState, now: Instant) {
        self.answered(endpoint);
        self.health.last_handshake = Some(now);
        self.health.handshake_failed = None;
        endpoint.health_changes.add();
    }

    /// How the tunnel to the peer is doing, if it has a session or a handshake, or the last handshake failed.
    fn health(&self, now: Instant) -> Option<Health> {
        let is_known = self.session.is_active(now)
            || self.handshake.is_active()
            || self.health.handshake_failed.is_some();
        is_known.then(|| Health {
            handshake_pending: self.handshake.pending(),
            ..self.health
        })
    }

    /// Note that data was sent, which the peer has to answer, at least with a keepalive.
    fn data_sent(&mut self, scheduler: &mut Scheduler<Event>, now: Instant) {
        self.health.last_sent = self.health.last_sent.max(Some(now));
        self.health.unanswered_since.get_or_insert(now);
        if self.no_answer.is_none() {
            let tr = TimeRange::new(
                now + NO_ANSWER_TIMEOUT,
                now + NO_ANSWER_TIMEOUT + Duration::from_millis(500),
            );
            self.no_answer = Some(scheduler.add(tr, Event::NoAnswer(self.config.id)));
        }
    }

    /// No handshake waits for the next data any more: the peer may be sent to without the endpoint again.
    fn no_handshake_on_next_send(&mut self, endpoint: &EndpointState) {
        if core::mem::take(&mut self.handshake_on_next_send) {
            endpoint.sessions_changes.add();
        }
    }

    /// What sends data to the peer without the endpoint, and until when, if sending takes nothing but
    /// nonces till then: there is a live session, not due for a new one, and no handshake waits to be
    /// started or for data to go with it. What [`Self::send`] does besides then waits for
    /// [`Self::sent_later`].
    fn sender(&self, now: Instant) -> Option<(Sender, Until)> {
        if !self.queue.is_empty() || self.handshake_on_next_send || self.no_way {
            return None;
        }
        self.session.sender(now)
    }

    /// What [`Self::send`] does besides reserving nonces, for data that was sent without the endpoint, first
    /// at `first` and last at `last`, with what [`Self::sender`] gave.
    fn sent_later(
        &mut self,
        endpoint: &mut EndpointState,
        (first, last): (Instant, Instant),
        now: Instant,
        out: &mut SendResult,
    ) {
        // It waits for an answer from the first sent after the last answer: none, if that came after all.
        self.health.last_sent = self.health.last_sent.max(Some(last));
        match self.health.last_received {
            Some(answered) if answered >= last => {}
            Some(answered) if answered >= first => self.data_sent(&mut endpoint.scheduler, last),
            _ => self.data_sent(&mut endpoint.scheduler, first),
        }
        if self.handshake_on_next_send {
            self.restart_handshake(endpoint, now, out);
        }
        self.maybe_start_handshake(endpoint, now, out);
    }

    // TODO: consider replacing outparam with plain SendResult that supports merging.
    fn send(
        &mut self,
        endpoint: &mut EndpointState,
        mut packets: Vec<PacketMut>,
        now: Instant,
        out: &mut SendResult,
    ) {
        self.check_invariants(now);
        let has_data = !packets.is_empty();

        if has_data && self.no_way && (self.held_since.is_some() || self.session.is_active(now)) {
            tracing::trace!(
                n_packets = packets.len(),
                "no way to the peer: its data waits"
            );
            self.hold(endpoint, packets, now);
            return;
        }
        if self.held_since.is_some() {
            // A way came, and this comes before its event: what waited goes first, unless it waited too long, and
            // this is sealed after it here, so that it can't overtake it. Released before, so that a full batch
            // doesn't push out what waited.
            self.release(endpoint, now, out);
            if has_data && self.queue.is_empty() && self.session.send(&mut packets, now).is_ok() {
                self.data_sent(&mut endpoint.scheduler, now);
                if self.handshake_on_next_send {
                    self.restart_handshake(endpoint, now, out);
                }
                out.queue_to_peer(self.config.id, packets);
                self.maybe_start_handshake(endpoint, now, out);
                return;
            }
        }

        match self.session.reserve(core::mem::take(&mut packets), now) {
            Ok(job) => {
                tracing::trace!("enqueueing packets to peer");
                out.sealing.push((self.config.id, job));
                if has_data {
                    self.data_sent(&mut endpoint.scheduler, now);
                    if self.handshake_on_next_send {
                        self.restart_handshake(endpoint, now, out);
                    }
                }
            }
            Err(packets) => {
                self.queue.append(packets);
            }
        }

        self.maybe_start_handshake(endpoint, now, out);
    }

    /// Lets through what was opened for one of this peer's sessions, if the session is still there
    /// and each counter is still new; then the same follows as for data decrypted at once.
    fn commit(
        &mut self,
        endpoint: &mut EndpointState,
        opened: Opened,
        now: Instant,
        out: &mut RecvResult,
    ) {
        let Some(recv) = self.session.get_recv(opened.session(), now) else {
            tracing::debug!("opened for a session that has gone");
            return;
        };
        let packets = recv.commit(opened);
        self.received(endpoint, packets, now, out);
    }

    /// What follows authentic data from a live session.
    fn received(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        now: Instant,
        out: &mut RecvResult,
    ) {
        if !packets.is_empty() {
            self.answered(endpoint);
            self.health.last_received = Some(now);
            self.keepalive_after(&packets, &mut endpoint.scheduler, now);
            out.queue_to_local(self.config.id, packets);
            self.maybe_start_handshake(endpoint, now, out);
        }
    }

    #[tracing::instrument(skip_all, level = "trace", fields(?session_id, n_packets = packets.len()))]
    fn recv(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        mut packets: Vec<PacketMut>,
        from: Source,
        now: Instant,
        out: &mut RecvResult,
    ) {
        self.check_invariants(now);

        let mut dropped = 0;
        packets.retain_mut(|packet| match MessageMut::try_from(packet.as_mut()) {
            Err(()) => {
                tracing::trace!("dropping invalid packet");
                dropped += 1;
                false
            }
            Ok(MessageMut::TransportDataHeader(_)) => true,
            Ok(MessageMut::HandshakeResponse(resp)) => {
                if !endpoint.admit(resp.as_bytes(), from, now, out) {
                    return false;
                }
                self.recv_handshake_response(endpoint, resp, now, out);
                false
            }
            Ok(MessageMut::CookieReply(resp)) => {
                self.handshake.cookie_reply(resp);
                false
            }
            Ok(MessageMut::HandshakeInitiation(_)) => {
                debug_assert!(
                    false,
                    "handshake initiations should have been filtered out prior to calling recv"
                );
                tracing::warn!("unexpected handshake init in recv");
                false
            }
        });

        if dropped > 0 {
            tracing::trace!(n_dropped = dropped, "dropped packets");
        }

        self.recv_transport_data(endpoint, session_id, packets, now, out);
    }

    fn recv_handshake_response(
        &mut self,
        endpoint: &mut EndpointState,
        packet: ResponseMut<'_>,
        now: Instant,
        out: &mut RecvResult,
    ) {
        let Some(session) = self.handshake.finish(packet, endpoint, &self.config, now) else {
            tracing::debug!("handshake failed to complete");
            return;
        };

        self.handshake_done(endpoint, now);
        self.unknown_sessions_until = now + SESSION_LIFETIME;
        self.session
            .activate(endpoint, self.config.id, session, now);
        let mut packets = if self.no_way {
            // What waits for the session waits for a way as well; the keepalive alone confirms the session.
            self.held_from(endpoint, now);
            Vec::new()
        } else {
            self.take_waiting(endpoint)
        };
        let keepalive = packets.is_empty();
        if keepalive {
            // Initiator must transmit one packet to confirm session. If there are none queued,
            // send a keepalive.
            packets.push(PacketMut::new(0));
        }
        let Some(packets) = self.send_queued(endpoint, packets, keepalive, now, out) else {
            return;
        };
        if !keepalive {
            self.data_sent(&mut endpoint.scheduler, now);
        }
        if core::mem::take(&mut self.answer_at_source) {
            // The peer only uses the session once this arrives.
            out.to_source.extend(packets);
        } else {
            out.queue_to_peer(self.config.id, packets);
        }
    }

    fn recv_transport_data(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        packets: Vec<PacketMut>,
        now: Instant,
        out: &mut RecvResult,
    ) {
        if let Some(recv) = self.session.get_recv(session_id, now) {
            let job = recv.prepare(packets);
            if !job.is_empty() {
                out.opening.push((self.config.id, job));
            }
            return;
        }

        let Some(tentative_id) = self.handshake.session_id() else {
            return;
        };
        if tentative_id != session_id {
            return;
        }
        let Some((session, packets)) = self.handshake.confirm(packets, now) else {
            if self.handshake.session_id().is_none() && !self.queue.is_empty() {
                // It had expired: what waits for the peer needs a session all the same.
                self.maybe_start_handshake(endpoint, now, out);
            }
            return;
        };

        self.handshake_done(endpoint, now);
        self.health.last_received = Some(now);
        self.keepalive_after(&packets, &mut endpoint.scheduler, now);
        out.queue_to_local(self.config.id, packets);

        self.session
            .activate(endpoint, self.config.id, session, now);
        if self.no_way {
            self.held_from(endpoint, now);
            return;
        }
        let packets = self.take_waiting(endpoint);
        if packets.is_empty() {
            return;
        }
        if let Some(packets) = self.send_queued(endpoint, packets, false, now, out) {
            out.queue_to_peer(self.config.id, packets);
            self.data_sent(&mut endpoint.scheduler, now);
        }
    }

    /// Seals the packets that waited for the session just activated. It can have ended at once, if it is
    /// older by the wall clock than by the monotonic one: then they wait again, but for `keepalive`, and a
    /// new handshake starts.
    fn send_queued(
        &mut self,
        endpoint: &mut EndpointState,
        mut packets: Vec<PacketMut>,
        keepalive: bool,
        now: Instant,
        out: &mut RecvResult,
    ) -> Option<Vec<PacketMut>> {
        if self.session.send(&mut packets, now).is_ok() {
            return Some(packets);
        }
        tracing::debug!("a session ended as it began; its packets wait for a new one");
        if !keepalive {
            self.queue.append(packets);
        }
        self.maybe_start_handshake(endpoint, now, out);
        None
    }

    /// Whether a handshake may be started in place of a refused one. Without a live session, the
    /// peer may have lost its own, so yes; with one, the first time at once and then after ever
    /// longer waits, up to [`STALE_RESTART_MAX_WAIT`].
    fn may_restart_for_stale(&mut self, now: Instant) -> bool {
        if !self.session.is_active(now) {
            self.stale_restarts = 0;
            self.stale_restart_at = None;
            return true;
        }
        let wait = HANDSHAKE_RETRY_TIMEOUT
            .saturating_mul(1 << self.stale_restarts.min(16))
            .min(STALE_RESTART_MAX_WAIT);
        if self.stale_restart_at.is_some_and(|at| now < at + wait) {
            return false;
        }
        self.stale_restarts = self.stale_restarts.saturating_add(1);
        self.stale_restart_at = Some(now);
        true
    }

    fn respond_to_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        handshake: ReceivedHandshake,
        now: Instant,
        out: &mut impl QueueToPeer,
    ) {
        // A replay, or the peer's clock is behind or was stepped back: either way it is refused,
        // and a handshake that this node starts, which doesn't depend on the peer's clock, is sent
        // to the peer instead, not to where this one came from. A replay gets the peer a handshake
        // at most every few seconds; while a session is live, which a replay doesn't end, ever
        // more rarely (brianmacy/tailscale-rs#29).
        if self.handshake.is_stale(&handshake) {
            if self.handshake.can_restart(now) && self.may_restart_for_stale(now) {
                tracing::debug!(
                    "refused a handshake no newer than the last: a replay, or the peer's clock is \
                     behind; starting one instead"
                );
                self.initiate_handshake(endpoint, now, out);
            }
            return;
        }
        let packet = self
            .handshake
            .respond(handshake, endpoint, &self.config, now);
        if let Some(packet) = packet {
            self.answered(endpoint);
            self.unknown_sessions_until = now + SESSION_LIFETIME;
            out.queue_to_peer(self.config.id, [packet]);
        }
    }

    #[tracing::instrument(skip_all, fields(now, peer_id = ?self.config.id))]
    fn handshake_timeout(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut EventResult,
    ) {
        self.check_invariants(now);

        match self.handshake.timeout(endpoint, &self.config, now) {
            Ok(packet) => {
                self.no_handshake_on_next_send(endpoint);
                endpoint.health_changes.add();
                out.queue_to_peer(self.config.id, [packet]);
            }
            Err(TimeoutError::WrongHandshakeState) => {}
            Err(TimeoutError::HandshakeTimeout) => {
                tracing::warn!("timeout while waiting for handshake response");
                self.drop_waiting_for_session();
                self.health.handshake_failed = Some(now);
                endpoint.health_changes.add();
            }
        }
    }

    fn send_keepalive(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut EventResult,
    ) {
        // First, because otherwise no other one would ever be scheduled.
        self.keepalive = None;
        let Some(packet) = self.session.send_keepalive(now) else {
            tracing::trace!("send keepalive: session expired, skipping");
            self.send_another_keepalive = false;
            return;
        };
        out.queue_to_peer(self.config.id, [packet]);

        if self.send_another_keepalive {
            self.schedule_keepalive(&mut endpoint.scheduler, now);
            self.send_another_keepalive = false;
        }
    }

    fn cleanup_expired(&mut self, now: Instant) {
        self.check_invariants(now);
        self.session.cleanup_expired(now);
        self.handshake.cleanup_expired(now);
        // We may have packets queued that were waiting on session confirmation from the initiator.
        if !self.handshake.is_active() {
            self.drop_waiting_for_session();
        }
    }

    fn shutdown(&mut self) {
        // TODO: should this just be a Drop impl instead of an explicit shutdown that leaves a moribund value?
        self.session.deactivate();
        self.handshake.abandon();
        self.keepalive = None;
        self.no_answer = None;
    }

    #[tracing::instrument(skip_all, level = "trace", fields(now, peer_id = ?self.config.id))]
    fn maybe_start_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut impl QueueToPeer,
    ) {
        if self.handshake.may_complete(now) {
            tracing::trace!("handshake is already in flight, bail");
            return;
        }

        if !self.session.needs_rotation(now) {
            tracing::trace!("session does not need new handshake");
            return;
        }

        self.initiate_handshake(endpoint, now, out);
    }

    /// Start a handshake because the peer sends data for a session that we don't have: we have
    /// restarted, and it doesn't know yet. Not in Go, where the peer only notices after its own
    /// timeouts, which takes 5 s or more. Only as long as the peer's session from before can last, so
    /// that who sends from the peer's address can't cause it forever. Only without a session of our own, nor a handshake in
    /// flight, at most once per [`UNKNOWN_SESSION_HANDSHAKE_INTERVAL`], and only once the peer has
    /// sent such data for [`UNKNOWN_SESSION_GRACE`].
    ///
    /// The initiation goes back where the data came from: just after a restart, there may be no
    /// route to the peer yet.
    fn handshake_for_unknown_session(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut RecvResult,
    ) {
        if self.session.is_active(now) || self.handshake.may_complete(now) {
            return;
        }
        if now >= self.unknown_sessions_until {
            tracing::trace!("the peer can have no session from before any more, bail");
            return;
        }
        if self
            .unknown_session_handshake
            .is_some_and(|last| now < last + UNKNOWN_SESSION_HANDSHAKE_INTERVAL)
        {
            tracing::trace!("handshake for an unknown session started lately, bail");
            return;
        }

        // Data from longer ago says nothing about now.
        let since = *self.unknown_session_since.get_or_insert(now);
        if now >= since + UNKNOWN_SESSION_HANDSHAKE_INTERVAL {
            self.unknown_session_since = Some(now);
            return;
        }
        if now < since + UNKNOWN_SESSION_GRACE {
            return;
        }
        self.unknown_session_since = None;

        tracing::debug!("the peer sends for a session we don't have, starting a handshake");
        self.unknown_session_handshake = Some(now);
        self.answer_at_source = true;
        self.no_handshake_on_next_send(endpoint);
        let packet = self.handshake.initiate(endpoint, &self.config, now);
        endpoint.health_changes.add();
        out.to_source.push(packet);
    }

    /// Start a handshake although there is a session, because the peer may no longer have it.
    fn restart_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut impl QueueToPeer,
    ) {
        if self.handshake.can_restart(now) {
            self.initiate_handshake(endpoint, now, out);
        }
    }

    fn initiate_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        now: Instant,
        out: &mut impl QueueToPeer,
    ) {
        self.no_handshake_on_next_send(endpoint);
        self.answer_at_source = false;
        let packet = self.handshake.initiate(endpoint, &self.config, now);
        endpoint.health_changes.add();
        out.queue_to_peer(self.config.id, [packet]);
    }

    /// Keeps `packets` for when there is a way to the peer: unsealed, in the queue that holds data during a
    /// handshake, with its limits.
    fn hold(&mut self, endpoint: &EndpointState, packets: Vec<PacketMut>, now: Instant) {
        self.queue.append(packets);
        self.held_from(endpoint, now);
    }

    /// Notes that what is in the queue now waits for a way, not for a session, if it does.
    fn held_from(&mut self, endpoint: &EndpointState, now: Instant) {
        if self.held_since.is_none() && !self.queue.is_empty() {
            self.held_since = Some(now);
            endpoint.held_changes.add();
        }
    }

    /// Takes what is in the queue, whether it waited for a session or for a way.
    fn take_waiting(&mut self, endpoint: &EndpointState) -> Vec<PacketMut> {
        self.no_longer_held(endpoint);
        self.queue.drain()
    }

    /// Nothing waits for a way any more: the peer may be sent to without the endpoint again.
    fn no_longer_held(&mut self, endpoint: &EndpointState) {
        if self.held_since.take().is_some() {
            endpoint.held_changes.add();
            endpoint.sessions_changes.add();
        }
    }

    /// Drops what waits for a session that won't come. What waits for a way has its own time, see [`Self::release`].
    fn drop_waiting_for_session(&mut self) {
        if self.held_since.is_none() {
            self.queue.clear();
        }
    }

    /// Sends what waited for a way, now that there is one; or drops it, counted, once it waited
    /// [`HANDSHAKE_RETRY_TIMEOUT`]: as long as a handshake initiation waits.
    fn release(&mut self, endpoint: &mut EndpointState, now: Instant, out: &mut impl QueueToPeer) {
        let Some(since) = self.held_since else {
            return;
        };
        if now >= since + HANDSHAKE_RETRY_TIMEOUT {
            tracing::debug!(peer_id = ?self.config.id, "no way to the peer in time: what waited is dropped");
            self.no_longer_held(endpoint);
            self.queue.clear();
            return;
        }
        if self.no_way {
            return;
        }
        let mut packets = self.take_waiting(endpoint);
        tracing::debug!(peer_id = ?self.config.id, n_packets = packets.len(), "a way to the peer: what waited goes");
        if self.session.send(&mut packets, now).is_ok() {
            self.data_sent(&mut endpoint.scheduler, now);
            out.queue_to_peer(self.config.id, packets);
            return;
        }
        // The session ended meanwhile: they wait for a new one, as data does.
        self.queue.append(packets);
        self.maybe_start_handshake(endpoint, now, out);
    }

    fn check_invariants(&self, now: Instant) {
        if !cfg!(debug_assertions) {
            return;
        }
        assert!(
            self.held_since.is_none() || !self.queue.is_empty(),
            "peer {:?}: waits for a way with nothing to send",
            self.config.id
        );
        if !self.queue.is_empty() && self.held_since.is_none() {
            assert!(
                !self.session.is_active(now),
                "peer {:?}: packets in queue with active session",
                self.config.id
            );

            assert!(
                self.handshake.is_active(),
                "peer {:?}: packets in queue with no handshake in flight",
                self.config.id
            );
        }
    }
}

/// A WireGuard endpoint capable of communicating with multiple remote peers.
pub struct Endpoint {
    state: EndpointState,
    peers: HashMap<PeerId, Peer>,
    /// The peers' UDP addresses, to tell which peer sent data for a session that we don't have.
    peer_addresses: HashMap<SocketAddr, PeerId>,
    /// Addresses that proved to have a key, see [`Self::introduce`], with the key and when; at most
    /// [`MAX_INTRODUCTIONS`].
    introductions: HashMap<SocketAddr, (NodePublicKey, Instant)>,
    /// Handshakes of keys that are no peer's yet, see [`Self::answer_early`].
    early: EarlyHandshakes,
    /// The peers that were removed, at most [`MAX_REMOVED_PEERS`]. A restart forgets them.
    removed: HashMap<NodePublicKey, Removed>,
    /// The oldest handshake time taken from a peer that this endpoint has not heard from yet: when
    /// it started, so that handshakes recorded before a restart can't be repeated. A peer whose
    /// handshake is older, as when its clock is behind or this node's was ahead at start, gets a
    /// handshake from this node instead. Raised if the clock is stepped forward, see
    /// [`Endpoint::raise_clock_floor`].
    clock_floor: TAI64N,
    /// When this endpoint started, on the monotonic clock.
    started: Instant,
    /// What the queues of removed peers dropped, see [`Self::dropped_without_session`].
    removed_dropped: u64,
}

pub struct EndpointState {
    pub my_key: NodeKeyPair,

    pub my_cookie: MACReceiver,
    pub load: LoadDetector,
    pub limiter: RateLimiter,
    pub ids: IdMap,
    pub timestamps: TAI64NClock,
    pub scheduler: Scheduler<Event>,
    /// How often sessions began or ended, or peers went; see [`Endpoint::sessions_version`].
    pub sessions_changes: Changes,
    /// Goes up when the peers whose data waits for a way change, see [`Endpoint::held`].
    pub held_changes: Changes,
    /// How often a peer's health changed; see [`Endpoint::health_version`].
    pub health_changes: Changes,
}

impl From<NodeKeyPair> for EndpointState {
    fn from(my_key: NodeKeyPair) -> Self {
        let my_cookie = MACReceiver::new(&my_key.public);
        Self {
            my_key,
            my_cookie,
            load: LoadDetector::default(),
            limiter: RateLimiter::default(),
            ids: IdMap::default(),
            timestamps: TAI64NClock::default(),
            scheduler: Scheduler::default(),
            sessions_changes: Changes::default(),
            held_changes: Changes::default(),
            health_changes: Changes::default(),
        }
    }
}

impl EndpointState {
    /// Decide whether to process a handshake message, which is expensive.
    ///
    /// If we're under load, the sender may get a cookie instead. It proves the sender's address if
    /// the next attempt comes with it.
    #[must_use]
    fn admit(&mut self, packet: &[u8], from: Source, now: Instant, out: &mut RecvResult) -> bool {
        if !self.my_cookie.verify_mac1(packet) {
            tracing::debug!(?from, "dropping handshake message with invalid mac1");
            return false;
        }

        if !self.load.is_under_load(now) {
            return true;
        }

        if self.my_cookie.verify_mac2(packet, from, now) {
            let allowed = self.limiter.allow(from, now);
            tracing::debug!(
                ?from,
                allowed,
                "under load, got handshake message with a cookie"
            );
            return allowed;
        }

        if let Ok((header, _)) = HandshakeHeader::try_ref_from_prefix(packet)
            && let Some(reply) = self
                .my_cookie
                .create_reply(packet, header.sender_id, from, now)
        {
            tracing::debug!(
                ?from,
                "under load, replying to handshake message with a cookie"
            );
            out.to_source.push(PacketMut::from(reply.as_bytes()));
        }
        false
    }
}

impl Endpoint {
    /// Construct a new endpoint with the given keypair.
    pub fn new(my_key: NodeKeyPair) -> Self {
        Self {
            state: my_key.into(),
            peers: HashMap::new(),
            peer_addresses: HashMap::new(),
            introductions: HashMap::new(),
            early: EarlyHandshakes::default(),
            removed_dropped: 0,
            removed: HashMap::new(),
            clock_floor: TAI64N::from(SystemTime::now()),
            started: Instant::now(),
        }
    }

    /// Insert a peer if it doesn't exist, otherwise update the peer with the given `cfg.id`
    /// with the given config.
    ///
    /// Returns the old [`PeerConfig`] if there was one.
    ///
    /// A [`NodePublicKey`] identifies a peer, so if another one has the key in `cfg`, that one is
    /// removed. If the peer with `cfg.id` has another key, it is removed and added again, so that
    /// it keeps no state of the old key. Otherwise its session is kept.
    pub fn upsert_peer(&mut self, mut cfg: PeerConfig) -> Option<PeerConfig> {
        if let Some(other) = self.state.ids.get_by_nodekey(&cfg.key)
            && other != cfg.id
        {
            tracing::debug!(peer_id = ?cfg.id, ?other, "another peer had this node key");
            self.remove_peer(other);
        }

        match self.peers.get_mut(&cfg.id) {
            Some(peer) if peer.config.key == cfg.key => {
                core::mem::swap(&mut peer.config, &mut cfg);
                Some(cfg)
            }
            Some(_) => {
                // A new key is a different remote: nothing negotiated with the old key may survive
                // (MAC keys, sessions, cookies, timers, queued packets), so start from scratch.
                let old = self.take_peer(cfg.id);
                self.add_peer(cfg);
                old
            }
            None => {
                self.add_peer(cfg);
                None
            }
        }
    }

    fn add_peer(&mut self, cfg: PeerConfig) {
        self.state.ids.add_peer(cfg.id, &cfg.key);
        let (id, removed) = (cfg.id, self.removed.remove(&cfg.key));
        let last_seen = removed.as_ref().and_then(|removed| removed.last_seen);
        let mut peer = Peer::from(cfg);
        peer.session = Session::counted(self.state.sessions_changes.clone());
        if let Some(removed) = removed {
            peer.unknown_sessions_until = removed.unknown_sessions_until;
        }
        peer.handshake.last_seen_timestamp =
            Some(last_seen.map_or(self.clock_floor, |last_seen| {
                last_seen.max(self.clock_floor)
            }));
        peer.handshake.at_clock_floor =
            last_seen.is_none_or(|last_seen| last_seen < self.clock_floor);
        self.peers.insert(id, peer);
        // Its key is among the peers' now, which those who send without the lock must learn.
        self.state.sessions_changes.add();
    }

    fn take_peer(&mut self, id: PeerId) -> Option<PeerConfig> {
        let mut peer = self.peers.remove(&id)?;
        if peer.health(Instant::now()).is_some() {
            self.state.health_changes.add();
        }
        peer.shutdown();
        self.state.sessions_changes.add();
        peer.no_longer_held(&self.state);
        peer.queue.clear();
        self.removed_dropped += peer.queue.dropped();
        let key = peer.config.key;
        self.state.ids.remove_peer(&key);
        self.early.take(&key, Instant::now());
        let removed = Removed {
            // The clock floor is no handshake's time.
            last_seen: peer
                .handshake
                .last_seen_timestamp
                .filter(|_| !peer.handshake.at_clock_floor),
            unknown_sessions_until: peer.unknown_sessions_until,
        };
        self.removed.insert(key, removed);
        if self.removed.len() > MAX_REMOVED_PEERS {
            // Those that never had a handshake go first.
            let oldest = self.removed.iter().min_by_key(|(_, it)| it.last_seen);
            if let Some((&oldest, _)) = oldest {
                self.removed.remove(&oldest);
            }
        }
        Some(peer.config)
    }

    /// How many packets for peers were dropped so far as they had no session, or no way to the peer: those that
    /// didn't fit into a peer's queue while its handshake was going on or while it waited for a way, and those in it
    /// when the handshake failed, no way came in time (see [`Self::set_ways`]) or the peer was removed.
    pub fn dropped_without_session(&self) -> u64 {
        self.removed_dropped + self.peers.values().map(|p| p.queue.dropped()).sum::<u64>()
    }

    /// Remove the given peer.
    ///
    /// Returns whether the peer in question existed.
    pub fn remove_peer(&mut self, peer: PeerId) -> bool {
        self.take_peer(peer).is_some()
    }

    /// Set the UDP addresses that peers send from, as the netmap and the paths found to them tell.
    ///
    /// Data for a session that this endpoint doesn't have, from one of these addresses or through
    /// DERP from a peer's key, starts a handshake with that peer: it still has a session with us
    /// from before we restarted. Data from anywhere else is dropped, as before.
    ///
    /// So does an address that proved in the last 30 s to have a key that is a peer's by now: with a
    /// valid handshake initiation, or as [`Self::introduce`] was told.
    pub fn set_peer_addresses(&mut self, addresses: HashMap<SocketAddr, PeerId>) {
        self.peer_addresses = addresses
            .into_iter()
            .map(|(address, peer)| (plain(address), peer))
            .collect();
    }

    /// The peer that packets from `from` come from, if it is one that we know.
    fn peer_at(&self, from: Source, now: Instant) -> Option<PeerId> {
        match from {
            // DERP servers vouch for the sender's key.
            Source::Derp(key) => self.state.ids.get_by_nodekey(&key),
            Source::Udp(addr) => {
                let addr = plain(addr);
                self.peer_addresses.get(&addr).copied().or_else(|| {
                    let (key, at) = self.introductions.get(&addr)?;
                    (now < *at + INTRODUCTION_TIMEOUT)
                        .then(|| self.state.ids.get_by_nodekey(key))
                        .flatten()
                })
            }
            Source::Other => None,
        }
    }

    /// Remember that whoever sends from `from` proved to have `key`, with a handshake initiation
    /// before the key was a peer's, or in another way that the caller has checked.
    ///
    /// For 30 s, data from there for a session that this endpoint doesn't have counts as that
    /// peer's, see [`Self::set_peer_addresses`]. Only UDP addresses are remembered.
    pub fn introduce(&mut self, from: Source, key: NodePublicKey, now: Instant) {
        let Source::Udp(addr) = from else {
            return;
        };
        self.introductions
            .retain(|_, (_, at)| now < *at + INTRODUCTION_TIMEOUT);
        let addr = plain(addr);
        if self.introductions.len() >= MAX_INTRODUCTIONS && !self.introductions.contains_key(&addr)
        {
            let oldest = self.introductions.iter().min_by_key(|(_, (_, at))| *at);
            if let Some((&oldest, _)) = oldest {
                self.introductions.remove(&oldest);
            }
        }
        self.introductions.insert(addr, (key, now));
    }

    /// Starts a new handshake together with the next packets that are sent to the peer, if there is a session.
    ///
    /// For when the peer may have restarted, so that it no longer has the session. The session stays in use until the
    /// handshake completes. Less than 5 s after the last handshake message to the peer, this waits for later packets.
    pub fn handshake_on_next_send(&mut self, peer: PeerId) {
        if let Some(peer) = self.peers.get_mut(&peer)
            && peer.session.is_some()
        {
            peer.handshake_on_next_send = true;
            // It isn't sent to without the endpoint any more.
            self.state.sessions_changes.add();
        }
    }

    /// Whether `initiation` is the last handshake initiation sent to `peer`, and its answer is still waited for:
    /// sending it again then is no new handshake, only the same message once more.
    pub fn awaits_answer_to(&self, peer: PeerId, initiation: &[u8]) -> bool {
        if !crate::messages::is_handshake_initiation(initiation) {
            return false;
        }
        let Ok((header, _)) = HandshakeHeader::try_ref_from_prefix(initiation) else {
            return false;
        };
        self.peers
            .get(&peer)
            .is_some_and(|peer| peer.handshake.awaits_answer_to(header.sender_id))
    }

    /// Send packets to peers, sealed at once.
    pub fn send(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        let mut ret = self.send_later(now, packets);
        for (peer, job) in core::mem::take(&mut ret.sealing) {
            // The data goes ahead of the handshake messages that sending it started.
            let queued = ret.to_peers.entry(peer).or_default();
            let started = core::mem::replace(queued, job.seal());
            queued.extend(started);
        }
        ret
    }

    /// Send packets to peers. The data comes back in [`SendResult::sealing`], with its nonces, to be
    /// sealed by the caller, perhaps on other threads.
    pub fn send_later(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        let mut ret = SendResult::default();
        for (peer_id, packets) in packets {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                tracing::warn!(?peer_id, "no peer stored for id");
                continue;
            };

            tracing::debug!(
                ?peer_id,
                n_packets = packets.len(),
                "processing send packets"
            );

            peer.send(&mut self.state, packets, now, &mut ret);
        }
        ret
    }

    /// Receive packets from peers, which all came from the given address, opened at once.
    pub fn recv(
        &mut self,
        now: Instant,
        from: Source,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> RecvResult {
        let mut ret = self.recv_later(now, from, packets);
        let opened = core::mem::take(&mut ret.opening)
            .into_iter()
            .map(|(peer, job)| (peer, job.open()));
        self.commit(now, opened, &mut ret);
        ret
    }

    /// Lets through what was opened of [`RecvResult::opening`], in the order that it was received:
    /// what the sessions it was for still take. Only then does anything follow from it.
    pub fn commit(
        &mut self,
        now: Instant,
        opened: impl IntoIterator<Item = (PeerId, Opened)>,
        out: &mut RecvResult,
    ) {
        for (peer_id, opened) in opened {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                tracing::debug!(?peer_id, "opened for a peer that has gone");
                continue;
            };
            peer.commit(&mut self.state, opened, now, out);
        }
    }

    /// Receive packets from peers, which all came from the given address. Data for live sessions
    /// comes back in [`RecvResult::opening`], to be opened by the caller, perhaps on other threads,
    /// and then passed to [`Self::commit`].
    pub fn recv_later(
        &mut self,
        now: Instant,
        from: Source,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> RecvResult {
        let mut ret = RecvResult::default();

        let session_of = |packet: &PacketMut| {
            u32::from(
                Message::try_from(packet.as_ref())
                    .ok()
                    .and_then(|message| message.receiver_id())
                    .unwrap_or_default(),
            )
        };
        // A batch is usually all for one session: then it stays as it is, without a vector per session.
        let packets: Vec<PacketMut> = packets.into_iter().collect();
        let mut packets = match packets.first().map(session_of) {
            Some(id) if packets.iter().all(|packet| session_of(packet) == id) => {
                HashMap::from([(id, packets)])
            }
            _ => packets.into_iter().into_group_map_by(session_of),
        };

        let handshakes = packets.remove(&0).unwrap_or_default();
        if !handshakes.is_empty() {
            tracing::trace!(n = handshakes.len(), "processing handshakes");
        }

        for packet in handshakes {
            self.process_one_handshake(packet, from, now, &mut ret);
        }

        tracing::trace!(n = packets.len(), "processing packets");

        for (session_id, packets) in packets {
            let session_id = session_id.into();

            let Some(peer_id) = self.state.ids.get_by_session_id(&session_id) else {
                tracing::debug!(?session_id, "session not found");
                let data = packets.iter().any(|packet| {
                    matches!(
                        Message::try_from(packet.as_ref()),
                        Ok(Message::TransportDataHeader(_))
                    )
                });
                if data
                    && let Some(peer_id) = self.peer_at(from, now)
                    && let Some(peer) = self.peers.get_mut(&peer_id)
                {
                    peer.handshake_for_unknown_session(&mut self.state, now, &mut ret);
                }
                continue;
            };
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                tracing::warn!(?peer_id, "no peer found");
                continue;
            };

            peer.recv(&mut self.state, session_id, packets, from, now, &mut ret);
        }

        ret
    }

    fn process_one_handshake(
        &mut self,
        packet: PacketMut,
        from: Source,
        now: Instant,
        out: &mut RecvResult,
    ) {
        if !matches!(
            Message::try_from(packet.as_ref()),
            Ok(Message::HandshakeInitiation)
        ) {
            tracing::debug!("dropping invalid packet");
            return;
        }

        if !self.state.admit(packet.as_ref(), from, now, out) {
            return;
        }

        // These aren't errors on our side: anyone who can reach us can send such packets.
        let Some(handshake) = ReceivedHandshake::new(packet, &self.state.my_key) else {
            tracing::debug!("parsing received handshake failed");
            return;
        };

        let Some(peer_id) = self.state.ids.get_by_nodekey(&handshake.peer_static()) else {
            tracing::debug!(peer_key = %handshake.peer_static(), "no peer id stored for peer's key");
            self.introduce(from, handshake.peer_static(), now);
            self.early.keep(handshake, from, now);
            return;
        };
        self.answer_handshake(peer_id, handshake, now, out);
    }

    /// The peers that sent a handshake before they were peers, which [`Self::answer_early`] answers.
    pub fn early_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.early
            .keys()
            .filter_map(|key| self.state.ids.get_by_nodekey(key))
    }

    /// The keys that sent a handshake before they were peers, and where each came from: for an answer to go back
    /// there while there is no other way to the peer, as for a handshake that comes once it is a peer.
    pub fn early_sources(&self) -> impl Iterator<Item = (&NodePublicKey, Source)> + '_ {
        self.early.sources()
    }

    /// Answers the last handshake of a peer that came before it was a peer, if that was so lately that the peer still
    /// waits for the answer. It is checked as one that comes now.
    ///
    /// To be called when the peer has been added and can be reached. It is dropped if the peer is removed before.
    pub fn answer_early(&mut self, peer: PeerId, now: Instant) -> EventResult {
        let mut out = EventResult::default();
        if let Some(key) = self.peer_key(peer)
            && let Some(handshake) = self.early.take(&key, now)
        {
            tracing::debug!(peer_id = ?peer, "answering a handshake from before the peer was known");
            self.answer_handshake(peer, handshake, now, &mut out);
        }
        out
    }

    fn answer_handshake(
        &mut self,
        peer_id: PeerId,
        handshake: ReceivedHandshake,
        now: Instant,
        out: &mut impl QueueToPeer,
    ) {
        let floor = self.raise_clock_floor();
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::error!(?peer_id, "no peer entry for peer id");
            return;
        };
        if peer.handshake.at_clock_floor {
            peer.handshake.last_seen_timestamp =
                peer.handshake.last_seen_timestamp.max(Some(floor));
        }

        peer.respond_to_handshake(&mut self.state, handshake, now, out)
    }

    /// Raise the clock floor to when this endpoint started by the clock as it is now, and return
    /// it: if the clock was behind at start and has since been set right, the floor follows.
    fn raise_clock_floor(&mut self) -> TAI64N {
        // The monotonic clock is not stepped: the time since start is right whatever the wall
        // clock did meanwhile.
        if let Some(started) = SystemTime::now().checked_sub(self.started.elapsed()) {
            self.clock_floor = self.clock_floor.max(TAI64N::from(started));
        }
        self.clock_floor
    }

    /// Dispatch time-based events that are due to occur at or before the given instant.
    ///
    /// Use [`Endpoint::next_event`] to know when to call dispatch_events. It is inefficient but
    /// harmless to call it more frequently than specified by [`Endpoint::next_event`].
    pub fn dispatch_events(&mut self, now: Instant) -> EventResult {
        let mut out = EventResult::default();
        for event in self.state.scheduler.dispatch(now) {
            match event {
                Event::HandshakeTimeout(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.handshake_timeout(&mut self.state, now, &mut out);
                }
                Event::MaybeSendKeepalive(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.send_keepalive(&mut self.state, now, &mut out);
                }
                Event::NoAnswer(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    tracing::debug!(?peer_id, "no answer, starting a new handshake");
                    peer.no_answer = None;
                    if !core::mem::replace(&mut peer.silent, true) {
                        self.state.health_changes.add();
                    }
                    peer.restart_handshake(&mut self.state, now, &mut out);
                }
                Event::ExpireSession(peer_id) => {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        continue;
                    };
                    peer.cleanup_expired(now);
                }
            }
        }
        out
    }

    /// Returns the next time range in which [`Endpoint::dispatch_events`] should next be called to
    /// dispatch events.
    ///
    /// [`Endpoint::dispatch_events`] should be called at some point in the returned [`TimeRange`]
    /// to keep the wireguard state machine functioning correctly.
    ///
    /// See [`Scheduler::next_dispatch_range`] for additional details.
    pub fn next_event(&self) -> Option<TimeRange> {
        self.state.scheduler.next_dispatch_range()
    }

    /// A number that changes whenever a session begins or ends, a peer comes or goes, or a handshake starts or
    /// stops waiting for the next data, so whenever [`Self::recv_keys`], [`Self::fast_senders`] or
    /// [`Self::peer_keys`] may give something else but for time passing. Cheap: to tell whether they must be
    /// asked again.
    pub fn sessions_version(&self) -> u64 {
        self.state.sessions_changes.count()
    }

    /// How the tunnel to each peer is doing that has a session or a handshake under way, or whose last handshake
    /// failed. Nothing is said about the others.
    pub fn peer_health(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (PeerId, NodePublicKey, Health)> + '_ {
        self.peers.iter().filter_map(move |(id, peer)| {
            peer.health(now)
                .map(|health| (*id, peer.config.key, health))
        })
    }

    /// A number that goes up when what [`Self::peer_health`] tells of a peer changes in a way that matters: a handshake
    /// starts, is repeated, completes or is given up; nothing has come back for 15 s, or something does again after
    /// that; or the peer goes. It doesn't with each packet, nor when a session ends with its time. Cheap to ask.
    pub fn health_version(&self) -> u64 {
        self.state.health_changes.count()
    }

    /// Each peer's key.
    pub fn peer_keys(&self) -> impl Iterator<Item = (PeerId, NodePublicKey)> + '_ {
        self.peers.iter().map(|(id, peer)| (*id, peer.config.key))
    }

    /// For each peer to which data may be sent without the endpoint for a while: its key, what reserves the
    /// nonces, and until when. Till then, sending to it takes nothing but nonces: there is a live session,
    /// not due for a new one, and no handshake waits to be started. What else sending does, such as the
    /// timer that waits for an answer, follows with [`Self::sent_later`], which must be called soon after.
    /// Anything that changes a peer, its sessions or its handshakes may end that sooner: ask again then.
    pub fn fast_senders(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (PeerId, NodePublicKey, Sender, Until)> + '_ {
        self.peers.iter().filter_map(move |(id, peer)| {
            let (sender, until) = peer.sender(now)?;
            Some((*id, peer.config.key, sender, until))
        })
    }

    /// Tells which peers there is a way to, a path or DERP. Data for a peer without one, that a session could seal,
    /// waits unsealed, in the queue that holds data during a handshake and with its limits, rather than being sealed
    /// for nowhere: see [`Self::held`] and [`Self::release_held`]. Every peer has a way until this says otherwise.
    pub fn set_ways(&mut self, has_way: impl Fn(PeerId) -> bool) {
        for (id, peer) in &mut self.peers {
            let no_way = !has_way(*id);
            if peer.no_way != no_way {
                peer.no_way = no_way;
                // Sending without the endpoint starts or stops: see `Peer::sender`.
                self.state.sessions_changes.add();
            }
        }
    }

    /// The peers whose data waits for a way, see [`Self::set_ways`], and since when.
    pub fn held(&self) -> impl Iterator<Item = (PeerId, Instant)> + '_ {
        self.peers
            .iter()
            .filter_map(|(id, peer)| Some((*id, peer.held_since?)))
    }

    /// A number that goes up when [`Self::held`] changes. Cheap to ask.
    pub fn held_version(&self) -> u64 {
        self.state.held_changes.count()
    }

    /// Sends the data that waited for a way to `peer`, if there is one now, sealed; or, once it has waited
    /// [`HANDSHAKE_RETRY_TIMEOUT`], drops it, counted in [`Self::dropped_without_session`].
    pub fn release_held(&mut self, peer: PeerId, now: Instant) -> EventResult {
        let mut out = EventResult::default();
        if let Some(p) = self.peers.get_mut(&peer) {
            p.release(&mut self.state, now, &mut out);
        }
        out
    }

    /// What [`Self::send`] does besides reserving nonces, for data that was sent to `peer` with what
    /// [`Self::fast_senders`] gave, first at `first` and last at `last`: the timer that waits for an answer,
    /// and the handshakes that are due.
    pub fn sent_later(
        &mut self,
        peer: PeerId,
        (first, last): (Instant, Instant),
        now: Instant,
    ) -> SendResult {
        let mut out = SendResult::default();
        if let Some(p) = self.peers.get_mut(&peer) {
            p.sent_later(&mut self.state, (first, last), now, &mut out);
        }
        out
    }

    /// What opens the data of each session that may receive, with its peer, for opening without the endpoint.
    /// Sessions that end don't take back what was handed out: [`Self::commit`] drops what was opened for them.
    pub fn recv_keys(&self) -> impl Iterator<Item = (PeerId, RecvKey)> + '_ {
        self.peers
            .iter()
            .flat_map(|(id, peer)| peer.session.recv_keys().map(move |key| (*id, key)))
    }

    /// Return the node key for the selected peer.
    pub fn peer_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let peer = self.peers.get(&id)?;
        Some(peer.config.key)
    }

    /// Return the peer id that has the selected node key.
    pub fn peer_id(&self, key: NodePublicKey) -> Option<PeerId> {
        self.state.ids.get_by_nodekey(&key)
    }
}

trait QueueToPeer {
    fn queue_to_peer(&mut self, peer: PeerId, packets: impl IntoIterator<Item = PacketMut>);
}

/// The outcome of attempting to send packets to peers.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct SendResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
    /// Data to be sealed and then sent, from [`Endpoint::send_later`]; in the order of its nonces for
    /// each peer.
    pub sealing: Vec<(PeerId, SealJob)>,
}

impl QueueToPeer for SendResult {
    fn queue_to_peer(&mut self, peer: PeerId, packets: impl IntoIterator<Item = PacketMut>) {
        self.to_peers.entry(peer).or_default().extend(packets);
    }
}

/// The outcome of processing received packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct RecvResult {
    /// Valid packets from peers to be delivered locally.
    pub to_local: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to be sent back to the address that the received packets came from.
    ///
    /// Their sender isn't known to be a peer.
    pub to_source: Vec<PacketMut>,
    /// Data to be opened and then passed to [`Endpoint::commit`], from [`Endpoint::recv_later`].
    pub opening: Vec<(PeerId, OpenJob)>,
}

impl RecvResult {
    fn queue_to_local(&mut self, peer: PeerId, packets: impl IntoIterator<Item = PacketMut>) {
        let packets = packets.into_iter();
        let queued = self.to_local.entry(peer).or_default();
        // Room for all, as a filter's lower bound of none would grow it a packet at a time.
        queued.reserve(packets.size_hint().0);
        queued.extend(packets.filter(|p| !p.is_empty()));
    }
}

impl QueueToPeer for RecvResult {
    fn queue_to_peer(&mut self, peer: PeerId, packets: impl IntoIterator<Item = PacketMut>) {
        self.to_peers.entry(peer).or_default().extend(packets);
    }
}

/// The outcome of processing an Event.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct EventResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
}

impl QueueToPeer for EventResult {
    fn queue_to_peer(&mut self, peer: PeerId, packets: impl IntoIterator<Item = PacketMut>) {
        self.to_peers.entry(peer).or_default().extend(packets);
    }
}

/// An event that Endpoint needs to know about.
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Copy, Clone)]
pub enum Event {
    /// Didn't receive a response to a handshake initiation.
    HandshakeTimeout(PeerId),
    /// Send a keepalive packet, if there was no recent outgoing traffic.
    MaybeSendKeepalive(PeerId),
    /// Sent data, but got nothing back from the peer since.
    NoAnswer(PeerId),
    /// Clean up expired session state.
    ExpireSession(PeerId),
}

#[cfg(test)]
mod tests {
    use zerocopy::TryFromBytes;

    use super::*;
    #[cfg(feature = "classical-fallback")]
    use crate::messages::{
        ClassicalInitiation as TestInitiation, ClassicalResponse as TestResponse,
    };
    #[cfg(not(feature = "classical-fallback"))]
    use crate::messages::{HybridInitiation as TestInitiation, HybridResponse as TestResponse};
    use crate::{
        config::PeerConfig,
        early::MAX_EARLY,
        handshake::{HANDSHAKE_FAILURE_TIMEOUT, HANDSHAKE_RETRY_TIMEOUT},
        load::MAX_WAITING_HANDSHAKES,
        messages::{HybridInitiation, HybridResponse, TransportDataHeader},
    };

    /// Matches different shapes of packets.
    #[derive(Clone)]
    enum PacketMatcher {
        /// Packet must be byte for byte identical to an expected packet.
        Exact(PacketMut),
        /// Packet must have the right size for a handshake initiation message, of the type that
        /// [`PeerConfig::new`] asks for.
        HandshakeInitiation,
        /// Packet must have the right size for a handshake response message.
        HandshakeResponse,
        /// Packet must have the right size for a hybrid handshake initiation message, and be marked
        /// as a repeated attempt or not.
        HybridInitiation { is_retry: bool },
        /// Packet must have the right size for a hybrid handshake response message, and be marked as
        /// the answer to a repeated attempt or not.
        HybridResponse { is_retry: bool },
        /// Packet must have the right size for a cookie reply message.
        CookieReply,
        /// Packet must be large enough to potentially be an encrypted transport data message.
        TransportData,
    }

    impl PacketMatcher {
        fn assert_matches(&self, packet: &PacketMut) {
            match self {
                PacketMatcher::Exact(want) => assert_eq!(want, packet),
                PacketMatcher::HandshakeInitiation => {
                    TestInitiation::try_ref_from_bytes(packet.as_ref()).unwrap();
                }
                PacketMatcher::HandshakeResponse => {
                    TestResponse::try_ref_from_bytes(packet.as_ref()).unwrap();
                }
                PacketMatcher::HybridInitiation { is_retry } => {
                    let init = HybridInitiation::try_ref_from_bytes(packet.as_ref()).unwrap();
                    assert_eq!(init.flags.is_retry(), *is_retry);
                }
                PacketMatcher::HybridResponse { is_retry } => {
                    let resp = HybridResponse::try_ref_from_bytes(packet.as_ref()).unwrap();
                    assert_eq!(resp.flags.is_retry(), *is_retry);
                }
                PacketMatcher::CookieReply => {
                    crate::messages::CookieReply::try_ref_from_bytes(packet.as_ref()).unwrap();
                }
                PacketMatcher::TransportData => {
                    TransportDataHeader::try_ref_from_prefix(packet.as_ref()).unwrap();
                }
            }
        }
    }

    impl From<PacketMut> for PacketMatcher {
        fn from(v: PacketMut) -> Self {
            PacketMatcher::Exact(v)
        }
    }

    /// Create a test packet consisting of four copies of the given byte.
    pub fn packet(v: u8) -> PacketMut {
        PacketMut::from(vec![v; 4])
    }

    /// A clock that creates instants relative to an arbitrary start point.
    struct TestClock {
        start: Instant,
    }

    impl TestClock {
        pub fn new() -> Self {
            Self {
                start: Instant::now(),
            }
        }

        /// Return an instant that is the given number of seconds after the arbitrary epoch.
        pub fn at(&self, secs: u64) -> Instant {
            self.start + Duration::from_secs(secs)
        }
    }

    /// Test helper for a pair of endpoints configured to talk to each other.
    ///
    /// As the endpoints send and receive traffic, the helper keeps track of what
    /// packets are currently "on the wire" between the peers in each direction, as well
    /// as the cleartext packets that have been delivered locally to each endpoint.
    ///
    /// Assertion helpers let tests inspect the packets on the wire that have not yet
    /// been received by the destination peer, as well as the post-decryption delivered
    /// packets.
    struct EndpointPair {
        a: Endpoint,
        b: Endpoint,

        a_to_b: Vec<PacketMut>,
        b_to_a: Vec<PacketMut>,

        received_at_a: Vec<PacketMut>,
        received_at_b: Vec<PacketMut>,
    }

    impl EndpointPair {
        pub fn new() -> Self {
            let key_a = NodeKeyPair::random();
            let key_b = NodeKeyPair::random();
            let mut a = Endpoint::new(key_a.clone());
            let mut b = Endpoint::new(key_b.clone());
            let psk = rand::random();
            assert!(
                a.upsert_peer(PeerConfig::new(PeerId(1), key_b.public, psk))
                    .is_none()
            );
            assert!(
                b.upsert_peer(PeerConfig::new(PeerId(1), key_a.public, psk))
                    .is_none()
            );
            Self {
                a,
                b,
                a_to_b: Vec::new(),
                b_to_a: Vec::new(),
                received_at_a: Vec::new(),
                received_at_b: Vec::new(),
            }
        }

        /// Set the type of handshake that A and B use with each other.
        pub fn set_hybrid(&mut self, a: bool, b: bool) {
            for (endpoint, hybrid) in [(&mut self.a, a), (&mut self.b, b)] {
                let peer = &endpoint.peers[&PeerId(1)].config;
                let mut config = PeerConfig::new(peer.id, peer.key, peer.psk);
                config.hybrid = hybrid;
                endpoint.upsert_peer(config);
            }
        }

        fn send(
            now: Instant,
            sender: &mut Endpoint,
            packets: impl IntoIterator<Item = PacketMut>,
            out: &mut Vec<PacketMut>,
        ) {
            let id = PeerId(1);
            let mut acts = sender.send(now, HashMap::from([(id, packets.into_iter().collect())]));
            match acts.to_peers.len() {
                0 => (),
                1 => {
                    out.extend(acts.to_peers.remove(&id).unwrap());
                }
                _ => panic!(
                    "got packets for {} peers, expected 0 or 1",
                    acts.to_peers.len()
                ),
            }
        }

        fn recv(
            now: Instant,
            receiver: &mut Endpoint,
            packets: &mut Vec<PacketMut>,
            to_local: &mut Vec<PacketMut>,
            to_peer: &mut Vec<PacketMut>,
        ) {
            let id = PeerId(1);
            let mut acts = receiver.recv(now, Source::Other, std::mem::take(packets));
            to_peer.extend(acts.to_source);
            match acts.to_peers.len() {
                0 => (),
                1 => to_peer.extend(acts.to_peers.remove(&id).unwrap()),
                _ => panic!(
                    "got packets for {} peers, expected 1 or 0",
                    acts.to_peers.len()
                ),
            }
            match acts.to_local.len() {
                0 => (),
                1 => to_local.extend(acts.to_local.remove(&id).unwrap()),
                _ => panic!(
                    "got packets from {} peers, expected 0 or 1",
                    acts.to_local.len()
                ),
            }
        }

        fn assert_packets<T: Into<PacketMatcher>>(
            packets: &[PacketMut],
            matchers: impl IntoIterator<Item = T>,
        ) {
            let matchers = matchers.into_iter();
            assert_eq!(packets.len(), matchers.size_hint().0);
            for (packet, matcher) in packets.iter().zip(matchers) {
                matcher.into().assert_matches(packet);
            }
        }

        fn events(now: Instant, ep: &mut Endpoint, to_peer: &mut Vec<PacketMut>) {
            let id = PeerId(1);
            let mut acts = ep.dispatch_events(now);
            match acts.to_peers.len() {
                0 => (),
                1 => to_peer.extend(acts.to_peers.remove(&id).unwrap()),
                _ => panic!(
                    "got packets for {} peers, expected 1 or 0",
                    acts.to_peers.len()
                ),
            }
        }

        /// Send cleartext packets from endpoint A to endpoint B.
        ///
        /// This may result in the queuing of encrypted packets from A to B, which can be
        /// inspected with [`EndpointPair::assert_a_to_b`].
        pub fn send_from_a(&mut self, now: Instant, packets: impl IntoIterator<Item = PacketMut>) {
            EndpointPair::send(now, &mut self.a, packets, &mut self.a_to_b);
        }

        /// Send cleartext packets from endpoint B to endpoint A.
        ///
        /// This may result in the queuing of encrypted packets from B to A, which can be
        /// inspected with [`EndpointPair::assert_b_to_a`].
        pub fn send_from_b(&mut self, now: Instant, packets: impl IntoIterator<Item = PacketMut>) {
            EndpointPair::send(now, &mut self.b, packets, &mut self.b_to_a);
        }

        /// Deliver all queued packets in transit from B to A.
        ///
        /// This may result in the queuing of encrypted packets from A to B, which can be inspected
        /// with [`EndpointPair::assert_a_to_b`], as well as locally delivered cleartext which can
        /// be inspected with [`EndpointPair::assert_recieved_at_a`].
        pub fn recv_at_a(&mut self, now: Instant) {
            EndpointPair::recv(
                now,
                &mut self.a,
                &mut self.b_to_a,
                &mut self.received_at_a,
                &mut self.a_to_b,
            );
        }

        /// Deliver all queued packets in transit from A to B.
        ///
        /// This may result in the queuing of encrypted packets from B to A, which can be inspected
        /// with [`EndpointPair::assert_b_to_a`], as well as locally delivered cleartext which can
        /// be inspected with [`EndpointPair::assert_recieved_at_b`].
        pub fn recv_at_b(&mut self, now: Instant) {
            EndpointPair::recv(
                now,
                &mut self.b,
                &mut self.a_to_b,
                &mut self.received_at_b,
                &mut self.b_to_a,
            );
        }

        /// Process pending events at A.
        ///
        /// This may result in the queuing of encrypted packets from A to B, which can be inspected
        /// with [`EndpointPair::assert_a_to_b`].
        pub fn event_a(&mut self, now: Instant) {
            EndpointPair::events(now, &mut self.a, &mut self.a_to_b);
        }

        /// Process pending events at B.
        ///
        /// This may result in the queuing of encrypted packets from B to A, which can be inspected
        /// with [`EndpointPair::assert_b_to_a`].
        pub fn event_b(&mut self, now: Instant) {
            EndpointPair::events(now, &mut self.b, &mut self.b_to_a);
        }

        /// Drop in-flight packets from A to B.
        pub fn drop_a_to_b(&mut self) {
            self.a_to_b.clear();
        }

        /// Drop in-flight packets from B to A.
        pub fn drop_b_to_a(&mut self) {
            self.b_to_a.clear();
        }

        /// Assert that packets currently in flight from A to B match the expected packet shapes.
        ///
        /// The inspection is non-destructive, in-flight packets will be delivered by the next call
        /// to [`EndpointPair::recv_at_b`].
        pub fn assert_a_to_b<T: Into<PacketMatcher>>(&self, packets: impl IntoIterator<Item = T>) {
            EndpointPair::assert_packets(&self.a_to_b, packets);
        }

        /// Assert that packets currently in flight from B to A match the expected packet shapes.
        ///
        /// The inspection is non-destructive, in-flight packets will be delivered by the next call
        /// to [`EndpointPair::recv_at_a`].
        pub fn assert_b_to_a<T: Into<PacketMatcher>>(&self, packets: impl IntoIterator<Item = T>) {
            EndpointPair::assert_packets(&self.b_to_a, packets);
        }

        /// Assert that data packets decrypted at A match the expected packet shapes.
        ///
        /// The receive queue is cleared upon inspection.
        pub fn assert_received_at_a<T: Into<PacketMatcher>>(
            &mut self,
            packets: impl IntoIterator<Item = T>,
        ) {
            EndpointPair::assert_packets(&self.received_at_a, packets);
            self.received_at_a.clear();
        }

        /// Assert that data packets decrypted at B match the expected packet shapes.
        ///
        /// The receive queue is cleared upon inspection.
        pub fn assert_received_at_b<T: Into<PacketMatcher>>(
            &mut self,
            packets: impl IntoIterator<Item = T>,
        ) {
            EndpointPair::assert_packets(&self.received_at_b, packets);
            self.received_at_b.clear();
        }
    }

    /// Assert that the given packet slice is empty.
    pub fn assert_no_packets(packets: &[PacketMut]) {
        assert_eq!(packets.len(), 0);
    }

    /// Put an endpoint under load, with handshakes from nodes that it doesn't know.
    fn flood(now: Instant, endpoint: &mut Endpoint, from: Source) -> RecvResult {
        let mut attacker = Endpoint::new(NodeKeyPair::random());
        let id = PeerId(1);
        attacker.upsert_peer(PeerConfig::new(id, endpoint.state.my_key.public, [0; 32]));
        let init = attacker
            .send(now, [(id, vec![packet(0)])])
            .to_peers
            .remove(&id)
            .unwrap()
            .remove(0);

        endpoint.recv(now, from, vec![init; MAX_WAITING_HANDSHAKES as usize * 2])
    }

    #[test]
    fn test_peers_can_connect_under_load() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();
        let attacker = Source::Udp("192.0.2.1:1".parse().unwrap());

        // Once B is under load, it stops processing the attacker's handshakes, and answers them
        // with cookies instead.
        let result = flood(t.at(0), &mut p.b, attacker);
        assert!(result.to_peers.is_empty());
        assert_eq!(result.to_source.len(), MAX_WAITING_HANDSHAKES as usize);

        // A gets a cookie as well, and only uses it in its next attempt.
        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.recv_at_b(t.at(0));
        p.assert_b_to_a([CookieReply]);
        p.recv_at_a(t.at(0));
        assert_no_packets(&p.a_to_b);

        flood(t.at(6), &mut p.b, attacker);
        p.event_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.assert_b_to_a([HandshakeResponse]);
        p.recv_at_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.assert_received_at_b([packet(1)]);

        // Established sessions don't notice the load.
        p.send_from_b(t.at(6), [packet(2)]);
        p.recv_at_a(t.at(6));
        p.assert_received_at_a([packet(2)]);
    }

    /// The side that started the handshake can be the one under load.
    #[test]
    fn test_responses_need_cookies_under_load() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.assert_b_to_a([HandshakeResponse]);
        flood(t.at(0), &mut p.a, Source::Other);
        p.recv_at_a(t.at(0));
        p.assert_a_to_b([CookieReply]);
        p.recv_at_b(t.at(0));
        assert_no_packets(&p.b_to_a);

        flood(t.at(6), &mut p.a, Source::Other);
        p.event_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.recv_at_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.assert_received_at_b([packet(1)]);
    }

    /// Cookies outlast the load that they were needed for.
    #[test]
    fn test_cookies_are_accepted_without_load() {
        let mut p = EndpointPair::new();
        let t = TestClock::new();

        flood(t.at(0), &mut p.b, Source::Other);
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.recv_at_a(t.at(0));

        p.event_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.recv_at_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.assert_received_at_b([packet(1)]);
    }

    #[test]
    fn test_hybrid_handshake() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        p.set_hybrid(true, true);
        let t = TestClock::new();

        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HybridInitiation { is_retry: false }]);
        p.recv_at_b(t.at(1));
        p.assert_b_to_a([HybridResponse { is_retry: false }]);
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        p.assert_received_at_b([packet(1)]);
        p.send_from_b(t.at(4), [packet(2)]);
        p.recv_at_a(t.at(5));
        p.assert_received_at_a([packet(2)]);
    }

    #[test]
    fn test_hybrid_retry_is_marked() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        p.set_hybrid(true, true);
        let t = TestClock::new();

        p.send_from_a(t.at(0), [packet(1)]);
        p.a_to_b.clear();
        p.event_a(t.at(10));
        p.assert_a_to_b([HybridInitiation { is_retry: true }]);
        p.recv_at_b(t.at(11));
        p.assert_b_to_a([HybridResponse { is_retry: true }]);
        p.recv_at_a(t.at(12));
        p.recv_at_b(t.at(13));
        p.assert_received_at_b([packet(1)]);
    }

    /// There is no fallback to the other handshake, and the peers can connect as soon as both agree.
    #[cfg(feature = "classical-fallback")]
    #[test]
    fn test_handshake_type_must_match() {
        for a_is_hybrid in [false, true] {
            let mut p = EndpointPair::new();
            p.set_hybrid(a_is_hybrid, !a_is_hybrid);
            let t = TestClock::new();

            p.send_from_a(t.at(0), [packet(1)]);
            p.recv_at_b(t.at(1));
            assert_no_packets(&p.b_to_a);

            p.set_hybrid(true, true);
            p.event_a(t.at(10));
            p.recv_at_b(t.at(11));
            p.recv_at_a(t.at(12));
            p.recv_at_b(t.at(13));
            p.assert_received_at_b([packet(1)]);
        }
    }

    /// Connect A and B, then restart B: it has the same key and peer, and no sessions.
    fn connected_then_b_restarts(t: &TestClock) -> EndpointPair {
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.recv_at_a(t.at(0));
        p.recv_at_b(t.at(0));
        p.assert_received_at_b([packet(1)]);
        p.received_at_b.clear();

        let peer = &p.b.peers[&PeerId(1)].config;
        let config = PeerConfig::new(peer.id, peer.key, peer.psk);
        p.b = Endpoint::new(p.b.state.my_key.clone());
        p.b.upsert_peer(config);
        p
    }

    /// Data for a session that the endpoint doesn't have, with a receiver ID of the sender's choice.
    fn data_for(session: u32) -> PacketMut {
        let mut bytes = vec![4, 0, 0, 0];
        bytes.extend(session.to_le_bytes());
        bytes.extend([0; 8 + 16]);
        PacketMut::from(bytes.as_slice())
    }

    #[test]
    fn a_restarted_endpoint_starts_the_handshake() {
        use PacketMatcher::*;

        let t = TestClock::new();
        let address: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        let key_a = |p: &EndpointPair| p.a.state.my_key.public;
        let sources: [fn(&EndpointPair, SocketAddr) -> Source; 2] = [
            |p, _| Source::Derp(p.a.state.my_key.public),
            |_, address| Source::Udp(address),
        ];
        for source in sources {
            let mut p = connected_then_b_restarts(&t);
            p.b.set_peer_addresses(HashMap::from([(address, PeerId(1))]));
            assert_ne!(key_a(&p), p.b.state.my_key.public);

            // A still has its session, and sends on it. B gives A a moment to start a handshake
            // by itself.
            p.send_from_a(t.at(9), [packet(2)]);
            let data = std::mem::take(&mut p.a_to_b);
            let almost = t.at(9) + UNKNOWN_SESSION_GRACE - Duration::from_millis(1);
            for now in [t.at(9), almost] {
                let acts = p.b.recv(now, source(&p, address), data.clone());
                assert!(acts.to_peers.is_empty() && acts.to_source.is_empty());
            }

            // Then B starts one, and sends it back where the data came from.
            p.send_from_a(t.at(10), [packet(2)]);
            p.assert_a_to_b([TransportData]);
            let acts =
                p.b.recv(t.at(10), source(&p, address), std::mem::take(&mut p.a_to_b));
            assert!(acts.to_peers.is_empty());
            p.b_to_a.extend(acts.to_source);
            p.assert_b_to_a([HandshakeInitiation]);

            // A answers, B confirms with a keepalive, also sent back where the answer came from,
            // and A's data gets through again.
            p.recv_at_a(t.at(10));
            p.assert_a_to_b([HandshakeResponse]);
            let response = std::mem::take(&mut p.a_to_b);
            let acts = p.b.recv(t.at(10), source(&p, address), response);
            assert!(acts.to_peers.is_empty());
            p.b_to_a.extend(acts.to_source);
            p.assert_b_to_a([TransportData]);
            p.recv_at_a(t.at(10));
            p.send_from_a(t.at(11), [packet(3)]);
            p.recv_at_b(t.at(11));
            p.assert_received_at_b([packet(3)]);
        }
    }

    /// Nobody but a known peer gets a handshake out of data for an unknown session.
    #[test]
    fn unknown_senders_get_no_handshake() {
        let t = TestClock::new();
        let mut p = connected_then_b_restarts(&t);
        p.b.set_peer_addresses(HashMap::from([(
            "192.0.2.1:41641".parse().unwrap(),
            PeerId(1),
        )]));
        p.send_from_a(t.at(10), [packet(2)]);
        let data = std::mem::take(&mut p.a_to_b);

        for from in [
            Source::Derp(NodeKeyPair::random().public),
            Source::Udp("192.0.2.1:41642".parse().unwrap()),
            Source::Udp("198.51.100.1:41641".parse().unwrap()),
            Source::Other,
        ] {
            for at in [10, 11] {
                let acts = p.b.recv(t.at(at), from, data.clone());
                assert!(acts.to_peers.is_empty(), "{from:?}");
                assert_no_packets(&acts.to_source);
                assert!(acts.to_local.is_empty());
            }
        }
    }

    /// A flood of data for unknown sessions from a known peer, or from its address, starts one
    /// handshake, and no more than one per interval.
    #[test]
    fn a_flood_from_a_peer_starts_one_handshake() {
        let t = TestClock::new();
        let mut p = connected_then_b_restarts(&t);
        let from = Source::Derp(p.a.state.my_key.public);
        let handshakes = |p: &mut EndpointPair, at: u64| -> usize {
            let flood = (0..1000).map(|_| data_for(rand::random::<u32>() | 1));
            let acts = p.b.recv(t.at(at), from, flood.collect::<Vec<_>>());
            assert!(acts.to_peers.is_empty());
            acts.to_source.len()
        };

        assert_eq!(handshakes(&mut p, 10), 0);
        assert_eq!(handshakes(&mut p, 11), 1);
        // While that handshake is in flight, nothing more.
        for at in 12..15 {
            assert_eq!(handshakes(&mut p, at), 0, "at {at} s");
        }
        // Even once it is given up, not before the interval of 5 s is over.
        p.b.peers.get_mut(&PeerId(1)).unwrap().handshake.abandon();
        assert_eq!(handshakes(&mut p, 15), 0);
        assert_eq!(handshakes(&mut p, 16), 0);
        assert_eq!(handshakes(&mut p, 17), 1);
        for at in 18..40 {
            assert_eq!(handshakes(&mut p, at), 0, "at {at} s");
        }
    }

    /// Once the peer can have no session from before any more, whoever sends from its address gets
    /// no handshake out of it.
    #[test]
    fn data_for_unknown_sessions_starts_no_handshake_later() {
        let t = TestClock::new();
        let mut p = connected_then_b_restarts(&t);
        let from = Source::Derp(p.a.state.my_key.public);
        let later = SESSION_LIFETIME.as_secs() + 1;
        for at in later..later + 20 {
            let acts = p.b.recv(t.at(at), from, [data_for(1)]);
            assert!(acts.to_peers.is_empty());
            assert_no_packets(&acts.to_source);
        }
    }

    /// How many handshakes A's data for a session that B doesn't have starts, a packet a second.
    fn handshakes_for_unknown_sessions(
        t: &TestClock,
        p: &mut EndpointPair,
        seconds: core::ops::Range<u64>,
    ) -> usize {
        let from = Source::Derp(p.a.state.my_key.public);
        let handshakes = seconds.map(|at| {
            let acts = p.b.recv(t.at(at), from, [data_for(1)]);
            assert!(acts.to_peers.is_empty());
            acts.to_source.len()
        });
        handshakes.sum()
    }

    /// As if B had had A for long.
    fn a_is_old_to_b(t: &TestClock, p: &mut EndpointPair) {
        p.b.peers
            .get_mut(&PeerId(1))
            .unwrap()
            .unknown_sessions_until = t.at(0);
    }

    /// Removes A from B and adds it again.
    fn b_forgets_a_for_a_moment(p: &mut EndpointPair) {
        let PeerConfig { id, key, psk, .. } = p.b.peers[&PeerId(1)].config;
        assert!(p.b.remove_peer(id));
        p.b.upsert_peer(PeerConfig::new(id, key, psk));
    }

    /// Removing a peer and adding it again, as when its key expires and is renewed, doesn't make it
    /// any likelier that it has a session from before (brianmacy/tailscale-rs#17).
    #[test]
    fn a_peer_that_is_back_gets_no_new_time_for_unknown_sessions() {
        let t = TestClock::new();
        let mut p = connected_then_b_restarts(&t);
        a_is_old_to_b(&t, &mut p);
        b_forgets_a_for_a_moment(&mut p);
        assert_eq!(handshakes_for_unknown_sessions(&t, &mut p, 10..60), 0);
    }

    /// A peer that had a session when it was removed still sends on it when it is back, so then
    /// there is a handshake, for as long as that session can last.
    #[test]
    fn a_peer_that_is_back_and_had_a_session_gets_a_handshake() {
        let t = TestClock::new();
        let lifetime = SESSION_LIFETIME.as_secs();
        // Whether A has confirmed the session: B may be removing it just before.
        for confirmed in [true, false] {
            for (at, handshake) in [(10, true), (lifetime + 1, false)] {
                let mut p = EndpointPair::new();
                a_is_old_to_b(&t, &mut p);
                p.send_from_a(t.at(0), [packet(1)]);
                p.recv_at_b(t.at(0));
                p.recv_at_a(t.at(0));
                if confirmed {
                    p.recv_at_b(t.at(0));
                    p.assert_received_at_b([packet(1)]);
                }

                b_forgets_a_for_a_moment(&mut p);
                let started = handshakes_for_unknown_sessions(&t, &mut p, at..at + 4);
                assert_eq!(started > 0, handshake, "{confirmed} {at} s");
            }
        }
    }

    /// Removing a peer and adding it again doesn't let anyone repeat its old handshakes.
    #[test]
    fn a_handshake_is_not_repeated_for_a_peer_that_is_back() {
        let t = TestClock::new();
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        let initiation = p.a_to_b.clone();
        p.recv_at_b(t.at(0));
        assert_eq!(p.b_to_a.len(), 1);
        p.drop_b_to_a();

        let PeerConfig { id, key, psk, .. } = p.b.peers[&PeerId(1)].config;
        assert!(p.b.remove_peer(id));
        // With another id too.
        p.b.upsert_peer(PeerConfig::new(PeerId(2), key, psk));
        let acts = p.b.recv(t.at(1), Source::Other, initiation);
        assert_no_packets(&acts.to_source);
        // B starts a handshake of its own instead.
        p.b_to_a.extend(acts.to_peers.into_values().flatten());
        p.assert_b_to_a([PacketMatcher::HandshakeInitiation]);
        p.drop_b_to_a();

        // A new one is answered.
        p.a_to_b.clear();
        p.event_a(t.at(10));
        let acts =
            p.b.recv(t.at(10), Source::Other, std::mem::take(&mut p.a_to_b));
        assert_eq!(acts.to_peers[&PeerId(2)].len(), 1);
    }

    /// The peer's handshake that was answered before this node restarted, sent again after, as an
    /// attacker who recorded it would.
    fn replay_after_b_restarts(t: &TestClock) -> (EndpointPair, Vec<PacketMut>) {
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        let initiation = p.a_to_b.clone();
        p.recv_at_b(t.at(0));
        p.assert_b_to_a([PacketMatcher::HandshakeResponse]);
        p.drop_b_to_a();
        // Restarting takes longer than a step of the whitened clock.
        std::thread::sleep(Duration::from_millis(40));
        let peer = &p.b.peers[&PeerId(1)].config;
        let config = PeerConfig::new(peer.id, peer.key, peer.psk);
        p.b = Endpoint::new(p.b.state.my_key.clone());
        p.b.upsert_peer(config);
        (p, initiation)
    }

    /// A handshake recorded before a restart gets no answer after it, however soon; the peer gets
    /// a handshake of this node's own instead.
    #[test]
    fn a_handshake_from_before_a_restart_is_refused() {
        let t = TestClock::new();
        let (mut p, initiation) = replay_after_b_restarts(&t);
        let acts = p.b.recv(t.at(1), Source::Other, initiation);
        assert_no_packets(&acts.to_source);
        p.b_to_a.extend(acts.to_peers.into_values().flatten());
        p.assert_b_to_a([PacketMatcher::HandshakeInitiation]);
    }

    /// A recorded handshake replayed while the session it made is live starts a handshake of this
    /// node's own at once, in case the peer lost its session, but then ever more rarely
    /// (brianmacy/tailscale-rs#29).
    #[test]
    fn a_replay_during_a_session_backs_off() {
        let t = TestClock::new();
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        let initiation = p.a_to_b.clone();
        p.recv_at_b(t.at(0));
        p.recv_at_a(t.at(0));
        p.recv_at_b(t.at(0));
        p.assert_received_at_b([packet(1)]);

        // The replay, and the peer completing any handshake it starts. Gives how many it started.
        let mut replay = |secs| {
            let acts = p.b.recv(t.at(secs), Source::Other, initiation.clone());
            assert_no_packets(&acts.to_source);
            let started: Vec<_> = acts.to_peers.into_values().flatten().collect();
            let n = started.len();
            p.b_to_a.extend(started);
            p.recv_at_a(t.at(secs));
            p.recv_at_b(t.at(secs));
            p.recv_at_a(t.at(secs));
            n
        };
        // Each wait is twice the one before: 10 s, then 20 s.
        assert_eq!(replay(6), 1);
        assert_eq!(replay(12), 0);
        assert_eq!(replay(16), 1);
        assert_eq!(replay(22), 0);
        assert_eq!(replay(32), 0);
        assert_eq!(replay(36), 1);
        // Data still flows.
        p.send_from_a(t.at(37), [packet(2)]);
        p.recv_at_b(t.at(37));
        p.assert_received_at_b([packet(2)]);
    }

    /// A clock that was behind when the node started and is set right later raises the clock floor,
    /// so that the restart can't be undone by it.
    #[test]
    fn the_clock_floor_follows_a_clock_step() {
        let t = TestClock::new();
        let (mut p, initiation) = replay_after_b_restarts(&t);
        // As if B's clock had been a day behind when it started.
        p.b.clock_floor = TAI64N::from(SystemTime::now() - Duration::from_secs(24 * 3600));
        let acts = p.b.recv(t.at(1), Source::Other, initiation);
        assert_no_packets(&acts.to_source);
        p.b_to_a.extend(acts.to_peers.into_values().flatten());
        p.assert_b_to_a([PacketMatcher::HandshakeInitiation]);
    }

    /// A peer whose clock is far behind this node's has its handshakes refused, but is not locked
    /// out: it answers this node's handshake, and data flows.
    #[test]
    fn a_peer_whose_clock_is_behind_still_connects() {
        use PacketMatcher::*;

        let t = TestClock::new();
        let mut p = EndpointPair::new();
        // As if A's clock were an hour behind B's.
        p.b.clock_floor = TAI64N::from(SystemTime::now() + Duration::from_secs(3600));
        let PeerConfig { id, key, psk, .. } = p.b.peers[&PeerId(1)].config;
        assert!(p.b.remove_peer(id));
        p.b.upsert_peer(PeerConfig::new(id, key, psk));

        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.assert_b_to_a([HandshakeInitiation]);
        p.recv_at_a(t.at(0));
        p.assert_a_to_b([HandshakeResponse]);
        p.recv_at_b(t.at(0));
        p.recv_at_a(t.at(0));
        p.send_from_a(t.at(1), [packet(2)]);
        p.recv_at_b(t.at(1));
        p.assert_received_at_b([packet(1), packet(2)]);
    }

    /// A restarted node hears from a peer before the netmap has its key: the peer's handshake is
    /// dropped, but its address counts as the peer's once the key is known, for 30 s.
    #[test]
    fn an_address_that_proved_a_key_counts_once_the_key_is_a_peers() {
        use PacketMatcher::*;

        let t = TestClock::new();
        // A link-local address comes with the interface it arrived on.
        let address = |port, scope| {
            Source::Udp(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                port,
                0,
                scope,
            )))
        };
        for (netmap_at, handshakes) in [(11, 1), (41, 0)] {
            let mut p = connected_then_b_restarts(&t);
            let peer = &p.b.peers[&PeerId(1)].config;
            let config = PeerConfig::new(peer.id, peer.key, peer.psk);
            p.b.remove_peer(PeerId(1));

            // A starts a new handshake with its data, as Go does when B's disco key changes. B
            // doesn't know A's key yet.
            p.a.handshake_on_next_send(PeerId(1));
            p.send_from_a(t.at(10), [packet(2)]);
            p.assert_a_to_b([TransportData, HandshakeInitiation]);
            let acts =
                p.b.recv(t.at(10), address(41641, 2), std::mem::take(&mut p.a_to_b));
            assert!(acts.to_peers.is_empty() && acts.to_source.is_empty());
            assert!(acts.to_local.is_empty());

            // The netmap comes, and A still sends on its old session from that address.
            p.b.upsert_peer(config);
            p.send_from_a(t.at(netmap_at), [packet(3)]);
            let data = std::mem::take(&mut p.a_to_b);

            // Another address of A's doesn't count.
            let acts = p.b.recv(t.at(netmap_at), address(41642, 2), data.clone());
            assert!(acts.to_source.is_empty());

            let acts = p.b.recv(t.at(netmap_at), address(41641, 3), data.clone());
            assert!(acts.to_source.is_empty());
            let later = t.at(netmap_at) + UNKNOWN_SESSION_GRACE;
            let acts = p.b.recv(later, address(41641, 3), data);
            assert!(acts.to_peers.is_empty());
            assert_eq!(acts.to_source.len(), handshakes, "netmap at {netmap_at} s");
            if handshakes == 0 {
                continue;
            }
            p.b_to_a.extend(acts.to_source);
            p.assert_b_to_a([HandshakeInitiation]);

            p.recv_at_a(t.at(netmap_at));
            p.recv_at_b(t.at(netmap_at));
            p.recv_at_a(t.at(netmap_at));
            p.send_from_a(t.at(netmap_at + 1), [packet(4)]);
            p.recv_at_b(t.at(netmap_at + 1));
            p.assert_received_at_b([packet(4)]);
        }
    }

    /// A peer that sends data for its old session often starts a handshake by itself at the same
    /// time, as Go does once it finds the path to a restarted node. A handshake of ours
    /// would only cross it, and add a second session that nobody needs.
    #[test]
    fn a_handshake_of_the_peers_own_is_not_crossed() {
        use PacketMatcher::*;

        let t = TestClock::new();
        let mut p = connected_then_b_restarts(&t);
        let from = Source::Derp(p.a.state.my_key.public);

        p.a.handshake_on_next_send(PeerId(1));
        p.send_from_a(t.at(10), [packet(2)]);
        p.assert_a_to_b([TransportData, HandshakeInitiation]);
        // The data arrives first, on its own.
        for sent in std::mem::take(&mut p.a_to_b) {
            let acts = p.b.recv(t.at(10), from, [sent]);
            p.b_to_a.extend(acts.to_source);
            p.b_to_a.extend(acts.to_peers.into_values().flatten());
        }
        p.recv_at_a(t.at(10));
        p.recv_at_b(t.at(10));
        p.recv_at_a(t.at(10));
        p.received_at_b.clear();

        p.send_from_a(t.at(11), [packet(3)]);
        p.recv_at_b(t.at(11));
        p.assert_received_at_b([packet(3)]);
    }

    /// Both start a handshake before either hears of the other's: both get through at once.
    #[test]
    fn crossed_handshakes_complete() {
        let t = TestClock::new();
        let mut p = EndpointPair::new();
        // Each delivery takes what is on the wire in both directions, so that they cross.
        let cross = |p: &mut EndpointPair, at| {
            let mut to_a = std::mem::take(&mut p.b_to_a);
            p.recv_at_b(at);
            std::mem::swap(&mut p.b_to_a, &mut to_a);
            let from_b = to_a;
            let to_b = std::mem::take(&mut p.a_to_b);
            p.recv_at_a(at);
            p.b_to_a = from_b;
            p.a_to_b.splice(0..0, to_b);
        };
        p.send_from_a(t.at(0), [packet(1)]);
        p.send_from_b(t.at(0), [packet(2)]);
        for _ in 0..3 {
            cross(&mut p, t.at(0));
        }
        assert_no_packets(&p.a_to_b);
        assert_no_packets(&p.b_to_a);
        p.received_at_a.retain(|packet| !packet.is_empty());
        p.received_at_b.retain(|packet| !packet.is_empty());
        p.assert_received_at_a([packet(2)]);
        p.assert_received_at_b([packet(1)]);

        // And what they send from now on arrives too.
        p.send_from_a(t.at(1), [packet(3)]);
        p.send_from_b(t.at(1), [packet(4)]);
        cross(&mut p, t.at(1));
        p.assert_received_at_a([packet(4)]);
        p.assert_received_at_b([packet(3)]);
    }

    /// A lost response doesn't hold up sending until its session expires.
    #[test]
    fn an_unused_response_gives_way_to_a_new_handshake() {
        use PacketMatcher::*;

        let t = TestClock::new();
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.assert_b_to_a([HandshakeResponse]);
        p.drop_b_to_a();

        p.send_from_b(t.at(1), [packet(2)]);
        assert_no_packets(&p.b_to_a);
        p.send_from_b(t.at(6), [packet(3)]);
        p.assert_b_to_a([HandshakeInitiation]);
        p.recv_at_a(t.at(6));
        p.recv_at_b(t.at(6));
        p.recv_at_a(t.at(6));
        p.assert_received_at_a([packet(2), packet(3)]);
    }

    /// Anyone can send initiations for keys of their own: what is kept of them is bounded.
    #[test]
    fn introductions_are_bounded() {
        let t = TestClock::new();
        let mut endpoint = Endpoint::new(NodeKeyPair::random());
        for i in 0..MAX_INTRODUCTIONS as u32 * 2 {
            let address = SocketAddr::from((std::net::Ipv4Addr::from(i), 41641));
            endpoint.introduce(Source::Udp(address), NodeKeyPair::random().public, t.at(0));
            assert!(endpoint.introductions.len() <= MAX_INTRODUCTIONS);
        }
        endpoint.introduce(Source::Other, NodeKeyPair::random().public, t.at(1));
        assert_eq!(endpoint.introductions.len(), MAX_INTRODUCTIONS);
        // Old ones go.
        endpoint.introduce(
            Source::Udp("192.0.2.1:1".parse().unwrap()),
            NodeKeyPair::random().public,
            t.at(31),
        );
        assert_eq!(endpoint.introductions.len(), 1);
    }

    /// An endpoint, another that sends it a handshake before it is a peer, and what makes it one.
    fn early(t: &TestClock) -> (Endpoint, PeerConfig, PacketMut) {
        let (key, peer) = (NodeKeyPair::random(), NodeKeyPair::random());
        let config = |key: &NodeKeyPair| PeerConfig::new(PeerId(1), key.public, [0; 32]);
        let mut from = Endpoint::new(peer.clone());
        from.upsert_peer(config(&key));
        let sent = from.send(t.at(0), [(PeerId(1), vec![packet(1)])]);
        let handshake = sent.to_peers.into_values().flatten().next().unwrap();
        (Endpoint::new(key), config(&peer), handshake)
    }

    fn at_address(last: u8) -> Source {
        Source::Udp(([192, 0, 2, last], 41641).into())
    }

    /// Nothing goes out for a key that is no peer's, and one that was a peer's in between has to begin again.
    #[test]
    fn an_early_handshake_is_answered_once_and_only_to_a_peer() {
        let t = TestClock::new();
        for (removed, answered_at, answers) in
            [(false, 1, 1), (false, 4, 1), (false, 6, 0), (true, 1, 0)]
        {
            let (mut endpoint, peer, handshake) = early(&t);
            let config = || PeerConfig::new(peer.id, peer.key, peer.psk);
            let acts = endpoint.recv(t.at(0), at_address(1), [handshake.clone()]);
            assert!(acts.to_peers.is_empty() && acts.to_source.is_empty());
            assert_eq!(endpoint.early_peers().count(), 0);
            let acts = endpoint.answer_early(peer.id, t.at(0));
            assert_eq!(acts, EventResult::default());

            endpoint.upsert_peer(config());
            assert_eq!(endpoint.early_peers().collect::<Vec<_>>(), [peer.id]);
            if removed {
                endpoint.remove_peer(peer.id);
                endpoint.upsert_peer(config());
            }
            let count = |acts: EventResult| acts.to_peers.values().map(Vec::len).sum::<usize>();
            let now = t.at(answered_at);
            let first = endpoint.answer_early(peer.id, now);
            assert_eq!(count(first), answers, "at {answered_at} s, {removed}");
            assert_eq!(count(endpoint.answer_early(peer.id, now)), 0);

            // Answered, it counts as seen: repeated, it is refused.
            if answers == 1 {
                let acts = endpoint.recv(now, at_address(1), [handshake]);
                assert!(acts.to_peers.is_empty() && acts.to_source.is_empty());
            }
        }
    }

    /// A stranger that sends handshakes for many keys of its own doesn't push out a real one, and with many addresses
    /// it takes no more memory.
    #[test]
    fn strangers_leave_an_early_handshake_alone() {
        let t = TestClock::new();
        let strangers = 3 * MAX_EARLY as u8;
        for (many_addresses, answers) in [(false, 1), (true, 0)] {
            let (mut endpoint, peer, handshake) = early(&t);
            let mine = endpoint.state.my_key.public;
            endpoint.recv(t.at(0), at_address(1), [handshake]);
            for i in 0..strangers {
                let mut stranger = Endpoint::new(NodeKeyPair::random());
                stranger.upsert_peer(PeerConfig::new(PeerId(1), mine, [0; 32]));
                let sent = stranger.send(t.at(0), [(PeerId(1), vec![packet(1)])]);
                let from = at_address(if many_addresses { 2 + i } else { 2 });
                // Far enough apart that it is not under load.
                let now = t.at(0) + Duration::from_millis(50 * u64::from(i));
                endpoint.recv(now, from, sent.to_peers.into_values().flatten());
                assert!(endpoint.early.keys().count() <= MAX_EARLY);
            }
            endpoint.upsert_peer(PeerConfig::new(peer.id, peer.key, peer.psk));
            let acts = endpoint.answer_early(peer.id, t.at(3));
            assert_eq!(acts.to_peers.len(), answers, "{many_addresses}");
            // The others are forgotten in time.
            endpoint.answer_early(peer.id, t.at(9));
            assert_eq!(endpoint.early.keys().count(), 0);
        }
    }

    #[test]
    fn test_one_peer() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A sends to B. Results in a handshake initiation being transmitted, not the
        // requested packet (which gets buffered internally by the endpoint).
        p.send_from_a(t.at(0), [packet(1), packet(2)]);
        p.assert_a_to_b([HandshakeInitiation]);

        // A sends another packet. No activity on the wire.
        p.send_from_a(t.at(1), [packet(3)]);
        p.assert_a_to_b([HandshakeInitiation]);

        // B processes the handshake and responds. No packets delivered to B.
        p.recv_at_b(t.at(2));
        p.assert_b_to_a([HandshakeResponse]);
        assert_no_packets(&p.received_at_b);

        // A processes the response, and sends its queued packets.
        p.recv_at_a(t.at(3));
        p.assert_a_to_b([TransportData, TransportData, TransportData]);
        assert_no_packets(&p.received_at_a);

        // B receives
        p.recv_at_b(t.at(4));
        p.assert_received_at_b([packet(1), packet(2), packet(3)]);
        assert_no_packets(&p.b_to_a);

        // B sends
        p.send_from_b(t.at(5), [packet(4)]);
        p.assert_b_to_a([TransportData]);

        // A receives
        p.recv_at_a(t.at(6));
        p.assert_received_at_a([packet(4)]);
        assert_no_packets(&p.a_to_b);
    }

    #[test]
    fn test_rotation_initiator() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A sends a packet to establish a session.
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        assert_no_packets(&p.received_at_a);
        p.assert_received_at_b([packet(1)]);
        assert_no_packets(&p.a_to_b);
        assert_no_packets(&p.b_to_a);

        // After session becomes stale, A sends a packet, causing a new handshake.
        p.send_from_a(t.at(125), [packet(2)]);
        p.assert_a_to_b([TransportData, HandshakeInitiation]);
        // B receives packet and responds to handshake.
        p.recv_at_b(t.at(126));
        p.assert_received_at_b([packet(2)]);
        p.assert_b_to_a([HandshakeResponse]);
        // A receives handshake response, sends empty confirmation packet.
        p.recv_at_a(t.at(127));
        assert_no_packets(&p.received_at_a);
        p.assert_a_to_b([TransportData]);
        // B receives confirmation, finalizes rotation.
        p.recv_at_b(t.at(128));
        assert_no_packets(&p.received_at_b);
    }

    #[test]
    fn test_rotation_responder() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A sends a packet to establish a session.
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        assert_no_packets(&p.received_at_a);
        p.assert_received_at_b([packet(1)]);
        assert_no_packets(&p.a_to_b);
        assert_no_packets(&p.b_to_a);

        // After session becomes stale, B sends a packet.
        p.send_from_b(t.at(125), [packet(2)]);
        p.assert_b_to_a([TransportData]);
        // A receives packet, initiates handshake.
        p.recv_at_a(t.at(126));
        p.assert_received_at_a([packet(2)]);
        p.assert_a_to_b([HandshakeInitiation]);
        // B receives handshake init, sends response.
        p.recv_at_b(t.at(127));
        assert_no_packets(&p.received_at_b);
        p.assert_b_to_a([HandshakeResponse]);
        // A receives response, sends confirmation
        p.recv_at_a(t.at(128));
        assert_no_packets(&p.received_at_a);
        p.assert_a_to_b([TransportData]);
        // B receives confirmation, finalizes rotation.
        p.recv_at_b(t.at(129));
        assert_no_packets(&p.received_at_b);
    }

    #[test]
    fn test_handshake_timeout() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A sends to B. Triggers a handshake initiation, which is lost.
        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.drop_a_to_b();

        // Timeout fires repeatedly, A retries.
        let mut at = 0;
        let timeout = HANDSHAKE_RETRY_TIMEOUT.as_secs();
        let deadline = HANDSHAKE_FAILURE_TIMEOUT.as_secs();
        while at + timeout < deadline {
            at += timeout;
            p.event_a(t.at(at));
            p.assert_a_to_b([HandshakeInitiation]);
            p.drop_a_to_b();
        }

        // Timeout fires for the final time, A gives up.
        p.event_a(t.at(at + timeout));
        assert_no_packets(&p.a_to_b);

        // A explicitly sends to B again. Triggers a new handshake initiation, which completes
        // this time.
        p.send_from_a(t.at(at + 10), [packet(2)]);
        p.assert_a_to_b([HandshakeInitiation]);

        p.recv_at_b(t.at(at + 11));
        p.assert_b_to_a([HandshakeResponse]);
        assert_no_packets(&p.received_at_b);

        p.recv_at_a(t.at(at + 12));
        p.assert_a_to_b([TransportData]);
        assert_no_packets(&p.received_at_a);

        p.recv_at_b(t.at(at + 13));
        assert_no_packets(&p.b_to_a);
        // B never receives packet(1), it was dropped when the first handshake failed.
        p.assert_received_at_b([packet(2)]);
    }

    #[test]
    fn responder_timeout() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A initiates, B responds.
        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.recv_at_b(t.at(1));
        p.assert_b_to_a([HandshakeResponse]);
        p.drop_b_to_a();

        // A vanishes, never confirms the handshake.
        // After session timeout, B abandons handshake state.
        p.event_b(t.at(1 + SESSION_LIFETIME.as_secs() + 1));

        // B tries to send. Triggers a handshake initiation since there's no more handshake state.
        p.send_from_b(t.at(1 + SESSION_LIFETIME.as_secs() + 2), [packet(1)]);
        p.assert_b_to_a([HandshakeInitiation]);
    }

    #[test]
    fn responder_timeout_with_packets() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // A initiates, B responds.
        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.recv_at_b(t.at(1));
        p.assert_b_to_a([HandshakeResponse]);
        p.drop_b_to_a();

        // A vanishes, never confirms the handshake.

        // B sends while handshake is still pending. Packet queued.
        p.send_from_b(t.at(2), [packet(2)]);
        assert_no_packets(&p.b_to_a);

        // Pending handshake expires.
        let expiry = 1 + SESSION_LIFETIME.as_secs();
        p.event_b(t.at(expiry + 1));
        assert_no_packets(&p.b_to_a);

        // Expire A's handshake, to get everything back into an idle state.
        p.event_a(t.at(expiry + 1));
        assert_no_packets(&p.a_to_b);

        // B sends again, becomes initiator for a full completed handshake.
        p.send_from_b(t.at(expiry + 2), [packet(3)]);
        p.recv_at_a(t.at(expiry + 3));
        p.recv_at_b(t.at(expiry + 4));
        p.assert_b_to_a([TransportData]);
        p.recv_at_a(t.at(expiry + 5));

        // Only the latest sent packet survives, packet(1) and packet(2) are lost.
        assert_no_packets(&p.received_at_b);
        p.assert_received_at_a([packet(3)]);
    }

    /// A's first data, delivered after B's tentative session has expired by the wall clock (B slept, or its
    /// clock stepped), while B has data queued for A: B refuses the session instead of ending at once the
    /// session it just began, which panicked; what it queued waits for a new handshake, and arrives.
    #[test]
    fn a_late_first_data_packet_is_refused() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.assert_b_to_a([HandshakeResponse]);
        p.recv_at_a(t.at(2));
        p.assert_a_to_b([TransportData]);
        // B has data for A while its session is tentative.
        p.send_from_b(t.at(3), [packet(2)]);
        assert_no_packets(&p.b_to_a);

        p.b.peers
            .get_mut(&PeerId(1))
            .expect("peer")
            .handshake
            .age_responded(SESSION_LIFETIME + Duration::from_secs(1));
        p.recv_at_b(t.at(4));
        assert_no_packets(&p.received_at_b);
        p.assert_b_to_a([HandshakeInitiation]);

        p.recv_at_a(t.at(5));
        p.recv_at_b(t.at(6));
        p.assert_b_to_a([TransportData]);
        p.recv_at_a(t.at(7));
        p.assert_received_at_a([packet(2)]);
    }

    /// The same without data queued at B: the expired session isn't installed, so it can't push the live one
    /// out, and B starts no handshake of its own.
    #[test]
    fn a_late_first_data_packet_installs_no_session() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.assert_b_to_a([HandshakeResponse]);
        p.recv_at_a(t.at(2));
        p.assert_a_to_b([TransportData]);
        p.b.peers
            .get_mut(&PeerId(1))
            .expect("peer")
            .handshake
            .age_responded(SESSION_LIFETIME + Duration::from_secs(1));
        p.recv_at_b(t.at(3));
        assert_no_packets(&p.received_at_b);
        assert_no_packets(&p.b_to_a);
        assert!(!p.b.peers[&PeerId(1)].session.is_active(t.at(3)));
    }

    /// A pair with a session that A started, all done at second 3.
    fn connected() -> (EndpointPair, TestClock) {
        let mut p = EndpointPair::new();
        let t = TestClock::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        p.assert_received_at_b([packet(1)]);
        (p, t)
    }

    /// Data for a peer without a way waits unsealed, even with a session, and goes once there is a way; after an
    /// initiation's time it is dropped instead, counted. Taking the way away is noted before data is sent (#63).
    #[test]
    fn data_without_a_way_waits_for_one_in_time() {
        let (mut p, t) = connected();
        let peer = PeerId(1);
        for (released_at, arrives) in [(4, true), (9, false)] {
            let (mut p, _) = connected();
            p.a.set_ways(|_| false);
            let before = p.a.dropped_without_session();
            p.send_from_a(t.at(3), [packet(2)]);
            assert_no_packets(&p.a_to_b);
            assert_eq!(p.a.held().collect::<Vec<_>>(), [(peer, t.at(3))]);
            assert!(
                p.a.peers[&peer].sender(t.at(3)).is_none(),
                "not without the endpoint either"
            );
            assert!(
                p.a.release_held(peer, t.at(4)).to_peers.is_empty(),
                "no way yet"
            );

            p.a.set_ways(|_| true);
            let sent = p.a.release_held(peer, t.at(released_at));
            assert!(p.a.held().next().is_none());
            let sent: Vec<_> = sent.to_peers.into_values().flatten().collect();
            assert_eq!(sent.is_empty(), !arrives, "released at {released_at}");
            assert_eq!(p.a.dropped_without_session() - before, u64::from(!arrives));
            if arrives {
                p.a_to_b.extend(sent);
                p.recv_at_b(t.at(released_at));
                p.assert_received_at_b([packet(2)]);
            }
        }
        // With a way, nothing waits.
        p.send_from_a(t.at(3), [packet(2)]);
        assert!(p.a.held().next().is_none());

        // Data sent once there is a way, before what waited is released, goes after it.
        let (mut p, _) = connected();
        p.a.set_ways(|_| false);
        p.send_from_a(t.at(3), [packet(2)]);
        p.a.set_ways(|_| true);
        p.send_from_a(t.at(4), [packet(3)]);
        assert!(p.a.held().next().is_none());
        p.recv_at_b(t.at(4));
        p.assert_received_at_b([packet(2), packet(3)]);
    }

    /// A full batch sent once there is a way, before what waited is released, pushes none of it out and goes after
    /// it; and then the peer can be sent to without the endpoint again, with no other change (#63).
    #[test]
    fn data_sent_when_a_way_comes_goes_after_what_waited_and_the_fast_path_returns() {
        let (mut p, t) = connected();
        let peer = PeerId(1);
        p.a.set_ways(|_| false);
        p.send_from_a(t.at(3), [packet(2), packet(3)]);
        assert!(p.a.peers[&peer].sender(t.at(3)).is_none());
        p.a.set_ways(|_| true);
        let version = p.a.sessions_version();
        assert!(
            p.a.peers[&peer].sender(t.at(3)).is_none(),
            "not before what waited goes"
        );

        // As many as the queue holds.
        let batch: Vec<_> = (4..4 + 32).collect();
        p.send_from_a(t.at(4), batch.iter().map(|&n| packet(n)));
        assert!(p.a.held().next().is_none());
        assert_eq!(p.a.dropped_without_session(), 0);
        p.recv_at_b(t.at(4));
        let all: Vec<_> = (2..4 + 32).map(packet).collect();
        p.assert_received_at_b(all);

        assert!(
            p.a.sessions_version() > version,
            "the fast path is published again"
        );
        assert!(p.a.peers[&peer].sender(t.at(4)).is_some());
    }

    /// Once what waited for a way has gone, the peer can be sent to without the endpoint again, and those who do
    /// so are told: otherwise its data would go the slow way until the next session (#63).
    #[test]
    fn a_sender_is_there_again_once_what_waited_has_gone() {
        for released_at in [4, 9] {
            let (mut p, t) = connected();
            p.a.set_ways(|_| false);
            p.send_from_a(t.at(3), [packet(2)]);
            p.a.set_ways(|_| true);
            assert_eq!(
                p.a.fast_senders(t.at(4)).count(),
                0,
                "what waits goes first"
            );

            let version = p.a.sessions_version();
            p.a.release_held(PeerId(1), t.at(released_at));
            assert_ne!(p.a.sessions_version(), version, "asked again");
            assert_eq!(p.a.fast_senders(t.at(released_at)).count(), 1);
        }
    }

    /// What waits for a way, only its own time ends: not the end of an old session, nor that of a handshake. And
    /// what waits after that has its own time (#63).
    #[test]
    fn only_its_own_time_ends_what_waits_for_a_way() {
        let (mut p, t) = connected();
        let peer = PeerId(1);
        p.a.set_ways(|_| false);
        p.send_from_a(t.at(3), [packet(2)]);
        p.a.peers.get_mut(&peer).unwrap().cleanup_expired(t.at(4));
        assert_eq!(p.a.held().collect::<Vec<_>>(), [(peer, t.at(3))]);
        p.a.set_ways(|_| true);
        p.a_to_b.extend(
            p.a.release_held(peer, t.at(4))
                .to_peers
                .into_values()
                .flatten(),
        );
        p.recv_at_b(t.at(4));
        p.assert_received_at_b([packet(2)]);

        p.a.set_ways(|_| false);
        p.send_from_a(t.at(20), [packet(3)]);
        assert_eq!(p.a.held().collect::<Vec<_>>(), [(peer, t.at(20))]);

        let version = p.a.held_version();
        p.a.remove_peer(peer);
        assert!(p.a.held().next().is_none());
        assert_ne!(p.a.held_version(), version, "no longer waits");
    }

    /// Replaces an endpoint with one that has the same keys, but knows of no session.
    fn restart(endpoint: &mut Endpoint) {
        let PeerConfig { id, key, psk, .. } = endpoint.peers[&PeerId(1)].config;
        *endpoint = Endpoint::new(endpoint.state.my_key.clone());
        endpoint.upsert_peer(PeerConfig::new(id, key, psk));
    }

    #[test]
    fn test_no_answer_starts_handshake() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        // B's keepalive.
        p.event_b(t.at(15));
        p.recv_at_a(t.at(15));
        restart(&mut p.b);
        p.event_a(t.at(27));
        assert_no_packets(&p.a_to_b);

        // B can't read it.
        p.send_from_a(t.at(30), [packet(2)]);
        p.recv_at_b(t.at(30));
        assert_no_packets(&p.received_at_b);
        assert_no_packets(&p.b_to_a);

        // Later packets don't put it off.
        p.send_from_a(t.at(40), [packet(3)]);
        p.drop_a_to_b();
        p.event_a(t.at(44));
        assert_no_packets(&p.a_to_b);
        p.event_a(t.at(46));
        p.assert_a_to_b([HandshakeInitiation]);

        p.recv_at_b(t.at(46));
        p.recv_at_a(t.at(46));
        p.recv_at_b(t.at(46));
        p.send_from_a(t.at(47), [packet(4)]);
        p.recv_at_b(t.at(47));
        p.assert_received_at_b([packet(4)]);
    }

    #[test]
    fn test_no_answer_starts_handshake_as_responder() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        restart(&mut p.a);

        p.send_from_b(t.at(10), [packet(2)]);
        p.recv_at_a(t.at(10));
        p.event_b(t.at(26));
        // The other one is the keepalive for what B got at first.
        p.assert_b_to_a([TransportData, HandshakeInitiation]);
        p.recv_at_a(t.at(26));
        p.recv_at_b(t.at(26));
        p.recv_at_a(t.at(26));
        p.send_from_b(t.at(27), [packet(3)]);
        p.recv_at_a(t.at(27));
        p.assert_received_at_a([packet(3)]);
    }

    /// What A knows of B.
    fn health_at_a(p: &EndpointPair, now: Instant) -> Option<Health> {
        p.a.peer_health(now).next().map(|(_, _, health)| health)
    }

    #[test]
    fn health_tells_nothing_before_there_is_a_handshake() {
        let (p, t) = (EndpointPair::new(), TestClock::new());
        assert_eq!(health_at_a(&p, t.at(0)), None);
        assert_eq!(p.a.health_version(), 0);
    }

    /// The first initiation counts, not the last; a failure stays until a handshake completes.
    #[test]
    fn health_tells_of_handshakes() {
        let (mut p, t) = (EndpointPair::new(), TestClock::new());
        let failed_by = 5 + HANDSHAKE_FAILURE_TIMEOUT.as_secs() + 6;
        p.send_from_a(t.at(5), [packet(1)]);
        let mut version = p.a.health_version();
        let mut last = 1;
        for at in 6..=failed_by {
            p.event_a(t.at(at));
            let health = health_at_a(&p, t.at(at)).unwrap();
            assert_eq!(health.last_sent, None, "it waits for a session");
            let is_news = match health.handshake_pending {
                Some(pending) => {
                    assert_eq!(pending.since, t.at(5));
                    core::mem::replace(&mut last, pending.initiations) != pending.initiations
                }
                None => core::mem::replace(&mut last, 0) != 0,
            };
            let new = p.a.health_version();
            assert_eq!(new != version, is_news, "at {at}");
            version = new;
        }
        p.drop_a_to_b();
        let health = health_at_a(&p, t.at(failed_by)).unwrap();
        assert!(health.handshake_failed.unwrap() >= t.at(5) + HANDSHAKE_FAILURE_TIMEOUT);

        // It tries again, and the failure stays till that completes.
        let again = failed_by + 10;
        p.send_from_a(t.at(again), [packet(2)]);
        let health = health_at_a(&p, t.at(again)).unwrap();
        assert_eq!(health.handshake_pending.unwrap().since, t.at(again));
        assert!(health.handshake_failed.is_some());
        version = p.a.health_version();
        p.recv_at_b(t.at(again));
        p.recv_at_a(t.at(again + 1));
        let expected = Health {
            last_sent: Some(t.at(again + 1)),
            unanswered_since: Some(t.at(again + 1)),
            last_handshake: Some(t.at(again + 1)),
            ..Default::default()
        };
        assert_eq!(health_at_a(&p, t.at(again + 1)), Some(expected));
        assert_ne!(p.a.health_version(), version);
    }

    /// Whether sent by the endpoint or without it, what isn't answered counts from the first. Only a long silence and
    /// its end are news, not each packet.
    #[test]
    fn health_tells_of_silence() {
        let (mut p, t) = connected();
        p.send_from_b(t.at(4), [packet(2)]);
        p.recv_at_a(t.at(4));
        let version = p.a.health_version();
        let health = health_at_a(&p, t.at(4)).unwrap();
        assert_eq!(health.last_received, Some(t.at(4)));
        assert_eq!(health.unanswered_since, None);

        p.a.sent_later(PeerId(1), (t.at(5), t.at(6)), t.at(6));
        p.send_from_a(t.at(7), [packet(3)]);
        p.drop_a_to_b();
        p.event_a(t.at(19));
        let health = health_at_a(&p, t.at(19)).unwrap();
        assert_eq!(health.last_received, Some(t.at(4)));
        assert_eq!(health.last_sent, Some(t.at(7)));
        assert_eq!(health.unanswered_since, Some(t.at(5)));
        assert_eq!(p.a.health_version(), version, "no news yet");

        p.event_a(t.at(21));
        p.drop_a_to_b();
        assert_ne!(p.a.health_version(), version);
        p.send_from_a(t.at(22), [packet(4)]);
        let health = health_at_a(&p, t.at(22)).unwrap();
        assert_eq!(health.unanswered_since, Some(t.at(5)), "still the first");
        assert_eq!(health.handshake_pending.unwrap().since, t.at(21));

        // B is heard again, before any handshake.
        let version = p.a.health_version();
        p.drop_a_to_b();
        p.drop_b_to_a();
        p.send_from_b(t.at(23), [packet(5)]);
        p.recv_at_a(t.at(23));
        let health = health_at_a(&p, t.at(23)).unwrap();
        assert_eq!(health.last_received, Some(t.at(23)));
        assert_eq!(health.unanswered_since, None);
        assert_ne!(p.a.health_version(), version);
    }

    #[test]
    fn health_ends_with_the_session_or_the_peer() {
        let (mut p, t) = connected();
        assert!(health_at_a(&p, t.at(100)).is_some());
        assert_eq!(health_at_a(&p, t.at(300)), None);
        let version = p.a.health_version();
        p.a.remove_peer(PeerId(1));
        assert_eq!(health_at_a(&p, t.at(4)), None);
        assert_ne!(p.a.health_version(), version);
    }

    #[test]
    fn test_answers_prevent_handshake() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        // Only A has something to say. B's keepalives are enough.
        for at in 4..110 {
            p.send_from_a(t.at(at), [packet(2)]);
            p.event_a(t.at(at));
            for packet in &p.a_to_b {
                TransportData.assert_matches(packet);
            }
            p.recv_at_b(t.at(at));
            p.event_b(t.at(at));
            for packet in &p.b_to_a {
                TransportData.assert_matches(packet);
            }
            p.recv_at_a(t.at(at));
        }
    }

    #[test]
    fn test_keepalive_needs_no_answer() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        p.event_b(t.at(15));
        p.assert_b_to_a([TransportData]);
        p.drop_b_to_a();
        p.event_b(t.at(100));
        assert_no_packets(&p.b_to_a);
    }

    /// Otherwise, two endpoints would keep each other busy forever.
    #[test]
    fn test_keepalives_are_not_answered() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        p.event_b(t.at(15));
        p.assert_b_to_a([TransportData]);
        p.recv_at_a(t.at(15));
        p.event_a(t.at(100));
        assert_no_packets(&p.a_to_b);

        // Also not the one that confirms a session.
        let mut p = EndpointPair::new();
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(0));
        p.a.peers.get_mut(&PeerId(1)).unwrap().queue.drain();
        p.recv_at_a(t.at(0));
        p.assert_a_to_b([TransportData]);
        p.recv_at_b(t.at(0));
        p.event_b(t.at(100));
        assert_no_packets(&p.b_to_a);
    }

    #[test]
    fn test_keepalives_go_on_after_expired_session() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        // The last packet of a session. It is gone when the keepalive is due.
        p.event_b(t.at(15));
        p.drop_b_to_a();
        p.send_from_a(t.at(119), [packet(2)]);
        p.recv_at_b(t.at(175));
        p.event_b(t.at(190));
        assert_no_packets(&p.b_to_a);

        p.send_from_a(t.at(200), [packet(3)]);
        p.recv_at_b(t.at(200));
        p.recv_at_a(t.at(200));
        p.recv_at_b(t.at(200));
        p.event_b(t.at(212));
        p.assert_b_to_a([TransportData]);
    }

    /// Data sent with a peer's sender, without the endpoint, and data sent through it share the session's
    /// nonces: the peer takes all of it, in order, none as seen before.
    #[test]
    fn a_sender_shares_the_sessions_nonces() {
        let (mut p, t) = connected();
        let (peer, _, sender, until) = p.a.fast_senders(t.at(3)).next().expect("a live session");
        assert_eq!(peer, PeerId(1));
        assert!(until.at > t.at(3));

        p.send_from_a(t.at(4), [packet(2)]);
        p.a_to_b.extend(sender.reserve(vec![packet(3)]).seal());
        p.send_from_a(t.at(4), [packet(4)]);
        p.a_to_b.extend(sender.reserve(vec![packet(5)]).seal());
        p.recv_at_b(t.at(5));
        p.assert_received_at_b([packet(2), packet(3), packet(4), packet(5)]);

        // The same packets again are refused: each nonce was used once.
        let (_, _, sender, _) = p.a.fast_senders(t.at(5)).next().unwrap();
        let again = sender.reserve(vec![packet(6)]).seal();
        p.a_to_b.extend(again.iter().cloned());
        p.a_to_b.extend(again);
        p.recv_at_b(t.at(6));
        p.assert_received_at_b([packet(6)]);
    }

    /// No sender without a live session, nor while a handshake waits to be started; and none past the time
    /// when the initiator's session is due for a new one, or expires.
    #[test]
    fn a_sender_only_while_sending_takes_nothing_else() {
        let p = EndpointPair::new();
        let t = TestClock::new();
        assert_eq!(p.a.fast_senders(t.at(0)).count(), 0, "no session");

        let (mut p, t) = connected();
        // A started it: due for a new one after SESSION_FRESH_LIFETIME.
        let (.., until) = p.a.fast_senders(t.at(3)).next().unwrap();
        let fresh = crate::session::SESSION_FRESH_LIFETIME;
        assert!(until.at <= t.at(3) + fresh);
        let (.., until) = p.b.fast_senders(t.at(3)).next().unwrap();
        assert!(until.at <= t.at(3) + SESSION_LIFETIME);
        assert!(until.at > t.at(3) + fresh, "B didn't start it");
        // Once the time is up, it isn't one: whoever asks then always gets a time still to come.
        let due = t.at(3) + fresh + Duration::from_secs(1);
        assert_eq!(p.a.fast_senders(due).count(), 0, "due for a new one");
        assert_eq!(p.b.fast_senders(due).count(), 1);

        let version = p.a.sessions_version();
        p.a.handshake_on_next_send(PeerId(1));
        assert_ne!(p.a.sessions_version(), version, "asked again");
        assert_eq!(p.a.fast_senders(t.at(4)).count(), 0, "a handshake waits");
        // What sending does besides, later: the handshake starts.
        let version = p.a.sessions_version();
        let out = p.a.sent_later(PeerId(1), (t.at(4), t.at(4)), t.at(5));
        assert!(!out.to_peers.is_empty(), "the handshake is sent");
        assert_ne!(p.a.sessions_version(), version, "asked again");
        assert_eq!(
            p.a.fast_senders(t.at(5)).count(),
            1,
            "the session stays in use until the handshake completes"
        );
    }

    /// Data sent without the endpoint and not answered starts a new handshake, as data sent through it does;
    /// answered after it was sent, it doesn't.
    #[test]
    fn sent_later_waits_for_an_answer() {
        let (mut p, t) = connected();
        let (.., sender, _) = p.a.fast_senders(t.at(4)).next().unwrap();
        p.a_to_b.extend(sender.reserve(vec![packet(2)]).seal());
        p.drop_a_to_b();
        assert!(
            p.a.sent_later(PeerId(1), (t.at(4), t.at(4)), t.at(4))
                .to_peers
                .is_empty()
        );
        p.event_a(t.at(4 + 30));
        p.assert_a_to_b([PacketMatcher::HandshakeInitiation]);

        let (mut p, t) = connected();
        let (.., sender, _) = p.a.fast_senders(t.at(4)).next().unwrap();
        p.a_to_b.extend(sender.reserve(vec![packet(2)]).seal());
        // B answers before what was sent is noted.
        p.send_from_b(t.at(5), [packet(3)]);
        p.recv_at_a(t.at(5));
        let out = p.a.sent_later(PeerId(1), (t.at(4), t.at(4)), t.at(6));
        assert!(out.to_peers.is_empty());
        p.event_a(t.at(6 + 30));
        // A keepalive for B's data, but no handshake.
        let initiation = |packet: &PacketMut| packet.as_ref().first() == Some(&1);
        assert!(!p.a_to_b.iter().any(initiation));

        // Sent again after the answer: that waits for one.
        let (mut p, t) = connected();
        let (.., sender, _) = p.a.fast_senders(t.at(4)).next().unwrap();
        p.a_to_b.extend(sender.reserve(vec![packet(2)]).seal());
        p.send_from_b(t.at(5), [packet(3)]);
        p.recv_at_a(t.at(5));
        p.a_to_b.extend(sender.reserve(vec![packet(4)]).seal());
        p.drop_a_to_b();
        let out = p.a.sent_later(PeerId(1), (t.at(4), t.at(6)), t.at(7));
        assert!(out.to_peers.is_empty());
        p.event_a(t.at(6 + 30));
        assert!(
            p.a_to_b.iter().any(initiation),
            "unanswered: a new handshake"
        );
    }

    /// The version of the sessions changes as one begins, as it ends with no event but its expiry, and as a peer
    /// goes, and the keys to receive with change with it.
    #[test]
    fn sessions_version_changes_as_sessions_begin_and_end() {
        let before = EndpointPair::new().b.sessions_version();
        let (mut p, t) = connected();
        assert_ne!(p.b.sessions_version(), before);
        assert_eq!(p.b.recv_keys().count(), 1);

        let begun = p.b.sessions_version();
        p.event_b(t.at(10));
        assert_eq!(p.b.sessions_version(), begun, "nothing ended");
        // Idle until it expires: only the cleanup event ends it.
        p.event_b(t.at(1 + SESSION_LIFETIME.as_secs() + 60));
        assert_ne!(p.b.sessions_version(), begun);
        assert_eq!(p.b.recv_keys().count(), 0);

        let (mut p, _) = connected();
        let begun = p.b.sessions_version();
        assert!(p.b.remove_peer(PeerId(1)));
        assert_ne!(p.b.sessions_version(), begun);
    }

    #[test]
    fn test_handshake_on_next_send() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        restart(&mut p.b);

        p.a.handshake_on_next_send(PeerId(1));
        p.event_a(t.at(9));
        assert_no_packets(&p.a_to_b);
        // Also with the session, as B may still have it.
        p.send_from_a(t.at(10), [packet(2)]);
        p.assert_a_to_b([TransportData, HandshakeInitiation]);
        p.recv_at_b(t.at(10));
        p.recv_at_a(t.at(10));
        p.recv_at_b(t.at(10));
        assert_no_packets(&p.received_at_b);

        // Only once.
        p.send_from_a(t.at(20), [packet(3)]);
        p.assert_a_to_b([TransportData]);
        p.recv_at_b(t.at(20));
        p.assert_received_at_b([packet(3)]);
    }

    #[test]
    fn test_handshake_on_next_send_waits_after_handshake() {
        use PacketMatcher::*;

        let (mut p, t) = connected();
        p.a.handshake_on_next_send(PeerId(1));
        p.send_from_a(t.at(4), [packet(2)]);
        p.assert_a_to_b([TransportData]);
        p.drop_a_to_b();
        // It is put off, not forgotten.
        p.send_from_a(t.at(6), [packet(3)]);
        p.assert_a_to_b([TransportData, HandshakeInitiation]);
    }

    #[test]
    fn test_handshake_on_next_send_needs_session() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();
        p.a.handshake_on_next_send(PeerId(1));
        p.send_from_a(t.at(0), [packet(1)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.recv_at_b(t.at(0));
        p.recv_at_a(t.at(0));
        p.drop_a_to_b();
        p.send_from_a(t.at(10), [packet(2)]);
        p.assert_a_to_b([TransportData]);
    }

    /// Replace B with a new endpoint that has another key, and tell A about the new key.
    fn change_key_of_b(p: &mut EndpointPair) {
        let key_a = p.a.state.my_key.clone();
        let psk = p.a.peers[&PeerId(1)].config.psk;
        let key_b = NodeKeyPair::random();
        let mut b = Endpoint::new(key_b.clone());
        b.upsert_peer(PeerConfig::new(PeerId(1), key_a.public, psk));
        let old =
            p.a.upsert_peer(PeerConfig::new(PeerId(1), key_b.public, psk))
                .expect("peer existed");
        assert_ne!(old.key, key_b.public);
        assert_eq!(p.a.peer_id(old.key), None);
        assert_eq!(p.a.peer_id(key_b.public), Some(PeerId(1)));
        p.b = b;
    }

    #[test]
    fn test_peer_key_change() {
        use PacketMatcher::*;

        let mut p = EndpointPair::new();
        let t = TestClock::new();

        // Connect, then keep a packet of the session with the old key.
        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        p.assert_received_at_b([packet(1)]);
        p.send_from_a(t.at(4), [packet(2)]);
        p.assert_a_to_b([TransportData]);
        let old_session_packet = p.a_to_b.clone();
        p.drop_a_to_b();

        change_key_of_b(&mut p);

        // A is not sending to B under the old session, nor accepting packets from it.
        p.send_from_a(t.at(5), [packet(3)]);
        p.assert_a_to_b([HandshakeInitiation]);
        p.recv_at_b(t.at(6));
        p.assert_b_to_a([HandshakeResponse]);
        p.recv_at_a(t.at(7));
        p.recv_at_b(t.at(8));
        p.assert_received_at_b([packet(3)]);

        p.send_from_b(t.at(9), [packet(4)]);
        p.recv_at_a(t.at(10));
        p.assert_received_at_a([packet(4)]);

        // Packets of the old session are refused by the new B.
        p.a_to_b = old_session_packet;
        p.recv_at_b(t.at(11));
        assert_no_packets(&p.received_at_b);
        assert_no_packets(&p.b_to_a);
    }

    #[test]
    fn test_peer_key_change_drops_old_sessions() {
        let mut p = EndpointPair::new();
        let t = TestClock::new();

        p.send_from_b(t.at(0), [packet(1)]);
        p.recv_at_a(t.at(1));
        p.recv_at_b(t.at(2));
        p.recv_at_a(t.at(3));
        p.assert_received_at_a([packet(1)]);
        p.send_from_b(t.at(4), [packet(2)]);
        let old_session_packet = p.b_to_a.clone();
        p.drop_b_to_a();

        // The old key must not get to use its session at A any more.
        let key = NodeKeyPair::random();
        p.a.upsert_peer(PeerConfig::new(PeerId(1), key.public, [0; 32]));
        p.b_to_a = old_session_packet;
        p.recv_at_a(t.at(5));
        assert_no_packets(&p.received_at_a);
    }

    #[test]
    fn test_same_key_keeps_session() {
        let mut p = EndpointPair::new();
        let t = TestClock::new();

        p.send_from_a(t.at(0), [packet(1)]);
        p.recv_at_b(t.at(1));
        p.recv_at_a(t.at(2));
        p.recv_at_b(t.at(3));
        p.assert_received_at_b([packet(1)]);

        let cfg = &p.a.peers[&PeerId(1)].config;
        let same = PeerConfig::new(cfg.id, cfg.key, cfg.psk);
        assert!(p.a.upsert_peer(same).is_some());

        // No new handshake is needed.
        p.send_from_a(t.at(4), [packet(2)]);
        p.recv_at_b(t.at(5));
        p.assert_received_at_b([packet(2)]);
        assert_no_packets(&p.b_to_a);
    }

    proptest::proptest! {
        /// Anybody can send us anything.
        #[test]
        fn anything_can_be_received(
            ty in 0u8..6,
            // The sizes of real handshake messages, and any.
            len in proptest::prop_oneof![
                proptest::prelude::Just(148 - 4),
                proptest::prelude::Just(92 - 4),
                proptest::prelude::Just(64 - 4),
                0usize..3000,
            ],
            seed: [u8; 32],
        ) {
            let mut pair = EndpointPair::new();
            let mut packet = vec![0; len];
            rand::Rng::fill_bytes(
                &mut <rand::rngs::StdRng as rand::SeedableRng>::from_seed(seed),
                &mut packet,
            );
            packet.splice(0..0, [ty, 0, 0, 0]);
            let clock = TestClock::new();
            pair.a_to_b = vec![PacketMut::from(packet)];
            pair.recv_at_b(clock.at(0));
            assert!(pair.b_to_a.is_empty() && pair.received_at_b.is_empty());
        }

        /// Changed messages of a real peer, to both sides and in each phase.
        #[test]
        fn damaged_messages_get_no_answer(
            hybrid: bool,
            phase in 0usize..3,
            change: (proptest::sample::Index, core::num::NonZeroU8),
            len: Option<proptest::sample::Index>,
        ) {
            let mut pair = EndpointPair::new();
            pair.set_hybrid(hybrid, hybrid);
            let clock = TestClock::new();
            pair.send_from_a(clock.at(0), [packet(1)]);
            for step in 0..3 {
                let wire = if step == 1 { &mut pair.b_to_a } else { &mut pair.a_to_b };
                assert!(!wire.is_empty());
                if step == phase {
                    let mut damaged = wire[0].as_ref().to_vec();
                    // The last 16 bytes of a handshake message count only under load. The three after the type
                    // are zero, which the caller checks.
                    let end = damaged.len() - if step < 2 { 16 } else { 0 };
                    let at = match change.0.index(end) {
                        1..=3 => 0,
                        at => at,
                    };
                    damaged[at] ^= change.1.get();
                    if let Some(len) = &len {
                        damaged.truncate(len.index(damaged.len()));
                    }
                    *wire = vec![PacketMut::from(damaged)];
                }
                match step {
                    1 => pair.recv_at_a(clock.at(0)),
                    _ => pair.recv_at_b(clock.at(0)),
                }
                if step == phase {
                    let answers = if step == 1 { &pair.a_to_b } else { &pair.b_to_a };
                    assert!(answers.is_empty());
                    assert!(pair.received_at_a.is_empty() && pair.received_at_b.is_empty());
                    break;
                }
            }
        }
    }
}
