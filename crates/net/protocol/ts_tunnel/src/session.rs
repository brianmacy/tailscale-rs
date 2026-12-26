use core::fmt::{Debug, Formatter};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, UnboundKey};
use ts_packet::PacketMut;
use ts_time::{Handle, TimeRange};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    little_endian::{U32, U64},
};

use crate::{
    Event, PeerConfig, PeerId,
    endpoint::EndpointState,
    ids::SessionHandle,
    messages::{SessionId, TransportDataHeader},
    replay::ReplayWindow,
};

type SessionKey = chacha20poly1305::Key;

fn transport_cipher(key: &SessionKey) -> Arc<LessSafeKey> {
    // `UnboundKey::new` only fails if the key length is wrong for the algorithm, and
    // `SessionKey` is statically 32 bytes.
    let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_slice())
        .expect("session key is the right length for ChaCha20-Poly1305");
    Arc::new(LessSafeKey::new(key))
}

/// Seals a packet in place under `nonce`, with the header in front and the tag behind.
fn seal_one(cipher: &LessSafeKey, receiver_id: SessionId, nonce: Nonce, packet: &mut PacketMut) {
    let header = TransportDataHeader {
        receiver_id,
        nonce: nonce.counter,
        ..Default::default()
    };
    // Sealing only fails for inputs over ChaCha20-Poly1305's per-nonce limit (~256 GiB),
    // far beyond any packet.
    let tag = cipher
        .seal_in_place_separate_tag(nonce.into(), Aad::empty(), packet.as_mut())
        .expect("packet fits within the AEAD's per-nonce length limit");
    packet.extend_from_slice(tag.as_ref());
    packet.grow_front(size_of_val(&header));
    // Write only fails if the packet is too small, and we just extended it to have
    // enough space.
    header.write_to_prefix(packet.as_mut()).unwrap();
}

/// What sends on a session without the endpoint: its key, and the session's nonces, which it shares with the
/// session. What it reserves is never used again, by it or by the session; see
/// [`crate::Endpoint::fast_senders`] for when it may be used without the endpoint.
#[derive(Clone)]
pub struct Sender {
    cipher: Arc<LessSafeKey>,
    receiver_id: SessionId,
    nonce: Arc<NonceGenerator>,
}

impl Sender {
    /// Reserves nonces for the packets, in order, to be sealed later, perhaps on another thread.
    pub fn reserve(&self, packets: Vec<PacketMut>) -> SealJob {
        SealJob {
            cipher: self.cipher.clone(),
            receiver_id: self.receiver_id,
            first: self.nonce.batch(packets.len()).cur,
            packets,
        }
    }
}

/// Until when a session may be sent on without the endpoint: by the monotonic clock, and by the wall clock, which
/// goes on while the system sleeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Until {
    /// By the monotonic clock.
    pub at: Instant,
    /// By the wall clock.
    pub wall: SystemTime,
}

impl Until {
    /// Whether it is still before this by both clocks.
    pub fn is_after(&self, now: Instant, wall: SystemTime) -> bool {
        now < self.at && wall < self.wall
    }

    /// The sooner of the two by each clock.
    pub fn min(self, other: Until) -> Until {
        Until {
            at: self.at.min(other.at),
            wall: self.wall.min(other.wall),
        }
    }
}

/// Packets for a peer with the nonces reserved for them, in order. It can be sealed on any thread
/// and holds none of the session's state, which may end meanwhile. Its nonces are used up whether it
/// is sealed or dropped, so none is ever used twice.
pub struct SealJob {
    cipher: Arc<LessSafeKey>,
    receiver_id: SessionId,
    first: u64,
    packets: Vec<PacketMut>,
}

impl SealJob {
    /// Seals the packets in place, in order.
    pub fn seal(mut self) -> Vec<PacketMut> {
        for (packet, nonce) in self.packets.iter_mut().zip(self.first..) {
            seal_one(&self.cipher, self.receiver_id, nonce.into(), packet);
        }
        self.packets
    }

    /// The packets, not yet sealed.
    pub fn packets(&self) -> &[PacketMut] {
        &self.packets
    }

    /// Splits off the packets from `at` on, with their nonces, as a job of their own.
    pub fn split_off(&mut self, at: usize) -> SealJob {
        let at = at.min(self.packets.len());
        SealJob {
            cipher: self.cipher.clone(),
            receiver_id: self.receiver_id,
            first: self.first + at as u64,
            packets: self.packets.split_off(at),
        }
    }
}

impl Debug for SealJob {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealJob")
            .field("receiver_id", &self.receiver_id)
            .field("first", &self.first)
            .field("packets", &self.packets.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for SealJob {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cipher, &other.cipher)
            && (self.receiver_id, self.first) == (other.receiver_id, other.first)
            && self.packets == other.packets
    }
}

impl Eq for SealJob {}

/// Received packets for one session that passed the cheap checks: the receiver id, and the replay
/// window as it was. It can be opened on any thread; nothing that it does changes any state.
pub struct OpenJob {
    cipher: Arc<LessSafeKey>,
    session: SessionId,
    packets: Vec<PacketMut>,
}

/// What an [`OpenJob`] found authentic, with each packet's counter. Only
/// [`Endpoint::commit`](crate::Endpoint::commit) lets them through: the session must still be there, and each counter
/// must still be new.
pub struct Opened {
    cipher: Arc<LessSafeKey>,
    session: SessionId,
    packets: Vec<(u64, PacketMut)>,
}

/// What opens the data of one receiving session on any thread, without the endpoint: its receiver id and its
/// key. It holds none of the session's state, which may end meanwhile, and doesn't check the replay window:
/// what is opened with it gets through only by [`crate::Endpoint::commit`], which checks both.
#[derive(Clone)]
pub struct RecvKey {
    cipher: Arc<LessSafeKey>,
    session: SessionId,
}

impl RecvKey {
    /// The receiver id that the session's data carries.
    pub fn receiver_id(&self) -> u32 {
        self.session.into()
    }

    /// The packets to open, all of which carry this receiver id.
    pub fn open_job(&self, packets: Vec<PacketMut>) -> OpenJob {
        OpenJob {
            cipher: self.cipher.clone(),
            session: self.session,
            packets,
        }
    }
}

impl core::fmt::Debug for RecvKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecvKey")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl OpenJob {
    /// Opens the packets in place. Those that aren't authentic are left out.
    pub fn open(self) -> Opened {
        let Self {
            cipher,
            session,
            packets,
        } = self;
        // Sized for all of them, as a filter's lower bound of none would grow it a packet at a time.
        let mut opened = Vec::with_capacity(packets.len());
        opened.extend(packets.into_iter().filter_map(|mut pkt| {
            let (header, _) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()).ok()?;
            let counter = header.nonce.into();
            let nonce = Nonce::from(header.nonce);
            pkt.truncate_front(size_of::<TransportDataHeader>());
            match cipher.open_in_place(nonce.into(), Aad::empty(), pkt.as_mut()) {
                Ok(plaintext) => {
                    let len = plaintext.len();
                    pkt.truncate(len);
                    Some((counter, pkt))
                }
                Err(e) => {
                    tracing::debug!(err = %e, "decryption failed");
                    None
                }
            }
        }));
        Opened {
            cipher,
            session,
            packets: opened,
        }
    }

    /// How many packets it has.
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Splits off the packets from `at` on as a job of their own. Commit both in order.
    pub fn split_off(&mut self, at: usize) -> OpenJob {
        OpenJob {
            cipher: self.cipher.clone(),
            session: self.session,
            packets: self.packets.split_off(at.min(self.packets.len())),
        }
    }

    /// The packets, not yet opened.
    pub fn packets(&self) -> &[PacketMut] {
        &self.packets
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

impl Opened {
    /// The session that the packets are for.
    pub fn session(&self) -> SessionId {
        self.session
    }
}

impl Debug for OpenJob {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenJob")
            .field("session", &self.session)
            .field("packets", &self.packets.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for OpenJob {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cipher, &other.cipher)
            && self.session == other.session
            && self.packets == other.packets
    }
}

impl Eq for OpenJob {}

/// A generator of monotonically increasing 64-bit nonces.
#[derive(Default)]
struct NonceGenerator {
    nonce: Mutex<u64>,
}

/// The maximum number of messages that can be processed on one session key. This maps
/// to the number of nonces that NonceGenerator is willing to produce before panicking.
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (2 << 13);

impl NonceGenerator {
    #[cfg(test)]
    fn new_with(value: u64) -> Self {
        Self {
            nonce: Mutex::new(value),
        }
    }

    /// Reserve a batch of consecutive nonces.
    ///
    /// The reserved range is fully consumed even if the returned NonceIter isn't.
    fn batch(&self, num: usize) -> NonceIter {
        let mut nonce = self.nonce.lock().unwrap();
        let end = nonce.saturating_add(num as u64);
        if end > REJECT_AFTER_MESSAGES + 1 {
            // NonceGenerator is used to produce nonces for a wireguard session.
            // A single wireguard session lives for 120s before being replaced.
            // To exhaust `REJECT_AFTER_MESSAGES` nonces in that time, assuming
            // 1500b packets, you would have to be sending 27.6 zettabytes every
            // two minutes, or 230 exabytes/sec.
            //
            // If you're still running this code on a computer capable of that
            // kind of data rate: hello from the past! Enjoy your panic.
            panic!("nonce exhausted");
        }
        let ret = NonceIter { cur: *nonce, end };
        *nonce = end;
        ret
    }
}
struct NonceIter {
    cur: u64,
    end: u64,
}

impl Iterator for NonceIter {
    type Item = Nonce;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == self.end {
            None
        } else {
            let ret = self.cur;
            self.cur += 1;
            Some(Nonce::from(ret))
        }
    }
}

/// A cryptographic nonce for use with ChaCha20Poly1305.
#[repr(C)]
#[derive(Eq, PartialEq, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct Nonce {
    _zero: U32,
    counter: U64,
}

impl From<U64> for Nonce {
    fn from(v: U64) -> Self {
        Nonce {
            counter: v,
            _zero: Default::default(),
        }
    }
}

impl From<u64> for Nonce {
    fn from(v: u64) -> Self {
        Self::from(U64::from(v))
    }
}

impl From<Nonce> for aws_lc_rs::aead::Nonce {
    fn from(n: Nonce) -> Self {
        // `transmute!` checks at compile time that `Nonce` is exactly `NONCE_LEN` bytes.
        let bytes: [u8; NONCE_LEN] = zerocopy::transmute!(n);
        aws_lc_rs::aead::Nonce::assume_unique_for_key(bytes)
    }
}

/// How long a session lasts before becoming eligible for key rotation.
///
/// Endpoints start a new handshake to rotate onto fresh session keys once a session
/// has been alive for this long, if it's still exchanging traffic. The session can
/// continue to be used while the rotation handshake proceeds, up to [`SESSION_LIFETIME`].
pub const SESSION_FRESH_LIFETIME: Duration = Duration::from_secs(120);

/// How long a session can be used before being discarded.
///
/// Endpoints must not continue using a session older than this. If there is still traffic
/// being exchanged, a key rotation handshake should have started after `SESSION_FRESH_LIFETIME`
/// to switch to a new session. If that handshake fails to establish a new session in time, or
/// traffic is no longer being exchanged, the previously established session is forcibly discarded
/// after this much time to preserve forward secrecy.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// Grace time for cleaning up a session that has exceeded [`SESSION_LIFETIME`].
///
/// Once a session has expired, we need to delete its key material to ensure forward secrecy
/// of the data exchanged in that session. To allow for wakeup coalescing, we allow an expired
/// session's state to persist for short additional time before requiring that it be deleted.
pub const SESSION_CLEANUP_GRACE: Duration = Duration::from_secs(5);

/// Established session that can only receive.
pub struct ReceiveSession {
    cipher: Arc<LessSafeKey>,
    session_handle: SessionHandle,
    expiry: Instant,
    /// When the session was made, by the wall clock, which goes on while the system sleeps.
    created: SystemTime,
    window: ReplayWindow,
    _cleanup: Handle<Event>,
}

impl Debug for ReceiveSession {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveSession")
            .field("id", self.session_handle.as_ref())
            .finish_non_exhaustive()
    }
}

impl ReceiveSession {
    pub fn new(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        key: SessionKey,
        session_handle: SessionHandle,
        now: Instant,
    ) -> Self {
        let expiry = now + SESSION_LIFETIME;

        ReceiveSession {
            cipher: transport_cipher(&key),
            session_handle,
            expiry,
            created: SystemTime::now(),
            window: ReplayWindow::default(),
            _cleanup: endpoint.scheduler.add(
                TimeRange::new(expiry, expiry + SESSION_CLEANUP_GRACE),
                Event::ExpireSession(peer.id),
            ),
        }
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted.
    pub fn decrypt(&mut self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let opened = self.prepare(packets).open();
        self.commit(opened)
    }

    /// Takes the packets that may be for this session, to be opened, perhaps on another thread. Those
    /// with another receiver id, or a counter that the replay window has already seen, are dropped.
    /// Nothing changes until [`Self::commit`].
    pub fn prepare(&self, mut packets: Vec<PacketMut>) -> OpenJob {
        let id = self.id();
        packets.retain(|pkt| {
            let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
                tracing::debug!("decode as transport packet failed");
                return false;
            };
            if header.receiver_id != id {
                // Passing the wrong packet to a session is a programmer error.
                tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");
                debug_assert!(false, "prepare given packet with wrong receiver ID");
                return false;
            }
            let fresh = self.window.check(header.nonce.into());
            if !fresh {
                tracing::trace!("reject old/replayed packet");
            }
            fresh
        });
        OpenJob {
            cipher: self.cipher.clone(),
            session: id,
            packets,
        }
    }

    /// What opens this session's data on any thread.
    pub fn key(&self) -> RecvKey {
        RecvKey {
            cipher: self.cipher.clone(),
            session: self.id(),
        }
    }

    /// Lets through what was opened for this session and whose counter is still new, in order, and
    /// marks each counter as seen. A replay that was opened twice, in two batches at once, gets
    /// through once.
    pub fn commit(&mut self, opened: Opened) -> Vec<PacketMut> {
        // The id names one session at a time, but only the cipher proves that it is the same one.
        if opened.session != self.id() || !Arc::ptr_eq(&opened.cipher, &self.cipher) {
            tracing::debug!(
                n_packets = opened.packets.len(),
                "opened for a session that has gone"
            );
            return vec![];
        }
        let mut fresh = Vec::with_capacity(opened.packets.len());
        fresh.extend(opened.packets.into_iter().filter_map(|(counter, pkt)| {
            if !self.window.check(counter) {
                tracing::trace!("reject replayed packet");
                return None;
            }
            self.window.set(counter);
            Some(pkt)
        }));
        fresh
    }

    /// Decrypt a wireguard transport data message in place.
    // A span per packet costs time at any level that the logs keep, so only at trace.
    #[cfg(test)]
    #[tracing::instrument(skip_all, level = "trace", fields(session_id = ?self.session_handle))]
    #[must_use]
    fn decrypt_one(&mut self, pkt: &mut PacketMut) -> bool {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::debug!("decode as transport packet failed");
            return false;
        };

        let _guard = tracing::trace_span!("header_parsed", ?header).entered();

        if header.receiver_id != self.id() {
            // Technically an unnecessary check, because a bespoke session is created for each
            // session ID, with different AEAD keys. So, if the caller mistakenly hands the wrong
            // packet to a session, it'll always fail to decrypt below. But, comparing one u32
            // is cheaper than getting partway through AEAD decryption before finding that the
            // authenticator is wrong, so might as well take the shortcut.
            //
            // Passing the wrong packet to a session is also a programmer error, so scream a bit
            // more loudly in debug builds.
            tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");

            debug_assert!(
                false,
                "decrypt_in_place given packet with wrong receiver ID"
            );

            return false;
        }

        let counter = header.nonce.into();
        if !self.window.check(counter) {
            tracing::trace!("reject old/replayed packet");
            return false;
        }

        let nonce = Nonce::from(header.nonce);
        pkt.truncate_front(size_of_val(header));

        let plaintext_len = match self.cipher.open_in_place(nonce.into(), Aad::empty(), pkt) {
            Ok(buf) => {
                self.window.set(counter);
                buf.len()
            }
            Err(e) => {
                tracing::debug!(err = %e, "decryption failed");
                return false;
            }
        };

        pkt.truncate(plaintext_len);
        true
    }

    /// Return the session ID that will appear on received packets meant for this session.
    pub fn id(&self) -> SessionId {
        self.session_handle.id()
    }

    /// Report whether the session is expired.
    ///
    /// `now` is monotonic, and the monotonic clock stops while macOS, iOS, Linux or Android sleep,
    /// so the session's age by the wall clock counts too, as in wireguard-go since
    /// tailscale/wireguard-go a5278373c. Otherwise a node that woke from a long sleep would go on
    /// sending under keys its peer has dropped. A wall clock set forward only expires the session
    /// early, which means a new handshake; one set back leaves the monotonic age.
    pub fn expired(&self, now: Instant) -> bool {
        now > self.expiry || self.wall_age() > SESSION_LIFETIME
    }

    /// How old the session is by the wall clock; zero if the clock went back.
    fn wall_age(&self) -> Duration {
        self.created.elapsed().unwrap_or_default()
    }
}

/// Established session that can send and receive.
pub struct BidiSession {
    recv: ReceiveSession,

    send_id: SessionId,
    send_cipher: Arc<LessSafeKey>,
    send_nonce: Arc<NonceGenerator>,

    is_initiator: bool,
}

impl BidiSession {
    /// Create a new session in the initiator role.
    pub fn new_initiator(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        keys: ts_noise::core::Session,
        responder_to_initiator_handle: SessionHandle,
        initiator_to_responder_id: SessionId,
        now: Instant,
    ) -> Self {
        Self {
            recv: ReceiveSession::new(
                endpoint,
                peer,
                keys.responder_to_initiator,
                responder_to_initiator_handle,
                now,
            ),
            send_id: initiator_to_responder_id,
            send_cipher: transport_cipher(&keys.initiator_to_responder),
            send_nonce: Default::default(),
            is_initiator: true,
        }
    }

    /// Create a new session in the responder role.
    pub fn new_responder(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        keys: ts_noise::core::Session,
        initiator_to_responder_handle: SessionHandle,
        responder_to_initiator_id: SessionId,
        now: Instant,
    ) -> Self {
        Self {
            recv: ReceiveSession::new(
                endpoint,
                peer,
                keys.initiator_to_responder,
                initiator_to_responder_handle,
                now,
            ),
            send_id: responder_to_initiator_id,
            send_cipher: transport_cipher(&keys.responder_to_initiator),
            send_nonce: Default::default(),
            is_initiator: false,
        }
    }

    /// Encrypt wireguard transport data messages in place.
    pub fn encrypt<'a, Into, Iter>(&self, packets: Into)
    where
        Iter: ExactSizeIterator<Item = &'a mut PacketMut>,
        Into: IntoIterator<Item = &'a mut PacketMut, IntoIter = Iter>,
    {
        let packets = packets.into_iter();
        let nonce = self.send_nonce.batch(packets.len());
        for (packet, nonce) in packets.zip(nonce) {
            seal_one(&self.send_cipher, self.send_id, nonce, packet);
        }
    }

    /// Reserves nonces for the packets, in order, to be sealed later, perhaps on another thread.
    pub fn reserve(&self, packets: Vec<PacketMut>) -> SealJob {
        self.sender().reserve(packets)
    }

    /// What reserves nonces for this session without it.
    pub fn sender(&self) -> Sender {
        Sender {
            cipher: self.send_cipher.clone(),
            receiver_id: self.send_id,
            nonce: self.send_nonce.clone(),
        }
    }

    /// Until when sending on this session takes nothing but nonces: it is not expired and, if we started it,
    /// not due for a new one; by the monotonic and the wall clock, as [`Self::expired`] and
    /// [`Self::needs_rotation`].
    pub fn plain_sending_until(&self) -> Until {
        let created = self.recv.created;
        if self.is_initiator {
            Until {
                at: self.recv.expiry.min(self.rotation_time()),
                wall: created + SESSION_FRESH_LIFETIME,
            }
        } else {
            Until {
                at: self.recv.expiry,
                wall: created + SESSION_LIFETIME,
            }
        }
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted.
    pub fn decrypt(&mut self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        self.recv.decrypt(packets)
    }

    /// Return the session ID that will appear on received packets meant for this session.
    pub fn recv_id(&self) -> SessionId {
        self.recv.session_handle.id()
    }

    pub fn rotation_time(&self) -> Instant {
        self.recv.expiry - SESSION_LIFETIME + SESSION_FRESH_LIFETIME
    }

    /// Report whether the session is expired, by the monotonic or the wall clock: see
    /// [`ReceiveSession::expired`].
    pub fn expired(&self, now: Instant) -> bool {
        self.recv.expired(now)
    }

    /// Makes it older by the wall clock. For tests.
    #[cfg(test)]
    pub(crate) fn age(&mut self, by: Duration) {
        self.recv.created -= by;
    }

    /// Whether we started this session and it is time for a new one, by the monotonic or the wall
    /// clock: see [`ReceiveSession::expired`].
    pub fn needs_rotation(&self, now: Instant) -> bool {
        self.is_initiator
            && (now > self.rotation_time() || self.recv.wall_age() > SESSION_FRESH_LIFETIME)
    }
}

impl From<BidiSession> for ReceiveSession {
    fn from(session: BidiSession) -> Self {
        session.recv
    }
}

/// A bidirectional established session.
pub struct ActiveSession {
    cur: Box<BidiSession>,
    prev: Option<Box<ReceiveSession>>,
}

impl From<BidiSession> for ActiveSession {
    fn from(session: BidiSession) -> Self {
        Self {
            cur: Box::new(session),
            prev: None,
        }
    }
}

impl ActiveSession {
    /// Start using a new keypair for communication.
    ///
    /// The prior receive session is rotated into the previous slot, and will continue to accept
    /// packets until the next rotation (or the hard session expiry deadline).
    fn rotate(&mut self, next: BidiSession, now: Instant) {
        let prev = std::mem::replace(self.cur.as_mut(), next);
        if !prev.expired(now) {
            self.prev = Some(Box::new(prev.into()));
        }
    }

    fn expired(&self, now: Instant) -> bool {
        self.cur.expired(now)
    }
}

/// A communication session to a peer, and the count of changes to the endpoint's sessions, which it adds to
/// as it begins or ends.
#[derive(Default)]
pub struct Session(Option<ActiveSession>, Changes);

/// How often an endpoint's sessions began or ended, shared by its peers' sessions; see
/// [`crate::Endpoint::sessions_version`].
#[derive(Clone, Default)]
pub struct Changes(Arc<AtomicU64>);

impl Changes {
    /// Notes a change.
    pub fn add(&self) {
        // Only ever changed under the endpoint's `&mut`; the atomic only lets the peers share it.
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// How many changes there were.
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Session {
    /// No session yet, counting its changes in `changes`.
    pub fn counted(changes: Changes) -> Self {
        Self(None, changes)
    }

    pub fn is_active(&self, now: Instant) -> bool {
        match &self.0 {
            Some(session) => !session.expired(now),
            None => false,
        }
    }

    /// Reports whether there is a session, be it expired.
    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }

    /// Activate the session with the given keys.
    pub fn activate(
        &mut self,
        endpoint: &mut EndpointState,
        peer_id: PeerId,
        next: BidiSession,
        now: Instant,
    ) {
        tracing::trace!(recv_id = ?next.recv.id(), "activating new session");

        match &mut self.0 {
            Some(session) => {
                session.rotate(next, now);
            }
            None => self.0 = Some(next.into()),
        }
        self.1.add();

        let cleanup = TimeRange::new(
            now + SESSION_LIFETIME,
            now + SESSION_LIFETIME + SESSION_CLEANUP_GRACE,
        );
        endpoint
            .scheduler
            .add_uncancelable(cleanup, Event::ExpireSession(peer_id));
    }

    /// Discard all state for this session.
    pub fn deactivate(&mut self) {
        if self.0.take().is_some() {
            self.1.add();
        }
    }

    /// Encrypt a keepalive packet for the peer.
    ///
    /// Returns None if the session is inactive (and thus no keepalive is necessary).
    pub fn send_keepalive(&mut self, now: Instant) -> Option<PacketMut> {
        self.cleanup_expired(now);
        let session = self.0.as_mut()?;
        let mut packet = vec![PacketMut::new(0)];
        session.cur.encrypt(&mut packet);
        packet.pop()
    }

    /// Send packets to the peer.
    ///
    /// Returns Err to indicate that no session is available for transmission.
    pub fn send(&mut self, packets: &mut Vec<PacketMut>, now: Instant) -> Result<(), ()> {
        self.cleanup_expired(now);
        let session = self.0.as_mut().ok_or(())?;
        session.cur.encrypt(packets);
        Ok(())
    }

    /// What reserves nonces on the current session without it, and until when sending takes nothing else: see
    /// [`BidiSession::plain_sending_until`]. `None` without a live session.
    pub fn sender(&self, now: Instant) -> Option<(Sender, Until)> {
        let session = self.0.as_ref()?;
        let until = session.cur.plain_sending_until();
        until
            .is_after(now, SystemTime::now())
            .then(|| (session.cur.sender(), until))
    }

    /// Reserves nonces for packets to the peer, to be sealed later: see [`BidiSession::reserve`].
    ///
    /// Gives the packets back if no session is available for transmission.
    pub fn reserve(
        &mut self,
        packets: Vec<PacketMut>,
        now: Instant,
    ) -> Result<SealJob, Vec<PacketMut>> {
        self.cleanup_expired(now);
        match self.0.as_mut() {
            Some(session) => Ok(session.cur.reserve(packets)),
            None => Err(packets),
        }
    }

    /// What opens the data of the sessions that may receive: the current one and the one before it, expired
    /// or not.
    pub fn recv_keys(&self) -> impl Iterator<Item = RecvKey> + '_ {
        self.0.iter().flat_map(|session| {
            core::iter::once(session.cur.recv.key())
                .chain(session.prev.as_ref().map(|prev| prev.key()))
        })
    }

    /// Get the ReceiveSession for the given receiving ID, if any.
    pub fn get_recv(&mut self, id: SessionId, now: Instant) -> Option<&mut ReceiveSession> {
        self.cleanup_expired(now);
        let session = self.0.as_mut()?;
        if session.cur.recv_id() == id {
            Some(&mut session.cur.recv)
        } else if let Some(prev) = session.prev.as_mut()
            && prev.id() == id
        {
            Some(prev)
        } else {
            None
        }
    }

    /// Reports whether the session is old enough to require rotation.
    pub fn needs_rotation(&self, now: Instant) -> bool {
        match &self.0 {
            None => true,
            Some(session) => session.cur.needs_rotation(now),
        }
    }

    /// Clean up expired session state, if any.
    pub fn cleanup_expired(&mut self, now: Instant) {
        let Some(session) = self.0.as_mut() else {
            return;
        };

        if session.expired(now) {
            self.deactivate();
            return;
        }
        if let Some(prev) = session.prev.as_ref()
            && prev.expired(now)
        {
            session.prev = None;
            self.1.add();
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::{NodeKeyPair, NodePublicKey};
    use ts_noise::core::Role;

    use super::*;
    use crate::{PeerId, Psk, ids::IdMap, messages::Message};

    /// Nor does a packet open a span where the logs keep info, as in the apps: that costs time per packet.
    #[test]
    fn invalid_packets_are_not_logged_loudly() {
        use std::sync::Mutex;

        use tracing_subscriber::fmt::MakeWriter;

        static LOG: Mutex<Vec<u8>> = Mutex::new(vec![]);

        let logs = tracing_subscriber::fmt()
            .with_writer(|| LOG.make_writer())
            .with_max_level(tracing::Level::INFO)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
            .finish();

        tracing::subscriber::with_default(logs, || {
            let mut endpoint = EndpointState::from(NodeKeyPair::random());
            let peer = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
            let id = endpoint.ids.allocate_session(peer.id);
            let key: [u8; 32] = rand::random();
            let mut session =
                ReceiveSession::new(&mut endpoint, &peer, key.into(), id, Instant::now());

            let header = TransportDataHeader {
                msg_type: crate::messages::MessageType::TransportData,
                _reserved: Default::default(),
                receiver_id: session.id(),
                nonce: Default::default(),
            };
            let forged = [header.as_bytes(), &[0; 32]].concat();
            assert!(!session.decrypt_one(&mut PacketMut::from(&forged[..])));
            assert!(!session.decrypt_one(&mut PacketMut::from(&forged[..7])));
        });

        assert_eq!(String::from_utf8_lossy(&LOG.lock().unwrap()), "");
    }

    /// A session whose age by the wall clock is past its lifetime is expired, and one we
    /// started is due for rotation, although the monotonic clock, which stops during sleep, says
    /// otherwise.
    #[test]
    fn time_asleep_counts_in_a_sessions_age() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let peer = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let k: [u8; 32] = rand::random();
        let now = Instant::now();
        let id = endpoint.ids.allocate_session(peer.id);
        let mut session = BidiSession::new_initiator(
            &mut endpoint,
            &peer,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k.into(),
                role: Role::Initiator,
            },
            id,
            SessionId::from(7),
            now,
        );
        assert!(!session.expired(now));
        assert!(!session.needs_rotation(now));

        // Slept past the time to rotate, but not past the lifetime.
        session.recv.created -= SESSION_FRESH_LIFETIME + Duration::from_secs(1);
        assert!(!session.expired(now));
        assert!(session.needs_rotation(now));

        // Slept past the lifetime.
        session.recv.created -= SESSION_LIFETIME;
        assert!(session.expired(now));

        // A wall clock set back leaves the monotonic age.
        session.recv.created = SystemTime::now() + Duration::from_secs(3600);
        assert!(!session.expired(now));
        assert!(session.expired(now + SESSION_LIFETIME + Duration::from_secs(1)));
    }

    #[test]
    fn test_session_parts() {
        let k: [u8; 32] = rand::random();
        let mut ids = IdMap::default();

        let initiator_cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let initiator_session = ids.allocate_session(initiator_cfg.id);
        let responder_cfg = PeerConfig::new(PeerId(2), NodePublicKey::default(), Psk::default());
        let responder_session = ids.allocate_session(responder_cfg.id);
        let responder_session_id = responder_session.id();
        let now = Instant::now();
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        // NOTE: this would be catastrophically insecure in non-test code, because it reuses the
        // same key in both directions, which leads to catastrophic nonce reuse. It's okay here
        // because (a) it's a test and (b) we only ever transmit in one direction.
        let send = BidiSession::new_initiator(
            &mut endpoint,
            &responder_cfg,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k.into(),
                role: Role::Initiator,
            },
            initiator_session,
            responder_session_id,
            now,
        );
        let mut recv = ReceiveSession::new(
            &mut endpoint,
            &initiator_cfg,
            k.into(),
            responder_session,
            now,
        );

        const CLEARTEXT: &[u8] = b"foobar";
        let mut pkt = [PacketMut::from(CLEARTEXT)];

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 38);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, responder_session_id);
        assert_eq!(u64::from(msg.nonce), 0);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), CLEARTEXT);

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 38);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, responder_session_id);
        assert_eq!(u64::from(msg.nonce), 1);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), CLEARTEXT);
    }

    #[test]
    fn test_session_timers() {
        let k: [u8; 32] = rand::random();
        let mut ids = IdMap::default();
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let recv_cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let recv_session = ids.allocate_session(recv_cfg.id);
        let recv_session_id = recv_session.id();
        let bidi_session = ids.allocate_session(PeerId(2));
        let now = Instant::now();
        let epsilon = Duration::from_secs(1);

        let recv = ReceiveSession::new(&mut endpoint, &recv_cfg, k.into(), recv_session, now);
        assert!(!recv.expired(now));
        assert!(!recv.expired(now + SESSION_FRESH_LIFETIME - epsilon));
        assert!(!recv.expired(now + SESSION_FRESH_LIFETIME + epsilon));
        assert!(recv.expired(now + SESSION_LIFETIME + epsilon));

        let k2: [u8; 32] = rand::random();

        let bidi = BidiSession::new_initiator(
            &mut endpoint,
            &recv_cfg,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k2.into(),
                role: Role::Initiator,
            },
            bidi_session,
            recv_session_id,
            now,
        );
        assert!(!bidi.expired(now));
        assert!(!bidi.needs_rotation(now));

        assert!(!bidi.expired(now + SESSION_FRESH_LIFETIME - epsilon));
        assert!(!bidi.needs_rotation(now + SESSION_FRESH_LIFETIME - epsilon));

        assert!(!bidi.expired(now + SESSION_FRESH_LIFETIME + epsilon));
        assert!(bidi.needs_rotation(now + SESSION_FRESH_LIFETIME + epsilon));

        assert!(bidi.expired(now + SESSION_LIFETIME + epsilon));
        assert!(bidi.needs_rotation(now + SESSION_LIFETIME + epsilon));
    }

    /// A session that sends and one that receives what it sends, under the same key (only ever used one way).
    fn one_way(endpoint: &mut EndpointState) -> (BidiSession, ReceiveSession) {
        let k: [u8; 32] = rand::random();
        let mut ids = IdMap::default();
        let initiator_cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let initiator_session = ids.allocate_session(initiator_cfg.id);
        let responder_cfg = PeerConfig::new(PeerId(2), NodePublicKey::default(), Psk::default());
        let responder_session = ids.allocate_session(responder_cfg.id);
        let responder_session_id = responder_session.id();
        let now = Instant::now();
        let send = BidiSession::new_initiator(
            endpoint,
            &responder_cfg,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k.into(),
                role: Role::Initiator,
            },
            initiator_session,
            responder_session_id,
            now,
        );
        let recv = ReceiveSession::new(endpoint, &initiator_cfg, k.into(), responder_session, now);
        (send, recv)
    }

    fn numbered(range: core::ops::Range<u8>) -> Vec<PacketMut> {
        range.map(|i| PacketMut::from(&[i; 16][..])).collect()
    }

    fn counters(packets: &[PacketMut]) -> Vec<u64> {
        packets
            .iter()
            .map(|p| {
                let (header, _) = TransportDataHeader::try_ref_from_prefix(p.as_ref()).unwrap();
                header.nonce.into()
            })
            .collect()
    }

    /// Batches whose nonces were reserved in turn may be sealed in any order, and each nonce is used once.
    #[test]
    fn batches_sealed_out_of_order_use_each_nonce_once() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let (send, mut recv) = one_way(&mut endpoint);
        let first = send.reserve(numbered(0..3));
        let second = send.reserve(numbered(3..5));
        let dropped = send.reserve(numbered(5..6));
        let mut third = send.reserve(numbered(6..10));
        let fourth = third.split_off(2);

        // The later ones finish first, and one never runs.
        let (fourth, third, second) = (fourth.seal(), third.seal(), second.seal());
        drop(dropped);
        let first = first.seal();
        assert_eq!(counters(&first), [0, 1, 2]);
        assert_eq!(counters(&second), [3, 4]);
        assert_eq!(counters(&third), [6, 7]);
        assert_eq!(counters(&fourth), [8, 9]);

        let mut all = fourth;
        all.extend(third);
        all.extend(first);
        all.extend(second);
        let received = recv.decrypt(all);
        let mut expected = numbered(8..10);
        expected.extend(numbered(6..8));
        expected.extend(numbered(0..5));
        assert_eq!(received, expected);
    }

    /// The window is checked again when what was opened is let through: a packet received twice and opened
    /// twice at once, before either was let through, gets through once.
    #[test]
    fn a_replay_opened_at_the_same_time_gets_in_once() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let (send, mut recv) = one_way(&mut endpoint);
        let mut sealed = numbered(0..2);
        send.encrypt(&mut sealed);

        let a = recv.prepare(sealed.clone());
        let b = recv.prepare(sealed);
        assert_eq!(
            (a.len(), b.len()),
            (2, 2),
            "neither has been let through yet"
        );
        let (a, b) = (a.open(), b.open());
        assert_eq!(recv.commit(b), numbered(0..2));
        assert!(recv.commit(a).is_empty());
    }

    /// A packet that is not authentic changes nothing: the counter it claims is still free for the real one.
    #[test]
    fn an_unauthentic_packet_changes_nothing() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let (send, mut recv) = one_way(&mut endpoint);
        let mut sealed = numbered(0..1);
        send.encrypt(&mut sealed);
        let mut forged = sealed[0].clone();
        let last = forged.len() - 1;
        forged.as_mut()[last] ^= 1;

        let opened = recv.prepare(vec![forged]).open();
        assert!(recv.commit(opened).is_empty());
        assert_eq!(recv.decrypt(sealed), numbered(0..1));
    }

    /// What was opened for a session that ends meanwhile is let through only while the session is still
    /// there: after one rotation, but not after a second one, nor once it has expired.
    #[test]
    fn what_is_opened_for_a_session_that_ends_is_dropped() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let now = Instant::now();
        let (bidi, _) = one_way(&mut endpoint);
        let id = bidi.recv_id();
        // Packets for the session's receiving side, which uses the same key.
        let packets = |first: u64| {
            SealJob {
                cipher: bidi.send_cipher.clone(),
                receiver_id: id,
                first,
                packets: numbered(0..1),
            }
            .seal()
        };
        let (early, late) = (packets(0), packets(1));
        let mut session = Session(Some(bidi.into()), Changes::default());
        let open = |session: &mut Session, sealed: Vec<PacketMut>, at| {
            session
                .get_recv(id, at)
                .map(|recv| recv.prepare(sealed).open())
        };

        let opened = open(&mut session, early, now).unwrap();
        let next = one_way(&mut endpoint).0;
        session.activate(&mut endpoint, PeerId(1), next, now);
        let recv = session
            .get_recv(id, now)
            .expect("the previous session still receives");
        assert_eq!(recv.commit(opened), numbered(0..1));

        let opened = open(&mut session, late, now).unwrap();
        let next = one_way(&mut endpoint).0;
        session.activate(&mut endpoint, PeerId(1), next, now);
        assert!(
            session.get_recv(id, now).is_none(),
            "rotated out: nothing to let it through"
        );
        drop(opened);
    }

    #[test]
    fn nothing_is_opened_for_an_expired_session() {
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let now = Instant::now();
        let (bidi, _) = one_way(&mut endpoint);
        let id = bidi.recv_id();
        let sealed = SealJob {
            cipher: bidi.send_cipher.clone(),
            receiver_id: id,
            first: 0,
            packets: numbered(0..1),
        }
        .seal();
        let mut session = Session(Some(bidi.into()), Changes::default());
        let recv = session.get_recv(id, now).unwrap();
        let opened = recv.prepare(sealed).open();

        let later = now + SESSION_LIFETIME + Duration::from_secs(1);
        assert!(
            session.get_recv(id, later).is_none(),
            "expired: nothing to let it through"
        );
        drop(opened);
    }

    #[test]
    fn test_nonce_limit() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES);
        assert_eq!(
            nonces.batch(1).collect::<Vec<Nonce>>(),
            vec![Nonce::from(REJECT_AFTER_MESSAGES)]
        );
    }
    #[test]
    #[should_panic(expected = "nonce exhausted")]
    fn test_nonce_limit_exceeded() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES + 1);
        nonces.batch(1);
    }

    #[test]
    #[should_panic(expected = "nonce exhausted")]
    fn test_nonce_limit_exceeded_batch() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES - 10);
        nonces.batch(20);
    }
}
