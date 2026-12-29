use core::fmt::{Debug, Formatter};

use ts_noise::ikhfs_psk2;
#[cfg(feature = "classical-fallback")]
use ts_noise::ikpsk2;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    byteorder::little_endian::{U32, U64},
};

use crate::time::TAI64N;

#[repr(transparent)]
#[derive(
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Copy,
    Clone,
    FromBytes,
    IntoBytes,
    Immutable,
    KnownLayout,
    Unaligned,
    Hash,
)]
pub struct SessionId(U32);

impl SessionId {
    pub fn random() -> Self {
        let v: u32 = rand::random();
        SessionId(v.into())
    }
}

impl From<u32> for SessionId {
    fn from(v: u32) -> Self {
        SessionId(v.into())
    }
}

impl From<SessionId> for u32 {
    fn from(v: SessionId) -> Self {
        v.0.into()
    }
}

#[repr(u8)]
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub enum MessageType {
    HandshakeInitiation = 1,
    HandshakeResponse = 2,
    CookieReply = 3,
    TransportData = 4,
}

/// The bytes after the message type of a handshake message, which are zero in standard WireGuard.
///
/// Tailscale marks repeated attempts at a hybrid handshake with the top bit, so that they can be
/// sent along a more reliable path. The mark is only a hint: anyone can set it.
#[repr(transparent)]
#[derive(Debug, Default, Copy, Clone, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeFlags([u8; 3]);

impl HandshakeFlags {
    const RETRY: u8 = 1 << 7;

    pub fn new(is_retry: bool) -> Self {
        Self([0, 0, if is_retry { Self::RETRY } else { 0 }])
    }

    pub fn is_retry(self) -> bool {
        self.0[2] & Self::RETRY != 0
    }
}

/// Report whether a packet looks like a repeated attempt at a hybrid handshake, which should be sent
/// along a more reliable path than others.
///
/// This is only a hint: anyone can mark packets that way.
pub fn is_handshake_retry(packet: &[u8]) -> bool {
    matches!(packet, &[_, a, b, c, ..] if HandshakeFlags([a, b, c]).is_retry())
}

/// A handshake initiation with WireGuard's original handshake.
#[cfg(feature = "classical-fallback")]
pub type ClassicalInitiation = HandshakeInitiation<{ ikpsk2::SentHandshake::<TAI64N>::INIT_SIZE }>;
/// A handshake response with WireGuard's original handshake.
#[cfg(feature = "classical-fallback")]
pub type ClassicalResponse = HandshakeResponse<{ ikpsk2::ReceivedHandshake::RESP_SIZE }>;

/// A handshake initiation with the hybrid post-quantum handshake. It has the same message type as
/// the classical one, and differs in its size.
pub type HybridInitiation = HandshakeInitiation<{ ikhfs_psk2::SentHandshake::<TAI64N>::INIT_SIZE }>;
/// A handshake response with the hybrid post-quantum handshake.
pub type HybridResponse = HandshakeResponse<{ ikhfs_psk2::ReceivedHandshake::RESP_SIZE }>;

/// The fields that all handshake messages start with.
#[repr(C)]
#[derive(TryFromBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeHeader {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub sender_id: SessionId,
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeInitiation<const NOISE_SIZE: usize> {
    pub msg_type: MessageType,
    pub flags: HandshakeFlags,
    pub sender_id: SessionId,
    pub noise: [u8; NOISE_SIZE],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl<const NOISE_SIZE: usize> Default for HandshakeInitiation<NOISE_SIZE> {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeInitiation,
            flags: Default::default(),
            sender_id: Default::default(),
            noise: [0; NOISE_SIZE],
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeResponse<const NOISE_SIZE: usize> {
    pub msg_type: MessageType,
    pub flags: HandshakeFlags,
    pub sender_id: SessionId,
    pub receiver_id: SessionId,
    pub noise: [u8; NOISE_SIZE],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl<const NOISE_SIZE: usize> Default for HandshakeResponse<NOISE_SIZE> {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeResponse,
            flags: Default::default(),
            sender_id: Default::default(),
            receiver_id: Default::default(),
            noise: [0; NOISE_SIZE],
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct TransportDataHeader {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub receiver_id: SessionId,
    pub nonce: U64,
}

impl Debug for TransportDataHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransportDataHeader")
            .field("msg_type", &self.msg_type)
            .field("receiver_id", &self.receiver_id)
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl<'packet> TryFrom<&'packet [u8]> for &'packet TransportDataHeader {
    type Error = ();

    fn try_from(value: &'packet [u8]) -> Result<Self, Self::Error> {
        Ok(TransportDataHeader::try_ref_from_prefix(value)
            .map_err(|_| ())?
            .0)
    }
}

impl Default for TransportDataHeader {
    fn default() -> Self {
        Self {
            msg_type: MessageType::TransportData,
            _reserved: Default::default(),
            receiver_id: Default::default(),
            nonce: Default::default(),
        }
    }
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct CookieReply {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub receiver_id: SessionId,
    pub nonce: [u8; 24],
    pub cookie_sealed: [u8; 16 + 16],
}
impl Default for CookieReply {
    fn default() -> Self {
        Self {
            msg_type: MessageType::CookieReply,
            _reserved: Default::default(),
            receiver_id: Default::default(),
            nonce: Default::default(),
            cookie_sealed: Default::default(),
        }
    }
}

/// A received handshake initiation of either type.
pub enum InitiationMut<'packet> {
    #[cfg(feature = "classical-fallback")]
    Classical(&'packet mut ClassicalInitiation),
    Hybrid(&'packet mut HybridInitiation),
}

impl<'packet> InitiationMut<'packet> {
    fn parse(raw: &'packet mut [u8]) -> Result<Self, ()> {
        #[cfg(feature = "classical-fallback")]
        if raw.len() == size_of::<ClassicalInitiation>() {
            return ClassicalInitiation::try_mut_from_bytes(raw)
                .map(Self::Classical)
                .map_err(|_| ());
        }

        HybridInitiation::try_mut_from_bytes(raw)
            .map(Self::Hybrid)
            .map_err(|_| ())
    }
}

/// A received handshake response of either type.
pub enum ResponseMut<'packet> {
    #[cfg(feature = "classical-fallback")]
    Classical(&'packet mut ClassicalResponse),
    Hybrid(&'packet mut HybridResponse),
}

impl<'packet> ResponseMut<'packet> {
    pub fn parse(raw: &'packet mut [u8]) -> Result<Self, ()> {
        #[cfg(feature = "classical-fallback")]
        if raw.len() == size_of::<ClassicalResponse>() {
            return ClassicalResponse::try_mut_from_bytes(raw)
                .map(Self::Classical)
                .map_err(|_| ());
        }

        HybridResponse::try_mut_from_bytes(raw)
            .map(Self::Hybrid)
            .map_err(|_| ())
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "classical-fallback")]
            Self::Classical(resp) => resp.as_bytes(),
            Self::Hybrid(resp) => resp.as_bytes(),
        }
    }

    pub fn sender_id(&self) -> SessionId {
        match self {
            #[cfg(feature = "classical-fallback")]
            Self::Classical(resp) => resp.sender_id,
            Self::Hybrid(resp) => resp.sender_id,
        }
    }
}

pub enum Message<'packet> {
    HandshakeInitiation,
    HandshakeResponse { receiver_id: SessionId },
    TransportDataHeader(&'packet TransportDataHeader),
    CookieReply(&'packet CookieReply),
}

/// Whether a packet is a handshake initiation, by its type and size.
pub fn is_handshake_initiation(packet: &[u8]) -> bool {
    matches!(Message::try_from(packet), Ok(Message::HandshakeInitiation))
}

/// The receiver id of a packet if it is transport data, the message that carries the data of a session. It
/// reads only the header, so it is cheap: whether the rest is authentic is for the session's key to say.
pub fn data_receiver(packet: &[u8]) -> Option<u32> {
    let (header, _) = TransportDataHeader::try_ref_from_prefix(packet).ok()?;
    (header.msg_type == MessageType::TransportData).then(|| header.receiver_id.into())
}

impl<'packet> TryFrom<&'packet [u8]> for Message<'packet> {
    type Error = ();

    fn try_from(raw: &'packet [u8]) -> Result<Message<'packet>, Self::Error> {
        let Ok((msg_type, _)) = MessageType::try_ref_from_prefix(raw) else {
            return Err(());
        };

        match msg_type {
            MessageType::HandshakeInitiation => {
                #[cfg(feature = "classical-fallback")]
                if ClassicalInitiation::try_ref_from_bytes(raw).is_ok() {
                    return Ok(Message::HandshakeInitiation);
                }

                HybridInitiation::try_ref_from_bytes(raw)
                    .map(|_| Message::HandshakeInitiation)
                    .map_err(|_| ())
            }
            MessageType::HandshakeResponse => {
                #[cfg(feature = "classical-fallback")]
                if let Ok(resp) = ClassicalResponse::try_ref_from_bytes(raw) {
                    return Ok(Message::HandshakeResponse {
                        receiver_id: resp.receiver_id,
                    });
                }

                HybridResponse::try_ref_from_bytes(raw)
                    .map(|resp| Message::HandshakeResponse {
                        receiver_id: resp.receiver_id,
                    })
                    .map_err(|_| ())
            }
            MessageType::TransportData => TransportDataHeader::try_ref_from_prefix(raw)
                .map(|(header, _)| Message::TransportDataHeader(header))
                .map_err(|_| ()),
            MessageType::CookieReply => CookieReply::try_ref_from_bytes(raw)
                .map(Message::CookieReply)
                .map_err(|_| ()),
        }
    }
}

impl Message<'_> {
    pub fn receiver_id(&self) -> Option<SessionId> {
        match self {
            Message::HandshakeInitiation => None,
            Message::HandshakeResponse { receiver_id } => Some(*receiver_id),
            Message::TransportDataHeader(data) => Some(data.receiver_id),
            Message::CookieReply(cookie) => Some(cookie.receiver_id),
        }
    }
}

pub enum MessageMut<'packet> {
    HandshakeInitiation(InitiationMut<'packet>),
    HandshakeResponse(ResponseMut<'packet>),
    TransportDataHeader(#[allow(dead_code)] &'packet mut TransportDataHeader),
    CookieReply(&'packet mut CookieReply),
}

impl<'packet> TryFrom<&'packet mut [u8]> for MessageMut<'packet> {
    type Error = ();

    fn try_from(raw: &'packet mut [u8]) -> Result<MessageMut<'packet>, Self::Error> {
        let Ok((msg_type, _)) = MessageType::try_ref_from_prefix(raw) else {
            return Err(());
        };

        match msg_type {
            MessageType::HandshakeInitiation => {
                InitiationMut::parse(raw).map(MessageMut::HandshakeInitiation)
            }
            MessageType::HandshakeResponse => {
                ResponseMut::parse(raw).map(MessageMut::HandshakeResponse)
            }
            MessageType::TransportData => TransportDataHeader::try_mut_from_prefix(raw)
                .map(|(header, _)| MessageMut::TransportDataHeader(header))
                .map_err(|_| ()),
            MessageType::CookieReply => CookieReply::try_mut_from_bytes(raw)
                .map(MessageMut::CookieReply)
                .map_err(|_| ()),
        }
    }
}

#[cfg(all(test, not(feature = "classical-fallback")))]
mod tests {
    use super::*;

    /// The sizes are those of WireGuard's original handshake messages.
    #[test]
    fn classical_handshakes_are_not_even_parsed() {
        for (msg_type, size) in [(1, 148), (2, 92)] {
            let mut packet = vec![0; size];
            packet[0] = msg_type;
            assert!(Message::try_from(&packet[..]).is_err());
            assert!(MessageMut::try_from(&mut packet[..]).is_err());
        }
    }
}
