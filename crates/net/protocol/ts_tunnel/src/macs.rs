use std::{
    net::IpAddr,
    ops::Add,
    time::{Duration, Instant},
};

use aead::{Aead, Payload, consts::U16};
use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{FixedOutput, array::SliceExt},
};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use ts_keys::NodePublicKey;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned};

use crate::{
    load::Source,
    messages::{CookieReply, SessionId},
};

const MAC1_LABEL: &[u8] = b"mac1----";
const MAC2_LABEL: &[u8] = b"cookie--";
const COOKIE_ROTATION_TIME: Duration = Duration::from_secs(120);

type CookieMac = Blake2sMac<U16>;

pub type Mac = [u8; 16];

#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct Mac1Trailer {
    mac1: Mac,
    mac2: Mac,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct Mac2Trailer {
    mac2: Mac,
}

fn mac1_key(key: &NodePublicKey) -> [u8; 32] {
    let mut h = Blake2s256::new_with_prefix(MAC1_LABEL);
    h.update(key.as_bytes());
    h.finalize().into()
}

fn mac2_key(key: &NodePublicKey) -> [u8; 32] {
    let mut h = Blake2s256::new_with_prefix(MAC2_LABEL);
    h.update(key.as_bytes());
    h.finalize().into()
}

#[derive(Debug)]
struct Mac2Cookie {
    key: [u8; 16],
    expiry: Instant,
}

/// Computes MACs on outbound packets.
pub struct MACSender {
    mac1_key: [u8; 32],
    mac2_key: [u8; 32],
    cookie: Option<Mac2Cookie>,
    /// The mac1 of the last packet, which a [`CookieReply`] has to refer to.
    last_mac1: Option<Mac>,
}

impl MACSender {
    /// Create a MAC sender for the given peer.
    pub fn new(peer_key: &NodePublicKey) -> Self {
        Self {
            mac1_key: mac1_key(peer_key),
            mac2_key: mac2_key(peer_key),
            cookie: None,
            last_mac1: None,
        }
    }

    /// Write packet MACs to the final 32 bytes of pkt.
    ///
    /// # Panics
    ///
    /// If pkt is smaller than 32 bytes.
    pub fn write_macs(&mut self, pkt: &mut [u8]) {
        let (data, trailer) = Mac1Trailer::try_mut_from_suffix(pkt).unwrap();
        let mut m = CookieMac::new(&self.mac1_key.into());
        blake2::digest::Mac::update(&mut m, data);
        m.finalize_into(trailer.mac1.as_mut_hybrid_array().unwrap());
        self.last_mac1 = Some(trailer.mac1);

        if let Some(mac2) = &self.cookie
            && mac2.expiry > Instant::now()
        {
            let (data, trailer) = Mac2Trailer::try_mut_from_suffix(pkt).unwrap();
            // Have to use new_from_slice, because new only accepts keys exactly 32 bytes long,
            // whereas new_from_slice accepts keys <32 bytes and pads them in the correct way
            // internally.
            let mut m = CookieMac::new_from_slice(&mac2.key).unwrap();
            blake2::digest::Mac::update(&mut m, data);
            m.finalize_into(trailer.mac2.as_mut_hybrid_array().unwrap());
        } else {
            trailer.mac2 = Default::default();
        }
    }

    /// Process a received cookie reply message.
    pub fn receive_cookie(&mut self, cookie: &CookieReply) {
        let Some(last_mac1) = &self.last_mac1 else {
            return;
        };
        let cipher = XChaCha20Poly1305::new(&self.mac2_key.into());
        let msg = Payload {
            msg: &cookie.cookie_sealed,
            aad: last_mac1,
        };
        let Ok(cookie) = cipher.decrypt(&cookie.nonce.into(), msg) else {
            return;
        };
        self.cookie = Some(Mac2Cookie {
            // CookieReply has fixed sized fields of the correct size, so the conversion
            // from Vec cannot fail.
            key: cookie.try_into().unwrap(),
            expiry: Instant::now().add(COOKIE_ROTATION_TIME),
        });
    }
}

/// Verifies MACs on inbound packets, and hands out the cookies that mac2 requires.
pub struct MACReceiver {
    mac1_key: [u8; 32],
    mac2_key: [u8; 32],
    secret: Option<CookieSecret>,
}

/// The secret that cookies are derived from, so that we don't have to remember them.
struct CookieSecret {
    key: [u8; 32],
    created: Instant,
}

impl CookieSecret {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) > COOKIE_ROTATION_TIME
    }

    fn cookie(&self, from: Source) -> Mac {
        let mut m = CookieMac::new(&self.key.into());
        match from {
            Source::Udp(addr) => {
                match addr.ip() {
                    IpAddr::V4(ip) => blake2::digest::Mac::update(&mut m, &ip.octets()),
                    IpAddr::V6(ip) => blake2::digest::Mac::update(&mut m, &ip.octets()),
                }
                blake2::digest::Mac::update(&mut m, &addr.port().to_be_bytes());
            }
            Source::Derp(key) => blake2::digest::Mac::update(&mut m, key.as_bytes()),
            Source::Other => {}
        }
        m.finalize_fixed().into()
    }
}

impl MACReceiver {
    /// Creates a MAC receiver.
    pub fn new(my_key: &NodePublicKey) -> Self {
        Self {
            mac1_key: mac1_key(my_key),
            mac2_key: mac2_key(my_key),
            secret: None,
        }
    }

    /// Verifies that the sender of pkt knows our public key, with the mac1 in its final 32 bytes.
    #[must_use]
    pub fn verify_mac1(&self, pkt: &[u8]) -> bool {
        let Ok((data, trailer)) = Mac1Trailer::try_ref_from_suffix(pkt) else {
            return false;
        };
        let mut m = CookieMac::new(&self.mac1_key.into());
        blake2::digest::Mac::update(&mut m, data);
        blake2::digest::Mac::verify(m, &trailer.mac1.into()).is_ok()
    }

    /// Verifies that the sender of pkt has received a cookie at the address `from`, with the mac2
    /// in its final 16 bytes.
    ///
    /// This is only necessary under load. Otherwise, mac2 is ignored, even if it's invalid.
    #[must_use]
    pub fn verify_mac2(&self, pkt: &[u8], from: Source, now: Instant) -> bool {
        let Some(secret) = self.secret.as_ref().filter(|secret| !secret.expired(now)) else {
            return false;
        };
        let Ok((data, trailer)) = Mac2Trailer::try_ref_from_suffix(pkt) else {
            return false;
        };
        let mut m = CookieMac::new_from_slice(&secret.cookie(from)).unwrap();
        blake2::digest::Mac::update(&mut m, data);
        blake2::digest::Mac::verify(m, &trailer.mac2.into()).is_ok()
    }

    /// Creates a reply to pkt with the cookie for the address `from`.
    ///
    /// `sender_id` is the session ID that the sender of pkt has chosen.
    pub fn create_reply(
        &mut self,
        pkt: &[u8],
        sender_id: SessionId,
        from: Source,
        now: Instant,
    ) -> Option<CookieReply> {
        let (_, trailer) = Mac1Trailer::try_ref_from_suffix(pkt).ok()?;

        let secret = match self.secret.take().filter(|secret| !secret.expired(now)) {
            Some(secret) => self.secret.insert(secret),
            None => self.secret.insert(CookieSecret {
                key: rand::random(),
                created: now,
            }),
        };

        let nonce: [u8; 24] = rand::random();
        let cookie_sealed = XChaCha20Poly1305::new(&self.mac2_key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &secret.cookie(from),
                    aad: &trailer.mac1,
                },
            )
            .ok()?;

        Some(CookieReply {
            receiver_id: sender_id,
            nonce,
            cookie_sealed: cookie_sealed.try_into().ok()?,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::NodeKeyPair;

    use super::*;

    const PACKET: [u8; 100] = [7; 100];

    fn udp(addr: &str) -> Source {
        Source::Udp(addr.parse().unwrap())
    }

    #[test]
    fn test_cookie_is_bound_to_address() {
        let key = NodeKeyPair::random().public;
        let (mut sender, mut receiver) = (MACSender::new(&key), MACReceiver::new(&key));
        let now = Instant::now();
        let from = udp("192.0.2.1:1000");

        let mut pkt = PACKET;
        sender.write_macs(&mut pkt);
        assert!(receiver.verify_mac1(&pkt));
        assert!(!receiver.verify_mac2(&pkt, from, now));

        let reply = receiver
            .create_reply(&pkt, SessionId::from(5), from, now)
            .unwrap();
        assert_eq!(u32::from(reply.receiver_id), 5);
        // Having a secret isn't enough, the sender has to use the cookie.
        assert!(!receiver.verify_mac2(&pkt, from, now));

        sender.receive_cookie(&reply);
        let mut pkt = PACKET;
        sender.write_macs(&mut pkt);
        assert!(receiver.verify_mac1(&pkt));
        assert!(receiver.verify_mac2(&pkt, from, now));

        for other in [
            udp("192.0.2.1:1001"),
            udp("192.0.2.2:1000"),
            udp("[2001:db8::1]:1000"),
            Source::Derp(key),
            Source::Other,
        ] {
            assert!(!receiver.verify_mac2(&pkt, other, now), "{other:?}");
        }

        assert!(receiver.verify_mac2(&pkt, from, now + COOKIE_ROTATION_TIME));
        let later = now + COOKIE_ROTATION_TIME * 2;
        assert!(!receiver.verify_mac2(&pkt, from, later));
        // The next reply uses a new secret, which doesn't make the old cookie valid again.
        receiver.create_reply(&pkt, SessionId::from(5), from, later);
        assert!(!receiver.verify_mac2(&pkt, from, later));
    }

    #[test]
    fn test_cookie_reply_must_refer_to_the_last_packet() {
        let key = NodeKeyPair::random().public;
        let (mut sender, mut receiver) = (MACSender::new(&key), MACReceiver::new(&key));
        let now = Instant::now();

        let (mut first, mut second) = (PACKET, [8; 100]);
        sender.write_macs(&mut first);
        sender.write_macs(&mut second);
        let reply = receiver
            .create_reply(&first, SessionId::from(5), Source::Other, now)
            .unwrap();
        sender.receive_cookie(&reply);
        assert!(sender.cookie.is_none());
    }
}
