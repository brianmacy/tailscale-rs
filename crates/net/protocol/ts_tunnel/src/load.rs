//! Protection against floods of handshake messages.
//!
//! Handshakes are expensive to process, and anyone who knows our public key can send them. As in
//! wireguard-go, once too many arrive, a sender has to prove that it receives what is sent to its
//! address (see [`MACReceiver`](crate::macs::MACReceiver)), and each address only gets a limited
//! number of handshakes.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use ts_keys::NodePublicKey;

/// The handshake messages that can arrive at once without us being under load, and how many of them
/// we consider processed in a second.
///
/// wireguard-go is under load once this many messages are waiting for its handshake workers. We
/// have neither the workers nor their queue, so assume that they process messages at this rate.
pub const MAX_WAITING_HANDSHAKES: u32 = 128;
/// How long we remain under load after it was detected.
const UNDER_LOAD_AFTER_TIME: Duration = Duration::from_secs(1);

/// How many handshake messages an address can send in a second while we're under load.
const HANDSHAKES_PER_SECOND: u32 = 20;
/// How many handshake messages an address can send at once while we're under load.
pub const HANDSHAKES_BURSTABLE: u32 = 5;
/// How long to remember an address that sent no handshake messages.
const GARBAGE_COLLECT_TIME: Duration = Duration::from_secs(1);

/// The address that received packets came from.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    /// Directly from a UDP address.
    Udp(SocketAddr),
    /// Through a DERP server, from the node with this key.
    Derp(NodePublicKey),
    /// From a transport with another type of address.
    ///
    /// All these addresses count as a single one, so that an attacker among them can prevent the
    /// others from connecting.
    Other,
}

impl Source {
    /// The same address, without the parts that a single sender can choose freely.
    pub(crate) fn host(self) -> Self {
        match self {
            Self::Udp(addr) => {
                let ip = match addr.ip() {
                    // A network of this size is the least that a single host or site gets.
                    IpAddr::V6(ip) => {
                        Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into()
                    }
                    ip => ip,
                };
                Self::Udp(SocketAddr::new(ip, 0))
            }
            Self::Derp(_) | Self::Other => self,
        }
    }
}

/// A budget that a number of messages can use up at once, and that is restored over time.
#[derive(Debug)]
struct Budget {
    /// How long ago the last message would have had to be for the budget to be complete again.
    used: Duration,
    last_time: Instant,
}

impl Budget {
    fn new(now: Instant) -> Self {
        Self {
            used: Duration::ZERO,
            last_time: now,
        }
    }

    /// Use the budget for one message. Returns `false` if there isn't enough of it.
    fn take(&mut self, per_second: u32, at_once: u32, now: Instant) -> bool {
        let cost = Duration::from_secs(1) / per_second;

        self.used = self
            .used
            .saturating_sub(now.saturating_duration_since(self.last_time));
        self.last_time = now;

        if self.used + cost > cost * at_once {
            return false;
        }
        self.used += cost;
        true
    }
}

/// Detects when too many handshake messages arrive.
#[derive(Default)]
pub struct LoadDetector {
    waiting: Option<Budget>,
    under_load_until: Option<Instant>,
}

impl LoadDetector {
    /// Count a received handshake message, and report whether we're under load.
    pub fn is_under_load(&mut self, now: Instant) -> bool {
        let waiting = self.waiting.get_or_insert_with(|| Budget::new(now));
        if !waiting.take(MAX_WAITING_HANDSHAKES, MAX_WAITING_HANDSHAKES, now) {
            self.under_load_until = Some(now + UNDER_LOAD_AFTER_TIME);
        }

        self.under_load_until.is_some_and(|until| now < until)
    }
}

/// Limits the number of handshake messages from each address.
#[derive(Default)]
pub struct RateLimiter {
    table: HashMap<Source, Budget>,
    last_cleanup: Option<Instant>,
}

impl RateLimiter {
    /// Report whether to process another message from the given address.
    pub fn allow(&mut self, from: Source, now: Instant) -> bool {
        let last_cleanup = *self.last_cleanup.get_or_insert(now);
        if now.saturating_duration_since(last_cleanup) > GARBAGE_COLLECT_TIME {
            self.table.retain(|_, entry| {
                now.saturating_duration_since(entry.last_time) <= GARBAGE_COLLECT_TIME
            });
            self.last_cleanup = Some(now);
        }

        self.table
            .entry(from.host())
            .or_insert_with(|| Budget::new(now))
            .take(HANDSHAKES_PER_SECOND, HANDSHAKES_BURSTABLE, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(addr: &str) -> Source {
        Source::Udp(addr.parse().unwrap())
    }

    #[test]
    fn test_load_is_detected_and_ends() {
        let mut load = LoadDetector::default();
        let start = Instant::now();

        for _ in 0..MAX_WAITING_HANDSHAKES {
            assert!(!load.is_under_load(start));
        }
        assert!(load.is_under_load(start));
        assert!(load.is_under_load(start + UNDER_LOAD_AFTER_TIME / 2));
        assert!(!load.is_under_load(start + UNDER_LOAD_AFTER_TIME * 2));
    }

    #[test]
    fn test_steady_handshakes_are_no_load() {
        let mut load = LoadDetector::default();
        let start = Instant::now();

        for i in 0..MAX_WAITING_HANDSHAKES * 10 {
            let now = start + Duration::from_secs(1) * i / MAX_WAITING_HANDSHAKES;
            assert!(!load.is_under_load(now), "message {i}");
        }
    }

    #[test]
    fn test_rate_limit_per_address() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();

        for port in 0..HANDSHAKES_BURSTABLE {
            assert!(limiter.allow(udp(&format!("192.0.2.1:{port}")), start));
        }
        // Another port of the same address has no budget of its own.
        assert!(!limiter.allow(udp("192.0.2.1:999"), start));
        assert!(limiter.allow(udp("192.0.2.2:1"), start));
        assert!(limiter.allow(udp("[2001:db8::1]:1"), start));
        assert!(limiter.allow(Source::Derp(NodePublicKey::from_bytes([1; 32])), start));
        assert!(limiter.allow(Source::Derp(NodePublicKey::from_bytes([2; 32])), start));

        let allowed = (1..=1000)
            .filter(|ms| limiter.allow(udp("192.0.2.1:1"), start + Duration::from_millis(*ms)))
            .count();
        assert_eq!(allowed, HANDSHAKES_PER_SECOND as usize);
    }

    #[test]
    fn test_rate_limit_per_ipv6_network() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();

        for host in 0..HANDSHAKES_BURSTABLE {
            assert!(limiter.allow(udp(&format!("[2001:db8:0:1::{host}]:1")), start));
        }
        assert!(!limiter.allow(udp("[2001:db8:0:1:ffff::1]:1"), start));
        assert!(limiter.allow(udp("[2001:db8:0:2::1]:1"), start));
    }

    #[test]
    fn test_rate_limiter_forgets_addresses() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();

        for i in 0..1000u32 {
            limiter.allow(Source::Udp((i.to_be_bytes(), 1).into()), start);
        }
        assert_eq!(limiter.table.len(), 1000);
        limiter.allow(Source::Other, start + GARBAGE_COLLECT_TIME * 2);
        assert_eq!(limiter.table.len(), 1);
    }
}
