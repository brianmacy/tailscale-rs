//! Remembers the addresses at which peers can probably reach us. As in Go (`endpointTracker`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use itertools::Itertools;
use tokio::time::Instant;
use ts_control::Endpoint;

/// How long an endpoint stays after we last heard of it. That is a little longer than the time
/// between two reports for which all servers are asked.
const LIFETIME: Duration = Duration::from_secs(5 * 60 + 10);

/// How many endpoints to remember for each IP address. They have different ports.
const MAX_PER_ADDR: usize = 6;

/// Keeps endpoints for a while after they were last found, so that a peer can still use them if
/// only one of our reports lacks them.
#[derive(Default)]
pub struct EndpointTracker {
    /// The endpoints of each address, and until when they are good.
    endpoints: BTreeMap<IpAddr, Vec<(Endpoint, Instant)>>,
}

impl EndpointTracker {
    /// Takes the endpoints that we have just found, and returns these and the ones before them that
    /// are still good.
    pub fn update(&mut self, found: &[Endpoint]) -> Vec<Endpoint> {
        let now = Instant::now();
        for &endpoint in found {
            let known = self.endpoints.entry(endpoint.endpoint.ip()).or_default();
            known.retain(|&(known, _)| known != endpoint);
            known.push((endpoint, now + LIFETIME));
        }
        self.endpoints.retain(|_, known| {
            known.retain(|&(_, until)| now <= until);
            // The oldest ones come first.
            known.drain(..known.len().saturating_sub(MAX_PER_ADDR));
            !known.is_empty()
        });

        let known = self.endpoints.values().flatten().map(|&(known, _)| known);
        let found = found.iter().copied();
        found.chain(known).unique_by(|ep| ep.endpoint).collect()
    }

    /// Forgets endpoints.
    pub fn retain(&mut self, keep: impl Fn(SocketAddr) -> bool) {
        self.endpoints.retain(|_, known| {
            known.retain(|(known, _)| keep(known.endpoint));
            !known.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use ts_control::EndpointType;

    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn stun(endpoint: &str) -> Endpoint {
        Endpoint {
            endpoint: endpoint.parse().unwrap(),
            ty: EndpointType::Stun,
        }
    }

    fn sorted(endpoints: impl IntoIterator<Item = Endpoint>) -> Vec<SocketAddr> {
        let addrs = endpoints.into_iter().map(|ep| ep.endpoint);
        addrs.sorted().collect()
    }

    /// Go's `TestEndpointTracker`.
    #[tokio::test(start_paused = true)]
    async fn endpoints_stay_for_a_while() {
        let start = Instant::now();
        let v4 = ["192.0.2.1:12345", "198.51.100.1:12345"].map(stun);
        let v6 = ["[2001:db8::1]:12345", "[2001:db8::2]:12345"].map(stun);
        let just = Duration::from_nanos(1_000_000);
        let steps = [
            (Duration::ZERO, vec![v4[0], v6[0]], vec![v4[0], v6[0]]),
            (MINUTE, vec![v4[0], v6[0]], vec![v4[0], v6[0]]),
            (MINUTE * 2, vec![v6[0]], vec![v4[0], v6[0]]),
            (MINUTE * 3, vec![v4[0]], vec![v4[0], v6[0]]),
            (
                MINUTE * 4,
                vec![v4[1], v6[1]],
                vec![v4[0], v4[1], v6[0], v6[1]],
            ),
            // The first ones were last found at 3 and at 2 minutes.
            (
                MINUTE * 3 + LIFETIME - just,
                vec![],
                vec![v4[0], v4[1], v6[1]],
            ),
            (
                MINUTE * 4 + LIFETIME + just,
                vec![v4[1], v6[1]],
                vec![v4[1], v6[1]],
            ),
            (MINUTE * 5 + LIFETIME, vec![], vec![v4[1], v6[1]]),
        ];

        let mut tracker = EndpointTracker::default();
        for (at, found, want) in steps {
            tokio::time::sleep_until(start + at).await;
            assert_eq!(sorted(tracker.update(&found)), sorted(want), "{at:?}");
        }
    }

    /// Go's `TestEndpointTrackerMaxNum`.
    #[tokio::test(start_paused = true)]
    async fn only_the_latest_ports_stay() {
        let port = |port: usize| stun(&format!("192.0.2.1:{port}"));
        let mut tracker = EndpointTracker::default();
        for n in 0..=MAX_PER_ADDR {
            tracker.update(&[port(10_000 + n)]);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let got = tracker.update(&[port(10_100), port(10_101)]);
        let want = [10_003, 10_004, 10_005, 10_006, 10_100, 10_101].map(port);
        assert_eq!(sorted(got), sorted(want));

        // But all that we have just found are good.
        let many: Vec<_> = (10_200..10_205 + MAX_PER_ADDR).map(port).collect();
        assert_eq!(tracker.update(&many), many);
    }

    #[tokio::test(start_paused = true)]
    async fn endpoints_can_be_forgotten() {
        let (v4, v6) = (stun("192.0.2.1:1"), stun("[2001:db8::1]:1"));
        let mut tracker = EndpointTracker::default();
        tracker.update(&[v4, v6]);
        tracker.retain(|addr| addr.is_ipv6());
        assert_eq!(tracker.update(&[]), [v6]);
    }
}
