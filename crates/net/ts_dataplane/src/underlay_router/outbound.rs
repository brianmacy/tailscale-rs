//! Outbound underlay routing, for originating from the local device.

use std::{collections::HashMap, sync::Arc};

use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

/// Routes packets that originate from the local device.
#[derive(Default, Clone, PartialEq)]
pub struct Router {
    /// The transport to use for sending to each wireguard peer.
    pub table: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,

    /// The transport to also send repeated handshakes to, if it isn't the one in `table`.
    ///
    /// As in Go's magicsock, this is DERP for peers with a direct path. Hybrid post-quantum
    /// handshakes are larger than other packets, and the path may not be able to deliver them.
    pub handshake_retries: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,

    /// The peers whose path in `table` takes small packets only, and the largest packet for each in the tunnel, such
    /// as [`crate::SMALL_PATH_INNER`]: what goes to them is fitted to it (brianmacy/tailscale-rs#69).
    pub small: HashMap<PeerId, u16>,

    /// The identifications for what is split for each of `small`, see [`crate::fit::Ids`].
    pub(crate) ids: HashMap<PeerId, Arc<crate::fit::Ids>>,

    /// What the dataplane notes for the path discoverer of the peers whose path it watches, see
    /// [`crate::SizeWatch`].
    pub watch: HashMap<PeerId, Arc<crate::SizeWatch>>,
}

/// The outcome of routing packets.
pub type Result = HashMap<(UnderlayTransportId, DynEndpoint), Vec<PacketMut>>;

impl Router {
    /// Sets the transport for each peer. The size watches of peers without one are dropped, but for one that a path
    /// discoverer still holds, see [`crate::HeldSizeWatch`]: it is dropped at a later change, after the discoverer has
    /// let it go, and one that asks again gets a new one.
    pub fn set_table(&mut self, table: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>) {
        self.watch
            .retain(|peer, watch| table.contains_key(peer) || watch.is_held());
        self.table = table;
    }

    /// Sets the peers whose path takes small packets only, see [`Self::small`]. Each keeps its identifications while it
    /// stays.
    pub fn set_small(&mut self, small: HashMap<PeerId, u16>) {
        self.ids.retain(|peer, _| small.contains_key(peer));
        for peer in small.keys() {
            self.ids.entry(*peer).or_default();
        }
        self.small = small;
    }

    /// What to fit packets to for `peer`: the largest in the tunnel, and its identifications, if its path takes small
    /// packets only.
    pub(crate) fn small_for(&self, peer: &PeerId) -> Option<(u16, &crate::fit::Ids)> {
        Some((*self.small.get(peer)?, self.ids.get(peer)?))
    }

    /// Assigns a batch of packets to their next hop.
    ///
    /// Packets that don't match any routes are dropped.
    pub fn route(&self, batches: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>) -> Result {
        let mut ret = Result::default();

        for (peer_id, packets) in batches {
            if let Some((transport, ep)) = self.handshake_retries.get(&peer_id) {
                for packet in &packets {
                    if ts_tunnel::is_handshake_retry(packet.as_ref()) {
                        ret.entry((*transport, ep.clone()))
                            .or_default()
                            .push(packet.clone());
                    }
                }
            }

            if let Some((transport, ep)) = self.table.get(&peer_id) {
                ret.entry((*transport, ep.clone()))
                    .or_default()
                    .extend(packets);
            }
        }

        ret
    }
}

#[cfg(test)]
mod tests {
    use ts_transport::{Endpoint, EndpointStorage};

    use super::*;

    #[derive(Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
    struct DummyEndpoint(&'static str);

    impl Endpoint for DummyEndpoint {
        fn ty(&self) -> &str {
            "dummy"
        }

        fn ep_clone(&self) -> EndpointStorage {
            ts_transport::smallbox::smallbox![*self]
        }
    }

    #[test]
    fn test_outbound_underlay() {
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let peer_c = PeerId(3);
        let peer_d = PeerId(4);
        let peer_e = PeerId(5);

        let info_a: DynEndpoint = DummyEndpoint("abc").into();
        let info_b: DynEndpoint = DummyEndpoint("def").into();
        let info_c: DynEndpoint = DummyEndpoint("ghi").into();
        let info_e: DynEndpoint = DummyEndpoint("jkl").into();

        let transport_a = 5.into();
        let transport_b = 6.into();
        let transport_c = 7.into();

        let mut router = Router::default();
        router.table.insert(peer_a, (transport_b, info_a.clone()));
        router.table.insert(peer_b, (transport_a, info_b.clone()));
        router.table.insert(peer_c, (transport_b, info_c.clone()));
        router.table.insert(peer_e, (transport_c, info_e.clone()));

        let mut got = router.route([
            (peer_a, vec![b"foo".into(), b"bar".into()]),
            (peer_b, vec![b"qux".into(), b"xyzzy".into()]),
            (peer_c, vec![b"frobozz".into(), b"zork".into()]),
            (peer_d, vec![b"frotz".into(), b"get lamp".into()]),
        ]);

        let mut want = Result::from([
            (
                (transport_b, info_a.clone()),
                vec![b"foo".into(), b"bar".into()],
            ),
            (
                (transport_a, info_b.clone()),
                vec![b"qux".into(), b"xyzzy".into()],
            ),
            (
                (transport_b, info_c.clone()),
                vec![b"frobozz".into(), b"zork".into()],
            ),
        ]);

        // Hashmap traversal is non-deterministic, so packets from different peers may be reordered.
        // For the test, sort everything.
        for pkts in got.values_mut() {
            pkts.sort();
        }
        for pkts in want.values_mut() {
            pkts.sort();
        }

        let mut got = got.into_iter().collect::<Vec<_>>();
        let mut want = want.into_iter().collect::<Vec<_>>();

        got.sort();
        want.sort();

        assert_eq!(got, want);
    }

    /// The size watch of a peer that has no route any more is dropped, unless its path discoverer still holds it; then
    /// it stays, and is dropped at a later change once the discoverer has let it go (#69).
    #[test]
    fn size_watches_of_peers_that_are_gone_are_dropped() {
        let now = std::time::Instant::now();
        let route = (
            UnderlayTransportId::from(5),
            DynEndpoint::from(DummyEndpoint("abc")),
        );
        let (kept, gone, held) = (PeerId(1), PeerId(2), PeerId(3));
        let mut router = Router::default();
        for peer in [kept, gone, held] {
            router
                .watch
                .insert(peer, Arc::new(crate::SizeWatch::new(now)));
        }
        let holder = router.watch[&held].hold();
        router.set_table([(kept, route.clone())].into());
        let mut left: Vec<_> = router.watch.keys().copied().collect();
        left.sort_by_key(|peer| peer.0);
        assert_eq!(left, [kept, held]);

        drop(holder);
        router.set_table([(kept, route)].into());
        assert_eq!(router.watch.keys().copied().collect::<Vec<_>>(), [kept]);
    }

    #[test]
    fn handshake_retries_are_mirrored() {
        let direct = (5.into(), DummyEndpoint("direct").into());
        let derp = (6.into(), DummyEndpoint("derp").into());
        let first: &[u8] = &[1, 0, 0, 0, 42];
        let retry: &[u8] = &[1, 0, 0, 0x80, 42];
        let data: &[u8] = &[4, 0, 0, 0, 42];

        let mut router = Router::default();
        router.table.insert(PeerId(1), direct.clone());
        router.handshake_retries.insert(PeerId(1), derp.clone());
        router.table.insert(PeerId(2), derp.clone());

        let route = |peer, packets: &[&[u8]]| {
            let packets = packets.iter().map(|&packet| packet.into()).collect();
            router.route([(PeerId(peer), packets)])
        };
        assert_eq!(
            route(1, &[first, data]),
            Result::from([(direct.clone(), vec![first.into(), data.into()])])
        );
        assert_eq!(
            route(1, &[data, retry]),
            Result::from([
                (direct, vec![data.into(), retry.into()]),
                (derp.clone(), vec![retry.into()]),
            ])
        );
        assert_eq!(
            route(2, &[retry]),
            Result::from([(derp, vec![retry.into()])])
        );
    }
}
