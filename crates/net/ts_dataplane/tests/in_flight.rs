//! A peer that is removed, or gets a new key, while its packets are being sealed or opened on other threads:
//! nothing negotiated with the old key may reach anyone.

#![cfg(feature = "async_tokio")]

mod common;

use common::*;
use ts_dataplane::InboundLater;
use ts_packet::Slabs;
use ts_tunnel::{NodeKeyPair, PeerConfig};

const PEER_ID: ts_tunnel::PeerId = ts_tunnel::PeerId(PEER.0);

/// A's data for B, waiting to be sealed, with B's key when it was taken.
fn sealing(a: &mut ts_dataplane::DataPlane) -> Vec<ts_tunnel::SealJob> {
    let mut slabs = Slabs::default();
    let packets = (0..8).map(|i| packet(&mut slabs, i)).collect();
    a.process_outbound_later(packets)
        .sealing
        .into_iter()
        .map(|(peer, _, job)| {
            assert_eq!(peer, PEER_ID);
            job
        })
        .collect()
}

#[test]
fn data_sealed_for_a_peer_that_went_or_was_rekeyed_stays() {
    let (mut a, _b, _) = connected();
    let key = a.wireguard.peer_key(PEER_ID);
    assert!(a.still_sealing_for(PEER_ID, key));

    // Its config changes, but not its key: it goes.
    let jobs = sealing(&mut a);
    a.wireguard
        .upsert_peer(PeerConfig::new(PEER_ID, key.unwrap(), [0; 32]));
    assert!(a.still_sealing_for(PEER_ID, key));

    // A new key: what was sealed for the old one stays.
    a.wireguard.upsert_peer(PeerConfig::new(
        PEER_ID,
        NodeKeyPair::random().public,
        [0; 32],
    ));
    let sealed: Vec<_> = jobs.into_iter().flat_map(|job| job.seal()).collect();
    assert_eq!(sealed.len(), 8);
    assert!(!a.still_sealing_for(PEER_ID, key));

    // Gone.
    let (mut a, _b, _) = connected();
    let key = a.wireguard.peer_key(PEER_ID);
    let _jobs = sealing(&mut a);
    a.wireguard.remove_peer(PEER_ID);
    assert!(!a.still_sealing_for(PEER_ID, key));
}

/// What arrived for a session that is gone by the time it is opened is dropped, not delivered.
#[test]
fn data_opened_for_a_peer_that_went_or_was_rekeyed_is_dropped() {
    for change in ["rekeyed", "removed", "unchanged"] {
        let (mut a, mut b, from_a) = connected();
        let mut slabs = Slabs::default();
        let packets = (0..8).map(|i| packet(&mut slabs, i)).collect();
        let sealed = to_b(&mut a, packets);

        let mut later = b.process_inbound_later(0.into(), &from_a, sealed);
        let jobs = core::mem::take(&mut later.received.opening);
        assert!(!jobs.is_empty());
        match change {
            "rekeyed" => {
                b.wireguard.upsert_peer(PeerConfig::new(
                    PEER_ID,
                    NodeKeyPair::random().public,
                    [0; 32],
                ));
            }
            "removed" => {
                b.wireguard.remove_peer(PEER_ID);
            }
            _ => {}
        }
        // Opened elsewhere meanwhile.
        let opened: Vec<_> = jobs
            .into_iter()
            .map(|(peer, job)| (peer, job.open()))
            .collect();
        let empty = InboundLater {
            received: Default::default(),
            disco: vec![],
            stun: vec![],
        };
        let delivered: usize = b
            .finish_inbound(empty, opened)
            .to_local
            .into_values()
            .map(|packets| packets.len())
            .sum();
        let expected = if change == "unchanged" { 8 } else { 0 };
        assert_eq!(delivered, expected, "{change}");
    }
}
