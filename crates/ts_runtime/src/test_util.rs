//! Helpers for tests.

use ts_control::{Node, StableNodeId, TailnetAddress};

/// A peer with the given id, and addresses and names that follow from it.
pub fn node(id: u8) -> Node {
    Node {
        id: id.into(),
        stable_id: StableNodeId(format!("n{id}")),
        hostname: format!("peer{id}"),
        user_id: 1,
        capability_version: Default::default(),
        status: Default::default(),
        tailnet: None,
        node_capabilities: Default::default(),
        tags: vec![],
        tailnet_address: TailnetAddress {
            ipv4: format!("100.64.0.{id}/32").parse().unwrap(),
            ipv6: format!("fd7a:115c:a1e0::{id}/128").parse().unwrap(),
        },
        node_key: ts_keys::NodeKeyPair::random().public,
        node_key_expiry: None,
        expired: false,
        machine_key: None,
        disco_key: None,
        tailnet_lock_key_signature: None,
        accepted_routes: vec![],
        underlay_addresses: vec![],
        derp_region: None,
    }
}
