//! Helpers for tests.

use std::{
    io,
    sync::{Arc, LazyLock, Mutex},
};

use tracing::{
    Dispatch,
    subscriber::{DefaultGuard, NoSubscriber},
};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};
use ts_control::{Node, StableNodeId, TailnetAddress};

/// What has been logged.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    /// The lines since the last call.
    pub fn take(&self) -> Vec<String> {
        let log = std::mem::take(&mut *self.0.lock().unwrap());
        let log = String::from_utf8(log).unwrap();
        log.lines().map(str::to_owned).collect()
    }
}

impl io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Collects what this thread logs under a target at the level INFO, until the guard is dropped.
pub fn capture_log(target: &str) -> (Log, DefaultGuard) {
    // As long as there is only one, a message that another test's thread logs first is off for all threads.
    static OTHER: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(NoSubscriber::new()));
    LazyLock::force(&OTHER);

    let log = Log::default();
    let writer = log.clone();
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(move || writer.clone());
    let filter = Targets::new().with_target(target, tracing::Level::INFO);
    let guard = tracing_subscriber::registry()
        .with(layer)
        .with(filter)
        .set_default();
    (log, guard)
}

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
