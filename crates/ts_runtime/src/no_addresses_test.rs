//! A node that control sends without addresses carries no traffic, and works once control sends them, on the same
//! connection to control (#59).

use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::timeout;
use ts_keys::NodeState;

use crate::test_node::{ECHO_PORT, Relay, TestNode, free_port};

/// How long an answer may take once the node has its addresses: the peers find each other first.
const PATIENCE: Duration = Duration::from_secs(10);

/// Whether a datagram from `from` to the echo of `to` comes back within `wait`, sent every 100 ms meanwhile.
async fn echoed(from: &TestNode, port: u16, to: &TestNode, wait: Duration) -> bool {
    let sock = from.bind(port).await;
    let remote = (to.address(), ECHO_PORT).into();
    let tries = async {
        loop {
            sock.send_to(remote, b"are you there").await.unwrap();
            let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes()).await;
            if let Ok(Ok((_, answer))) = answer {
                assert_eq!(&answer[..], b"are you there");
                return;
            }
        }
    };
    timeout(wait, tries).await.is_ok()
}

/// What control tells `node` of itself and of `peer`, with the node's addresses only if `addresses`.
fn netmap(node: &TestNode, peer: &TestNode, addresses: bool) -> Value {
    let mut us = node.describe();
    if !addresses {
        us["Addresses"] = Value::Null;
        us["AllowedIPs"] = Value::Null;
    }
    json!({
        "Node": us,
        "Peers": [peer.describe()],
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_addresses_carries_nothing_until_it_has_them() {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    // B knows A with its addresses, as control would tell it: A alone doesn't have them.
    a.send(&netmap(&a, &b, false));
    b.knows(&a);
    let _a_echo = a.echo().await;
    let _b_echo = b.echo().await;

    assert!(
        !echoed(&b, 1000, &a, Duration::from_secs(2)).await,
        "B reached A"
    );
    assert!(
        !echoed(&a, 1001, &b, Duration::from_secs(2)).await,
        "A reached B"
    );

    a.send(&netmap(&a, &b, true));
    assert!(echoed(&b, 1002, &a, PATIENCE).await, "B doesn't reach A");
    assert!(echoed(&a, 1003, &b, PATIENCE).await, "A doesn't reach B");
    assert_eq!(a.control.requests().streams, 1);
}
