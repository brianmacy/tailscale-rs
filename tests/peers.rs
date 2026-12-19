//! A device lists another device of the tailnet among its peers. Needs the tailnet: runs only
//! with `TS_RS_TEST_NET` and `TS_RS_TEST_AUTHKEY` (a reusable key).

use std::time::Duration;

use tailscale::{Config, Device};
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(30);

#[tracing_test::traced_test]
#[tokio::test]
async fn peers_include_another_device() {
    if !ts_test_util::run_net_tests() {
        tracing::warn!("net tests disabled");
        return;
    }

    let key = ts_test_util::auth_key().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut devices = Vec::new();
    for name in ["one.json", "two.json"] {
        let config = Config::default_with_key_file(dir.path().join(name))
            .await
            .unwrap();
        devices.push(Device::new(&config, Some(key.clone())).await.unwrap());
    }
    let two = devices[1].self_node().await.unwrap();

    let found = timeout(PATIENCE, async {
        loop {
            let peers = devices[0].peers().await.unwrap();
            if let Some(peer) = peers
                .into_iter()
                .find(|peer| peer.stable_id == two.stable_id)
            {
                return peer;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the second device is listed");
    assert_eq!(found.tailnet_address, two.tailnet_address);
}
