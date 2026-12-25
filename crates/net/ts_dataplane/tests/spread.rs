//! Many peers with a little each, as an exit node with many clients has, are opened and sealed on several cores,
//! not one after the other on the task that routes them. In a file of its own: it counts the chunks that all
//! dataplanes of the process run on other workers.

#![cfg(feature = "async_tokio")]

mod common;

use std::time::Duration;

use common::nodes::*;
use ts_dataplane::async_tokio::DataPlane;

const PEERS: usize = 8;
const EACH: usize = 16;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_little_for_each_of_many_peers_is_spread() {
    let Star {
        mut a,
        mut peers,
        held,
        a_running,
        ..
    } = star(PEERS).await;
    // Only one chunk of all is done on the task that routes them.
    let spread = if std::thread::available_parallelism().unwrap().get() > 2 {
        PEERS - 1
    } else {
        0
    };
    // Let what setting up started settle.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Sealing: one batch from A's TUN with a little for each peer.
    let before = DataPlane::chunks_run_elsewhere();
    let packets = peers
        .iter()
        .flat_map(|peer| batch(&a, peer, b'a', 0, EACH).1)
        .collect();
    a.up.send((a.overlay_id, packets)).await.unwrap();
    for peer in &mut peers {
        let got = arrived(&mut peer.down, Duration::from_millis(200)).await;
        assert_eq!(count(&got, b'a'), EACH);
    }
    assert_eq!(DataPlane::chunks_run_elsewhere() - before, spread, "sealed");

    // Opening: a little from each peer, waiting for A at once.
    stop(a_running).await;
    let mut from_peers = vec![];
    for (i, peer) in peers.iter().enumerate() {
        hold(&held[i]);
        peer.up
            .send(batch(peer, &a, marker(i), 1, EACH))
            .await
            .unwrap();
        from_peers.push(take_held(&held[i], EACH).await);
    }
    let before = DataPlane::chunks_run_elsewhere();
    for (peer, packets) in peers.iter().zip(from_peers) {
        let ep = ts_transport::DynEndpoint::derp(peer.key.public);
        a.arrivals.receive((a.underlay, ep, packets)).unwrap();
    }
    assert_eq!(DataPlane::chunks_run_elsewhere() - before, spread, "opened");

    tokio::spawn(a.dp.clone().run());
    let got = arrived(&mut a.down, Duration::from_millis(500)).await;
    for i in 0..PEERS {
        assert_eq!(count(&got, marker(i)), EACH, "from peer {i}");
    }
}
