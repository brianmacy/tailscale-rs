//! Tests that a node goes on working while somebody sends it more packets than it can handle.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use kameo::actor::Spawn;
use tokio::{net::UdpSocket, time::timeout};
use ts_disco_protocol::{Packet, Ping, Pong};
use ts_keys::{DiscoKeyPair, DiscoPublicKey, NodeState};
use ts_transport::{DynEndpoint, PeerId};

use crate::{
    Env,
    dataplane::DataplaneActor,
    direct::DirectActor,
    disco::{Disco, SendDisco},
    peer_tracker, test_util,
};

const WAIT: Duration = Duration::from_millis(200);

/// One flood at a time. Each takes whole cores, and on a small machine such as a CI runner two of them leave
/// nothing for the node, nor for the other tests.
pub(crate) static ONE_FLOOD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How many threads flood: two, but no more than half the cores.
pub(crate) fn flooders() -> usize {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    (cores / 2).clamp(1, 2)
}

fn ping(from: &DiscoKeyPair, to: &DiscoPublicKey) -> Bytes {
    Disco::mk_pkt::<Ping>(Ping::size_with_padding(0), from, to, |ping| {
        ping.tx_id = rand::random()
    })
}

/// Whether a ping is answered.
async fn answers(sock: &UdpSocket, node: SocketAddr, peer: &DiscoKeyPair, us: &NodeState) -> bool {
    let ping = ping(peer, &us.disco_keys.public);
    sock.send_to(&ping, node).await.unwrap();
    let pong = async {
        let mut buf = [0; 2048];
        loop {
            let (len, _) = sock.recv_from(&mut buf).await.unwrap();
            if len == 0 {
                // What a socket that the node opens for this address alone sends first, on a Mac.
                continue;
            }
            let packet = Packet::from_encrypted_bytes_mut(&mut buf[..len]).unwrap();
            let packet = packet.decrypt_in_place(&peer.private).unwrap();
            // The node also pings us, to see whether we are here.
            if packet.as_msg::<Pong>().is_some() {
                break;
            }
        }
    };
    timeout(WAIT, pong).await.is_ok()
}

/// Sends the packet again and again while the node gets pings of a peer.
async fn pings_are_answered_during(flood: impl Fn(&NodeState, &NodeState) -> Vec<u8>) {
    let _one = ONE_FLOOD.lock().await;
    let us = NodeState::generate();
    let env = Env::new(us.clone());
    let [peer, other] = [NodeState::generate(), NodeState::generate()];
    let mut txn = env.kv_store().begin_transaction(peer_tracker::KV_OWNER);
    for (i, keys) in (1..).zip([&peer, &other]) {
        let mut node = test_util::node(i);
        node.node_key = keys.node_keys.public;
        node.disco_key = Some(keys.disco_keys.public);
        txn.Peers.insert(PeerId(i.into()), node);
    }
    txn.commit().unwrap();
    DataplaneActor::spawn(env.clone()).wait_for_startup().await;
    Disco::spawn(env.clone()).wait_for_startup().await;
    let direct = DirectActor::spawn((env.clone(), 0));
    direct.wait_for_startup().await;

    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let hello = SendDisco {
        ep: DynEndpoint::udp(sock.local_addr().unwrap()),
        buf: Bytes::from_static(b"hello"),
        ty: ts_disco_protocol::MessageType::Ping,
        asks: true,
        peer: None,
    };
    direct.ask(hello).await.unwrap();
    let mut buf = [0; 64];
    let hello = test_util::arrives(&sock, sock.recv_from(&mut buf)).await;
    let (_, node) = hello.unwrap().unwrap();
    assert!(answers(&sock, node, &peer.disco_keys, &us).await);

    let stop = Arc::new(AtomicBool::new(false));
    let flood = flood(&us, &other);
    let flooders: Vec<_> = (0..flooders())
        .map(|_| {
            let (stop, flood) = (stop.clone(), flood.clone());
            std::thread::spawn(move || {
                let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    // This fails while the system has no space for more.
                    sock.send_to(&flood, node).ok();
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Most pings can get lost, as the system has to drop most packets. But not all.
    let some = async {
        for _ in 0..5 {
            while !answers(&sock, node, &peer.disco_keys, &us).await {}
        }
    };
    let some = timeout(Duration::from_secs(20), some).await;
    stop.store(true, Ordering::Relaxed);
    for flooder in flooders {
        flooder.join().unwrap();
    }
    some.expect("no pings are answered");

    // What still waits is handled soon.
    let again = async {
        for _ in 0..5 {
            while !answers(&sock, node, &peer.disco_keys, &us).await {}
        }
    };
    let again = timeout(Duration::from_secs(5), again).await;
    again.expect("no pings are answered afterwards");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_can_not_stop_the_answers() {
    pings_are_answered_during(|_, _| [&[4, 0, 0, 0][..], &[7; 1300]].concat()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_can_not_stop_the_answers_to_others() {
    pings_are_answered_during(|us, other| ping(&other.disco_keys, &us.disco_keys.public).to_vec())
        .await;
}
