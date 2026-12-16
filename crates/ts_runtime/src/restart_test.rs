//! Tests how long a node is cut off from a peer that restarts.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};
use ts_dataplane::async_tokio::{FromUnderlay, Tx};
use ts_derp::RegionId;
use ts_keys::{NodePublicKey, NodeState};
use ts_netstack_smoltcp::CreateSocket;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    Config, Env, GetChannel, Runtime,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    multiderp::DerpTransportMap,
    test_control::TestControl,
};

const ECHO_PORT: u16 = 7;

/// Asks a runtime for its environment.
struct GetEnv;

impl Message<GetEnv> for Runtime {
    type Reply = Result<Env, crate::Error>;

    async fn handle(&mut self, _: GetEnv, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.env.clone())
    }
}

/// Takes the place of a DERP server: passes packets on to the node with the key that they are for.
#[derive(Clone, Default)]
struct Relay(Arc<Mutex<HashMap<NodePublicKey, ToNode>>>);

type ToNode = (UnderlayTransportId, Tx<FromUnderlay>);

impl Relay {
    const REGION: u32 = 1;

    /// Connects a node, in place of an earlier one with its key.
    async fn connect(&self, runtime: &ActorRef<Runtime>, key: NodePublicKey) {
        let env = runtime.ask(GetEnv).await.unwrap();
        let transport = env.ask::<DataplaneActor, _>(None, NewUnderlayTransport, true);
        let (id, mut from_node, to_node) = transport.await.unwrap();
        self.0.lock().unwrap().insert(key, (id, to_node));

        let region = RegionId(Self::REGION.try_into().unwrap());
        let map = DerpTransportMap(Arc::new([(region, id)].into()));
        env.publish(map).await.unwrap();

        let relay = self.clone();
        tokio::spawn(async move {
            while let Some((to, packets)) = from_node.recv().await {
                let to = to.as_derp().unwrap();
                let to = relay.0.lock().unwrap().get(&to).cloned();
                if let Some((id, tx)) = to {
                    // This fails while the other node is gone.
                    tx.send((id, DynEndpoint::derp(key), packets)).await.ok();
                }
            }
        });
    }
}

/// A node with a control server of its own.
struct TestNode {
    id: u8,
    keys: NodeState,
    port: u16,
    control: TestControl,
    runtime: ActorRef<Runtime>,
}

impl TestNode {
    async fn start(id: u8, keys: NodeState, port: u16, relay: &Relay) -> Self {
        let control = TestControl::start().await;
        let runtime = Runtime::spawn(Config {
            control_config: ts_control::Config {
                server_url: control.url.clone(),
                ..Default::default()
            },
            auth_key: None,
            keys: keys.clone(),
            udp_buffer_size: 4096,
            udp_message_count: 32,
            udp_port: port,
            port_mapping: false,
        });
        control.wait_for(|requests| requests.streams == 1).await;
        relay.connect(&runtime, keys.node_keys.public).await;
        Self {
            id,
            keys,
            port,
            control,
            runtime,
        }
    }

    fn address(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id)
    }

    /// The node as the control server describes it.
    fn describe(&self) -> Value {
        let addresses = [
            format!("{}/32", self.address()),
            format!("fd7a:115c:a1e0::{}/128", self.id),
        ];
        json!({
            "ID": self.id,
            "StableID": format!("n{}", self.id),
            "Name": format!("node{}.example.ts.net.", self.id),
            "User": 1,
            "Cap": 152,
            "Key": self.keys.node_keys.public,
            "DiscoKey": self.keys.disco_keys.public,
            "Addresses": addresses,
            "AllowedIPs": addresses,
            "HomeDERP": Relay::REGION,
            "Endpoints": [format!("127.0.0.1:{}", self.port)],
        })
    }

    fn knows(&self, peer: &Self) {
        self.control.send(&json!({
            "Node": self.describe(),
            "Peers": [peer.describe()],
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
        }));
    }

    async fn bind(&self, port: u16) -> ts_netstack_smoltcp::netsock::UdpSocket {
        let (channel,) = self.runtime.ask(GetChannel).await.unwrap();
        channel
            .udp_bind((self.address(), port).into())
            .await
            .unwrap()
    }

    /// Answers every packet with itself.
    async fn echo(&self) -> JoinHandle<()> {
        let sock = self.bind(ECHO_PORT).await;
        tokio::spawn(async move {
            while let Ok((from, packet)) = sock.recv_from_bytes().await {
                sock.send_to(from, &packet).await.unwrap();
            }
        })
    }
}

async fn free_port() -> u16 {
    let sock = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
    sock.local_addr().unwrap().port()
}

/// How long it takes until a packet of `node` is answered, if it sends ten in a second.
async fn until_answered(node: &TestNode, peer: &TestNode, limit: Duration) -> Duration {
    let sock = node.bind(1000 + rand::random::<u16>() % 1000).await;
    let to: SocketAddr = (peer.address(), ECHO_PORT).into();
    let start = Instant::now();
    while start.elapsed() < limit {
        sock.send_to(to, b"hello").await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes());
        if answer.await.is_ok() {
            return start.elapsed();
        }
    }
    panic!("no answer within {limit:?}");
}

/// Restarts the peer of a node that has a session with it.
async fn cut_off_after_restart(new_port: bool, told: bool) -> Duration {
    let relay = Relay::default();
    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let echo = b.echo().await;
    until_answered(&a, &b, Duration::from_secs(30)).await;
    // Until they have a direct path.
    tokio::time::sleep(Duration::from_secs(8)).await;
    until_answered(&a, &b, Duration::from_secs(1)).await;

    echo.abort();
    Runtime::stop(&b.runtime).await;
    // As with a node that starts again with its saved keys: the disco key is never saved.
    let keys = NodeState {
        disco_keys: NodeState::generate().disco_keys,
        ..b.keys.clone()
    };
    let port = if new_port { free_port().await } else { b.port };
    let b = TestNode::start(2, keys, port, &relay).await;
    b.knows(&a);
    b.echo().await;
    if told {
        a.knows(&b);
    }
    let cut_off = until_answered(&a, &b, Duration::from_secs(200)).await;
    Runtime::stop(&a.runtime).await;
    Runtime::stop(&b.runtime).await;
    cut_off
}

/// Once the control server says that the peer has a new disco key, the next packet starts a new handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_is_back_at_once() {
    let (same_port, new_port) = tokio::join!(
        cut_off_after_restart(false, true),
        cut_off_after_restart(true, true),
    );
    println!("same port: {same_port:?}, new port: {new_port:?}");
    assert!(same_port.max(new_port) < Duration::from_secs(5));
}

/// If the control server says nothing, it takes until the node notices that it gets no answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_is_back_without_news() {
    let cut_off = cut_off_after_restart(false, false).await;
    println!("{cut_off:?}");
    assert!(cut_off < Duration::from_secs(20));
}
