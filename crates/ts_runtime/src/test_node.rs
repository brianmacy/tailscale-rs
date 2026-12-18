//! Whole nodes, for tests: each has a control server of its own, and they share a relay.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    sync::{Arc, Mutex},
};

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, task::JoinHandle};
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

pub const ECHO_PORT: u16 = 7;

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
pub struct Relay(
    Arc<Mutex<HashMap<NodePublicKey, ToNode>>>,
    Arc<std::sync::atomic::AtomicBool>,
);

type ToNode = (UnderlayTransportId, Tx<FromUnderlay>);

impl Relay {
    const REGION: u32 = 1;

    /// Passes nothing on from now on, as when DERP is blocked.
    pub fn cut(&self) {
        self.1.store(true, std::sync::atomic::Ordering::Relaxed);
    }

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
                if relay.1.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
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
pub struct TestNode {
    id: u8,
    pub keys: NodeState,
    pub port: u16,
    control: TestControl,
    pub runtime: ActorRef<Runtime>,
}

impl TestNode {
    pub async fn start(id: u8, keys: NodeState, port: u16, relay: &Relay) -> Self {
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

    pub fn address(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id)
    }

    pub fn address_v6(&self) -> Ipv6Addr {
        Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, self.id.into())
    }

    /// The node as the control server describes it.
    fn describe(&self) -> Value {
        let addresses = [
            format!("{}/32", self.address()),
            format!("{}/128", self.address_v6()),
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

    /// Tells the node of a peer, with which every port is open.
    pub fn knows(&self, peer: &Self) {
        self.knows_with_ports(peer, 0..=u16::MAX);
    }

    /// Tells the node of a peer, with which only `ports` are open.
    pub fn knows_with_ports(&self, peer: &Self, ports: RangeInclusive<u16>) {
        let ports = json!({"First": ports.start(), "Last": ports.end()});
        self.control.send(&json!({
            "Node": self.describe(),
            "Peers": [peer.describe()],
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": ports}]}],
        }));
    }

    /// Sends the node a map response from its control server.
    pub fn send(&self, response: &Value) {
        self.control.send(response);
    }

    pub async fn bind(&self, port: u16) -> ts_netstack_smoltcp::netsock::UdpSocket {
        let (channel,) = self.runtime.ask(GetChannel).await.unwrap();
        channel
            .udp_bind((self.address(), port).into())
            .await
            .unwrap()
    }

    /// Answers every packet with itself.
    pub async fn echo(&self) -> JoinHandle<()> {
        let sock = self.bind(ECHO_PORT).await;
        tokio::spawn(async move {
            while let Ok((from, packet)) = sock.recv_from_bytes().await {
                sock.send_to(from, &packet).await.unwrap();
            }
        })
    }
}

pub async fn free_port() -> u16 {
    let sock = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
    sock.local_addr().unwrap().port()
}
