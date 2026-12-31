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
use ts_dataplane::async_tokio::Arrivals;
use ts_derp::RegionId;
use ts_keys::{NodePublicKey, NodeState};
use ts_netstack_smoltcp::CreateSocket;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    Config, Env, GetChannel, Runtime,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    multiderp::DerpTransportMap,
    test_control::TestControl,
};

/// The UDP port on which [`TestNode::echo`] answers.
pub const ECHO_PORT: u16 = 7;

/// Asks a runtime for its environment.
struct GetEnv;

impl Message<GetEnv> for Runtime {
    type Reply = Result<Env, crate::Error>;

    async fn handle(&mut self, _: GetEnv, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.env.clone())
    }
}

/// Takes the place of a DERP server: passes packets on to the node with the key that they are for. With a
/// [`Link`], it delays, loses and reorders them on the way, as a link between the nodes would (#35).
#[derive(Clone, Default)]
pub struct Relay(
    Arc<Mutex<HashMap<NodePublicKey, ToNode>>>,
    Arc<std::sync::atomic::AtomicBool>,
    Option<Arc<Mutex<Line>>>,
);

/// What a link between the nodes does to each packet that the [`Relay`] passes on, in each direction alike.
#[derive(Debug, Clone, Copy)]
pub struct Link {
    /// How long a packet takes one way: half of a round trip.
    pub one_way: core::time::Duration,
    /// The share of packets lost at random.
    pub loss: f64,
    /// The share of packets held back by another half of `one_way`, so that later ones pass them.
    pub reorder: f64,
    /// Where the random numbers begin. It is printed, so that a run can be made again.
    pub seed: u64,
}

/// A [`Link`] at work: its random numbers, what it is told to lose, and the packets under way.
struct Line {
    link: Link,
    rng: rand::rngs::StdRng,
    /// How many of the next packets are lost, whatever `link.loss` says.
    lose_next: usize,
    /// How many were lost, and how many held back.
    lost: u64,
    reordered: u64,
    under_way: tokio::sync::mpsc::UnboundedSender<UnderWay>,
}

/// Packets from a node to another, which arrive at a time.
type UnderWay = (
    tokio::time::Instant,
    NodePublicKey,
    NodePublicKey,
    Vec<PacketMut>,
);

#[derive(Clone)]
enum ToNode {
    /// A node's runtime.
    Runtime(UnderlayTransportId, Arrivals),
    /// A test, which plays a node: it gets who sent the packets, and the packets.
    Tap(tokio::sync::mpsc::UnboundedSender<(NodePublicKey, Vec<PacketMut>)>),
}

impl Relay {
    const REGION: u32 = 1;

    /// A relay whose packets go over `link`, which it prints.
    pub fn with_link(link: Link) -> Self {
        use rand::SeedableRng;

        eprintln!("the relay's link: {link:?}");
        let (under_way, packets) = tokio::sync::mpsc::unbounded_channel();
        let relay = Self(
            Default::default(),
            Default::default(),
            Some(Arc::new(Mutex::new(Line {
                link,
                rng: rand::rngs::StdRng::seed_from_u64(link.seed),
                lose_next: 0,
                lost: 0,
                reordered: 0,
                under_way,
            }))),
        );
        // It holds no `Relay`, so it ends once the last of them is gone.
        tokio::spawn(carry(relay.0.clone(), relay.1.clone(), packets));
        relay
    }

    /// Loses the next `n` packets, in either direction: for a loss at a moment that the test chooses.
    pub fn lose_next(&self, n: usize) {
        self.line().lose_next = n;
    }

    /// How many packets the link lost so far, and how many it held back.
    pub fn lost_and_reordered(&self) -> (u64, u64) {
        let line = self.line();
        (line.lost, line.reordered)
    }

    fn line(&self) -> std::sync::MutexGuard<'_, Line> {
        self.2
            .as_ref()
            .expect("a relay with a link")
            .lock()
            .unwrap()
    }

    /// Passes nothing on from now on, as when DERP is blocked. The nodes still take DERP to be up.
    pub fn cut(&self) {
        self.1.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Connects a node that a test plays, with the key `key`: what is sent to it comes out of the receiver.
    pub fn tap(
        &self,
        key: NodePublicKey,
    ) -> tokio::sync::mpsc::UnboundedReceiver<(NodePublicKey, Vec<PacketMut>)> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.0.lock().unwrap().insert(key, ToNode::Tap(tx));
        rx
    }

    /// Sends packets from `from` to the node with the key `to`, as DERP does, over the link if there is one.
    pub async fn deliver(&self, from: NodePublicKey, to: NodePublicKey, packets: Vec<PacketMut>) {
        let Some(line) = &self.2 else {
            return pass_on(&self.0, &self.1, from, to, packets).await;
        };
        use rand::RngExt;

        let now = tokio::time::Instant::now();
        let mut line = line.lock().unwrap();
        let link = line.link;
        let at = now + link.one_way;
        let (mut on_time, mut late) = (Vec::with_capacity(packets.len()), vec![]);
        let (mut lost, mut reordered) = (0, 0);
        for packet in packets {
            if line.lose_next > 0 {
                line.lose_next -= 1;
                lost += 1;
            } else if line.rng.random_bool(link.loss) {
                lost += 1;
            } else if line.rng.random_bool(link.reorder) {
                reordered += 1;
                late.push(packet);
            } else {
                on_time.push(packet);
            }
        }
        line.lost += lost;
        line.reordered += reordered;
        for (at, packets) in [(at, on_time), (at + link.one_way / 2, late)] {
            if !packets.is_empty() {
                // This fails once the carrying task is gone, at the end of the test.
                line.under_way.send((at, from, to, packets)).ok();
            }
        }
    }
}

/// Passes on the packets that are under way at their time, in the order of their times.
async fn carry(
    nodes: Arc<Mutex<HashMap<NodePublicKey, ToNode>>>,
    cut: Arc<std::sync::atomic::AtomicBool>,
    mut packets: tokio::sync::mpsc::UnboundedReceiver<UnderWay>,
) {
    let mut due = std::collections::BTreeMap::new();
    let mut count = 0u64;
    loop {
        let next = due.first_key_value().map(|(&(at, _), _)| at);
        tokio::select! {
            got = packets.recv() => {
                let Some((at, from, to, packets)) = got else { return };
                due.insert((at, count), (from, to, packets));
                count += 1;
            }
            () = tokio::time::sleep_until(next.unwrap_or_else(tokio::time::Instant::now)), if next.is_some() => {
                let (_, (from, to, packets)) = due.pop_first().expect("one is due");
                pass_on(&nodes, &cut, from, to, packets).await;
            }
        }
    }
}

/// Passes packets from `from` on to the node with the key `to`, unless the relay is cut.
async fn pass_on(
    nodes: &Mutex<HashMap<NodePublicKey, ToNode>>,
    cut: &std::sync::atomic::AtomicBool,
    from: NodePublicKey,
    to: NodePublicKey,
    packets: Vec<PacketMut>,
) {
    if cut.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let to = nodes.lock().unwrap().get(&to).cloned();
    match to {
        Some(ToNode::Runtime(id, tx)) => {
            // This fails while the other node is gone.
            tx.send((id, DynEndpoint::derp(from), packets)).await.ok();
        }
        Some(ToNode::Tap(tx)) => {
            // This fails once the test no longer listens.
            tx.send((from, packets)).ok();
        }
        None => {}
    }
}

impl Relay {
    /// Connects a node, in place of an earlier one with its key.
    async fn connect(&self, runtime: &ActorRef<Runtime>, key: NodePublicKey) {
        let env = runtime.ask(GetEnv).await.unwrap();
        let transport = env.ask::<DataplaneActor, _>(
            None,
            NewUnderlayTransport {
                backpressure: ts_dataplane::async_tokio::Backpressure::Drop,
            },
            true,
        );
        let (id, mut from_node, to_node) = transport.await.unwrap();
        self.0
            .lock()
            .unwrap()
            .insert(key, ToNode::Runtime(id, to_node));

        let region = RegionId(Self::REGION.try_into().unwrap());
        let map = DerpTransportMap(Arc::new([(region, id)].into()));
        env.publish(map).await.unwrap();
        // As a home region's client does once it has connected. A cut relay doesn't take it back: the node then
        // knows no more than when a relay loses packets without a word.
        env.publish(crate::multiderp::HomeDerpConnected(true))
            .await
            .unwrap();
        // Disco messages for DERP go through `Multiderp`, which knows only its own connections.
        let disco = DerpDisco {
            relay: self.clone(),
            key,
        };
        let disco = DerpDisco::spawn(disco);
        env.subscribe::<crate::disco::SendDisco>(&disco)
            .await
            .unwrap();

        let relay = self.clone();
        tokio::spawn(async move {
            while let Some((to, packets)) = from_node.recv().await {
                relay.deliver(key, to.as_derp().unwrap(), packets).await;
            }
        });
    }
}

/// Carries a node's disco messages for DERP through the [`Relay`].
struct DerpDisco {
    relay: Relay,
    /// The node's key.
    key: NodePublicKey,
}

impl kameo::Actor for DerpDisco {
    type Args = Self;
    type Error = crate::Error;

    async fn on_start(args: Self, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(args)
    }
}

impl Message<crate::disco::SendDisco> for DerpDisco {
    type Reply = ();

    async fn handle(&mut self, msg: crate::disco::SendDisco, _: &mut Context<Self, Self::Reply>) {
        if let Some(to) = msg.ep.as_derp() {
            let packet = PacketMut::from(msg.buf.to_vec());
            self.relay.deliver(self.key, to, vec![packet]).await;
        }
    }
}

/// Starts the runtime of a test node.
fn spawn(
    control: &TestControl,
    keys: &NodeState,
    port: u16,
    kept_netmap_file: Option<&std::path::Path>,
    auth_key: Option<&str>,
    allowed_users: Option<&[&str]>,
) -> ActorRef<Runtime> {
    Runtime::spawn(Config {
        control_config: ts_control::Config {
            server_url: control.url.clone(),
            kept_netmap_file: kept_netmap_file.map(Into::into),
            // Beside the kept map, as an application keeps both in its state: a restart then trusts the chain it
            // had, not control afresh.
            tailnet_lock_dir: kept_netmap_file.and_then(|file| Some(file.parent()?.join("tka"))),
            ..Default::default()
        },
        auth_key: auth_key.map(Into::into),
        keys: keys.clone(),
        udp_buffer_size: ts_netstack_smoltcp::netcore::UDP_BUFFER_SIZE,
        udp_message_count: ts_netstack_smoltcp::netcore::UDP_MESSAGE_COUNT,
        tcp: Default::default(),
        udp_port: port,
        port_mapping: false,
        allowed_users: allowed_users.map(|users| users.iter().map(|&it| it.into()).collect()),
    })
}

/// A node with a control server of its own.
pub struct TestNode {
    id: u8,
    /// Its keys.
    pub keys: NodeState,
    /// Its UDP port for peers, on the loopback.
    pub port: u16,
    pub(crate) control: TestControl,
    /// Its runtime.
    pub runtime: ActorRef<Runtime>,
}

impl TestNode {
    /// Starts node `id`, `100.64.0.<id>`, with a control server of its own, connected to `relay`.
    pub async fn start(id: u8, keys: NodeState, port: u16, relay: &Relay) -> Self {
        let node = Self::start_alone(id, keys, port).await;
        relay
            .connect(&node.runtime, node.keys.node_keys.public)
            .await;
        node
    }

    /// Starts node `id` without a relay, for a test that connects it to one of its own, or that has no DERP: then its
    /// peers are reached only directly, once their paths are found.
    pub async fn start_alone(id: u8, keys: NodeState, port: u16) -> Self {
        Self::start_with(id, keys, port, None, None).await
    }

    /// Starts node `id` as [`start`](Self::start) does, with an auth key.
    #[cfg(all(test, not(feature = "console")))]
    pub(crate) async fn start_with_auth_key(
        id: u8,
        keys: NodeState,
        port: u16,
        relay: &Relay,
        auth_key: &str,
    ) -> Self {
        let node = Self::start_with(id, keys, port, Some(auth_key), None).await;
        relay
            .connect(&node.runtime, node.keys.node_keys.public)
            .await;
        node
    }

    /// Starts node `id` as [`start`](Self::start) does, which hears only the devices of these users.
    pub async fn start_for_users(
        id: u8,
        keys: NodeState,
        port: u16,
        relay: &Relay,
        allowed_users: &[&str],
    ) -> Self {
        let node = Self::start_with(id, keys, port, None, Some(allowed_users)).await;
        relay
            .connect(&node.runtime, node.keys.node_keys.public)
            .await;
        node
    }

    async fn start_with(
        id: u8,
        keys: NodeState,
        port: u16,
        auth_key: Option<&str>,
        allowed_users: Option<&[&str]>,
    ) -> Self {
        let control = TestControl::start().await;
        let runtime = spawn(&control, &keys, port, None, auth_key, allowed_users);
        control.wait_for(|requests| requests.streams == 1).await;
        Self {
            id,
            keys,
            port,
            control,
            runtime,
        }
    }

    /// Starts node `id` as [`start`](Self::start) does, keeping its network map in `kept_netmap_file`, and Tailnet
    /// Lock's chain in `tka` beside it.
    #[cfg(test)]
    pub(crate) async fn start_keeping(
        id: u8,
        keys: NodeState,
        port: u16,
        relay: &Relay,
        kept_netmap_file: &std::path::Path,
    ) -> Self {
        let control = TestControl::start().await;
        let runtime = spawn(&control, &keys, port, Some(kept_netmap_file), None, None);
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

    /// Starts the stopped node again with the same control server, keys and port, but a new disco key, as a node that
    /// starts again with its saved keys does. Waits for nothing from control.
    #[cfg(test)]
    pub(crate) async fn start_again(
        self,
        relay: &Relay,
        kept_netmap_file: Option<&std::path::Path>,
    ) -> Self {
        let keys = NodeState {
            disco_keys: NodeState::generate().disco_keys,
            ..self.keys
        };
        let runtime = spawn(
            &self.control,
            &keys,
            self.port,
            kept_netmap_file,
            None,
            None,
        );
        relay.connect(&runtime, keys.node_keys.public).await;
        Self {
            keys,
            runtime,
            ..self
        }
    }

    /// Its runtime's environment.
    #[cfg(test)]
    pub(crate) async fn env(&self) -> Env {
        self.runtime.ask(GetEnv).await.unwrap()
    }

    /// Its tailnet IPv4 address.
    pub fn address(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id)
    }

    /// Its tailnet IPv6 address.
    pub fn address_v6(&self) -> Ipv6Addr {
        Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, self.id.into())
    }

    /// The node as the control server describes it.
    pub fn describe(&self) -> Value {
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

    /// The node as the control server describes it once the node has said its endpoints, which are then in it too.
    pub async fn describe_with_endpoints(&self) -> Value {
        let said = self.control.wait_for_endpoint(self.port).await;
        let mut node = self.describe();
        let endpoints = node["Endpoints"].as_array_mut().unwrap();
        endpoints.extend(said.iter().map(|endpoint| json!(endpoint)));
        node
    }

    /// Tells the node of a peer, with which every port is open.
    pub fn knows(&self, peer: &Self) {
        self.knows_with_ports(peer, 0..=u16::MAX);
    }

    /// Tells the node of a peer, with which only `ports` are open.
    pub fn knows_with_ports(&self, peer: &Self, ports: RangeInclusive<u16>) {
        self.knows_described(peer.describe(), ports);
    }

    /// Tells the node of a peer that is not a test node, as control describes it, with which only
    /// `ports` are open.
    pub fn knows_described(&self, peer: Value, ports: RangeInclusive<u16>) {
        let ports = json!({"First": ports.start(), "Last": ports.end()});
        self.control.send(&json!({
            "Node": self.describe(),
            "Peers": [peer],
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": ports}]}],
        }));
    }

    /// Sends the node a map response from its control server.
    pub fn send(&self, response: &Value) {
        self.control.send(response);
    }

    /// A UDP socket on `port` of its IPv4 address, on its netstack.
    pub async fn bind(&self, port: u16) -> ts_netstack_smoltcp::netsock::UdpSocket {
        let (channel,) = self.runtime.ask(GetChannel).await.unwrap();
        channel
            .udp_bind((self.address(), port).into())
            .await
            .unwrap()
    }

    /// Connects from `port` of this node to `remote` over TCP. Until the peers have found each other,
    /// the connection is refused.
    pub async fn tcp_connect(
        &self,
        port: u16,
        remote: std::net::SocketAddr,
    ) -> Result<ts_netstack_smoltcp::netsock::TcpStream, ts_netstack_smoltcp::netcore::Error> {
        let (channel,) = self.runtime.ask(GetChannel).await.unwrap();
        channel
            .tcp_connect((self.address(), port).into(), remote)
            .await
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

/// Where [`free_port`] looks: below the ports that the systems give to sockets that ask for any, on Linux from 32768 and
/// on macOS from 49152.
const TEST_PORTS: std::ops::Range<u32> = 10_000..32_000;

/// A UDP port that nobody uses, for a node or a program that is started with it. A port that the system picks could go to
/// another test's socket before it is used; none of these goes to another caller in this process, and other processes
/// begin elsewhere.
pub async fn free_port() -> u16 {
    static TAKEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let ports = TEST_PORTS.len() as u32;
    let first = std::process::id().wrapping_mul(997) % ports;
    for _ in 0..ports {
        let taken = TAKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = (TEST_PORTS.start + (first + taken) % ports) as u16;
        let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await;
        if v4.is_ok() && UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await.is_ok() {
            return port;
        }
    }
    panic!("no free port in {TEST_PORTS:?}");
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    use super::*;

    /// What the `test-util` feature gives other crates' tests: control knows the node's disco key, so a
    /// peer that is not a test node can be described, and a test node can open a TCP connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn control_has_the_disco_key_and_tcp_gets_through() {
        let relay = Relay::default();
        let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
        let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
        assert_eq!(a.control.disco_key(), json!(a.keys.disco_keys.public));
        a.knows(&b);
        b.knows(&a);

        let (channel,) = b.runtime.ask(GetChannel).await.unwrap();
        let listener = channel.tcp_listen((b.address(), 80).into()).await.unwrap();
        let accepted = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut word = [0; 5];
            stream.read_exact(&mut word).await.unwrap();
            word
        });
        let patience = Duration::from_secs(30);
        let to = (b.address(), 80).into();
        let connected = async {
            let mut port = 1234;
            loop {
                match a.tcp_connect(port, to).await {
                    Ok(stream) => return stream,
                    // Until the peers have found each other. Another port each time, as a closed
                    // connection's port is not free at once.
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
                port += 1;
            }
        };
        let mut stream = timeout(patience, connected).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let word = timeout(patience, accepted).await.unwrap().unwrap();
        assert_eq!(&word, b"hello");
    }
}
