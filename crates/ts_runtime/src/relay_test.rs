//! Paths through a peer relay (#38), against Tailscale's own relay server from its Go client (`tools/go-relay`).
//!
//! Two nodes that can't reach each other directly, as each takes datagrams only from the relay server, find a
//! path through it and keep talking once DERP is cut. A third node, which the test plays, is the relay node: it
//! gets the allocation requests over DERP and hands them to the Go server, as Go's relay node does.
//!
//! It needs the Go server, and fails without it, saying what is missing:
//! - With Go installed, it builds `tools/go-relay` itself, offline and with `-mod=readonly`, so a test run never
//!   downloads anything. Get the modules once with `go mod download` in `tools/go-relay`.
//! - Or set `TS_GO_RELAY` to a program built from there, for a machine without Go, such as
//!   `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o go-relay .` in `tools/go-relay`. A path that doesn't exist
//!   is a failure too.

use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use serde_json::{Value, json};
use tokio::time::timeout;
use ts_disco_protocol::{
    AllocateUdpRelayEndpointRequest, AllocateUdpRelayEndpointResponse, MessageType, Packet,
    SharedKey,
};
use ts_keys::NodeState;
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

use crate::{
    Error,
    direct::{DirectActor, OnlyFrom},
    disco::Disco,
    path_discoverer::{PathDiscoverer, PeerBestPath, PeerPath, PeerPaths},
    test_node::{ECHO_PORT, Relay, TestNode, free_port},
};

/// Tailscale's relay server, which runs as long as this.
struct GoRelay {
    child: Child,
    requests: ChildStdin,
    answers: BufReader<ChildStdout>,
    _dir: tempfile::TempDir,
}

impl GoRelay {
    /// Starts it on the loopback at `port`: the program that `TS_GO_RELAY` names, or one built from
    /// `tools/go-relay`.
    fn start(port: u16) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let program = match std::env::var_os("TS_GO_RELAY") {
            Some(given) => {
                let given = std::path::PathBuf::from(given);
                assert!(
                    given.is_file(),
                    "TS_GO_RELAY names {}, which isn't there; build it from tools/go-relay",
                    given.display()
                );
                given
            }
            None => Self::build(dir.path()),
        };

        let mut child = Command::new(&program)
            .arg("-port")
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let requests = child.stdin.take().unwrap();
        let mut answers = BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        answers.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "ready");
        Self {
            child,
            requests,
            answers,
            _dir: dir,
        }
    }

    /// Builds `tools/go-relay` into `dir`, offline, and gives the program's path.
    fn build(dir: &std::path::Path) -> std::path::PathBuf {
        let program = dir.join("go-relay");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/go-relay");
        let built = Command::new("go")
            .args(["build", "-mod=readonly", "-o"])
            .arg(&program)
            .arg(".")
            .current_dir(source)
            // Nothing is downloaded: neither modules nor another Go.
            .env("GOPROXY", "off")
            .env("GOTOOLCHAIN", "local")
            .env("GOFLAGS", "-mod=readonly")
            .status();
        let built = match built {
            Ok(built) => built,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => panic!(
                "this test needs Go, to build Tailscale's relay server: see tools/go-relay, or set TS_GO_RELAY"
            ),
            Err(error) => panic!("running go build in tools/go-relay: {error}"),
        };
        assert!(
            built.success(),
            "building the Go relay server failed ({built}); without its modules, run `go mod download` in \
             tools/go-relay once"
        );
        program
    }

    /// Go's answer to an allocation request: the plaintext disco message, type and version first.
    fn allocate(&mut self, request: &[u8]) -> Vec<u8> {
        writeln!(self.requests, "{}", hex(request)).unwrap();
        let mut line = String::new();
        self.answers.read_line(&mut line).unwrap();
        let line = line.trim();
        assert!(!line.starts_with("error"), "the Go relay server: {line}");
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect()
    }
}

impl Drop for GoRelay {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            eprintln!("stopping the Go relay server: {error}");
        }
        if let Err(error) = self.child.wait() {
            eprintln!("waiting for the Go relay server: {error}");
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Plays the relay node: answers the allocation requests that come to it over DERP with the Go server's.
fn serve_allocations(relay: Relay, keys: NodeState, go: Arc<Mutex<GoRelay>>) {
    let ours = keys.node_keys.public;
    let mut from_derp = relay.tap(ours);
    tokio::spawn(async move {
        while let Some((from, packets)) = from_derp.recv().await {
            for mut packet in packets {
                let Some(answer) = allocation_answer(&keys, &go, packet.as_mut()).await else {
                    continue;
                };
                relay
                    .deliver(ours, from, vec![PacketMut::from(answer)])
                    .await;
            }
        }
    });
}

/// Go's answer to a sealed allocation request, sealed to who sent it, as the relay node sends it.
async fn allocation_answer(
    keys: &NodeState,
    go: &Arc<Mutex<GoRelay>>,
    sealed: &mut [u8],
) -> Option<Vec<u8>> {
    let packet = Packet::from_encrypted_bytes_mut(sealed).ok()?;
    let sender = *packet.sender_pubkey();
    let shared = SharedKey::new(&keys.disco_keys.private, &sender);
    let packet = packet.decrypt_with(&shared).unwrap();
    let body = packet.as_msg::<AllocateUdpRelayEndpointRequest>()?;
    let mut request = vec![
        MessageType::AllocateUdpRelayEndpointRequest as u8,
        packet.version()?,
    ];
    request.extend_from_slice(body.as_bytes());
    let go = go.clone();
    let answer = tokio::task::spawn_blocking(move || go.lock().unwrap().allocate(&request));
    let answer = answer.await.unwrap();
    assert_eq!(
        answer[0],
        MessageType::AllocateUdpRelayEndpointResponse as u8,
        "Go's type"
    );
    let body = &answer[2..];
    let sealed = Disco::seal::<AllocateUdpRelayEndpointResponse>(
        body.len(),
        keys.disco_keys.public,
        &shared,
        |response| response.as_mut_bytes().copy_from_slice(body),
    );
    Some(sealed.to_vec())
}

/// Passes on the paths that a node publishes.
struct Paths(tokio::sync::mpsc::UnboundedSender<PeerBestPath>);

impl kameo::Actor for Paths {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self, _: ActorRef<Self>) -> Result<Self, Error> {
        Ok(args)
    }
}

impl Message<PeerBestPath> for Paths {
    type Reply = ();

    async fn handle(&mut self, msg: PeerBestPath, _: &mut Context<Self, Self::Reply>) {
        // The test may be done with them.
        self.0.send(msg).ok();
    }
}

/// The relay node as control describes it: it has no direct address, and it may relay.
fn describe_relay_node(keys: &NodeState) -> Value {
    let addresses = ["100.64.0.3/32", "fd7a:115c:a1e0::3/128"];
    json!({
        "ID": 3,
        "StableID": "n3",
        "Name": "relay.example.ts.net.",
        "User": 1,
        "Cap": 152,
        "Key": keys.node_keys.public,
        "DiscoKey": keys.disco_keys.public,
        "Addresses": addresses,
        "AllowedIPs": addresses,
        "HomeDERP": 1,
        "Endpoints": [],
    })
}

/// Tells `node` of `peer` and of the relay node, which the rules let relay for every node.
fn knows_with_relay(node: &TestNode, peer: &TestNode, relay_node: &NodeState) {
    node.send(&json!({
        "Node": node.describe(),
        "Peers": [peer.describe(), describe_relay_node(relay_node)],
        "PacketFilter": [
            {"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]},
            {
                "SrcIPs": ["100.64.0.3", "fd7a:115c:a1e0::3"],
                "CapGrant": [{
                    "Dsts": ["100.64.0.0/24", "fd7a:115c:a1e0::/120"],
                    "CapMap": {crate::relay_manager::RELAY_TARGET: null},
                }],
            },
        ],
    }));
}

/// Waits until the node's path to its peer goes through the relay server at `server`.
async fn relayed(
    paths: &mut tokio::sync::mpsc::UnboundedReceiver<PeerBestPath>,
    server: SocketAddr,
) {
    loop {
        let path = paths.recv().await.unwrap();
        if let Some((_, ep)) = path.ep
            && let Some(relay) = ep.as_udp_relay()
        {
            assert_eq!(relay.server(), server);
            return;
        }
    }
}

/// Sends `data` to the peer's echo until it comes back, ten times a second, for `limit` at most.
async fn echoes(
    sock: &ts_netstack_smoltcp::netsock::UdpSocket,
    to: SocketAddr,
    data: &[u8],
    limit: Duration,
) -> bool {
    let tries = limit.as_millis() / 100;
    for _ in 0..tries {
        sock.send_to(to, data).await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes());
        if let Ok(answer) = answer.await
            && &answer.unwrap().1[..] == data
        {
            return true;
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_talk_through_a_go_relay_server_without_a_direct_path() {
    let port = free_port().await;
    let server: SocketAddr = ([127, 0, 0, 1], port).into();
    let go = Arc::new(Mutex::new(GoRelay::start(port)));

    let relay = Relay::default();
    let relay_node = NodeState::generate();
    serve_allocations(relay.clone(), relay_node.clone(), go.clone());

    let a = TestNode::start(1, NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
    let mut paths = Vec::new();
    for node in [&a, &b] {
        let env = node.env().await;
        // As behind firewalls that let nothing in but the relay server.
        let direct = env.ask::<DirectActor, _>(None, OnlyFrom(server), true);
        direct.await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let recorder = Paths::spawn(Paths(tx));
        env.subscribe::<PeerBestPath>(&recorder).await.unwrap();
        paths.push(rx);
    }
    knows_with_relay(&a, &b, &relay_node);
    knows_with_relay(&b, &a, &relay_node);

    let _echo = b.echo().await;
    let sock = a.bind(4000).await;
    let to = (b.address(), ECHO_PORT).into();
    assert!(
        echoes(&sock, to, b"over DERP", Duration::from_secs(10)).await,
        "no answer over DERP"
    );

    // Both sides bind, and use the path once a ping through it is answered.
    for paths in &mut paths {
        timeout(Duration::from_secs(20), relayed(paths, server))
            .await
            .expect("a path through the relay server");
    }
    // And the node says so, rather than that it goes over DERP.
    let env = a.env().await;
    let found = env.ask::<PathDiscoverer, _>(None, PeerPaths, true);
    let found = found.await.unwrap();
    let to_b = found
        .iter()
        .find(|(key, _)| *key == b.keys.node_keys.public);
    assert!(
        matches!(to_b, Some((_, PeerPath::PeerRelay { server: at, .. })) if *at == server),
        "{found:?}"
    );

    // Now only the relay server carries anything.
    relay.cut();
    assert!(
        echoes(&sock, to, b"through the relay", Duration::from_secs(5)).await,
        "no answer through the relay server"
    );
    // The peer's health names the same path.
    let health = a.runtime.ask(crate::GetPeerHealth).await.unwrap();
    let to_b = health
        .iter()
        .find(|(key, _)| *key == b.keys.node_keys.public)
        .and_then(|(_, health)| health.path.as_ref());
    assert!(
        matches!(to_b, Some(PeerPath::PeerRelay { server: at, .. }) if *at == server),
        "{to_b:?}"
    );

    crate::Runtime::stop(&a.runtime).await;
    crate::Runtime::stop(&b.runtime).await;
    drop(go);
}
