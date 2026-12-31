//! A panic in the netstack ends its sockets, not the node: a few times, the node starts a new netstack.

use std::{
    fmt::Debug,
    net::Ipv4Addr,
    sync::Mutex,
    time::{Duration, Instant},
};

use tailscale::{
    Config, Device,
    netstack::UdpSocket,
    testing::{ECHO_PORT, Relay, TestControl, TestNode, free_port},
};
use tokio::time::timeout;
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span,
};
use ts_netstack_smoltcp::CreateSocket;

/// The netstack panics when it is asked to bind this port.
const PANICS: u16 = 4242;

const PATIENCE: Duration = Duration::from_secs(30);

/// Panics in the middle of the netstack's own code: where that notes the command that it handles.
struct PanicInStack;

impl Subscriber for PanicInStack {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("ts_netstack_smoltcp")
    }

    fn new_span(&self, span: &span::Attributes<'_>) -> span::Id {
        struct Port;
        impl Visit for Port {
            fn record_debug(&mut self, _: &Field, value: &dyn Debug) {
                let port = format!(":{PANICS}");
                assert!(!format!("{value:?}").contains(&port), "a test's panic");
            }
        }
        span.record(&mut Port);
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// What the panic hook was told of each panic: whether the netstack is started again.
static TOLD: Mutex<Vec<bool>> = Mutex::new(vec![]);

/// Whether an echo of `peer` answers within `limit`.
async fn answers(sock: &UdpSocket, peer: &TestNode, limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        let to = (peer.address(), ECHO_PORT).into();
        sock.send_to(to, b"hello").await.unwrap();
        let answer = timeout(Duration::from_millis(100), sock.recv_from_bytes());
        if answer.await.is_ok_and(|answer| answer.is_ok()) {
            return true;
        }
    }
    false
}

/// One test, as the subscriber and the panic hook are the process's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panic_in_the_netstack_ends_the_node_only_at_the_limit() {
    tracing::subscriber::set_global_default(PanicInStack).unwrap();
    std::panic::set_hook(Box::new(|panic| {
        eprintln!("{panic}");
        TOLD.lock()
            .unwrap()
            .push(tailscale::netstack_restarts_after_panic());
    }));
    a_node_goes_on().await;
    TOLD.lock().unwrap().clear();
    a_device_goes_on().await;
}

/// The new netstack has the node's addresses, although control doesn't send them again, and its packets.
async fn a_node_goes_on() {
    let relay = Relay::default();
    let a = TestNode::start(1, ts_keys::NodeState::generate(), free_port().await, &relay).await;
    let b = TestNode::start(2, ts_keys::NodeState::generate(), free_port().await, &relay).await;
    a.knows(&b);
    b.knows(&a);
    let _echo = b.echo().await;
    let before = a.bind(1000).await;
    assert!(answers(&before, &b, PATIENCE).await);
    // The last message of control is one that says nothing of this node's addresses.
    a.send(&serde_json::json!({"KeepAlive": true}));
    a.send(&serde_json::json!({"UserProfiles": [{"ID": 1, "LoginName": "a@example.com"}]}));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (channel,) = a.runtime.ask(ts_runtime::GetChannel).await.unwrap();
    let bind = channel.udp_bind((a.address(), PANICS).into());
    assert!(timeout(PATIENCE, bind).await.expect("an answer").is_err());
    let start = Instant::now();
    let after = loop {
        // A socket of the new netstack.
        let (channel,) = a.runtime.ask(ts_runtime::GetChannel).await.unwrap();
        if let Ok(sock) = channel.udp_bind((a.address(), 1000).into()).await {
            break sock;
        }
        assert!(start.elapsed() < PATIENCE);
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(answers(&after, &b, Duration::from_secs(5)).await);
    let to = (b.address(), ECHO_PORT).into();
    assert!(before.send_to(to, b"hello").await.is_err(), "it has ended");
    assert_eq!(*TOLD.lock().unwrap(), [true]);
}

async fn a_device_goes_on() {
    let control = TestControl::start().await;
    let config = Config {
        control_server_url: control.url.clone(),
        ..Default::default()
    };
    let device = Device::new(&config, None).await.unwrap();
    control.wait_for(|requests| requests.streams == 1).await;
    let key = ts_keys::NodeState::from(&config.key_state).node_keys.public;
    let addresses = ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"];
    control.send(&serde_json::json!({"Node": {
        "ID": 1,
        "StableID": "n1",
        "Name": "node1.example.ts.net.",
        "User": 1,
        "Key": key,
        "Addresses": addresses,
        "AllowedIPs": addresses,
    }}));
    let ip: Ipv4Addr = timeout(PATIENCE, device.ipv4_addr())
        .await
        .expect("control has sent the address")
        .unwrap();

    for _ in 0..3 {
        let panics = device.udp_bind((ip, PANICS).into());
        assert!(timeout(PATIENCE, panics).await.expect("an answer").is_err());
        // At once: the device waits for the new netstack.
        let next = device.udp_bind((ip, 1000).into());
        timeout(PATIENCE, next).await.expect("an answer").unwrap();
    }
    let panics = device.udp_bind((ip, PANICS).into());
    assert!(timeout(PATIENCE, panics).await.expect("an answer").is_err());
    let next = timeout(PATIENCE, device.udp_bind((ip, 1000).into()));
    assert!(next.await.expect("an answer").is_err(), "the node ends");
    timeout(PATIENCE, async {
        while device.ipv4_addr().await.is_ok() {}
    })
    .await
    .expect("all of it");
    assert_eq!(*TOLD.lock().unwrap(), [true, true, true, false]);
}
