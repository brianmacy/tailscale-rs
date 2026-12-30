//! Helpers for tests.

use std::{
    io,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use tracing::{
    Dispatch,
    subscriber::{DefaultGuard, NoSubscriber},
};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};
use ts_control::{Node, StableNodeId, TailnetAddress};
use ts_netmon::{Interface, InterfaceId, MonType};

use crate::netmon;

/// Waits for datagrams that `sock` should get, all of `arrival`, for 10 s at most: the system may drop one, and
/// then nothing more comes. The error says what the system knows about the socket, which tells whether a datagram
/// was lost or our code doesn't read it.
pub async fn arrives<T>(
    sock: &tokio::net::UdpSocket,
    arrival: impl Future<Output = T>,
) -> Result<T, String> {
    const LIMIT: Duration = Duration::from_secs(10);
    tokio::time::timeout(LIMIT, arrival)
        .await
        .map_err(|_| format!("still waiting after {LIMIT:?}; {}", receive_state(sock)))
}

fn receive_state(sock: &tokio::net::UdpSocket) -> String {
    use std::os::fd::AsRawFd;

    let mut poll = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the pointer is to one `pollfd`, as the count says, and the call doesn't wait.
    let readable = unsafe { libc::poll(&mut poll, 1, 0) } == 1;
    let state = format!(
        "the socket is {}readable",
        if readable { "" } else { "not " }
    );
    #[cfg(target_os = "linux")]
    let state = {
        // As the kernel orders them: bytes in the receive queue, its limit, and last the datagrams dropped.
        let mut info = [0u32; 9];
        let mut len = size_of_val(&info) as libc::socklen_t;
        // SAFETY: the descriptor is open while the socket is borrowed, and both pointers are to local variables.
        // The call writes at most `len` bytes, the size of `info`.
        let result = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MEMINFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        format!(
            "{state}, holds {} of {} bytes, and dropped {} datagrams (joined ones count as one)",
            info[0], info[1], info[8]
        )
    };
    state
}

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

/// What the network monitor says if we have one interface with these addresses.
pub fn network(addrs: &[&str]) -> netmon::State {
    let ty = MonType::new("test".into());
    let id = InterfaceId::new(ty.clone(), 1);
    let interface = Interface {
        id: id.clone(),
        up: true,
        name: "test0".to_owned(),
        mtu: None,
        hardware_addr: None,
        metric_v4: 0,
        metric_v6: 0,
    };
    let addrs = addrs.iter().map(|addr| {
        let addr: ipnet::IpNet = addr.parse().unwrap();
        (addr.addr().into(), addr.prefix_len())
    });
    netmon::State {
        id: netmon::Id { ty, id: 0 },
        interfaces: [(id.clone(), interface)].into(),
        routes: Default::default(),
        addrs: [(id, addrs.collect())].into(),
        default_route_interface_v4: None,
        default_route_interface_v6: None,
    }
}

/// Adds a default route through a router to a [`network`].
pub fn add_default_route(state: &mut netmon::State, router: &str) {
    let id = state.interfaces.keys().next().unwrap().clone();
    let gateway = [router.parse().unwrap()].into();
    let route = ("0.0.0.0/0".parse().unwrap(), gateway);
    state.routes.insert(id.clone(), [(route, 0)].into());
    state.default_route_interface_v4 = Some(id);
}

/// A peer with the given id, and addresses and names that follow from it.
pub fn node(id: u8) -> Node {
    Node {
        id: id.into(),
        stable_id: StableNodeId(format!("n{id}")),
        hostname: format!("peer{id}"),
        user_id: 1,
        os: String::new(),
        os_version: String::new(),
        app: String::new(),
        capability_version: Default::default(),
        status: Default::default(),
        tailnet: None,
        node_capabilities: Default::default(),
        tags: vec![],
        tailnet_address: TailnetAddress {
            ipv4: Some(format!("100.64.0.{id}/32").parse().unwrap()),
            ipv6: Some(format!("fd7a:115c:a1e0::{id}/128").parse().unwrap()),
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
        peerapi_port: None,
        unsigned_peer_api_only: false,
    }
}

/// What this thread logged at `level` and above while `run` ran, without colours.
pub async fn logged<F: Future<Output = ()>>(level: tracing::Level, run: F) -> String {
    let log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = log.clone();
    let logs = tracing_subscriber::fmt()
        .with_writer(move || WriteTo(writer.clone()))
        .with_ansi(false)
        .with_max_level(level)
        .finish();
    let guard = tracing::subscriber::set_default(logs);
    run.await;
    drop(guard);
    String::from_utf8(log.lock().unwrap().clone()).unwrap()
}

struct WriteTo(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for WriteTo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Gives an actor all disco messages that a node without a direct transport sends, over UDP and DERP.
pub async fn disco_goes_to<A>(
    env: &crate::Env,
    actor: &kameo::actor::ActorRef<A>,
) -> Result<(), crate::Error>
where
    A: kameo::message::Message<crate::disco::SendDisco>,
{
    env.subscribe::<crate::disco::SendDisco>(actor).await?;
    let (lines, actor) = (env.disco_lines.clone(), actor.clone());
    tokio::spawn(async move {
        loop {
            if let crate::disco_lines::ToDirect::Send(msg) = lines.to_direct.next().await
                && actor.tell(msg).await.is_err()
            {
                return;
            }
        }
    });
    Ok(())
}
