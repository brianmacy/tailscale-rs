//! Two nodes over a real path whose MTU is lower than a full packet, as the kernel splits and drops (#69). Linux
//! only; the test runs itself again under `unshare -rnm`, which needs no privileges where unprivileged user name
//! spaces are allowed, and only `ip`, `iptables` and `ip6tables`.
//!
//! The path: node A in `a`, routers `r1` and `r2`, node B in `b`. The link between the routers carries 1300 bytes,
//! and each router drops ICMP's "too big" that it would send back, as where the path loses large packets without a
//! word. Fragments can be dropped too, where they arrive, as many NATs do.

use core::time::Duration;
use std::{fs::File, os::fd::AsFd, process::Command};

use tokio::{runtime::Runtime, time::timeout};
use ts_keys::NodeState;

use crate::{
    path_discoverer::{LOG_TARGET, PeerPaths},
    sim_link_test::{small_echo, transfer},
    test_node::{Relay, TestNode, free_port},
    test_util::Log,
};

const NAME: &str = "kernel_link_test::a_path_that_splits_or_loses_large_datagrams";

/// Lays out the path. Each line is one command.
const SETUP: &str = "
ip netns add a
ip netns add r1
ip netns add r2
ip netns add b
ip link add a0 netns a type veth peer name r1a netns r1
ip link add r1r2 netns r1 type veth peer name r2r1 netns r2
ip link add r2b netns r2 type veth peer name b0 netns b
ip -n r1 link set r1r2 mtu 1300
ip -n r2 link set r2r1 mtu 1300
ip -n a addr add 10.69.1.2/24 dev a0
ip -n r1 addr add 10.69.1.1/24 dev r1a
ip -n r1 addr add 10.69.3.1/24 dev r1r2
ip -n r2 addr add 10.69.3.2/24 dev r2r1
ip -n r2 addr add 10.69.2.1/24 dev r2b
ip -n b addr add 10.69.2.2/24 dev b0
ip -n a addr add fd69:1::2/64 dev a0 nodad
ip -n r1 addr add fd69:1::1/64 dev r1a nodad
ip -n r1 addr add fd69:3::1/64 dev r1r2 nodad
ip -n r2 addr add fd69:3::2/64 dev r2r1 nodad
ip -n r2 addr add fd69:2::1/64 dev r2b nodad
ip -n b addr add fd69:2::2/64 dev b0 nodad
ip -n a link set lo up
ip -n a link set a0 up
ip -n r1 link set lo up
ip -n r1 link set r1a up
ip -n r1 link set r1r2 up
ip -n r2 link set lo up
ip -n r2 link set r2r1 up
ip -n r2 link set r2b up
ip -n b link set lo up
ip -n b link set b0 up
ip -n a route add default via 10.69.1.1
ip -n a -6 route add default via fd69:1::1
ip -n r1 route add default via 10.69.3.2
ip -n r1 -6 route add default via fd69:3::2
ip -n r2 route add default via 10.69.3.1
ip -n r2 -6 route add default via fd69:3::1
ip -n b route add default via 10.69.2.1
ip -n b -6 route add default via fd69:2::1
ip netns exec r1 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
ip netns exec r2 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
ip netns exec r1 iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
ip netns exec r1 ip6tables -A OUTPUT -p icmpv6 --icmpv6-type packet-too-big -j DROP
ip netns exec r2 iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
ip netns exec r2 ip6tables -A OUTPUT -p icmpv6 --icmpv6-type packet-too-big -j DROP
";

/// Drops fragments where they arrive, before they are put together: over IPv4 all but the first, which loses the
/// datagram; over IPv6 all.
const DROP_FRAGMENTS: &str = "
ip netns exec a iptables -t raw -A PREROUTING -f -j DROP
ip netns exec a ip6tables -t raw -A PREROUTING -m frag -j DROP
ip netns exec b iptables -t raw -A PREROUTING -f -j DROP
ip netns exec b ip6tables -t raw -A PREROUTING -m frag -j DROP
";

fn run(commands: &str) {
    for line in commands
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let out = Command::new("sh")
            .args(["-c", line])
            .output()
            .expect("sh runs");
        assert!(
            out.status.success(),
            "{line}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A runtime whose threads are all in the network name space `name`, so that its sockets are.
fn runtime_in(name: &str) -> Runtime {
    let ns = File::open(format!("/run/netns/{name}")).unwrap();
    std::thread::spawn(move || {
        rustix::thread::move_into_link_name_space(
            ns.as_fd(),
            Some(rustix::thread::LinkNameSpaceType::Network),
        )
        .unwrap();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    })
    .join()
    .unwrap()
}

/// Starts a node on `rt`, connected to `relay` if there is one.
async fn start(rt: &Runtime, id: u8, relay: Option<&Relay>) -> TestNode {
    let relay = relay.cloned();
    rt.spawn(async move {
        let port = free_port().await;
        match relay {
            Some(relay) => TestNode::start(id, NodeState::generate(), port, &relay).await,
            None => TestNode::start_alone(id, NodeState::generate(), port).await,
        }
    })
    .await
    .unwrap()
}

/// Runs the test `name` again in name spaces of its own and returns false; or, in there, lays out the path and returns
/// true.
fn on_the_path(name: &str) -> bool {
    let Some(mode) = std::env::var_os("TS_KERNEL_LINK_NETNS") else {
        // Root, as in a container, needs no user name space of its own, and may not be able to make one there.
        let root = std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .any(|line| line.starts_with("Uid:") && line.split_whitespace().nth(2) == Some("0"));
        let run = Command::new("unshare")
            .arg(if root { "-nm" } else { "-rnm" })
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                name,
                "--nocapture",
                "--test-threads=1",
                "--include-ignored",
            ])
            .env("TS_KERNEL_LINK_NETNS", if root { "root" } else { "user" })
            .output()
            .expect("unshare runs");
        let out = String::from_utf8_lossy(&run.stdout).into_owned()
            + &String::from_utf8_lossy(&run.stderr);
        eprintln!("{out}");
        assert!(run.status.success() && out.contains("1 passed"), "{out}");
        return false;
    };
    // `ip netns` keeps its name spaces here, in this mount name space only.
    run("mount -t tmpfs none /run");
    if mode == "root" {
        // A container mounts it read-only; the routers have to forward. Only in this mount name space.
        run("mount -o remount,rw /proc/sys");
    }
    run(SETUP);
    true
}

/// The CPU time that this process has used, all its threads.
fn cpu_time() -> Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    // After the name, which is in parentheses: user and system time are the 12th and 13th fields.
    let fields: Vec<&str> = stat[stat.rfind(')').unwrap() + 2..].split(' ').collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    // `getconf CLK_TCK`, 100 on every Linux that we build for.
    Duration::from_millis(ticks * 10)
}

/// The link between the routers carries `mtu` bytes.
fn set_mtu(mtu: u16) {
    run(&format!(
        "ip -n r1 link set r1r2 mtu {mtu}\nip -n r2 link set r2r1 mtu {mtu}"
    ));
}

/// What the log says under the path discoverer's target, for the whole process: the test runs alone in it.
fn capture() -> Log {
    use tracing_subscriber::{filter::Targets, layer::SubscriberExt};

    let log = Log::default();
    let writer = log.clone();
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(move || writer.clone());
    let filter = Targets::new().with_target(LOG_TARGET, tracing::Level::INFO);
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry().with(layer).with(filter),
    )
    .unwrap();
    log
}

/// Over IPv4, a router splits what doesn't fit, since we don't forbid it: the handshake's initiation of 1376 bytes and
/// full packets go directly, and a session comes up without DERP. Where fragments are dropped, the padded ping finds
/// out, and the path stays direct with what goes into the tunnel kept to 1200 bytes, split inside it where larger:
/// with DERP for the handshake, which doesn't fit, a transfer goes directly; without, the log says that the handshake
/// doesn't fit. Over IPv6 routers never split, so it is the same as with fragments dropped.
#[test]
fn a_path_that_splits_or_loses_large_datagrams() {
    if !on_the_path(NAME) {
        return;
    }
    let log = capture();
    let (in_a, in_b) = (runtime_in("a"), runtime_in("b"));
    let main = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // (IPv6, fragments dropped, DERP): whether the session comes up, and whether it is direct.
    let cases = [
        (false, false, false, true, true),
        (false, true, false, false, false),
        (false, true, true, true, true),
        (true, false, false, false, false),
        (true, false, true, true, true),
    ];
    let mut dropping = false;
    for (ipv6, drop_fragments, with_derp, comes_up, direct) in cases {
        if drop_fragments && !dropping {
            run(DROP_FRAGMENTS);
            dropping = true;
        }
        main.block_on(async {
            const SIZE: usize = 1 << 20;
            let relay = Relay::default();
            let relay = with_derp.then_some(&relay);
            let a = start(&in_a, 1, relay).await;
            let b = start(&in_b, 2, relay).await;
            let (at_a, at_b) = if ipv6 {
                ("[fd69:1::2]", "[fd69:2::2]")
            } else {
                ("10.69.1.2", "10.69.2.2")
            };
            for (node, peer, at) in [(&a, &b, at_b), (&b, &a, at_a)] {
                let mut described = peer.describe();
                described["Endpoints"] = serde_json::json!([format!("{at}:{}", peer.port)]);
                node.knows_described(described, 0..=u16::MAX);
            }
            let _echo = b.echo().await;
            let echo = small_echo(&a, &b, Duration::from_secs(25)).await;
            let took = match echo {
                Some(_) => timeout(Duration::from_secs(30), transfer(&a, &b, 80, SIZE))
                    .await
                    .ok(),
                None => None,
            };
            let paths = a.runtime.ask(PeerPaths).await.unwrap();
            let lines = log.take();
            let case = format!("IPv6 {ipv6}, fragments dropped {drop_fragments}, DERP {with_derp}");
            eprintln!(
                "{case}: echo {echo:?}, {SIZE} bytes in {took:?}; paths {paths:?}; log {lines:?}"
            );
            if comes_up {
                assert!(echo.is_some(), "{case}: no echo");
                assert!(
                    took.is_some(),
                    "{case}: {SIZE} bytes didn't arrive within 30 s"
                );
                let is_direct = format!("{paths:?}").contains("Direct");
                assert_eq!(is_direct, direct, "{case}: {paths:?}");
            } else {
                assert!(echo.is_none(), "{case}: a session came up");
                let told = lines
                    .iter()
                    .any(|line| line.contains("too small for the handshake"));
                assert!(told, "{case}: the log doesn't say why: {lines:?}");
            }
            crate::Runtime::stop(&a.runtime).await;
            crate::Runtime::stop(&b.runtime).await;
        });
    }
}

const MEASURE: &str = "kernel_link_test::throughput_split_and_through_derp";

/// Throughput and CPU time over the path, IPv4: on a link of 1500 bytes with "don't fragment" kept, as before #69,
/// and without; on a link of 1300 bytes, split by the router, and split inside the tunnel where fragments are dropped,
/// with DERP for the handshake only. Rounds alternate.
#[test]
#[ignore = "a measurement: run alone"]
fn throughput_split_and_through_derp() {
    if !on_the_path(MEASURE) {
        return;
    }
    let (in_a, in_b) = (runtime_in("a"), runtime_in("b"));
    let main = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    const SIZE: usize = 64 << 20;
    // (name, MTU, "don't fragment" kept, fragments dropped, DERP)
    let cases = [
        ("1500, don't fragment (before)", 1500, true, false, false),
        ("1500, fragments allowed", 1500, false, false, false),
        ("1300, split", 1300, false, false, false),
        ("1300, split inside the tunnel", 1300, false, true, true),
    ];
    let rounds = std::env::var("TS_KERNEL_LINK_ROUNDS").map_or(3, |n| n.parse().unwrap());
    let mut dropping = false;
    for (pair, round) in [(0, 0), (2, 0)]
        .into_iter()
        .flat_map(|(pair, _)| (0..rounds).map(move |round| (pair, round)))
    {
        for (name, mtu, keep_df, drop_fragments, with_derp) in &cases[pair..pair + 2] {
            if *drop_fragments != dropping {
                let rules =
                    DROP_FRAGMENTS.replace(" -A ", if *drop_fragments { " -A " } else { " -D " });
                run(&rules);
                dropping = *drop_fragments;
            }
            set_mtu(*mtu);
            crate::udp::KEEP_DONT_FRAGMENT.store(*keep_df, std::sync::atomic::Ordering::Relaxed);
            main.block_on(async {
                let relay = Relay::default();
                let relay = with_derp.then_some(&relay);
                let a = start(&in_a, 1, relay).await;
                let b = start(&in_b, 2, relay).await;
                for (node, peer, at) in [(&a, &b, "10.69.2.2"), (&b, &a, "10.69.1.2")] {
                    let mut described = peer.describe();
                    described["Endpoints"] = serde_json::json!([format!("{at}:{}", peer.port)]);
                    node.knows_described(described, 0..=u16::MAX);
                }
                let _echo = b.echo().await;
                small_echo(&a, &b, Duration::from_secs(25)).await.expect("an echo");
                // Until the path is settled: kept small once the padded pings have been judged.
                tokio::time::sleep(Duration::from_secs(5)).await;
                let paths = a.runtime.ask(PeerPaths).await.unwrap();
                let cpu = cpu_time();
                let took = transfer(&a, &b, 80, SIZE).await;
                let cpu = cpu_time() - cpu;
                let mbit = SIZE as f64 * 8.0 / took.as_secs_f64() / 1e6;
                let per_mib = cpu.as_secs_f64() * 1e3 / (SIZE >> 20) as f64;
                eprintln!(
                    "round {round}, {name}: {mbit:.0} Mbit/s, CPU {cpu:?} ({per_mib:.1} ms per MiB); paths {paths:?}"
                );
                crate::Runtime::stop(&a.runtime).await;
                crate::Runtime::stop(&b.runtime).await;
            });
        }
    }
    crate::udp::KEEP_DONT_FRAGMENT.store(false, std::sync::atomic::Ordering::Relaxed);
}
