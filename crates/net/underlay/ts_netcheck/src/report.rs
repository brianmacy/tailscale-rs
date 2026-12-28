//! What the network looks like from here, found out with STUN. As in Go's `net/netcheck`.

use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    time::Duration,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

use bytes::BytesMut;
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use tokio::{
    sync::mpsc,
    time::{Instant, sleep, sleep_until},
};
use ts_control::{DerpMap, DerpRegion};
use ts_derp::{IpUsage, RegionId, ServerConnInfo};

use crate::stun::{self, TransactionId};

/// How long to wait for STUN servers.
const TIMEOUT: Duration = Duration::from_secs(3);

/// Once this many regions have answered, the others get only a little more time.
const ENOUGH_REGIONS: usize = 3;

/// How many of the nearest regions are asked if there is an earlier report.
const NEAREST_REGIONS: usize = 3;

/// The time between tries if the latency is not known, in the first report and in later ones.
const FIRST_RETRANSMIT: Duration = Duration::from_millis(100);
const RETRANSMIT: Duration = Duration::from_millis(200);

/// The latency to regions.
pub type Latencies = BTreeMap<RegionId, Duration>;

/// What the STUN servers said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The latency to the regions that answered over IPv4.
    pub latency_v4: Latencies,
    /// The latency to the regions that answered over IPv6.
    pub latency_v6: Latencies,
    /// Whether our outside IPv4 address or port depends on who sees it. `None` unless there are two
    /// answers.
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// Our addresses as the servers see them, the first answer first, and how many saw each.
    seen: Vec<(SocketAddr, usize)>,
}

impl Report {
    /// Whether any server answered, which means that UDP is not blocked.
    pub fn udp(&self) -> bool {
        self.ipv4() || self.ipv6()
    }

    /// Whether a server answered over IPv4.
    pub fn ipv4(&self) -> bool {
        !self.latency_v4.is_empty()
    }

    /// Whether a server answered over IPv6.
    pub fn ipv6(&self) -> bool {
        !self.latency_v6.is_empty()
    }

    /// The latency to each region that answered, over whatever is faster.
    pub fn latency(&self) -> Latencies {
        let mut latency = self.latency_v4.clone();
        for (&region, &rtt) in &self.latency_v6 {
            update(&mut latency, region, rtt);
        }
        latency
    }

    /// The latencies in seconds, with the keys that control expects.
    pub fn latency_map(&self) -> impl Iterator<Item = (String, f64)> {
        let v4 = self.latency_v4.iter().map(|entry| (entry, "v4"));
        let v6 = self.latency_v6.iter().map(|entry| (entry, "v6"));
        v4.chain(v6)
            .map(|((region, rtt), version)| (format!("{region}-{version}"), rtt.as_secs_f64()))
    }

    /// The addresses at which we can probably be reached: for each IP version the one in the first
    /// answer, and all that were seen more than once. With a router that has another port for each
    /// destination, the others are of no use to anybody.
    pub fn global_addrs(&self) -> impl Iterator<Item = SocketAddr> {
        let first = |ipv4| {
            let mut seen = self.seen.iter().map(|&(addr, _)| addr);
            seen.find(move |addr| addr.is_ipv4() == ipv4)
        };
        let first = [first(true), first(false)];
        self.seen
            .iter()
            .filter(move |&&(addr, count)| count > 1 || first.contains(&Some(addr)))
            .map(|&(addr, _)| addr)
    }

    fn answered(&mut self, region: RegionId, addr: SocketAddr, rtt: Duration) {
        if addr.is_ipv4() {
            update(&mut self.latency_v4, region, rtt);
            let mut seen = self.seen.iter().map(|&(addr, _)| addr);
            if let Some(first) = seen.find(SocketAddr::is_ipv4) {
                let varies = self.mapping_varies_by_dest_ip.unwrap_or_default();
                self.mapping_varies_by_dest_ip = Some(varies || first != addr);
            }
        } else {
            update(&mut self.latency_v6, region, rtt);
        }

        match self.seen.iter_mut().find(|(seen, _)| *seen == addr) {
            Some((_, count)) => *count += 1,
            None => self.seen.push((addr, 1)),
        }
    }

    /// Whether a probe could tell something new.
    fn lacks(&self, region: RegionId, ipv4: bool) -> bool {
        let has_region =
            self.latency_v4.contains_key(&region) || self.latency_v6.contains_key(&region);
        !has_region
            || if ipv4 {
                // It takes two answers to see whether the mapping varies.
                self.mapping_varies_by_dest_ip.is_none()
            } else {
                !self.ipv6()
            }
    }
}

fn update(latency: &mut Latencies, region: RegionId, rtt: Duration) {
    let best = latency.entry(region).or_insert(rtt);
    *best = rtt.min(*best);
}

/// The IP versions for which this device has an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVersions {
    /// Whether it has one for IPv4.
    pub ipv4: bool,
    /// Whether it has one for IPv6 that is good for more than the local link.
    pub ipv6: bool,
}

/// The probes of one region over one IP version, in the order in which they are sent: the index of
/// the server, and the time from the start. Any answer is enough.
type Probes = Vec<(usize, Duration)>;

/// All probes of a report, by region and whether they use IPv4.
type Plan = BTreeMap<(RegionId, bool), Probes>;

fn plan(map: &DerpMap, has: IpVersions, last: Option<&Report>, home: Option<RegionId>) -> Plan {
    let latency = last.map(Report::latency).unwrap_or_default();
    let Some(last) = last.filter(|_| !latency.is_empty()) else {
        return plan_all(map, has);
    };

    let mut regions: Vec<_> = measured_regions(map).collect();
    // Those without an answer come last.
    regions.sort_by_key(|(id, _)| {
        latency
            .get(id)
            .map_or((true, Duration::ZERO), |&l| (false, l))
    });

    let mut plan = Plan::new();
    for (rank, (id, region)) in regions.into_iter().enumerate() {
        let is_home = home == Some(id);
        // The home region is always asked, so that one bad measurement doesn't make us leave it.
        if rank >= NEAREST_REGIONS && !is_home {
            continue;
        }

        let important = is_home || rank < 2;
        let IpVersions { mut ipv4, mut ipv6 } = has;
        if !important {
            if has.ipv6 && last.ipv4() && last.ipv6() {
                ipv4 = rank % 2 == 0;
                ipv6 = !ipv4;
            } else if !last.ipv6() {
                ipv6 = false;
            }
        }
        // Try harder for the home region, so that a lost packet doesn't make us leave it either.
        let tries = if is_home {
            4
        } else if important {
            2
        } else {
            1
        };

        let pause = latency.get(&id).map_or(RETRANSMIT, |&rtt| rtt * 6 / 5);
        let delay = |n: u32| {
            let extra = if n > 1 { n * 50 } else { 0 };
            pause * n + Duration::from_millis(extra.into())
        };
        if ipv4 {
            add(&mut plan, (id, true), region, tries, delay);
        }
        if ipv6 {
            let tries = if last.ipv6() { tries } else { 1 };
            add(&mut plan, (id, false), region, tries, delay);
        }
    }
    plan
}

fn plan_all(map: &DerpMap, has: IpVersions) -> Plan {
    let mut plan = Plan::new();
    for (id, region) in measured_regions(map) {
        for (ipv4, has) in [(true, has.ipv4), (false, has.ipv6)] {
            if has {
                add(&mut plan, (id, ipv4), region, 3, |n| FIRST_RETRANSMIT * n);
            }
        }
    }
    plan
}

fn measured_regions(map: &DerpMap) -> impl Iterator<Item = (RegionId, &DerpRegion)> {
    map.iter()
        .filter(|(_, region)| !region.info.no_measure_no_home)
        .map(|(&id, region)| (id, region))
}

fn add(
    plan: &mut Plan,
    key: (RegionId, bool),
    region: &DerpRegion,
    tries: u32,
    delay: impl Fn(u32) -> Duration,
) {
    let servers = region.servers.len();
    let probes: Probes = (0..tries)
        .zip((0..servers).cycle())
        .filter(|&(_, server)| may_answer(&region.servers[server], key.1))
        .map(|(n, server)| (server, delay(n)))
        .collect();
    if !probes.is_empty() {
        plan.insert(key, probes);
    }
}

fn may_answer(server: &ServerConnInfo, ipv4: bool) -> bool {
    let disabled = if ipv4 {
        server.ipv4 == IpUsage::Disable
    } else {
        server.ipv6 == IpUsage::Disable
    };
    server.stun_port.is_some() && !disabled
}

/// The address to which requests for a server go.
async fn stun_addr(server: &ServerConnInfo, ipv4: bool) -> Option<SocketAddr> {
    let port = server.stun_port?;
    let fixed: Option<IpAddr> = match (ipv4, server.ipv4, server.ipv6) {
        (true, IpUsage::FixedAddr(ip), _) => Some(ip.into()),
        (false, _, IpUsage::FixedAddr(ip)) => Some(ip.into()),
        (true, IpUsage::UseDns, _) | (false, _, IpUsage::UseDns) => None,
        _ => return None,
    };
    if let Some(ip) = fixed {
        return Some((ip, port).into());
    }

    match ts_netns::lookup(&server.hostname, port).await {
        Ok(addrs) => addrs.into_iter().find(|addr| addr.is_ipv4() == ipv4),
        Err(error) => {
            tracing::debug!(server = server.hostname, %error, "looking up a stun server");
            None
        }
    }
}

/// An answer of a STUN server, or what somebody sent as one.
#[derive(Debug, Clone, Copy)]
pub struct Response {
    /// Where it came from.
    pub from: SocketAddr,
    /// The transaction that it is for.
    pub txn: TransactionId,
    /// Our address, as the server sees it.
    pub addr: SocketAddr,
    /// When it was read from the socket: the round trip ends then, not once it has waited in queues.
    pub received: Instant,
}

/// An address without what a socket adds to it: the form for IPv4 of an IPv6 socket, and the
/// interface.
fn plain(addr: SocketAddr) -> (IpAddr, u16) {
    (addr.ip().to_canonical(), addr.port())
}

/// What happens next with a probe.
enum Step {
    /// It is time to send it.
    Due,
    /// We know where to send it.
    Resolved(SocketAddr),
    /// It has gone, then: with this transaction.
    Gone(TransactionId, Instant),
    /// Nothing more to do but to wait for the answer.
    Sent,
    /// It can't be sent: the server has no address of its family, or there is no way to it.
    Unsent,
}

/// Whether a failed send means that the probe never left: no socket or no route for its family.
/// Other errors, a full buffer among them, count as a datagram lost on the way, which is waited
/// for as one that left.
fn never_left(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        AddrNotAvailable | NetworkUnreachable | HostUnreachable | Unsupported | InvalidInput
    )
}

type Steps<'a> =
    FuturesUnordered<Pin<Box<dyn Future<Output = ((RegionId, bool), usize, Step)> + Send + 'a>>>;

/// Asks STUN servers what they see of us.
///
/// This asks all regions, or only the home region and the nearest ones if there is a `last` report.
/// It takes 3 seconds at most. The requests leave through `send`, and what comes back has to arrive
/// in `responses`, which may have others too: only an answer to one of the requests from where it was
/// sent to counts.
pub async fn report<F>(
    map: &DerpMap,
    has: IpVersions,
    last: Option<&Report>,
    home: Option<RegionId>,
    send: impl Fn(BytesMut, SocketAddr) -> F,
    responses: &mut mpsc::Receiver<Response>,
) -> Report
where
    F: Future<Output = io::Result<()>> + Send,
{
    let mut waiting = HashSet::new();
    // Of each key, the probes that haven't been tried yet, and whether one of them left.
    let mut untried = HashMap::new();
    let mut left = HashSet::new();
    let mut steps = Steps::new();
    for (key, probes) in plan(map, has, last, home) {
        waiting.insert(key);
        untried.insert(key, probes.len());
        for (server, delay) in probes {
            steps.push(sleep(delay).map(move |()| (key, server, Step::Due)).boxed());
        }
    }

    let mut report = Report::default();
    let mut sent = HashMap::new();
    let mut timeout = pin!(sleep(TIMEOUT));
    while !waiting.is_empty() {
        tokio::select! {
            () = &mut timeout => break,
            Some((key, server, step)) = steps.next() => {
                if !waiting.contains(&key) {
                    continue;
                }
                let (region, ipv4) = key;
                match step {
                    Step::Due if !report.lacks(region, ipv4) => {
                        waiting.remove(&key);
                    }
                    Step::Due => {
                        let server_info = &map[&region].servers[server];
                        steps.push(stun_addr(server_info, ipv4).map(move |addr| {
                            (key, server, addr.map_or(Step::Unsent, Step::Resolved))
                        }).boxed());
                    }
                    Step::Resolved(addr) => {
                        let (txn, request) = stun::new_txn();
                        let now = Instant::now();
                        sent.insert(txn, (key, plain(addr), now, now));
                        steps.push(send(request, addr).map(move |result| {
                            match result {
                                Ok(()) => (key, server, Step::Gone(txn, Instant::now())),
                                Err(error) => {
                                    tracing::debug!(%addr, %error, "sending a stun request");
                                    let step = if never_left(&error) { Step::Unsent } else { Step::Sent };
                                    (key, server, step)
                                }
                            }
                        }).boxed());
                    }
                    Step::Gone(..) | Step::Sent | Step::Unsent => {
                        // The round trip begins once it has gone, not while it waited to be sent.
                        if let Step::Gone(txn, at) = step
                            && let Some((_, _, _, gone)) = sent.get_mut(&txn)
                        {
                            *gone = at;
                        }
                        if !matches!(step, Step::Unsent) {
                            left.insert(key);
                        }
                        let untried = untried.entry(key).or_default();
                        *untried = untried.saturating_sub(1);
                        // Its last probe was due and none could be sent: no answer can come. Go
                        // waits here as for a lost one (brianmacy/tailscale-rs#57), which with fewer
                        // regions than ENOUGH_REGIONS, as a self-hosted DERP has, holds up every
                        // report for the whole timeout.
                        if *untried == 0 && !left.contains(&key) {
                            waiting.remove(&key);
                        }
                    }
                }
            }
            response = responses.recv() => {
                let Some(Response { from, txn, addr, received }) = response else {
                    break;
                };
                // Nobody else on the way knows the transaction, but another server may.
                let Some(&(key, server, asked, gone)) = sent.get(&txn) else {
                    tracing::debug!("stun response to a request that we don't know");
                    continue;
                };
                if plain(from) != server {
                    tracing::debug!(%from, "stun response from another address than we asked");
                    continue;
                }
                sent.remove(&txn);
                let regions = report.latency().len();
                // On a busy node we may learn that it has gone only after the answer was read: then the time
                // it was asked for is all we have.
                let at = if gone <= received { gone } else { asked };
                report.answered(key.0, addr, received.saturating_duration_since(at));
                waiting.remove(&key);

                let latency = report.latency();
                if regions < ENOUGH_REGIONS && latency.len() == ENOUGH_REGIONS {
                    let slowest = latency.into_values().max().unwrap_or_default();
                    let more = if last.is_some() { slowest } else { slowest * 2 };
                    let until = timeout.deadline().min(Instant::now() + more);
                    timeout.as_mut().set(sleep_until(until));
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use tokio::{net::UdpSocket, sync::watch};
    use ts_derp::{RegionInfo, TlsValidationConfig};

    use super::*;

    const BOTH: IpVersions = IpVersions {
        ipv4: true,
        ipv6: true,
    };
    const ONLY_V4: IpVersions = IpVersions {
        ipv4: true,
        ipv6: false,
    };

    fn id(id: u32) -> RegionId {
        RegionId(id.try_into().unwrap())
    }

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn server(ipv4: Ipv4Addr, ipv6: IpUsage<Ipv6Addr>, port: u16) -> ServerConnInfo {
        ServerConnInfo {
            hostname: String::new(),
            ipv4: IpUsage::FixedAddr(ipv4),
            ipv6,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: String::new(),
            },
            https_port: 443,
            stun_port: Some(port),
            stun_only: false,
            supports_port_80: false,
        }
    }

    fn region(servers: Vec<ServerConnInfo>) -> DerpRegion {
        let info = RegionInfo {
            name: String::new(),
            code: String::new(),
            no_measure_no_home: false,
        };
        DerpRegion { info, servers }
    }

    /// Six regions with as many servers as their number. The last one is not to be measured.
    fn six_regions() -> DerpMap {
        let region = |number: u8| {
            let servers = (0..number).map(|n| {
                let ipv6 = Ipv6Addr::new(number.into(), 0, 0, 0, 0, 0, 0, n.into());
                server([number, 0, 0, n].into(), IpUsage::FixedAddr(ipv6), 3478)
            });
            let mut region = region(servers.collect());
            region.info.no_measure_no_home = number == 6;
            (id(number.into()), region)
        };
        (1..=6).map(region).collect()
    }

    fn latencies<const N: usize>(latencies: [(u32, u64); N]) -> Latencies {
        latencies.map(|(n, rtt)| (id(n), ms(rtt))).into()
    }

    /// Writes a plan as in Go's tests, with the servers of a region as letters.
    fn show(plan: Plan) -> Vec<String> {
        let show = |((region, ipv4), probes): ((RegionId, bool), Probes)| {
            let probes = probes.iter().map(|&(server, delay)| {
                let server = char::from(b'a' + server as u8);
                format!(" {server}@{}", delay.as_millis())
            });
            let version = if ipv4 { 4 } else { 6 };
            format!("{region}-v{version}{}", probes.collect::<String>())
        };
        plan.into_iter().map(show).collect()
    }

    /// Go's `TestMakeProbePlan`.
    #[test]
    fn plans() {
        let map = six_regions();
        let check = |has, last: Option<&Report>, home: Option<u32>, want: &[&str]| {
            let mut got = show(plan(&map, has, last, home.map(id)));
            got.sort();
            assert_eq!(got, want);
        };

        let first_v4 = [
            "1-v4 a@0 a@100 a@200",
            "2-v4 a@0 b@100 a@200",
            "3-v4 a@0 b@100 c@200",
            "4-v4 a@0 b@100 c@200",
            "5-v4 a@0 b@100 c@200",
        ];
        let first_v6 = first_v4.map(|probes| probes.replace("v4", "v6"));
        let first_v6 = first_v6.each_ref().map(String::as_str);
        let mut first = [first_v4, first_v6].concat();
        first.sort();
        check(BOTH, None, None, &first);
        check(BOTH, Some(&Report::default()), None, &first);
        check(ONLY_V4, None, None, &first_v4);
        let only_v6 = IpVersions {
            ipv4: false,
            ipv6: true,
        };
        check(only_v6, None, None, &first_v6);

        let last_v4 = Report {
            latency_v4: latencies([(1, 10), (2, 20), (3, 30), (4, 40)]),
            ..Default::default()
        };
        let later = ["1-v4 a@0 a@12", "2-v4 a@0 b@24", "3-v4 a@0"];
        check(ONLY_V4, Some(&last_v4), None, &later);
        let later = [
            "1-v4 a@0 a@12",
            "1-v6 a@0",
            "2-v4 a@0 b@24",
            "2-v6 a@0",
            "3-v4 a@0",
        ];
        check(BOTH, Some(&last_v4), None, &later);

        let mixed = Report {
            latency_v4: latencies([(1, 10), (2, 20)]),
            latency_v6: latencies([(3, 30), (4, 40)]),
            ..Default::default()
        };
        let later = [
            "1-v4 a@0 a@12",
            "1-v6 a@0 a@12",
            "2-v4 a@0 b@24",
            "2-v6 a@0 b@24",
            "3-v4 a@0",
        ];
        check(BOTH, Some(&mixed), None, &later);
        let at_home = [
            "1-v4 a@0 a@12 a@124 a@186",
            "1-v6 a@0 a@12 a@124 a@186",
            "2-v4 a@0 b@24",
            "2-v6 a@0 b@24",
            "3-v4 a@0",
        ];
        check(BOTH, Some(&mixed), Some(1), &at_home);

        // The home region is asked even if it was the slowest.
        let slow_home = Report {
            latency_v4: latencies([(1, 50), (2, 20)]),
            latency_v6: latencies([(3, 30), (4, 40)]),
            ..Default::default()
        };
        let at_home = [
            "1-v4 a@0 a@60 a@220 a@330",
            "1-v6 a@0 a@60 a@220 a@330",
            "2-v4 a@0 b@24",
            "2-v6 a@0 b@24",
            "3-v4 a@0 b@36",
            "3-v6 a@0 b@36",
            "4-v4 a@0",
        ];
        check(BOTH, Some(&slow_home), Some(1), &at_home);
    }

    #[test]
    fn disabled_servers_are_not_asked() {
        let mut map = six_regions();
        let servers = &mut map.get_mut(&id(3)).unwrap().servers;
        servers[0].stun_port = None;
        servers[1].ipv4 = IpUsage::Disable;
        let plan = plan(&map, ONLY_V4, None, None);
        assert_eq!(plan[&(id(3), true)], [(2, ms(200))]);
    }

    /// Go's `TestMultiGlobalAddressMapping`, with IPv6 in addition.
    #[test]
    fn addresses_seen_once_are_left_out() {
        let mut report = Report::default();
        let first = [
            "192.0.2.1:1234",
            "192.0.2.1:2345",
            "192.0.2.1:3456",
            "[2001:db8::1]:1",
        ];
        for addr in first.iter().chain(&["192.0.2.1:3456", "[2001:db8::1]:2"]) {
            report.answered(id(1), addr.parse().unwrap(), ms(10));
        }
        let addrs: Vec<_> = report.global_addrs().map(|addr| addr.to_string()).collect();
        assert_eq!(addrs, [first[0], first[2], first[3]]);
    }

    /// Answers each request with what `answer` makes of the number of the request and the sender.
    async fn serve(
        answer: impl Fn(usize, TransactionId, SocketAddr) -> Vec<BytesMut> + Send + 'static,
    ) -> (DerpRegion, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        tokio::spawn(async move {
            let mut buf = [0; 1500];
            loop {
                let (len, from) = sock.recv_from(&mut buf).await.unwrap();
                let txn = stun::try_decode_request(&buf[..len]).unwrap();
                for response in answer(count.fetch_add(1, Relaxed), txn, from) {
                    sock.send_to(&response, from).await.unwrap();
                }
            }
        });
        let server = server(Ipv4Addr::LOCALHOST, IpUsage::Disable, port);
        (region(vec![server]), requests)
    }

    async fn honest() -> DerpRegion {
        let answer = |_, txn, from| vec![stun::response(txn, from)];
        serve(answer).await.0
    }

    /// Makes a report over a real socket, and returns our address too.
    async fn run(regions: Vec<DerpRegion>) -> (Report, SocketAddr) {
        let map = (1..).map(id).zip(regions).collect();
        run_from(Ipv4Addr::LOCALHOST, &map, BOTH).await
    }

    async fn run_from(ip: Ipv4Addr, map: &DerpMap, has: IpVersions) -> (Report, SocketAddr) {
        run_waiting(ip, map, has, Duration::ZERO, Duration::ZERO).await
    }

    /// The same, with answers that wait for `queued` after they were read, as in an actor's queue.
    async fn run_waiting(
        ip: Ipv4Addr,
        map: &DerpMap,
        has: IpVersions,
        queued: Duration,
        sent_late: Duration,
    ) -> (Report, SocketAddr) {
        let sock = Arc::new(UdpSocket::bind((ip, 0)).await.unwrap());
        let us = sock.local_addr().unwrap();
        let (responses_tx, mut responses) = mpsc::channel(16);
        let receive = sock.clone();
        tokio::spawn(async move {
            let mut buf = [0; 1500];
            while let Ok((len, from)) = receive.recv_from(&mut buf).await {
                if let Some((txn, addr)) = stun::try_decode(&buf[..len]) {
                    let received = Instant::now();
                    let response = Response {
                        from,
                        txn,
                        addr,
                        received,
                    };
                    if queued.is_zero() {
                        // In the order they were read, which a test may depend on.
                        let _stopped = responses_tx.send(response).await;
                        continue;
                    }
                    let responses_tx = responses_tx.clone();
                    tokio::spawn(async move {
                        sleep(queued).await;
                        let _stopped = responses_tx.send(response).await;
                    });
                }
            }
        });
        let send = |request: BytesMut, addr| {
            let sock = sock.clone();
            async move {
                let sent = sock.send_to(&request, addr).await.map(|_| ());
                sleep(sent_late).await;
                sent
            }
        };
        let report = report(map, has, None, None, send, &mut responses).await;
        (report, us)
    }

    #[tokio::test]
    async fn an_answer_from_another_address_does_not_count() {
        // Both know the transaction, and the wrong one is first.
        let other = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let wrong: SocketAddr = "192.0.2.66:666".parse().unwrap();
        let region = serve(move |_, txn, from| {
            let sent = other.try_send_to(&stun::response(txn, wrong), from);
            sent.unwrap();
            vec![stun::response(txn, from)]
        })
        .await
        .0;
        let (report, us) = run(vec![region]).await;
        assert_eq!(report.global_addrs().collect::<Vec<_>>(), [us]);
    }

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn real_servers() {
        if !ts_test_util::run_net_tests() {
            return;
        }

        let map = crate::derp_latency::test::load_derp_map().await;
        let (report, _) = run_from(Ipv4Addr::UNSPECIFIED, &map, ONLY_V4).await;
        tracing::info!("report:\n{report:#?}");
        assert!(report.ipv4());
    }

    #[tokio::test]
    async fn servers_that_agree() {
        let start = Instant::now();
        let (report, us) = run(vec![honest().await, honest().await]).await;
        let took = start.elapsed();
        assert!(took < TIMEOUT / 2, "{took:?}");
        assert!(report.udp() && report.ipv4() && !report.ipv6());
        assert_eq!(report.mapping_varies_by_dest_ip, Some(false));
        assert_eq!(report.global_addrs().collect::<Vec<_>>(), [us]);
        assert_eq!(report.latency().len(), 2);
    }

    /// The round trip ends when the answer was read, not when it had waited in the queues after the socket:
    /// on a busy node, a near region could otherwise seem far.
    #[tokio::test]
    async fn the_round_trip_ends_at_the_socket() {
        let map = (1..).map(id).zip([honest().await]).collect();
        let queued = Duration::from_millis(300);
        let (report, _) =
            run_waiting(Ipv4Addr::LOCALHOST, &map, BOTH, queued, Duration::ZERO).await;
        let latency = report.latency().into_values().next().expect("an answer");
        assert!(latency < queued / 3, "{latency:?}");
    }

    /// The send's future may end only after the answer was read, as on a busy node: the round trip is then
    /// timed from the request, not taken as none.
    #[tokio::test]
    async fn an_answer_before_the_send_ends_is_not_instant() {
        let map = (1..).map(id).zip([honest().await]).collect();
        // Read at once, handed over only after the send has ended.
        let late = Duration::from_millis(150);
        let queued = late * 2;
        let (report, _) = run_waiting(Ipv4Addr::LOCALHOST, &map, BOTH, queued, late).await;
        let latency = report.latency().into_values().next().expect("an answer");
        assert!(latency > Duration::ZERO && latency < late, "{latency:?}");
    }

    /// A server that answers as if we were behind `ip`, once `turn` answers of all servers have gone
    /// before it, so that they come in a known order and the report's timing has no say in them.
    async fn in_turn(ip: [u8; 4], turn: usize, sent: &Arc<watch::Sender<usize>>) -> DerpRegion {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let sent = sent.clone();
        tokio::spawn(async move {
            let mut before = sent.subscribe();
            let mut buf = [0; 1500];
            loop {
                let (len, from) = sock.recv_from(&mut buf).await.unwrap();
                let txn = stun::try_decode_request(&buf[..len]).unwrap();
                assert!(before.wait_for(|&n| n >= turn).await.is_ok());
                let seen = (ip, from.port()).into();
                sock.send_to(&stun::response(txn, seen), from)
                    .await
                    .unwrap();
                sent.send_modify(|n| *n += 1);
            }
        });
        region(vec![server(Ipv4Addr::LOCALHOST, IpUsage::Disable, port)])
    }

    /// As with two internet connections, of which each server sees one. It takes the first answer and
    /// two of the other address to keep both: with four regions, the report could stop before the
    /// fourth answer, once three had come, and on a busy machine it did.
    #[tokio::test]
    async fn servers_that_disagree() {
        let (one, two) = ([192, 0, 2, 1], [198, 51, 100, 1]);
        let sent = Arc::new(watch::Sender::new(0));
        let regions = vec![
            in_turn(one, 0, &sent).await,
            in_turn(two, 1, &sent).await,
            in_turn(two, 2, &sent).await,
        ];
        let (report, us) = run(regions).await;
        assert_eq!(report.mapping_varies_by_dest_ip, Some(true));
        let mut addrs: Vec<_> = report.global_addrs().collect();
        addrs.sort();
        assert_eq!(addrs, [one, two].map(|ip| (ip, us.port()).into()));
    }

    #[tokio::test]
    async fn a_lost_request_is_repeated() {
        let answer = |n, txn, from| match n {
            0 => vec![],
            _ => vec![stun::response(txn, from)],
        };
        let (region, requests) = serve(answer).await;
        let (report, us) = run(vec![region]).await;
        assert_eq!(report.global_addrs().collect::<Vec<_>>(), [us]);
        assert_eq!(requests.load(Relaxed), 2);
        // Counted from the request that was answered.
        assert!(report.latency()[&id(1)] < FIRST_RETRANSMIT);
    }

    #[tokio::test]
    async fn only_answers_to_our_requests_count() {
        let answer = |_, txn, from| {
            let wrong = "192.0.2.66:666".parse().unwrap();
            vec![
                BytesMut::from(&b"garbage"[..]),
                stun::response(stun::new_txn().0, wrong),
                stun::response(txn, from),
                // Too late, the transaction is over.
                stun::response(txn, wrong),
            ]
        };
        let (region, _) = serve(answer).await;
        let (report, us) = run(vec![region, honest().await]).await;
        assert_eq!(report.global_addrs().collect::<Vec<_>>(), [us]);
        assert_eq!(report.mapping_varies_by_dest_ip, Some(false));
    }

    #[tokio::test]
    async fn no_answers() {
        let (region, requests) = serve(|_, _, _| vec![]).await;
        let start = Instant::now();
        let (report, _) = run(vec![region]).await;
        assert_eq!(report, Report::default());
        assert_eq!(requests.load(Relaxed), 3);
        let took = start.elapsed();
        assert!(took >= TIMEOUT && took < TIMEOUT * 2, "{took:?}");
    }

    /// Makes a report whose requests go through `send`, over a real socket, and says how long it
    /// took.
    async fn run_sending<F>(
        regions: Vec<DerpRegion>,
        send: impl Fn(BytesMut, SocketAddr) -> F,
    ) -> (Report, Duration)
    where
        F: Future<Output = io::Result<()>> + Send,
    {
        let map: DerpMap = (1..).map(id).zip(regions).collect();
        let (_responses_tx, mut responses) = mpsc::channel(16);
        let start = Instant::now();
        let report = report(&map, ONLY_V4, None, None, send, &mut responses).await;
        (report, start.elapsed())
    }

    /// One region, as a self-hosted DERP has, whose probes can't be sent (#57): the report ends once
    /// the last of them was due, not after the whole timeout as in Go.
    #[tokio::test]
    async fn probes_that_cannot_be_sent_are_not_waited_for() {
        let (region, _) = serve(|_, _, _| vec![]).await;
        let tried = Arc::new(AtomicUsize::new(0));
        let count = tried.clone();
        let send = move |_, _| {
            count.fetch_add(1, Relaxed);
            async { Err(io::ErrorKind::NetworkUnreachable.into()) }
        };
        let (report, took) = run_sending(vec![region], send).await;
        assert_eq!(report, Report::default());
        assert_eq!(tried.load(Relaxed), 3);
        assert!(took < TIMEOUT / 2, "{took:?}");
    }

    /// One of the probes left: its answer may still come, so the wait stays, as in Go. So it does
    /// for a send that failed as a datagram can be lost, with a full buffer.
    #[tokio::test]
    async fn one_probe_that_left_keeps_the_wait() {
        let (region, _) = serve(|_, _, _| vec![]).await;
        let tried = Arc::new(AtomicUsize::new(0));
        let count = tried.clone();
        let send = move |_, _| {
            let n = count.fetch_add(1, Relaxed);
            async move {
                match n {
                    1 => Ok(()),
                    _ => Err(io::ErrorKind::NetworkUnreachable.into()),
                }
            }
        };
        let (_, took) = run_sending(vec![region], send).await;
        assert!(took >= TIMEOUT, "{took:?}");
        let (region, _) = serve(|_, _, _| vec![]).await;
        let full = async |_, _| Err(io::Error::from_raw_os_error(NO_BUFFERS));
        let (_, took) = run_sending(vec![region], full).await;
        assert!(took >= TIMEOUT, "{took:?}");
    }

    /// ENOBUFS.
    #[cfg(target_os = "linux")]
    const NO_BUFFERS: i32 = 105;
    #[cfg(not(target_os = "linux"))]
    const NO_BUFFERS: i32 = 55;

    #[tokio::test]
    async fn silent_regions_are_not_waited_for() {
        let (silent, _) = serve(|_, _, _| vec![]).await;
        let mut regions = vec![silent];
        for _ in 0..ENOUGH_REGIONS {
            regions.push(honest().await);
        }
        let start = Instant::now();
        let (report, _) = run(regions).await;
        assert_eq!(report.latency().len(), ENOUGH_REGIONS);
        let took = start.elapsed();
        assert!(took < TIMEOUT / 2, "{took:?}");
    }
}
