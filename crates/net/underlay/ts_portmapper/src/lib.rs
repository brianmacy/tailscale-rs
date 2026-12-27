#![doc = include_str!("../README.md")]

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    time::Duration,
};

use socket2::SockRef;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

mod http;
mod nat_pmp;
mod pcp;
mod ssdp;
#[cfg(any(test, feature = "test-router"))]
pub mod test_router;
mod upnp;

/// How long a mapping shall last if we don't renew it, as RFC 6886 recommends.
pub const LIFETIME: Duration = Duration::from_secs(2 * 60 * 60);

/// We ask for the mapping again at least this often. If the router has been restarted or has another
/// outside address, we notice it then.
const MAX_RENEW: Duration = Duration::from_secs(10 * 60);

/// And not more often than this, even if the router's mappings are short.
const MIN_RENEW: Duration = Duration::from_secs(10);

/// The port for NAT-PMP and PCP.
const PXP_PORT: u16 = 5351;

/// The port for the search for UPnP devices, and their multicast address.
const SSDP_PORT: u16 = 1900;
const SSDP_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// How long we wait for each answer of the router before we ask again, and after the last time.
const WAITS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(250),
    Duration::from_millis(500),
];

/// The most answers of a router to the search for UPnP that we read. It sends several for each question.
const MAX_SEARCH_ANSWERS: usize = 32;

/// The most descriptions that we get from a router.
const MAX_DESCRIPTIONS: usize = 4;

/// Why there is no mapping.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The router speaks none of the protocols.
    #[error("the router can't map ports")]
    NotFound,
    /// Nobody could reach us at the router's outside address.
    #[error("the router has no public address")]
    NotPublic(Ipv4Addr),
    /// The router offers only mappings without an end.
    #[error("the router can't end mappings by itself")]
    OnlyForever,
    /// The router refuses, with a code that depends on the protocol.
    #[error("the router refuses with code {0}")]
    Refused(u32),
    /// The router doesn't answer.
    #[error("the router does not answer")]
    Timeout,
    /// The router's answer makes no sense.
    #[error("the router's answer is wrong: {0}")]
    BadAnswer(&'static str),
    /// The system reports an error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A way to ask for a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// NAT-PMP, RFC 6886.
    NatPmp,
    /// PCP, RFC 6887.
    Pcp,
    /// UPnP.
    Upnp,
}

/// The protocols that a router speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Protocols {
    /// NAT-PMP.
    pub nat_pmp: bool,
    /// PCP.
    pub pcp: bool,
    /// UPnP.
    pub upnp: bool,
}

/// A port of the router from which packets come to us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The router's outside address and the port there.
    pub external: SocketAddrV4,
    /// When it ends if we don't renew it.
    pub until: Instant,
    /// When to renew it.
    pub renew: Instant,
    /// How we got it.
    pub protocol: Protocol,
}

impl Mapping {
    fn new(external: SocketAddrV4, protocol: Protocol, lifetime: Duration) -> Self {
        let now = Instant::now();
        let lifetime = lifetime.min(LIFETIME);
        Self {
            external,
            until: now + lifetime,
            renew: now + (lifetime / 2).clamp(MIN_RENEW, MAX_RENEW),
            protocol,
        }
    }
}

/// Whether somebody on the internet can send packets to the address.
fn is_public(ip: Ipv4Addr) -> bool {
    let is_shared = matches!(ip.octets(), [100, 64..=127, ..]);
    let is_benchmarking = matches!(ip.octets(), [198, 18..=19, ..]);
    let is_reserved = matches!(ip.octets(), [0 | 240..=255, ..] | [192, 0, 0, _]);
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_shared
        || is_benchmarking
        || is_reserved)
}

/// What the router answered when we looked for it.
#[derive(Default)]
struct Found {
    /// The outside address according to NAT-PMP.
    nat_pmp: Option<Ipv4Addr>,
    pcp: bool,
    upnp: Vec<ssdp::Answer>,
}

impl Found {
    fn protocols(&self) -> Protocols {
        Protocols {
            nat_pmp: self.nat_pmp.is_some(),
            pcp: self.pcp,
            upnp: !self.upnp.is_empty(),
        }
    }
}

/// Keeps a mapping for one of our UDP ports at one router.
#[derive(Debug)]
pub struct PortMapper {
    router: Ipv4Addr,
    own_ip: Ipv4Addr,
    port: NonZeroU16,
    nonce: pcp::Nonce,
    protocols: Protocols,
    mapping: Option<Mapping>,
    /// Where we have mapped it by UPnP.
    service: Option<upnp::Service>,
    pxp_port: u16,
    ssdp_port: u16,
}

impl PortMapper {
    /// For a port of ours, and our address in the router's network.
    pub fn new(router: Ipv4Addr, own_ip: Ipv4Addr, port: NonZeroU16) -> Self {
        Self {
            router,
            own_ip,
            port,
            nonce: rand::random(),
            protocols: Default::default(),
            mapping: None,
            service: None,
            pxp_port: PXP_PORT,
            ssdp_port: SSDP_PORT,
        }
    }

    /// The protocols that the router spoke when we last asked it.
    pub fn protocols(&self) -> Protocols {
        self.protocols
    }

    /// The mapping, if there is one.
    pub fn mapping(&self) -> Option<Mapping> {
        self.mapping
            .filter(|mapping| Instant::now() < mapping.until)
    }

    /// Asks for a mapping, or renews the one we have. If that fails, we still have it until it ends, unless
    /// the router has lost its public address.
    pub async fn update(&mut self) -> Result<Mapping, Error> {
        let before = self.mapping();
        let before_service = self.service.clone();
        let result = self.ask(before).await;
        let is_replaced = |old: &Mapping| match &result {
            // Routers have one list for all protocols. By UPnP, the entry is that of the outside port. By the
            // others, it is that of our port, and a request to end the old one would end the new one, too.
            Ok(new) => old.protocol == Protocol::Upnp && old.external.port() != new.external.port(),
            Err(Error::NotPublic(_)) => true,
            Err(_) => false,
        };
        if let Some(old) = before.filter(is_replaced) {
            self.unmap(old, before_service.as_ref()).await;
            if result.is_err() {
                self.mapping = None;
            }
        }
        if let Ok(new) = &result {
            self.mapping = Some(*new);
        }
        result
    }

    /// Ends the mapping.
    pub async fn release(&mut self) {
        if let Some(mapping) = self.mapping() {
            let service = self.service.take();
            self.unmap(mapping, service.as_ref()).await;
        }
        self.mapping = None;
    }

    async fn unmap(&self, mapping: Mapping, service: Option<&upnp::Service>) {
        let result = match (mapping.protocol, service) {
            (Protocol::NatPmp, _) => self.nat_pmp(0, 0).await.map(drop),
            (Protocol::Pcp, _) => self.pcp(0, 0).await.map(drop),
            (Protocol::Upnp, Some(service)) => {
                service.unmap(self.own_ip, mapping.external.port()).await
            }
            (Protocol::Upnp, None) => Ok(()),
        };
        if let Err(error) = result {
            tracing::debug!(%error, protocol = ?mapping.protocol, "ending a mapping");
        }
    }

    async fn ask(&mut self, before: Option<Mapping>) -> Result<Mapping, Error> {
        let found = self.discover().await?;
        self.protocols = found.protocols();

        // NAT-PMP tells the address without a mapping.
        if let Some(address) = found.nat_pmp
            && !address.is_unspecified()
            && !is_public(address)
        {
            return Err(Error::NotPublic(address));
        }

        // The same port as before, so that peers still know it. Or our own, so that we find our mapping again
        // after a restart.
        let port = before.map_or(self.port.get(), |before| before.external.port());
        let mut protocols = vec![Protocol::NatPmp, Protocol::Pcp, Protocol::Upnp];
        protocols.sort_by_key(|&protocol| before.is_none_or(|old| old.protocol != protocol));

        let mut last_error = Error::NotFound;
        for protocol in protocols {
            let result = match protocol {
                Protocol::NatPmp => match found.nat_pmp.filter(|address| is_public(*address)) {
                    Some(address) => self.map_by_nat_pmp(address, port).await,
                    None => continue,
                },
                Protocol::Pcp if found.pcp => self.map_by_pcp(port).await,
                Protocol::Upnp if !found.upnp.is_empty() => {
                    self.map_by_upnp(&found.upnp, port).await
                }
                _ => continue,
            };
            match result {
                Ok(mapping) => return Ok(mapping),
                Err(error @ Error::NotPublic(_)) => return Err(error),
                Err(error) => {
                    tracing::debug!(?protocol, %error, "asking for a mapping");
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }

    async fn socket(&self) -> io::Result<UdpSocket> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
        ts_netns::prepare(&socket)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddrV4::new(self.own_ip, 0).into())?;
        UdpSocket::from_std(socket.into())
    }

    fn pxp_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.router, self.pxp_port)
    }

    /// Looks for all protocols at once.
    async fn discover(&self) -> Result<Found, Error> {
        let sock = self.socket().await?;
        SockRef::from(&sock).set_multicast_if_v4(&self.own_ip)?;
        let send = async |packet: &[u8], addr: SocketAddrV4| {
            if let Err(error) = sock.send_to(packet, addr).await {
                tracing::debug!(%error, %addr, "looking for the router");
            }
        };
        let ssdp_addr = SocketAddrV4::new(self.router, self.ssdp_port);
        let multicast_addr = SocketAddrV4::new(SSDP_ADDR, self.ssdp_port);

        let mut found = Found::default();
        let mut buf = [0; 2048];
        for wait in WAITS {
            send(&nat_pmp::ADDRESS_REQUEST, self.pxp_addr()).await;
            send(&pcp::announce_request(self.own_ip), self.pxp_addr()).await;
            // First to the router itself, so that a firewall expects its answers. But some answer only to
            // multicasts (tailscale/tailscale#3197).
            send(ssdp::SEARCH_ALL, ssdp_addr).await;
            send(ssdp::SEARCH_ALL, multicast_addr).await;
            send(ssdp::SEARCH_ROUTER, multicast_addr).await;

            let deadline = Instant::now() + wait;
            while found.protocols()
                != (Protocols {
                    nat_pmp: true,
                    pcp: true,
                    upnp: true,
                })
                && let Ok(received) = timeout_at(deadline, sock.recv_from(&mut buf)).await
            {
                let (len, from) = received?;
                if from.ip() != self.router {
                    continue;
                }
                let packet = &buf[..len];
                if from.port() != self.pxp_port {
                    if found.upnp.len() < MAX_SEARCH_ANSWERS {
                        found.upnp.extend(ssdp::parse(packet));
                    }
                } else if let Some(nat_pmp::Answer::Address(address)) = nat_pmp::parse(packet) {
                    found.nat_pmp = Some(address);
                } else if let Some(pcp::Answer::Announce) = pcp::parse(packet) {
                    found.pcp = true;
                }
            }
            if found.protocols() != Protocols::default() {
                break;
            }
        }
        ssdp::sort(&mut found.upnp);
        Ok(found)
    }

    /// Sends a request for NAT-PMP or PCP until there is an answer that `parse` accepts.
    async fn exchange<T>(
        &self,
        request: &[u8],
        parse: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<T, Error> {
        let sock = self.socket().await?;
        let mut buf = [0; 2048];
        for wait in WAITS {
            sock.send_to(request, self.pxp_addr()).await?;
            let deadline = Instant::now() + wait;
            while let Ok(received) = timeout_at(deadline, sock.recv_from(&mut buf)).await {
                let (len, from) = received?;
                if from == self.pxp_addr().into()
                    && let Some(answer) = parse(&buf[..len])
                {
                    return Ok(answer);
                }
            }
        }
        Err(Error::Timeout)
    }

    /// Asks by NAT-PMP, and returns the outside port and the lifetime in seconds.
    async fn nat_pmp(&self, external: u16, lifetime: u32) -> Result<(u16, u32), Error> {
        let request = nat_pmp::map_request(self.port, external, lifetime);
        let parse = |packet: &[u8]| match nat_pmp::parse(packet)? {
            nat_pmp::Answer::Mapped {
                internal,
                external,
                lifetime,
            } if internal == self.port.get() => Some(Ok((external, lifetime))),
            nat_pmp::Answer::Refused(code) => Some(Err(Error::Refused(code.into()))),
            _ => None,
        };
        self.exchange(&request, parse).await?
    }

    /// Asks by PCP, and returns the outside address, the port there and the lifetime in seconds.
    async fn pcp(&self, external: u16, lifetime: u32) -> Result<(Ipv4Addr, u16, u32), Error> {
        let request = pcp::map_request(self.own_ip, self.port, external, lifetime, &self.nonce);
        let parse = |packet: &[u8]| match pcp::parse(packet)? {
            pcp::Answer::Mapped {
                nonce,
                internal,
                external,
                address,
                lifetime,
            } if nonce == self.nonce && internal == self.port.get() => {
                let address = address.to_ipv4_mapped();
                let address = address.ok_or(Error::BadAnswer("the address"));
                Some(address.map(|address| (address, external, lifetime)))
            }
            pcp::Answer::Refused { nonce, code } if nonce == Some(self.nonce) => {
                Some(Err(Error::Refused(code.into())))
            }
            _ => None,
        };
        self.exchange(&request, parse).await?
    }

    async fn map_by_nat_pmp(&self, address: Ipv4Addr, port: u16) -> Result<Mapping, Error> {
        let (external, lifetime) = self.nat_pmp(port, LIFETIME.as_secs() as u32).await?;
        mapped(Protocol::NatPmp, address, external, lifetime)
    }

    async fn map_by_pcp(&self, port: u16) -> Result<Mapping, Error> {
        let (address, external, lifetime) = self.pcp(port, LIFETIME.as_secs() as u32).await?;
        let mapping = mapped(Protocol::Pcp, address, external, lifetime)?;
        if is_public(address) {
            return Ok(mapping);
        }
        // Only now do we know.
        self.unmap(mapping, None).await;
        Err(Error::NotPublic(address))
    }

    async fn map_by_upnp(&mut self, answers: &[ssdp::Answer], port: u16) -> Result<Mapping, Error> {
        let mut last_error = Error::NotFound;
        for answer in answers.iter().take(MAX_DESCRIPTIONS) {
            let result = async {
                let services = upnp::services(&answer.location, self.router, self.own_ip).await?;
                let (service, address) = upnp::best_service(services, self.own_ip).await?;
                let external = service.map((self.own_ip, self.port), port).await?;
                Ok((service, SocketAddrV4::new(address, external)))
            };
            match result.await {
                Ok((service, external)) => {
                    self.service = Some(service);
                    return Ok(Mapping::new(external, Protocol::Upnp, LIFETIME));
                }
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }
}

/// The mapping from an answer by NAT-PMP or PCP.
fn mapped(
    protocol: Protocol,
    address: Ipv4Addr,
    port: u16,
    lifetime: u32,
) -> Result<Mapping, Error> {
    if port == 0 || lifetime == 0 {
        return Err(Error::BadAnswer("the mapping"));
    }
    let external = SocketAddrV4::new(address, port);
    let lifetime = Duration::from_secs(lifetime.into());
    Ok(Mapping::new(external, protocol, lifetime))
}

#[cfg(test)]
mod tests {
    use super::{test_router::TestRouter, *};

    const PORT: u16 = 41641;
    const PUBLIC: Ipv4Addr = Ipv4Addr::new(123, 123, 123, 123);
    const PRIVATE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 10);
    const ALL: [Protocol; 3] = [Protocol::NatPmp, Protocol::Pcp, Protocol::Upnp];

    fn mapper(router: &TestRouter) -> PortMapper {
        router.mapper(PORT.try_into().unwrap())
    }

    /// The node's mark goes on the sockets for NAT-PMP and PCP, and for finding the router.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN, in a process of its own (nextest)"]
    async fn requests_have_the_mark() {
        ts_netns::set_mark(0x80000).unwrap();
        let mapper = PortMapper::new(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            1.try_into().unwrap(),
        );
        let socket = mapper.socket().await.unwrap();
        assert_eq!(ts_netns::mark_of(&socket).unwrap(), Some(0x80000));
    }

    #[tokio::test]
    async fn every_protocol_maps_and_ends_a_mapping() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            let mut mapper = mapper(&router);
            let start = Instant::now();
            let mapping = mapper.update().await.unwrap();
            assert_eq!(mapping.external, SocketAddrV4::new(PUBLIC, PORT));
            assert_eq!(mapping.protocol, protocol);
            let until = mapping.until - start;
            assert!(until >= LIFETIME && until < LIFETIME + Duration::from_secs(5));
            assert_eq!(mapping.until - mapping.renew, LIFETIME - MAX_RENEW);
            assert_eq!(mapper.mapping(), Some(mapping));
            assert_eq!(router.mapped(), [(PORT, PORT)]);
            let expected = Protocols {
                nat_pmp: protocol == Protocol::NatPmp,
                pcp: protocol == Protocol::Pcp,
                upnp: protocol == Protocol::Upnp,
            };
            assert_eq!(mapper.protocols(), expected);

            let again = mapper.update().await.unwrap();
            assert_eq!(again.external, mapping.external);
            assert!(again.until > mapping.until);
            assert_eq!(router.mapped(), [(PORT, PORT)]);

            mapper.release().await;
            assert_eq!(mapper.mapping(), None);
            assert_eq!(router.mapped(), [], "{protocol:?}");
        }
    }

    #[tokio::test]
    async fn the_first_protocol_is_kept() {
        let router = TestRouter::start(&[Protocol::Upnp], PUBLIC).await;
        let mut mapper = mapper(&router);
        mapper.update().await.unwrap();
        router.set_protocols(&ALL);
        assert_eq!(mapper.update().await.unwrap().protocol, Protocol::Upnp);
        assert_eq!(router.mapped(), [(PORT, PORT)]);

        // If it does not work any more, there is another one.
        router.set_protocols(&[Protocol::Pcp]);
        assert_eq!(mapper.update().await.unwrap().protocol, Protocol::Pcp);

        let router = TestRouter::start(&ALL, PUBLIC).await;
        let mapping = super::tests::mapper(&router).update().await.unwrap();
        assert_eq!(mapping.protocol, Protocol::NatPmp);
    }

    #[tokio::test]
    async fn nothing_is_mapped_without_a_public_address() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PRIVATE).await;
            let mut mapper = mapper(&router);
            let result = mapper.update().await;
            assert!(
                matches!(result, Err(Error::NotPublic(PRIVATE))),
                "{result:?}"
            );
            assert_eq!(router.mapped(), []);
            // PCP tells the address only with a mapping.
            let expected = usize::from(protocol == Protocol::Pcp);
            assert_eq!(router.mapped_ever(), expected, "{protocol:?}");
        }
    }

    #[tokio::test]
    async fn a_router_that_loses_its_address_loses_the_mapping() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            let mut mapper = mapper(&router);
            mapper.update().await.unwrap();
            router.set_address(PRIVATE);
            mapper.update().await.unwrap_err();
            assert_eq!(mapper.mapping(), None);
            assert_eq!(router.mapped(), [], "{protocol:?}");
        }
    }

    #[tokio::test]
    async fn a_mapping_outlives_a_silent_router() {
        let router = TestRouter::start(&ALL, PUBLIC).await;
        let mut mapper = mapper(&router);
        let mapping = mapper.update().await.unwrap();
        router.set_protocols(&[]);
        let result = mapper.update().await;
        assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
        assert_eq!(mapper.protocols(), Protocols::default());
        assert_eq!(mapper.mapping(), Some(mapping));

        // But not its time.
        let until = Instant::now();
        mapper.mapping = Some(Mapping { until, ..mapping });
        assert_eq!(mapper.mapping(), None);
    }

    #[tokio::test]
    async fn a_router_that_forgot_the_mapping_gets_it_again() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            let mut mapper = mapper(&router);
            mapper.update().await.unwrap();
            router.forget();
            mapper.update().await.unwrap();
            assert_eq!(router.mapped(), [(PORT, PORT)], "{protocol:?}");
        }
    }

    #[tokio::test]
    async fn a_port_of_somebody_else_stays() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            router.take_port(PORT);
            let mut mapper = mapper(&router);
            let external = mapper.update().await.unwrap().external.port();
            assert_ne!(external, PORT);
            assert!(external >= 1024);
            // And it stays at the other one, even if ours becomes free.
            router.free_port(PORT);
            assert_eq!(mapper.update().await.unwrap().external.port(), external);
            assert_eq!(router.mapped(), [(external, PORT)], "{protocol:?}");
        }
    }

    /// By UPnP, the old one would stay otherwise.
    #[tokio::test]
    async fn a_mapping_that_is_replaced_is_ended() {
        let router = TestRouter::start(&[Protocol::Upnp], PUBLIC).await;
        let mut mapper = mapper(&router);
        mapper.update().await.unwrap();
        router.refuse_once();
        let external = mapper.update().await.unwrap().external.port();
        assert_ne!(external, PORT);
        assert_eq!(router.mapped(), [(external, PORT)]);

        // Another protocol gets the same port, so there is nothing to end.
        router.set_protocols(&[Protocol::NatPmp, Protocol::Upnp]);
        router.refuse_upnp();
        let mapping = mapper.update().await.unwrap();
        assert_eq!(mapping.protocol, Protocol::NatPmp);
        assert_eq!(mapping.external.port(), external);
        assert_eq!(router.mapped(), [(external, PORT)]);
    }

    #[tokio::test]
    async fn a_mapping_without_an_end_is_refused() {
        let router = TestRouter::start(&[Protocol::Upnp], PUBLIC).await;
        for answer in [
            include_str!("../testdata/add_port_mapping_permanent_lease.xml"),
            include_str!("../testdata/add_port_mapping_permanent_lease_invalid_args.xml"),
        ] {
            router.answer_upnp(answer);
            let result = mapper(&router).update().await;
            assert!(matches!(result, Err(Error::OnlyForever)), "{result:?}");
        }
    }

    #[tokio::test]
    async fn lost_packets_are_sent_again() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            let mut mapper = mapper(&router);
            router.lose_packets();
            mapper.update().await.unwrap();
            router.lose_packets();
            mapper.release().await;
            assert_eq!(router.mapped(), [], "{protocol:?}");
        }
    }

    /// Everybody in the network can send such packets.
    #[tokio::test]
    async fn answers_of_others_do_not_count() {
        for protocol in [Protocol::NatPmp, Protocol::Pcp] {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            router.answer_wrongly_first();
            let mapping = mapper(&router).update().await.unwrap();
            assert_eq!(mapping.external.port(), PORT, "{protocol:?}");
        }
    }

    /// Only Linux has more than one address for itself.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn only_the_routers_address_counts() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            router.answer_from_other_address();
            let result = mapper(&router).update().await;
            assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_is_an_answer() {
        for protocol in ALL {
            let router = TestRouter::start(&[protocol], PUBLIC).await;
            router.refuse();
            let start = Instant::now();
            let result = mapper(&router).update().await;
            assert!(matches!(result, Err(Error::Refused(_))), "{result:?}");
            assert!(start.elapsed() < Duration::from_millis(900), "{protocol:?}");
        }
    }

    #[test]
    fn public_addresses() {
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "223.0.0.1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn short_mappings_are_not_renewed_all_the_time() {
        let external = SocketAddrV4::new(PUBLIC, PORT);
        for (lifetime, renew) in [(1, 10), (60, 30), (7200, 600), (u32::MAX, 600)] {
            let before = Instant::now();
            let mapping = mapped(Protocol::Pcp, PUBLIC, PORT, lifetime).unwrap();
            assert_eq!(mapping.external, external);
            assert_eq!((mapping.renew - before).as_secs(), renew);
            assert!(mapping.until - before <= LIFETIME + Duration::from_secs(1));
        }
        assert!(mapped(Protocol::Pcp, PUBLIC, PORT, 0).is_err());
        assert!(mapped(Protocol::Pcp, PUBLIC, 0, 7200).is_err());
    }
}
