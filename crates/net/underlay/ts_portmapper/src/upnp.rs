//! UPnP after the search: the description of a router, and the calls to one of its services. As in Go
//! (`net/portmapper`).

use std::{borrow::Cow, fmt::Write, net::Ipv4Addr, num::NonZeroU16};

use roxmltree::{Document, Node, ParsingOptions};
use url::Url;

use crate::{Error, LIFETIME, http, is_public};

/// The services that can map ports, the best one first. The last two are from before the standard, but
/// still in use.
const SERVICE_TYPES: [&str; 5] = [
    ANY_PORT_SERVICE,
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:dslforum-org:service:WANPPPConnection:1",
    "urn:dslforum-org:service:WANIPConnection:1",
];

/// This one can choose another port itself if ours is taken.
const ANY_PORT_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";

/// The most elements, attributes and texts in a document. Those of real routers have less than 600.
const MAX_NODES: u32 = 10_000;

/// The most services that we ask. Real routers have one for each connection to the outside.
const MAX_SERVICES: usize = 8;

/// How the mapping is called in the router's list.
const DESCRIPTION: &str = "tailscale-rs";

/// In capital letters, as some routers refuse it otherwise (tailscale/tailscale#7377).
const PROTOCOL: &str = "UDP";

/// Reads a document without DTD, so that it can't contain entities that expand.
fn parse_xml(text: &str) -> Result<Document<'_>, Error> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        ..Default::default()
    };
    // Some routers end it with a zero, or begin it with an empty line.
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    Document::parse_with_options(text, options).map_err(|error| {
        tracing::debug!(%error, "xml from the router");
        Error::BadAnswer("xml")
    })
}

fn text<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    let mut children = node.children();
    let child = children.find(|child| child.tag_name().name() == name)?;
    child.text().map(str::trim)
}

/// A service of a router that can map ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// One of [`SERVICE_TYPES`].
    ty: &'static str,
    control: Url,
}

/// The same URL at the router, whichever host it has.
fn at_router(mut url: Url, router: Ipv4Addr) -> Result<Url, Error> {
    let is_ok = url.scheme() == "http" && url.set_ip_host(router.into()).is_ok();
    is_ok.then_some(url).ok_or(Error::BadAnswer("the url"))
}

/// Reads a description, and returns the services that can map ports, the best one first.
fn parse_description(xml: &str, location: &Url, router: Ipv4Addr) -> Result<Vec<Service>, Error> {
    let document = parse_xml(xml)?;
    let base = text(document.root_element(), "URLBase").and_then(|base| Url::parse(base).ok());
    let base = base.as_ref().unwrap_or(location);

    let mut services = vec![];
    let nodes = document.descendants();
    for node in nodes.filter(|node| node.tag_name().name() == "service") {
        let ty = text(node, "serviceType").unwrap_or_default();
        let control = text(node, "controlURL").unwrap_or_default();
        if let Some(&ty) = SERVICE_TYPES.iter().find(|&&known| known == ty)
            && let Ok(control) = base.join(control)
            && let Ok(control) = at_router(control, router)
        {
            services.push(Service { ty, control });
        }
    }
    services.sort_by_key(|service| SERVICE_TYPES.iter().position(|&ty| ty == service.ty));
    services.truncate(MAX_SERVICES);
    Ok(services)
}

/// Gets the description of a router, and returns the services that can map ports, the best one first.
pub async fn services(
    location: &str,
    router: Ipv4Addr,
    own_ip: Ipv4Addr,
) -> Result<Vec<Service>, Error> {
    let location = Url::parse(location).map_err(|_| Error::BadAnswer("the url"))?;
    let location = at_router(location, router)?;
    let answer = http::get(&location, own_ip).await?;
    if answer.status != 200 {
        return Err(Error::Refused(answer.status.into()));
    }
    parse_description(&answer.body, &location, router)
}

fn envelope(ty: &str, action: &str, arguments: &[(&str, Cow<'_, str>)]) -> String {
    let mut body = format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{ty}\">"
    );
    for (name, value) in arguments {
        // None of our values has a character that would have to be escaped.
        write!(body, "<{name}>{value}</{name}>").expect("writing to a string");
    }
    body + &format!("</u:{action}></s:Body></s:Envelope>")
}

/// Reads the answer to a call, and returns the named value, empty if there is none. Some routers report an
/// error with the status 200.
fn parse_answer(answer: &http::Answer, name: &str) -> Result<String, Error> {
    let status = u32::from(answer.status);
    let document = match parse_xml(&answer.body) {
        Err(_) if answer.status != 200 => return Err(Error::Refused(status)),
        document => document?,
    };
    let find = |name: &str| {
        let mut nodes = document.descendants();
        nodes.find(|node| node.tag_name().name().eq_ignore_ascii_case(name))
    };
    if let Some(error) = find("UPnPError") {
        let code = text(error, "errorCode").and_then(|code| code.parse().ok());
        return Err(Error::Refused(code.unwrap_or(status)));
    }
    if answer.status != 200 || find("Fault").is_some() {
        return Err(Error::Refused(status));
    }
    let value = find(name).and_then(|node| node.text());
    Ok(value.unwrap_or_default().trim().to_owned())
}

impl Service {
    async fn call(
        &self,
        own_ip: Ipv4Addr,
        action: &str,
        arguments: &[(&str, Cow<'_, str>)],
        value: &str,
    ) -> Result<String, Error> {
        let body = envelope(self.ty, action, arguments);
        let action = format!("{}#{action}", self.ty);
        let answer = http::post(&self.control, own_ip, &action, &body).await?;
        parse_answer(&answer, value)
    }

    async fn address(&self, own_ip: Ipv4Addr) -> Result<Ipv4Addr, Error> {
        const NAME: &str = "NewExternalIPAddress";
        let address = self.call(own_ip, "GetExternalIPAddress", &[], NAME).await?;
        if address.is_empty() {
            // It has none.
            return Ok(Ipv4Addr::UNSPECIFIED);
        }
        address.parse().map_err(|_| Error::BadAnswer("the address"))
    }

    async fn is_connected(&self, own_ip: Ipv4Addr) -> bool {
        const NAME: &str = "NewConnectionStatus";
        let status = self.call(own_ip, "GetStatusInfo", &[], NAME).await;
        status.is_ok_and(|status| status == "Connected" || status == "Up")
    }

    /// Asks for a mapping, and returns its outside port.
    async fn add(&self, own: (Ipv4Addr, NonZeroU16), external: u16) -> Result<u16, Error> {
        let (own_ip, port) = own;
        let arguments = [
            ("NewRemoteHost", "".into()),
            ("NewExternalPort", external.to_string().into()),
            ("NewProtocol", PROTOCOL.into()),
            ("NewInternalPort", port.to_string().into()),
            ("NewInternalClient", own_ip.to_string().into()),
            ("NewEnabled", "1".into()),
            ("NewPortMappingDescription", DESCRIPTION.into()),
            ("NewLeaseDuration", LIFETIME.as_secs().to_string().into()),
        ];
        let is_any = self.ty == ANY_PORT_SERVICE;
        let action = if is_any {
            "AddAnyPortMapping"
        } else {
            "AddPortMapping"
        };
        let reserved = self
            .call(own_ip, action, &arguments, "NewReservedPort")
            .await
            .map_err(|error| match error {
                // "Invalid args" (tailscale/tailscale#15223) and "only permanent leases supported". Go asks for one
                // without an end then. But if we crash, nobody would remove it.
                Error::Refused(402 | 725) => Error::OnlyForever,
                error => error,
            })?;
        if !is_any {
            return Ok(external);
        }
        match reserved.parse() {
            Ok(port) if port != 0 => Ok(port),
            _ => Err(Error::BadAnswer("the port")),
        }
    }

    /// Asks for a mapping, if possible with this outside port, otherwise with any other one.
    pub async fn map(&self, own: (Ipv4Addr, NonZeroU16), external: u16) -> Result<u16, Error> {
        // Some routers refuse lower ports. And 0 would mean all ports.
        const PORTS: std::ops::RangeInclusive<u16> = 1024..=u16::MAX;

        if PORTS.contains(&external) {
            match self.add(own, external).await {
                // Probably somebody else has it. The codes for this differ.
                Err(Error::Refused(code)) => tracing::debug!(external, code, "port refused"),
                result => return result,
            }
        }
        self.add(own, rand::random_range(PORTS)).await
    }

    /// Ends a mapping.
    pub async fn unmap(&self, own_ip: Ipv4Addr, external: u16) -> Result<(), Error> {
        let arguments = [
            ("NewRemoteHost", "".into()),
            ("NewExternalPort", external.to_string().into()),
            ("NewProtocol", PROTOCOL.into()),
        ];
        let done = self.call(own_ip, "DeletePortMapping", &arguments, "");
        done.await.map(drop)
    }
}

/// Finds the service whose outside address can be reached, if possible one that is connected.
pub async fn best_service(
    services: Vec<Service>,
    own_ip: Ipv4Addr,
) -> Result<(Service, Ipv4Addr), Error> {
    let is_single = services.len() == 1;
    let mut best = Err(Error::NotFound);
    for service in services {
        match service.address(own_ip).await {
            Ok(address) if is_public(address) => {
                if is_single || service.is_connected(own_ip).await {
                    return Ok((service, address));
                }
                if best.is_err() {
                    best = Ok((service, address));
                }
            }
            Ok(address) if best.is_err() => best = Err(Error::NotPublic(address)),
            Err(error) if matches!(best, Err(Error::NotFound)) => best = Err(error),
            _ => {}
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_router;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn location() -> Url {
        "http://192.168.1.1:5000/a/rootDesc.xml".parse().unwrap()
    }

    /// The numbers of the service types and the control URLs in a description.
    fn parsed(xml: &str) -> Vec<(usize, String)> {
        let services = parse_description(xml, &location(), ROUTER).unwrap();
        let service = |service: Service| {
            let ty = SERVICE_TYPES.iter().position(|&ty| ty == service.ty);
            (ty.unwrap(), service.control.into())
        };
        services.into_iter().map(service).collect()
    }

    /// Go's `TestGetUPnPClient`.
    #[test]
    fn descriptions_of_real_routers() {
        let at = |path: &str| format!("http://192.168.1.1:5000{path}");
        for (xml, expected) in [
            (
                include_str!("../testdata/google_wifi_root_desc.xml"),
                vec![(0, at("/ctl/IPConn"))],
            ),
            (
                include_str!("../testdata/pf_sense_root_desc.xml"),
                vec![(1, at("/ctl/IPConn"))],
            ),
            (
                include_str!("../testdata/mikrotik_root_desc.xml"),
                vec![
                    (1, at("/upnp/control/yomkmsnooi/wanipconn-1")),
                    (1, at("/upnp/control/xstnsgeuyh/wanipconn-7")),
                ],
            ),
            (
                include_str!("../testdata/huawei_root_desc.xml"),
                vec![(3, at("/ctrlt/WANPPPConnection_1"))],
            ),
            (
                include_str!("../testdata/no_supported_services_root_desc.xml"),
                vec![],
            ),
        ] {
            assert_eq!(parsed(xml), expected);
        }
    }

    fn description(base: &str, services: &[(&str, &str)]) -> String {
        let mut xml = format!("<root xmlns='x'>{base}<device><serviceList>");
        for (ty, control) in services {
            xml += &format!(
                "<service><serviceType> {ty}\n</serviceType><controlURL>{control}</controlURL></service>"
            );
        }
        xml + "</serviceList></device></root>"
    }

    #[test]
    fn only_the_router_is_asked() {
        let ty = SERVICE_TYPES[1];
        let base = "<URLBase>http://203.0.113.1:80/b/</URLBase>";
        for (base, control, expected) in [
            ("", "ctl", "http://192.168.1.1:5000/a/ctl"),
            ("", "http://203.0.113.1:81/ctl", "http://192.168.1.1:81/ctl"),
            ("", "//example.com/ctl", "http://192.168.1.1/ctl"),
            (base, "ctl", "http://192.168.1.1/b/ctl"),
        ] {
            let xml = description(base, &[(ty, control)]);
            assert_eq!(parsed(&xml), [(1, expected.to_owned())], "{control}");
        }
        for control in ["https://192.168.1.1/ctl", "file:///ctl", "http://[::1"] {
            let xml = description("", &[(ty, control)]);
            assert_eq!(parsed(&xml), [], "{control}");
        }
    }

    #[test]
    fn newer_services_come_first() {
        let services = [1, 0, 2, 1].map(|ty| SERVICE_TYPES[ty]);
        let xml = description("", &services.map(|ty| (ty, "/")));
        let types: Vec<_> = parsed(&xml).into_iter().map(|(ty, _)| ty).collect();
        assert_eq!(types, [0, 1, 1, 2]);

        let xml = description("", &[(SERVICE_TYPES[0], "/"); MAX_SERVICES * 2]);
        assert_eq!(parsed(&xml).len(), MAX_SERVICES);
    }

    #[test]
    fn dangerous_xml_is_refused() {
        let laughs = "<!DOCTYPE a [<!ENTITY b 'ha'><!ENTITY c '&b;&b;'>]><a>&c;</a>";
        let many = format!("<a>{}</a>", "<b/>".repeat(MAX_NODES as usize));
        let deep = "<a>".repeat(80_000);
        let deep_and_closed = deep.clone() + &"</a>".repeat(80_000);
        for xml in [laughs, &many, &deep, &deep_and_closed, "", "<a>", "a"] {
            let result = parse_xml(xml).map(drop);
            assert!(matches!(result, Err(Error::BadAnswer(_))), "{result:?}");
        }
        parse_xml("\n<?xml version=\"1.0\"?><a/>\n\0").unwrap();
    }

    #[test]
    fn answers_to_calls() {
        let answer = |status, body: &str| {
            let body = body.to_owned();
            parse_answer(&http::Answer { status, body }, "NewExternalIPAddress")
        };
        let code = |result| match result {
            Err(Error::Refused(code)) => code,
            other => panic!("{other:?}"),
        };
        for xml in [
            include_str!("../testdata/get_external_ip_address_response.xml"),
            include_str!("../testdata/legacy_get_external_ip_address_response.xml"),
        ] {
            assert_eq!(answer(200, xml).unwrap(), "123.123.123.123");
            assert_eq!(code(answer(500, xml)), 500);
        }
        let empty = include_str!("../testdata/add_port_mapping_response.xml");
        assert_eq!(answer(200, empty).unwrap(), "");

        for status in [200, 500] {
            let forever = include_str!("../testdata/add_port_mapping_permanent_lease.xml");
            assert_eq!(code(answer(status, forever)), 725);
            let invalid =
                include_str!("../testdata/add_port_mapping_permanent_lease_invalid_args.xml");
            assert_eq!(code(answer(status, invalid)), 402);
            let fault = "<Envelope><Body><Fault/></Body></Envelope>";
            assert_eq!(code(answer(status, fault)), u32::from(status));
        }
        assert_eq!(code(answer(404, "Not found")), 404);
        assert!(matches!(answer(200, "Hello"), Err(Error::BadAnswer(_))));
    }

    /// Go's `TestSelectBestService`. What each of the two services of a router says about its connection and
    /// its address, and the one that we choose.
    #[tokio::test]
    async fn the_best_service_is_chosen() {
        const PUBLIC: &str = "123.123.123.123";
        const PRIVATE: &str = "10.9.8.7";
        let cases = [
            (("Connected", PUBLIC), ("Connected", PUBLIC), Ok(0)),
            (("Disconnected", PUBLIC), ("Up", PUBLIC), Ok(1)),
            (("Connected", PRIVATE), ("Connected", PUBLIC), Ok(1)),
            (
                ("Connected", "not an address"),
                ("Connected", PUBLIC),
                Ok(1),
            ),
            (("Disconnected", PUBLIC), ("Disconnected", PUBLIC), Ok(0)),
            (("", PUBLIC), ("", PUBLIC), Ok(0)),
            (("Connected", PRIVATE), ("Connected", "0.0.0.0"), Err(true)),
            (("Connected", ""), ("Connected", PRIVATE), Err(true)),
            (("Connected", ""), ("Connected", ""), Err(false)),
            // The router has none.
            (("Connected", ""), ("Connected", " "), Err(true)),
        ];
        for (first, second, expected) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let location = format!("http://{}/", listener.local_addr().unwrap());
            let server = tokio::spawn(test_router::serve(listener, move |request| {
                if request.starts_with("GET") {
                    let description = include_str!("../testdata/mikrotik_root_desc.xml");
                    return (200, description.to_owned());
                }
                let (status, address) = if request.contains("/wanipconn-1 ") {
                    first
                } else {
                    second
                };
                let (name, value) = if request.contains("#GetStatusInfo") {
                    ("NewConnectionStatus", status)
                } else {
                    ("NewExternalIPAddress", address)
                };
                if value.is_empty() {
                    return (500, "internal error".to_owned());
                }
                (200, format!("<a><{name}>{value}</{name}></a>"))
            }));
            let localhost = Ipv4Addr::LOCALHOST;
            let all = services(&location, localhost, localhost).await.unwrap();
            assert_eq!(all.len(), 2);
            let best = match best_service(all.clone(), localhost).await {
                Ok((service, address)) => {
                    assert_eq!(address.to_string(), PUBLIC);
                    Ok(all.iter().position(|other| *other == service).unwrap())
                }
                Err(error) => Err(matches!(error, Error::NotPublic(_))),
            };
            assert_eq!(best, expected, "{first:?} {second:?}");
            server.abort();
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..Default::default() })]

        #[test]
        fn broken_documents_can_be_parsed(
            xml in prop_oneof![
                Just(include_str!("../testdata/huawei_root_desc.xml")),
                Just(include_str!("../testdata/add_port_mapping_permanent_lease.xml")),
            ],
            at: prop::sample::Index,
            len in 0usize..40,
            new in "[<>/&;a-z\"=!\\[\\]\\PC]{0,20}",
        ) {
            let mut bytes = xml.as_bytes().to_vec();
            let at = at.index(bytes.len());
            bytes.splice(at..bytes.len().min(at + len), new.into_bytes());
            let body = String::from_utf8_lossy(&bytes).into_owned();
            drop(parse_description(&body, &location(), ROUTER));
            drop(parse_answer(&http::Answer { status: 200, body }, "x"));
        }
    }
}
