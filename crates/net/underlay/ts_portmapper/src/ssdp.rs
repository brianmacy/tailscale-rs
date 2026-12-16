//! The search for UPnP devices, which is the first step of UPnP. As in Go (`net/portmapper`).

/// Asks devices of all kinds.
pub const SEARCH_ALL: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
    HOST: 239.255.255.250:1900\r\n\
    ST: ssdp:all\r\n\
    MAN: \"ssdp:discover\"\r\n\
    MX: 2\r\n\r\n";

/// Asks routers. Some answer to [`SEARCH_ALL`] only with another of their devices (tailscale/tailscale#3557).
pub const SEARCH_ROUTER: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
    HOST: 239.255.255.250:1900\r\n\
    ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
    MAN: \"ssdp:discover\"\r\n\
    MX: 2\r\n\r\n";

/// What a router answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// Where its description is.
    pub location: String,
    /// Its software.
    pub server: String,
    /// Its name and which kind of device it is.
    pub usn: String,
}

/// Reads an answer. Returns `None` if it is not one of a router.
pub fn parse(packet: &[u8]) -> Option<Answer> {
    let text = String::from_utf8_lossy(packet);
    if !text.contains(":InternetGatewayDevice:") {
        return None;
    }
    let mut lines = text.lines();
    let (version, status) = lines.next()?.split_once(' ')?;
    if !version.starts_with("HTTP/1.") || !status.trim_start().starts_with("200") {
        return None;
    }

    let mut answer = Answer::default();
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let field = match name.trim().to_ascii_lowercase().as_str() {
            "location" => &mut answer.location,
            "server" => &mut answer.server,
            "usn" => &mut answer.usn,
            _ => continue,
        };
        value.trim().clone_into(field);
    }
    (!answer.location.is_empty()).then_some(answer)
}

/// Sorts the answers, newer kinds of device first, and leaves one for each description. As in Go
/// (`processUPnPResponses`).
pub fn sort(answers: &mut Vec<Answer>) {
    answers.sort_by(|a, b| {
        let by_usn = b.usn.cmp(&a.usn);
        by_usn.then_with(|| (&a.location, &a.server).cmp(&(&b.location, &b.server)))
    });
    answers.dedup_by(|a, b| a.location == b.location && a.server == b.server);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const GOOGLE: &[u8] = include_bytes!("../testdata/google_wifi_ssdp.txt");

    /// Go's `TestParseUPnPDiscoResponse`.
    #[test]
    fn answers_of_real_routers() {
        let cases = [
            (
                GOOGLE,
                "http://192.168.86.1:5000/rootDesc.xml",
                "Linux/5.4.0-1034-gcp UPnP/1.1 MiniUPnPd/1.9",
                "uuid:a9708184-a6c0-413a-bbac-11bcf7e30ece::urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            ),
            (
                include_bytes!("../testdata/pfsense_ssdp.txt"),
                "http://192.168.1.1:2189/rootDesc.xml",
                "FreeBSD/12.2-STABLE UPnP/1.1 MiniUPnPd/2.2.1",
                "uuid:bee7052b-49e8-3597-b545-55a1e38ac11::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
            (
                include_bytes!("../testdata/sagemcom_ssdp.txt"),
                "http://192.168.0.1:49153/69692b70/gatedesc0b.xml",
                "",
                "uuid:75802409-bccb-40e7-8e6c-fa095ecce13e::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
            (
                include_bytes!("../testdata/huawei_ssdp.txt"),
                "http://192.168.1.1:49652/49652gatedesc.xml",
                "Linux/4.4.240, UPnP/1.0, Portable SDK for UPnP devices/1.12.1",
                "uuid:00e0fc37-2525-2828-2500-0C31DCD93368::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
        ];
        for (packet, location, server, usn) in cases {
            let expected = Answer {
                location: location.to_owned(),
                server: server.to_owned(),
                usn: usn.to_owned(),
            };
            assert_eq!(parse(packet), Some(expected));
        }
    }

    #[test]
    fn what_is_not_an_answer_of_a_router() {
        let text = std::str::from_utf8(GOOGLE).unwrap();
        for (from, to) in [
            ("InternetGatewayDevice", "MediaServer"),
            ("200 OK", "404 Not Found"),
            ("HTTP/1.1 200 OK", "NOTIFY * HTTP/1.1"),
            ("LOCATION", "X-LOCATION"),
        ] {
            let packet = text.replace(from, to);
            assert_eq!(parse(packet.as_bytes()), None, "{to}");
        }
    }

    /// Go's `TestProcessUPnPResponses`.
    #[test]
    fn there_is_one_answer_for_each_description() {
        let answer = |host: &str, version: u8| Answer {
            location: format!("http://{host}:2828/control.xml"),
            server: "Tailscale-Test/1.0 UPnP/1.1 MiniUPnPd/2.2.1".to_owned(),
            usn: format!(
                "uuid:bee7052b-49e8-3597-b545-55a1e38ac11::urn:schemas-upnp-org:device:InternetGatewayDevice:{version}"
            ),
        };
        let (one, two) = (answer("192.168.1.1", 1), answer("192.168.1.1", 2));
        let other = answer("192.168.100.1", 2);
        for (answers, expected) in [
            (vec![one.clone()], vec![one.clone()]),
            (vec![one.clone(), two.clone()], vec![two]),
            (vec![one.clone(), other.clone()], vec![other, one]),
        ] {
            let mut sorted = answers;
            sort(&mut sorted);
            assert_eq!(sorted, expected);
        }
    }

    proptest! {
        #[test]
        fn anything_can_be_parsed(packet: Vec<u8>) {
            parse(&packet);
        }

        #[test]
        fn broken_answers_can_be_parsed(at in 0..GOOGLE.len(), len in 0usize..40, new: Vec<u8>) {
            let mut packet = GOOGLE.to_vec();
            packet.splice(at..packet.len().min(at + len), new);
            parse(&packet);
        }
    }
}
