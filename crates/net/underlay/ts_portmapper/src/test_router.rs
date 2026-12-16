//! A router for tests, with all protocols. After Go's `TestIGD`.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    sync::{Arc, Mutex},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

use crate::{PortMapper, Protocol, nat_pmp, pcp, ssdp};

#[derive(Default)]
struct State {
    protocols: Vec<Protocol>,
    address: Option<Ipv4Addr>,
    /// Our ports for the ports of the router.
    mapped: BTreeMap<u16, u16>,
    mapped_ever: usize,
    taken: BTreeSet<u16>,
    /// How many packets are still lost.
    lost: usize,
    wrong_first: bool,
    #[cfg(target_os = "linux")]
    other_address: bool,
    refuse: bool,
    refuse_once: bool,
    refuse_upnp: bool,
    upnp_answer: Option<String>,
}

impl State {
    /// Maps a port, or another one if somebody else has it.
    fn map(&mut self, internal: u16, external: u16) -> u16 {
        let mut external = external;
        // NAT-PMP and PCP have one mapping for each port of ours.
        self.mapped.retain(|_, &mut port| port != internal);
        while self.taken.contains(&external) {
            external += 1;
        }
        self.mapped.insert(external, internal);
        self.mapped_ever += 1;
        external
    }

    fn unmap(&mut self, internal: u16) {
        self.mapped.retain(|_, &mut port| port != internal);
    }

    fn refuses(&mut self) -> bool {
        self.refuse || std::mem::take(&mut self.refuse_once)
    }

    fn is_lost(&mut self) -> bool {
        let is_lost = self.lost > 0;
        self.lost = self.lost.saturating_sub(1);
        is_lost
    }
}

/// The router, on loopback addresses. It stops when it is dropped.
pub struct TestRouter {
    pxp_port: u16,
    ssdp_port: u16,
    state: Arc<Mutex<State>>,
    _tasks: JoinSet<()>,
}

impl TestRouter {
    /// Starts a router that speaks these protocols and has this outside address.
    pub async fn start(protocols: &[Protocol], address: Ipv4Addr) -> Self {
        let pxp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ssdp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let state = Arc::new(Mutex::new(State {
            protocols: protocols.to_vec(),
            address: Some(address),
            ..Default::default()
        }));
        let pxp_port = pxp.local_addr().unwrap().port();
        let ssdp_port = ssdp.local_addr().unwrap().port();
        let http_addr = http.local_addr().unwrap();

        let mut tasks = JoinSet::new();
        tasks.spawn(serve_pxp(pxp, state.clone()));
        tasks.spawn(serve_ssdp(ssdp, http_addr, state.clone()));
        tasks.spawn(serve_http(http, state.clone()));
        Self {
            pxp_port,
            ssdp_port,
            state,
            _tasks: tasks,
        }
    }

    /// A client of this router for a port.
    pub fn mapper(&self, port: NonZeroU16) -> PortMapper {
        PortMapper {
            pxp_port: self.pxp_port,
            ssdp_port: self.ssdp_port,
            ..PortMapper::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, port)
        }
    }

    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }

    /// Changes the protocols that it speaks.
    pub fn set_protocols(&self, protocols: &[Protocol]) {
        self.change(|state| state.protocols = protocols.to_vec());
    }

    /// Changes the outside address.
    pub fn set_address(&self, address: Ipv4Addr) {
        self.change(|state| state.address = Some(address));
    }

    /// The mapped ports of the router, and ours.
    pub fn mapped(&self) -> Vec<(u16, u16)> {
        let state = self.state.lock().unwrap();
        state.mapped.iter().map(|(&ext, &int)| (ext, int)).collect()
    }

    /// How many requests for a mapping there have been.
    pub fn mapped_ever(&self) -> usize {
        self.state.lock().unwrap().mapped_ever
    }

    /// As after a restart.
    pub fn forget(&self) {
        self.change(|state| state.mapped.clear());
    }

    /// Gives an outside port to somebody else.
    pub fn take_port(&self, port: u16) {
        self.change(|state| {
            state.taken.insert(port);
        });
    }

    /// Makes the port free again.
    pub fn free_port(&self, port: u16) {
        self.change(|state| {
            state.taken.remove(&port);
        });
    }

    /// Loses the first packets of the next exchange. The search takes five.
    pub fn lose_packets(&self) {
        self.change(|state| state.lost = 1);
    }

    /// Sends answers that are not for us before each answer.
    pub fn answer_wrongly_first(&self) {
        self.change(|state| state.wrong_first = true);
    }

    /// Sends all answers from another address, but the right port.
    #[cfg(target_os = "linux")]
    pub fn answer_from_other_address(&self) {
        self.change(|state| state.other_address = true);
    }

    /// Refuses all mappings.
    pub fn refuse(&self) {
        self.change(|state| state.refuse = true);
    }

    /// Refuses the next mapping.
    pub fn refuse_once(&self) {
        self.change(|state| state.refuse_once = true);
    }

    /// Refuses all mappings by UPnP, but ends them.
    pub fn refuse_upnp(&self) {
        self.change(|state| state.refuse_upnp = true);
    }

    /// Answers this to requests for a mapping by UPnP.
    pub fn answer_upnp(&self, answer: &str) {
        self.change(|state| state.upnp_answer = Some(answer.to_owned()));
    }
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes(bytes.try_into().unwrap())
}

/// Sends an answer, if that is wanted from another address.
async fn send(sock: &UdpSocket, state: &Mutex<State>, answer: &[u8], to: SocketAddr) {
    #[cfg(target_os = "linux")]
    if state.lock().unwrap().other_address {
        let port = sock.local_addr().unwrap().port();
        let other = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), port))
            .await
            .unwrap();
        other.send_to(answer, to).await.unwrap();
        return;
    }
    let _ = state;
    sock.send_to(answer, to).await.unwrap();
}

async fn serve_pxp(sock: UdpSocket, state: Arc<Mutex<State>>) {
    let other_port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut buf = [0; 1500];
    loop {
        let (len, from) = sock.recv_from(&mut buf).await.unwrap();
        let answers = {
            let mut state = state.lock().unwrap();
            match buf[0] {
                nat_pmp::VERSION if state.protocols.contains(&Protocol::NatPmp) => {
                    answer_nat_pmp(&buf[..len], &mut state)
                }
                pcp::VERSION if state.protocols.contains(&Protocol::Pcp) => {
                    answer_pcp(&buf[..len], &mut state)
                }
                _ => vec![],
            }
        };
        let wrong_first = state.lock().unwrap().wrong_first;
        if wrong_first && let Some(mut answer) = answers.last().cloned() {
            // Another outside port.
            let at = if answer[0] == pcp::VERSION { 42 } else { 10 };
            if let Some(port) = answer.get_mut(at) {
                *port ^= 1;
                other_port.send_to(&answer, from).await.unwrap();
            }
        }
        for answer in answers {
            send(&sock, &state, &answer, from).await;
        }
    }
}

fn answer_nat_pmp(request: &[u8], state: &mut State) -> Vec<Vec<u8>> {
    if state.is_lost() {
        return vec![];
    }
    let epoch = [0, 0, 0, 9];
    if *request == nat_pmp::ADDRESS_REQUEST {
        let address = state.address.unwrap().octets();
        return vec![[&[0, 128, 0, 0][..], &epoch, &address].concat()];
    }
    assert_eq!((request.len(), request[1]), (12, 1));
    let internal = be16(&request[4..6]);
    let lifetime = &request[8..12];
    if state.refuses() {
        return vec![vec![0, 129, 0, 2]];
    }
    let external = if lifetime == [0; 4] {
        state.unmap(internal);
        0
    } else {
        state.map(internal, be16(&request[6..8]))
    };
    let answer = |internal: u16, external: u16| {
        let ports = [internal.to_be_bytes(), external.to_be_bytes()].concat();
        [&[0, 129, 0, 0][..], &epoch, &ports, lifetime].concat()
    };
    let mut answers = vec![answer(internal, external)];
    if state.wrong_first {
        answers.insert(0, answer(internal + 1, 1));
    }
    answers
}

fn answer_pcp(request: &[u8], state: &mut State) -> Vec<Vec<u8>> {
    if state.is_lost() {
        return vec![];
    }
    let mut answer = request.to_vec();
    answer[1] |= 128;
    if request.len() == 24 {
        return vec![answer];
    }
    assert_eq!((request.len(), request[1]), (60, 1));
    let internal = be16(&request[40..42]);
    if state.refuses() {
        answer[3] = 2;
        return vec![answer];
    }
    let external = if request[4..8] == [0; 4] {
        state.unmap(internal);
        0
    } else {
        state.map(internal, be16(&request[42..44]))
    };
    answer[42..44].copy_from_slice(&external.to_be_bytes());
    let address = state.address.unwrap().to_ipv6_mapped();
    answer[44..60].copy_from_slice(&address.octets());
    let mut answers = vec![answer.clone()];
    if state.wrong_first {
        answer[42..44].copy_from_slice(&[0, 1]);
        let mut other_port = answer.clone();
        other_port[41] ^= 1;
        answer[24] ^= 1;
        let mut refused = answer.clone();
        refused[3] = 2;
        answers.splice(0..0, [other_port, answer, refused]);
    }
    answers
}

async fn serve_ssdp(sock: UdpSocket, http: SocketAddr, state: Arc<Mutex<State>>) {
    let answer = include_str!("../testdata/pfsense_ssdp.txt");
    // Many routers tell another one of their addresses.
    let answer = answer.replace("192.168.1.1:2189", &format!("192.168.1.1:{}", http.port()));
    let mut buf = [0; 1500];
    loop {
        let (len, from) = sock.recv_from(&mut buf).await.unwrap();
        let answers = {
            let mut state = state.lock().unwrap();
            state.protocols.contains(&Protocol::Upnp) && !state.is_lost()
        };
        if buf[..len] == *ssdp::SEARCH_ALL && answers {
            send(&sock, &state, answer.as_bytes(), from).await;
        }
    }
}

async fn serve_http(listener: TcpListener, state: Arc<Mutex<State>>) {
    serve(listener, |request| {
        answer_http(request, &mut state.lock().unwrap())
    })
    .await;
}

/// Answers HTTP requests with a status and a body.
pub(crate) async fn serve(listener: TcpListener, answer: impl Fn(&str) -> (u16, String)) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        let (status, body) = answer(&request);
        let len = body.len();
        let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {len}\r\n\r\n{body}");
        stream.write_all(answer.as_bytes()).await.unwrap();
    }
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut request = String::new();
    let is_complete = |request: &str| {
        request.ends_with("</s:Envelope>")
            || request.starts_with("GET") && request.ends_with("\r\n\r\n")
    };
    while !is_complete(&request) {
        let mut buf = [0; 1500];
        let len = stream.read(&mut buf).await.unwrap();
        assert_ne!(len, 0, "{request}");
        request += std::str::from_utf8(&buf[..len]).unwrap();
    }
    request
}

fn answer_http(request: &str, state: &mut State) -> (u16, String) {
    if request.starts_with("GET /rootDesc.xml ") {
        let description = include_str!("../testdata/pf_sense_root_desc.xml");
        return (200, description.to_owned());
    }
    assert!(request.starts_with("POST /ctl/IPConn "), "{request}");
    let value = |name: &str| {
        let (_, rest) = request.split_once(&format!("<{name}>")).unwrap();
        rest.split_once('<').unwrap().0
    };
    let number = |name: &str| value(name).parse::<u16>().unwrap();
    let (_, action) = request.split_once("WANIPConnection:1#").unwrap();
    let (action, _) = action.split_once('"').unwrap();
    let empty = include_str!("../testdata/add_port_mapping_response.xml");
    match action {
        "GetExternalIPAddress" => {
            let address = state.address.unwrap().to_string();
            let answer = include_str!("../testdata/get_external_ip_address_response.xml");
            (200, answer.replace("123.123.123.123", &address))
        }
        "GetStatusInfo" => {
            let answer = include_str!("../testdata/get_status_info_response.xml");
            (200, answer.to_owned())
        }
        "AddPortMapping" => {
            if let Some(answer) = &state.upnp_answer {
                return (200, answer.clone());
            }
            assert_eq!(value("NewProtocol"), "UDP");
            assert_eq!(value("NewInternalClient"), "127.0.0.1");
            assert_eq!(value("NewLeaseDuration"), "7200");
            let external = number("NewExternalPort");
            if state.refuse_upnp || state.refuses() || state.taken.contains(&external) {
                let answer = include_str!("../testdata/add_port_mapping_permanent_lease.xml");
                return (500, answer.replace("725", "718"));
            }
            state.mapped.insert(external, number("NewInternalPort"));
            state.mapped_ever += 1;
            (200, empty.to_owned())
        }
        "DeletePortMapping" => {
            assert_eq!(value("NewProtocol"), "UDP");
            state.mapped.remove(&number("NewExternalPort"));
            (200, empty.to_owned())
        }
        _ => panic!("{action}"),
    }
}
