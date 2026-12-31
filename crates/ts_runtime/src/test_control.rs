//! A control server for tests, on a loopback address.
//!
//! It speaks the real protocol, but only as much of it as a node needs to register, to get a
//! netmap and to send updates.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{CONNECTION, UPGRADE},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, watch},
};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::{
    codec::Framed,
    io::{CopyToBytes, SinkWriter, StreamReader},
};
use ts_capabilityversion::CapabilityVersion;
use ts_control_noise::{BiCodec, Initiation};
use ts_keys::MachineKeyPair;
use ts_noise::ik::ReceivedHandshake;

type Body = BoxBody<Bytes, Infallible>;

/// What the server has been asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requests {
    /// How often the node asked to have its key expired now: signed out.
    pub logouts: usize,
    /// How often the node registered, rate-limited or not.
    pub registers: usize,
    /// How many of these waited on a sign-in URL.
    pub followups: usize,
    /// How often the node was asked to wait.
    pub asked_to_wait: usize,
    /// How often the node asked for a stream of netmaps, so how often it connected.
    pub streams: usize,
    /// How many updates about itself it sent.
    pub updates: usize,
    /// How many Tailnet Lock requests it sent: bootstraps and syncs.
    pub tailnet_lock: usize,
}

/// Tailnet Lock as control keeps it: the chain, with a real authority.
struct Tka {
    authority: ts_tka::Authority,
    storage: ts_tka::MemChonk,
    genesis: Vec<u8>,
}

struct State {
    keys: MachineKeyPair,
    requests: watch::Sender<Requests>,
    /// The `Hostinfo` of the last map request, a stream's or an update's.
    host_info: Mutex<Value>,
    registered_host_info: Mutex<Value>,
    /// The disco key in the node's last map request.
    disco_key: Mutex<Value>,
    /// How many updates to refuse.
    refuse: watch::Sender<usize>,
    /// Whether updates are answered, or wait until they are.
    answer: watch::Sender<bool>,
    /// The endpoints in the last update.
    endpoints: watch::Sender<Vec<SocketAddr>>,
    /// The stream of netmaps. As with the real server, a node has only one: a new one ends it.
    netmaps: Mutex<Option<mpsc::UnboundedSender<Bytes>>>,
    /// How many registrations, then requests for a stream, to answer by asking to wait, and how.
    limited: Mutex<Limited>,
    /// Whether registrations are sent to a sign-in URL that is gone when the node waits on it.
    sign_ins_fail: AtomicBool,
    /// Whether waiting on a sign-in URL lasts for ever.
    sign_ins_held: AtomicBool,
    /// If set, a sign-in is asked for on each registration, and finished after this time once the node waits on it.
    sign_ins_finished_after: Mutex<Option<Duration>>,
    /// How many registrations to take and never answer, and which.
    silent: Mutex<(usize, Silent)>,
    /// The DNS records the node asked for, as it sent them.
    dns_records: Mutex<Vec<Value>>,
    /// What the node answered to pings.
    pongs: watch::Sender<Vec<String>>,
    /// Tailnet Lock, while it is on.
    tka: Mutex<Option<Tka>>,
    /// The secret that turns Tailnet Lock off, which control hands out once it is off.
    tka_secret: Mutex<Vec<u8>>,
    /// The head of the node's chain, from its last map request.
    node_tka_head: Mutex<Value>,
    /// How Tailnet Lock's requests are answered.
    tka_answers: Mutex<TkaAnswers>,
    /// The Tailnet Lock signature control holds for the node's key, as it stores what a signing
    /// node or the node itself sent.
    node_key_signature: Mutex<Option<Vec<u8>>>,
}

/// How the test control server answers Tailnet Lock's requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TkaAnswers {
    /// As control does.
    #[default]
    Right,
    /// With an error, as when control is down or blocked.
    Fail,
    /// Never.
    Hang,
    /// With this many bytes of JSON.
    Huge(usize),
}

/// Which registrations the test control server takes without ever answering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Silent {
    /// Any.
    #[default]
    Any,
    /// Those that wait on a sign-in URL and send a Tailnet Lock signature that the node re-signed.
    ReSignedFollowups,
}

/// Asking the node to wait: `429` for registrations, `503` with `Retry-After` for streams.
#[derive(Default)]
struct Limited {
    registers: usize,
    streams: usize,
    retry_after: String,
}

impl Limited {
    /// Takes one from `count`, and answers how to ask the node to wait if it was not used up.
    fn take(count: &mut usize, status: StatusCode, retry_after: &str) -> Option<Response<Body>> {
        if *count == 0 {
            return None;
        }
        *count -= 1;
        let mut response = response(status, "slow down".into());
        response
            .headers_mut()
            .insert(hyper::header::RETRY_AFTER, retry_after.parse().unwrap());
        Some(response)
    }
}

/// The control server. It stops with the test's runtime.
#[derive(Clone)]
pub struct TestControl {
    /// Where the node reaches it: plain HTTP on the loopback.
    pub url: url::Url,
    state: Arc<State>,
}

impl TestControl {
    /// Starts the server on a free loopback port.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(State {
            keys: MachineKeyPair::random(),
            requests: Default::default(),
            host_info: Default::default(),
            registered_host_info: Default::default(),
            disco_key: Default::default(),
            refuse: Default::default(),
            answer: watch::Sender::new(true),
            endpoints: Default::default(),
            netmaps: Default::default(),
            limited: Default::default(),
            sign_ins_fail: Default::default(),
            sign_ins_held: Default::default(),
            sign_ins_finished_after: Default::default(),
            silent: Default::default(),
            dns_records: Default::default(),
            pongs: Default::default(),
            tka: Default::default(),
            tka_secret: Default::default(),
            node_tka_head: Default::default(),
            tka_answers: Default::default(),
            node_key_signature: Default::default(),
        });

        tokio::spawn({
            let state = state.clone();
            async move {
                loop {
                    let (conn, _) = listener.accept().await.unwrap();
                    let state = state.clone();
                    let service = service_fn(move |req| http1_request(state.clone(), req));
                    let conn = http1::Builder::new().serve_connection(TokioIo::new(conn), service);
                    tokio::spawn(conn.with_upgrades());
                }
            }
        });

        Self {
            url: url.parse().unwrap(),
            state,
        }
    }

    /// What the node has asked for so far.
    pub fn requests(&self) -> Requests {
        *self.state.requests.borrow()
    }

    /// What the node said about its network in the last update.
    pub fn net_info(&self) -> Value {
        self.host_info()["NetInfo"].clone()
    }

    /// The `Hostinfo` of the last map request, a stream's or an update's.
    pub fn host_info(&self) -> Value {
        self.state.host_info.lock().unwrap().clone()
    }

    /// What the node said of itself when it last registered.
    pub fn registered_host_info(&self) -> Value {
        self.state.registered_host_info.lock().unwrap().clone()
    }

    /// The disco key in the node's last map request, as control would put it in peers' netmaps.
    pub fn disco_key(&self) -> Value {
        self.state.disco_key.lock().unwrap().clone()
    }

    /// The DNS records the node asked for at `/machine/set-dns`, as it sent them.
    pub fn dns_records(&self) -> Vec<Value> {
        self.state.dns_records.lock().unwrap().clone()
    }

    /// Waits until the requests are as wanted.
    pub async fn wait_for(&self, wanted: impl FnMut(&Requests) -> bool) -> Requests {
        let mut requests = self.state.requests.subscribe();
        let requests = tokio::time::timeout(Duration::from_secs(30), requests.wait_for(wanted));
        *requests.await.expect("the node did not ask").unwrap()
    }

    /// Waits until the last update has an endpoint with this port, and returns its endpoints.
    pub async fn wait_for_endpoint(&self, port: u16) -> Vec<SocketAddr> {
        let mut endpoints = self.state.endpoints.subscribe();
        let endpoints =
            endpoints.wait_for(|all| all.iter().any(|endpoint| endpoint.port() == port));
        let endpoints = tokio::time::timeout(Duration::from_secs(30), endpoints);
        let endpoints = endpoints.await.expect("the node did not say it");
        endpoints.unwrap().clone()
    }

    /// Asks the node to wait `retry_after` (the header's value) at its next `registers`
    /// registrations (`429`) and then its next `streams` requests for a stream (`503`).
    pub fn ask_to_wait(&self, registers: usize, streams: usize, retry_after: &str) {
        *self.state.limited.lock().unwrap() = Limited {
            registers,
            streams,
            retry_after: retry_after.into(),
        };
    }

    /// From now on, asks for a sign-in on each registration, and answers `410` when the node waits on
    /// the sign-in URL.
    pub fn fail_sign_ins(&self) {
        self.state.sign_ins_fail.store(true, Ordering::Relaxed);
    }

    /// From now on, asks for a sign-in on each registration, which nobody ever finishes.
    pub fn hold_sign_ins(&self) {
        self.state.sign_ins_held.store(true, Ordering::Relaxed);
    }

    /// From now on, asks for a sign-in on each registration, which the user finishes `after` the node began to wait
    /// on it.
    pub fn finish_sign_ins_after(&self, after: Duration) {
        *self.state.sign_ins_finished_after.lock().unwrap() = Some(after);
    }

    /// Takes the next `count` registrations of this kind and never answers them, as a control server that got
    /// stuck.
    pub fn keep_silent(&self, count: usize, which: Silent) {
        *self.state.silent.lock().unwrap() = (count, which);
    }

    /// Answers the next update with an error.
    pub fn refuse_an_update(&self) {
        self.state.refuse.send_replace(1);
    }

    /// Sets whether updates are answered. Those that wait for an answer get it as well.
    pub fn answer_updates(&self, answer: bool) {
        self.state.answer.send_replace(answer);
    }

    /// Sends the node an HTTP request (control to node), and returns its answer.
    pub async fn ask_node(&self, request: &str) -> String {
        let mut pongs = self.state.pongs.subscribe();
        let before = pongs.borrow_and_update().len();
        self.send(&json!({"PingRequest": {
            "URL": self.url.join("/machine/pong").unwrap(),
            "URLIsNoise": true,
            "Types": "c2n",
            "IP": "",
            "Payload": STANDARD.encode(request),
        }}));
        let pongs = pongs.wait_for(|pongs| pongs.len() > before);
        let pongs = tokio::time::timeout(Duration::from_secs(30), pongs).await;
        let pongs = pongs.expect("the node did not answer").unwrap();
        pongs[before].clone()
    }

    /// Sends a netmap.
    pub fn send(&self, netmap: &Value) {
        let netmaps = self.state.netmaps.lock().unwrap();
        netmaps.as_ref().unwrap().send(message(netmap)).unwrap();
    }

    /// Turns Tailnet Lock on from `genesis`, a checkpoint, with `secret` to turn it off again.
    pub fn lock_tailnet(&self, genesis: &[u8], secret: &[u8]) {
        let mut storage = ts_tka::MemChonk::default();
        let aum = ts_tka::Aum::decode(genesis).unwrap();
        let authority = ts_tka::Authority::bootstrap(&mut storage, &aum).unwrap();
        *self.state.tka.lock().unwrap() = Some(Tka {
            authority,
            storage,
            genesis: genesis.to_vec(),
        });
        *self.state.tka_secret.lock().unwrap() = secret.to_vec();
    }

    /// Adds `updates` to control's chain.
    pub fn update_tailnet_lock(&self, updates: &[Vec<u8>]) {
        let updates: Vec<_> = updates
            .iter()
            .map(|u| ts_tka::Aum::decode(u).unwrap())
            .collect();
        let mut tka = self.state.tka.lock().unwrap();
        let Tka {
            authority, storage, ..
        } = tka.as_mut().unwrap();
        authority.inform(storage, &updates).unwrap();
    }

    /// Changes how Tailnet Lock's requests are answered.
    pub fn answer_tailnet_lock(&self, answers: TkaAnswers) {
        *self.state.tka_answers.lock().unwrap() = answers;
    }

    /// Turns Tailnet Lock off.
    pub fn unlock_tailnet(&self) {
        self.state.tka.lock().unwrap().take();
    }

    /// The head of control's chain, while Tailnet Lock is on.
    pub fn tailnet_lock_head(&self) -> Option<String> {
        let tka = self.state.tka.lock().unwrap();
        tka.as_ref().map(|tka| tka.authority.head().to_string())
    }

    /// Hold `signature` as the node's Tailnet Lock signature. When the node registers a new key
    /// in place of an old one without a signature for it, control answers with this one to
    /// re-sign, as Go's client expects of it (`RegisterResponse.NodeKeySignature`), and keeps the
    /// one the node sends back.
    pub fn hold_node_key_signature(&self, signature: &[u8]) {
        *self.state.node_key_signature.lock().unwrap() = Some(signature.to_vec());
    }

    /// The Tailnet Lock signature control holds for the node.
    pub fn node_key_signature(&self) -> Option<Vec<u8>> {
        self.state.node_key_signature.lock().unwrap().clone()
    }

    /// The head of the node's chain, as its last map request said.
    pub fn node_tailnet_lock_head(&self) -> Value {
        self.state.node_tka_head.lock().unwrap().clone()
    }

    /// Ends the stream of netmaps, so that the node has to connect again.
    pub fn end_stream(&self) {
        self.state.netmaps.lock().unwrap().take();
    }
}

/// A netmap as it is in the stream: with its length in front.
fn message(netmap: &Value) -> Bytes {
    let netmap = serde_json::to_vec(netmap).unwrap();
    let len = u32::try_from(netmap.len()).unwrap();
    [&len.to_le_bytes(), &netmap[..]].concat().into()
}

fn response(status: StatusCode, body: String) -> Response<Body> {
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    response
}

/// Answers the request for our key, and the one to change to the control protocol.
async fn http1_request(
    state: Arc<State>,
    mut req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    if req.uri().path() == "/key" {
        let key = state.keys.public;
        let keys = json!({"legacyPublicKey": key, "publicKey": key});
        return Ok(response(StatusCode::OK, keys.to_string()));
    }

    let init = STANDARD
        .decode(&req.headers()["X-Tailscale-Handshake"])
        .unwrap();
    let mut init = init[init.len() - Initiation::PAYLOAD_LEN..].to_vec();
    let prologue = format!("Tailscale Control Protocol v{}", CapabilityVersion::CURRENT);
    let keys = state.keys.to_x25519_dalek();
    let handshake = ReceivedHandshake::new(&mut init, prologue.as_bytes(), &keys).unwrap();

    let mut answer = [0; 3 + ReceivedHandshake::RESP_SIZE];
    answer[0] = ts_control_noise::MessageType::Response as u8;
    answer[2] = ReceivedHandshake::RESP_SIZE as u8;
    let session = handshake.finish(&mut answer[3..]);

    let upgraded = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let mut conn = TokioIo::new(upgraded.await.unwrap());
        conn.write_all(&answer).await.unwrap();
        let conn = encrypted(conn, session.into());
        let service = service_fn(move |req| http2_request(state.clone(), req));
        // This fails when the node closes the connection.
        drop(
            http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(conn), service)
                .await,
        );
    });

    let mut response = response(StatusCode::SWITCHING_PROTOCOLS, String::new());
    let headers = response.headers_mut();
    headers.insert(CONNECTION, "Upgrade".parse().unwrap());
    headers.insert(UPGRADE, req.headers()[UPGRADE].clone());
    Ok(response)
}

fn encrypted(
    conn: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    codec: BiCodec,
) -> impl AsyncRead + AsyncWrite + Send + Unpin + 'static {
    let (tx, rx) = Framed::new(conn, codec).split::<Bytes>();
    let tx = SinkWriter::new(CopyToBytes::new(tx.sink_map_err(std::io::Error::from)));
    tokio::io::join(StreamReader::new(rx), tx)
}

/// Answers a registration, the request for netmaps, or an update.
async fn http2_request(
    state: Arc<State>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let (parts, body) = req.into_parts();
    if let Some(who) = parts.uri.path().strip_prefix("/machine/ssh/action/") {
        // As if the user first had to sign in again.
        let mut answer = state.answer.subscribe();
        answer.wait_for(|&answer| answer).await.unwrap();
        let query = parts.uri.query().unwrap_or_default();
        let action = json!({"accept": true, "message": format!("{who}?{query}")});
        return Ok(response(StatusCode::OK, action.to_string()));
    }
    let Ok(body) = body.collect().await else {
        return Ok(response(StatusCode::BAD_REQUEST, String::new()));
    };
    if parts.uri.path() == "/machine/pong" {
        let pong = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        state.pongs.send_modify(|pongs| pongs.push(pong));
        return Ok(response(StatusCode::OK, String::new()));
    }
    if parts.uri.path() == "/machine/set-dns" {
        // As the real server, only for an ACME challenge.
        let request: Value = serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
        let name = request["Name"].as_str().unwrap_or_default();
        if !name.starts_with("_acme-challenge.") {
            return Ok(response(StatusCode::BAD_REQUEST, "not allowed".into()));
        }
        state.dns_records.lock().unwrap().push(request);
        return Ok(response(StatusCode::OK, "{}".into()));
    }
    if let Some(rpc) = parts.uri.path().strip_prefix("/machine/tka/") {
        state
            .requests
            .send_modify(|requests| requests.tailnet_lock += 1);
        // Go's client sends these as GET, with a body.
        if parts.method != hyper::Method::GET {
            return Ok(response(StatusCode::METHOD_NOT_ALLOWED, String::new()));
        }
        let answers = *state.tka_answers.lock().unwrap();
        match answers {
            TkaAnswers::Right => {}
            TkaAnswers::Fail => {
                return Ok(response(StatusCode::SERVICE_UNAVAILABLE, "down".into()));
            }
            TkaAnswers::Hang => std::future::pending().await,
            TkaAnswers::Huge(size) => {
                let padding = "A".repeat(size.saturating_sub(20));
                return Ok(response(
                    StatusCode::OK,
                    json!({ "GenesisAUM": padding }).to_string(),
                ));
            }
        }
        let request: Value = serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
        return Ok(match tka_request(&state, rpc, &request) {
            Ok(answer) => response(StatusCode::OK, answer.to_string()),
            Err(error) => response(StatusCode::BAD_REQUEST, error),
        });
    }
    if parts.uri.path() == "/machine/register" {
        state
            .requests
            .send_modify(|requests| requests.registers += 1);
        let wait = {
            let Limited {
                registers,
                retry_after,
                ..
            } = &mut *state.limited.lock().unwrap();
            Limited::take(registers, StatusCode::TOO_MANY_REQUESTS, retry_after)
        };
        if let Some(wait) = wait {
            state
                .requests
                .send_modify(|requests| requests.asked_to_wait += 1);
            return Ok(wait);
        }
        let request: Value = serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
        let silent = {
            let (count, which) = &mut *state.silent.lock().unwrap();
            let matches = match which {
                Silent::Any => true,
                Silent::ReSignedFollowups => {
                    request["NodeKeySignature"].is_string()
                        && request["Followup"]
                            .as_str()
                            .is_some_and(|url| !url.is_empty())
                }
            };
            let silent = matches && *count > 0;
            if silent {
                *count -= 1;
            }
            silent
        };
        if silent {
            std::future::pending::<()>().await;
        }
        *state.registered_host_info.lock().unwrap() = request["Hostinfo"].clone();
        if request["Expiry"] == "1970-01-01T00:02:03Z" {
            state.requests.send_modify(|requests| requests.logouts += 1);
        }
        if let Some(signature) = request["NodeKeySignature"].as_str() {
            *state.node_key_signature.lock().unwrap() = Some(STANDARD.decode(signature).unwrap());
        } else if !request["OldNodeKey"].is_null()
            && let Some(held) = state.node_key_signature.lock().unwrap().as_deref()
        {
            let resign = json!({
                "User": {"ID": 1},
                "Login": {"ID": 1, "Provider": "", "LoginName": ""},
                "NodeKeyExpired": false,
                "MachineAuthorized": false,
                "AuthURL": "",
                "NodeKeySignature": STANDARD.encode(held),
                "Error": "",
            });
            return Ok(response(StatusCode::OK, resign.to_string()));
        }
        let held = state.sign_ins_held.load(Ordering::Relaxed);
        let finished_after = *state.sign_ins_finished_after.lock().unwrap();
        let sign_in =
            held || finished_after.is_some() || state.sign_ins_fail.load(Ordering::Relaxed);
        let followup = request["Followup"]
            .as_str()
            .is_some_and(|url| !url.is_empty());
        if sign_in && followup {
            state
                .requests
                .send_modify(|requests| requests.followups += 1);
            if held {
                std::future::pending().await
            }
            if let Some(after) = finished_after {
                tokio::time::sleep(after).await;
            } else {
                return Ok(response(StatusCode::GONE, "no such sign-in".into()));
            }
        }
        let sign_in = sign_in && !followup;
        let registered = json!({
            "User": {"ID": 1},
            "Login": {"ID": 1, "Provider": "", "LoginName": ""},
            "NodeKeyExpired": false,
            "MachineAuthorized": !sign_in,
            "AuthURL": if sign_in { "http://127.0.0.1/a/made-up" } else { "" },
            "Error": "",
        });
        return Ok(response(StatusCode::OK, registered.to_string()));
    }

    let body: Value = serde_json::from_slice(&body.to_bytes()).unwrap();
    *state.host_info.lock().unwrap() = body["Hostinfo"].clone();
    *state.node_tka_head.lock().unwrap() = body["TKAHead"].clone();
    *state.disco_key.lock().unwrap() = body["DiscoKey"].clone();
    if body["Stream"] == true {
        let wait = {
            let Limited {
                streams,
                retry_after,
                ..
            } = &mut *state.limited.lock().unwrap();
            Limited::take(streams, StatusCode::SERVICE_UNAVAILABLE, retry_after)
        };
        if let Some(wait) = wait {
            state
                .requests
                .send_modify(|requests| requests.asked_to_wait += 1);
            return Ok(wait);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        *state.netmaps.lock().unwrap() = Some(tx);
        state.requests.send_modify(|requests| requests.streams += 1);
        let netmaps = UnboundedReceiverStream::new(rx).map(|netmap| Ok(Frame::data(netmap)));
        return Ok(Response::new(BodyExt::boxed(StreamBody::new(netmaps))));
    }

    let endpoints = body["Endpoints"].as_array().into_iter().flatten();
    let endpoints = endpoints.filter_map(|endpoint| endpoint.as_str()?.parse().ok());
    state.endpoints.send_replace(endpoints.collect());
    *state.host_info.lock().unwrap() = body["Hostinfo"].clone();
    state.requests.send_modify(|requests| requests.updates += 1);
    let refuse = state.refuse.send_if_modified(|refuse| {
        let some = *refuse > 0;
        *refuse = refuse.saturating_sub(1);
        some
    });
    if refuse {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        return Ok(response(status, String::new()));
    }
    let mut answer = state.answer.subscribe();
    answer.wait_for(|&answer| answer).await.unwrap();
    Ok(response(StatusCode::OK, String::new()))
}

/// Answers a Tailnet Lock request, as Go's control does (`tailcfg.TKA*`).
fn tka_request(state: &State, rpc: &str, request: &Value) -> Result<Value, String> {
    let mut tka = state.tka.lock().unwrap();
    let aums = |list: &Value| -> Result<Vec<ts_tka::Aum>, String> {
        let list = list.as_array().map(Vec::as_slice).unwrap_or_default();
        let decode = |aum: &Value| {
            let aum = STANDARD.decode(aum.as_str().unwrap_or_default());
            ts_tka::Aum::decode(&aum.map_err(|e| e.to_string())?).map_err(|e| e.to_string())
        };
        list.iter().map(decode).collect()
    };
    let hash = |hash: &Value| ts_tka::AumHash::parse(hash.as_str().unwrap_or_default());
    match (rpc, tka.as_mut()) {
        ("bootstrap", Some(tka)) => Ok(json!({"GenesisAUM": STANDARD.encode(&tka.genesis)})),
        ("bootstrap", None) => {
            let secret = state.tka_secret.lock().unwrap();
            Ok(json!({"DisablementSecret": STANDARD.encode(&*secret)}))
        }
        ("sync/offer", Some(tka)) => {
            let node = ts_tka::SyncOffer {
                head: hash(&request["Head"]).map_err(|e| e.to_string())?,
                ancestors: request["Ancestors"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(hash)
                    .collect::<Result<_, _>>()
                    .map_err(|e| e.to_string())?,
            };
            let ours = tka.authority.sync_offer(&tka.storage).unwrap();
            let missing = tka.authority.missing_aums(&tka.storage, &node);
            let missing = missing.map_err(|e| e.to_string())?;
            let ancestors: Vec<_> = ours.ancestors.iter().map(ToString::to_string).collect();
            let missing: Vec<_> = missing
                .iter()
                .map(|a| STANDARD.encode(a.encode()))
                .collect();
            Ok(
                json!({"Head": ours.head.to_string(), "Ancestors": ancestors, "MissingAUMs": missing}),
            )
        }
        ("sync/send", Some(tka)) => {
            let updates = aums(&request["MissingAUMs"])?;
            if !updates.is_empty() {
                let informed = tka.authority.inform(&mut tka.storage, &updates);
                informed.map_err(|e| e.to_string())?;
            }
            Ok(json!({"Head": tka.authority.head().to_string()}))
        }
        _ => Err(format!("no Tailnet Lock for {rpc}")),
    }
}
