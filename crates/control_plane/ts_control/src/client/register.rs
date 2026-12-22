use std::fmt;

use bytes::Bytes;
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{HostInfo, RegisterAuth, RegisterRequest, RegisterResponse};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

pub(super) const LOAD_BALANCER_HEADER_KEY: &str = "Ts-Lb";

/// Error registering this node with the control server.
#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
pub enum RegistrationError {
    /// The machine's keys weren't authorized to join the tailnet.
    ///
    /// The contained URL, if present, may be visited by the user in a browser to interactively
    /// authenticate the machine.
    #[error("machine was not authorized by control to join tailnet")]
    MachineNotAuthorized(Option<Url>),

    /// Control refused the registration, and said why.
    ///
    /// The message is written by the control server for the user to read.
    #[error("control rejected the registration: {0}")]
    Rejected(String),

    /// Control says the node key has expired, so the node needs a new one.
    #[error("control says the node key has expired")]
    NodeKeyExpired,

    /// A network error occurred. Retrying later may resolve the problem.
    #[error("Network error")]
    NetworkError,

    /// Control asked the client to wait this long before registering again (`429`, or `503` with
    /// `Retry-After`).
    #[error("control asks to wait {0:?} before registering again")]
    RateLimited(core::time::Duration),

    /// An internal error occurred.
    #[error("error during registration: {0}")]
    Internal(InternalErrorKind),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InternalErrorKind {
    Url,
    SerDe,
    Utf8,
    Http,
}

impl fmt::Display for InternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalErrorKind::Url => write!(f, "URL parsing error"),
            InternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            InternalErrorKind::Utf8 => write!(f, "invalid UTF8"),
            InternalErrorKind::Http => write!(f, "unsuccessful HTTP request or upgrade"),
        }
    }
}

impl From<url::ParseError> for RegistrationError {
    fn from(error: url::ParseError) -> Self {
        tracing::error!(%error, "bad URL");
        RegistrationError::Internal(InternalErrorKind::Url)
    }
}

impl From<serde_json::Error> for RegistrationError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "serialization/deserialization error in registration");
        RegistrationError::Internal(InternalErrorKind::SerDe)
    }
}

impl From<ts_http_util::Error> for RegistrationError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error sending registration request");

        if crate::http_error_is_recoverable(error) {
            RegistrationError::NetworkError
        } else {
            RegistrationError::Internal(InternalErrorKind::Http)
        }
    }
}

impl From<core::str::Utf8Error> for RegistrationError {
    fn from(error: core::str::Utf8Error) -> Self {
        tracing::error!(%error, "utf8 error in registration response");
        RegistrationError::Internal(InternalErrorKind::Utf8)
    }
}

impl From<RegistrationError> for crate::Error {
    fn from(e: RegistrationError) -> Self {
        match e {
            RegistrationError::MachineNotAuthorized(Some(u)) => {
                crate::Error::MachineNotAuthorized(u)
            }
            RegistrationError::MachineNotAuthorized(None) => crate::Error::Internal(
                crate::InternalErrorKind::MachineAuthorization,
                crate::Operation::Registration,
            ),
            RegistrationError::Rejected(msg) => crate::Error::RegistrationRejected(msg),
            RegistrationError::NodeKeyExpired => crate::Error::NodeKeyExpired,
            RegistrationError::Internal(k) => {
                crate::Error::Internal(k.into(), crate::Operation::Registration)
            }
            RegistrationError::NetworkError | RegistrationError::RateLimited(_) => {
                crate::Error::NetworkError(crate::Operation::Registration)
            }
        }
    }
}

impl From<InternalErrorKind> for crate::InternalErrorKind {
    fn from(e: InternalErrorKind) -> Self {
        match e {
            InternalErrorKind::Url => crate::InternalErrorKind::Url,
            InternalErrorKind::SerDe => crate::InternalErrorKind::SerDe,
            InternalErrorKind::Utf8 => crate::InternalErrorKind::Utf8,
            InternalErrorKind::Http => crate::InternalErrorKind::Http,
        }
    }
}

fn register_request<'a>(
    config: &'a crate::Config,
    client_name: &'a str,
    auth_key: Option<&'a str>,
    followup: Option<Url>,
    node_keystate: &ts_keys::NodeState,
) -> RegisterRequest<'a> {
    RegisterRequest {
        version: CapabilityVersion::CURRENT,
        node_key: node_keystate.node_keys.public,
        hostinfo: HostInfo {
            hostname: config.hostname.as_deref().map(Into::into),
            app: client_name.into(),
            ipn_version: crate::PKG_VERSION.into(),
            request_tags: config
                .request_tags()
                .map(|tags| tags.into_iter().map(Into::into).collect()),
            routable_ips: config.routable_ips(),
            ..Default::default()
        },
        nl_key: Some(node_keystate.network_lock_keys.public),
        auth: auth_key.map(RegisterAuth::from),
        followup,
        ephemeral: config.ephemeral,
        old_node_key: config.old_node_key,
        ..Default::default()
    }
}

/// Log what is being registered, like `RegisterReq: ...` in `controlclient/direct.go`: the request
/// itself holds the auth key, which must never be logged.
fn trace_request(url: &Url, req: &RegisterRequest) {
    tracing::trace!(
        url = %url.as_str(),
        node_key = %req.node_key,
        has_auth_key = req.auth.is_some(),
        followup = req.followup.is_some(),
        "sending registration request"
    );
}

/// Send a request to the control server to register this device.
///
/// If the `followup` argument is present, the request blocks in a long-poll until the user
/// authorizes the device using a browser. The url should have been produced by a previous call to
/// `register` via [`RegistrationError::MachineNotAuthorized`].
#[tracing::instrument(skip_all, fields(%control_url))]
pub async fn register(
    config: &crate::Config,
    control_url: &Url,
    auth_key: Option<&str>,
    followup: Option<Url>,
    node_keystate: &ts_keys::NodeState,
    http2_conn: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    let client_name = config.format_client_name();
    let register_req = register_request(
        config,
        &client_name,
        auth_key,
        followup.clone(),
        node_keystate,
    );
    let body = send(&register_req, control_url, http2_conn).await?;
    let register_resp: RegisterResponse = serde_json::from_str(&body)?;
    let (Some(old_signature), Some(old_node_key)) = (
        signature_to_rotate(config, &register_resp),
        config.old_node_key.as_ref(),
    ) else {
        return check_register_response(&register_resp);
    };

    // Control holds a Tailnet Lock signature for the old node key: send it again for the new one,
    // signed with this node's Tailnet Lock key, as Go's `doLoginOrRegen` does. Once only: the
    // answer to this one is taken as it is.
    let signature = resign(old_signature, old_node_key, node_keystate);
    let retry = RegisterRequest {
        node_key_signature: signature.as_deref(),
        ..register_request(config, &client_name, auth_key, followup, node_keystate)
    };
    let body = send(&retry, control_url, http2_conn).await?;
    let register_resp: RegisterResponse = serde_json::from_str(&body)?;
    check_register_response(&register_resp)
}

/// The Tailnet Lock signature that control asks this node to re-sign for its new node key, if it
/// does: Go's client looks for it before anything else in the answer. Only a node that is moving to
/// a new key ([`Config::old_node_key`](crate::Config::old_node_key)) has one to re-sign.
fn signature_to_rotate<'a>(config: &crate::Config, resp: &'a RegisterResponse) -> Option<&'a str> {
    let signature = resp
        .node_key_signature
        .as_deref()
        .filter(|s| !s.is_empty())?;
    if !resp.error.is_empty() {
        return None;
    }
    if config.old_node_key.is_none() {
        tracing::warn!(
            "control sent a node-key signature to re-sign, but no node key is being replaced"
        );
        return None;
    }
    Some(signature)
}

/// The rotation signature for this node's node key, made from `old_signature` (base64, as control
/// sends it) with this node's Tailnet Lock key (Go: `tka.ResignNKS`), in base64 for the request.
/// `None` if that fails, which it does unless `old_signature` is this node's own for
/// `old_node_key` (brianmacy/tailscale-rs#26): as Go does, the node registers without one then, and
/// a signing node has to sign the new key.
fn resign(
    old_signature: &str,
    old_node_key: &ts_keys::NodePublicKey,
    node_keystate: &ts_keys::NodeState,
) -> Option<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ts_keys::ExportableKey;

    let result = STANDARD
        .decode(old_signature)
        .map_err(|e| ts_tka::Error::Signature(format!("base64: {e}")))
        .and_then(|old| {
            ts_tka::resign_nks(
                |hash| node_keystate.network_lock_keys.sign(hash),
                &node_keystate.network_lock_keys.public.to_bytes(),
                old_node_key.export().as_bytes(),
                node_keystate.node_keys.public.export().as_bytes(),
                &old,
            )
        });
    match result {
        Ok(signature) => Some(STANDARD.encode(signature)),
        Err(error) => {
            tracing::warn!(%error, "re-signing the node-key signature failed");
            None
        }
    }
}

/// Sign this node out: ask control to expire its current node key now, as Go's `TryLogout` does,
/// by registering it with an expiry far in the past. Peers stop accepting the key, and the node
/// needs a new node key and a sign-in to join again.
#[tracing::instrument(skip_all, fields(%control_url))]
pub async fn logout(
    config: &crate::Config,
    control_url: &Url,
    node_keystate: &ts_keys::NodeState,
    http2_conn: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    let client_name = config.format_client_name();
    let logout_req = logout_request(config, &client_name, node_keystate);
    let body = send(&logout_req, control_url, http2_conn).await?;
    let resp: RegisterResponse = serde_json::from_str(&body)?;
    if resp.error.is_empty() {
        Ok(())
    } else {
        Err(RegistrationError::Rejected(resp.error.to_string()))
    }
}

/// The register request that signs out: the current node key, expiring at Go's `time.Unix(123, 0)`.
fn logout_request<'a>(
    config: &'a crate::Config,
    client_name: &'a str,
    node_keystate: &ts_keys::NodeState,
) -> RegisterRequest<'a> {
    RegisterRequest {
        expiry: Some(jiff::Timestamp::from_second(123).expect("in range")),
        ..register_request(config, client_name, None, None, node_keystate)
    }
}

/// Post a register request and return the body of control's answer, whatever it says.
async fn send(
    register_req: &RegisterRequest<'_>,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<String, RegistrationError> {
    let body = if cfg!(debug_assertions) {
        serde_json::to_string_pretty(register_req)?
    } else {
        serde_json::to_string(register_req)?
    };

    let register_url = control_url.join("machine/register")?;
    trace_request(&register_url, register_req);

    let response = http2_conn
        .post(
            &register_url,
            [(
                LOAD_BALANCER_HEADER_KEY.parse().unwrap(),
                register_req.node_key.to_string().parse().unwrap(),
            )],
            Bytes::from(body).into(),
        )
        .await?;

    let status = response.status();

    tracing::debug!(%status, "received registration response");

    if super::rate_limit::is_rate_limited(status, response.headers()) {
        let wait = super::rate_limit::wait_for(response.headers());
        tracing::warn!(%status, ?wait, "control asks to wait before registering again");
        return Err(RegistrationError::RateLimited(wait));
    }

    if !status.is_success() {
        // Attempt to collect the body to log the error, truncating to prevent spamming the logs.
        let mut body = response.collect_bytes().await.unwrap_or_default();
        body.truncate(512);
        let body = core::str::from_utf8(&body).unwrap_or("<invalid utf8>");
        tracing::error!(%body, %status, "registration failed");

        return Err(RegistrationError::Internal(InternalErrorKind::Http));
    }

    let body = response.collect_bytes().await?;
    let body = core::str::from_utf8(&body)?;

    tracing::trace!(registration_response_body = %body);

    Ok(body.to_owned())
}

/// Turn what control said into a result, checking the fields in the order that
/// `controlclient/direct.go` (`doLogin`) does.
fn check_register_response(resp: &RegisterResponse) -> Result<(), RegistrationError> {
    if !resp.error.is_empty() {
        return Err(RegistrationError::Rejected(resp.error.to_string()));
    }

    if resp.node_key_expired {
        return Err(RegistrationError::NodeKeyExpired);
    }

    if resp.machine_authorized {
        return Ok(());
    }

    if resp.auth_url.is_empty() {
        Err(RegistrationError::MachineNotAuthorized(None))
    } else {
        Err(RegistrationError::MachineNotAuthorized(Some(
            resp.auth_url.parse()?,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn auth_key_is_not_logged() {
        const AUTH_KEY: &str = "tskey-auth-kSECRETCNTRL-0123456789abcdef";

        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(captured.clone())
            .finish();

        let keys = ts_keys::NodeState::generate();
        let config = crate::Config::default();
        let url: Url = "https://control.example.com/machine/register"
            .parse()
            .unwrap();
        tracing::subscriber::with_default(subscriber, || {
            let request = register_request(&config, "", Some(AUTH_KEY), None, &keys);
            trace_request(&url, &request);
            // Whatever else formats the request must not show the key either.
            tracing::trace!(?request, "debug-formatted request");
        });

        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("sending registration request"), "{logged}");
        assert!(!logged.contains("SECRET"), "{logged}");
    }

    #[test]
    fn requests_tags() {
        let keys = ts_keys::NodeState::generate();
        let mut config = crate::Config::default();
        let hostinfo = |config: &crate::Config| {
            let request = register_request(config, "", None, None, &keys);
            serde_json::to_value(&request).unwrap()["Hostinfo"].clone()
        };

        assert_eq!(hostinfo(&config).get("RequestTags"), None);
        config.tags = ["tag:web", "tag:db", "tag:web"].map(String::from).into();
        assert_eq!(
            hostinfo(&config)["RequestTags"],
            serde_json::json!(["tag:db", "tag:web"])
        );
    }

    /// A node moving to a new key names its old one, and signing out expires the current key at
    /// Go's `time.Unix(123, 0)`; in Go's field names.
    #[test]
    fn old_node_key_and_signing_out() {
        let keys = ts_keys::NodeState::generate();
        let old = ts_keys::NodeState::generate().node_keys.public;
        let mut config = crate::Config::default();
        let json = |request: &RegisterRequest| serde_json::to_value(request).unwrap();

        let request = json(&register_request(&config, "", None, None, &keys));
        assert_eq!(request["OldNodeKey"], serde_json::Value::Null);
        assert_eq!(request["Expiry"], serde_json::Value::Null);

        config.old_node_key = Some(old);
        let request = json(&register_request(&config, "", None, None, &keys));
        assert_eq!(request["OldNodeKey"], serde_json::json!(old.to_string()));
        assert_eq!(
            request["NodeKey"],
            serde_json::json!(keys.node_keys.public.to_string())
        );

        config.old_node_key = None;
        let request = json(&logout_request(&config, "", &keys));
        assert_eq!(request["Expiry"], serde_json::json!("1970-01-01T00:02:03Z"));
        assert_eq!(
            request["NodeKey"],
            serde_json::json!(keys.node_keys.public.to_string())
        );
        assert_eq!(request["Auth"], serde_json::Value::Null);
        assert_eq!(request["Followup"], serde_json::Value::Null);
    }

    /// A Tailnet Lock signature for `node`, made the way `tailscale lock sign` makes it: direct, by
    /// `authority`, naming the node's own Tailnet Lock key as the key for rotations. And the state
    /// that trusts `authority`.
    fn signed_by(
        authority: &ts_keys::NetworkLockKeyPair,
        node: &ts_keys::NodeState,
    ) -> (Vec<u8>, ts_tka::State) {
        use ts_keys::ExportableKey;

        let mut sig = ts_tka::NodeKeySignature {
            kind: ts_tka::SigKind::DIRECT,
            key_id: authority.public.to_bytes().to_vec(),
            pubkey: ts_tka::node_key_bytes(node.node_keys.public.export().as_bytes()),
            wrapping_pubkey: node.network_lock_keys.public.to_bytes().to_vec(),
            ..Default::default()
        };
        sig.signature = authority.sign(&sig.sig_hash()).to_vec();
        let state = ts_tka::State {
            keys: Some(vec![ts_tka::Key {
                kind: ts_tka::KEY_25519,
                votes: 1,
                public: Some(authority.public.to_bytes().to_vec()),
                meta: None,
            }]),
            ..Default::default()
        };
        (sig.encode(), state)
    }

    fn response(json: serde_json::Value) -> RegisterResponse<'static> {
        serde_json::from_str(Box::leak(json.to_string().into_boxed_str())).unwrap()
    }

    /// Control's answer to a node moving to a new key, on a locked tailnet: the old signature, to be
    /// re-signed (Go: `RegisterResponse.NodeKeySignature`). Only a node that names an old key takes
    /// it up, and not from an answer that is an error.
    #[test]
    fn a_signature_to_re_sign_is_taken_up_when_moving_to_a_new_key() {
        let mut config = crate::Config::default();
        let asked = response(serde_json::json!({
            "User": {"ID": 1}, "Login": {"ID": 1, "Provider": "", "LoginName": ""}, "NodeKeyExpired": false, "MachineAuthorized": false,
            "AuthURL": "", "NodeKeySignature": "c2ln", "Error": "",
        }));
        assert_eq!(signature_to_rotate(&config, &asked), None);

        config.old_node_key = Some(ts_keys::NodeState::generate().node_keys.public);
        assert_eq!(signature_to_rotate(&config, &asked), Some("c2ln"));

        for not_asked in [
            serde_json::json!({"User": {"ID": 1}, "Login": {"ID": 1, "Provider": "", "LoginName": ""}, "NodeKeyExpired": false,
                "MachineAuthorized": true, "AuthURL": "", "NodeKeySignature": null, "Error": ""}),
            serde_json::json!({"User": {"ID": 1}, "Login": {"ID": 1, "Provider": "", "LoginName": ""}, "NodeKeyExpired": false,
                "MachineAuthorized": true, "AuthURL": "", "NodeKeySignature": "", "Error": ""}),
            serde_json::json!({"User": {"ID": 1}, "Login": {"ID": 1, "Provider": "", "LoginName": ""}, "NodeKeyExpired": false,
                "MachineAuthorized": false, "AuthURL": "", "NodeKeySignature": "c2ln",
                "Error": "no"}),
        ] {
            assert_eq!(signature_to_rotate(&config, &response(not_asked)), None);
        }
    }

    /// The re-signed signature authorizes the new node key under the same trusted key, with no
    /// signing node involved, and names the old key as the one it replaced; it goes to control in
    /// Go's field.
    #[test]
    fn re_signing_keeps_the_new_node_key_signed() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use ts_keys::ExportableKey;

        let authority = ts_keys::NetworkLockKeyPair::random();
        let old = ts_keys::NodeState::generate();
        let (old_signature, state) = signed_by(&authority, &old);
        let mut new = old.clone();
        new.node_keys = ts_keys::NodeKeyPair::random();

        let resigned = resign(
            &STANDARD.encode(&old_signature),
            &old.node_keys.public,
            &new,
        )
        .unwrap();
        let new_key = new.node_keys.public.export();
        let details = ts_tka::node_key_authorized(
            &state,
            new_key.as_bytes(),
            &STANDARD.decode(&resigned).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            details.prev_node_keys,
            [ts_tka::node_key_bytes(
                old.node_keys.public.export().as_bytes()
            )]
        );

        let config = crate::Config::default();
        let request = RegisterRequest {
            node_key_signature: Some(&resigned),
            ..register_request(&config, "", None, None, &new)
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["NodeKeySignature"], serde_json::json!(resigned));
        assert_eq!(
            serde_json::to_value(register_request(&config, "", None, None, &new))
                .unwrap()
                .get("NodeKeySignature"),
            None
        );
    }

    /// Nothing is signed unless the signature is this node's own for its old node key
    /// (brianmacy/tailscale-rs#26): not when it names another Tailnet Lock key, not when it is for
    /// another node key, and not when control garbled it.
    #[test]
    fn re_signing_needs_the_named_key_and_a_real_signature() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let authority = ts_keys::NetworkLockKeyPair::random();
        let old = ts_keys::NodeState::generate();
        let (old_signature, _) = signed_by(&authority, &old);
        let old_signature = STANDARD.encode(&old_signature);
        let other = ts_keys::NodeState::generate();

        assert_eq!(resign(&old_signature, &old.node_keys.public, &other), None);
        let mut new = old.clone();
        new.node_keys = ts_keys::NodeKeyPair::random();
        assert_eq!(resign(&old_signature, &other.node_keys.public, &new), None);
        assert_eq!(resign("not base64!", &old.node_keys.public, &new), None);
        assert_eq!(
            resign(&STANDARD.encode(b"not cbor"), &old.node_keys.public, &new),
            None
        );
    }

    #[test]
    fn advertises_routes() {
        let keys = ts_keys::NodeState::generate();
        let mut config = crate::Config::default();
        let hostinfo = |config: &crate::Config| {
            let request = register_request(config, "", None, None, &keys);
            serde_json::to_value(&request).unwrap()["Hostinfo"].clone()
        };

        assert_eq!(hostinfo(&config).get("RoutableIPs"), None);
        config.advertise_routes = ["0.0.0.0/0", "::/0", "192.168.7.0/24"]
            .map(|route| route.parse().unwrap())
            .into();
        assert_eq!(
            hostinfo(&config)["RoutableIPs"],
            serde_json::json!(["0.0.0.0/0", "::/0", "192.168.7.0/24"])
        );
    }

    /// Check a response in the shape control sends: Go writes every field of `RegisterResponse`,
    /// so `fields` only says which ones differ from the zero value.
    fn check(fields: serde_json::Value) -> Result<(), RegistrationError> {
        let mut resp = serde_json::json!({
            "User": {"ID": 0},
            "Login": {"ID": 0, "Provider": "", "LoginName": ""},
            "NodeKeyExpired": false,
            "MachineAuthorized": false,
            "AuthURL": "",
            "NodeKeySignature": null,
            "Error": "",
        });
        resp.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let resp = resp.to_string();
        check_register_response(&serde_json::from_str(&resp).unwrap())
    }

    #[test]
    fn reports_what_control_said() {
        use serde_json::json;

        assert_eq!(
            check(json!({"Error": "invalid key: unable to validate API key"})),
            Err(RegistrationError::Rejected(
                "invalid key: unable to validate API key".into()
            ))
        );
        // The error wins over everything else, as in Go.
        assert_eq!(
            check(json!({"Error": "nope", "MachineAuthorized": true, "NodeKeyExpired": true})),
            Err(RegistrationError::Rejected("nope".into()))
        );
        assert_eq!(
            check(json!({"NodeKeyExpired": true, "MachineAuthorized": true})),
            Err(RegistrationError::NodeKeyExpired)
        );
    }

    #[test]
    fn keeps_the_other_outcomes() {
        use serde_json::json;

        assert_eq!(check(json!({"MachineAuthorized": true})), Ok(()));
        assert_eq!(
            check(json!({})),
            Err(RegistrationError::MachineNotAuthorized(None))
        );
        assert_eq!(
            check(json!({"AuthURL": "https://login.example.com/a/1"})),
            Err(RegistrationError::MachineNotAuthorized(Some(
                "https://login.example.com/a/1".parse().unwrap()
            )))
        );
    }
}
