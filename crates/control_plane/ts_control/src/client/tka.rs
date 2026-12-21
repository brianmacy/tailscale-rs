//! The requests that keep this node's copy of Tailnet Lock's chain in step with control, as Go's
//! `tkaFetchBootstrap`, `tkaDoSyncOffer` and `tkaDoSyncSend`.

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::AsyncReadExt;
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{
    TkaBootstrapRequest, TkaBootstrapResponse, TkaSyncOfferRequest, TkaSyncOfferResponse,
    TkaSyncSendRequest, TkaSyncSendResponse,
};
use ts_http_util::{BytesBody, Client, Http2, ResponseExt};
use ts_keys::NodePublicKey;
use url::Url;

/// The largest answer to a Tailnet Lock request that is read. Go reads up to 512 MiB
/// (`tkaMaxResponseBodySize`), which a small node can't hold; a chain is far smaller, as control
/// compacts it.
pub const TKA_MAX_ANSWER: u64 = 4 << 20;

/// Why a Tailnet Lock request to control failed.
#[derive(Debug, thiserror::Error)]
pub enum TkaRequestError {
    /// The request did not get through.
    #[error(transparent)]
    Http(#[from] ts_http_util::Error),
    /// Control refused it. The text is the start of its answer.
    #[error("control answered with status {0}: {1}")]
    Status(u16, String),
    /// The answer could not be read.
    #[error("control's answer can't be read: {0}")]
    Answer(String),
}

/// What `/machine/tka/bootstrap` answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TkaBootstrap {
    /// The first update of the chain in its wire form, to turn Tailnet Lock on.
    pub genesis_aum: Option<Vec<u8>>,
    /// The secret that turns Tailnet Lock off.
    pub disablement_secret: Option<Vec<u8>>,
}

/// What `/machine/tka/sync/offer` answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TkaOffer {
    /// The head of control's chain, as base32 text.
    pub head: String,
    /// Some of its ancestors, newest first.
    pub ancestors: Vec<String>,
    /// Updates for this node, in their wire form.
    pub missing_aums: Vec<Vec<u8>>,
}

fn base64(text: Option<String>) -> Result<Option<Vec<u8>>, TkaRequestError> {
    text.map(|t| STANDARD.decode(t))
        .transpose()
        .map_err(|e| TkaRequestError::Answer(e.to_string()))
}

/// Send `request` to `path` and read the JSON answer. Go sends these as a `GET` with a body.
async fn request<T: DeserializeOwned>(
    path: &str,
    node_key: NodePublicKey,
    request: &impl Serialize,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<T, TkaRequestError> {
    let body = serde_json::to_vec(request).expect("a request can always be written");
    let url = control_url.join(path).expect("a valid path");
    let mut req = http::Request::get(url.as_str());
    if let Some(headers) = req.headers_mut() {
        headers.extend(ts_http_util::host_header(&url));
        headers.insert(
            super::register::LOAD_BALANCER_HEADER_KEY,
            node_key
                .to_string()
                .parse()
                .expect("a key is a valid header"),
        );
    }
    let req = req
        .body(BytesBody::from(Bytes::from(body)))
        .map_err(|_| TkaRequestError::Http(ts_http_util::Error::InvalidInput))?;
    let response = http2_conn.send(req).await?;
    let status = response.status();
    if !status.is_success() {
        let mut body = response.collect_bytes().await.unwrap_or_default().to_vec();
        body.truncate(200);
        let body = String::from_utf8_lossy(&body).trim().to_owned();
        return Err(TkaRequestError::Status(status.as_u16(), body));
    }
    let mut body = Vec::new();
    response
        .into_read()
        .take(TKA_MAX_ANSWER + 1)
        .read_to_end(&mut body)
        .await
        .map_err(|e| TkaRequestError::Answer(e.to_string()))?;
    if body.len() as u64 > TKA_MAX_ANSWER {
        return Err(TkaRequestError::Answer(format!(
            "too large: over {TKA_MAX_ANSWER} bytes"
        )));
    }
    serde_json::from_slice(&body).map_err(|e| TkaRequestError::Answer(e.to_string()))
}

/// Ask control for the first update of the chain, or the secret that turns Tailnet Lock off.
/// `head` is the head of this node's chain, if it has one, as base32 text.
pub async fn tka_bootstrap(
    node_key: NodePublicKey,
    head: Option<String>,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<TkaBootstrap, TkaRequestError> {
    let req = TkaBootstrapRequest {
        version: CapabilityVersion::CURRENT,
        node_key,
        head: head.unwrap_or_default(),
    };
    let answer: TkaBootstrapResponse = request(
        "machine/tka/bootstrap",
        node_key,
        &req,
        control_url,
        http2_conn,
    )
    .await?;
    Ok(TkaBootstrap {
        genesis_aum: base64(answer.genesis_aum)?,
        disablement_secret: base64(answer.disablement_secret)?,
    })
}

/// Offer control a summary of this node's chain, and get its own and the updates it thinks this
/// node lacks.
pub async fn tka_sync_offer(
    node_key: NodePublicKey,
    head: String,
    ancestors: Vec<String>,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<TkaOffer, TkaRequestError> {
    let req = TkaSyncOfferRequest {
        version: CapabilityVersion::CURRENT,
        node_key,
        head,
        ancestors,
    };
    let answer: TkaSyncOfferResponse = request(
        "machine/tka/sync/offer",
        node_key,
        &req,
        control_url,
        http2_conn,
    )
    .await?;
    Ok(TkaOffer {
        head: answer.head,
        ancestors: answer.ancestors.unwrap_or_default(),
        missing_aums: answer
            .missing_aums
            .unwrap_or_default()
            .into_iter()
            .map(|a| STANDARD.decode(a))
            .collect::<Result<_, _>>()
            .map_err(|e| TkaRequestError::Answer(e.to_string()))?,
    })
}

/// Send control the updates it lacks and this node's head, and get control's head back.
pub async fn tka_sync_send(
    node_key: NodePublicKey,
    head: String,
    missing_aums: &[Vec<u8>],
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<String, TkaRequestError> {
    let req = TkaSyncSendRequest {
        version: CapabilityVersion::CURRENT,
        node_key,
        head,
        missing_aums: missing_aums.iter().map(|a| STANDARD.encode(a)).collect(),
        interactive: false,
    };
    let answer: TkaSyncSendResponse = request(
        "machine/tka/sync/send",
        node_key,
        &req,
        control_url,
        http2_conn,
    )
    .await?;
    Ok(answer.head)
}
