use bytes::Bytes;
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::SetDnsRequest;
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use ts_keys::NodePublicKey;
use url::Url;

/// Why control did not add a DNS record.
#[derive(Debug, thiserror::Error)]
pub enum SetDnsError {
    /// The request did not get through.
    #[error(transparent)]
    Http(#[from] ts_http_util::Error),
    /// Control refused it. The text is the start of its answer.
    #[error("control answered with status {0}: {1}")]
    Status(u16, String),
}

/// Ask control to add a DNS record for this node, as Go's `controlclient.Direct.SetDNS` does: for
/// an ACME DNS-01 challenge, a `TXT` record named `_acme-challenge.` and one of the tailnet's cert
/// domains. Control answers once the record is published, which can take a while.
pub async fn set_dns(
    node_key: NodePublicKey,
    name: &str,
    ty: &str,
    value: &str,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<(), SetDnsError> {
    let request = SetDnsRequest {
        version: CapabilityVersion::CURRENT,
        node_key,
        name,
        ty,
        value,
    };
    let body = serde_json::to_vec(&request).expect("a request can always be written");
    let url = control_url.join("machine/set-dns").expect("a valid path");

    let response = http2_conn
        .post(
            &url,
            [(
                super::register::LOAD_BALANCER_HEADER_KEY.parse().unwrap(),
                node_key.to_string().parse().unwrap(),
            )],
            Bytes::from(body).into(),
        )
        .await?;
    let status = response.status();
    if !status.is_success() {
        let mut body = response.collect_bytes().await.unwrap_or_default();
        body.truncate(200);
        let body = String::from_utf8_lossy(&body).trim().to_owned();
        return Err(SetDnsError::Status(status.as_u16(), body));
    }
    Ok(())
}
