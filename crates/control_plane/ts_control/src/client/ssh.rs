use ts_control_serde::SshAction;
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

/// Why control gave no [`SshAction`].
#[derive(Debug, thiserror::Error)]
pub enum SshActionError {
    /// The request did not get through.
    #[error(transparent)]
    Http(#[from] ts_http_util::Error),
    /// Control refused it.
    #[error("control answered with status {0}")]
    Status(u16),
    /// The answer is not an action.
    #[error("control's answer can't be read: {0}")]
    Answer(#[from] serde_json::Error),
}

/// Ask control for the action at `url`, an [`SshAction::hold_and_delegate`] with its variables filled in.
/// Control may take minutes to answer, until the user has signed in.
///
/// Only the URL's path and query count: the request goes to `control_url`, over the connection with control.
pub async fn ssh_action(
    url: &Url,
    control_url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<SshAction, SshActionError> {
    let mut target = control_url.clone();
    target.set_path(url.path());
    target.set_query(url.query());

    let response = http2_conn.get(&target, None).await?;
    let status = response.status();
    if !status.is_success() {
        return Err(SshActionError::Status(status.as_u16()));
    }
    let body = response.collect_bytes().await?;
    Ok(serde_json::from_slice(&body)?)
}
