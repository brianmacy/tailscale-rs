use alloc::collections::BTreeMap;
use core::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::Instant,
};
use ts_control_serde::{MapRequest, MapResponse, PingRequest};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use ts_packetfilter as pf;
use ts_packetfilter_state as pf_state;
use url::Url;

use crate::{CapGrantsUpdate, DialPlan, NodeId, NodeStatus};

/// Control sends a keep-alive about once a minute, so the connection is dead if nothing arrives for
/// this long. TCP does not notice by itself while there is nothing to send.
const CONTROL_SILENCE_LIMIT: Duration = Duration::from_secs(120);

/// How long a single message may take, however steadily it arrives: until it is there, the node goes by
/// the netmap from before. In Go it is 2 minutes, but for compressed messages, which are several times smaller.
const MESSAGE_LIMIT: Duration = Duration::from_secs(10 * 60);

/// Error sending a map request to control.
#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum MapStreamError {
    /// The request could not be serialized.
    #[error("serialization error")]
    SerDe,
    /// Control answered with an unsuccessful status, or the connection failed.
    #[error("unsuccessful HTTP request or upgrade")]
    Http,
    /// A network error; retrying later may help.
    #[error("Network error")]
    NetworkError,
    /// Control asked the client to wait this long before asking again (`429`, or `503` with
    /// `Retry-After`).
    #[error("control asks to wait {0:?}")]
    RateLimited(core::time::Duration),
}

impl From<serde_json::Error> for MapStreamError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "serialization error sending map request");
        MapStreamError::SerDe
    }
}

impl From<ts_http_util::Error> for MapStreamError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error sending map request");

        if crate::http_error_is_recoverable(error) {
            MapStreamError::NetworkError
        } else {
            MapStreamError::Http
        }
    }
}

impl From<MapStreamError> for crate::Error {
    fn from(e: MapStreamError) -> Self {
        match e {
            MapStreamError::SerDe => crate::Error::Internal(
                crate::InternalErrorKind::SerDe,
                crate::Operation::MapRequest,
            ),
            MapStreamError::Http => {
                crate::Error::Internal(crate::InternalErrorKind::Http, crate::Operation::MapRequest)
            }
            MapStreamError::NetworkError | MapStreamError::RateLimited(_) => {
                crate::Error::NetworkError(crate::Operation::MapRequest)
            }
        }
    }
}

/// An update to the peers recorded in the netmap.
#[derive(Debug)]
pub enum PeerUpdate {
    /// Complete peer state.
    Full(Vec<crate::Node>),

    /// Delta update to the peer state.
    Delta {
        /// Peers with a few changed fields in the state.
        patch: Vec<crate::NodeUpdate>,
        /// Peers added to or completely changed in the state.
        upsert: Vec<crate::Node>,
        /// Peer [`NodeId`]s removed from the state.
        remove: Vec<NodeId>,
    },
}

/// The components of a packet filter update.
///
/// These can't be merged into a single map due to the update rules.
pub type FilterUpdate = (Option<pf::Ruleset>, BTreeMap<String, Option<pf::Ruleset>>);

/// An update to the netmap state produced from a mapresponse.
#[derive(Debug, Default)]
pub struct StateUpdate {
    /// New derp map is available (the control runner in ts_runtime feeds this into the kv store,
    /// other users should subscribe to the kv store rather than use this directly. Note(nrc): I
    /// didn't see a good way to separate this out from the rest of `StateUpdate`, but I feel
    /// like it should be).
    pub derp: Option<crate::DerpMap>,
    /// New self-node.
    pub node: Option<crate::Node>,
    /// Updates to the set of peers in the netmap.
    pub peer_update: Option<PeerUpdate>,
    /// Users who own nodes in the netmap. Only new and changed users are sent after the first
    /// update.
    pub user_profiles: Vec<crate::UserProfile>,
    /// Send a ping request.
    pub ping: Option<PingRequest>,
    /// Update to the packet filter.
    pub packetfilter: Option<FilterUpdate>,
    /// Update to the peer capabilities that the packet filter grants: what `packetfilter` leaves
    /// out. Apply it to a [`CapGrants`](crate::CapGrants). `None` means they have not changed.
    pub cap_grants: Option<CapGrantsUpdate>,
    /// Update to what control says is wrong with this node (`Health` and `DisplayMessages`). Apply it to the
    /// [`ControlMessages`](crate::ControlMessages) of this map session. `None` means no change.
    pub control_messages: Option<crate::ControlMessagesUpdate>,
    /// This URL should be displayed to the user or opened in their browser automatically.
    pub pop_browser_url: Option<Url>,
    /// New dial plan sent by control.
    pub dial_plan: Option<DialPlan>,
    /// The time according to control.
    pub control_time: Option<jiff::Timestamp>,
    /// Names that this node must not answer as an exit node's DNS proxy (`DNSConfig`'s
    /// `ExitNodeFilteredSet`), lowercase: exact names, and suffixes that start with a dot.
    /// `None` if the response had no DNS config, which leaves the last one in force, as in Go.
    pub exit_node_filtered_set: Option<Vec<String>>,
    /// New DNS configuration. `None` means it has not changed.
    pub dns_config: Option<crate::DnsConfig>,
    /// New rules for incoming SSH connections. `None` means they have not changed.
    pub ssh_policy: Option<ts_control_serde::SshPolicy>,

    /// Whether the tailnet uses Tailnet Lock. `None` if that has not changed.
    pub tailnet_lock: Option<bool>,

    /// The head of control's Tailnet Lock chain, in base32, when control says Tailnet Lock is on.
    /// `None` if that has not changed, or the lock is off.
    pub tailnet_lock_head: Option<String>,
    /// Whether this comes from the network map kept on disk rather than from control (see
    /// [`Config::kept_netmap_file`](crate::Config::kept_netmap_file)).
    pub kept: bool,
}

/// The largest map response that we accept. As in Go (`maxCompressedMapResponseSize`).
const MAX_MAP_RESPONSE_SIZE: u32 = 256 << 20;

/// The largest map response once unpacked from zstd, as in Go (`maxDecodedMapResponseSize`), so that a small
/// message can't unpack into memory without end.
const MAX_UNPACKED_SIZE: usize = 1 << 30;

/// The largest window that a zstd frame may ask for. The decoder takes memory for it as soon as it reads the
/// frame's header, so a frame of a few bytes may not claim more. Go's encoder uses 8 MiB, and a frame that holds
/// its whole content in one window only up to that size.
const MAX_WINDOW_SIZE: u64 = 64 << 20;

/// How a zstd frame begins. A JSON message can't: it begins with `{` or white space.
const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528_u32.to_le_bytes();

/// A message as control sends it: zstd frames, which we ask for as Go does, or JSON from a server that doesn't
/// compress. Unpacked to at most `limit` bytes, with windows of at most [`MAX_WINDOW_SIZE`]; beyond that, or in a
/// broken frame, it is an error.
fn unpack(message: BytesMut, limit: usize) -> std::io::Result<Bytes> {
    if !message.starts_with(&ZSTD_MAGIC) {
        return Ok(message.freeze());
    }
    use std::io::Read;
    let mut rest = &message[..];
    let mut unpacked = Vec::new();
    while !rest.is_empty() {
        let frame = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            &mut rest,
            MAX_WINDOW_SIZE,
        );
        let frame = match frame {
            Ok(frame) => frame,
            // A frame of other data, which a decoder skips.
            Err(ruzstd::decoding::errors::FrameDecoderError::ReadFrameHeaderError(
                ruzstd::decoding::errors::ReadFrameHeaderError::SkipFrame { length, .. },
            )) => {
                rest = usize::try_from(length)
                    .ok()
                    .and_then(|length| rest.get(length..))
                    .ok_or(std::io::ErrorKind::UnexpectedEof)?;
                continue;
            }
            Err(error) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        };
        let room = limit - unpacked.len();
        frame.take(room as u64 + 1).read_to_end(&mut unpacked)?;
        if unpacked.len() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the message unpacks to more than we accept",
            ));
        }
    }
    Ok(unpacked.into())
}

/// Read a message of `len` bytes. The memory for it grows with what arrives, and control may neither go silent in
/// between nor take longer than [`MESSAGE_LIMIT`].
async fn read_body(reader: impl AsyncRead + Unpin, len: usize) -> std::io::Result<BytesMut> {
    let mut reader = reader.take(len as u64);
    let mut buf = BytesMut::new();
    let end = Instant::now() + MESSAGE_LIMIT;
    while buf.len() < len {
        let deadline = end.min(Instant::now() + CONTROL_SILENCE_LIMIT);
        let read = tokio::time::timeout_at(deadline, reader.read_buf(&mut buf));
        if read.await?? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(buf)
}

/// Read a stream of netmap responses from `reader`, converting them into `StateUpdate`s.
///
/// Ends if the connection fails or control goes silent.
pub fn map_stream(reader: impl AsyncRead + Unpin) -> impl Stream<Item = StateUpdate> {
    futures_util::stream::unfold(reader, async |mut reader| {
        let msg_len = tokio::time::timeout(CONTROL_SILENCE_LIMIT, reader.read_u32_le())
            .await
            .inspect_err(|_| {
                tracing::error!("control went silent");
            })
            .ok()?
            .inspect_err(|e| {
                tracing::error!(error = %e, "could not read netmap length");
            })
            .ok()?;

        if msg_len > MAX_MAP_RESPONSE_SIZE {
            tracing::error!(msg_len, "netmap is too large");
            return None;
        }

        tracing::trace!(?msg_len, "reading netmap");
        let buf = read_body(&mut reader, msg_len as usize)
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "could not read netmap");
            })
            .ok()?;

        let buf = unpack(buf, MAX_UNPACKED_SIZE)
            .inspect_err(|e| {
                tracing::error!(error = %e, "could not unpack netmap");
            })
            .ok()?;

        let map_response: MapResponse = serde_json::from_slice(&buf)
            .inspect_err(|e| {
                tracing::error!(error = %e, "deserializing netmap");
            })
            .ok()?;

        tracing::trace!(?msg_len, ?map_response);

        let packetfilter = packet_filter(&map_response);
        let cap_grants = CapGrantsUpdate::from_map_response(&map_response);
        let control_messages = crate::ControlMessagesUpdate::from_map_response(&map_response);

        fn nonempty<T>(x: &Option<Vec<T>>) -> bool {
            x.as_ref().is_some_and(|x| !x.is_empty())
        }

        let peer_update = if let Some(full_map) = map_response.peers {
            Some(PeerUpdate::Full(full_map.iter().map(Into::into).collect()))
        } else if nonempty(&map_response.peers_removed)
            || nonempty(&map_response.peers_changed)
            || !map_response.peer_seen_change.is_empty()
            || !map_response.online_change.is_empty()
            || nonempty(&map_response.peers_changed_patch)
        {
            let mut updates: BTreeMap<NodeId, crate::NodeUpdate> = BTreeMap::new();
            for (id, seen) in map_response.peer_seen_change {
                let status = if seen {
                    // Not online, and no timestamp provided by control, so we have to estimate.
                    NodeStatus::new(Some(false), None)
                } else {
                    // We don't know whether the node is online or offline from this field.
                    NodeStatus::Unknown
                };
                updates
                    .entry(id)
                    .and_modify(|u| u.status = status)
                    .or_insert(crate::NodeUpdate {
                        id,
                        status,
                        ..Default::default()
                    });
            }

            for (id, online) in map_response.online_change {
                let status = NodeStatus::new(Some(online), None);
                updates
                    .entry(id)
                    .and_modify(|u| u.status = status)
                    .or_insert(crate::NodeUpdate {
                        id,
                        status,
                        ..Default::default()
                    });
            }

            let mut patches = map_response
                .peers_changed_patch
                .unwrap_or_default()
                .iter()
                .map(|x| (x.node_id, crate::NodeUpdate::from(x)))
                .collect();
            updates.append(&mut patches);

            Some(PeerUpdate::Delta {
                patch: updates.values().cloned().collect(),
                remove: map_response.peers_removed.unwrap_or_default(),
                upsert: map_response
                    .peers_changed
                    .unwrap_or_default()
                    .iter()
                    .map(Into::into)
                    .collect(),
            })
        } else {
            None
        };

        Some((
            StateUpdate {
                peer_update,
                user_profiles: map_response.user_profiles.iter().map(Into::into).collect(),
                node: map_response.node.as_ref().map(Into::into),
                derp: map_response
                    .derp_map
                    .as_ref()
                    .map(|x| crate::convert_derp_map(x).collect()),
                ping: map_response.ping_request,
                packetfilter,
                cap_grants,
                control_messages,
                pop_browser_url: map_response.pop_browser_url.and_then(|u| {
                    u.parse()
                        .inspect_err(|e| tracing::error!(error = %e, "invalid pop browser url"))
                        .ok()
                }),
                dial_plan: map_response.control_dial_plan.map(Into::into),
                control_time: map_response.control_time,
                exit_node_filtered_set: map_response.dns_config.as_ref().map(|dns| {
                    dns.exit_node_filtered_set
                        .iter()
                        .map(|name| name.to_lowercase())
                        .collect()
                }),
                dns_config: map_response.dns_config.as_ref().map(Into::into),
                ssh_policy: map_response.ssh_policy,
                tailnet_lock: map_response.tka_info.as_ref().map(|info| !info.disabled),
                tailnet_lock_head: map_response
                    .tka_info
                    .as_ref()
                    .filter(|info| !info.disabled && !info.head.is_empty())
                    .map(|info| info.head.to_owned()),
                kept: false,
            },
            reader,
        ))
    })
}

fn packet_filter(map_response: &MapResponse<'_>) -> Option<FilterUpdate> {
    if map_response.packet_filter.is_none() && map_response.packet_filters.is_empty() {
        return None;
    }

    Some((
        map_response
            .packet_filter
            .as_ref()
            .map(|x| pf_state::rules_to_pf(x).collect()),
        map_response
            .packet_filters
            .iter()
            .map(|(rule_name, rules)| {
                (
                    rule_name.to_string(),
                    rules
                        .as_ref()
                        .map(|x| Some(pf_state::rules_to_pf(x).collect()))
                        .unwrap_or_default(),
                )
            })
            .collect(),
    ))
}

/// Send a [`MapRequest`] on the given HTTP2 connection.
#[tracing::instrument(skip_all, fields(map_url = %url.as_str()))]
pub async fn send_map_request(
    map_request: MapRequest<'_>,
    url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<impl AsyncRead + 'static + use<>, MapStreamError> {
    tracing::debug!("sending map request to control server...");

    let body = if cfg!(debug_assertions) {
        serde_json::to_string_pretty(&map_request)?
    } else {
        serde_json::to_string(&map_request)?
    };
    tracing::trace!(
        %body,
        "sending map request"
    );

    let resp = http2_conn.post(url, None, Bytes::from(body).into()).await?;

    let status = resp.status();
    tracing::trace!(?status, "received map response");

    if super::rate_limit::is_rate_limited(status, resp.headers()) {
        let wait = super::rate_limit::wait_for(resp.headers());
        tracing::warn!(%status, ?wait, "control asks to wait before the next map request");
        return Err(MapStreamError::RateLimited(wait));
    }

    if !status.is_success() {
        tracing::error!(
            status = status.as_u16(),
            "failed to register map updates with unsuccessful HTTP status code"
        );
        return Err(MapStreamError::Http);
    }

    Ok(resp.into_read())
}

#[cfg(test)]
mod fuzz_test;

#[cfg(test)]
mod test {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stream_ends_when_control_goes_silent() {
        let (ours, mut control) = tokio::io::duplex(1024);
        let mut updates = core::pin::pin!(map_stream(ours));
        let keep_alive = br#"{"KeepAlive":true}"#;

        // Regular keep-alives keep it going.
        for _ in 0..5 {
            tokio::time::sleep(CONTROL_SILENCE_LIMIT / 2).await;
            control.write_u32_le(keep_alive.len() as u32).await.unwrap();
            control.write_all(keep_alive).await.unwrap();
            assert!(updates.next().await.is_some());
        }

        let last = tokio::time::Instant::now();
        assert!(updates.next().await.is_none());
        assert_eq!(last.elapsed(), CONTROL_SILENCE_LIMIT);
    }

    #[tokio::test]
    async fn state_update_links_peers_to_users() {
        let netmap = include_bytes!("../../../ts_control_serde/tests/data/map_response.json");
        let mut message = (netmap.len() as u32).to_le_bytes().to_vec();
        message.extend_from_slice(netmap);

        let updates: Vec<_> = map_stream(message.as_slice()).collect().await;
        let [update] = updates.as_slice() else {
            panic!("expected one update, got {}", updates.len());
        };
        let Some(PeerUpdate::Delta { upsert, .. }) = &update.peer_update else {
            panic!("expected a delta update");
        };

        let [user] = update.user_profiles.as_slice() else {
            panic!("expected one user");
        };
        assert_eq!(user.login_name, "bogus-test-tailscale@github");
        assert_eq!(user.display_name.as_deref(), Some("Bogus Test"));
        assert_eq!(update.node.as_ref().unwrap().user_id, user.id);
        assert!(!upsert.is_empty());
        assert!(upsert.iter().all(|peer| peer.user_id == user.id));
    }

    /// A map response as control sends it.
    fn framed(response: &serde_json::Value) -> Vec<u8> {
        let json = response.to_string();
        let len = u32::try_from(json.len()).unwrap();
        [&len.to_le_bytes(), json.as_bytes()].concat()
    }

    fn peer(id: i64, expiry: &str, expired: bool) -> serde_json::Value {
        let mut node: serde_json::Value = serde_json::from_str(include_str!(
            "../../../ts_control_serde/tests/data/node.json"
        ))
        .unwrap();
        node["ID"] = id.into();
        node["KeyExpiry"] = expiry.into();
        node["Expired"] = expired.into();
        node
    }

    #[tokio::test]
    async fn key_expiry() {
        let never = "0001-01-01T00:00:00Z";
        let time = "2026-12-14T00:00:00Z";
        let responses = [
            serde_json::json!({
                "ControlTime": time,
                "Peers": [peer(1, time, false), peer(2, never, false), peer(3, time, true)],
            }),
            serde_json::json!({"PeersChangedPatch": [{"NodeID": 1, "KeyExpiry": never}]}),
        ];
        let stream = responses.iter().flat_map(framed).collect::<Vec<_>>();
        let updates = map_stream(&stream[..]).collect::<Vec<_>>().await;

        let time = Some(time.parse().unwrap());
        assert_eq!(updates[0].control_time, time);
        let Some(PeerUpdate::Full(peers)) = &updates[0].peer_update else {
            panic!("no peers");
        };
        let expiry = |node: &crate::Node| (node.node_key_expiry, node.expired);
        assert_eq!(
            peers.iter().map(expiry).collect::<Vec<_>>(),
            [(time, false), (None, false), (time, true)]
        );

        assert_eq!(updates[1].control_time, None);
        let Some(PeerUpdate::Delta { patch, .. }) = &updates[1].peer_update else {
            panic!("no patch");
        };
        let mut peer = peers[0].clone();
        peer.apply_update(&patch[0]);
        assert_eq!(peer.node_key_expiry, None);
    }

    #[tokio::test]
    async fn exit_node_filtered_set() {
        let responses = [
            serde_json::json!({"DNSConfig": {"ExitNodeFilteredSet": [".Example.ts.net", "a.b"]}}),
            serde_json::json!({"ControlTime": "2026-12-14T00:00:00Z"}),
        ];
        let stream = responses.iter().flat_map(framed).collect::<Vec<_>>();
        let updates = map_stream(&stream[..]).collect::<Vec<_>>().await;
        assert_eq!(
            updates[0].exit_node_filtered_set.as_deref(),
            Some(&[".example.ts.net".to_owned(), "a.b".to_owned()][..])
        );
        assert_eq!(updates[1].exit_node_filtered_set, None);
    }

    #[tokio::test]
    async fn large_messages_are_refused() {
        // The rest never arrives, but we don't allocate memory for it or wait.
        let (ours, mut control) = tokio::io::duplex(16);
        let length = (256_u32 << 20) + 1;
        control.write_u32_le(length).await.unwrap();

        let mut updates = core::pin::pin!(map_stream(ours));
        let next = tokio::time::timeout(core::time::Duration::from_secs(1), updates.next());
        assert!(next.await.expect("waits for the message").is_none());
    }

    /// Control may take its time with a message, but not stop in the middle of one.
    #[tokio::test(start_paused = true)]
    async fn a_message_that_stops_halfway_ends_the_stream() {
        let (ours, mut control) = tokio::io::duplex(1024);
        let message = frame(r#"{"ControlTime": "2026-12-14T00:00:00Z"}"#);
        let mut updates = core::pin::pin!(map_stream(ours));
        let slowly = async {
            for part in message.chunks(8) {
                tokio::time::sleep(CONTROL_SILENCE_LIMIT / 2).await;
                control.write_all(part).await.unwrap();
            }
        };
        let (update, ()) = tokio::join!(updates.next(), slowly);
        assert!(update.unwrap().control_time.is_some());

        control.write_all(&message[..10]).await.unwrap();
        let waited = tokio::time::timeout(CONTROL_SILENCE_LIMIT * 2, updates.next());
        assert!(waited.await.expect("waits for good").is_none());
    }

    /// A byte now and then doesn't hold up the node forever either (brianmacy/tailscale-rs#8).
    #[tokio::test(start_paused = true)]
    async fn a_message_that_trickles_in_ends_the_stream() {
        let (ours, mut control) = tokio::io::duplex(1024);
        let mut updates = core::pin::pin!(map_stream(ours));
        control.write_u32_le(1 << 20).await.unwrap();
        let trickle = async {
            loop {
                tokio::time::sleep(CONTROL_SILENCE_LIMIT / 2).await;
                control.write_all(b" ").await.unwrap();
            }
        };
        let start = tokio::time::Instant::now();
        let given_up = tokio::time::timeout(Duration::from_secs(60 * 60), updates.next());
        let update = tokio::select! {
            update = given_up => update.expect("waits for good"),
            () = trickle => unreachable!(),
        };
        assert!(update.is_none());
        assert_eq!(start.elapsed(), MESSAGE_LIMIT);
    }

    const NETMAP: &[u8] = include_bytes!("../../../ts_control_serde/tests/data/map_response.json");
    /// [`NETMAP`] as Go compresses it (`zstdframe.AppendEncode`, with its defaults), as control may send it.
    const NETMAP_ZSTD: &[u8] =
        include_bytes!("../../../ts_control_serde/tests/data/map_response.json.zst");

    fn prefixed(message: &[u8]) -> Vec<u8> {
        let mut out = (message.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(message);
        out
    }

    fn compressed(json: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(json, ruzstd::encoding::CompressionLevel::Fastest)
    }

    /// A netmap compressed by Go, or by another encoder, unpacks to the JSON sent, and reads as the same netmap
    /// sent plain, one after the other in a stream.
    #[tokio::test]
    async fn a_compressed_netmap_reads_as_the_plain_one() {
        for message in [NETMAP_ZSTD.to_vec(), compressed(NETMAP)] {
            let unpacked = unpack(BytesMut::from(&message[..]), MAX_UNPACKED_SIZE).unwrap();
            assert_eq!(&unpacked[..], NETMAP);
        }
        let stream = [
            prefixed(NETMAP_ZSTD),
            prefixed(NETMAP),
            prefixed(&compressed(NETMAP)),
        ]
        .concat();
        let updates: Vec<_> = map_stream(stream.as_slice()).collect().await;
        assert_eq!(updates.len(), 3);
        for update in updates {
            assert!(update.peer_update.is_some() && update.derp.is_some());
        }
    }

    /// A message may hold several frames, and frames of other data that a decoder skips.
    #[test]
    fn frames_are_read_one_after_the_other() {
        let (first, second) = NETMAP.split_at(NETMAP.len() / 2);
        let skipped = [
            &0x184D_2A50_u32.to_le_bytes()[..],
            &3_u32.to_le_bytes(),
            b"abc",
        ]
        .concat();
        let message = [compressed(first), skipped, compressed(second)].concat();
        let unpacked = unpack(BytesMut::from(&message[..]), MAX_UNPACKED_SIZE).unwrap();
        assert_eq!(&unpacked[..], NETMAP);
    }

    /// What unpacks to more than the limit is refused, however small it is on the wire.
    #[test]
    fn a_message_that_unpacks_to_more_than_the_limit_is_refused() {
        let zeros = vec![0; 1 << 20];
        let message = BytesMut::from(&compressed(&zeros)[..]);
        assert!(message.len() < 1 << 12, "{}", message.len());
        assert_eq!(unpack(message.clone(), 1 << 20).unwrap().len(), 1 << 20);
        let error = unpack(message, (1 << 20) - 1).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    /// A frame that asks for a larger window than we allow is refused before anything is unpacked.
    #[test]
    fn a_frame_with_a_larger_window_than_allowed_is_refused() {
        // A frame of one empty raw block, with a window of 2^(10 + exponent) bytes: 64 and 128 MiB.
        let frame = |exponent: u8| {
            let frame = [&ZSTD_MAGIC[..], &[0x00, exponent << 3], &[0x01, 0x00, 0x00]].concat();
            unpack(BytesMut::from(&frame[..]), MAX_UNPACKED_SIZE)
        };
        assert_eq!(1 << (10 + 16), MAX_WINDOW_SIZE);
        assert!(frame(16).is_ok());
        assert!(frame(17).is_err());
    }

    /// A broken frame ends the stream, without a panic, as broken JSON does.
    #[tokio::test]
    async fn a_broken_frame_ends_the_stream() {
        let keep_alive = prefixed(br#"{"KeepAlive":true}"#);
        let cut = prefixed(&NETMAP_ZSTD[..NETMAP_ZSTD.len() / 2]);
        let mut flipped = NETMAP_ZSTD.to_vec();
        flipped[100] ^= 0xff;
        for broken in [cut, prefixed(&flipped), prefixed(&ZSTD_MAGIC)] {
            let stream = [keep_alive.clone(), broken, keep_alive.clone()].concat();
            assert_eq!(map_stream(stream.as_slice()).count().await, 1);
        }
    }

    fn frame(json: &str) -> Vec<u8> {
        let mut out = (json.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(json.as_bytes());
        out
    }

    #[tokio::test]
    async fn dns_config_only_when_sent() {
        let mut input =
            frame(r#"{"DNSConfig": {"Proxied": true, "Domains": ["example.ts.net."]}}"#);
        input.extend(frame("{}"));

        let updates: Vec<StateUpdate> = map_stream(input.as_slice()).collect().await;
        assert_eq!(updates.len(), 2);

        let dns = updates[0].dns_config.as_ref().unwrap();
        assert!(dns.magic_dns);
        assert_eq!(dns.search_domains, ["example.ts.net"]);
        // A map response without DNSConfig leaves the last one as it was.
        assert!(updates[1].dns_config.is_none());
    }

    #[tokio::test]
    async fn ssh_policy_only_when_sent() {
        let mut input = frame(r#"{"SSHPolicy": {"rules": [{"action": {"accept": true}}]}}"#);
        input.extend(frame("{}"));
        input.extend(frame(r#"{"SSHPolicy": {"rules": null}}"#));

        let updates: Vec<StateUpdate> = map_stream(input.as_slice()).collect().await;
        let rules = |i: usize| updates[i].ssh_policy.as_ref().map(|p| p.rules.len());
        // The last one takes all rules away.
        assert_eq!([rules(0), rules(1), rules(2)], [Some(1), None, Some(0)]);
    }

    #[tokio::test]
    async fn tailnet_lock_only_when_sent() {
        let mut input = frame(r#"{"TKAInfo": {"Head": "EXAMPLE"}}"#);
        input.extend(frame("{}"));
        input.extend(frame(r#"{"TKAInfo": {"Disabled": true}}"#));

        let updates: Vec<StateUpdate> = map_stream(input.as_slice()).collect().await;
        let locked: Vec<_> = updates.iter().map(|u| u.tailnet_lock).collect();
        assert_eq!(locked, [Some(true), None, Some(false)]);
    }
}
