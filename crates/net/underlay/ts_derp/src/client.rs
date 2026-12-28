use core::{fmt, time::Duration};

use crypto_box::aead::{Aead, AeadCore, AeadMutInPlace, OsRng};
use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    sync::{Mutex, watch},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_http_util::{Client as _, ConnAddrs};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, DynEndpoint, UnderlayTransport};
use url::Url;

use crate::{
    Error, ServerConnInfo, frame,
    frame::{ClientInfo, FrameType, PeerGone, Ping, RawFrame, ServerInfo, ServerKey},
};

type DefaultIo = ts_http_util::Upgraded;

/// Type alias for the default derp client over upgraded HTTP on a tokio executor.
pub type DefaultClient = Client<DefaultIo>;

/// The connection is considered dead if the server sends nothing for this long.
const SERVER_SILENCE_LIMIT: Duration = Duration::from_secs(2 * frame::KEEP_ALIVE as u64);

/// How long the server may take to accept a frame.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Single-region DERP client.
pub struct Client<Io> {
    read_conn: Mutex<FramedRead<ReadHalf<Io>, frame::Codec>>,
    write_conn: Mutex<FramedWrite<WriteHalf<Io>, frame::Codec>>,
    /// The answer to the server's last ping, until it is sent: by whoever writes, so that reading never waits
    /// for a write.
    pong: std::sync::Mutex<Option<frame::Pong>>,
    last_frame: watch::Sender<Instant>,
    addrs: Option<ConnAddrs>,
}

/// Establish and upgrade a http connection to the derp region.
#[tracing::instrument(skip_all, err)]
pub async fn connect<'c>(
    region: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<Option<(DefaultIo, ConnAddrs)>, Error> {
    let Some((conn, _, addrs)) = crate::dial::dial_region_tls(region).await? else {
        return Ok(None);
    };

    let url = Url::parse(&format!("https://{}/derp", addrs.remote))?;

    let client = ts_http_util::http1::connect(conn).await?;

    let resp = client
        .send(ts_http_util::make_upgrade_req(&url, "DERP", None)?)
        .await?;

    let upgraded = ts_http_util::do_upgrade(resp)
        .await
        .map_err(tokio::io::Error::other)
        .map_err(Error::from)?;

    Ok(Some((upgraded, addrs)))
}

impl<Io> Client<Io>
where
    Io: AsyncRead + AsyncWrite,
{
    /// Perform a derp handshake over the given transport and return a [`Client`].
    #[tracing::instrument(skip_all)]
    pub async fn handshake(conn: Io, node_keypair: &NodeKeyPair) -> Result<Self, Error> {
        let (read_conn, write_conn) = tokio::io::split(conn);

        let mut fw = FramedWrite::new(write_conn, frame::Codec);
        let mut fr = FramedRead::new(read_conn, frame::Codec);

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server key",
            )
        })??;
        let (sk, _rest) = frame
            .get()
            .as_type::<ServerKey>()
            .ok_or_else(|| std::io::Error::other("initial message was not serverkey"))?;

        sk.validate()?;

        tracing::trace!(
            server_public_key = %sk.key,
            "derp server public key"
        );

        let (client_info, encrypted) = make_clientinfo(node_keypair, &sk.key)?;
        tracing::trace!(?client_info);

        fw.send((
            RawFrame::from_body(&client_info, encrypted.len())?,
            encrypted.as_ref(),
        ))
        .await?;

        tracing::trace!("sent client info");

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server info",
            )
        })??;
        let (si, payload) = frame
            .get()
            .as_type::<ServerInfo>()
            .ok_or_else(|| std::io::Error::other("frame was not serverinfo"))?;

        tracing::trace!(server_info = ?si, "got server info");

        let info = decrypt_server_info(node_keypair, sk, si, payload)?;
        tracing::trace!(server_info = ?info);

        Ok(Self {
            read_conn: Mutex::new(fr),
            write_conn: Mutex::new(fw),
            pong: Default::default(),
            last_frame: watch::Sender::new(Instant::now()),
            addrs: None,
        })
    }

    /// Notes the ends of the TCP connection that carries this one, see [`Self::addrs`].
    pub fn with_addrs(self, addrs: ConnAddrs) -> Self {
        Self {
            addrs: Some(addrs),
            ..self
        }
    }

    /// The ends of the TCP connection that carries this one, if they are known.
    pub fn addrs(&self) -> Option<ConnAddrs> {
        self.addrs
    }

    /// Asks the server for a sign of life. [`Self::last_frame`] tells when it came, if someone receives.
    pub async fn ping(&self) -> Result<(), Error> {
        self.send_frame(&Ping::default()).await
    }

    /// When the server has last sent something, including keep-alives. The value stays when the
    /// connection is closed.
    pub fn last_frame(&self) -> watch::Receiver<Instant> {
        self.last_frame.subscribe()
    }

    /// Send a message to a nodekey on the derp server.
    pub async fn send_one(&self, node_key: NodePublicKey, msg: &[u8]) -> Result<(), Error> {
        self.send_frame_with_extra(&frame::SendPacket { dest: node_key }, msg)
            .await
    }

    /// Send a frame to the derp server.
    pub async fn send_frame(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
    ) -> Result<(), Error> {
        self.send_frame_with_extra(frame, &[]).await
    }

    /// Send a frame to the derp server with the specified additional payload.
    pub async fn send_frame_with_extra(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
        additional_payload: &[u8],
    ) -> Result<(), Error> {
        let raw = RawFrame::from_body(frame, additional_payload.len())?;

        // A connection that died takes nothing more once its buffer is full, and whoever waits for that
        // here does not notice the server's silence.
        let send = async {
            let mut wr = self.write_conn.lock().await;
            self.send_pong(&mut wr).await?;
            wr.send((raw, additional_payload)).await?;
            self.send_pong(&mut wr).await
        };
        timeout(SEND_TIMEOUT, send)
            .await
            .map_err(|_| Error::ServerSilent)??;
        // One that came after the last look, while this one wrote, is sent by whoever writes next: or now.
        self.flush_pong().await
    }

    /// Sends the answer to the server's last ping, if one waits.
    async fn send_pong(
        &self,
        wr: &mut FramedWrite<WriteHalf<Io>, frame::Codec>,
    ) -> Result<(), Error> {
        let pong = self.pong.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(pong) = pong {
            wr.send((RawFrame::from_body(&pong, 0)?, &[][..])).await?;
            tracing::trace!(payload = ?pong.payload, "pong");
        }
        Ok(())
    }

    /// Sends the answer to the server's last ping, if one waits and nobody else writes; whoever does sends it.
    async fn flush_pong(&self) -> Result<(), Error> {
        loop {
            if self
                .pong
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
            {
                return Ok(());
            }
            let Ok(mut wr) = self.write_conn.try_lock() else {
                return Ok(());
            };
            timeout(SEND_TIMEOUT, self.send_pong(&mut wr))
                .await
                .map_err(|_| Error::ServerSilent)??;
        }
    }

    /// Waits for a single data packet from a peer to arrive via this DERP server and returns it.
    /// DERP control messages (KeepAlive, Ping, etc) are handled inline and are not returned.
    pub async fn recv_one(&self) -> Result<(NodePublicKey, PacketMut), Error> {
        // DERP exchanges control messages (KeepAlives, Pings, etc) in-band with data messages
        // (SendPacket, RecvPacket, etc). The caller only cares about the payloads of data
        // messages, so we recv_one_raw() in a loop to handle any control messages while waiting
        // for data messages.

        loop {
            let frame = {
                let mut r = self.read_conn.lock().await;
                // Measured from the last frame, because callers may cancel and restart this future.
                let deadline = *self.last_frame.borrow() + SERVER_SILENCE_LIMIT;
                let frame = timeout_at(deadline, r.next())
                    .await
                    .map_err(|_| Error::ServerSilent)?
                    .ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "derp stream ended")
                    })??;
                self.last_frame.send_replace(Instant::now());
                frame
            };
            let frame = frame.get();

            match frame.header.typ {
                // TODO (dylan): handle other control message types
                // TODO (dylan): handle other data message types (ForwardPacket, etc)
                #[allow(deprecated)]
                FrameType::KeepAlive => {
                    tracing::trace!("received KeepAlive frame");
                }
                FrameType::Ping => {
                    let Some((&ping, _)) = frame.as_type::<Ping>() else {
                        tracing::warn!("ping frame was not ping");
                        continue;
                    };

                    tracing::trace!(payload = ?ping.payload, "ping");

                    // The newest one is answered, and reading goes on while another writes.
                    *self.pong.lock().unwrap_or_else(|e| e.into_inner()) = Some(ping.into());
                    self.flush_pong().await?;
                }
                FrameType::PeerGone => {
                    let Some((gone, _rest)) = frame.as_type::<PeerGone>() else {
                        tracing::debug!("dropping short PeerGone frame");
                        continue;
                    };

                    tracing::debug!(
                        peer = %gone.key,
                        reason = ?gone.reason(),
                        "peer gone from derp server"
                    );
                }
                FrameType::RecvPacket => {
                    let Some((recv, payload)) = frame.as_type::<frame::RecvPacket>() else {
                        tracing::debug!("dropping short RecvPacket frame");
                        continue;
                    };

                    return Ok((recv.src, payload.into()));
                }
                FrameType::Health => {
                    let problem = String::from_utf8_lossy(frame.raw_body);
                    if problem.is_empty() {
                        tracing::info!("derp server says that the connection is healthy again");
                    } else {
                        // Quoted and cut: the server chooses the text.
                        let problem: String = problem.chars().take(200).collect();
                        tracing::warn!(
                            ?problem,
                            "derp server says that the connection is unhealthy"
                        );
                    }
                }
                FrameType::Restarting => {
                    // The server closes the connection, and we reconnect then.
                    tracing::info!("derp server is restarting");
                }
                t => {
                    tracing::trace!(typ = %t, "ignoring frame");
                }
            }
        }
    }
}

impl Client<DefaultIo> {
    /// Connect to and handshake with the derp server with the given URL over HTTP.
    pub async fn connect<'c>(
        region: impl IntoIterator<Item = &'c ServerConnInfo>,
        node_keypair: &NodeKeyPair,
    ) -> Result<Self, Error> {
        let (conn, addrs) = connect(region).await?.ok_or(Error::NoServerReachable)?;

        let client = Client::handshake(conn, node_keypair).await?;
        Ok(client.with_addrs(addrs))
    }
}

impl<Io> fmt::Debug for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<Io> fmt::Display for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Client").finish()
    }
}

fn make_clientinfo(
    node_keypair: &NodeKeyPair,
    server_key: &ts_keys::DerpServerPublicKey,
) -> Result<(ClientInfo, Vec<u8>), Error> {
    let cbox = crypto_box::SalsaBox::new(
        &server_key.to_crypto_box(),
        &node_keypair.private.to_crypto_box(),
    );
    let nonce = crypto_box::SalsaBox::generate_nonce(&mut OsRng);

    let json = serde_json::to_vec(&frame::ClientInfoPayload {
        can_ack_pings: false,
        is_prober: false,
        mesh_key: "none".to_string(),
        version: 2,
    })?;
    let encrypted = cbox
        .encrypt(&nonce, &json[..])
        .map_err(|_| frame::Error::EncryptionFailed)?;

    Ok((
        ClientInfo {
            key: node_keypair.public,
            nonce: nonce.into(),
        },
        encrypted,
    ))
}

fn decrypt_server_info(
    node_keypair: &NodeKeyPair,
    sk: &ServerKey,
    server_info: &ServerInfo,
    payload: &[u8],
) -> Result<frame::ServerInfoPayload, Error> {
    let mut payload = PacketMut::from(payload);

    let mut cbox = crypto_box::SalsaBox::new(
        &sk.key.to_crypto_box(),
        &node_keypair.private.to_crypto_box(),
    );
    cbox.decrypt_in_place(&server_info.nonce.into(), &[], &mut payload)
        .map_err(|e| frame::Error::DecryptionFailed(format!("err: {e}")))?;

    let sip = serde_json::from_slice::<frame::ServerInfoPayload>(payload.as_ref())?;
    if sip.version() != frame::PROTOCOL_VERSION {
        return Err(Error::UnsupportedProtocolVersion(
            sip.version(),
            frame::PROTOCOL_VERSION,
        ));
    }

    Ok(sip)
}

impl<Io> UnderlayTransport for Client<Io>
where
    Io: AsyncRead + AsyncWrite + Send,
{
    type Error = Error;

    async fn send(&self, packet_batch: impl BatchSendIter) -> Result<(), Self::Error> {
        for (ep, pkt) in packet_batch.batch_iter() {
            let Some(key) = ep.as_derp() else {
                tracing::warn!(?ep, "derp transport got wrong endpoint info type");
                continue;
            };

            for pkt in pkt {
                self.send_one(key, pkt.as_ref()).await?;
            }
        }

        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<Error = Self::Error> {
        [self
            .recv_one()
            .await
            .map(|(k, pkt)| (DynEndpoint::derp(k), [pkt]))]
    }
}

#[cfg(test)]
mod fuzz_test;

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn client(conn: tokio::io::DuplexStream) -> Client<tokio::io::DuplexStream> {
        let (read, write) = tokio::io::split(conn);
        Client {
            read_conn: Mutex::new(FramedRead::new(read, frame::Codec)),
            write_conn: Mutex::new(FramedWrite::new(write, frame::Codec)),
            pong: Default::default(),
            last_frame: watch::Sender::new(Instant::now()),
            addrs: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_server_is_noticed_even_if_recv_is_cancelled() {
        let (ours, _server) = tokio::io::duplex(1024);
        let client = client(ours);
        let started = Instant::now();

        let error = loop {
            // Cancel often, as a caller does that also sends.
            if let Ok(result) =
                tokio::time::timeout(Duration::from_secs(7), client.recv_one()).await
            {
                break result.unwrap_err();
            }
        };

        assert!(matches!(error, Error::ServerSilent), "{error}");
        assert_eq!(started.elapsed(), SERVER_SILENCE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_reads_nothing_does_not_hold_up_sending() {
        let (ours, _server) = tokio::io::duplex(1024);
        let client = client(ours);
        let started = Instant::now();
        let key = ts_keys::NodeKeyPair::random().public;
        let error = client.send_one(key, &[0; 4096]).await.unwrap_err();
        assert!(matches!(error, Error::ServerSilent), "{error}");
        assert_eq!(started.elapsed(), SEND_TIMEOUT);
    }

    /// A ping from the server, while a write is held up because the server reads nothing, doesn't hold up
    /// reading: a packet behind it arrives at once. The answer goes once the server reads again.
    #[tokio::test(start_paused = true)]
    async fn a_ping_doesnt_hold_up_reading_while_a_write_waits() {
        let (ours, server) = tokio::io::duplex(1024);
        let (mut from_us, mut to_us) = tokio::io::split(server);
        let client = std::sync::Arc::new(client(ours));
        let writer = {
            let client = client.clone();
            let key = ts_keys::NodeKeyPair::random().public;
            tokio::spawn(async move { client.send_one(key, &[0; 4096]).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;

        let raw_frame = |typ: FrameType, body: &[u8]| {
            let len = u32::try_from(body.len()).unwrap().to_be_bytes();
            [&[u8::from(typ)], &len[..], body].concat()
        };
        to_us
            .write_all(&raw_frame(FrameType::Ping, &[7; 8]))
            .await
            .unwrap();
        let packet = [&[1; 32][..], b"hello"].concat();
        to_us
            .write_all(&raw_frame(FrameType::RecvPacket, &packet))
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(1), client.recv_one()).await;
        let (_, packet) = received.expect("reading waited for the write").unwrap();
        assert_eq!(packet.as_ref(), b"hello");

        // The server reads again: the write, and then the answer.
        let mut written = vec![];
        let reader = tokio::spawn(async move {
            let mut buf = [0; 8192];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut from_us, &mut buf)
                    .await
                    .unwrap();
                written.extend_from_slice(&buf[..n]);
                let pong = raw_frame(FrameType::Pong, &[7; 8]);
                if written.windows(pong.len()).any(|w| w == pong) {
                    return;
                }
            }
        });
        writer.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("the answer was sent")
            .unwrap();
    }

    /// An idle server sends nothing else, and nobody else gets to know of them.
    #[tokio::test(start_paused = true)]
    async fn keep_alives_count_as_a_sign_of_life() {
        let (ours, mut server) = tokio::io::duplex(1024);
        let client = client(ours);
        let last_frame = client.last_frame();
        let started = Instant::now();
        let receiver = tokio::spawn(async move { client.recv_one().await.map(drop) });

        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(60)).await;
            #[allow(deprecated)]
            let keep_alive = [u8::from(FrameType::KeepAlive), 0, 0, 0, 0];
            server.write_all(&keep_alive).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(*last_frame.borrow() - started, Duration::from_secs(300));

        drop(server);
        assert!(receiver.await.unwrap().is_err());
        // It is still known when the connection is gone.
        assert_eq!(*last_frame.borrow() - started, Duration::from_secs(300));
    }

    #[tokio::test]
    async fn other_and_short_frames_are_skipped() {
        let (ours, mut server) = tokio::io::duplex(1 << 20);
        let client = client(ours);
        let raw_frame = |typ: u8, body: &[u8]| {
            let len = u32::try_from(body.len()).unwrap().to_be_bytes();
            [&[typ], &len[..], body].concat()
        };
        let types = 0..=u8::MAX;
        let recv_packet = u8::from(FrameType::RecvPacket);

        for typ in types {
            for len in [0, 1, 7, 8, 31, 32, 33, 60] {
                if typ != recv_packet || len < 32 {
                    let frame = raw_frame(typ, &vec![0xff; len]);
                    server.write_all(&frame).await.unwrap();
                }
            }
            let packet = [&[typ; 32][..], b"hello"].concat();
            let packet = raw_frame(recv_packet, &packet);
            server.write_all(&packet).await.unwrap();

            let (from, packet) = client.recv_one().await.unwrap();
            assert_eq!(
                from,
                NodePublicKey::from_bytes([typ; 32]),
                "after type {typ}"
            );
            assert_eq!(packet.as_ref(), b"hello");
        }
    }
}
