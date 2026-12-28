//! The server's side of a DERP connection, for tests, without TLS.

use crypto_box::{
    SalsaBox, SecretKey,
    aead::{Aead, AeadCore, OsRng},
};
use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    net::{TcpListener, TcpStream},
};
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_derp::frame::{Body, ClientInfo, Codec, Magic, RawFrame, ServerInfo, ServerKey};
use ts_http_util::ConnAddrs;
use ts_keys::{DerpServerPublicKey, NodeKeyPair};
use zerocopy::{Immutable, IntoBytes};

/// The server's end of a connection with one node.
pub struct ServerEnd<Io = TcpStream> {
    /// The frames that the node sends.
    pub frames: FramedRead<ReadHalf<Io>, Codec>,
    to_node: FramedWrite<WriteHalf<Io>, Codec>,
}

impl<Io: AsyncRead + AsyncWrite> ServerEnd<Io> {
    /// Sends the node a frame.
    pub async fn send(&mut self, frame: &(impl Body + IntoBytes + Immutable), payload: &[u8]) {
        let raw = RawFrame::from_body(frame, payload.len()).unwrap();
        self.to_node.send((raw, payload)).await.unwrap();
    }

    /// Its two halves: what the node sends, and the way to send it frames.
    pub fn split(self) -> (FramedRead<ReadHalf<Io>, Codec>, ToNode<Io>) {
        (self.frames, ToNode(self.to_node))
    }

    async fn accept(conn: Io) -> Self {
        let (from_node, to_node) = tokio::io::split(conn);
        let mut server = Self {
            frames: FramedRead::new(from_node, Codec),
            to_node: FramedWrite::new(to_node, Codec),
        };
        let key = SecretKey::generate(&mut OsRng);
        let hello = ServerKey {
            magic: Magic::MAGIC,
            key: DerpServerPublicKey::from_bytes(key.public_key().to_bytes()),
        };
        server.send(&hello, &[]).await;
        let info = server.frames.next().await.unwrap().unwrap();
        let (&ClientInfo { key: node, .. }, _) = info.get().as_type().unwrap();
        let sealed = SalsaBox::new(&node.to_crypto_box(), &key);
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let payload = sealed.encrypt(&nonce, &br#"{"version":2}"#[..]).unwrap();
        let info = ServerInfo {
            nonce: nonce.into(),
        };
        server.send(&info, &payload).await;
        server
    }
}

/// The half of a [`ServerEnd`] that sends the node frames.
pub struct ToNode<Io = TcpStream>(FramedWrite<WriteHalf<Io>, Codec>);

impl<Io: AsyncRead + AsyncWrite> ToNode<Io> {
    /// Sends the node a frame.
    pub async fn send(
        &mut self,
        frame: &(impl Body + IntoBytes + Immutable),
        payload: &[u8],
    ) -> std::io::Result<()> {
        let raw = RawFrame::from_body(frame, payload.len()).unwrap();
        self.0.send((raw, payload)).await
    }
}

/// Makes a DERP connection from the two ends of any other.
pub async fn handshake<Io: AsyncRead + AsyncWrite>(
    keys: &NodeKeyPair,
    node: Io,
    server: Io,
) -> (ts_derp::Client<Io>, ServerEnd<Io>) {
    let client = ts_derp::Client::handshake(node, keys);
    let (client, server) = tokio::join!(client, ServerEnd::accept(server));
    (client.unwrap(), server)
}

/// A node's connection to a DERP server on the loopback, and the server's end of it.
pub async fn connect(keys: &NodeKeyPair) -> (ts_derp::Client<TcpStream>, ServerEnd) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = [listener.local_addr().unwrap()];
    let conn = ts_http_util::connect_tcp_to(&to).await.unwrap();
    let addrs = ConnAddrs::of(&conn).unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let (client, server) = handshake(keys, conn, accepted).await;
    (client.with_addrs(addrs), server)
}
