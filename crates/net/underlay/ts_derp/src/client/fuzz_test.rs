//! Fuzz targets (#35) for what a DERP server sends: its frames, read by the client's own receive loop, and the
//! handshake's server key and sealed server info. See `ts_test_util::fuzz`.

use tokio::io::AsyncWriteExt;
use ts_keys::{DerpServerPublicKey, Export, NodeKeyPair, NodePrivateKey};
use zerocopy::IntoBytes;

use super::*;
use crate::frame::{Magic, ServerInfoPayload};

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

/// Our keys and the server's, fixed so that the corpus can hold sealed server info. A server's key is an X25519
/// key like a node's.
fn keys() -> (NodeKeyPair, NodePrivateKey) {
    let node: NodePrivateKey = Export::from_bytes([0x35; 32]).import();
    (
        NodeKeyPair::from(node),
        Export::from_bytes([0x53; 32]).import(),
    )
}

fn server_public() -> DerpServerPublicKey {
    let key: [u8; 32] = keys()
        .1
        .public_key()
        .as_bytes()
        .try_into()
        .expect("32 bytes");
    DerpServerPublicKey::from_bytes(key)
}

fn raw_frame(typ: FrameType, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len())
        .expect("a short body")
        .to_be_bytes();
    [&[u8::from(typ)], &len[..], body].concat()
}

/// The server's info, as JSON, sealed for us: the body of its frame.
fn server_info(json: &[u8]) -> Vec<u8> {
    let (node, server) = keys();
    let cbox = crypto_box::SalsaBox::new(&node.public.to_crypto_box(), &server.to_crypto_box());
    let nonce = [7; 24];
    let sealed = cbox.encrypt(&nonce.into(), json).expect("sealed");
    [&nonce[..], &sealed].concat()
}

/// A frame of each type that a server sends, and two in one read.
fn frame_seeds() -> Vec<Vec<u8>> {
    let peer = [1; 32];
    let server_key = [Magic::MAGIC.as_bytes(), server_public().as_bytes()].concat();
    let info = server_info(
        br#"{"version":2,"tokenBucketBytesPerSecond":100000,"tokenBucketBytesBurst":200000}"#,
    );
    let present = [
        &peer[..],
        &[0; 10],
        &[0xff, 0xff, 192, 0, 2, 1],
        &[0x1e, 0x61],
        &[0],
    ]
    .concat();
    let mut seeds = vec![
        raw_frame(FrameType::ServerKey, &server_key),
        raw_frame(FrameType::ServerInfo, &info),
        raw_frame(FrameType::Ping, &[7; 8]),
        raw_frame(FrameType::Pong, &[7; 8]),
        raw_frame(FrameType::RecvPacket, &[&peer[..], b"hello"].concat()),
        raw_frame(FrameType::PeerGone, &[&peer[..], &[1]].concat()),
        raw_frame(FrameType::PeerPresent, &present),
        raw_frame(FrameType::Health, b"no mesh key"),
        raw_frame(FrameType::Health, b""),
        raw_frame(FrameType::Restarting, &[0, 0, 0x03, 0xe8, 0, 0, 0x27, 0x10]),
        // KeepAlive, which is deprecated.
        vec![0x06, 0, 0, 0, 0],
    ];
    seeds.push([&[0x7f, 0, 0, 0, 1, 0][..], &seeds[4]].concat());
    seeds.push([seeds[2].clone(), seeds[4].clone()].concat());
    seeds
}

/// Reads `bytes` as a server's stream: first as the client's receive loop does, through to its end, and then each
/// frame as the handshake does.
fn receive(runtime: &tokio::runtime::Runtime, bytes: &[u8]) {
    runtime.block_on(async {
        let (ours, server) = tokio::io::duplex(1 << 20);
        let (read, write) = tokio::io::split(ours);
        let client = Client {
            read_conn: Mutex::new(FramedRead::new(read, frame::Codec)),
            write_conn: Mutex::new(FramedWrite::new(write, frame::Codec)),
            pong: Default::default(),
            last_frame: watch::Sender::new(Instant::now()),
            addrs: None,
        };
        let (_from_us, mut to_us) = tokio::io::split(server);
        to_us.write_all(bytes).await.expect("room in the pipe");
        to_us.shutdown().await.expect("the end of the stream");
        drop(to_us);
        while let Ok((_, packet)) = client.recv_one().await {
            std::hint::black_box(packet);
        }
    });

    let (node, _) = keys();
    let mut rest = bytes;
    while let Ok((frame, after)) = RawFrame::parse(rest) {
        rest = after;
        if let Some((key, _)) = frame.as_type::<ServerKey>()
            && key.validate().is_ok()
        {
            std::hint::black_box(make_clientinfo(&node, &key.key).is_ok());
        }
        if let Some((info, payload)) = frame.as_type::<ServerInfo>() {
            let key = ServerKey {
                magic: Magic::MAGIC,
                key: server_public(),
            };
            if let Ok(info) = decrypt_server_info(&node, &key, info, payload) {
                std::hint::black_box((
                    info.token_bucket_bytes_per_second(),
                    info.token_bucket_bytes_burst(),
                ));
            }
        }
        if let Some((gone, _)) = frame.as_type::<PeerGone>() {
            std::hint::black_box(gone.reason().is_ok());
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

#[test]
fn fuzz_derp_frames() {
    let runtime = runtime();
    ts_test_util::fuzz::run(
        "derp_frames",
        include_str!("../../fuzz/derp_frames.hex"),
        &frame_seeds(),
        COUNT,
        |bytes| receive(&runtime, bytes),
    );
}

#[test]
fn fuzz_derp_server_info() {
    let runtime = runtime();
    let seeds = [
        br#"{"version":2}"#.to_vec(),
        br#"{"version":-1,"tokenBucketBytesBurst":-5}"#.to_vec(),
    ];
    ts_test_util::fuzz::run(
        "derp_server_info",
        include_str!("../../fuzz/derp_server_info.hex"),
        &seeds,
        COUNT,
        |json| {
            receive(
                &runtime,
                &raw_frame(FrameType::ServerInfo, &server_info(json)),
            )
        },
    );
}

#[test]
fn the_seeds_are_what_the_client_takes() {
    let (node, _) = keys();
    let seeds = frame_seeds();
    let (frame, _) = RawFrame::parse(&seeds[0]).expect("a frame");
    let (key, _) = frame.as_type::<ServerKey>().expect("a server key");
    key.validate().expect("valid");
    assert_eq!(key.key, server_public());
    let (frame, _) = RawFrame::parse(&seeds[1]).expect("a frame");
    let (info, payload) = frame.as_type::<ServerInfo>().expect("server info");
    let info: ServerInfoPayload = decrypt_server_info(&node, key, info, payload).expect("opens");
    assert_eq!(info.token_bucket_bytes_burst(), Some(200_000));
}
