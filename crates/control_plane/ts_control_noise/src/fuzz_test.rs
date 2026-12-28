//! Fuzz targets (#35) for what comes from control over the Noise channel: the handshake's response and the records
//! after it. See `ts_test_util::fuzz`.

use bytes::BytesMut;
use tokio::io::AsyncReadExt;
use tokio_util::codec::{Decoder, Encoder};
use ts_keys::{Export, MachineKeyPair, MachinePrivateKey};

use crate::{Codec, Handshake, Header, MessageType, Rx, Tx};

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

/// The key of the records from control, fixed so that the corpus can hold sealed records.
const KEY: [u8; 32] = [0x35; 32];

fn frame(typ: MessageType, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a short body");
    let header = Header {
        typ,
        len: len.into(),
    };
    [zerocopy::IntoBytes::as_bytes(&header), body].concat()
}

/// Records as control seals them, one after another, an error message and one of a type we don't take.
fn record_seeds() -> Vec<Vec<u8>> {
    let mut sealed = BytesMut::new();
    let mut tx = Codec::<Tx>::from(chacha20poly1305::Key::from(KEY));
    for payload in [&b"HTTP/2 preface"[..], &[], &[7; 2000]] {
        tx.encode(payload, &mut sealed).expect("sealed");
    }
    let sealed = sealed.to_vec();
    let first = sealed[..size_of::<Header>() + 14 + 16].to_vec();
    vec![
        first.clone(),
        sealed,
        [
            frame(MessageType::Error, b"you are not allowed"),
            first.clone(),
        ]
        .concat(),
        frame(MessageType::Initiation, &[0; 5]),
    ]
}

/// Reads `bytes` as records from control, as the connection's codec does, until it waits for more or fails.
fn read_records(bytes: &[u8]) {
    let mut rx = Codec::<Rx>::from(chacha20poly1305::Key::from(KEY));
    let mut buf = BytesMut::from(bytes);
    for _ in 0..=bytes.len() {
        match rx.decode(&mut buf) {
            Ok(Some(record)) => std::hint::black_box(record),
            Ok(None) | Err(_) => break,
        };
    }
}

/// Reads `bytes` as control's answer to our handshake and what follows it.
fn handshake(runtime: &tokio::runtime::Runtime, bytes: &[u8]) {
    let ours = MachineKeyPair::from(Export::<MachinePrivateKey>::from_bytes([0x35; 32]).import());
    let control = Export::<MachinePrivateKey>::from_bytes([0x53; 32])
        .import()
        .public_key();
    let (handshake, _initiation) = Handshake::initialize(
        "fuzz",
        &ours,
        &control,
        ts_capabilityversion::CapabilityVersion::default(),
    );
    runtime.block_on(async {
        if let Ok(mut io) = handshake.complete(bytes, &ours).await {
            let mut rest = Vec::new();
            std::hint::black_box(io.read_to_end(&mut rest).await.is_ok());
        }
    });
}

#[test]
fn fuzz_control_records() {
    ts_test_util::fuzz::run(
        "control_records",
        include_str!("../fuzz/control_records.hex"),
        &record_seeds(),
        COUNT,
        read_records,
    );
}

#[test]
fn fuzz_control_handshake() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let response = frame(
        MessageType::Response,
        &[3; ts_noise::ik::ReceivedHandshake::RESP_SIZE],
    );
    let seeds = [
        response.clone(),
        [response, record_seeds()[1].clone()].concat(),
    ];
    ts_test_util::fuzz::run(
        "control_handshake",
        include_str!("../fuzz/control_handshake.hex"),
        &seeds,
        COUNT,
        |bytes| handshake(&runtime, bytes),
    );
}
