//! Fuzz target (#35) for the netmap stream from control: length-prefixed JSON, read into state updates with their
//! peers, packet filter, capability grants and messages, and the same compressed with zstd (#36). See
//! `ts_test_util::fuzz`.

use futures_util::StreamExt;

use super::*;

/// Inputs made from the corpus and the seeds by each run of the test job.
const COUNT: usize = 20_000;

/// `json` as control sends it: its length first.
fn prefixed(json: &[u8]) -> Vec<u8> {
    let len = u32::try_from(json.len())
        .expect("a short message")
        .to_le_bytes();
    [&len[..], json].concat()
}

/// A whole netmap, each of its parts as a message of its own, and the changes that follow a first netmap: the
/// JSON alone.
fn messages() -> Vec<Vec<u8>> {
    let netmap = include_bytes!("../../../../ts_control_serde/tests/data/map_response.json");
    let whole: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(netmap).expect("a netmap");
    let mut messages = vec![netmap.to_vec()];
    for (key, value) in &whole {
        let part = serde_json::Value::Object([(key.clone(), value.clone())].into_iter().collect());
        messages.push(serde_json::to_vec(&part).expect("json"));
    }
    if let Some(node) = whole.get("Node") {
        messages.push(serde_json::to_vec(&serde_json::json!({ "Peers": [node] })).expect("json"));
    }
    messages.extend([
        br#"{"KeepAlive":true}"#.to_vec(),
        br#"{"PeersRemoved":[6523515364831089]}"#.to_vec(),
        br#"{"PeersChangedPatch":[{"NodeID":1,"DERPRegion":2,"Endpoints":["192.0.2.1:41641","[2001:db8::1]:41641"],"Online":true,"LastSeen":"2026-01-01T00:00:00Z"}]}"#.to_vec(),
        br#"{"Health":["something is wrong"],"DisplayMessages":{"a":{"Title":"t","Text":"x","Severity":"high"},"b":null}}"#.to_vec(),
        br#"{"PingRequest":{"URL":"https://example.com/ping","URLIsNoise":false,"Types":"disco","IP":"100.64.0.1"}}"#.to_vec(),
        br#"{"PopBrowserURL":"https://example.com/a"}"#.to_vec(),
    ]);
    messages
}

/// The messages as control sends them, and two in one stream.
fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<_> = messages().iter().map(|m| prefixed(m)).collect();
    seeds.push([seeds[1].clone(), seeds[seeds.len() - 1].clone()].concat());
    seeds
}

/// Reads `bytes` as the stream from control, to its end.
fn read(runtime: &tokio::runtime::Runtime, bytes: &[u8]) {
    runtime.block_on(async {
        let mut updates = core::pin::pin!(map_stream(bytes));
        while let Some(update) = updates.next().await {
            std::hint::black_box(update);
        }
    });
}

#[test]
fn fuzz_map_stream() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    ts_test_util::fuzz::run(
        "map_stream",
        include_str!("../../../fuzz/map_stream.hex"),
        &seeds(),
        COUNT,
        |bytes| read(&runtime, bytes),
    );
}

/// The JSON of one message, with its length put in front by the test: a change to the JSON is read as JSON, and
/// not lost to a length that no longer fits it.
#[test]
fn fuzz_map_response() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    ts_test_util::fuzz::run(
        "map_response",
        include_str!("../../../fuzz/map_response.hex"),
        &messages(),
        COUNT,
        |json| read(&runtime, &prefixed(json)),
    );
}

/// The messages compressed: by Go as control does, for the netmap, and by another encoder for all of them.
fn compressed_messages() -> Vec<Vec<u8>> {
    let mut compressed: Vec<_> = messages()
        .iter()
        .map(|json| {
            ruzstd::encoding::compress_to_vec(
                json.as_slice(),
                ruzstd::encoding::CompressionLevel::Fastest,
            )
        })
        .collect();
    compressed.push(
        include_bytes!("../../../../ts_control_serde/tests/data/map_response.json.zst").to_vec(),
    );
    compressed
}

/// One message compressed with zstd, with its length put in front by the test, so that the changes reach the
/// decoder and the JSON that it unpacks.
#[test]
fn fuzz_map_response_zstd() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    ts_test_util::fuzz::run(
        "map_response_zstd",
        include_str!("../../../fuzz/map_response_zstd.hex"),
        &compressed_messages(),
        COUNT,
        |compressed| read(&runtime, &prefixed(compressed)),
    );
}

#[test]
fn each_compressed_message_is_an_update() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    for (i, compressed) in compressed_messages().iter().enumerate() {
        let updates = runtime.block_on(map_stream(prefixed(compressed).as_slice()).count());
        assert_eq!(updates, 1, "compressed message {i}");
    }
}

#[test]
fn each_seed_is_an_update() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    for (i, seed) in seeds().iter().enumerate() {
        let updates = runtime.block_on(map_stream(seed.as_slice()).count());
        assert!(updates >= 1, "seed {i} is no update");
    }
}
