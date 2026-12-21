//! Checks against what Go's `tka` package does, recorded in `fixtures/go_vectors.json`: updates
//! and node-key signatures that Go wrote, the chains Go worked out from them, and Go's answers.
//! Only whether Go accepted is compared, not the wording of its errors.

use std::collections::BTreeMap;

use serde::Deserialize;
use ts_tka::{
    Aum, AumHash, Authority, Chonk, DirChonk, KEY_25519, Key, MemChonk, NodeKeySignature, State,
    SyncOffer,
};

#[derive(Deserialize)]
struct Vectors {
    aums: Vec<AumVector>,
    chains: Vec<ChainVector>,
    inform: Vec<InformVector>,
    sigs: Vec<SigVector>,
    ed25519: Vec<EdVector>,
    disablement_kdf: Vec<KdfVector>,
    sync: Vec<SyncVector>,
}

#[derive(Deserialize)]
struct AumVector {
    name: String,
    cbor: String,
    decode_ok: bool,
    reencoded: Option<String>,
    hash: Option<String>,
    sig_hash: Option<String>,
    valid: bool,
}

#[derive(Deserialize)]
struct JKey {
    kind: u8,
    votes: u64,
    public: String,
    meta: Option<BTreeMap<String, String>>,
}

#[derive(Debug, PartialEq)]
struct JState {
    keys: Vec<(u8, u64, String, BTreeMap<String, String>)>,
    disablement: Vec<String>,
    state_id1: u64,
    state_id2: u64,
}

#[derive(Deserialize)]
struct RawState {
    keys: Vec<JKey>,
    disablement: Vec<String>,
    state_id1: u64,
    state_id2: u64,
}

impl From<RawState> for JState {
    fn from(s: RawState) -> JState {
        JState {
            keys: s
                .keys
                .into_iter()
                .map(|k| (k.kind, k.votes, k.public, k.meta.unwrap_or_default()))
                .collect(),
            disablement: s.disablement,
            state_id1: s.state_id1,
            state_id2: s.state_id2,
        }
    }
}

fn jstate(state: &State) -> JState {
    JState {
        keys: state
            .keys()
            .iter()
            .map(|k| {
                (
                    k.kind,
                    k.votes,
                    hex::encode(k.public.as_deref().unwrap_or_default()),
                    k.meta.clone().unwrap_or_default(),
                )
            })
            .collect(),
        disablement: state
            .disablement_values
            .iter()
            .flatten()
            .map(hex::encode)
            .collect(),
        state_id1: state.state_id1,
        state_id2: state.state_id2,
    }
}

#[derive(Deserialize)]
struct ChainVector {
    name: String,
    aums: Option<Vec<String>>,
    last_active_ancestor: Option<String>,
    ok: bool,
    head: Option<String>,
    oldest: Option<String>,
    state: Option<RawState>,
}

#[derive(Deserialize)]
struct InformStep {
    updates: Vec<String>,
    ok: bool,
    head: String,
    state: RawState,
}

#[derive(Deserialize)]
struct InformVector {
    name: String,
    genesis: String,
    bootstrap_ok: bool,
    steps: Option<Vec<InformStep>>,
}

#[derive(Deserialize)]
struct SigVector {
    name: String,
    keys: Vec<JKey>,
    node_key: String,
    sig: String,
    decode_ok: bool,
    reencoded: Option<String>,
    sig_hash: Option<String>,
    ok: bool,
    prev_keys: Option<Vec<String>>,
    initial_kind: Option<u8>,
    initial_wrapping: Option<String>,
    has_details: bool,
}

#[derive(Deserialize)]
struct EdVector {
    name: String,
    #[serde(rename = "pub")]
    public: String,
    msg: String,
    sig: String,
    zip215: bool,
    std: bool,
}

#[derive(Deserialize)]
struct KdfVector {
    secret: String,
    kdf: String,
}

#[derive(Deserialize)]
struct OfferVector {
    head: String,
    ancestors: Vec<String>,
}

#[derive(Deserialize)]
struct SyncVector {
    name: String,
    local_aums: Vec<String>,
    local_offer: OfferVector,
    remote_offer: OfferVector,
    ok: bool,
    missing: Vec<String>,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/go_vectors.json")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn aum(s: &str) -> Aum {
    Aum::decode(&unhex(s)).unwrap()
}

fn key(k: &JKey) -> Key {
    Key {
        kind: k.kind,
        votes: k.votes,
        public: Some(unhex(&k.public)),
        meta: k.meta.clone(),
    }
}

fn offer(o: &OfferVector) -> SyncOffer {
    SyncOffer {
        head: AumHash::parse(&o.head).unwrap(),
        ancestors: o
            .ancestors
            .iter()
            .map(|a| AumHash::parse(a).unwrap())
            .collect(),
    }
}

fn mem_with(aums: &[String]) -> MemChonk {
    let mut chonk = MemChonk::default();
    let aums: Vec<Aum> = aums.iter().map(|a| aum(a)).collect();
    chonk.commit_verified(&aums).unwrap();
    chonk
}

#[test]
fn aums_decode_encode_hash_and_validate_as_in_go() {
    let v = vectors();
    assert!(v.aums.len() > 40);
    for vector in &v.aums {
        let name = &vector.name;
        let decoded = Aum::decode(&unhex(&vector.cbor));
        assert_eq!(decoded.is_ok(), vector.decode_ok, "{name}: {decoded:?}");
        let Ok(decoded) = decoded else { continue };
        assert_eq!(
            hex::encode(decoded.encode()),
            *vector.reencoded.as_ref().unwrap(),
            "{name}"
        );
        assert_eq!(
            decoded.hash().to_string(),
            *vector.hash.as_ref().unwrap(),
            "{name}"
        );
        assert_eq!(
            hex::encode(decoded.sig_hash()),
            *vector.sig_hash.as_ref().unwrap(),
            "{name}"
        );
        assert_eq!(
            decoded.static_validate().is_ok(),
            vector.valid,
            "{name}: {:?}",
            decoded.static_validate()
        );
    }
}

#[test]
fn chains_open_as_in_go() {
    for vector in vectors().chains {
        let name = &vector.name;
        let mut chonk = mem_with(vector.aums.as_deref().unwrap_or_default());
        if let Some(ancestor) = &vector.last_active_ancestor {
            chonk
                .set_last_active_ancestor(AumHash::parse(ancestor).unwrap())
                .unwrap();
        }
        let authority = Authority::open(&chonk);
        assert_eq!(authority.is_ok(), vector.ok, "{name}: {authority:?}");
        let Ok(authority) = authority else { continue };
        assert_eq!(authority.head().to_string(), vector.head.unwrap(), "{name}");
        assert_eq!(
            jstate(authority.state()),
            JState::from(vector.state.unwrap()),
            "{name}"
        );
        // The oldest update is the last ancestor of the sync offer.
        let offer = authority.sync_offer(&chonk).unwrap();
        assert_eq!(
            offer.ancestors.last().unwrap().to_string(),
            vector.oldest.unwrap(),
            "{name}"
        );
    }
}

/// Run the inform vectors on `chonk`, which must be empty.
fn run_inform(vector: &InformVector, chonk: &mut dyn Chonk) {
    let name = &vector.name;
    let authority = Authority::bootstrap(chonk, &aum(&vector.genesis));
    assert_eq!(
        authority.is_ok(),
        vector.bootstrap_ok,
        "{name}: {authority:?}"
    );
    let Ok(mut authority) = authority else { return };
    for (i, step) in vector.steps.iter().flatten().enumerate() {
        let updates: Vec<Aum> = step.updates.iter().map(|u| aum(u)).collect();
        let result = authority.inform(chonk, &updates);
        assert_eq!(result.is_ok(), step.ok, "{name} step {i}: {result:?}");
        assert_eq!(authority.head().to_string(), step.head, "{name} step {i}");
        let want = JState::from(RawState {
            keys: step.state.keys.iter().map(clone_jkey).collect(),
            disablement: step.state.disablement.clone(),
            state_id1: step.state.state_id1,
            state_id2: step.state.state_id2,
        });
        assert_eq!(jstate(authority.state()), want, "{name} step {i}");
    }
}

fn clone_jkey(k: &JKey) -> JKey {
    JKey {
        kind: k.kind,
        votes: k.votes,
        public: k.public.clone(),
        meta: k.meta.clone(),
    }
}

#[test]
fn updates_are_accepted_and_refused_as_in_go() {
    for vector in vectors().inform {
        run_inform(&vector, &mut MemChonk::default());
    }
}

#[test]
fn a_chain_on_disk_survives_reopening() {
    for vector in vectors().inform {
        let dir = tempfile::tempdir().unwrap();
        let mut chonk = DirChonk::open(dir.path()).unwrap();
        run_inform(&vector, &mut chonk);
        if !vector.bootstrap_ok {
            continue;
        }
        let in_memory = {
            let mut mem = MemChonk::default();
            run_inform(&vector, &mut mem);
            Authority::open(&mem).unwrap()
        };
        let reopened = DirChonk::open(dir.path()).unwrap();
        let authority = Authority::open(&reopened).unwrap();
        assert_eq!(authority.head(), in_memory.head(), "{}", vector.name);
        assert_eq!(authority.state(), in_memory.state(), "{}", vector.name);
    }
}

#[test]
fn node_key_signatures_verify_as_in_go() {
    let v = vectors();
    assert!(v.sigs.len() > 25);
    for vector in v.sigs {
        let name = &vector.name;
        let raw = unhex(&vector.sig);
        let decoded = NodeKeySignature::decode(&raw);
        assert_eq!(decoded.is_ok(), vector.decode_ok, "{name}: {decoded:?}");
        if let Ok(decoded) = &decoded {
            assert_eq!(
                hex::encode(decoded.encode()),
                vector.reencoded.unwrap(),
                "{name}"
            );
            assert_eq!(
                hex::encode(decoded.sig_hash()),
                vector.sig_hash.unwrap(),
                "{name}"
            );
        }
        let state = State {
            keys: Some(vector.keys.iter().map(key).collect()),
            ..State::default()
        };
        let node_key = unhex(&vector.node_key);
        let node_key: [u8; 32] = node_key[2..].try_into().unwrap();
        let result = ts_tka::node_key_authorized(&state, &node_key, &raw);
        assert_eq!(result.is_ok(), vector.ok, "{name}: {result:?}");
        let details = result.ok().flatten();
        assert_eq!(details.is_some(), vector.has_details, "{name}");
        if let Some(details) = details {
            let prev: Vec<String> = details.prev_node_keys.iter().map(hex::encode).collect();
            assert_eq!(prev, vector.prev_keys.unwrap_or_default(), "{name}");
            assert_eq!(Some(details.initial.kind.0), vector.initial_kind, "{name}");
            assert_eq!(
                hex::encode(&details.initial.wrapping_pubkey),
                vector.initial_wrapping.unwrap_or_default(),
                "{name}"
            );
        }
    }
}

#[test]
fn ed25519_edge_cases_match_go() {
    for vector in vectors().ed25519 {
        let public: [u8; 32] = unhex(&vector.public).try_into().unwrap();
        let (msg, sig) = (unhex(&vector.msg), unhex(&vector.sig));
        assert_eq!(
            ts_tka::ed25519::verify_zip215(&public, &msg, &sig),
            vector.zip215,
            "{} zip215",
            vector.name
        );
        assert_eq!(
            ts_tka::ed25519::verify_std(&public, &msg, &sig),
            vector.std,
            "{} std",
            vector.name
        );
    }
}

#[test]
fn disablement_kdf_matches_go() {
    for vector in vectors().disablement_kdf {
        assert_eq!(
            hex::encode(ts_tka::disablement_kdf(&unhex(&vector.secret))),
            vector.kdf
        );
    }
}

#[test]
fn disablement_secrets_are_checked() {
    let v = vectors();
    let genesis = &v
        .inform
        .iter()
        .find(|i| i.name == "linear")
        .unwrap()
        .genesis;
    let mut chonk = MemChonk::default();
    let authority = Authority::bootstrap(&mut chonk, &aum(genesis)).unwrap();
    assert!(authority.valid_disablement(b"secret-one"));
    assert!(authority.valid_disablement(b"secret-two"));
    assert!(!authority.valid_disablement(b"secret-three"));
    assert!(!authority.valid_disablement(b""));
}

#[test]
fn sync_offers_and_missing_updates_match_go() {
    let v = vectors();
    assert_eq!(v.sync.len(), 16);
    for vector in v.sync {
        let name = &vector.name;
        let chonk = mem_with(&vector.local_aums);
        let authority = Authority::open(&chonk).unwrap();
        assert_eq!(
            authority.sync_offer(&chonk).unwrap(),
            offer(&vector.local_offer),
            "{name}"
        );
        let missing = authority.missing_aums(&chonk, &offer(&vector.remote_offer));
        assert_eq!(missing.is_ok(), vector.ok, "{name}: {missing:?}");
        let missing: Vec<String> = missing
            .unwrap_or_default()
            .iter()
            .map(|a| a.hash().to_string())
            .collect();
        assert_eq!(missing, vector.missing, "{name}");
    }
}

#[test]
fn keys_of_other_kinds_cannot_sign() {
    let key = Key {
        kind: KEY_25519 + 1,
        votes: 1,
        public: Some(vec![0; 32]),
        meta: None,
    };
    assert!(key.static_validate().is_err());
    assert!(key.id().is_err());
}
