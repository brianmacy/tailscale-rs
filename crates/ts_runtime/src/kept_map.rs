//! The last network map from control, kept in a file ([`Config::kept_netmap_file`]) so that a node that starts
//! again reaches its peers and lets them in before control answers, and while control can't be reached.
//!
//! The file holds what control sent, as this node keeps it, and no private key. A kept map is used for at most
//! [`MAX_AGE`] after control was last heard, a map or a keepalive, and goes through the same checks as a map from
//! control: expired node keys, Tailnet Lock signatures, the packet filter.
//!
//! [`Config::kept_netmap_file`]: ts_control::Config::kept_netmap_file

use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
};

use jiff::{SignedDuration, Timestamp};
use ts_control::{DerpRegion, DnsConfig, Node, PeerUpdate, StateUpdate, UserProfile};
use ts_derp::RegionId;
use ts_keys::{MachinePublicKey, NodePublicKey};
use ts_packetfilter as pf;
use url::Url;

/// The version of the file's format. A file of another is not used.
const VERSION: u32 = 1;

/// How long after control was last heard a kept map is used.
pub(crate) const MAX_AGE: SignedDuration = SignedDuration::from_hours(24);

/// The network map as control has sent it so far, with its deltas applied.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Map {
    node: Option<Node>,
    peers: Vec<Node>,
    user_profiles: Vec<UserProfile>,
    derp: Option<Vec<(RegionId, DerpRegion)>>,
    dns_config: Option<DnsConfig>,
    exit_node_filtered_set: Option<Vec<String>>,
    /// The named rulesets of the packet filter. `None` if control has sent none, which lets nothing in.
    packet_filter: Option<BTreeMap<String, pf::Ruleset>>,
    tailnet_lock: Option<bool>,
    tailnet_lock_head: Option<String>,
}

impl Map {
    /// Takes in an update from control, before any check, as the runtime does.
    /// Whether it touched the map: anything but a keepalive does.
    pub(crate) fn apply(&mut self, update: &StateUpdate) -> bool {
        let touches = update.node.is_some()
            || update.peer_update.is_some()
            || !update.user_profiles.is_empty()
            || update.derp.is_some()
            || update.dns_config.is_some()
            || update.exit_node_filtered_set.is_some()
            || update.packetfilter.is_some()
            || update.tailnet_lock.is_some();
        if let Some(node) = &update.node {
            self.node = Some(node.clone());
        }
        match &update.peer_update {
            None => {}
            Some(PeerUpdate::Full(peers)) => self.peers = peers.clone(),
            Some(PeerUpdate::Delta {
                patch,
                upsert,
                remove,
            }) => {
                self.peers.retain(|peer| !remove.contains(&peer.id));
                for node in upsert {
                    match self.peers.iter_mut().find(|peer| peer.id == node.id) {
                        Some(peer) => *peer = node.clone(),
                        None => self.peers.push(node.clone()),
                    }
                }
                for update in patch {
                    if let Some(peer) = self.peers.iter_mut().find(|peer| peer.id == update.id) {
                        peer.apply_update(update);
                    }
                }
            }
        }
        for profile in &update.user_profiles {
            match self.user_profiles.iter_mut().find(|p| p.id == profile.id) {
                Some(known) => *known = profile.clone(),
                None => self.user_profiles.push(profile.clone()),
            }
        }
        if let Some(derp) = &update.derp {
            self.derp = Some(derp.iter().map(|(id, r)| (*id, r.clone())).collect());
        }
        if let Some(dns_config) = &update.dns_config {
            self.dns_config = Some(dns_config.clone());
        }
        if let Some(set) = &update.exit_node_filtered_set {
            self.exit_node_filtered_set = Some(set.clone());
        }
        if let Some((packet_filter, named)) = &update.packetfilter {
            let filter = self.packet_filter.get_or_insert_default();
            ts_packetfilter_state::apply_update(filter, packet_filter.clone(), named);
        }
        if update.tailnet_lock.is_some() {
            self.tailnet_lock = update.tailnet_lock;
            self.tailnet_lock_head = update.tailnet_lock_head.clone();
        }
        touches
    }

    /// The whole map as one update, as if control had sent it.
    pub(crate) fn to_update(&self) -> StateUpdate {
        // The filter is set in full: whatever was there before goes, and without one nothing passes.
        let mut named = BTreeMap::from([(pf::CLEAR_MAP_KEY.to_owned(), None)]);
        for (name, rules) in self.packet_filter.iter().flatten() {
            named.insert(name.clone(), Some(rules.clone()));
        }
        StateUpdate {
            node: self.node.clone(),
            peer_update: Some(PeerUpdate::Full(self.peers.clone())),
            user_profiles: self.user_profiles.clone(),
            derp: self
                .derp
                .as_ref()
                .map(|derp| derp.iter().cloned().collect()),
            dns_config: self.dns_config.clone(),
            exit_node_filtered_set: self.exit_node_filtered_set.clone(),
            packetfilter: Some((None, named)),
            tailnet_lock: self.tailnet_lock,
            tailnet_lock_head: self.tailnet_lock_head.clone(),
            ..Default::default()
        }
    }

    /// Until when the map may be used, if control was last heard at `heard`: a day, or until our node key expires.
    pub(crate) fn usable_until(&self, heard: Timestamp) -> Timestamp {
        let day = heard.checked_add(MAX_AGE).unwrap_or(Timestamp::MAX);
        let key = self.node.as_ref().and_then(|node| node.node_key_expiry);
        key.map_or(day, |key| key.min(day))
    }

    /// The peers that the map lets in, for the log.
    pub(crate) fn peers(&self) -> usize {
        self.peers.len()
    }
}

/// What the file is tied to: a file of another node or control server is not used.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Owner {
    pub control_url: Url,
    pub machine_key: MachinePublicKey,
    pub node_key: NodePublicKey,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct File {
    version: u32,
    #[serde(flatten)]
    owner: Owner,
    /// When control was last heard, a map or a keepalive, by this machine's clock.
    heard: Timestamp,
    map: Map,
}

/// Why a kept map is not used.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unused {
    #[error("there is none")]
    None,
    #[error("it can't be read: {0}")]
    Read(io::Error),
    #[error("it is not this user's, or others may read or change it")]
    Access,
    #[error("it is damaged: {0}")]
    Damaged(serde_json::Error),
    #[error("it is of version {0}, not {VERSION}")]
    Version(u32),
    /// The node has a new key or control server: the file is removed.
    #[error("it is of another node key, machine key or control server")]
    Other,
    #[error("control was last heard at {0}, more than a day ago or in the future")]
    TooOld(Timestamp),
    #[error("this node's key has expired")]
    Expired,
}

/// A kept map that may be used, and until when.
#[derive(Debug)]
pub(crate) struct Kept {
    pub map: Map,
    pub heard: Timestamp,
}

/// Reads the map kept in `path`, if it may be used by `owner` at `now`.
pub(crate) fn load(path: &Path, owner: &Owner, now: Timestamp) -> Result<Kept, Unused> {
    let bytes = match read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Unused::None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(Unused::Access),
        Err(e) => return Err(Unused::Read(e)),
    };
    parse(&bytes, owner, now)
}

/// Parses a kept map, and decides whether `owner` may use it at `now`.
pub(crate) fn parse(bytes: &[u8], owner: &Owner, now: Timestamp) -> Result<Kept, Unused> {
    #[derive(serde::Deserialize)]
    struct Versioned {
        version: u32,
    }
    let Versioned { version } = serde_json::from_slice(bytes).map_err(Unused::Damaged)?;
    if version != VERSION {
        return Err(Unused::Version(version));
    }
    let file: File = serde_json::from_slice(bytes).map_err(Unused::Damaged)?;
    if file.owner != *owner {
        return Err(Unused::Other);
    }
    // A clock that went back counts as too old: the map's age can't be told.
    let age = now.duration_since(file.heard);
    if age.is_negative() || age > MAX_AGE {
        return Err(Unused::TooOld(file.heard));
    }
    let node = file.map.node.as_ref();
    if node.is_some_and(|node| node.expired || node.node_key_expiry.is_some_and(|e| e <= now)) {
        return Err(Unused::Expired);
    }
    Ok(Kept {
        map: file.map,
        heard: file.heard,
    })
}

/// The file's bytes, if it is a plain file of this user that nobody else may read or change.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Not blocking either: a FIFO in its place would hold up the open until someone writes to it, before
        // it can be seen not to be a file.
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        options.custom_flags(flags.bits() as i32);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut bytes = vec![];
    io::Read::read_to_end(&mut file, &mut bytes)?;
    Ok(bytes)
}

/// The bytes of the file that keeps `map`, heard from control at `heard`.
pub(crate) fn serialize(owner: &Owner, heard: Timestamp, map: &Map) -> Vec<u8> {
    let file = File {
        version: VERSION,
        owner: owner.clone(),
        heard,
        map: map.clone(),
    };
    serde_json::to_vec(&file).expect("a map always serializes")
}

/// Writes `bytes` to `path` in one piece, readable only by this user: a crash leaves the old file or the new one.
pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let new = with_suffix(path, ".new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Removes the file, and one that was being written.
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    for path in [path.to_owned(), with_suffix(path, ".new")] {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

#[cfg(test)]
mod test {
    use super::*;

    fn owner() -> Owner {
        let keys = ts_keys::NodeState::generate();
        Owner {
            control_url: "https://control.example/".parse().unwrap(),
            machine_key: keys.machine_keys.public,
            node_key: keys.node_keys.public,
        }
    }

    fn node(id: i64) -> Node {
        Node {
            id,
            stable_id: ts_control::StableNodeId(format!("n{id}")),
            hostname: format!("node{id}"),
            capability_version: Default::default(),
            status: Default::default(),
            tailnet: None,
            node_capabilities: Default::default(),
            user_id: 1,
            tags: vec![],
            os: String::new(),
            os_version: String::new(),
            app: String::new(),
            tailnet_address: Default::default(),
            node_key: NodePublicKey::from_bytes([id as u8; 32]),
            node_key_expiry: None,
            expired: false,
            machine_key: None,
            disco_key: None,
            tailnet_lock_key_signature: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            peerapi_port: None,
            unsigned_peer_api_only: false,
        }
    }

    fn rules() -> pf::Ruleset {
        vec![pf::Rule {
            src: pf::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![pf::IpProto::TCP],
            dst: vec![pf::DstMatch {
                ports: 22..=22,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        }]
    }

    #[test]
    fn deltas_are_applied() {
        let mut map = Map::default();
        map.apply(&StateUpdate {
            node: Some(node(1)),
            peer_update: Some(PeerUpdate::Full(vec![node(2), node(3)])),
            packetfilter: Some((Some(rules()), Default::default())),
            ..Default::default()
        });
        let mut patched = ts_control::NodeUpdate {
            id: 3,
            ..Default::default()
        };
        patched.status = ts_control::NodeStatus::Online;
        map.apply(&StateUpdate {
            peer_update: Some(PeerUpdate::Delta {
                patch: vec![patched],
                upsert: vec![node(4)],
                remove: vec![2],
            }),
            ..Default::default()
        });
        let ids: Vec<_> = map.peers.iter().map(|peer| peer.id).collect();
        assert_eq!(ids, [3, 4]);
        assert_eq!(map.peers[0].status, ts_control::NodeStatus::Online);
        assert_eq!(map.node.as_ref().map(|node| node.id), Some(1));
        let filter = map.packet_filter.as_ref().unwrap();
        assert_eq!(filter.get(pf::DEFAULT_RULESET_NAME), Some(&rules()));

        // A keepalive changes nothing.
        let before = map.clone();
        assert!(
            !map.apply(&StateUpdate::default()),
            "a keepalive touches it"
        );
        assert_eq!(map, before);
    }

    #[test]
    fn the_update_replaces_everything() {
        let mut map = Map::default();
        map.apply(&StateUpdate {
            peer_update: Some(PeerUpdate::Full(vec![node(2)])),
            ..Default::default()
        });
        let update = map.to_update();
        assert!(matches!(&update.peer_update, Some(PeerUpdate::Full(peers)) if peers.len() == 1));
        // Without a filter from control, the update clears any and sets none: nothing passes.
        let (base, named) = update.packetfilter.unwrap();
        assert_eq!(base, None);
        assert_eq!(
            named,
            BTreeMap::from([(pf::CLEAR_MAP_KEY.to_owned(), None)])
        );
        let mut filter = BTreeMap::from([("old".to_owned(), rules())]);
        ts_packetfilter_state::apply_update(&mut filter, base, &named);
        assert!(filter.is_empty());
    }

    #[test]
    fn a_kept_map_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netmap.json");
        let owner = owner();
        let mut map = Map::default();
        map.apply(&StateUpdate {
            node: Some(node(1)),
            peer_update: Some(PeerUpdate::Full(vec![node(2)])),
            packetfilter: Some((Some(rules()), Default::default())),
            ..Default::default()
        });
        let heard = Timestamp::now();
        write(&path, &serialize(&owner, heard, &map)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let kept = load(&path, &owner, heard).unwrap();
        assert_eq!(kept.map, map);
        assert_eq!(kept.heard, heard);

        // Rewriting replaces it.
        write(&path, &serialize(&owner, heard, &Map::default())).unwrap();
        assert_eq!(load(&path, &owner, heard).unwrap().map, Map::default());

        remove(&path).unwrap();
        assert!(matches!(load(&path, &owner, heard), Err(Unused::None)));
        remove(&path).unwrap();
    }

    #[test]
    fn what_is_not_used() {
        let owner = owner();
        let heard = Timestamp::now();
        let bytes = serialize(&owner, heard, &Map::default());
        let hour = SignedDuration::from_hours(1);

        assert!(parse(&bytes, &owner, heard.checked_add(hour * 23).unwrap()).is_ok());
        assert!(matches!(
            parse(&bytes, &owner, heard.checked_add(hour * 25).unwrap()),
            Err(Unused::TooOld(_))
        ));
        // A clock that went back.
        assert!(matches!(
            parse(&bytes, &owner, heard.checked_sub(hour).unwrap()),
            Err(Unused::TooOld(_))
        ));
        assert!(matches!(
            parse(&bytes, &self::owner(), heard),
            Err(Unused::Other)
        ));
        let other_control = Owner {
            control_url: "https://other.example/".parse().unwrap(),
            ..owner.clone()
        };
        assert!(matches!(
            parse(&bytes, &other_control, heard),
            Err(Unused::Other)
        ));

        let mut text: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        text["version"] = 2.into();
        let bytes2 = serde_json::to_vec(&text).unwrap();
        assert!(matches!(
            parse(&bytes2, &owner, heard),
            Err(Unused::Version(2))
        ));
        assert!(matches!(
            parse(&bytes[..bytes.len() / 2], &owner, heard),
            Err(Unused::Damaged(_))
        ));

        let mut expired = node(1);
        expired.node_key_expiry = Some(heard.checked_sub(hour).unwrap());
        let map = Map {
            node: Some(expired),
            ..Default::default()
        };
        assert!(matches!(
            parse(&serialize(&owner, heard, &map), &owner, heard),
            Err(Unused::Expired)
        ));
    }

    #[test]
    fn a_map_is_used_for_a_day_or_until_our_key_expires() {
        let heard = HEARD;
        let mut map = Map::default();
        assert_eq!(map.usable_until(heard), heard.checked_add(MAX_AGE).unwrap());
        let mut ours = node(1);
        let soon = heard.checked_add(SignedDuration::from_hours(2)).unwrap();
        ours.node_key_expiry = Some(soon);
        map.node = Some(ours);
        assert_eq!(map.usable_until(heard), soon);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_may_read_is_not_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netmap.json");
        let owner = owner();
        let heard = Timestamp::now();
        write(&path, &serialize(&owner, heard, &Map::default())).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(load(&path, &owner, heard), Err(Unused::Access)));

        // Nor a link to one.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load(&link, &owner, heard).is_err());
    }

    /// The owner of the fuzz target's files: fixed, so that an input that failed fails again.
    fn fixed_owner() -> Owner {
        Owner {
            control_url: "https://control.example/".parse().unwrap(),
            machine_key: MachinePublicKey::from_bytes([1; 32]),
            node_key: NodePublicKey::from_bytes([2; 32]),
        }
    }

    const HEARD: Timestamp = Timestamp::constant(1_767_225_600, 0);

    /// Kept maps as this node writes them: empty, and with our node, peers, profiles, DNS and a filter.
    fn seeds() -> Vec<Vec<u8>> {
        let owner = fixed_owner();
        let mut map = Map::default();
        let mut seeds = vec![serialize(&owner, HEARD, &map)];
        map.apply(&StateUpdate {
            node: Some(node(1)),
            peer_update: Some(PeerUpdate::Full(vec![node(2), node(3)])),
            user_profiles: vec![UserProfile {
                id: 1,
                login_name: "alice@example.com".into(),
                display_name: Some("Alice".into()),
            }],
            dns_config: Some(DnsConfig {
                search_domains: vec!["example.ts.net".into()],
                magic_dns: true,
                ..Default::default()
            }),
            exit_node_filtered_set: Some(vec![".example.com".into()]),
            packetfilter: Some((Some(rules()), Default::default())),
            tailnet_lock: Some(true),
            tailnet_lock_head: Some("head".into()),
            ..Default::default()
        });
        seeds.push(serialize(&owner, HEARD, &map));
        seeds
    }

    /// Fuzz target for the kept map's file, which a start reads (see `ts_test_util::fuzz`): any input is used or
    /// refused, without a panic, and one that is used can be applied.
    #[test]
    fn fuzz_kept_map() {
        let owner = fixed_owner();
        let now = HEARD.checked_add(SignedDuration::from_hours(1)).unwrap();
        ts_test_util::fuzz::run(
            "kept_map",
            include_str!("../fuzz/kept_map.hex"),
            &seeds(),
            20_000,
            |bytes| {
                if let Ok(kept) = parse(bytes, &owner, now) {
                    let mut map = Map::default();
                    map.apply(&kept.map.to_update());
                    std::hint::black_box(map);
                }
            },
        );
    }

    #[test]
    fn the_seeds_are_used() {
        let now = HEARD.checked_add(SignedDuration::from_hours(1)).unwrap();
        for seed in seeds() {
            parse(&seed, &fixed_owner(), now).unwrap();
        }
    }
}
