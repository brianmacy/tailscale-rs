//! Tailnet Lock on this node: keeping the chain of updates in step with control, and leaving out
//! peers whose node keys are not signed by a key that the chain trusts (Go:
//! `ipn/ipnlocal/tailnet-lock.go`).
//!
//! Every subscriber of [`StateUpdate`](ts_control::StateUpdate) sees peers only after this has
//! filtered them: [`TailnetLock::filter`] rewrites each update so that the peers it adds, changes
//! and removes leave the subscribers with only the peers that pass.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
    time::Duration,
};

use tokio::sync::Mutex;
use ts_control::{Node, NodeId, PeerUpdate, StableNodeId, client::HttpConn};
use ts_keys::NodePublicKey;
use ts_tka::{Aum, AumHash, Authority, Chonk, DirChonk, RotationDetails, SigKind};

/// The node capability with which control says that this node may use Tailnet Lock.
const CAP_TAILNET_LOCK: &str = "https://tailscale.com/cap/tailnet-lock";

/// How long to wait for control to answer one request.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// A key that the tailnet's Tailnet Lock trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// The ed25519 public key.
    pub public: Vec<u8>,
    /// The weight of its signatures.
    pub votes: u64,
    /// Its metadata, such as a name.
    pub meta: BTreeMap<String, String>,
}

/// A peer that control sent but that this node leaves out, because Tailnet Lock does not let it
/// in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredPeer {
    /// The peer's node ID.
    pub id: NodeId,
    /// The peer's stable ID.
    pub stable_id: StableNodeId,
    /// The peer's name.
    pub hostname: String,
    /// The peer's node key.
    pub node_key: NodePublicKey,
    /// Why it is left out.
    pub reason: String,
}

/// What Tailnet Lock is doing on this node.
#[derive(Debug, Clone, PartialEq, Eq, Default, kameo::Reply)]
pub struct TailnetLockState {
    /// Whether this node checks peers' signatures: Tailnet Lock is on, and this node has the
    /// chain of the tailnet's authority, or is on and leaving out every peer because it can't
    /// check them (see [`problem`](Self::problem)).
    pub enabled: bool,
    /// The hash of the last update of the chain, in base32 as control writes it.
    pub head: Option<String>,
    /// The keys that the chain trusts.
    pub trusted_keys: Vec<TrustedKey>,
    /// Peers that control sent but that are left out.
    pub filtered_peers: Vec<FilteredPeer>,
    /// Whether this node's own key is not signed, so that peers that check leave this node out.
    pub locked_out: bool,
    /// Why Tailnet Lock is on but this node has no chain to check peers against. Every peer that
    /// needs a signature is left out until that is put right.
    pub problem: Option<String>,
    /// This node's own Tailnet Lock key (Go: `NetworkLockStatus.PublicKey`), sent to control as
    /// `NLKey`. A signing node names it as the rotation key when it signs this node
    /// (`tailscale lock sign nodekey:... tlpub:...`), so that this node can keep its signature
    /// when its node key changes.
    pub public_key: ts_keys::NetworkLockPublicKey,
}

/// An authority, and where its chain is kept.
struct Tka {
    authority: Authority,
    storage: Box<dyn Chonk + Send + Sync>,
}

enum Lock {
    Off,
    On(Box<Tka>),
    /// On, but without a chain to check against: every peer that needs a signature is left out.
    Unusable {
        reason: String,
        /// Whether there was a chain on disk that could not be opened. Then control cannot turn the
        /// lock off either, as the disablement secret cannot be checked.
        had_chain: bool,
    },
}

/// The result of checking one peer, kept while what it was worked out from stays the same.
#[derive(Clone)]
struct Verdict {
    node_key: NodePublicKey,
    signature: Option<Vec<u8>>,
    head: AumHash,
    result: Result<Option<RotationDetails>, String>,
}

/// Tailnet Lock's state on this node, which outlives restarts of the control runner.
pub(crate) struct TailnetLock {
    dir: Option<PathBuf>,
    /// The head of control's chain, as it said last.
    pub(crate) control_head: Option<String>,
    lock: Lock,
    /// The peers as control sent them.
    peers: BTreeMap<NodeId, Node>,
    /// The peers that subscribers have been told of.
    shown: BTreeSet<NodeId>,
    filtered: BTreeMap<NodeId, FilteredPeer>,
    verdicts: BTreeMap<NodeId, Verdict>,
    locked_out: bool,
    /// The addresses of the PeerAPI-only peers, as subscribers were last told of them.
    peer_api_only: Option<BTreeSet<IpAddr>>,
    /// Whether control said last that the tailnet is locked.
    wanted: bool,
}

fn key_bytes(key: &NodePublicKey) -> [u8; 32] {
    key.to_x25519_dalek().to_bytes()
}

/// The connection to control, for the requests of a sync.
pub(crate) struct Control {
    pub(crate) node_key: NodePublicKey,
    pub(crate) url: url::Url,
    pub(crate) conn: HttpConn,
}

impl TailnetLock {
    /// Tailnet Lock as it was left in `dir`, if there is a chain there (Go: `initTKALocked`).
    pub(crate) fn open(dir: Option<PathBuf>) -> Self {
        let lock = match &dir {
            Some(dir) if dir.exists() => match DirChonk::open(dir.clone()) {
                Ok(storage) if storage.is_empty() => Lock::Off,
                Ok(storage) => match Authority::open(&storage) {
                    Ok(authority) => {
                        tracing::info!(head = %authority.head(), "tailnet lock opened");
                        Lock::On(Box::new(Tka {
                            authority,
                            storage: Box::new(storage),
                        }))
                    }
                    Err(e) => Lock::Unusable {
                        reason: format!("the stored chain can't be used: {e}"),
                        had_chain: true,
                    },
                },
                Err(e) => Lock::Unusable {
                    reason: format!("the stored chain can't be read: {e}"),
                    had_chain: true,
                },
            },
            _ => Lock::Off,
        };
        if let Lock::Unusable { reason, .. } = &lock {
            tracing::error!(%reason, "tailnet lock: every peer that needs a signature is left out");
        }
        Self {
            dir,
            control_head: None,
            lock,
            peers: BTreeMap::new(),
            shown: BTreeSet::new(),
            filtered: BTreeMap::new(),
            verdicts: BTreeMap::new(),
            locked_out: false,
            peer_api_only: None,
            wanted: false,
        }
    }

    /// The head of the chain, if this node has one.
    pub(crate) fn head(&self) -> Option<AumHash> {
        match &self.lock {
            Lock::On(tka) => Some(tka.authority.head()),
            _ => None,
        }
    }

    /// What Tailnet Lock is doing.
    pub(crate) fn status(&self) -> TailnetLockState {
        let (enabled, problem) = match &self.lock {
            Lock::Off => (false, None),
            Lock::On(_) => (true, None),
            Lock::Unusable { reason, .. } => (true, Some(reason.clone())),
        };
        let trusted_keys = match &self.lock {
            Lock::On(tka) => tka
                .authority
                .keys()
                .iter()
                .map(|k| TrustedKey {
                    public: k.public.clone().unwrap_or_default(),
                    votes: k.votes,
                    meta: k.meta.clone().unwrap_or_default(),
                })
                .collect(),
            _ => Vec::new(),
        };
        TailnetLockState {
            enabled,
            head: self.head().map(|h| h.to_string()),
            trusted_keys,
            filtered_peers: self.filtered.values().cloned().collect(),
            locked_out: self.locked_out,
            problem,
            ..Default::default()
        }
    }

    fn new_storage(&self) -> Result<Box<dyn Chonk + Send + Sync>, String> {
        // In memory only, the chain would last until a restart, after which control could hand
        // this node another one (brianmacy/tailscale-rs#22).
        let dir = self
            .dir
            .as_ref()
            .ok_or("no directory is configured to keep the chain in (tailnet_lock_dir)")?;
        let storage = DirChonk::open(dir.clone()).map_err(|e| e.to_string())?;
        if !storage.is_empty() {
            return Err(format!("{} is not empty", dir.display()));
        }
        Ok(Box::new(storage))
    }

    /// Note whether control says that the tailnet is locked. Until this node has the chain, a
    /// locked tailnet leaves out every peer that needs a signature, rather than letting all in
    /// (brianmacy/tailscale-rs#21).
    pub(crate) fn note_wanted(&mut self, wanted: bool) {
        self.wanted = wanted;
        match (&self.lock, wanted) {
            (Lock::Off, true) => {
                self.lock = Lock::Unusable {
                    reason: "waiting for the chain from control".into(),
                    had_chain: false,
                };
            }
            (
                Lock::Unusable {
                    had_chain: false, ..
                },
                false,
            ) => self.lock = Lock::Off,
            _ => {}
        }
    }

    /// Whether a sync has anything to do.
    pub(crate) fn needs_sync(&self) -> bool {
        !matches!(self.lock, Lock::Off)
    }

    /// Whether control says the tailnet is locked but this node has not got the chain yet, so
    /// that it must ask again.
    pub(crate) fn waiting_for_chain(&self) -> bool {
        self.wanted
            && matches!(
                self.lock,
                Lock::Unusable {
                    had_chain: false,
                    ..
                }
            )
    }

    /// Leave Tailnet Lock on without a chain, for `reason`.
    fn unusable(&mut self, reason: String) {
        if !matches!(&self.lock, Lock::Unusable { reason: was, .. } if *was == reason) {
            tracing::error!(%reason, "tailnet lock is on but can't be started");
        }
        self.lock = Lock::Unusable {
            reason,
            had_chain: false,
        };
    }

    fn bootstrap(&self, genesis: Option<&[u8]>) -> Result<Tka, String> {
        let genesis = genesis.ok_or("control sent no first update")?;
        let genesis = Aum::decode(genesis).map_err(|e| format!("reading genesis: {e}"))?;
        let mut storage = self.new_storage()?;
        let authority = Authority::bootstrap(storage.as_mut(), &genesis)
            .map_err(|e| format!("tka bootstrap: {e}"))?;
        Ok(Tka { authority, storage })
    }

    /// Turn Tailnet Lock off if `secret` is one of the authority's (Go:
    /// `tkaApplyDisablementLocked`). Without an authority there is nothing to check it against.
    fn disable(&mut self, secret: &[u8]) {
        match &mut self.lock {
            Lock::On(tka) => {
                if !tka.authority.valid_disablement(secret) {
                    tracing::error!(
                        "control sent a wrong disablement secret: tailnet lock stays on"
                    );
                    return;
                }
                if let Err(error) = tka.storage.remove_all() {
                    tracing::error!(%error, "removing the tailnet lock chain: it stays on");
                    return;
                }
                tracing::info!("tailnet lock turned off");
            }
            Lock::Unusable {
                had_chain: false, ..
            } => {}
            Lock::Unusable {
                had_chain: true, ..
            }
            | Lock::Off => return,
        }
        self.lock = Lock::Off;
        self.locked_out = false;
    }

    /// Check one peer (Go: the loop of `tkaFilterNetmapLocked`).
    fn check(&mut self, peer: &Node) -> Result<Option<RotationDetails>, String> {
        let Lock::On(tka) = &self.lock else {
            return Err("tailnet lock has no chain to check against".into());
        };
        let head = tka.authority.head();
        if let Some(v) = self.verdicts.get(&peer.id)
            && v.node_key == peer.node_key
            && v.signature == peer.tailnet_lock_key_signature
            && v.head == head
        {
            return v.result.clone();
        }
        let result = match peer.tailnet_lock_key_signature.as_deref() {
            None | Some([]) => Err("missing signature".into()),
            Some(signature) => tka
                .authority
                .node_key_authorized(&key_bytes(&peer.node_key), signature)
                .map_err(|e| format!("failed signature check: {e}")),
        };
        self.verdicts.insert(
            peer.id,
            Verdict {
                node_key: peer.node_key,
                signature: peer.tailnet_lock_key_signature.clone(),
                head,
                result: result.clone(),
            },
        );
        result
    }

    /// The peers to leave out, and why (Go: `tkaFilterNetmapLocked`).
    fn verdicts(&mut self) -> BTreeMap<NodeId, String> {
        let mut out = BTreeMap::new();
        if matches!(self.lock, Lock::Off) {
            return out;
        }
        let mut rotations = Vec::new();
        let peers: Vec<Node> = self.peers.values().cloned().collect();
        for peer in &peers {
            if peer.unsigned_peer_api_only {
                continue;
            }
            match self.check(peer) {
                Ok(Some(details)) => rotations.push((key_bytes(&peer.node_key), details)),
                Ok(None) => {}
                Err(reason) => {
                    out.insert(peer.id, reason);
                }
            }
        }
        let obsolete = obsolete_keys(&rotations);
        for peer in &peers {
            if obsolete.contains(&key_bytes(&peer.node_key)) {
                out.entry(peer.id).or_insert_with(|| "key rotation".into());
            }
        }
        out
    }

    /// Note that this node is `self_node`, and whether its own key is signed.
    pub(crate) fn check_self(&mut self, self_node: Option<&Node>) {
        let locked_out = match (&self.lock, self_node) {
            (Lock::On(tka), Some(node)) => tka
                .authority
                .node_key_authorized(
                    &key_bytes(&node.node_key),
                    node.tailnet_lock_key_signature
                        .as_deref()
                        .unwrap_or_default(),
                )
                .is_err(),
            _ => false,
        };
        if locked_out && !self.locked_out {
            tracing::error!(
                "this node's key is not signed for tailnet lock: peers that check will not reach it"
            );
        }
        self.locked_out = locked_out;
    }

    /// Note `update` from control, and rewrite it so that subscribers are told only of the peers
    /// that Tailnet Lock lets in. With nothing to change, `None` stays `None`; otherwise it brings
    /// in peers that are let in now, and removes those that are no longer.
    pub(crate) fn filter(&mut self, update: Option<PeerUpdate>) -> Option<PeerUpdate> {
        let full = matches!(update, Some(PeerUpdate::Full(_)));
        let sent = update.is_some();
        let (mut upsert_ids, mut patches, mut removes) = (Vec::new(), Vec::new(), Vec::new());
        let mut order = Vec::new();
        match update {
            Some(PeerUpdate::Full(nodes)) => {
                self.peers.clear();
                for node in nodes {
                    order.push(node.id);
                    self.peers.insert(node.id, node);
                }
            }
            Some(PeerUpdate::Delta {
                patch,
                upsert,
                remove,
            }) => {
                for id in &remove {
                    self.peers.remove(id);
                    self.verdicts.remove(id);
                }
                for node in upsert {
                    upsert_ids.push(node.id);
                    self.peers.insert(node.id, node);
                }
                for update in &patch {
                    if let Some(node) = self.peers.get_mut(&update.id) {
                        node.apply_update(update);
                    }
                }
                patches = patch;
                removes = remove;
            }
            None => {}
        }

        let reasons = self.verdicts();
        let old_filtered = std::mem::take(&mut self.filtered);
        for (id, reason) in &reasons {
            let Some(peer) = self.peers.get(id) else {
                continue;
            };
            if old_filtered.get(id).is_none_or(|f| f.reason != *reason) {
                tracing::warn!(
                    id,
                    stable_id = %peer.stable_id.0,
                    %reason,
                    "tailnet lock is dropping peer"
                );
            }
            self.filtered.insert(
                *id,
                FilteredPeer {
                    id: *id,
                    stable_id: peer.stable_id.clone(),
                    hostname: peer.hostname.clone(),
                    node_key: peer.node_key,
                    reason: reason.clone(),
                },
            );
        }
        let allowed: BTreeSet<NodeId> = self
            .peers
            .keys()
            .filter(|id| !reasons.contains_key(id))
            .copied()
            .collect();

        let shown = std::mem::replace(&mut self.shown, allowed.clone());
        if full {
            let nodes = order
                .into_iter()
                .filter(|id| allowed.contains(id))
                .filter_map(|id| self.peers.get(&id).map(restrict))
                .collect();
            return Some(PeerUpdate::Full(nodes));
        }

        let newly: BTreeSet<NodeId> = allowed.difference(&shown).copied().collect();
        let mut upsert: Vec<Node> = Vec::new();
        for id in upsert_ids.iter().chain(newly.iter()) {
            if allowed.contains(id)
                && !upsert.iter().any(|n| n.id == *id)
                && let Some(node) = self.peers.get(id)
            {
                upsert.push(restrict(node));
            }
        }
        patches.retain(|p| allowed.contains(&p.id) && !newly.contains(&p.id));
        for id in shown.difference(&allowed) {
            if !removes.contains(id) {
                removes.push(*id);
            }
        }
        if !sent && upsert.is_empty() && removes.is_empty() {
            return None;
        }
        Some(PeerUpdate::Delta {
            patch: patches,
            upsert,
            remove: removes,
        })
    }
}

impl TailnetLock {
    /// The addresses of the peers that may reach only this node's PeerAPI, if they changed since
    /// this was last asked. Nothing else from them may get in, so subscribers drop it.
    pub(crate) fn peer_api_only_change(&mut self) -> Option<Vec<IpAddr>> {
        let now: BTreeSet<IpAddr> = self
            .shown
            .iter()
            .filter_map(|id| self.peers.get(id))
            .filter(|peer| peer.unsigned_peer_api_only)
            .flat_map(|peer| {
                let address = &peer.tailnet_address;
                [address.ipv4.addr().into(), address.ipv6.addr().into()]
            })
            .collect();
        if self.peer_api_only.as_ref() == Some(&now) {
            return None;
        }
        self.peer_api_only = Some(now.clone());
        Some(now.into_iter().collect())
    }
}

/// `peer` as subscribers see it. A peer that may reach only this node's PeerAPI (Go's
/// `UnsignedPeerAPIOnly`) is not signed, so it gets no network access: it routes no subnet and is
/// no exit node, whatever control says.
fn restrict(peer: &Node) -> Node {
    let mut peer = peer.clone();
    if peer.unsigned_peer_api_only {
        let address = &peer.tailnet_address;
        peer.accepted_routes = vec![
            ipnet::IpNet::from(ipnet::Ipv4Net::from(address.ipv4.addr())),
            ipnet::IpNet::from(ipnet::Ipv6Net::from(address.ipv6.addr())),
        ];
    }
    peer
}

/// Wait for control, but not for ever.
async fn timed<T, E: std::fmt::Display>(
    request: impl Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(ANSWER_TIMEOUT, request).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err("control did not answer".into()),
    }
}

/// Bring the chain in step with what control says (Go: `tkaSyncIfNeeded`): turn Tailnet Lock on
/// from the first update, off if control's secret checks out, or fetch and send the updates that
/// either side lacks. Returns whether the head changed, which control must be told of.
///
/// This waits for control, so it runs apart from the control runner, and holds `lock` only
/// between requests: one sync at a time changes it. `self_node` is this node as control sent it,
/// whose capabilities say whether it may use Tailnet Lock at all.
pub(crate) async fn sync(
    lock: &Mutex<TailnetLock>,
    self_node: Option<&Node>,
    control: &Control,
) -> bool {
    let before = lock.lock().await.head();
    if let Err(error) = sync_inner(lock, self_node, control).await {
        tracing::warn!(%error, "tailnet lock sync");
    }
    lock.lock().await.head() != before
}

async fn sync_inner(
    lock: &Mutex<TailnetLock>,
    self_node: Option<&Node>,
    control: &Control,
) -> Result<(), String> {
    let (wanted, head, starting) = {
        let tka = lock.lock().await;
        let starting = match &tka.lock {
            Lock::Off
            | Lock::Unusable {
                had_chain: true, ..
            } => return Ok(()),
            Lock::Unusable { .. } => true,
            Lock::On(_) => false,
        };
        tracing::debug!(
            wanted = tka.wanted,
            head = ?tka.head(),
            control_head = tka.control_head,
            "tailnet lock sync"
        );
        (tka.wanted, tka.head().map(|h| h.to_string()), starting)
    };

    if starting {
        let has_cap = self_node.is_some_and(|n| n.node_capabilities.contains_key(CAP_TAILNET_LOCK));
        if !has_cap {
            let reason = "control says the tailnet is locked, but not that this node may use it";
            lock.lock().await.unusable(reason.into());
            return Ok(());
        }
        let mut tka = lock.lock().await;
        if let Err(reason) = tka.new_storage() {
            tka.unusable(reason);
            return Ok(());
        }
        drop(tka);
        let bootstrap = fetch_bootstrap(None, control).await;
        let mut tka = lock.lock().await;
        if !tka.waiting_for_chain() {
            return Ok(());
        }
        match bootstrap.and_then(|b| tka.bootstrap(b.genesis_aum.as_deref())) {
            Ok(started) => {
                tracing::info!(head = %started.authority.head(), "tailnet lock turned on");
                tka.lock = Lock::On(Box::new(started));
            }
            Err(reason) => {
                tka.unusable(reason);
                return Ok(());
            }
        }
    } else if !wanted {
        let bootstrap = fetch_bootstrap(head, control).await?;
        let secret = bootstrap.disablement_secret.unwrap_or_default();
        lock.lock().await.disable(&secret);
        return Ok(());
    }

    let control_head = lock.lock().await.control_head.clone();
    let control_head = control_head.and_then(|h| AumHash::parse(&h).ok());
    if starting || lock.lock().await.head() != control_head {
        sync_chain(lock, control).await?;
    }
    Ok(())
}

async fn fetch_bootstrap(
    head: Option<String>,
    control: &Control,
) -> Result<ts_control::TkaBootstrap, String> {
    timed(ts_control::tka_bootstrap(
        control.node_key,
        head,
        &control.url,
        &control.conn,
    ))
    .await
    .map_err(|e| format!("fetching bootstrap: {e}"))
}

/// The chain, while Tailnet Lock has one.
fn chain(lock: &mut TailnetLock) -> Result<&mut Tka, String> {
    match &mut lock.lock {
        Lock::On(tka) => Ok(tka),
        _ => Err("the chain went away during a sync".into()),
    }
}

/// Exchange updates with control (Go: `tkaSyncLocked`).
async fn sync_chain(lock: &Mutex<TailnetLock>, control: &Control) -> Result<(), String> {
    let offer = {
        let mut guard = lock.lock().await;
        let tka = chain(&mut guard)?;
        tka.authority
            .sync_offer(tka.storage.as_ref())
            .map_err(|e| format!("offer: {e}"))?
    };
    let answer = timed(ts_control::tka_sync_offer(
        control.node_key,
        offer.head.to_string(),
        offer.ancestors.iter().map(ToString::to_string).collect(),
        &control.url,
        &control.conn,
    ))
    .await
    .map_err(|e| format!("offer RPC: {e}"))?;
    let control_offer = ts_tka::SyncOffer {
        head: AumHash::parse(&answer.head).map_err(|e| format!("control offer: {e}"))?,
        ancestors: answer
            .ancestors
            .iter()
            .map(|a| AumHash::parse(a))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("control offer: {e}"))?,
    };
    if control_offer.head == offer.head {
        return Ok(());
    }
    let (head, to_send) = {
        let mut guard = lock.lock().await;
        let tka = chain(&mut guard)?;
        // Worked out before control's updates are applied, so that ours reach control even if
        // they lose to control's.
        let to_send = tka
            .authority
            .missing_aums(tka.storage.as_ref(), &control_offer)
            .map_err(|e| format!("computing missing AUMs: {e}"))?;
        if !answer.missing_aums.is_empty() {
            let updates = answer
                .missing_aums
                .iter()
                .enumerate()
                .map(|(i, a)| Aum::decode(a).map_err(|e| format!("MissingAUMs[{i}]: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            tka.authority
                .inform(tka.storage.as_mut(), &updates)
                .map_err(|e| format!("inform failed: {e}"))?;
            tracing::info!(head = %tka.authority.head(), "tailnet lock chain updated");
        }
        let to_send: Vec<Vec<u8>> = to_send.iter().map(Aum::encode).collect();
        (tka.authority.head(), to_send)
    };
    let remote_head = timed(ts_control::tka_sync_send(
        control.node_key,
        head.to_string(),
        &to_send,
        &control.url,
        &control.conn,
    ))
    .await
    .map_err(|e| format!("send RPC: {e}"))?;
    if AumHash::parse(&remote_head).ok() != Some(head) {
        tracing::warn!(
            %head,
            %remote_head,
            "tailnet lock out of step with control after a sync"
        );
    }
    Ok(())
}

/// The node keys made obsolete by key rotation (Go: `rotationTracker`): those that a rotation
/// replaced, and, of several rotations from the same first direct signature (a cloned node), all
/// but the one with the longest history, or all of them if two tie.
fn obsolete_keys(rotations: &[([u8; 32], RotationDetails)]) -> BTreeSet<[u8; 32]> {
    let mut obsolete: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut by_wrapping_key: BTreeMap<&[u8], Vec<([u8; 32], usize)>> = BTreeMap::new();
    for (node_key, details) in rotations {
        for prev in &details.prev_node_keys {
            if let Some(Ok(prev)) = prev.strip_prefix(b"np").map(<[u8; 32]>::try_from) {
                obsolete.insert(prev);
            }
        }
        // Rotations from a credential may share it: several nodes join with one reusable auth key.
        if details.initial.kind != SigKind::DIRECT {
            continue;
        }
        by_wrapping_key
            .entry(&details.initial.wrapping_pubkey)
            .or_default()
            .push((*node_key, details.prev_node_keys.len()));
    }
    for mut group in by_wrapping_key.into_values() {
        group.retain(|(key, _)| !obsolete.contains(key));
        if group.is_empty() {
            continue;
        }
        group.sort_by_key(|a| std::cmp::Reverse(a.1));
        if group.len() >= 2 && group[0].1 == group[1].1 {
            tracing::warn!(
                "at least two nodes have equally valid rotation signatures with the same wrapping pubkey, rejecting"
            );
            obsolete.extend(group.iter().map(|(key, _)| *key));
        } else {
            obsolete.extend(group[1..].iter().map(|(key, _)| *key));
        }
    }
    obsolete
}

#[cfg(test)]
mod tests {
    use ts_control::NodeUpdate;

    use super::*;
    use crate::test_util;

    /// The vectors that Go's tka package made, which ts_tka's tests check against.
    fn vectors() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../control_plane/ts_tka/tests/fixtures/go_vectors.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The first update of Go's "linear" chain, which trusts the keys that sign the vectors' node keys.
    fn genesis(vectors: &serde_json::Value) -> Vec<u8> {
        let linear = &vectors["inform"].as_array().unwrap()[0];
        assert_eq!(linear["name"], "linear");
        unhex(linear["genesis"].as_str().unwrap())
    }

    /// A node with the node key and signature of the vector `name`.
    fn signed(vectors: &serde_json::Value, id: u8, name: &str) -> Node {
        let sigs = vectors["sigs"].as_array().unwrap();
        let sig = sigs.iter().find(|s| s["name"] == name).unwrap();
        let key = unhex(sig["node_key"].as_str().unwrap());
        let mut node = test_util::node(id);
        node.node_key = NodePublicKey::from_bytes(key[2..].try_into().unwrap());
        node.tailnet_lock_key_signature = Some(unhex(sig["sig"].as_str().unwrap()));
        node
    }

    /// Locked with Go's chain, kept in `dir`, or in memory for tests that don't restart.
    fn locked(vectors: &serde_json::Value, dir: Option<PathBuf>) -> TailnetLock {
        let mut lock = TailnetLock::open(dir);
        let tka = match lock.dir {
            Some(_) => lock.bootstrap(Some(&genesis(vectors))).unwrap(),
            None => {
                let genesis = Aum::decode(&genesis(vectors)).unwrap();
                let mut storage = ts_tka::MemChonk::default();
                let authority = Authority::bootstrap(&mut storage, &genesis).unwrap();
                Tka {
                    authority,
                    storage: Box::new(storage),
                }
            }
        };
        lock.note_wanted(true);
        lock.lock = Lock::On(Box::new(tka));
        lock
    }

    fn ids(update: &Option<PeerUpdate>) -> Vec<NodeId> {
        match update {
            Some(PeerUpdate::Full(nodes)) => nodes.iter().map(|n| n.id).collect(),
            other => panic!("not a full update: {other:?}"),
        }
    }

    fn reasons(lock: &TailnetLock) -> Vec<(NodeId, &str)> {
        let filtered = lock.filtered.values();
        filtered.map(|p| (p.id, p.reason.as_str())).collect()
    }

    #[test]
    fn without_the_lock_every_peer_is_let_in() {
        let mut lock = TailnetLock::open(None);
        let peers = vec![test_util::node(1), test_util::node(2)];
        let update = lock.filter(Some(PeerUpdate::Full(peers)));
        assert_eq!(ids(&update), [1, 2]);
        assert!(!lock.status().enabled);
        assert!(lock.filter(None).is_none());
    }

    #[test]
    fn peers_without_a_good_signature_are_left_out() {
        let v = vectors();
        let mut lock = locked(&v, None);
        let mut api_only = test_util::node(4);
        api_only.unsigned_peer_api_only = true;
        let peers = vec![
            signed(&v, 1, "direct"),
            signed(&v, 2, "direct_other_node"),
            test_util::node(3),
            api_only,
            signed(&v, 5, "by_credential"),
            signed(&v, 6, "credential_alone"),
        ];
        let update = lock.filter(Some(PeerUpdate::Full(peers)));
        assert_eq!(ids(&update), [1, 4, 5]);
        let reasons = reasons(&lock);
        assert_eq!(reasons.len(), 3);
        assert!(reasons[0].1.contains("does not authorize"), "{reasons:?}");
        assert_eq!(reasons[1], (3, "missing signature"));
        assert_eq!(reasons[2].0, 6);
        let status = lock.status();
        assert!(status.enabled);
        assert_eq!(status.trusted_keys.len(), 2);
        assert_eq!(status.filtered_peers[1].hostname, "peer3");
    }

    /// An unsigned peer that may reach only the PeerAPI gets no routes, and its addresses are
    /// passed on so that nothing else from it gets in (brianmacy/tailscale-rs#20).
    #[test]
    fn a_peer_api_only_peer_routes_nothing() {
        let v = vectors();
        let mut lock = locked(&v, None);
        let mut api_only = test_util::node(4);
        api_only.unsigned_peer_api_only = true;
        api_only.accepted_routes = ["0.0.0.0/0", "::/0", "10.0.0.0/8", "100.64.0.4/32"]
            .map(|r| r.parse().unwrap())
            .into();
        let mut exit = signed(&v, 1, "direct");
        exit.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
        let update = lock.filter(Some(PeerUpdate::Full(vec![exit.clone(), api_only.clone()])));
        let Some(PeerUpdate::Full(nodes)) = update else {
            panic!("{update:?}");
        };
        assert_eq!(nodes[0].accepted_routes, exit.accepted_routes);
        let own: Vec<ipnet::IpNet> = ["100.64.0.4/32", "fd7a:115c:a1e0::4/128"]
            .map(|r| r.parse().unwrap())
            .into();
        assert_eq!(nodes[1].accepted_routes, own);
        let addresses: Vec<IpAddr> = ["100.64.0.4", "fd7a:115c:a1e0::4"]
            .map(|a| a.parse().unwrap())
            .into();
        assert_eq!(lock.peer_api_only_change(), Some(addresses));
        assert_eq!(lock.peer_api_only_change(), None);

        // Brought in by a delta: the same.
        let update = lock.filter(Some(PeerUpdate::Delta {
            patch: vec![],
            upsert: vec![api_only],
            remove: vec![],
        }));
        let Some(PeerUpdate::Delta { upsert, .. }) = update else {
            panic!("{update:?}");
        };
        assert_eq!(upsert[0].accepted_routes, own);
        assert_eq!(lock.peer_api_only_change(), None);

        // Gone: nothing is held against its addresses.
        lock.filter(Some(PeerUpdate::Full(vec![exit])));
        assert_eq!(lock.peer_api_only_change(), Some(vec![]));
    }

    #[test]
    fn deltas_bring_in_and_take_out_peers_as_their_signatures_change() {
        let v = vectors();
        let mut lock = locked(&v, None);
        let full = vec![signed(&v, 1, "direct"), test_util::node(2)];
        assert_eq!(ids(&lock.filter(Some(PeerUpdate::Full(full)))), [1]);

        // A patch for a peer that is left out is not passed on; a signature that comes later lets it in.
        let good = signed(&v, 2, "by_credential");
        let patch = NodeUpdate {
            id: 2,
            node_key: Some(good.node_key),
            tailnet_lock_key_signature: good.tailnet_lock_key_signature.clone(),
            ..Default::default()
        };
        let update = lock.filter(Some(PeerUpdate::Delta {
            patch: vec![patch],
            upsert: vec![],
            remove: vec![],
        }));
        let Some(PeerUpdate::Delta {
            patch,
            upsert,
            remove,
        }) = update
        else {
            panic!("{update:?}");
        };
        assert!(patch.is_empty());
        assert_eq!(upsert.iter().map(|n| n.id).collect::<Vec<_>>(), [2]);
        assert_eq!(upsert[0].node_key, good.node_key);
        assert!(remove.is_empty());
        assert!(lock.filtered.is_empty());

        // A new node key without a new signature takes a peer out.
        let patch = NodeUpdate {
            id: 1,
            node_key: Some(ts_keys::NodeKeyPair::random().public),
            ..Default::default()
        };
        let update = lock.filter(Some(PeerUpdate::Delta {
            patch: vec![patch],
            upsert: vec![signed(&v, 3, "direct_bad_sig")],
            remove: vec![],
        }));
        let Some(PeerUpdate::Delta {
            patch,
            upsert,
            remove,
        }) = update
        else {
            panic!("{update:?}");
        };
        assert!(patch.is_empty() && upsert.is_empty());
        assert_eq!(remove, [1]);
        assert_eq!(lock.filtered.keys().copied().collect::<Vec<_>>(), [1, 3]);

        // Nothing changes: nothing to tell.
        assert!(lock.filter(None).is_none());
    }

    #[test]
    fn rotated_keys_leave_out_the_keys_they_replace() {
        let v = vectors();
        let mut lock = locked(&v, None);
        let peers = vec![
            signed(&v, 1, "direct_with_wrapping"),
            signed(&v, 2, "rotation"),
            signed(&v, 3, "rotation_twice"),
        ];
        let update = lock.filter(Some(PeerUpdate::Full(peers)));
        assert_eq!(ids(&update), [3]);
        assert_eq!(reasons(&lock), [(1, "key rotation"), (2, "key rotation")]);
    }

    #[test]
    fn two_rotations_from_one_signature_are_both_left_out() {
        let rotation = |prev: Vec<&[u8]>, wrapping: &[u8]| RotationDetails {
            prev_node_keys: prev.into_iter().map(|k| [b"np", k].concat()).collect(),
            initial: ts_tka::NodeKeySignature {
                kind: SigKind::DIRECT,
                wrapping_pubkey: wrapping.to_vec(),
                ..Default::default()
            },
        };
        let (a, b, c, d) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        // Two clones, each rotated once from the same first key: neither wins.
        let tie = [
            (b, rotation(vec![&a], &[9; 32])),
            (c, rotation(vec![&d], &[9; 32])),
        ];
        assert_eq!(obsolete_keys(&tie), [a, b, c, d].into());
        // The one with the longer history wins.
        let longer = [
            (b, rotation(vec![&a], &[9; 32])),
            (c, rotation(vec![&d, &a], &[9; 32])),
        ];
        assert_eq!(obsolete_keys(&longer), [a, b, d].into());
        // Other wrapping keys are other nodes.
        let apart = [
            (b, rotation(vec![&a], &[8; 32])),
            (c, rotation(vec![&d], &[9; 32])),
        ];
        assert_eq!(obsolete_keys(&apart), [a, d].into());
    }

    #[test]
    fn a_node_whose_own_key_is_not_signed_is_locked_out() {
        let v = vectors();
        let mut lock = locked(&v, None);
        lock.check_self(Some(&test_util::node(1)));
        assert!(lock.status().locked_out);
        lock.check_self(Some(&signed(&v, 1, "direct")));
        assert!(!lock.status().locked_out);
    }

    #[test]
    fn only_the_right_secret_turns_the_lock_off() {
        let v = vectors();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tka");
        let mut lock = locked(&v, Some(path.clone()));
        lock.disable(b"nope");
        assert!(lock.status().enabled);
        assert!(path.exists());
        lock.disable(b"secret-one");
        assert!(!lock.status().enabled);
        assert!(!path.exists());
        let update = lock.filter(Some(PeerUpdate::Full(vec![test_util::node(1)])));
        assert_eq!(ids(&update), [1]);
    }

    #[test]
    fn the_chain_outlives_a_restart() {
        let v = vectors();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tka");
        let head = locked(&v, Some(path.clone())).head();
        assert!(head.is_some());
        let reopened = TailnetLock::open(Some(path.clone()));
        assert_eq!(reopened.head(), head);

        // A chain that can't be read leaves every peer out, rather than trusting control afresh.
        for entry in std::fs::read_dir(path.join("aums")).unwrap() {
            std::fs::write(entry.unwrap().path(), b"garbage").unwrap();
        }
        let mut broken = TailnetLock::open(Some(path));
        assert!(broken.status().problem.is_some());
        let update = broken.filter(Some(PeerUpdate::Full(vec![signed(&v, 1, "direct")])));
        assert_eq!(ids(&update), Vec::<NodeId>::new());
    }
}
