//! The Tailnet Key Authority: the state at the head of the chain, worked out from the stored
//! updates (Go: `tka/tka.go` and `tka/sync.go`).

use std::collections::{BTreeMap, BTreeSet};

use crate::{Aum, AumHash, AumKind, Chonk, Error, Key, RotationDetails, State};

/// The most steps when walking the chain (Go: `maxScanIterations`).
const MAX_SCAN_ITERATIONS: usize = 2000;
/// The most steps when looking for a common update with control (Go: `maxSyncIter`).
const MAX_SYNC_ITER: usize = 2000;
/// The most steps when looking for control's head in our chain (Go:
/// `maxSyncHeadIntersectionIter`).
const MAX_SYNC_HEAD_INTERSECTION_ITER: usize = 1000;

/// A summary of a chain, for finding what the other end is missing (Go: `tka.SyncOffer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOffer {
    /// The head of the chain.
    pub head: AumHash,
    /// Some of its ancestors, newest first; the last is the oldest one known.
    pub ancestors: Vec<AumHash>,
}

/// A Tailnet Key Authority (Go: `tka.Authority`).
#[derive(Debug, Clone)]
pub struct Authority {
    head: Aum,
    oldest_ancestor: Aum,
    state: State,
}

struct Chain {
    oldest: Aum,
    chains_through_active: bool,
}

fn must_aum(storage: &dyn Chonk, hash: &AumHash) -> Result<Aum, Error> {
    storage.aum(hash)?.ok_or(Error::NotFound(*hash))
}

/// All chains in storage, each from a head back as far as its parents are stored (Go:
/// `computeChainCandidates`).
fn chain_candidates(
    storage: &dyn Chonk,
    last_known_oldest: Option<AumHash>,
) -> Result<Vec<Chain>, Error> {
    let mut candidates: Vec<Chain> = storage
        .heads()?
        .into_iter()
        .map(|head| Chain {
            oldest: head,
            chains_through_active: false,
        })
        .collect();
    candidates.sort_by_key(|c| c.oldest.hash());
    for i in 0.. {
        if i >= MAX_SCAN_ITERATIONS {
            return Err(Error::Chain(format!(
                "iteration limit exceeded ({MAX_SCAN_ITERATIONS})"
            )));
        }
        let mut again = false;
        for candidate in &mut candidates {
            let Some(parent_hash) = candidate.oldest.parent() else {
                continue;
            };
            let Some(parent) = storage.aum(&parent_hash)? else {
                continue;
            };
            if last_known_oldest == Some(parent.hash()) {
                candidate.chains_through_active = true;
            }
            candidate.oldest = parent;
            again = true;
        }
        if !again {
            break;
        }
    }
    Ok(candidates)
}

/// Pick between updates with the same parent (Go: `pickNextAUM`): the most votes, then a
/// remove-key, then the lowest hash.
fn pick_next(state: &State, mut candidates: Vec<Aum>) -> Aum {
    candidates.sort_by(|a, b| {
        b.weight(state)
            .cmp(&a.weight(state))
            .then_with(|| {
                let (a_remove, b_remove) =
                    (a.kind == AumKind::REMOVE_KEY, b.kind == AumKind::REMOVE_KEY);
                b_remove.cmp(&a_remove)
            })
            .then_with(|| a.hash().cmp(&b.hash()))
    });
    candidates.swap_remove(0)
}

type Advancer<'a> = dyn FnMut(&State, Vec<Aum>) -> Result<Option<(Aum, State)>, Error> + 'a;

fn advance_by_primary(state: &State, candidates: Vec<Aum>) -> Result<Option<(Aum, State)>, Error> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let aum = pick_next(state, candidates);
    let state = state
        .apply_verified(&aum)
        .map_err(|e| Error::Chain(format!("advancing state: {e}")))?;
    Ok(Some((aum, state)))
}

/// Advance from `start` with `advancer` until `done` or the end of the chain (Go:
/// `fastForwardWithAdvancer`).
fn fast_forward_with(
    storage: &dyn Chonk,
    max_iter: usize,
    start: State,
    advancer: &mut Advancer<'_>,
    mut done: impl FnMut(&Aum, &State) -> bool,
) -> Result<(Aum, State), Error> {
    let Some(last) = start.last_aum_hash else {
        return Err(Error::Chain("invalid initial state".into()));
    };
    let mut cursor = must_aum(storage, &last)?;
    let mut state = start;
    for _ in 0..max_iter {
        if done(&cursor, &state) {
            return Ok((cursor, state));
        }
        let children = storage.child_aums(&cursor.hash())?;
        match advancer(&state, children)
            .map_err(|e| Error::Chain(format!("advance {}: {e}", cursor.hash())))?
        {
            None => return Ok((cursor, state)),
            Some((next, next_state)) => {
                cursor = next;
                state = next_state;
            }
        }
    }
    Err(Error::Chain(format!(
        "iteration limit exceeded ({max_iter})"
    )))
}

fn fast_forward(
    storage: &dyn Chonk,
    max_iter: usize,
    start: State,
    done: impl FnMut(&Aum, &State) -> bool,
) -> Result<(Aum, State), Error> {
    fast_forward_with(storage, max_iter, start, &mut advance_by_primary, done)
}

/// The state at the update `want` (Go: `computeStateAt`).
fn state_at(storage: &dyn Chonk, max_iter: usize, want: AumHash) -> Result<State, Error> {
    let mut cursor = must_aum(storage, &want)?;
    let mut path = BTreeSet::new();
    let state;
    let mut i = 0;
    loop {
        if i > max_iter {
            return Err(Error::Chain(format!(
                "iteration limit exceeded ({max_iter})"
            )));
        }
        i += 1;
        path.insert(cursor.hash());
        if cursor.kind == AumKind::CHECKPOINT {
            let checkpoint = cursor
                .state
                .as_ref()
                .ok_or_else(|| Error::Chain("checkpoint without a state".into()))?;
            state = State {
                last_aum_hash: Some(cursor.hash()),
                ..checkpoint.clone()
            };
            break;
        }
        let Some(parent) = cursor.parent() else {
            // A first update: only a no-op or add-key can be one, besides a checkpoint.
            if cursor.kind == AumKind::NO_OP || cursor.kind == AumKind::ADD_KEY {
                state = State::default()
                    .apply_verified(&cursor)
                    .map_err(|e| Error::Chain(format!("applying genesis: {e}")))?;
                break;
            }
            return Err(Error::Chain(format!(
                "invalid genesis update: {}",
                cursor.kind
            )));
        };
        cursor = storage
            .aum(&parent)?
            .ok_or_else(|| Error::Chain(format!("reading parent ({parent}): not found")))?;
    }
    // Forward again along the path we came, which may be off the primary chain.
    let mut advancer = |state: &State, candidates: Vec<Aum>| {
        for candidate in candidates {
            if path.contains(&candidate.hash()) {
                let next = state
                    .apply_verified(&candidate)
                    .map_err(|e| Error::Chain(format!("advancing state: {e}")))?;
                return Ok(Some((candidate, next)));
            }
        }
        Err(Error::Chain("no candidate matching path".into()))
    };
    let (_, state) = fast_forward_with(storage, max_iter, state, &mut advancer, |cursor, _| {
        cursor.hash() == want
    })?;
    if state.last_aum_hash != Some(want) {
        return Err(Error::Chain("unexpected fastForward outcome".into()));
    }
    Ok(state)
}

/// The oldest update of the chain to use (Go: `computeActiveAncestor`).
fn active_ancestor(chains: &[Chain]) -> Result<AumHash, Error> {
    let mut ancestors = BTreeMap::new();
    for chain in chains {
        ancestors.insert(chain.oldest.hash(), chain.chains_through_active);
    }
    if ancestors.len() == 1 {
        return Ok(*ancestors.keys().next().expect("one"));
    }
    ancestors
        .into_iter()
        .find_map(|(hash, active)| active.then_some(hash))
        .ok_or_else(|| Error::Chain("multiple distinct chains".into()))
}

/// Work out the active chain from storage (Go: `computeActiveChain`).
fn active_chain(
    storage: &dyn Chonk,
    last_known_oldest: Option<AumHash>,
) -> Result<Authority, Error> {
    let chains = chain_candidates(storage, last_known_oldest)
        .map_err(|e| Error::Chain(format!("computing candidates: {e}")))?;
    if chains.is_empty() {
        return Err(Error::Chain("no chain candidates in AUM storage".into()));
    }
    let oldest_hash =
        active_ancestor(&chains).map_err(|e| Error::Chain(format!("computing ancestor: {e}")))?;
    let oldest = must_aum(storage, &oldest_hash)?;
    let state = state_at(storage, MAX_SCAN_ITERATIONS, oldest_hash)
        .map_err(|e| Error::Chain(format!("bootstrapping state: {e}")))?;
    let (head, state) = fast_forward(storage, MAX_SCAN_ITERATIONS, state, |_, _| false)
        .map_err(|e| Error::Chain(format!("fast forward: {e}")))?;
    Ok(Authority {
        head,
        oldest_ancestor: oldest,
        state,
    })
}

impl Authority {
    /// Open the authority whose updates are in `storage` (Go: `tka.Open`).
    pub fn open(storage: &dyn Chonk) -> Result<Authority, Error> {
        let ancestor = storage.last_active_ancestor()?;
        active_chain(storage, ancestor).map_err(|e| Error::Chain(format!("active chain: {e}")))
    }

    /// Start an authority in empty `storage` from a checkpoint that control sent (Go:
    /// `tka.Bootstrap`).
    pub fn bootstrap(storage: &mut dyn Chonk, bootstrap: &Aum) -> Result<Authority, Error> {
        if !storage.heads()?.is_empty() {
            return Err(Error::Invalid("tailchonk is not empty".into()));
        }
        if bootstrap.kind != AumKind::CHECKPOINT {
            return Err(Error::Invalid(format!(
                "bootstrap AUMs must be checkpoint messages, got {}",
                bootstrap.kind
            )));
        }
        let Some(state) = &bootstrap.state else {
            return Err(Error::Invalid("bootstrap AUM is missing state".into()));
        };
        bootstrap
            .verify(state, true)
            .map_err(|e| Error::Invalid(format!("invalid bootstrap: {e}")))?;
        storage.commit_verified(std::slice::from_ref(bootstrap))?;
        storage.set_last_active_ancestor(bootstrap.hash())?;
        Authority::open(storage)
    }

    /// The hash of the last update applied (Go: `Authority.Head`).
    pub fn head(&self) -> AumHash {
        self.state.last_aum_hash.unwrap_or_default()
    }

    /// The trusted state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The trusted keys (Go: `Authority.Keys`).
    pub fn keys(&self) -> &[Key] {
        self.state.keys()
    }

    /// Whether `secret` turns this authority off (Go: `Authority.ValidDisablement`).
    pub fn valid_disablement(&self, secret: &[u8]) -> bool {
        self.state.check_disablement(secret)
    }

    /// Check that `signature` authorizes `node_key` (Go: `Authority.NodeKeyAuthorizedWithDetails`).
    pub fn node_key_authorized(
        &self,
        node_key: &[u8; 32],
        signature: &[u8],
    ) -> Result<Option<RotationDetails>, Error> {
        crate::sig::node_key_authorized(&self.state, node_key, signature)
    }

    /// Verify and store `updates`, oldest first, and move to the new head. Nothing is stored if
    /// any fails (Go: `Authority.Inform`).
    pub fn inform(&mut self, storage: &mut dyn Chonk, updates: &[Aum]) -> Result<(), Error> {
        if updates.is_empty() {
            return Err(Error::Invalid("inform called with empty slice".into()));
        }
        let mut state_at_hash: BTreeMap<AumHash, State> = BTreeMap::new();
        let mut to_commit = Vec::with_capacity(updates.len());
        let mut prev = self.head();
        state_at_hash.insert(prev, self.state.clone());
        let mut is_head_chain = true;
        for (i, update) in updates.iter().enumerate() {
            let hash = update.hash();
            if storage.aum(&hash)?.is_some() {
                is_head_chain = false;
                continue;
            }
            let Some(parent) = update.parent() else {
                return Err(Error::Invalid(format!("update {i}: missing parent")));
            };
            let state = match state_at_hash.get(&parent) {
                Some(state) => state.clone(),
                None => {
                    let state = state_at(storage, MAX_SCAN_ITERATIONS, parent)
                        .map_err(|e| Error::Invalid(format!("update {i} computing state: {e}")))?;
                    state_at_hash.insert(parent, state.clone());
                    state
                }
            };
            update
                .verify(&state, false)
                .map_err(|e| Error::Invalid(format!("update {i} invalid: {e}")))?;
            let next = state
                .apply_verified(update)
                .map_err(|e| Error::Invalid(format!("update {i} cannot be applied: {e}")))?;
            state_at_hash.insert(hash, next);
            if parent != prev {
                is_head_chain = false;
            }
            prev = hash;
            to_commit.push(update.clone());
        }
        storage.commit_verified(&to_commit)?;
        if is_head_chain {
            self.head = updates.last().expect("not empty").clone();
            self.state = state_at_hash.remove(&prev).expect("computed");
            return Ok(());
        }
        let next = active_chain(storage, Some(self.oldest_ancestor.hash()))
            .map_err(|e| Error::Chain(format!("recomputing active chain: {e}")))?;
        *self = next;
        Ok(())
    }

    /// A summary of our chain for control (Go: `Authority.SyncOffer`).
    pub fn sync_offer(&self, storage: &dyn Chonk) -> Result<SyncOffer, Error> {
        let oldest = self.oldest_ancestor.hash();
        let mut offer = SyncOffer {
            head: self.head(),
            ancestors: Vec::new(),
        };
        let mut cursor = self.head();
        for _ in 0..MAX_SYNC_HEAD_INTERSECTION_ITER {
            let Some(aum) = storage.aum(&cursor)? else {
                break;
            };
            if aum.hash() == oldest {
                break;
            }
            if aum.kind == AumKind::CHECKPOINT {
                offer.ancestors.push(cursor);
            }
            cursor = parent_or_zero(&aum);
        }
        offer.ancestors.push(oldest);
        Ok(offer)
    }

    /// The updates that the other end of `remote` lacks (Go: `Authority.MissingAUMs`).
    pub fn missing_aums(&self, storage: &dyn Chonk, remote: &SyncOffer) -> Result<Vec<Aum>, Error> {
        let local = self.sync_offer(storage)?;
        let start = match sync_intersection(storage, &local, remote)? {
            Intersection::UpToDate => return Ok(Vec::new()),
            Intersection::Head(hash) | Intersection::Tail(hash) => hash,
        };
        let state = state_at(storage, MAX_SYNC_ITER, start)?;
        let mut out = Vec::new();
        fast_forward(storage, MAX_SYNC_ITER, state, |cursor, _| {
            if cursor.hash() != start {
                out.push(cursor.clone());
            }
            false
        })?;
        Ok(out)
    }
}

/// Go copies a parent hash into a zeroed array; a missing parent is all zeroes.
fn parent_or_zero(aum: &Aum) -> AumHash {
    aum.parent().unwrap_or_default()
}

enum Intersection {
    UpToDate,
    /// The remote's head is in our chain: send what follows it.
    Head(AumHash),
    /// The chains part after this: send our chain from it.
    Tail(AumHash),
}

/// Where our chain and the remote's meet (Go: `computeSyncIntersection`).
fn sync_intersection(
    storage: &dyn Chonk,
    local: &SyncOffer,
    remote: &SyncOffer,
) -> Result<Intersection, Error> {
    if remote.head == local.head {
        return Ok(Intersection::UpToDate);
    }
    if storage.aum(&remote.head)?.is_some() {
        let mut cursor = local.head;
        for _ in 0..MAX_SYNC_HEAD_INTERSECTION_ITER {
            let Some(aum) = storage.aum(&cursor)? else {
                break;
            };
            if aum.hash() == remote.head {
                return Ok(Intersection::Head(remote.head));
            }
            cursor = parent_or_zero(&aum);
        }
    }
    for ancestor in &remote.ancestors {
        let state = match state_at(storage, MAX_SYNC_ITER, *ancestor) {
            Ok(state) => state,
            Err(Error::NotFound(_)) => continue,
            Err(e) => return Err(Error::Chain(format!("computeStateAt: {e}"))),
        };
        let (end, _) = fast_forward(storage, MAX_SYNC_ITER, state, |cursor, _| {
            cursor.hash() == local.head
        })?;
        if end.hash() == local.head {
            return Ok(Intersection::Tail(*ancestor));
        }
    }
    Err(Error::Chain("intersection: no intersection".into()))
}
