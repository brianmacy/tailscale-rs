//! Where the chain of updates is kept (Go: `tka/tailchonk.go`): in memory, or in a directory so
//! that a restarted node goes on from what it already verified rather than trusting control afresh.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{Aum, AumHash, Error};

/// The name of the file in a [`DirChonk`] that records the last active ancestor.
const ANCESTOR_FILE: &str = "last-active-ancestor";
/// The directory in a [`DirChonk`] with one file per update, named after its hash.
const AUM_DIR: &str = "aums";

/// Storage for updates (Go: `tka.Chonk`). Only verified updates may be committed.
pub trait Chonk {
    /// The update with this hash, if stored.
    fn aum(&self, hash: &AumHash) -> Result<Option<Aum>, Error>;
    /// The stored updates whose parent is `parent`.
    fn child_aums(&self, parent: &AumHash) -> Result<Vec<Aum>, Error>;
    /// Store updates, which must have been verified.
    fn commit_verified(&mut self, updates: &[Aum]) -> Result<(), Error>;
    /// The updates that no stored update follows.
    fn heads(&self) -> Result<Vec<Aum>, Error>;
    /// Record the oldest update of the active chain, which picks the chain next time if several are
    /// stored.
    fn set_last_active_ancestor(&mut self, hash: AumHash) -> Result<(), Error>;
    /// See [`set_last_active_ancestor`](Self::set_last_active_ancestor).
    fn last_active_ancestor(&self) -> Result<Option<AumHash>, Error>;
    /// Forget everything, as when Tailnet Lock is turned off.
    fn remove_all(&mut self) -> Result<(), Error>;
}

/// Updates kept in memory (Go: `tka.Mem`).
#[derive(Debug, Default, Clone)]
pub struct MemChonk {
    aums: BTreeMap<AumHash, Aum>,
    children: BTreeMap<AumHash, Vec<AumHash>>,
    ancestor: Option<AumHash>,
}

impl MemChonk {
    fn insert(&mut self, aum: Aum) {
        let hash = aum.hash();
        if let Some(parent) = aum.parent() {
            let children = self.children.entry(parent).or_default();
            if !children.contains(&hash) {
                children.push(hash);
            }
        }
        self.aums.insert(hash, aum);
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.aums.is_empty()
    }
}

impl Chonk for MemChonk {
    fn aum(&self, hash: &AumHash) -> Result<Option<Aum>, Error> {
        Ok(self.aums.get(hash).cloned())
    }

    fn child_aums(&self, parent: &AumHash) -> Result<Vec<Aum>, Error> {
        Ok(self
            .children
            .get(parent)
            .into_iter()
            .flatten()
            .filter_map(|h| self.aums.get(h).cloned())
            .collect())
    }

    fn commit_verified(&mut self, updates: &[Aum]) -> Result<(), Error> {
        for aum in updates {
            self.insert(aum.clone());
        }
        Ok(())
    }

    fn heads(&self) -> Result<Vec<Aum>, Error> {
        Ok(self
            .aums
            .iter()
            .filter(|(h, _)| self.children.get(*h).is_none_or(Vec::is_empty))
            .map(|(_, a)| a.clone())
            .collect())
    }

    fn set_last_active_ancestor(&mut self, hash: AumHash) -> Result<(), Error> {
        self.ancestor = Some(hash);
        Ok(())
    }

    fn last_active_ancestor(&self) -> Result<Option<AumHash>, Error> {
        Ok(self.ancestor)
    }

    fn remove_all(&mut self) -> Result<(), Error> {
        *self = MemChonk::default();
        Ok(())
    }
}

/// Updates kept in a directory, one file each, and indexed in memory.
#[derive(Debug)]
pub struct DirChonk {
    dir: PathBuf,
    mem: MemChonk,
}

fn io_error(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::Storage(format!("{what} {}: {e}", path.display()))
}

impl DirChonk {
    /// Open the updates kept in `dir`, which is made if it does not exist.
    pub fn open(dir: impl Into<PathBuf>) -> Result<DirChonk, Error> {
        let dir = dir.into();
        let aum_dir = dir.join(AUM_DIR);
        fs::create_dir_all(&aum_dir).map_err(|e| io_error("making", &aum_dir, e))?;
        let mut mem = MemChonk::default();
        for entry in fs::read_dir(&aum_dir).map_err(|e| io_error("reading", &aum_dir, e))? {
            let entry = entry.map_err(|e| io_error("reading", &aum_dir, e))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Left by a write that did not finish.
            let Ok(want) = AumHash::parse(name) else {
                continue;
            };
            let data = fs::read(&path).map_err(|e| io_error("reading", &path, e))?;
            let aum = Aum::decode(&data)?;
            if aum.hash() != want {
                return Err(Error::Storage(format!(
                    "{} does not hold the update it is named after",
                    path.display()
                )));
            }
            mem.insert(aum);
        }
        let ancestor_path = dir.join(ANCESTOR_FILE);
        match fs::read_to_string(&ancestor_path) {
            Ok(text) => mem.ancestor = Some(AumHash::parse(text.trim())?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error("reading", &ancestor_path, e)),
        }
        Ok(DirChonk { dir, mem })
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.mem.is_empty()
    }

    /// Write `contents` to `path` whole, or not at all.
    fn write_file(path: &Path, contents: &[u8]) -> Result<(), Error> {
        let tmp = path.with_extension("tmp");
        let mut file = fs::File::create(&tmp).map_err(|e| io_error("writing", &tmp, e))?;
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .map_err(|e| io_error("writing", &tmp, e))?;
        fs::rename(&tmp, path).map_err(|e| io_error("renaming", &tmp, e))
    }
}

impl Chonk for DirChonk {
    fn aum(&self, hash: &AumHash) -> Result<Option<Aum>, Error> {
        self.mem.aum(hash)
    }

    fn child_aums(&self, parent: &AumHash) -> Result<Vec<Aum>, Error> {
        self.mem.child_aums(parent)
    }

    fn commit_verified(&mut self, updates: &[Aum]) -> Result<(), Error> {
        for aum in updates {
            let path = self.dir.join(AUM_DIR).join(aum.hash().to_string());
            Self::write_file(&path, &aum.encode())?;
        }
        self.mem.commit_verified(updates)
    }

    fn heads(&self) -> Result<Vec<Aum>, Error> {
        self.mem.heads()
    }

    fn set_last_active_ancestor(&mut self, hash: AumHash) -> Result<(), Error> {
        Self::write_file(&self.dir.join(ANCESTOR_FILE), hash.to_string().as_bytes())?;
        self.mem.set_last_active_ancestor(hash)
    }

    fn last_active_ancestor(&self) -> Result<Option<AumHash>, Error> {
        self.mem.last_active_ancestor()
    }

    /// Remove what this storage wrote, and its directory if nothing else is left there: an
    /// embedder may have pointed it at a directory that holds other things too.
    fn remove_all(&mut self) -> Result<(), Error> {
        let not_found = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        let aum_dir = self.dir.join(AUM_DIR);
        match fs::remove_dir_all(&aum_dir) {
            Err(e) if !not_found(&e) => return Err(io_error("removing", &aum_dir, e)),
            _ => {}
        }
        let ancestor = self.dir.join(ANCESTOR_FILE);
        for path in [ancestor.with_extension("tmp"), ancestor] {
            match fs::remove_file(&path) {
                Err(e) if !not_found(&e) => return Err(io_error("removing", &path, e)),
                _ => {}
            }
        }
        let empty = match fs::read_dir(&self.dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(e) if not_found(&e) => false,
            Err(e) => return Err(io_error("reading", &self.dir, e)),
        };
        if empty {
            fs::remove_dir(&self.dir).map_err(|e| io_error("removing", &self.dir, e))?;
        }
        self.mem.remove_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Removing the chain leaves what else is in its directory (brianmacy/tailscale-rs#24).
    #[test]
    fn removing_the_chain_keeps_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut chonk = DirChonk::open(dir.path()).unwrap();
        fs::write(dir.path().join(AUM_DIR).join("left-over"), b"x").unwrap();
        fs::write(dir.path().join(ANCESTOR_FILE), b"x").unwrap();
        fs::write(dir.path().join("other-state"), b"keep").unwrap();
        chonk.remove_all().unwrap();
        assert!(!dir.path().join(AUM_DIR).exists());
        assert!(!dir.path().join(ANCESTOR_FILE).exists());
        assert_eq!(fs::read(dir.path().join("other-state")).unwrap(), b"keep");

        // A directory of its own goes.
        let own = dir.path().join("tka");
        let mut chonk = DirChonk::open(&own).unwrap();
        chonk.remove_all().unwrap();
        assert!(!own.exists());
        // Removing again is no error.
        chonk.remove_all().unwrap();
    }
}
