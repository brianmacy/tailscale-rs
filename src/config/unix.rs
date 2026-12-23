//! Unix-specific permissions checking.
//!
//! # POSIX ACLs
//!
//! POSIX ACLs treat the owner user separately from other user entries in the ACL. The owner
//! always receives access rights from the user bits of the file mode, while any other user
//! in the ACL has any rights provided by ACL entries masked by the group mode bits (they
//! describe an upper bound on non-owner permissions). Since we set a mode of `0600`, access
//! rights are masked out for all users other than the owner, regardless of what ACL is set.
//! This is desired behavior.

use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// Whom a key file belongs to.
#[derive(Debug, PartialEq, Eq)]
pub enum Owner {
    /// The user that this program runs as.
    Us,
    /// Root, which can read our files anyway. The administrator may provide the keys of a service that runs
    /// as another user.
    Root,
    /// Another user, who may have made the file to know our keys.
    Other,
}

impl Owner {
    /// The owner of the file.
    pub async fn of(f: &tokio::fs::File) -> std::io::Result<Self> {
        let uid = f.metadata().await?.uid();
        Ok(Self::new(uid, rustix::process::geteuid().as_raw()))
    }

    fn new(uid: u32, our_uid: u32) -> Self {
        match uid {
            _ if uid == our_uid => Self::Us,
            0 => Self::Root,
            _ => Self::Other,
        }
    }
}

/// Whether others than root and the file's group can read the file, or others than root can change it.
/// Only root can fix that for a file of root's.
pub async fn is_open_to_others(f: &tokio::fs::File) -> std::io::Result<bool> {
    Ok(f.metadata().await?.permissions().mode() & 0o027 != 0)
}

/// Check perms on the given file, emitting a warning (and returning `false`) if not `0600`.
pub async fn check_perms(f: &mut tokio::fs::File) -> std::io::Result<bool> {
    let meta = f.metadata().await?;
    let mode = meta.permissions().mode() & 0o777;

    if mode == 0o600 {
        return Ok(true);
    }

    Ok(false)
}

/// Set the permissions on `f` to `0600`.
pub async fn fix_perms(f: &mut tokio::fs::File) -> std::io::Result<()> {
    let mut perms = f.metadata().await?.permissions();
    perms.set_mode(0o600);

    f.set_permissions(perms).await?;
    tracing::debug!("set key file permissions to 0600");

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::config::try_write;

    #[tokio::test]
    async fn the_owner_is_told() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let ours = tokio::fs::File::from_std(tmp.into_file());
        assert_eq!(Owner::of(&ours).await.unwrap(), Owner::Us);
        assert!(!is_open_to_others(&ours).await.unwrap());
        if !rustix::process::geteuid().is_root() {
            let of_root = tokio::fs::File::open("/").await.unwrap();
            assert_eq!(Owner::of(&of_root).await.unwrap(), Owner::Root);
            assert!(is_open_to_others(&of_root).await.unwrap());
        }
        assert_eq!(Owner::new(501, 502), Owner::Other);
        assert_eq!(Owner::new(501, 0), Owner::Other);
        assert_eq!(Owner::new(0, 0), Owner::Us);
    }

    /// The administrator may provide the key file of a service that runs as another user
    /// (brianmacy/tailscale-rs#13).
    #[tokio::test]
    async fn a_file_of_root_is_loaded() {
        // One that every system has.
        let contents = crate::config::read_file("/etc/hosts").await.unwrap();
        assert!(!contents.is_empty());
    }

    /// The new contents are there once the file is renamed, so that is no failure even if the
    /// folder can't be synced: here, because it can't be read.
    #[tokio::test]
    async fn a_folder_that_cannot_be_synced_is_no_failure() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("keys");
        let set_mode = |mode| {
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o300);
        let saved = try_write(&path, &"abc").await;
        set_mode(0o700);
        saved.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), br#""abc""#);
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_path_without_a_file_is_an_error() {
        let loaded = crate::config::load_key_file("/", Default::default()).await;
        assert!(loaded.is_err());
    }

    #[tokio::test]
    async fn verify_perms() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::NamedTempFile::new().unwrap();

        let path = tmp.path().to_path_buf();
        let mut f = tokio::fs::File::from_std(tmp.into_file());

        try_write(&path, &"abc").await.unwrap();
        assert!(check_perms(&mut f).await.unwrap());

        let mut perms = f.metadata().await.unwrap().permissions();
        perms.set_mode(0o664);
        f.set_permissions(perms).await.unwrap();

        assert!(!check_perms(&mut f).await.unwrap());
    }
}
