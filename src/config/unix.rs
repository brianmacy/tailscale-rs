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

/// Whether the file belongs to the user that this program runs as.
pub async fn is_ours(f: &tokio::fs::File) -> std::io::Result<bool> {
    Ok(f.metadata().await?.uid() == rustix::process::geteuid().as_raw())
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
    async fn only_our_own_file_is_ours() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let ours = tokio::fs::File::from_std(tmp.into_file());
        assert!(is_ours(&ours).await.unwrap());
        if !rustix::process::geteuid().is_root() {
            let of_root = tokio::fs::File::open("/").await.unwrap();
            assert!(!is_ours(&of_root).await.unwrap());
        }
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
