//! Types and utilities for configuring a Tailscale [`Device`](crate::Device).

use std::path::Path;

use tokio::io::AsyncReadExt;
#[doc(inline)]
pub use ts_control::AppInfo;
use ts_keys::PersistState;

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

const CONTROL_URL_VAR: &str = "TS_CONTROL_URL";
const HOSTNAME_VAR: &str = "TS_HOSTNAME";
const AUTHKEY_VAR: &str = "TS_AUTH_KEY";

/// Config for connecting to Tailscale.
pub struct Config {
    /// The cryptographic keys representing this node's identity.
    pub key_state: PersistState,

    // TODO(npry): let clients also define an app name once the sdk-level name moves
    //  to a dedicated field
    /// The name of this client.
    ///
    /// This is reported to control in the `Hostinfo.App` field.
    pub client_name: Option<String>,

    /// What the application says of itself: its version, how it was installed, whether it updates itself, and whether
    /// it keeps this node's keys encrypted. [`Device::set_app_info`](crate::Device::set_app_info) changes it later.
    ///
    /// What the device is and runs is read from the system.
    pub app_info: AppInfo,

    /// Public keys of an SSH server that the application runs on this node, such as
    /// `ssh-ed25519 AAAA...`.
    ///
    /// They are announced to the tailnet, so that `tailscale ssh` can verify the server.
    pub ssh_host_keys: Vec<String>,

    /// The URL of the control server to connect to.
    pub control_server_url: url::Url,

    /// The hostname this node will request.
    ///
    /// If left blank, uses the hostname reported by the OS.
    pub requested_hostname: Option<String>,

    /// Tags this node will request.
    pub requested_tags: Vec<String>,

    /// Routes this node offers to the tailnet, as `tailscale set --advertise-routes`: subnets,
    /// and both `0.0.0.0/0` and `::/0` to offer itself as an exit node
    /// (`--advertise-exit-node`). An admin of the tailnet still has to approve them.
    ///
    /// Only the offer is made here: forwarding the packets is up to the application, which gets
    /// them from [`Device::packet_tunnel`](crate::Device::packet_tunnel).
    pub advertise_routes: Vec<ipnet::IpNet>,

    /// Whether this node should register itself as ephemeral.
    ///
    /// This means that the node will be deleted from the tailnet after it is offline for a brief
    /// period. It can be registered again with the same keys in the future but will have a
    /// different node id.
    ///
    /// See the [KB article on ephemeral nodes] for more information.
    ///
    /// [KB article on ephemeral nodes]: https://tailscale.com/docs/features/ephemeral-nodes
    pub ephemeral: bool,

    /// Bytes of buffer for each direction of each UDP socket.
    ///
    /// Datagrams that arrive while the buffer is full are dropped, and counted in
    /// [`DroppedPackets::udp_sockets`](crate::DroppedPackets::udp_sockets). The default of 256 KiB holds 200 full ones.
    /// Raise this and [`udp_message_count`](Config::udp_message_count) together if that is too few. A buffer takes memory
    /// only once datagrams wait in it, and keeps that until its socket is closed.
    pub udp_buffer_size: usize,

    /// Datagrams each direction of each UDP socket can hold, 512 by default.
    pub udp_message_count: usize,

    /// How the TCP connections of this device behave.
    pub tcp: crate::netstack::TcpOptions,

    /// The UDP port for traffic with peers, for example for a rule in a router.
    ///
    /// 0, the default, means any. If the port is taken, the node uses another one.
    pub udp_port: u16,

    /// Whether to ask the router for a port through which peers can reach this node directly, by
    /// NAT-PMP, PCP or UPnP. The default is not to.
    ///
    /// Only packets that peers have encrypted for this node are accepted there. The port is closed again by
    /// [`Device::shutdown`](crate::Device::shutdown), or otherwise by the router within two hours.
    pub port_mapping: bool,

    /// Hear only the devices of these users, by login name in any case (`None`, the default: all devices that the
    /// tailnet's rules let in).
    ///
    /// Packets from any other device are dropped before they reach a socket, a listener or the TCP/IP stack behind them:
    /// from other users, from tagged devices, which act as no user, and from devices whose key has expired or whose user
    /// control has not told this node of. Those devices get no answer at all, not even to a ping. Replies to what this
    /// node sent to them still get in.
    pub allowed_users: Option<Vec<String>>,

    /// The node key this node had before the one in [`key_state`](Config::key_state), when it is
    /// moving to a new key, as after its old key expired: control then asks the user to sign in,
    /// and moves the node to the new key. See [`PersistState::renew_node_key`].
    pub old_node_key: Option<ts_keys::NodePublicKey>,

    /// The directory where this node keeps the chain of Tailnet Lock updates that it has verified,
    /// one directory per node. With it, a restarted node goes on checking peers against the keys it
    /// already trusts. A node on a tailnet that uses Tailnet Lock needs it: without it (`None`, the
    /// default), the node can't keep the chain past a restart, after which it would trust whatever
    /// control sends then, so it leaves out every peer that needs a signature.
    pub tailnet_lock_dir: Option<std::path::PathBuf>,

    /// The file in which the node keeps the last network map from control (`None`, the default: none). With it, a
    /// restarted node reaches its peers and lets them in by the kept map before control answers, and while control
    /// can't be reached, for up to a day after control was last heard. It goes through the same checks as a map from
    /// control: expired node keys, Tailnet Lock signatures and the packet filter. It holds no private key.
    ///
    /// The cost: a peer that control removed while the node was down can reach the node until control's first map,
    /// and while control can't be reached, for up to that day. Signing out, a refused registration or a new node key
    /// removes the file.
    pub kept_netmap_file: Option<std::path::PathBuf>,
}

impl Config {
    /// Create a new config with its [`key_state`](Config::key_state) populated from the
    /// specified key file and using default options for other configuration.
    ///
    /// # Usage model and security
    ///
    /// This function is provided as a convenience that we expect to work for most users in
    /// most cases. As a consequence of this model, `tailscale-rs` expects to own the file:
    /// external modification isn't supported, and we may unilaterally overwrite any
    /// permissions on the specified file, failing if we can't do so. This generally means
    /// unique access to the user `tailscale-rs` is running as, with no group or other ACL
    /// permissions (`0600` on unix). A file that its group or others can change is refused, as its keys
    /// may be theirs. A file of root's is loaded as it is, so that an administrator can provide it to a
    /// service that runs as another user.
    ///
    /// The keys are then in a plain file, so [`AppInfo::state_encrypted`] is `Some(false)`. Keep that when you set
    /// the rest of [`app_info`](Config::app_info).
    ///
    /// If you need more control over the permissions on the key file, you should manage
    /// loading and saving of [`PersistState`] yourself and construct [`Config`] directly.
    ///
    /// This function currently logs an error if it can't apply expected permissions. This
    /// will become a hard error in the future.
    ///
    /// As a usability compromise for alternate (non-unix, non-Windows) platforms which
    /// support `std::fs`, a warning is emitted that we don't know how to secure the key
    /// file, but the function succeeds. This may become a hard error in the future.
    pub async fn default_with_key_file(p: impl AsRef<Path>) -> Result<Self, crate::Error> {
        Ok(Config {
            key_state: load_key_file(p, Default::default()).await?,
            app_info: AppInfo {
                state_encrypted: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// Construct a default config, setting certain fields from environment variables.
    ///
    /// The fields are only set if the corresponding environment variable is present, using
    /// the default value otherwise.
    ///
    /// Loads:
    ///
    /// - `control_server_url` from `TS_CONTROL_URL`
    /// - `requested_hostname` from `TS_HOSTNAME`
    pub fn default_from_env() -> Config {
        let mut config = Config::default();

        if let Ok(u) = std::env::var(CONTROL_URL_VAR) {
            match u.parse() {
                Ok(u) => config.control_server_url = u,
                Err(e) => {
                    tracing::error!(error = %e, "parsing {CONTROL_URL_VAR} (fall back to default value)");
                }
            }
        };

        config.requested_hostname = std::env::var(HOSTNAME_VAR).ok();

        config
    }
}

/// Load an auth key from the `TS_AUTH_KEY` environment variable.
pub fn auth_key_from_env() -> Option<String> {
    std::env::var(AUTHKEY_VAR).ok()
}

/// Load key state from a path on the filesystem, or create a file with a new key state if
/// one doesn't exist.
///
/// The `bad_format` argument allows you to specify whether an existing file should be
/// overwritten if the contents can't be parsed.
///
/// # Usage model and security
///
/// This function is provided as a convenience that we expect to work for most users in most
/// cases. As a consequence of this model, `tailscale-rs` expects to semantically own the
/// file: external modification isn't supported, and we may unilaterally overwrite any
/// permissions on the specified file, failing if we can't do so. This generally means
/// unique access to the user `tailscale-rs` is running as, with no group or other ACL
/// permissions (`0600` on unix). A file that its group or others can change is refused, as its keys may
/// be theirs. A file of root's is loaded as it is, so that an administrator can provide it to a service
/// that runs as another user.
///
/// If you need more control over the permissions on the key file, you should manage loading
/// and saving of [`PersistState`] yourself and construct [`Config`] directly.
///
/// This function currently logs an error if it can't apply expected permissions. This
/// will become a hard error in the future.
///
/// As a usability compromise for alternate (non-unix, non-Windows) platforms which support
/// `std::fs`, a warning is emitted that we don't know how to secure the key file, but the
/// function succeeds. This may become a hard error in the future.
pub async fn load_key_file(
    p: impl AsRef<Path>,
    bad_format: BadFormatBehavior,
) -> Result<PersistState, crate::Error> {
    let p = p.as_ref();

    tracing::trace!(key_file = %p.display(), "loading key file");

    let key_file = load_or_init::<KeyFile>(&p, bad_format).await?;
    Ok(key_file.key_state)
}

/// Save key state to a path on the filesystem, as [`load_key_file`] reads it, such as after
/// [`PersistState::renew_node_key`]. The file is replaced whole, with permissions for this user
/// alone (`0600` on unix).
pub async fn save_key_file(
    p: impl AsRef<Path>,
    key_state: &PersistState,
) -> Result<(), crate::Error> {
    let p = p.as_ref();
    tracing::trace!(key_file = %p.display(), "saving key file");
    try_write(
        p,
        &KeyFile {
            key_state: key_state.clone(),
        },
    )
    .await
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
struct KeyFile {
    key_state: PersistState,
}

impl From<&Config> for ts_control::Config {
    fn from(value: &Config) -> ts_control::Config {
        ts_control::Config {
            client_name: value.client_name.clone(),
            app_info: value.app_info.clone(),
            host: Default::default(),
            ssh_host_keys: value.ssh_host_keys.clone(),
            hostname: value.requested_hostname.clone(),
            server_url: value.control_server_url.clone(),
            tags: value.requested_tags.clone(),
            advertise_routes: value.advertise_routes.clone(),
            ephemeral: value.ephemeral,
            old_node_key: value.old_node_key,
            tailnet_lock_dir: value.tailnet_lock_dir.clone(),
            kept_netmap_file: value.kept_netmap_file.clone(),
        }
    }
}

impl From<PersistState> for Config {
    fn from(key_state: PersistState) -> Config {
        Config {
            key_state,
            ..Default::default()
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            key_state: Default::default(),
            client_name: None,
            app_info: AppInfo::default(),
            ssh_host_keys: vec![],
            control_server_url: ts_control::DEFAULT_CONTROL_SERVER.clone(),
            requested_hostname: None,
            requested_tags: vec![],
            advertise_routes: vec![],
            ephemeral: false,
            udp_buffer_size: ts_netstack_smoltcp::netcore::UDP_BUFFER_SIZE,
            udp_message_count: ts_netstack_smoltcp::netcore::UDP_MESSAGE_COUNT,
            tcp: Default::default(),
            udp_port: 0,
            port_mapping: false,
            allowed_users: None,
            old_node_key: None,
            tailnet_lock_dir: None,
            kept_netmap_file: None,
        }
    }
}

/// What to do if the key file can't be parsed.
///
/// Default behavior: return an error.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum BadFormatBehavior {
    /// Return an error.
    #[default]
    Error,

    /// Overwrite the file with a newly-generated set of keys.
    Overwrite,
}

/// Attempt to load a file from a path. If it doesn't exist, create it with the
/// specified default value.
#[tracing::instrument(skip_all, fields(?bad_format_behavior, path = %path.as_ref().display()))]
async fn load_or_init<KeyState>(
    path: impl AsRef<Path>,
    bad_format_behavior: BadFormatBehavior,
) -> Result<KeyState, crate::Error>
where
    KeyState: Default + serde::Serialize + serde::de::DeserializeOwned,
{
    let path = path.as_ref();

    let Some(folder) = path.parent() else {
        tracing::error!("the key file's path names no file");
        return Err(crate::Error::KeyFileRead);
    };
    tokio::fs::create_dir_all(folder).await.map_err(|e| {
        tracing::error!(error = %e, "creating parent dirs for key file");
        crate::Error::KeyFileWrite
    })?;

    match read_file(path).await {
        Ok(contents) => match serde_json::from_slice::<KeyState>(&contents) {
            Ok(state) => return Ok(state),
            Err(e) => match bad_format_behavior {
                BadFormatBehavior::Error => {
                    tracing::error!(error = %e, "parsing key file");
                    return Err(crate::Error::KeyFileRead);
                }
                BadFormatBehavior::Overwrite => {
                    tracing::warn!(
                        error = %e,
                        config_file_contents_len = contents.len(),
                        "failed loading version from key file, overwriting",
                    );
                }
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "reading key file");
            return Err(crate::Error::KeyFileRead);
        }
    }

    let value = KeyState::default();
    try_write(path, &value).await?;
    Ok(value)
}

/// Comparable to [`tokio::fs::read`], but also checks file permissions.
#[tracing::instrument(level = "debug", skip_all, fields(path = %path.as_ref().display()))]
async fn read_file(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    let path = path.as_ref();
    let mut f = tokio::fs::File::open(path).await?;

    cfg_if::cfg_if! {
        if #[cfg(unix)] {
            // As on Windows below: whoever made the file may still have it open.
            let owner = unix::Owner::of(&f).await?;
            if owner == unix::Owner::Other {
                tracing::error!("key file is owned by another user, refusing to load");
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            // TODO(npry): bail with std::io::Error::other, see
            //  https://github.com/tailscale/tailscale-rs/issues/510
            if owner == unix::Owner::Root {
                match unix::RootFile::of(&f).await? {
                    unix::RootFile::Fine => {}
                    unix::RootFile::GroupCanWrite => tracing::warn!(
                        "tailscale-rs keyfile of root can be changed by its group (expected 0640 or less), which only root can fix"
                    ),
                    unix::RootFile::OpenToOthers => {
                        tracing::error!(
                            "tailscale-rs keyfile of root can be read or changed by anyone (expected 0640 or less), refusing to load"
                        );
                        return Err(std::io::ErrorKind::PermissionDenied.into());
                    }
                }
            } else if unix::others_can_write(&f).await? {
                tracing::error!(
                    "tailscale-rs keyfile can be changed by other users (expected 0600), so its keys may be theirs: \
                     refusing to load. If you trust its contents, set its mode to 0600"
                );
                return Err(std::io::ErrorKind::PermissionDenied.into());
            } else if !unix::check_perms(&mut f).await? {
                tracing::error!(
                    "tailscale-rs keyfile has dangerous permissions (expected 0600), other users may have read its keys: fixing (this will become a hard error in the future)"
                );

                if let Err(e) = unix::fix_perms(&mut f).await {
                    tracing::error!(error = %e, "failed to fix permissions for key file");
                }
            }
        } else if #[cfg(windows)] {
            match windows::check_perms(&f) {
                Ok(()) => {},
                Err(windows::CheckError::Windows(e)) => {
                    return Err(e.into());
                },
                Err(e @ windows::CheckError::WrongOwner) => {
                    // NOTE(npry): if you're reading this to debug this error, this is
                    // to mitigate a potential threat vector where another user creates the key file
                    // before tailscale-rs runs for the first time, and they hold open a handle to
                    // it. If this happened, their handle would survive tailscale-rs auto-fixing the
                    // file owner and they would be able to read the key material we write into it.
                    // Hence, the only generally safe behavior in this case is for us to refuse to
                    // load the file if it has the wrong owner.

                    tracing::error!(error = %e, "key file is owned by another user, refusing to load");

                    return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
                },
                // As on unix above.
                Err(e) if windows::others_can_write(&f)? => {
                    tracing::error!(
                        error = %e,
                        "key file can be changed by other users, so its keys may be theirs: refusing to load. If you \
                         trust its contents, let only your own user change it"
                    );

                    return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
                },
                // TODO(npry): bail with std::io::Error::other, see
                //  https://github.com/tailscale/tailscale-rs/issues/510
                Err(e) => {
                    tracing::error!(error = %e, "key file has wrong permissions, other users may have read its keys: fixing (this will become a hard error in the future)");
                    if let Err(e) = windows::fix_perms_of_read_only(&f) {
                        tracing::error!(error = %e, "failed to fix permissions for key file");
                    }
                }
            }
        } else {
            tracing::warn!("protection of key state file permissions is not implemented on this platform");
        }
    }

    let mut contents = vec![];
    f.read_to_end(&mut contents).await?;

    Ok(contents)
}

/// Write the file so that a crash leaves either the old or the new contents, never a torn file:
/// write a temporary file in the same folder, sync it, and rename it over the target. This is what
/// `atomicfile.WriteFile` in the Go client does.
async fn try_write(
    path: impl AsRef<Path>,
    value: &impl serde::Serialize,
) -> Result<(), crate::Error> {
    let path = path.as_ref();

    let contents = serde_json::to_vec(value).map_err(|e| {
        tracing::error!(error = %e, "serializing key state");
        crate::Error::KeyFileWrite
    })?;

    let tmp_path = tmp_path_for(path).ok_or_else(|| {
        tracing::error!("key file path has no file name");
        crate::Error::KeyFileWrite
    })?;

    let result = write_and_rename(&tmp_path, path, &contents).await;
    if let Err(e) = &result {
        tracing::error!(error = %e, "saving key state");
        // The temporary file may not exist yet, and the error that matters is the one above.
        if let Err(e) = tokio::fs::remove_file(&tmp_path).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, tmp_path = %tmp_path.display(), "removing temporary key file");
        }
    }

    result.map_err(|_| crate::Error::KeyFileWrite)
}

/// A name for the temporary file next to `path`, which no other process is likely to use.
fn tmp_path_for(path: &Path) -> Option<std::path::PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(format!(".{:016x}.tmp", rand::random::<u64>()));
    Some(path.with_file_name(name))
}

async fn write_and_rename(tmp_path: &Path, path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    cfg_if::cfg_if! {
        if #[cfg(windows)] {
            let f = windows::open_for_write(tmp_path);
        } else {
            let mut opts = tokio::fs::OpenOptions::new();
            // The name is new, so there is no old file whose mode could be kept.
            opts.write(true).create_new(true);

            #[cfg(unix)]
            {
                opts.mode(0o600);
            }

            #[cfg(not(unix))]
            {
                tracing::warn!(
                    "protection of key state file permissions is not implemented on this platform"
                );
            }

            let f = opts.open(tmp_path).await;
        }
    }

    let mut f = f?;
    f.write_all(contents).await?;
    f.sync_all().await?;
    // Windows can't rename a file that is still open.
    drop(f);

    tokio::fs::rename(tmp_path, path).await?;

    // The new file is in place, so from here on nothing is a failure to save it.
    #[cfg(unix)]
    if let Err(e) = sync_folder(path).await {
        tracing::warn!(
            error = %e,
            "key file is saved, but its folder can't be synced: the old file may be back if the system crashes now"
        );
    }
    Ok(())
}

/// Syncs the folder of the file. Without this the old file may be back after a crash, with keys that control no
/// longer knows.
#[cfg(unix)]
async fn sync_folder(path: &Path) -> std::io::Result<()> {
    let folder = path.parent().filter(|path| !path.as_os_str().is_empty());
    let folder = folder.unwrap_or(Path::new("."));
    tokio::fs::File::open(folder).await?.sync_all().await
}

#[cfg(test)]
mod test {
    use super::*;

    #[tokio::test]
    async fn roundtrip() {
        let state = KeyFile::default();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        tokio::fs::create_dir_all(tmp.path().parent().unwrap())
            .await
            .unwrap();

        try_write(tmp.path(), &state).await.unwrap();

        let loaded = load_or_init::<KeyFile>(tmp.path(), BadFormatBehavior::Error)
            .await
            .unwrap();

        assert_eq!(
            loaded.key_state.machine_key.as_bytes(),
            state.key_state.machine_key.as_bytes()
        );
        assert_eq!(
            loaded.key_state.node_key.as_bytes(),
            state.key_state.node_key.as_bytes()
        );
        assert_eq!(
            loaded.key_state.network_lock_key.as_bytes(),
            state.key_state.network_lock_key.as_bytes()
        );
    }

    /// The keys are in a plain file, which is what control is told (brianmacy/tailscale-rs#74).
    #[tokio::test]
    async fn keys_from_a_file_are_not_said_to_be_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::default_with_key_file(dir.path().join("keys.json")).await;
        assert_eq!(config.unwrap().app_info.state_encrypted, Some(false));
        assert_eq!(Config::default().app_info.state_encrypted, None);
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn write_replaces_the_file_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");

        try_write(&path, &KeyFile::default()).await.unwrap();
        let first = std::fs::read(&path).unwrap();
        let second_state = KeyFile::default();
        try_write(&path, &second_state).await.unwrap();

        assert_eq!(dir_entries(dir.path()), ["keys.json"]);
        assert_ne!(std::fs::read(&path).unwrap(), first);
        let loaded = load_or_init::<KeyFile>(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        assert_eq!(
            loaded.key_state.node_key.as_bytes(),
            second_state.key_state.node_key.as_bytes()
        );
    }

    /// A renewed node key is saved and loaded again, with the machine and network-lock keys kept.
    #[tokio::test]
    async fn a_renewed_node_key_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let mut state = load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        let before = state.clone();

        let old = state.renew_node_key();
        save_key_file(&path, &state).await.unwrap();
        let loaded = load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();

        assert_eq!(old, before.node_key.import().public);
        assert_ne!(loaded.node_key.as_bytes(), before.node_key.as_bytes());
        assert_eq!(loaded.node_key.as_bytes(), state.node_key.as_bytes());
        assert_eq!(loaded.machine_key.as_bytes(), before.machine_key.as_bytes());
        assert_eq!(
            loaded.network_lock_key.as_bytes(),
            before.network_lock_key.as_bytes()
        );
        assert_eq!(dir_entries(dir.path()), ["keys.json"]);
    }

    /// Writing must not modify the old file in place: that is what leaves a torn file when the
    /// process dies in the middle.
    #[cfg(unix)]
    #[tokio::test]
    async fn write_does_not_touch_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");

        try_write(&path, &KeyFile::default()).await.unwrap();
        let old_contents = std::fs::read(&path).unwrap();
        let mut old_file = std::fs::File::open(&path).unwrap();

        try_write(&path, &KeyFile::default()).await.unwrap();

        let mut still_read = vec![];
        std::io::Read::read_to_end(&mut old_file, &mut still_read).unwrap();
        assert_eq!(still_read, old_contents);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn written_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        try_write(&path, &KeyFile::default()).await.unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn failed_write_keeps_the_old_file_and_removes_the_temporary_one() {
        let dir = tempfile::tempdir().unwrap();
        // A directory can't be replaced by a file, so the rename fails.
        let path = dir.path().join("keys.json");
        std::fs::create_dir(&path).unwrap();

        let result = try_write(&path, &KeyFile::default()).await;

        assert_eq!(result, Err(crate::Error::KeyFileWrite));
        assert_eq!(dir_entries(dir.path()), ["keys.json"]);
        assert!(path.is_dir());
    }
}
