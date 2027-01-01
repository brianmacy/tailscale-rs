use core::fmt::Debug;

use ts_control_serde::HostInfo;
use url::Url;

use crate::HostFacts;

lazy_static::lazy_static! {
    /// The default [`Url`] of the control plane server (aka "coordination server").
    pub static ref DEFAULT_CONTROL_SERVER: Url = Url::parse("https://controlplane.tailscale.com/").unwrap();
}

/// What only the application knows of itself, for the tailnet's admins and their device posture rules. Unset by
/// default: say only what is so.
///
/// Nothing checks it, here or at control: a posture rule on one of these fields, as on the node's hostname or version,
/// goes by what the application claims. Don't rely on one to keep out an application that you don't trust.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppInfo {
    /// The application's own version, such as `1.4.0`. It is shown after the application's name, and left out if that
    /// isn't set. With both, the node's version is theirs, too: see [`Config::format_version`].
    pub version: Option<String>,

    /// How this copy of the application was installed, such as `homebrew`, `appstore` or `deb`
    /// (`HostInfo.Package`). `None` if that isn't known.
    pub package: Option<String>,

    /// Whether the application installs its updates by itself now (`HostInfo.AllowsUpdate`). Set it from the updater's
    /// own setting.
    ///
    /// Control may take it as consent to updates that an admin starts from the admin console, too, as Go's client means
    /// it. This client doesn't carry those out: it answers that they aren't supported.
    pub allows_update: bool,

    /// Whether the node's keys are stored encrypted (`HostInfo.StateEncrypted`): `Some(true)` only if they are in the
    /// Keychain or sealed by a TPM, `Some(false)` if they are in a plain file, as
    /// `Config::default_with_key_file` keeps them, and `None` if that isn't known. An encrypted disk doesn't count.
    pub state_encrypted: Option<bool>,
}

/// Configuration for the control server.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Config {
    /// The URL of the control server to connect to.
    pub server_url: Url,

    /// The hostname of the current node.
    pub hostname: Option<String>,

    /// A name for this type of client.
    ///
    /// This will be reported to the control server in the `HostInfo.App` field.
    pub client_name: Option<String>,

    /// What the application says of itself.
    #[serde(default)]
    pub app_info: AppInfo,

    /// What the system says of itself. The runtime reads it again for each request.
    #[serde(default)]
    pub host: HostFacts,

    /// Public keys of an SSH server on this node, as in `known_hosts` but without the host.
    ///
    /// These are reported in the `HostInfo.sshHostKeys` field, which `tailscale ssh` checks.
    #[serde(default)]
    pub ssh_host_keys: Vec<String>,

    /// Tags to request from the control server.
    pub tags: Vec<String>,

    /// Routes this node offers to the tailnet, as Go's `Prefs.AdvertiseRoutes`: subnets, and
    /// `0.0.0.0/0` with `::/0` to offer itself as an exit node. They are reported in
    /// `HostInfo.RoutableIPs`; an admin of the tailnet still has to approve them.
    #[serde(default)]
    pub advertise_routes: Vec<ipnet::IpNet>,

    /// Whether this node is registered as ephemeral.
    ///
    /// Ephemeral nodes are deleted by control after a short period of inactivity.
    pub ephemeral: bool,

    /// The node key this node had before its current one, when it is moving to a new key: after
    /// its old key expired, or after it signed out. Control then asks the user to sign in, and
    /// moves the node to the new key (`OldNodeKey` in Go's register request).
    #[serde(default)]
    pub old_node_key: Option<ts_keys::NodePublicKey>,

    /// The directory where this node keeps the chain of Tailnet Lock updates that it has verified,
    /// so that after a restart it goes on from them rather than trusting control afresh. With `None`,
    /// on a tailnet that uses Tailnet Lock, every peer that needs a signature is left out.
    #[serde(default)]
    pub tailnet_lock_dir: Option<std::path::PathBuf>,

    /// The file in which this node keeps the last network map from control, to start from it before control
    /// answers, and while control can't be reached, for up to a day after control was last heard. `None`, the
    /// default, keeps none. A peer that control removed meanwhile can reach the node until control's first map.
    #[serde(default)]
    pub kept_netmap_file: Option<std::path::PathBuf>,
}

impl Config {
    /// Get the full client name as a string.
    ///
    /// This takes the form `tailscale-rs ({client_name} {version})`, where the parenthetical is only
    /// provided if self.client_name is set, and the version if the application gave its own.
    pub fn format_client_name(&self) -> String {
        let mut full_name = "tailscale-rs".to_owned();
        if let Some(client_name) = &self.client_name {
            let version = self.app_info.version.iter();
            let version = version.map(|version| format!(" {version}"));
            full_name.push_str(&format!(" ({client_name}{})", version.collect::<String>()));
        }

        full_name
    }

    /// The version that control shows for this node (`HostInfo.IPNVersion`): `{name}-{version}` of the application, such
    /// as `example-1.4.0`, or of this library if the application gave no version. The name is the first word of
    /// `client_name`, in lower case.
    ///
    /// In Go this is the version of Tailscale's own client, and control marks a node whose number is older than its
    /// releases as one without their security updates. A bare number of ours would be compared with those, though it
    /// says nothing about them. With a name in front, none is claimed.
    pub fn format_version(&self) -> String {
        let is_in_word = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
        let name = self.client_name.as_deref().unwrap_or_default();
        let name = name.split(|c| !is_in_word(c)).next().unwrap_or_default();

        match &self.app_info.version {
            Some(version) if !name.is_empty() => format!("{}-{version}", name.to_lowercase()),
            _ => format!("tailscale-rs-{}", crate::PKG_VERSION),
        }
    }

    /// What control is told of this node, in the registration as in the map requests.
    pub fn host_info(&self) -> HostInfo<'_> {
        let HostFacts {
            os,
            os_version,
            distro,
            distro_version,
            distro_code_name,
            machine,
            device_model,
        } = &self.host;
        let ssh_host_keys = self.ssh_host_keys.iter().map(Into::into);

        HostInfo {
            hostname: self.hostname.as_deref().map(Into::into),
            app: self.format_client_name().into(),
            ipn_version: self.format_version().into(),
            os: os.into(),
            os_version: os_version.into(),
            distro: distro.into(),
            distro_version: distro_version.into(),
            distro_code_name: distro_code_name.into(),
            machine: machine.into(),
            device_model: device_model.into(),
            package: self.app_info.package.as_deref().unwrap_or_default().into(),
            allows_update: self.app_info.allows_update,
            state_encrypted: self.app_info.state_encrypted,
            ssh_host_keys: (!self.ssh_host_keys.is_empty()).then(|| ssh_host_keys.collect()),
            request_tags: self
                .request_tags()
                .map(|tags| tags.into_iter().map(Into::into).collect()),
            routable_ips: self.routable_ips(),
            ..Default::default()
        }
    }

    /// Get the tags as `HostInfo.RequestTags` has them: sorted, each once, `None` without any.
    pub fn request_tags(&self) -> Option<Vec<&str>> {
        let mut tags = self.tags.iter().map(String::as_str).collect::<Vec<_>>();
        tags.sort_unstable();
        tags.dedup();

        (!tags.is_empty()).then_some(tags)
    }

    /// The advertised routes as `HostInfo.RoutableIPs` has them: `None` without any, as Go
    /// leaves the field out then.
    pub fn routable_ips(&self) -> Option<Vec<ipnet::IpNet>> {
        (!self.advertise_routes.is_empty()).then(|| self.advertise_routes.clone())
    }
}

impl Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Config")
            .field("hostname", &self.hostname)
            .field("server_url", &self.server_url.as_str())
            .field("client_name", &self.client_name)
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_CONTROL_SERVER.clone(),
            hostname: gethostname::gethostname().into_string().ok(),
            client_name: None,
            app_info: AppInfo::default(),
            host: HostFacts::default(),
            ssh_host_keys: Vec::new(),
            tags: Default::default(),
            advertise_routes: Vec::new(),
            ephemeral: false,
            old_node_key: None,
            tailnet_lock_dir: None,
            kept_netmap_file: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_carries_the_name_of_what_it_is_of() {
        let version = |name: Option<&str>, version: Option<&str>| {
            Config {
                client_name: name.map(Into::into),
                app_info: AppInfo {
                    version: version.map(Into::into),
                    ..Default::default()
                },
                ..Default::default()
            }
            .format_version()
        };
        let library = format!("tailscale-rs-{}", crate::PKG_VERSION);

        assert_eq!(version(Some("Example"), Some("1.4.0")), "example-1.4.0");
        assert_eq!(
            version(Some("my-app/1.4.0 port/80"), Some("1.4.0")),
            "my-app-1.4.0"
        );
        assert_eq!(version(Some("Example"), None), library);
        assert_eq!(version(None, Some("1.4.0")), library);
        assert_eq!(version(Some(" "), Some("1.4.0")), library);
        assert_eq!(version(None, None), library);
    }
}
