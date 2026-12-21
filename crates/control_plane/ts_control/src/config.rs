use core::fmt::Debug;

use url::Url;

lazy_static::lazy_static! {
    /// The default [`Url`] of the control plane server (aka "coordination server").
    pub static ref DEFAULT_CONTROL_SERVER: Url = Url::parse("https://controlplane.tailscale.com/").unwrap();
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
}

impl Config {
    /// Get the full client name as a string.
    ///
    /// This takes the form `tailscale-rs ({client_name})`, where the parenthetical is only
    /// provided if self.client_name is set.
    pub fn format_client_name(&self) -> String {
        let mut full_name = "tailscale-rs".to_owned();
        if let Some(client_name) = &self.client_name {
            full_name.push_str(&format!(" ({client_name})"));
        }

        full_name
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
            ssh_host_keys: Vec::new(),
            tags: Default::default(),
            advertise_routes: Vec::new(),
            ephemeral: false,
            old_node_key: None,
            tailnet_lock_dir: None,
        }
    }
}
