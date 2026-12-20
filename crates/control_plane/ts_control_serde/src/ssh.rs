//! Who may use Tailscale SSH to connect to this node, and as whom.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::net::SocketAddr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer};

/// Go sends an empty slice or map as `null`.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// The rules for incoming SSH connections. The first that matches decides; without any, a connection is
/// refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SshPolicy {
    /// The rules, in order.
    #[serde(deserialize_with = "null_as_empty")]
    pub rules: Vec<SshRule>,
}

/// Which connections an action applies to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SshRule {
    /// When the rule ends, if it does. After that it no longer matches.
    pub rule_expires: Option<Timestamp>,
    /// Who connects: any one of them has to match.
    #[serde(deserialize_with = "null_as_empty")]
    pub principals: Vec<SshPrincipal>,
    /// From the requested user, or `*` for all others, to the local user. `=` means the same name, though
    /// never root; an empty name means that the rule does not match.
    #[serde(deserialize_with = "null_as_empty")]
    pub ssh_users: BTreeMap<String, String>,
    /// What to do. Without it, the rule does not match.
    pub action: Option<SshAction>,
    /// The environment variables that the client may set, with `*` and `?` as wildcards.
    #[serde(deserialize_with = "null_as_empty")]
    pub accept_env: Vec<String>,
}

/// A node, a user on any node, or everybody. One field that matches is enough.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SshPrincipal {
    /// The stable ID of a node.
    pub node: String,
    /// An address of a node.
    #[serde(rename = "nodeIP")]
    pub node_ip: String,
    /// The login name of the node's owner.
    pub user_login: String,
    /// Everybody.
    pub any: bool,
}

/// What to do with a connection. Rejecting goes before accepting, and that before asking.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SshAction {
    /// Text for the user, shown first.
    pub message: String,
    /// Refuse the connection.
    pub reject: bool,
    /// Accept the connection.
    pub accept: bool,
    /// How long a session may last, in nanoseconds; 0 means without limit.
    pub session_duration: i64,
    /// Whether the client may forward its SSH agent.
    pub allow_agent_forwarding: bool,
    /// A URL on the control server that answers with the next action, such as after the user has signed in
    /// again. Variables such as `$SRC_NODE_IP` have to be filled in.
    pub hold_and_delegate: String,
    /// Whether the client may forward local ports.
    pub allow_local_port_forwarding: bool,
    /// Whether the client may forward remote ports.
    pub allow_remote_port_forwarding: bool,
    /// Where the session has to be recorded.
    #[serde(deserialize_with = "null_as_empty")]
    pub recorders: Vec<SocketAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_as_control_sends_it() {
        let policy: SshPolicy = serde_json::from_str(
            r#"{"rules": [
                {"principals": [{"userLogin": "a@example.com"}, {"nodeIP": "100.64.0.3"}],
                 "sshUsers": {"*": "=", "root": ""},
                 "action": {"holdAndDelegate": "https://unused/machine/ssh/action/$SRC_NODE_ID",
                            "sessionDuration": 43200000000000, "recorders": ["100.64.0.9:80"]},
                 "acceptEnv": ["LC_*"]},
                {"ruleExpires": "2026-12-20T12:00:00Z", "principals": null, "sshUsers": null,
                 "action": {"reject": true, "recorders": null}}
            ]}"#,
        )
        .unwrap();
        let [first, second] = policy.rules.as_slice() else {
            panic!("{policy:?}");
        };
        assert_eq!(first.principals[0].user_login, "a@example.com");
        assert_eq!(first.principals[1].node_ip, "100.64.0.3");
        assert_eq!(first.ssh_users["*"], "=");
        let action = first.action.as_ref().unwrap();
        assert_eq!(action.session_duration, 12 * 3600 * 1_000_000_000);
        assert_eq!(action.recorders.len(), 1);
        assert!(action.hold_and_delegate.ends_with("$SRC_NODE_ID"));
        assert!(second.principals.is_empty() && second.rule_expires.is_some());
        assert!(second.action.as_ref().unwrap().reject);

        let empty: SshPolicy = serde_json::from_str(r#"{"rules": null}"#).unwrap();
        assert!(empty.rules.is_empty());
    }
}
