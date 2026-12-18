//! The names that this node must not answer as an exit node's DNS proxy, from the netmap's
//! `DNSConfig.ExitNodeFilteredSet`, as Go's `allowExitNodeDNSProxyToServeName`.

use std::sync::Arc;

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};

use crate::{Error, env::Env};

/// Holds the latest filtered set. Until control has sent a netmap, it refuses every name, as Go
/// does without one.
pub struct ExitDnsFilter {
    filtered: Option<Vec<String>>,
}

impl kameo::Actor for ExitDnsFilter {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.register(None, &slf).await?;
        Ok(Self { filtered: None })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for ExitDnsFilter {
    type Reply = ();

    async fn handle(
        &mut self,
        update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        match &update.exit_node_filtered_set {
            Some(filtered) => self.filtered = Some(filtered.clone()),
            // A netmap without a DNS config filters nothing.
            None if self.filtered.is_none() => self.filtered = Some(Vec::new()),
            None => {}
        }
    }
}

/// Whether this node, as an exit node, may answer DNS queries for `name` for its peers.
#[derive(Debug, Clone)]
pub struct ExitNodeDnsAllows {
    /// The name asked for, with or without its trailing dot.
    pub name: String,
}

impl Message<ExitNodeDnsAllows> for ExitDnsFilter {
    type Reply = bool;

    async fn handle(
        &mut self,
        msg: ExitNodeDnsAllows,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> bool {
        self.filtered
            .as_deref()
            .is_some_and(|filtered| allows(filtered, &msg.name))
    }
}

/// Go's `allowExitNodeDNSProxyToServeName`: entries that start with a dot match names that end
/// in them (not the suffix itself), others match the whole name; case doesn't matter.
fn allows(filtered: &[String], name: &str) -> bool {
    let name = name.trim_end_matches('.').to_lowercase();
    !filtered.iter().any(|bad| match bad.strip_prefix('.') {
        Some(suffix) => has_suffix(&name, suffix),
        None => !bad.is_empty() && name == bad.trim_end_matches('.'),
    })
}

/// Go's `dnsname.HasSuffix`: `name` ends in `.suffix`.
fn has_suffix(name: &str, suffix: &str) -> bool {
    let suffix = suffix.trim_end_matches('.');
    !suffix.is_empty()
        && name
            .strip_suffix(suffix)
            .is_some_and(|base| base.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtered_names_are_refused() {
        let filtered = [".ts.net", "secret.example.com", ""].map(String::from);
        assert!(!allows(&filtered, "node.tailnet.ts.net."));
        assert!(!allows(&filtered, "Node.Tailnet.TS.net"));
        // A suffix entry needs a label in front of it.
        assert!(allows(&filtered, "ts.net"));
        assert!(allows(&filtered, "nots.net"));
        assert!(!allows(&filtered, "secret.example.com."));
        assert!(allows(&filtered, "a.secret.example.com"));
        assert!(allows(&filtered, "example.com"));
        assert!(allows(&[], "example.com"));
    }
}
