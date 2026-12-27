//! The peer capabilities that the netmap's packet filter grants: its application rules.

use alloc::collections::BTreeMap;
use core::net::IpAddr;

use ipnet::IpNet;
use ts_control_serde::MapResponse;
use ts_packetfilter::{CLEAR_MAP_KEY, DEFAULT_RULESET_NAME};
use ts_packetfilter_serde::{FilterRule, IpRange, SrcIp};

/// One application rule, in an owned form.
#[derive(Debug, Clone)]
struct Rule {
    srcs: Vec<IpRange>,
    /// Destination prefixes, and the capabilities granted towards them.
    grants: Vec<(Vec<IpNet>, Vec<String>)>,
}

impl Rule {
    fn grants(&self, src: IpAddr, dst: IpAddr, cap: &str) -> bool {
        self.srcs.iter().any(|range| range.contains(&src))
            && self.grants.iter().any(|(dsts, caps)| {
                dsts.iter().any(|net| net.contains(&dst)) && caps.iter().any(|c| c == cap)
            })
    }
}

fn app_rules(ruleset: &[FilterRule<'_>]) -> Vec<Rule> {
    ruleset
        .iter()
        .filter_map(FilterRule::as_app)
        .map(|rule| Rule {
            srcs: rule
                .src_ips
                .iter()
                .filter_map(|src| match src {
                    SrcIp::IpRange(range) => Some(range.clone()),
                    SrcIp::NodeCap(_) => None,
                })
                .collect(),
            grants: rule
                .cap_grant
                .iter()
                .map(|grant| {
                    let caps = grant.peer_caps.keys().map(|cap| cap.0.to_owned());
                    (grant.dsts.clone(), caps.collect())
                })
                .collect(),
        })
        .collect()
}

/// What one map response changes about the [`CapGrants`]; hand it to [`CapGrants::apply`].
#[derive(Debug, Clone)]
pub struct CapGrantsUpdate {
    /// From `MapResponse.PacketFilter`: replaces the ruleset named `base`.
    base: Option<Vec<Rule>>,
    /// From `MapResponse.PacketFilters`: `None` deletes the named ruleset.
    named: BTreeMap<String, Option<Vec<Rule>>>,
}

impl CapGrantsUpdate {
    /// `None` if the response says nothing about the packet filter.
    pub(crate) fn from_map_response(response: &MapResponse<'_>) -> Option<Self> {
        if response.packet_filter.is_none() && response.packet_filters.is_empty() {
            return None;
        }

        Some(Self {
            base: response.packet_filter.as_deref().map(app_rules),
            named: response
                .packet_filters
                .iter()
                .map(|(name, rules)| ((*name).to_owned(), rules.as_deref().map(app_rules)))
                .collect(),
        })
    }
}

/// The peer capabilities that the packet filter grants from source addresses towards
/// destination addresses, as Go's `Filter.CapsWithValues`, without the values.
///
/// Rules whose source is a node capability (`cap:...`) are not matched: only the address ranges
/// of a rule's sources count here. Go matches node capabilities only for packets.
///
/// Starts out granting nothing. Keep it up to date by applying each
/// [`StateUpdate::cap_grants`](crate::StateUpdate::cap_grants), in order.
#[derive(Debug, Clone, Default)]
pub struct CapGrants {
    rulesets: BTreeMap<String, Vec<Rule>>,
}

impl CapGrants {
    /// Apply an update, by the same rules as the packet filter's: a whole ruleset replaces
    /// `base`, then `*` clears everything (that ruleset too), then each named ruleset replaces
    /// or deletes the one of its name.
    pub fn apply(&mut self, update: &CapGrantsUpdate) {
        if let Some(rules) = &update.base {
            self.rulesets
                .insert(DEFAULT_RULESET_NAME.to_owned(), rules.clone());
        }
        if ts_packetfilter_state::should_clear_storage(&update.named) {
            self.rulesets.clear();
        }
        for (name, rules) in &update.named {
            if name == CLEAR_MAP_KEY {
                continue;
            }
            match rules {
                Some(rules) => self.rulesets.insert(name.clone(), rules.clone()),
                None => self.rulesets.remove(name),
            };
        }
    }

    /// Whether `src` has been granted the capability `cap` towards `dst`.
    pub fn grants(&self, src: IpAddr, dst: IpAddr, cap: &str) -> bool {
        self.rulesets
            .values()
            .flatten()
            .any(|rule| rule.grants(src, dst, cap))
    }
}

#[cfg(test)]
mod test {
    use futures_util::StreamExt;

    use super::*;
    use crate::client::map_stream;

    const RELAY: &str = "tailscale.com/cap/relay-target";

    /// The grants after each of these map responses, read as they come from control.
    async fn after_each(responses: &[&str]) -> Vec<CapGrants> {
        let stream: Vec<u8> = responses
            .iter()
            .flat_map(|json| {
                let len = u32::try_from(json.len()).unwrap();
                [&len.to_le_bytes(), json.as_bytes()].concat()
            })
            .collect();
        let mut grants = CapGrants::default();
        let all: Vec<_> = map_stream(stream.as_slice())
            .map(|update| {
                if let Some(update) = &update.cap_grants {
                    grants.apply(update);
                }
                grants.clone()
            })
            .collect()
            .await;
        assert_eq!(all.len(), responses.len());
        all
    }

    fn allows(grants: &CapGrants, src: &str, dst: &str, cap: &str) -> bool {
        grants.grants(src.parse().unwrap(), dst.parse().unwrap(), cap)
    }

    fn relay(grants: &CapGrants, src: &str) -> bool {
        allows(grants, src, "100.64.0.1", RELAY)
    }

    #[tokio::test]
    async fn grants_by_source_destination_and_capability() {
        let all = after_each(&[r#"{"PacketFilter": [
            {"SrcIPs": ["100.64.0.2", "fd7a:115c:a1e0::2", "cap:tag"],
             "CapGrant": [{"Dsts": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
                           "CapMap": {"tailscale.com/cap/relay-target": null}}]},
            {"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}
        ]}"#])
        .await;
        let grants = &all[0];

        assert!(relay(grants, "100.64.0.2"));
        assert!(allows(
            grants,
            "fd7a:115c:a1e0::2",
            "fd7a:115c:a1e0::1",
            RELAY
        ));
        assert!(!relay(grants, "100.64.0.3"));
        assert!(!allows(grants, "100.64.0.2", "100.64.0.9", RELAY));
        assert!(!allows(grants, "100.64.0.1", "100.64.0.2", RELAY));
        assert!(!allows(
            grants,
            "100.64.0.2",
            "100.64.0.1",
            "tailscale.com/cap/relay"
        ));
    }

    #[tokio::test]
    async fn rulesets_are_replaced_deleted_and_cleared() {
        fn rule(src: &str) -> String {
            format!(
                r#"[{{"SrcIPs": ["{src}"], "CapGrant": [{{"Dsts": ["100.64.0.1/32"],
                    "CapMap": {{"{RELAY}": null}}}}]}}]"#
            )
        }
        let (two, three, four) = (rule("100.64.0.2"), rule("100.64.0.3"), rule("100.64.0.4"));
        let responses = [
            format!(r#"{{"PacketFilter": {two}, "PacketFilters": {{"a": {three}}}}}"#),
            "{}".to_owned(),
            format!(r#"{{"PacketFilters": {{"a": {four}}}}}"#),
            r#"{"PacketFilters": {"a": null}}"#.to_owned(),
            // A whole filter replaces `base`, and leaves the others.
            format!(r#"{{"PacketFilters": {{"a": {three}}}}}"#),
            format!(r#"{{"PacketFilter": {four}}}"#),
            format!(r#"{{"PacketFilters": {{"*": null, "b": {two}}}}}"#),
            r#"{"PacketFilter": []}"#.to_owned(),
            r#"{"PacketFilters": {"*": null}}"#.to_owned(),
        ];
        let all = after_each(&responses.each_ref().map(String::as_str)).await;

        let granted: Vec<Vec<u8>> = all
            .iter()
            .map(|grants| {
                (2..=4)
                    .filter(|host| relay(grants, &format!("100.64.0.{host}")))
                    .collect()
            })
            .collect();
        let expected: [&[u8]; 9] = [
            &[2, 3],
            &[2, 3],
            &[2, 4],
            &[2],
            &[2, 3],
            &[3, 4],
            &[2],
            &[2],
            &[],
        ];
        assert_eq!(granted, expected);
    }
}
