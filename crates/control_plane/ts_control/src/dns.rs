//! The tailnet's DNS configuration, as control sends it in the netmap.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::net::IpAddr;

pub use ts_control_serde::{DnsResolver, DnsResolverAddr};

/// The tailnet's DNS configuration: what Go's client keeps from `MapResponse.DNSConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsConfig {
    /// Resolvers for every name, when the tailnet overrides the device's own DNS.
    pub resolvers: Vec<DnsResolver>,
    /// Split DNS: a domain, without the final dot, and its resolvers. No resolvers means the
    /// names under the domain are answered from MagicDNS only.
    pub routes: BTreeMap<String, Vec<DnsResolver>>,
    /// Resolvers to use when the device has none of its own.
    pub fallback_resolvers: Vec<DnsResolver>,
    /// Domains to try for short names, without the final dot.
    pub search_domains: Vec<String>,
    /// Whether MagicDNS is on: names of the tailnet are answered at `100.100.100.100`.
    pub magic_dns: bool,
    /// Extra names to answer, besides the devices' own.
    pub extra_records: Vec<DnsRecord>,
    /// Domains whose answers an exit node does not give.
    pub exit_node_filtered_set: Vec<String>,
    /// Names that control helps this node get TLS certificates for, through
    /// [`set_dns`](crate::set_dns) and an ACME DNS-01 challenge. Without the final dot.
    pub cert_domains: Vec<String>,
}

/// An extra record. Only addresses are kept; control sends no other kind today.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsRecord {
    /// The name, without the final dot.
    pub name: String,
    /// The address it has: `A` for IPv4, `AAAA` for IPv6.
    pub address: IpAddr,
}

fn domain(name: &str) -> String {
    name.trim_end_matches('.').into()
}

fn resolvers(list: &[Option<DnsResolver>]) -> Vec<DnsResolver> {
    list.iter().flatten().cloned().collect()
}

impl From<&ts_control_serde::DnsConfig<'_>> for DnsConfig {
    fn from(value: &ts_control_serde::DnsConfig<'_>) -> Self {
        let extra_records = value
            .extra_records
            .iter()
            .filter_map(|record| match record {
                ts_control_serde::DnsRecord::A { name, value } => Some(DnsRecord {
                    name: domain(name),
                    address: (*value).into(),
                }),
                ts_control_serde::DnsRecord::AAAA { name, value } => Some(DnsRecord {
                    name: domain(name),
                    address: (*value).into(),
                }),
                ts_control_serde::DnsRecord::Other { name, ty, .. } => {
                    tracing::debug!(%name, %ty, "extra DNS record of another type left out");
                    None
                }
            })
            .collect();

        Self {
            resolvers: resolvers(&value.resolvers),
            routes: value
                .routes
                .iter()
                .map(|(name, list)| {
                    (
                        domain(name),
                        list.as_deref().map(resolvers).unwrap_or_default(),
                    )
                })
                .collect(),
            fallback_resolvers: resolvers(&value.fallback_resolvers),
            search_domains: value.search_domains.iter().map(|d| domain(d)).collect(),
            magic_dns: value.magic_dns,
            extra_records,
            exit_node_filtered_set: value
                .exit_node_filtered_set
                .iter()
                .map(|d| domain(d))
                .collect(),
            cert_domains: value.cert_domains.iter().map(|d| domain(d)).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    use super::*;

    const CONFIG: &str = r#"{
        "Resolvers": [{"Addr": "1.1.1.1"}, null, {"Addr": "https://dns.example/dns-query"}],
        "Routes": {
            "corp.example.": [{"Addr": "10.0.0.53:5353"}],
            "example.ts.net.": null,
            "lab.example": []
        },
        "Domains": ["example.ts.net."],
        "Proxied": true,
        "ExtraRecords": [
            {"Name": "printer.example.ts.net.", "Value": "100.64.0.9"},
            {"Name": "v6.example.ts.net", "Type": "AAAA", "Value": "fd7a:115c:a1e0::9"}
        ],
        "ExitNodeFilteredSet": [".internal."],
        "CertDomains": ["node.example.ts.net"]
    }"#;

    #[test]
    fn netmap_dns_config_is_kept() {
        let parsed: ts_control_serde::DnsConfig = serde_json::from_str(CONFIG).unwrap();
        let config = DnsConfig::from(&parsed);

        // A bare address gets port 53; the null is skipped; DoH is kept as it is.
        assert_eq!(config.resolvers.len(), 2);
        assert!(matches!(
            &config.resolvers[0].addr,
            DnsResolverAddr::Plaintext(a) if *a == "1.1.1.1:53".parse::<SocketAddr>().unwrap()
        ));
        assert!(
            matches!(&config.resolvers[1].addr, DnsResolverAddr::Https(url) if url == "https://dns.example/dns-query")
        );

        let routes: Vec<(&str, usize)> = config
            .routes
            .iter()
            .map(|(name, list)| (name.as_str(), list.len()))
            .collect();
        assert_eq!(
            routes,
            [
                ("corp.example", 1),
                ("example.ts.net", 0),
                ("lab.example", 0)
            ]
        );
        assert!(matches!(
            &config.routes["corp.example"][0].addr,
            DnsResolverAddr::Plaintext(a) if *a == "10.0.0.53:5353".parse::<SocketAddr>().unwrap()
        ));

        assert_eq!(config.search_domains, ["example.ts.net"]);
        assert!(config.magic_dns);
        assert_eq!(
            config.extra_records,
            [
                DnsRecord {
                    name: "printer.example.ts.net".into(),
                    address: "100.64.0.9".parse().unwrap()
                },
                DnsRecord {
                    name: "v6.example.ts.net".into(),
                    address: "fd7a:115c:a1e0::9".parse().unwrap()
                },
            ]
        );
        assert_eq!(config.exit_node_filtered_set, [".internal"]);
        assert_eq!(config.cert_domains, ["node.example.ts.net"]);
    }
}
