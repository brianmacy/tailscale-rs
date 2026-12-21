use serde::Serialize;
use ts_keys::NodePublicKey;

/// A request for control to add a DNS record for this node, such as the TXT record of an ACME
/// DNS-01 challenge for one of [`DnsConfig::cert_domains`](crate::DnsConfig::cert_domains).
///
/// This is JSON-encoded and sent over the control plane connection to
/// `POST https://<control-plane>/machine/set-dns`. Control answers with an empty JSON object once
/// the record is published.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SetDnsRequest<'a> {
    /// This node's capabilities when using the Noise transport.
    pub version: ts_capabilityversion::CapabilityVersion,
    /// This node's current node key.
    pub node_key: NodePublicKey,
    /// The name of the record, such as `_acme-challenge.` and a cert domain.
    pub name: &'a str,
    /// The type of the record: `TXT` for an ACME DNS-01 challenge.
    #[serde(rename = "Type")]
    pub ty: &'a str,
    /// The value to add.
    pub value: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fields have the names that Go's `tailcfg.SetDNSRequest` has.
    #[test]
    fn as_go_sends_it() {
        let node_key = NodePublicKey::from_bytes([7; 32]);
        let request = SetDnsRequest {
            version: ts_capabilityversion::CapabilityVersion::CURRENT,
            node_key,
            name: "_acme-challenge.mowers.example.ts.net",
            ty: "TXT",
            value: "abc",
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "Version": ts_capabilityversion::CapabilityVersion::CURRENT,
                "NodeKey": serde_json::to_value(node_key).unwrap(),
                "Name": "_acme-challenge.mowers.example.ts.net",
                "Type": "TXT",
                "Value": "abc",
            })
        );
    }
}
