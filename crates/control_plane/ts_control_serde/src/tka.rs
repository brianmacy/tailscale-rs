//! The requests with which a node keeps its copy of Tailnet Lock's chain in step with control,
//! as Go's `tailcfg.TKA*`. Updates (AUMs) travel as their CBOR wire form in standard base64, and
//! their hashes as unpadded base32 text.
//!
//! Go sends these as `GET` requests with a JSON body over the Noise connection.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use ts_keys::NodePublicKey;

/// Asks `/machine/tka/bootstrap` for what turns Tailnet Lock on or off (Go:
/// `tailcfg.TKABootstrapRequest`).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TkaBootstrapRequest {
    /// This node's capabilities.
    pub version: ts_capabilityversion::CapabilityVersion,
    /// This node's current node key.
    pub node_key: NodePublicKey,
    /// The head of this node's chain, if Tailnet Lock is on here; empty otherwise.
    pub head: String,
}

/// The answer to a [`TkaBootstrapRequest`] (Go: `tailcfg.TKABootstrapResponse`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TkaBootstrapResponse {
    /// The first update of the chain, in base64, to turn Tailnet Lock on.
    #[serde(rename = "GenesisAUM")]
    pub genesis_aum: Option<String>,
    /// The secret that turns Tailnet Lock off, in base64.
    pub disablement_secret: Option<String>,
}

/// Offers control a summary of this node's chain at `/machine/tka/sync/offer` (Go:
/// `tailcfg.TKASyncOfferRequest`).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TkaSyncOfferRequest {
    /// This node's capabilities.
    pub version: ts_capabilityversion::CapabilityVersion,
    /// This node's current node key.
    pub node_key: NodePublicKey,
    /// The head of this node's chain.
    pub head: String,
    /// Some ancestors of the head, newest first.
    pub ancestors: Vec<String>,
}

/// Control's summary of its chain, and the updates it thinks this node lacks (Go:
/// `tailcfg.TKASyncOfferResponse`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TkaSyncOfferResponse {
    /// The head of control's chain.
    pub head: String,
    /// Some ancestors of control's head, newest first.
    pub ancestors: Option<Vec<String>>,
    /// Updates for this node, in base64.
    #[serde(rename = "MissingAUMs")]
    pub missing_aums: Option<Vec<String>>,
}

/// Sends control the updates it lacks, and tells it this node's head, at `/machine/tka/sync/send`
/// (Go: `tailcfg.TKASyncSendRequest`).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TkaSyncSendRequest {
    /// This node's capabilities.
    pub version: ts_capabilityversion::CapabilityVersion,
    /// This node's current node key.
    pub node_key: NodePublicKey,
    /// The head of this node's chain after the updates from control.
    pub head: String,
    /// Updates for control, in base64.
    #[serde(rename = "MissingAUMs")]
    pub missing_aums: Vec<String>,
    /// Whether an administrator asked for this; automatic syncs say no.
    pub interactive: bool,
}

/// Control's head after a [`TkaSyncSendRequest`] (Go: `tailcfg.TKASyncSendResponse`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TkaSyncSendResponse {
    /// The head of control's chain.
    pub head: String,
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// The requests have the field names of Go's `tailcfg` types.
    #[test]
    fn requests_as_go_sends_them() {
        let node_key = NodePublicKey::from_bytes([7; 32]);
        let version = ts_capabilityversion::CapabilityVersion::CURRENT;
        let json = serde_json::to_value(TkaSyncSendRequest {
            version,
            node_key,
            head: "HEAD".into(),
            missing_aums: vec!["AQI=".into()],
            interactive: false,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "Version": version,
                "NodeKey": serde_json::to_value(node_key).unwrap(),
                "Head": "HEAD",
                "MissingAUMs": ["AQI="],
                "Interactive": false,
            })
        );
        let json = serde_json::to_value(TkaBootstrapRequest {
            version,
            node_key,
            head: String::new(),
        })
        .unwrap();
        assert_eq!(json["Head"], "");
        let json = serde_json::to_value(TkaSyncOfferRequest {
            version,
            node_key,
            head: "H".into(),
            ancestors: vec!["A".into()],
        })
        .unwrap();
        assert_eq!(json["Ancestors"], serde_json::json!(["A"]));
    }

    #[test]
    fn answers_as_go_sends_them() {
        let offer: TkaSyncOfferResponse =
            serde_json::from_str(r#"{"Head":"H","Ancestors":["A","B"],"MissingAUMs":["AQI="]}"#)
                .unwrap();
        assert_eq!(offer.head, "H");
        assert_eq!(offer.ancestors.unwrap(), ["A", "B"]);
        assert_eq!(offer.missing_aums.unwrap(), ["AQI="]);
        let bootstrap: TkaBootstrapResponse = serde_json::from_str("{}").unwrap();
        assert!(bootstrap.genesis_aum.is_none() && bootstrap.disablement_secret.is_none());
        let bootstrap: TkaBootstrapResponse =
            serde_json::from_str(r#"{"DisablementSecret":"c2VjcmV0"}"#).unwrap();
        assert_eq!(bootstrap.disablement_secret.unwrap(), "c2VjcmV0");
    }
}
