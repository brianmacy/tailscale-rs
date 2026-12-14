#![allow(missing_docs)]

use ts_control_serde::{DerpMap, HostInfo, MapResponse, Node};

#[test]
fn test_map_response_parse() {
    const TEST_MAP_RESPONSE: &str = include_str!("data/map_response.json");

    let resp = serde_json::from_str::<MapResponse>(TEST_MAP_RESPONSE)
        .expect("could not parse MapResponse");
    println!("{resp:#?}");
}

#[test]
fn test_node_parse() {
    const TEST_NODE: &str = include_str!("data/node.json");

    let node = serde_json::from_str::<Node>(TEST_NODE).expect("could not parse Node");
    println!("{node:#?}");
}

/// Go's encoder writes `&`, `<` and `>` as escapes, and they can be in everything that people name,
/// so none of these strings can always be borrowed from the input.
#[test]
fn test_map_response_with_escaped_names() {
    const TEST_MAP_RESPONSE: &str = r#"{
        "Domain": "AT\u0026T",
        "PeersChanged": [{
            "ID": 1,
            "StableID": "n1",
            "Name": "host.example.ts.net."
        }],
        "DERPMap": {"Regions": {"900": {
            "RegionID": 900,
            "RegionCode": "r\u0026d",
            "RegionName": "Research \u0026 Development",
            "Nodes": [{"Name": "900\u0026a", "RegionID": 900, "HostName": "derp.example.com"}]
        }}},
        "DNSConfig": {"ExtraRecords": [{"Name": "a.example.com", "Type": "TXT", "Value": "a\u0026b"}]},
        "UserProfiles": [{"ID": 1, "LoginName": "a\u0026b@example.com", "DisplayName": "AT\u0026T"}]
    }"#;

    let resp = serde_json::from_str::<MapResponse>(TEST_MAP_RESPONSE)
        .expect("could not parse MapResponse with escapes");

    assert_eq!(resp.domain, "AT&T");
    let users = resp.user_profiles;
    assert_eq!(users[0].login_name, "a&b@example.com");
    assert_eq!(users[0].display_name.as_deref(), Some("AT&T"));
    assert_eq!(resp.peers_changed.unwrap()[0].name, "host.example.ts.net.");
}

/// The same for what a device says about itself.
#[test]
fn test_host_info_with_escaped_names() {
    const TEST_HOST_INFO: &str = r#"{
        "OS": "macOS",
        "OSVersion": "\u003c26\u003e",
        "Hostname": "Tom \u0026 \"Jerry\"",
        "DeviceModel": "Mac\u0026mini",
        "App": "a\\b",
        "RequestTags": ["tag:a\u0026b"],
        "Services": [{"Proto": "tcp", "Port": 1, "Description": "R\u0026D"}],
        "Location": {"Country": "Trinidad \u0026 Tobago"},
        "NetInfo": {"LinkType": "a\u0026b", "FirewallMode": "nft\u0026"}
    }"#;

    let host_info = serde_json::from_str::<HostInfo>(TEST_HOST_INFO)
        .expect("could not parse HostInfo with escapes");

    assert_eq!(host_info.hostname.as_deref(), Some("Tom & \"Jerry\""));
    assert_eq!(host_info.os_version, "<26>");
    assert_eq!(host_info.device_model, "Mac&mini");
    assert_eq!(host_info.app, "a\\b");
}

/// Validates that a `DerpMap` with "omitDefaultRegions" set is properly parsed.
#[test]
fn test_derp_map_omit_default_regions() {
    const TEST_DERP_MAP: &str = include_str!("data/derp_map_odr.json");

    let map = serde_json::from_str::<DerpMap>(TEST_DERP_MAP)
        .expect("could not parse DerpMap with omit_default_regions");
    assert!(
        map.omit_default_regions,
        "omit_default_regions should be true"
    );
}
