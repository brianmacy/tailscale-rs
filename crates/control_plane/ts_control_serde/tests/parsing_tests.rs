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

/// The names of the fields are the ones that Go writes.
#[test]
fn test_go_field_names() {
    const TEST_NODE: &str = r#"{
        "ID": 1,
        "StableID": "n1",
        "Name": "host.example.ts.net.",
        "Hostinfo": {
            "IPNVersion": "1.106.4",
            "BackendLogID": "b",
            "OS": "macOS",
            "OSVersion": "26.0",
            "RoutableIPs": ["10.0.0.0/8"],
            "WoLMACs": ["00:11:22:33:44:55"],
            "sshHostKeys": ["ssh-ed25519 AAAA"],
            "ExitNodeID": "n2",
            "Env": "kn",
            "Services": [{"Proto": "peerapi4", "Port": 1}, {"Proto": "new-kind", "Port": 2}],
            "TPM": {"Manufacturer": "MSFT", "Model": 3, "FirmwareVersion": 18446744073709551615},
            "NetInfo": {
                "MappingVariesByDestIP": false,
                "WorkingIPv6": true,
                "OSHasIPv6": true,
                "WorkingUDP": true,
                "WorkingICMPv4": true,
                "UPnP": true,
                "PMP": true,
                "PCP": true,
                "PreferredDERP": 1,
                "DERPLatency": {"1-v4": 0.5}
            }
        }
    }"#;

    let node = serde_json::from_str::<Node>(TEST_NODE).expect("could not parse Node");
    let host_info = node.host_info;
    assert_eq!(host_info.ipn_version, "1.106.4");
    assert_eq!(host_info.backend_log_id, "b");
    assert_eq!(host_info.os, "macOS");
    assert_eq!(host_info.os_version, "26.0");
    assert_eq!(host_info.routable_ips.map(|ips| ips.len()), Some(1));
    assert_eq!(host_info.wol_macs.map(|macs| macs.len()), Some(1));
    assert_eq!(host_info.ssh_host_keys.map(|keys| keys.len()), Some(1));
    assert_eq!(host_info.exit_node_id, "n2");
    assert_eq!(host_info.env.to_string(), "kn");
    assert_eq!(host_info.services.map(|services| services.len()), Some(2));
    assert_eq!(host_info.tpm.unwrap().firmware_version, u64::MAX);
    let net_info = host_info.net_info.unwrap();
    assert_eq!(net_info.mapping_varies_by_dest_ip, Some(false));
    for known in [
        net_info.working_ipv6,
        net_info.os_has_ipv6,
        net_info.working_udp,
        net_info.working_icmpv4,
        net_info.upnp,
        net_info.pmp,
        net_info.pcp,
    ] {
        assert_eq!(known, Some(true));
    }
    assert!(net_info.preferred_derp.is_some());
    assert_eq!(net_info.derp_latency.unwrap()["1-v4"], 0.5);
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
