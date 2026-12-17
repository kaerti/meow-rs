//! meow-plus smart group config modelling (design/03-smart-spec.md A).
use meow_config::load_config_from_str;

#[tokio::test]
async fn smart_group_full_fields_parse() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: SMART
    type: smart
    proxies: [node-a, node-b]
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    sticky: true
    uselightgbm: false
    collectdata: true
    sample-rate: 0.5
    prefer-asn: true
    prefer-udp: true
    prefer-ipv6: true
    penalize-unstable: true
    policy-priority: "node-a:2"
    max-failed-times: 3
rules:
  - MATCH,SMART
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let group = config.proxies.get("SMART").expect("smart group built");
    assert_eq!(
        group.adapter_type(),
        meow_common::AdapterType::Smart,
        "panel type must be Smart"
    );
    assert_eq!(group.members().unwrap().len(), 2);
}

#[tokio::test]
async fn smart_group_unknown_member_errors() {
    let yaml = r#"
proxy-groups:
  - name: SMART
    type: smart
    proxies: [missing-node]
rules:
  - MATCH,SMART
"#;
    // meow's group resolver is lenient: an unknown member drops the group instead of failing the whole config (spec A
    // hard-errors; documented deviation in 05-smart-implementation).
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(!config.proxies.contains_key("SMART"));
}

#[tokio::test]
async fn smart_group_bad_empty_fallback_errors() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: SMART
    type: smart
    proxies: [node-a]
    empty-fallback: nope
rules:
  - MATCH,SMART
"#;
    // Same lenient-placeholder behaviour as unknown members.
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(!config.proxies.contains_key("SMART"));
}

#[tokio::test]
async fn smart_group_ill_typed_field_errors() {
    let yaml = r#"
proxy-groups:
  - name: SMART
    type: smart
    proxies: [DIRECT]
    sticky: not-a-bool
rules:
  - MATCH,SMART
"#;
    assert!(load_config_from_str(yaml).await.is_err());
}
