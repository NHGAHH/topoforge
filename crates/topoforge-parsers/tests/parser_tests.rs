//! 三厂商 CLI 解析器端到端单元测试（全脱敏合成回显）

use topoforge_core::discover_default;
use topoforge_parsers::{parse_bundle, RawCommands, RawDeviceInput, Vendor};

#[test]
fn test_parse_h3c_huawei_cisco_end_to_end() {
    let inputs = vec![
        RawDeviceInput {
            device_id: "core-h3c".into(),
            mgmt_ip: Some("192.0.2.1".parse().unwrap()),
            hostname: None,
            vendor: Vendor::Auto,
            commands: RawCommands {
                config: Some(
                    r#"
sysname core-h3c
#
interface GigabitEthernet1/0/1
 description To-agg-hw_GE0/0/1
 port link-type trunk
 port link-aggregation group 1
#
interface GigabitEthernet1/0/2
 description To-acc-cisco_Gi0/1
 ip binding vpn-instance corp
 ip address 198.51.100.1 255.255.255.252
#
"#
                    .into(),
                ),
                interfaces: Some(
                    r#"
GigabitEthernet1/0/1 current state: UP
Hardware address: 0200-0001-0001
GigabitEthernet1/0/2 current state: UP
Hardware address: 0200-0001-0002
"#
                    .into(),
                ),
                mac_table: Some(
                    r#"
MAC Address      VLAN ID    State            Port/Nickname
0200-0002-0001   10         Learned          GE1/0/1
"#
                    .into(),
                ),
                arp_table: Some(
                    r#"
IP Address      MAC Address     VLAN  Interface                Aging Type
198.51.100.2    0200-0003-0001  --    GE1/0/2                  1200  D
"#
                    .into(),
                ),
                lldp: Some(
                    r#"
LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:
  Port ID             : GigabitEthernet0/0/1
  System name         : agg-hw
  Management address  : 192.0.2.2
"#
                    .into(),
                ),
                routes: Some(
                    r#"
Destination/Mask   Proto   Pre Cost        NextHop         Interface
0.0.0.0/0          Static  60  0           198.51.100.2    GE1/0/2
"#
                    .into(),
                ),
                ..Default::default()
            },
        },
        RawDeviceInput {
            device_id: "agg-hw".into(),
            mgmt_ip: Some("192.0.2.2".parse().unwrap()),
            hostname: None,
            vendor: Vendor::Auto,
            commands: RawCommands {
                config: Some(
                    r#"
sysname agg-hw
#
interface GigabitEthernet0/0/1
 port link-type trunk
 eth-trunk 1
#
"#
                    .into(),
                ),
                interfaces: Some(
                    r#"
GigabitEthernet0/0/1 current state : UP
Hardware address is 0200-0002-0001
"#
                    .into(),
                ),
                mac_table: Some(
                    r#"
MAC Address    VLAN/VSI   Learned-From       Type
0200-0001-0001 10         GE0/0/1            dynamic
"#
                    .into(),
                ),
                lldp: Some(
                    r#"
Local Intf      Neighbor Dev   Neighbor Intf          Exptime
GE0/0/1         core-h3c       GigabitEthernet1/0/1   100
"#
                    .into(),
                ),
                ..Default::default()
            },
        },
        RawDeviceInput {
            device_id: "acc-cisco".into(),
            mgmt_ip: Some("192.0.2.3".parse().unwrap()),
            hostname: None,
            vendor: Vendor::Auto,
            commands: RawCommands {
                config: Some(
                    r#"
hostname acc-cisco
!
interface GigabitEthernet0/1
 ip vrf forwarding corp
 ip address 198.51.100.2 255.255.255.252
 channel-group 2 mode active
!
"#
                    .into(),
                ),
                interfaces: Some(
                    r#"
GigabitEthernet0/1 is up, line protocol is up
  Hardware is Gigabit Ethernet, address is 0200.0003.0001 (bia 0200.0003.0001)
"#
                    .into(),
                ),
                mac_table: Some(
                    r#"
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0200.0001.0002    DYNAMIC     Gi0/1
"#
                    .into(),
                ),
                cdp: Some(
                    r#"
-------------------------
Device ID: core-h3c
IP address: 192.0.2.1
Interface: GigabitEthernet0/1,  Port ID (outgoing port): GigabitEthernet1/0/2
"#
                    .into(),
                ),
                ..Default::default()
            },
        },
    ];

    let parsed = parse_bundle(&inputs);
    assert_eq!(parsed.reports.len(), 3);
    assert_eq!(parsed.reports[0].detected_vendor, Vendor::H3c);
    assert_eq!(parsed.reports[1].detected_vendor, Vendor::Huawei);
    assert_eq!(parsed.reports[2].detected_vendor, Vendor::Cisco);

    let result = discover_default(&parsed.snapshot);
    assert_eq!(result.nodes.len(), 3);
    assert_eq!(
        result.links.len(),
        2,
        "应推导得到 core-h3c<->agg-hw 和 core-h3c<->acc-cisco"
    );
}

#[test]
fn test_cisco_lldp_only_h3c_list_and_secret_redaction() {
    // 1. Auto 模式下 Cisco LLDP-only 不应被误判为 H3C
    let cisco_lldp = vec![RawDeviceInput {
        device_id: "c1".into(),
        vendor: Vendor::Auto,
        commands: RawCommands {
            lldp: Some(
                r#"
------------------------------------------------
Local Intf: Gi0/1
Chassis id: 0200.0002.0001
Port id: Gi0/2
System Name: c2
"#
                .into(),
            ),
            ..Default::default()
        },
        ..Default::default()
    }];
    let parsed_c = parse_bundle(&cisco_lldp);
    assert_eq!(parsed_c.reports[0].detected_vendor, Vendor::Cisco);
    assert_eq!(parsed_c.snapshot.neighbor_entries.len(), 1);
    assert_eq!(
        parsed_c.snapshot.neighbor_entries[0].local_port,
        "GigabitEthernet0/1"
    );

    // 2. H3C list 模式（表头含 Port ID）必须正确解析且分支可达
    let h3c_list = vec![RawDeviceInput {
        device_id: "h1".into(),
        vendor: Vendor::H3c,
        commands: RawCommands {
            lldp: Some(
                r#"
Local Interface Chassis ID      Port ID                    System Name
GE1/0/1         0200-0002-0001  GigabitEthernet1/0/2       h2
"#
                .into(),
            ),
            ..Default::default()
        },
        ..Default::default()
    }];
    let parsed_h = parse_bundle(&h3c_list);
    assert_eq!(parsed_h.snapshot.neighbor_entries.len(), 1);
    assert_eq!(
        parsed_h.snapshot.neighbor_entries[0]
            .remote_hostname
            .as_deref(),
        Some("h2")
    );

    // 3. ParseReport 必须脱敏未识别的凭据/密钥行（含 `password=secret` 与 `token:abc` 形态）
    let secret_mac = vec![RawDeviceInput {
        device_id: "s1".into(),
        vendor: Vendor::H3c,
        commands: RawCommands {
            mac_table: Some(
                "password cipher SUPER_SECRET_VALUE\npassword=INLINE_SECRET\ntoken:COLON_SECRET\n"
                    .into(),
            ),
            ..Default::default()
        },
        ..Default::default()
    }];
    let parsed_s = parse_bundle(&secret_mac);
    assert_eq!(parsed_s.reports[0].unrecognized_samples.len(), 3);
    for (_, sample) in &parsed_s.reports[0].unrecognized_samples {
        assert!(
            !sample.contains("SUPER_SECRET_VALUE"),
            "secret leaked: {sample}"
        );
        assert!(
            !sample.contains("INLINE_SECRET"),
            "inline secret leaked: {sample}"
        );
        assert!(
            !sample.contains("COLON_SECRET"),
            "colon secret leaked: {sample}"
        );
        assert!(
            sample.contains("<REDACTED>"),
            "expected redaction marker: {sample}"
        );
    }
}
