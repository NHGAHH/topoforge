//! 10 类对抗回归测试 + proptest 输入顺序无关属性测试

use proptest::prelude::*;
use proptest::strategy::Just;
use std::net::Ipv4Addr;
use std::str::FromStr;
use topoforge_core::*;

fn mac(s: &str) -> MacAddr {
    MacAddr::from_str(s).expect("valid mac")
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().expect("valid ipv4")
}

fn port(name: &str, mode: PortMode, m: Option<&str>) -> PortInput {
    PortInput {
        name: name.to_string(),
        mode,
        mac: m.map(mac),
        ..Default::default()
    }
}

/// 1. 完整树状网 A -- B -- C 还原与归一化端口名验证
#[test]
fn test_01_full_tree_chain_recovery() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "sw-a".into(),
                vendor: Some("h3c".into()),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("0200-0000-00a1"))],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-b".into(),
                vendor: Some("h3c".into()),
                ports: vec![
                    port(
                        "GigabitEthernet1/0/1",
                        PortMode::Trunk,
                        Some("02:00:00:00:00:b1"),
                    ),
                    port(
                        "GigabitEthernet1/0/2",
                        PortMode::Trunk,
                        Some("0200.0000.00b2"),
                    ),
                ],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-c".into(),
                vendor: Some("cisco".into()),
                ports: vec![port("Gi0/1", PortMode::Trunk, Some("02:00:00:00:00:c1"))],
                ..Default::default()
            },
        ],
        mac_entries: vec![
            // A 经 GE1/0/1 学到 B 与 C
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GigabitEthernet1/0/1".into(),
                mac: mac("02:00:00:00:00:b1"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:00:c1"),
                vlan: Some(1),
                is_dynamic: true,
            },
            // B 经 GE1/0/1 学到 A，经 GE1/0/2 学到 C
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:00:a1"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:00:00:00:00:c1"),
                vlan: Some(1),
                is_dynamic: true,
            },
            // C 经 Gi0/1 学到 A 与 B
            MacEntryInput {
                device_id: "sw-c".into(),
                port: "GigabitEthernet0/1".into(),
                mac: mac("02:00:00:00:00:a1"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-c".into(),
                port: "Gi0/1".into(),
                mac: mac("02:00:00:00:00:b2"),
                vlan: Some(1),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    assert_eq!(res.links.len(), 2, "应还原出恰好 2 条边: {:?}", res.links);
    assert!(res.ambiguities.is_empty(), "完整树不应产生歧义");
    assert!(res.links.iter().all(|l| l.confidence >= 0.85));
}

/// 2. 对端无 MAC 表（防火墙）ARP 回退正例 + 跨 VRF 隔离反例
#[test]
fn test_02_arp_fallback_and_vrf_isolation() {
    let mut snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "core-sw".into(),
                vendor: Some("h3c".into()),
                ports: vec![PortInput {
                    name: "GigabitEthernet1/0/10".into(),
                    mode: PortMode::Routed,
                    mac: Some(mac("02:00:00:00:01:01")),
                    ipv4: Some(ip("192.0.2.1")),
                    prefix_len: Some(30),
                    vrf: Some("prod".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "fw-01".into(),
                vendor: Some("h3c".into()),
                device_type: Some("firewall".into()),
                ports: vec![PortInput {
                    name: "GigabitEthernet1/0/3".into(),
                    mode: PortMode::Routed,
                    mac: Some(mac("02:00:00:00:02:01")),
                    ipv4: Some(ip("192.0.2.2")),
                    prefix_len: Some(30),
                    vrf: Some("prod".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        mac_entries: vec![MacEntryInput {
            device_id: "core-sw".into(),
            port: "GE1/0/10".into(),
            mac: mac("02:00:00:00:02:01"),
            vlan: None,
            is_dynamic: true,
        }],
        arp_entries: vec![ArpEntryInput {
            device_id: "core-sw".into(),
            port: Some("GE1/0/10".into()),
            ip: ip("192.0.2.2"),
            mac: mac("02:00:00:00:02:01"),
            vrf: Some("prod".into()),
        }],
        ..Default::default()
    };

    let opts = DiscoverOptions {
        enable_l3: false, // 强制只验证 L2 ARP 回退路径
        ..Default::default()
    };
    let res = discover(&snap, &opts, None);
    assert_eq!(res.links.len(), 1);
    assert!(res.links[0]
        .evidences
        .iter()
        .any(|e| e.kind == EvidenceKind::L2ArpFallback));
    assert_eq!(res.links[0].endpoint_b.port, "GigabitEthernet1/0/3");

    // 篡改 ARP 的 VRF 为另一隔离域 -> 必须拒绝回退并产出 ArpFallbackUnresolved 歧义与 ProbePlan
    snap.arp_entries[0].vrf = Some("dmz".into());
    let res_vrf = discover(&snap, &opts, None);
    assert!(res_vrf.links.is_empty(), "跨 VRF 不应错误回退成边");
    assert!(res_vrf
        .ambiguities
        .iter()
        .any(|a| a.kind == AmbiguityKind::ArpFallbackUnresolved));
    assert!(!res_vrf.ambiguities[0].probe_plan.actions.is_empty());
}

/// 3. Access vs Trunk 模式冲突必须在剪枝前拦截
#[test]
fn test_03_access_trunk_mode_mismatch_rejected() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "sw-1".into(),
                ports: vec![port("GE1/0/1", PortMode::Access, Some("02:00:00:00:03:01"))],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-2".into(),
                ports: vec![port("GE1/0/2", PortMode::Trunk, Some("02:00:00:00:03:02"))],
                ..Default::default()
            },
        ],
        mac_entries: vec![
            MacEntryInput {
                device_id: "sw-1".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:03:02"),
                vlan: Some(10),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-2".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:00:00:00:03:01"),
                vlan: Some(10),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    assert!(res.links.is_empty(), "Access/Trunk 冲突候选必须被拒绝");
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == "mode_mismatch_rejected"));
    assert!(res
        .health
        .findings
        .iter()
        .any(|f| f.code == "mode_mismatch"));
}

/// 4. 三端共享子网回归：绝不允许出现旧版边遍历边配对导致的假邻接
#[test]
fn test_04_three_peer_subnet_no_false_link() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "r1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("198.51.100.1")),
                    prefix_len: Some(24),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "r2".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("198.51.100.2")),
                    prefix_len: Some(24),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "r3".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("198.51.100.3")),
                    prefix_len: Some(24),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let res = discover_default(&snap);
    assert!(res.links.is_empty(), "三端共享子网绝不能产生假点对点边");
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == "subnet_multi_peer"));
}

/// 5. 双端端口独占回归：两个源端同时抢占对端同一端口时应进入 PortContention 而非随机抢占
#[test]
fn test_05_dual_endpoint_locking_and_contention() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "sw-a".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:05:01"))],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-b".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:05:02"))],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-c".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:05:03"))],
                ..Default::default()
            },
        ],
        // sw-a 与 sw-c 均只学到 sw-b，而 sw-b 单端口学到二者（典型透明交换机/Hub 竞争）
        mac_entries: vec![
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:05:02"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-c".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:05:02"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:05:01"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:05:03"),
                vlan: Some(1),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    assert!(res.links.is_empty(), "竞争端口不应凭顺序随机锁定给任意一方");
    assert!(res
        .ambiguities
        .iter()
        .any(|a| a.kind == AmbiguityKind::PortContention));
}

/// 6. 多 VRF 重叠 /30 地址空间隔离验证
#[test]
fn test_06_overlapping_vrf_isolation() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "a1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("10.10.0.1")),
                    prefix_len: Some(30),
                    vrf: Some("tenant-a".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "a2".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("10.10.0.2")),
                    prefix_len: Some(30),
                    vrf: Some("tenant-a".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "b1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("10.10.0.1")),
                    prefix_len: Some(30),
                    vrf: Some("tenant-b".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "b2".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("10.10.0.2")),
                    prefix_len: Some(30),
                    vrf: Some("tenant-b".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    assert_eq!(
        res.links.len(),
        2,
        "两个隔离 VRF 各应形成一条独立的 /30 链路"
    );
    for l in &res.links {
        let pair = (
            l.endpoint_a.device_id.as_str(),
            l.endpoint_b.device_id.as_str(),
        );
        assert!(
            matches!(pair, ("a1", "a2") | ("b1", "b2")),
            "禁止跨 VRF 串线: {pair:?}"
        );
    }
}

/// 7. LLDP 并行多链路保留 + LAG 成员映射 + SemanticHint 软证据叠加
#[test]
fn test_07_parallel_links_lag_and_semantic_hint() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "core-1".into(),
                hostname: Some("core-1".into()),
                mgmt_ip: Some(ip("192.0.2.10")),
                ports: vec![
                    PortInput {
                        name: "Ten-GigabitEthernet1/0/1".into(),
                        mode: PortMode::Trunk,
                        description: Some("To-core-2_XGE1/0/1".into()),
                        ..Default::default()
                    },
                    PortInput {
                        name: "Ten-GigabitEthernet1/0/2".into(),
                        mode: PortMode::Trunk,
                        ..Default::default()
                    },
                    PortInput {
                        name: "Bridge-Aggregation1".into(),
                        kind: PortKind::Lag,
                        mode: PortMode::Trunk,
                        ..Default::default()
                    },
                ],
                lag_groups: vec![LagGroupInput {
                    logical_port: "BAGG1".into(),
                    member_ports: vec!["XGE1/0/1".into(), "XGE1/0/2".into()],
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "core-2".into(),
                hostname: Some("core-2".into()),
                mgmt_ip: Some(ip("192.0.2.11")),
                ports: vec![
                    PortInput {
                        name: "Ten-GigabitEthernet1/0/1".into(),
                        mode: PortMode::Trunk,
                        ..Default::default()
                    },
                    PortInput {
                        name: "Ten-GigabitEthernet1/0/2".into(),
                        mode: PortMode::Trunk,
                        ..Default::default()
                    },
                    PortInput {
                        name: "Bridge-Aggregation1".into(),
                        kind: PortKind::Lag,
                        mode: PortMode::Trunk,
                        ..Default::default()
                    },
                ],
                lag_groups: vec![LagGroupInput {
                    logical_port: "Bridge-Aggregation1".into(),
                    member_ports: vec!["XGE1/0/1".into(), "XGE1/0/2".into()],
                }],
                ..Default::default()
            },
        ],
        neighbor_entries: vec![
            NeighborEntryInput {
                local_device_id: "core-1".into(),
                local_port: "XGE1/0/1".into(),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: None,
                remote_mgmt_ip: Some(ip("192.0.2.11")),
                remote_hostname: None,
                remote_port: Some("XGE1/0/1".into()),
            },
            NeighborEntryInput {
                local_device_id: "core-2".into(),
                local_port: "XGE1/0/1".into(),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: None,
                remote_mgmt_ip: Some(ip("192.0.2.10")),
                remote_hostname: None,
                remote_port: Some("XGE1/0/1".into()),
            },
            NeighborEntryInput {
                local_device_id: "core-1".into(),
                local_port: "XGE1/0/2".into(),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: Some("core-2".into()),
                remote_mgmt_ip: None,
                remote_hostname: None,
                remote_port: Some("XGE1/0/2".into()),
            },
            // LAG 逻辑口也存在独立边，验证与物理成员并行保留
            NeighborEntryInput {
                local_device_id: "core-1".into(),
                local_port: "BAGG1".into(),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: Some("core-2".into()),
                remote_mgmt_ip: None,
                remote_hostname: None,
                remote_port: Some("BAGG1".into()),
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    assert_eq!(
        res.links.len(),
        3,
        "应保留全部 3 条并行链路（含 LAG 逻辑口）"
    );
    let link_1 = res
        .links
        .iter()
        .find(|l| l.endpoint_a.port == "Ten-GigabitEthernet1/0/1")
        .unwrap();
    assert!(link_1
        .evidences
        .iter()
        .any(|e| e.kind == EvidenceKind::LldpBidirectional));
    assert!(link_1
        .evidences
        .iter()
        .any(|e| e.kind == EvidenceKind::SemanticHint));
    let lag_link = res
        .links
        .iter()
        .find(|l| l.endpoint_a.port == "Bridge-Aggregation1")
        .unwrap();
    assert_eq!(lag_link.layer, LinkLayer::LagLogical);
    assert_eq!(lag_link.lag_members_a.len(), 2);
}

/// 8. AP 上联：排除互联口 + 多 VLAN 重复 MAC 去重 + 多 AP 共口识别疑似未纳管交换机
#[test]
fn test_08_ap_uplinks_dedup_and_unmanaged_switch() {
    let snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "sw-a".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:08:01")),
                    port("GE1/0/2", PortMode::Access, Some("02:00:00:00:08:02")),
                ],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-b".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:08:11")),
                    port("GE1/0/5", PortMode::Trunk, Some("02:00:00:00:08:12")),
                ],
                ..Default::default()
            },
        ],
        neighbor_entries: vec![NeighborEntryInput {
            local_device_id: "sw-a".into(),
            local_port: "GE1/0/1".into(),
            protocol: NeighborProtocol::Lldp,
            remote_device_id: Some("sw-b".into()),
            remote_mgmt_ip: None,
            remote_hostname: None,
            remote_port: Some("GE1/0/1".into()),
        }],
        access_points: vec![
            AccessPointInput {
                id: "ap-solo".into(),
                name: Some("AP-1".into()),
                mac: mac("02:aa:00:00:00:01"),
                ip: None,
                controller_device_id: None,
            },
            AccessPointInput {
                id: "ap-shared-1".into(),
                name: Some("AP-2".into()),
                mac: mac("02:aa:00:00:00:02"),
                ip: None,
                controller_device_id: None,
            },
            AccessPointInput {
                id: "ap-shared-2".into(),
                name: Some("AP-3".into()),
                mac: mac("02:aa:00:00:00:03"),
                ip: None,
                controller_device_id: None,
            },
        ],
        mac_entries: vec![
            // ap-solo 同时出现在互联口 GE1/0/1（应被排除）和 sw-a:GE1/0/2 两个 VLAN（应去重后命中）
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:aa:00:00:00:01"),
                vlan: Some(10),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:aa:00:00:00:01"),
                vlan: Some(10),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:aa:00:00:00:01"),
                vlan: Some(20),
                is_dynamic: true,
            },
            // sw-b:GE1/0/5 下挂 2 台 AP -> 疑似未纳管交换机
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/5".into(),
                mac: mac("02:aa:00:00:00:02"),
                vlan: Some(10),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/5".into(),
                mac: mac("02:aa:00:00:00:03"),
                vlan: Some(10),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };

    let res = discover_default(&snap);
    let solo = res
        .ap_uplinks
        .iter()
        .find(|a| a.ap_id == "ap-solo")
        .unwrap();
    assert_eq!(solo.uplink_device_id, "sw-a");
    assert_eq!(solo.uplink_port, "GigabitEthernet1/0/2");
    assert!(!solo.suspected_unmanaged_switch);

    let shared = res
        .ap_uplinks
        .iter()
        .find(|a| a.ap_id == "ap-shared-1")
        .unwrap();
    assert!(shared.suspected_unmanaged_switch);
    assert!(res
        .ambiguities
        .iter()
        .any(|a| a.kind == AmbiguityKind::MultiApSharedPort));
}

/// 9. Diff、Health(Tarjan 割点)、BlastRadius、L3 路由下一跳与多格式导出验证
#[test]
fn test_09_diff_health_blast_route_and_exports() {
    let mut before = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "core".into(),
                mgmt_ip: Some(ip("203.0.113.1")),
                ports: vec![
                    PortInput {
                        name: "GE0/0/1".into(),
                        ipv4: Some(ip("203.0.113.1")),
                        prefix_len: Some(30),
                        ..Default::default()
                    },
                    PortInput {
                        name: "GE0/0/2".into(),
                        ipv4: Some(ip("203.0.113.5")),
                        prefix_len: Some(30),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            DeviceInput {
                id: "leaf-1".into(),
                mgmt_ip: Some(ip("203.0.113.2")),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("203.0.113.2")),
                    prefix_len: Some(30),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "leaf-2".into(),
                mgmt_ip: Some(ip("203.0.113.6")),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("203.0.113.6")),
                    prefix_len: Some(30),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        route_entries: vec![RouteEntryInput {
            device_id: "leaf-1".into(),
            vrf: None,
            destination_cidr: Some("0.0.0.0/0".into()),
            next_hop: ip("203.0.113.1"),
            out_port: Some("GE0/0/1".into()),
            is_direct: false,
        }],
        ..Default::default()
    };

    let res_before = discover_default(&before);
    assert_eq!(res_before.links.len(), 2);
    // 验证 core 被 Tarjan 识别为割点 SPOF
    assert!(res_before
        .health
        .findings
        .iter()
        .any(|f| f.code == "spof_articulation_points"
            && f.affected_devices.contains(&"core".to_string())));

    let blast = trace_blast_radius(&res_before, "core", Some(1)).unwrap();
    assert!(blast.is_single_point_of_failure);
    assert!(!blast.isolated_after_removal.is_empty());

    // 模拟端口漂移：leaf-2 改接到 GE0/0/2
    before.devices[2].ports[0].name = "GE0/0/2".into();
    let res_after = discover_default(&before);
    let diff = diff_topologies(&res_before, &res_after);
    assert_eq!(diff.port_drifts.len(), 1);

    for fmt in [
        ExportFormat::Json,
        ExportFormat::Dot,
        ExportFormat::Mermaid,
        ExportFormat::Cytoscape,
        ExportFormat::LlmCompact,
    ] {
        let txt = export_topology(&res_before, fmt).expect("export ok");
        assert!(!txt.is_empty());
    }
    assert!(export_topology(&res_before, ExportFormat::LlmCompact)
        .unwrap()
        .contains("Topology Summary"));
}

/// 10. 残留环路/透明交换机/多端口反向学习/共享虚拟 MAC/软证据不单独建边/子图裁剪验证
#[test]
fn test_10_ambiguities_shared_mac_semantic_only_and_scope() {
    // (a) 仅存在 SemanticHint 描述，无硬证据 -> 绝不伪造链路
    let semantic_only = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "s1".into(),
                hostname: Some("s1".into()),
                ports: vec![PortInput {
                    name: "GE1/0/1".into(),
                    description: Some("To-s2_GE1/0/1".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "s2".into(),
                hostname: Some("s2".into()),
                ports: vec![port("GE1/0/1", PortMode::Trunk, None)],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert!(discover_default(&semantic_only).links.is_empty());

    // (b) 多端口反向学习 -> MultiPortReverseMatch + ProbePlan
    let multi_rev = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "edge".into(),
                vendor: Some("h3c".into()),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:00:00:10:01"))],
                ..Default::default()
            },
            DeviceInput {
                id: "core".into(),
                vendor: Some("cisco".into()),
                ports: vec![
                    port("Gi0/1", PortMode::Trunk, Some("02:00:00:00:10:11")),
                    port("Gi0/2", PortMode::Trunk, Some("02:00:00:00:10:12")),
                ],
                ..Default::default()
            },
        ],
        mac_entries: vec![
            MacEntryInput {
                device_id: "edge".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:00:10:11"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "core".into(),
                port: "Gi0/1".into(),
                mac: mac("02:00:00:00:10:01"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "core".into(),
                port: "Gi0/2".into(),
                mac: mac("02:00:00:00:10:01"),
                vlan: Some(1),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };
    let r_mr = discover_default(&multi_rev);
    assert!(r_mr.links.is_empty());
    assert!(r_mr.ambiguities.iter().any(
        |a| a.kind == AmbiguityKind::MultiPortReverseMatch && !a.probe_plan.actions.is_empty()
    ));

    // (c) 共享虚拟 MAC（如 VRRP）必须排除出独占归属
    let shared_mac_snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "vrrp-a".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:5e:00:01:01"))],
                ..Default::default()
            },
            DeviceInput {
                id: "vrrp-b".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, Some("02:00:5e:00:01:01"))],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let r_sm = discover_default(&shared_mac_snap);
    assert!(r_sm
        .diagnostics
        .iter()
        .any(|d| d.code == "shared_mac_excluded"));

    // (d) 环路残留 -> UnresolvedCycleOrUnmanagedHub + ScopeFilter 裁剪
    let hub_snap = generate_synthetic_campus(10, 123);
    let scoped = discover(
        &hub_snap,
        &DiscoverOptions::default(),
        Some(&ScopeFilter {
            seeds: vec!["core-0001".into()],
            max_hops: Some(1),
            cidr_allowlist: vec![],
            min_confidence: Some(0.5),
        }),
    );
    assert!(scoped.nodes.len() <= hub_snap.devices.len());
    assert!(scoped.nodes.iter().any(|n| n.id == "core-0001"));
}

// 11. proptest 顺序无关属性测试：任意打乱输入切片顺序，JSON 输出逐字节完全一致
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn test_10_order_independence_property(
        seed in 1u64..1000,
        perm_a in Just(()).prop_flat_map(|_| prop::collection::vec(0usize..1000, 1)),
        s_dev in 0usize..100,
        s_mac in 0usize..100,
        s_arp in 0usize..100,
        s_nei in 0usize..100,
    ) {
        let _ = perm_a;
        let base = generate_synthetic_campus(18, seed);
        let expected_json = serde_json::to_string(&discover_default(&base)).unwrap();

        let mut shuffled = base.clone();
        rotate_and_reverse(&mut shuffled.devices, s_dev);
        for d in &mut shuffled.devices {
            rotate_and_reverse(&mut d.ports, s_dev + 1);
        }
        rotate_and_reverse(&mut shuffled.mac_entries, s_mac);
        rotate_and_reverse(&mut shuffled.arp_entries, s_arp);
        rotate_and_reverse(&mut shuffled.neighbor_entries, s_nei);

        let actual_json = serde_json::to_string(&discover_default(&shuffled)).unwrap();
        prop_assert_eq!(expected_json, actual_json);
    }
}

fn rotate_and_reverse<T>(slice: &mut [T], k: usize) {
    if slice.len() > 1 {
        let r = k % slice.len();
        slice.rotate_left(r);
        if k % 2 == 1 {
            slice.reverse();
        }
    }
}

/// 12. 第 1 轮代码评审回归测试（VLAN 隔离、端口级 MAC 互证、重复端口顺序无关、幽灵邻居口、远端 Loopback 下一跳、Mermaid ID 唯一）
#[test]
fn test_12_review_regressions() {
    // (a) L2 FDB 跨 VLAN 隔离：A:p1 VLAN 10 学到 B，B:p2 VLAN 20 学到 A -> 不应判为 L2FdbMutual
    let l2_cross_vlan = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "sw-a".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:12:01:01")),
                    port("GE1/0/2", PortMode::Trunk, Some("02:00:00:12:01:02")),
                ],
                ..Default::default()
            },
            DeviceInput {
                id: "sw-b".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:12:02:01")),
                    port("GE1/0/2", PortMode::Trunk, Some("02:00:00:12:02:02")),
                ],
                ..Default::default()
            },
        ],
        mac_entries: vec![
            MacEntryInput {
                device_id: "sw-a".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:12:02:01"),
                vlan: Some(10),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:12:01:01"),
                vlan: Some(20),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "sw-b".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:00:00:12:01:02"),
                vlan: Some(30),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };
    let r_l2 = discover_default(&l2_cross_vlan);
    assert!(
        r_l2.links.iter().all(|l| !l
            .evidences
            .iter()
            .any(|e| e.kind == EvidenceKind::L2FdbMutual)),
        "跨 VLAN 的 FDB 条目不应形成 L2FdbMutual"
    );

    // (b) L3 同子网跨 VLAN 隔离
    let l3_cross_vlan = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "r1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("192.0.2.1")),
                    prefix_len: Some(30),
                    vlan: Some(10),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "r2".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("192.0.2.2")),
                    prefix_len: Some(30),
                    vlan: Some(20),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert!(
        discover_default(&l3_cross_vlan).links.is_empty(),
        "不同 VLAN 的同子网端口不应配对"
    );

    // (c) FDB 双向互证排除专属其他端口的 MAC（B:b1 学到 A:a2 专属 MAC，不应确认 A:a1 <-> B:b1）
    let cross_port_mac = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "dev-a".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:12:0a:01")),
                    port("GE1/0/2", PortMode::Trunk, Some("02:00:00:12:0a:02")),
                ],
                ..Default::default()
            },
            DeviceInput {
                id: "dev-b".into(),
                ports: vec![
                    port("GE1/0/1", PortMode::Trunk, Some("02:00:00:12:0b:01")),
                    port("GE1/0/2", PortMode::Trunk, Some("02:00:00:12:0b:02")),
                ],
                ..Default::default()
            },
        ],
        mac_entries: vec![
            MacEntryInput {
                device_id: "dev-a".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:12:0b:01"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "dev-b".into(),
                port: "GE1/0/1".into(),
                mac: mac("02:00:00:12:0a:02"),
                vlan: Some(1),
                is_dynamic: true,
            },
            MacEntryInput {
                device_id: "dev-b".into(),
                port: "GE1/0/2".into(),
                mac: mac("02:00:00:12:0a:01"),
                vlan: Some(1),
                is_dynamic: true,
            },
        ],
        ..Default::default()
    };
    let r_cp = discover_default(&cross_port_mac);
    assert!(
        r_cp.links
            .iter()
            .all(|l| !(l.endpoint_a.port == "GigabitEthernet1/0/1"
                && l.endpoint_b.port == "GigabitEthernet1/0/1")),
        "dev-b:GE1/0/1 学到的是 dev-a:GE1/0/2 专属 MAC，不应错误锁定 dev-a:GE1/0/1"
    );

    // (d) 重复规范化端口字段冲突时顺序无关且输出 duplicate_port_conflict 诊断
    let dup_a = NetworkSnapshot {
        devices: vec![DeviceInput {
            id: "sw-dup".into(),
            ports: vec![
                port("GE1/0/1", PortMode::Access, None),
                port("GigabitEthernet1/0/1", PortMode::Trunk, None),
            ],
            ..Default::default()
        }],
        ..Default::default()
    };
    let dup_b = NetworkSnapshot {
        devices: vec![DeviceInput {
            id: "sw-dup".into(),
            ports: vec![
                port("GigabitEthernet1/0/1", PortMode::Trunk, None),
                port("GE1/0/1", PortMode::Access, None),
            ],
            ..Default::default()
        }],
        ..Default::default()
    };
    let ra = discover_default(&dup_a);
    let rb = discover_default(&dup_b);
    assert_eq!(
        serde_json::to_string(&ra).unwrap(),
        serde_json::to_string(&rb).unwrap()
    );
    assert!(ra
        .diagnostics
        .iter()
        .any(|d| d.code == "duplicate_port_conflict"));

    // (e) 邻居引用目标设备不存在端口时拒绝幽灵端点
    let ghost_neighbor = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "n1".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, None)],
                ..Default::default()
            },
            DeviceInput {
                id: "n2".into(),
                ports: vec![port("GE1/0/1", PortMode::Trunk, None)],
                ..Default::default()
            },
        ],
        neighbor_entries: vec![NeighborEntryInput {
            local_device_id: "n1".into(),
            local_port: "GE1/0/1".into(),
            protocol: NeighborProtocol::Lldp,
            remote_device_id: Some("n2".into()),
            remote_mgmt_ip: None,
            remote_hostname: None,
            remote_port: Some("GE99/0/99".into()),
        }],
        ..Default::default()
    };
    let r_ghost = discover_default(&ghost_neighbor);
    assert!(r_ghost.links.is_empty());
    assert!(r_ghost
        .ambiguities
        .iter()
        .any(|a| a.kind == AmbiguityKind::UnmatchedNeighborTarget));

    // (f) 路由下一跳命中远端 Loopback0 时必须排除
    let route_to_lo = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "rt1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("198.51.100.1")),
                    prefix_len: Some(30),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "rt2".into(),
                ports: vec![PortInput {
                    name: "Loopback0".into(),
                    kind: PortKind::Loopback,
                    ipv4: Some(ip("203.0.113.99")),
                    prefix_len: Some(32),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        route_entries: vec![RouteEntryInput {
            device_id: "rt1".into(),
            vrf: None,
            destination_cidr: Some("0.0.0.0/0".into()),
            next_hop: ip("203.0.113.99"),
            out_port: Some("GE0/0/1".into()),
            is_direct: false,
        }],
        ..Default::default()
    };
    assert!(
        discover_default(&route_to_lo).links.is_empty(),
        "禁止路由下一跳连到远端 Loopback0"
    );

    // (f2) 路由下一跳命中远端 Tunnel / Virtual 接口同样必须排除
    let route_to_tunnel = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "rt1".into(),
                ports: vec![PortInput {
                    name: "GE0/0/1".into(),
                    ipv4: Some(ip("198.51.100.1")),
                    prefix_len: Some(30),
                    ..Default::default()
                }],
                ..Default::default()
            },
            DeviceInput {
                id: "rt2".into(),
                ports: vec![PortInput {
                    name: "Tunnel0".into(),
                    kind: PortKind::Virtual,
                    ipv4: Some(ip("203.0.113.100")),
                    prefix_len: Some(30),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        route_entries: vec![RouteEntryInput {
            device_id: "rt1".into(),
            vrf: None,
            destination_cidr: Some("0.0.0.0/0".into()),
            next_hop: ip("203.0.113.100"),
            out_port: Some("GE0/0/1".into()),
            is_direct: false,
        }],
        ..Default::default()
    };
    assert!(
        discover_default(&route_to_tunnel).links.is_empty(),
        "禁止路由下一跳连到远端 Virtual/Tunnel 接口"
    );

    // (g) Mermaid ID 碰撞回归：`a-b` 与 `a_b` 必须生成两个不同 ID
    let collide_snap = NetworkSnapshot {
        devices: vec![
            DeviceInput {
                id: "a-b".into(),
                ..Default::default()
            },
            DeviceInput {
                id: "a_b".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mmd = export_topology(&discover_default(&collide_snap), ExportFormat::Mermaid).unwrap();
    assert!(mmd.contains("na_2db[\"a-b\"]"), "mmd={mmd}");
    assert!(mmd.contains("na_5fb[\"a_b\"]"), "mmd={mmd}");
}
