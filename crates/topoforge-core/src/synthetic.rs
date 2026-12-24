//! 确定性合成拓扑生成器（用于单元测试、属性测试与性能压测，零外部真实数据）

use crate::model::{
    AccessPointInput, ArpEntryInput, DeviceInput, LagGroupInput, MacAddr, MacEntryInput,
    NeighborEntryInput, NeighborProtocol, NetworkSnapshot, PortInput, PortKind, PortMode,
};
use std::net::Ipv4Addr;

/// 简单可复现的 xorshift64 伪随机数生成器
struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

/// 生成包含核心-汇聚-接入三层结构、混合 LLDP/FDB/ARP/L3/LAG/AP 的合成企业网快照
pub fn generate_synthetic_campus(device_count: usize, seed: u64) -> NetworkSnapshot {
    let n = device_count.max(4);
    let mut rng = Xorshift64::new(seed);

    let core_count = 2.min(n);
    let remaining = n - core_count;
    let agg_count = ((remaining as f64) * 0.15).ceil().max(1.0) as usize;
    let agg_count = agg_count.min(remaining);
    let access_count = remaining - agg_count;

    let mut snap = NetworkSnapshot::default();
    let make_mac = |idx: u32, port_idx: u16| -> MacAddr {
        MacAddr::new([
            0x02,
            0x00,
            ((idx >> 8) & 0xff) as u8,
            (idx & 0xff) as u8,
            ((port_idx >> 8) & 0xff) as u8,
            (port_idx & 0xff) as u8,
        ])
    };
    let make_mgmt_ip = |idx: usize| -> Ipv4Addr {
        let octet2 = (idx / 250) as u8;
        let octet3 = ((idx % 250) + 1) as u8;
        Ipv4Addr::new(10, 0, octet2, octet3)
    };

    let mut next_p2p_subnet = 0u32;
    let mut next_p2p = || -> (Ipv4Addr, Ipv4Addr) {
        let base = next_p2p_subnet * 4;
        next_p2p_subnet += 1;
        let b1 = ((base >> 16) & 0xff) as u8;
        let b2 = ((base >> 8) & 0xff) as u8;
        let b3 = (base & 0xff) as u8;
        (
            Ipv4Addr::new(172, 16 + b1, b2, b3 + 1),
            Ipv4Addr::new(172, 16 + b1, b2, b3 + 2),
        )
    };

    // 创建节点基础信息
    let mut devices: Vec<DeviceInput> = Vec::with_capacity(n);
    for i in 0..n {
        let (role, vendor, prefix) = if i < core_count {
            ("core", "h3c", "core")
        } else if i < core_count + agg_count {
            (
                "aggregation",
                if i % 2 == 0 { "huawei" } else { "h3c" },
                "agg",
            )
        } else {
            (
                "access",
                match i % 3 {
                    0 => "cisco",
                    1 => "huawei",
                    _ => "h3c",
                },
                "acc",
            )
        };
        let id = format!("{prefix}-{:04}", i + 1);
        let mut dev = DeviceInput {
            id: id.clone(),
            mgmt_ip: Some(make_mgmt_ip(i)),
            hostname: Some(format!("{id}.example.invalid")),
            vendor: Some(vendor.to_string()),
            device_type: Some(role.to_string()),
            ports: Vec::new(),
            lag_groups: Vec::new(),
            metadata: Default::default(),
        };
        // 每个节点预置一个管理环回口
        dev.ports.push(PortInput {
            name: "Loopback0".to_string(),
            kind: PortKind::Loopback,
            mode: PortMode::Routed,
            mac: Some(make_mac(i as u32 + 1, 0)),
            ipv4: Some(make_mgmt_ip(i)),
            prefix_len: Some(32),
            ..Default::default()
        });
        devices.push(dev);
    }

    let mut port_counters = vec![1u16; n];
    let alloc_port = |devices: &mut [DeviceInput],
                      port_counters: &mut [u16],
                      dev_idx: usize,
                      is_l3: bool,
                      ip_opt: Option<Ipv4Addr>|
     -> (String, MacAddr) {
        let pno = port_counters[dev_idx];
        port_counters[dev_idx] += 1;
        let name = format!("GigabitEthernet1/0/{pno}");
        let mac = make_mac(dev_idx as u32 + 1, pno);
        devices[dev_idx].ports.push(PortInput {
            name: name.clone(),
            kind: PortKind::Physical,
            mode: if is_l3 {
                PortMode::Routed
            } else {
                PortMode::Trunk
            },
            mac: Some(mac),
            ipv4: ip_opt,
            prefix_len: if ip_opt.is_some() { Some(30) } else { None },
            ..Default::default()
        });
        (name, mac)
    };

    // 核心间双链路 + LAG 逻辑口
    if core_count == 2 {
        let (ip_a, ip_b) = next_p2p();
        let (pa1, ma1) = alloc_port(&mut devices, &mut port_counters, 0, true, Some(ip_a));
        let (pb1, mb1) = alloc_port(&mut devices, &mut port_counters, 1, true, Some(ip_b));
        snap.neighbor_entries.push(NeighborEntryInput {
            local_device_id: devices[0].id.clone(),
            local_port: pa1.clone(),
            protocol: NeighborProtocol::Lldp,
            remote_device_id: Some(devices[1].id.clone()),
            remote_mgmt_ip: devices[1].mgmt_ip,
            remote_hostname: devices[1].hostname.clone(),
            remote_port: Some(pb1.clone()),
        });
        snap.neighbor_entries.push(NeighborEntryInput {
            local_device_id: devices[1].id.clone(),
            local_port: pb1,
            protocol: NeighborProtocol::Lldp,
            remote_device_id: Some(devices[0].id.clone()),
            remote_mgmt_ip: devices[0].mgmt_ip,
            remote_hostname: devices[0].hostname.clone(),
            remote_port: Some(pa1),
        });
        let (pa2, _) = alloc_port(&mut devices, &mut port_counters, 0, false, None);
        let (pb2, _) = alloc_port(&mut devices, &mut port_counters, 1, false, None);
        devices[0].lag_groups.push(LagGroupInput {
            logical_port: "Bridge-Aggregation1".to_string(),
            member_ports: vec![pa2],
        });
        devices[1].lag_groups.push(LagGroupInput {
            logical_port: "Bridge-Aggregation1".to_string(),
            member_ports: vec![pb2],
        });
        // 核心间 ARP 互指
        snap.arp_entries.push(ArpEntryInput {
            device_id: devices[0].id.clone(),
            port: Some("GigabitEthernet1/0/1".to_string()),
            ip: ip_b,
            mac: mb1,
            vrf: None,
        });
        snap.arp_entries.push(ArpEntryInput {
            device_id: devices[1].id.clone(),
            port: Some("GigabitEthernet1/0/1".to_string()),
            ip: ip_a,
            mac: ma1,
            vrf: None,
        });
    }

    // 汇聚 -> 核心（L3 /30 或 LLDP）
    for agg_i in core_count..(core_count + agg_count) {
        let parent = rng.next_usize(core_count);
        let (ip_p, ip_c) = next_p2p();
        let (pp, mp) = alloc_port(&mut devices, &mut port_counters, parent, true, Some(ip_p));
        let (pc, mc) = alloc_port(&mut devices, &mut port_counters, agg_i, true, Some(ip_c));
        // 交替使用 LLDP 与 FDB+ARP 验证混合推导
        if agg_i % 2 == 0 {
            snap.neighbor_entries.push(NeighborEntryInput {
                local_device_id: devices[parent].id.clone(),
                local_port: pp.clone(),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: Some(devices[agg_i].id.clone()),
                remote_mgmt_ip: devices[agg_i].mgmt_ip,
                remote_hostname: devices[agg_i].hostname.clone(),
                remote_port: Some(pc.clone()),
            });
        }
        snap.mac_entries.push(MacEntryInput {
            device_id: devices[parent].id.clone(),
            port: pp,
            mac: mc,
            vlan: Some(1),
            is_dynamic: true,
        });
        snap.mac_entries.push(MacEntryInput {
            device_id: devices[agg_i].id.clone(),
            port: pc,
            mac: mp,
            vlan: Some(1),
            is_dynamic: true,
        });
    }

    // 接入 -> 汇聚（纯粹依赖 L2 FDB 剥离推导，部分叠加 LLDP 与 AP）
    for acc_i in (core_count + agg_count)..(core_count + agg_count + access_count) {
        let agg_idx = core_count + rng.next_usize(agg_count);
        let (pp, mp) = alloc_port(&mut devices, &mut port_counters, agg_idx, false, None);
        let (pc, mc) = alloc_port(&mut devices, &mut port_counters, acc_i, false, None);

        snap.mac_entries.push(MacEntryInput {
            device_id: devices[agg_idx].id.clone(),
            port: pp.clone(),
            mac: mc,
            vlan: Some(10),
            is_dynamic: true,
        });
        snap.mac_entries.push(MacEntryInput {
            device_id: devices[acc_i].id.clone(),
            port: pc.clone(),
            mac: mp,
            vlan: Some(10),
            is_dynamic: true,
        });

        // 每 5 台接入挂载一台 AP
        if acc_i % 5 == 0 {
            let ap_mac = MacAddr::new([
                0x02,
                0xaa,
                ((acc_i >> 8) & 0xff) as u8,
                (acc_i & 0xff) as u8,
                0x00,
                0x01,
            ]);
            let ap_port_no = port_counters[acc_i];
            port_counters[acc_i] += 1;
            let ap_port_name = format!("GigabitEthernet1/0/{ap_port_no}");
            devices[acc_i].ports.push(PortInput {
                name: ap_port_name.clone(),
                kind: PortKind::Physical,
                mode: PortMode::Access,
                mac: Some(make_mac(acc_i as u32 + 1, ap_port_no)),
                ..Default::default()
            });
            snap.access_points.push(AccessPointInput {
                id: format!("ap-{:04}", acc_i),
                name: Some(format!("AP-Floor-{}", acc_i % 12 + 1)),
                mac: ap_mac,
                ip: None,
                controller_device_id: Some(devices[0].id.clone()),
            });
            snap.mac_entries.push(MacEntryInput {
                device_id: devices[acc_i].id.clone(),
                port: ap_port_name,
                mac: ap_mac,
                vlan: Some(20),
                is_dynamic: true,
            });
        }
    }

    snap.devices = devices;
    snap
}
