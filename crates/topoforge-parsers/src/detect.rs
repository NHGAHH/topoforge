//! 厂商指纹自动识别（关键字加权打分）

use crate::types::{RawCommands, Vendor};

/// 根据 CLI 输出特征打分自动推断厂商
pub fn detect_vendor(cmds: &RawCommands) -> Vendor {
    let mut all = String::new();
    for part in [
        cmds.config.as_deref(),
        cmds.interfaces.as_deref(),
        cmds.mac_table.as_deref(),
        cmds.arp_table.as_deref(),
        cmds.lldp.as_deref(),
        cmds.cdp.as_deref(),
        cmds.lag.as_deref(),
        cmds.routes.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        all.push_str(part);
        all.push('\n');
    }
    let lower = all.to_ascii_lowercase();

    let mut h3c = 0u32;
    let mut huawei = 0u32;
    let mut cisco = 0u32;

    // H3C 强特征
    for kw in [
        "bridge-aggregation",
        "route-aggregation",
        "comware",
        "vlan-interface",
        "port link-aggregation group",
        "ten-gigabitethernet",
        "lldp neighbor-information",
    ] {
        if lower.contains(kw) {
            h3c += 4;
        }
    }
    if lower.contains("learned") {
        h3c += 2;
    }

    // Huawei VRP 强特征
    for kw in ["eth-trunk", "vlanif", "huawei", "vrp", "xgigabitethernet"] {
        if lower.contains(kw) {
            huawei += 4;
        }
    }
    for kw in [
        "gigabitethernet0/0/",
        "neighbor dev",
        "neighbor intf",
        "vlan/vsi",
    ] {
        if lower.contains(kw) {
            huawei += 2;
        }
    }

    // H3C 与 Huawei 共有特征
    for kw in ["sysname ", "port link-type ", "ip binding vpn-instance"] {
        if lower.contains(kw) {
            h3c += 1;
            huawei += 1;
        }
    }

    // Cisco IOS / IOS-XE 强特征（含 LLDP detail 的 `Local Intf:` / `Port id:` / `System Name:` 形态）
    for kw in [
        "switchport",
        "port-channel",
        "channel-group",
        "cisco ios",
        "etherchannel",
        "vrf forwarding",
        "device id:",
        "local intf:",
        "show ",
    ] {
        if lower.contains(kw) {
            cisco += 4;
        }
    }
    if lower.contains("port id:") && lower.contains("system name:") {
        cisco += 4;
    }
    if lower.contains("dynamic") {
        cisco += 1;
    }
    if cmds.cdp.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        cisco += 4;
    }

    if cisco > h3c && cisco > huawei {
        Vendor::Cisco
    } else if huawei > h3c {
        Vendor::Huawei
    } else {
        Vendor::H3c
    }
}
