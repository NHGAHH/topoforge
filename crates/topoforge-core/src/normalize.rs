//! 跨厂商端口全名/别名归一、端口类型推断与主机名归一化

use crate::model::PortKind;

/// 常见厂商端口前缀归一化映射（按前缀长度降序匹配，避免短前缀吞掉长前缀）
const PORT_PREFIX_MAP: &[(&str, &str)] = &[
    // 聚合接口
    ("bridge-aggregation", "Bridge-Aggregation"),
    ("route-aggregation", "Route-Aggregation"),
    ("port-channel", "Port-channel"),
    ("eth-trunk", "Eth-Trunk"),
    ("bagg", "Bridge-Aggregation"),
    ("ragg", "Route-Aggregation"),
    ("po", "Port-channel"),
    // SVI / 环回 / 管理口
    ("vlan-interface", "Vlan-interface"),
    ("vlanif", "Vlan-interface"),
    ("loopback", "Loopback"),
    ("lo", "Loopback"),
    ("m-gigabitethernet", "M-GigabitEthernet"),
    ("management", "Management"),
    ("mgmt", "Management"),
    // 以太网口（高速率优先）
    ("hundredgigabitethernet", "HundredGigE"),
    ("hundredgige", "HundredGigE"),
    ("100ge", "HundredGigE"),
    ("hu", "HundredGigE"),
    ("fortygigabitethernet", "FortyGigE"),
    ("fortygige", "FortyGigE"),
    ("40ge", "FortyGigE"),
    ("fo", "FortyGigE"),
    ("twentyfivegige", "TwentyFiveGigE"),
    ("25ge", "TwentyFiveGigE"),
    ("twe", "TwentyFiveGigE"),
    ("ten-gigabitethernet", "Ten-GigabitEthernet"),
    ("tengigabitethernet", "Ten-GigabitEthernet"),
    ("xgigabitethernet", "Ten-GigabitEthernet"),
    ("xge", "Ten-GigabitEthernet"),
    ("ten", "Ten-GigabitEthernet"),
    ("te", "Ten-GigabitEthernet"),
    ("gigabitethernet", "GigabitEthernet"),
    ("gig", "GigabitEthernet"),
    ("ge", "GigabitEthernet"),
    ("gi", "GigabitEthernet"),
    ("fastethernet", "FastEthernet"),
    ("fe", "FastEthernet"),
    ("fa", "FastEthernet"),
    ("ethernet", "Ethernet"),
    ("eth", "Ethernet"),
];

/// 归一化端口名称，统一不同厂商全名/简写差异（例如 `GE1/0/1` -> `GigabitEthernet1/0/1`）
pub fn normalize_port_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    for (prefix, canonical) in PORT_PREFIX_MAP {
        if let Some(rest) = lower.strip_prefix(prefix) {
            // 仅当剩余部分为空，或以数字、斜杠、点号、短横线或空格起始时才视为完整端口前缀
            let valid_boundary = rest.is_empty()
                || rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit() || matches!(c, '/' | '.' | '-' | ' '));
            if valid_boundary {
                let suffix = trimmed[prefix.len()..].trim();
                return format!("{canonical}{suffix}");
            }
        }
    }
    // 处理 `Vlan100` / `vlan100`（不覆盖非 VLAN 端口）
    if let Some(rest) = lower.strip_prefix("vlan") {
        let rest_trim = rest.trim();
        if !rest_trim.is_empty() && rest_trim.chars().all(|c| c.is_ascii_digit()) {
            return format!("Vlan-interface{rest_trim}");
        }
    }
    trimmed.to_string()
}

/// 根据规范化端口名推断端口类型（仅在调用方未显式指定或为 `Unknown` 时兜底）
pub fn infer_port_kind(norm_name: &str, explicit: PortKind) -> PortKind {
    if explicit != PortKind::Unknown {
        return explicit;
    }
    let lower = norm_name.to_ascii_lowercase();
    if lower.starts_with("loopback") {
        PortKind::Loopback
    } else if lower.starts_with("vlan-interface")
        || lower.starts_with("vlanif")
        || lower.starts_with("null")
        || lower.starts_with("bvi")
        || lower.starts_with("irb")
    {
        PortKind::Svi
    } else if lower.starts_with("bridge-aggregation")
        || lower.starts_with("route-aggregation")
        || lower.starts_with("eth-trunk")
        || lower.starts_with("port-channel")
    {
        PortKind::Lag
    } else if norm_name.contains('.') {
        PortKind::SubInterface
    } else if lower.starts_with("tunnel")
        || lower.starts_with("virtual")
        || lower.starts_with("vxlan")
    {
        PortKind::Virtual
    } else if lower.contains("ethernet")
        || lower.contains("gige")
        || lower.starts_with("m-gigabit")
        || lower.starts_with("reth")
    {
        PortKind::Physical
    } else {
        PortKind::Unknown
    }
}

/// 判断端口是否属于应排除在 L2/L3 物理邻接之外的虚拟接口（SVI / Loopback / Virtual / Null）
pub fn is_excluded_l3_port(norm_name: &str, kind: PortKind) -> bool {
    if matches!(kind, PortKind::Loopback | PortKind::Svi | PortKind::Virtual) {
        return true;
    }
    let lower = norm_name.to_ascii_lowercase();
    lower.starts_with("vlan-interface")
        || lower.starts_with("vlanif")
        || lower.starts_with("loopback")
        || lower.starts_with("null")
        || lower.starts_with("vlan")
        || lower.starts_with("tunnel")
        || lower.starts_with("virtual")
        || lower.starts_with("vxlan")
}

/// 判断端口是否应排除在 L2 FDB 学习记录之外
pub fn is_excluded_l2_port(norm_name: &str, kind: PortKind) -> bool {
    matches!(kind, PortKind::Loopback | PortKind::Svi)
        || norm_name.to_ascii_lowercase().starts_with("loopback")
        || norm_name.to_ascii_lowercase().starts_with("vlan-interface")
}

/// 归一化主机名（去空白 + 小写）
pub fn normalize_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 提取 FQDN 的短主机名（若含域名后缀则返回首段）
pub fn short_hostname(norm_hostname: &str) -> Option<&str> {
    norm_hostname.split_once('.').map(|(head, _)| head)
}

/// 将聚合组编号与厂商线索转换为标准逻辑端口名
pub fn format_lag_port(vendor_hint: Option<&str>, group_id: &str) -> String {
    let id = group_id.trim();
    match vendor_hint.map(|v| v.to_ascii_lowercase()).as_deref() {
        Some(v) if v.contains("huawei") => format!("Eth-Trunk{id}"),
        Some(v) if v.contains("cisco") => format!("Port-channel{id}"),
        _ => format!("Bridge-Aggregation{id}"),
    }
}

/// 生成按厂商定制的最小补充采集命令建议
pub fn suggest_commands(vendor_hint: Option<&str>, command_type: &str) -> Vec<String> {
    let vendor = vendor_hint.unwrap_or("").to_ascii_lowercase();
    let is_cisco = vendor.contains("cisco") || vendor.contains("ios");
    let is_huawei = vendor.contains("huawei") || vendor.contains("vrp");
    let is_h3c = vendor.contains("h3c") || vendor.contains("comware");

    match command_type {
        "lldp" => {
            if is_cisco {
                vec![
                    "show lldp neighbors detail".into(),
                    "show cdp neighbors detail".into(),
                ]
            } else if is_huawei {
                vec!["display lldp neighbor".into()]
            } else if is_h3c {
                vec!["display lldp neighbor-information verbose".into()]
            } else {
                vec![
                    "display lldp neighbor-information verbose".into(),
                    "display lldp neighbor".into(),
                    "show lldp neighbors detail".into(),
                ]
            }
        }
        "arp" => {
            if is_cisco {
                vec!["show ip arp".into(), "show ip interface brief".into()]
            } else {
                vec!["display arp".into(), "display ip interface brief".into()]
            }
        }
        "mac" => {
            if is_cisco {
                vec!["show mac address-table dynamic".into()]
            } else {
                vec!["display mac-address".into()]
            }
        }
        "lag" => {
            if is_cisco {
                vec!["show etherchannel summary".into()]
            } else if is_huawei {
                vec!["display eth-trunk".into()]
            } else if is_h3c {
                vec!["display link-aggregation verbose".into()]
            } else {
                vec![
                    "display link-aggregation verbose".into(),
                    "display eth-trunk".into(),
                    "show etherchannel summary".into(),
                ]
            }
        }
        "stp" => {
            if is_cisco {
                vec!["show spanning-tree".into()]
            } else {
                vec!["display stp brief".into()]
            }
        }
        _ => {
            if is_cisco {
                vec![
                    "show lldp neighbors detail".into(),
                    "show interfaces status".into(),
                ]
            } else {
                vec![
                    "display lldp neighbor".into(),
                    "display interface brief".into(),
                ]
            }
        }
    }
}
