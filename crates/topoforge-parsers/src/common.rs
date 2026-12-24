//! 解析器公共辅助函数（IP/掩码解析、MAC 提取、路由解析、表头过滤）

use std::net::Ipv4Addr;
use std::str::FromStr;
use topoforge_core::MacAddr;

/// 将点分十进制掩码（如 `255.255.255.252`）或前缀长度（如 `30`）转换为前缀长度
pub fn parse_prefix_len(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    if let Ok(len) = trimmed.parse::<u8>() {
        return (len <= 32).then_some(len);
    }
    let ip: Ipv4Addr = trimmed.parse().ok()?;
    let bits = u32::from(ip);
    // 必须是连续高位 1
    let leading = bits.leading_ones();
    if bits.trailing_zeros() + leading == 32 {
        Some(leading as u8)
    } else {
        None
    }
}

/// 尝试从单个 token 解析合法单播/任意 MAC 地址
pub fn try_parse_mac(token: &str) -> Option<MacAddr> {
    let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | '[' | ']'));
    // 快速拒绝纯数字或含 `/` 的端口名
    if cleaned.contains('/') || cleaned.len() < 12 || cleaned.len() > 17 {
        return None;
    }
    MacAddr::from_str(cleaned).ok()
}

/// 尝试从文本行解析 IPv4 地址
pub fn try_parse_ipv4(token: &str) -> Option<Ipv4Addr> {
    let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | '[' | ']'));
    cleaned.parse().ok()
}

/// 尝试解析 `10.0.0.0/24` 或 `10.0.0.0/255.255.255.0`
pub fn is_cidr_token(token: &str) -> bool {
    let Some((ip_s, mask_s)) = token.split_once('/') else {
        return false;
    };
    ip_s.parse::<Ipv4Addr>().is_ok() && parse_prefix_len(mask_s).is_some()
}

/// 判断是否属于常见表格分隔线或空行
pub fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    t.chars()
        .all(|c| matches!(c, '-' | '=' | '_' | '+' | '*' | ' ' | '#'))
}

/// 在 `Vec<PortInput>` 中按名查找或插入端口
pub fn upsert_port<'a>(
    ports: &'a mut Vec<topoforge_core::PortInput>,
    name: &str,
) -> &'a mut topoforge_core::PortInput {
    let norm = topoforge_core::normalize::normalize_port_name(name);
    if let Some(pos) = ports
        .iter()
        .position(|p| topoforge_core::normalize::normalize_port_name(&p.name) == norm)
    {
        &mut ports[pos]
    } else {
        ports.push(topoforge_core::PortInput {
            name: norm,
            ..Default::default()
        });
        ports.last_mut().expect("just pushed")
    }
}

/// 向聚合组映射追加成员
pub fn add_lag_member(
    lags: &mut std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    logical: &str,
    member: &str,
) {
    let l_norm = topoforge_core::normalize::normalize_port_name(logical);
    let m_norm = topoforge_core::normalize::normalize_port_name(member);
    if !l_norm.is_empty() && !m_norm.is_empty() {
        lags.entry(l_norm).or_default().insert(m_norm);
    }
}

/// 抽取 `key value` 风格行的冒号右侧内容
pub fn value_after_colon<'a>(line: &'a str, key_lower: &str) -> Option<&'a str> {
    let t = line.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with(key_lower) {
        let rest = &t[key_lower.len()..];
        let val = rest.trim_start_matches([':', '=', ' ', '\t']);
        if !val.is_empty() {
            return Some(val.trim());
        }
    }
    None
}
