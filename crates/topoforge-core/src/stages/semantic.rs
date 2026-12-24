//! Stage 0b：基于端口 description 的零 AI 确定性软证据（SemanticHint）提取

use crate::model::{CanonicalLinkKey, Endpoint};
use crate::normalize::normalize_port_name;
use crate::stages::index::DeviceIndex;
use std::collections::{BTreeMap, BTreeSet};

/// 单条由端口描述提取的软线索
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemanticHintRecord {
    pub source_endpoint: Endpoint,
    pub target_device_id: String,
    pub target_port: Option<String>,
    pub raw_description: String,
}

/// 软证据索引：只用于融合微调与歧义辅助提示，永不单独生成硬连接
#[derive(Debug, Clone, Default)]
pub struct SemanticHintIndex {
    /// `(source_endpoint, target_device_id)` -> 描述列表
    pub by_src_and_target: BTreeMap<(Endpoint, String), Vec<SemanticHintRecord>>,
    /// 规范链路主键 -> 命中线索（仅当端口也精确匹配或对端设备吻合时挂载）
    pub by_link: BTreeMap<CanonicalLinkKey, Vec<SemanticHintRecord>>,
}

impl SemanticHintIndex {
    /// 扫描所有受管端口描述，提取提及的对端设备与可选端口线索
    pub fn extract(index: &DeviceIndex) -> Self {
        let mut out = Self::default();

        // 构建可匹配关键词表：(小写关键词, 设备ID)
        // 仅收录长度 >= 3 且全局唯一指向单台设备的 hostname / id
        let mut key_to_devs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for dev in index.devices.values() {
            if dev.id.len() >= 3 {
                key_to_devs
                    .entry(dev.id.to_ascii_lowercase())
                    .or_default()
                    .insert(dev.id.clone());
            }
            if let Some(host) = &dev.hostname {
                let h = host.trim().to_ascii_lowercase();
                if h.len() >= 3 {
                    key_to_devs.entry(h).or_default().insert(dev.id.clone());
                }
            }
            if let Some(ip) = dev.mgmt_ip {
                key_to_devs
                    .entry(ip.to_string())
                    .or_default()
                    .insert(dev.id.clone());
            }
        }

        let mut unique_keys: Vec<(String, String)> = key_to_devs
            .into_iter()
            .filter_map(|(k, devs)| {
                if devs.len() == 1 {
                    devs.into_iter().next().map(|d| (k, d))
                } else {
                    None
                }
            })
            .collect();
        // 长关键词优先匹配，降低短名误命中概率
        unique_keys.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        for dev in index.devices.values() {
            for port in dev.ports.values() {
                let Some(desc) = &port.description else {
                    continue;
                };
                let desc_trimmed = desc.trim();
                if desc_trimmed.is_empty() {
                    continue;
                }
                let desc_lower = desc_trimmed.to_ascii_lowercase();
                let mut matched_target: Option<String> = None;

                for (needle, target_id) in &unique_keys {
                    if target_id == &dev.id {
                        continue;
                    }
                    if contains_token_boundary(&desc_lower, needle) {
                        matched_target = Some(target_id.clone());
                        break;
                    }
                }

                let Some(target_device_id) = matched_target else {
                    continue;
                };

                let target_port = extract_port_hint(desc_trimmed, &target_device_id, index);
                let src_ep = Endpoint::new(dev.id.clone(), port.norm_name.clone());
                let rec = SemanticHintRecord {
                    source_endpoint: src_ep.clone(),
                    target_device_id: target_device_id.clone(),
                    target_port: target_port.clone(),
                    raw_description: desc_trimmed.to_string(),
                };

                out.by_src_and_target
                    .entry((src_ep.clone(), target_device_id.clone()))
                    .or_default()
                    .push(rec.clone());

                if let Some(tp) = target_port {
                    let (key, _) =
                        CanonicalLinkKey::new(src_ep, Endpoint::new(target_device_id, tp));
                    out.by_link.entry(key).or_default().push(rec);
                }
            }
        }

        out
    }

    /// 获取某源端点指向目标设备的软证据摘要（用于歧义诊断辅助）
    pub fn hint_summary(&self, src_ep: &Endpoint, target_device_id: &str) -> Option<String> {
        let recs = self
            .by_src_and_target
            .get(&(src_ep.clone(), target_device_id.to_string()))?;
        let first = recs.first()?;
        Some(match &first.target_port {
            Some(p) => format!(
                "端口描述提及 {target_device_id}:{p} (\"{}\")",
                first.raw_description
            ),
            None => format!(
                "端口描述提及 {target_device_id} (\"{}\")",
                first.raw_description
            ),
        })
    }
}

/// 词边界检查，防止 `sw1` 误命中 `sw10` 或 `10.0.0.1` 误命中 `10.0.0.10`
fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs_start = start + pos;
        let abs_end = abs_start + needle.len();
        let left_ok = abs_start == 0
            || !haystack[..abs_start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.');
        let right_ok = abs_end == haystack.len()
            || !haystack[abs_end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.');
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + needle.len();
    }
    false
}

/// 尝试从端口描述中提取属于目标设备的规范化端口名
fn extract_port_hint(desc: &str, target_device_id: &str, index: &DeviceIndex) -> Option<String> {
    let target_dev = index.devices.get(target_device_id)?;
    let tokens = desc.split(|c: char| {
        c.is_whitespace() || matches!(c, '_' | ':' | ',' | ';' | '(' | ')' | '[' | ']' | '|')
    });
    for tok in tokens {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '-' | '.' | '"' | '\''));
        if cleaned.is_empty() || !cleaned.chars().any(|c| c.is_ascii_digit()) {
            continue;
        }
        let norm = normalize_port_name(cleaned);
        if target_dev.ports.contains_key(&norm) {
            return Some(norm);
        }
        // 也检查 `to-core-sw01-GE1/0/1` 这类用 `-` 连接的末尾片段
        if let Some((_, tail)) = cleaned.rsplit_once('-') {
            let tail_norm = normalize_port_name(tail);
            if target_dev.ports.contains_key(&tail_norm) {
                return Some(tail_norm);
            }
        }
    }
    None
}
