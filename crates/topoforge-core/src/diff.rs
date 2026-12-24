//! 确定性拓扑差异分析（TopologyDiff）：供割接审计与 AIOps 根因分析使用

use crate::model::{LinkChange, PortDrift, TopologyDiff, TopologyResult};
use std::collections::{BTreeMap, BTreeSet};

/// 比较两份拓扑结果，输出新增/移除节点与链路、置信度变化、端口漂移与歧义变化
pub fn diff_topologies(before: &TopologyResult, after: &TopologyResult) -> TopologyDiff {
    let before_nodes: BTreeSet<&str> = before.nodes.iter().map(|n| n.id.as_str()).collect();
    let after_nodes: BTreeSet<&str> = after.nodes.iter().map(|n| n.id.as_str()).collect();

    let added_nodes: Vec<String> = after_nodes
        .difference(&before_nodes)
        .map(|s| (*s).to_string())
        .collect();
    let removed_nodes: Vec<String> = before_nodes
        .difference(&after_nodes)
        .map(|s| (*s).to_string())
        .collect();

    let before_links: BTreeMap<&str, &crate::model::Link> =
        before.links.iter().map(|l| (l.id.as_str(), l)).collect();
    let after_links: BTreeMap<&str, &crate::model::Link> =
        after.links.iter().map(|l| (l.id.as_str(), l)).collect();

    let mut added_links = Vec::new();
    let mut removed_links = Vec::new();
    let mut changed_links = Vec::new();

    for (id, link) in &after_links {
        if !before_links.contains_key(id) {
            added_links.push((*link).clone());
        }
    }
    for (id, link) in &before_links {
        if !after_links.contains_key(id) {
            removed_links.push((*link).clone());
        }
    }
    for (id, b_link) in &before_links {
        if let Some(a_link) = after_links.get(id) {
            let b_sources: Vec<String> = {
                let s: BTreeSet<String> = b_link
                    .evidences
                    .iter()
                    .map(|e| e.kind.short_label().to_string())
                    .collect();
                s.into_iter().collect()
            };
            let a_sources: Vec<String> = {
                let s: BTreeSet<String> = a_link
                    .evidences
                    .iter()
                    .map(|e| e.kind.short_label().to_string())
                    .collect();
                s.into_iter().collect()
            };
            let conf_delta = (a_link.confidence - b_link.confidence).abs();
            if conf_delta >= 0.05 || b_sources != a_sources {
                let note = if a_link.confidence < b_link.confidence - 0.05 {
                    format!(
                        "置信度下降: {:.3} -> {:.3}",
                        b_link.confidence, a_link.confidence
                    )
                } else if a_link.confidence > b_link.confidence + 0.05 {
                    format!(
                        "置信度上升: {:.3} -> {:.3}",
                        b_link.confidence, a_link.confidence
                    )
                } else {
                    "证据来源集合发生变化".to_string()
                };
                changed_links.push(LinkChange {
                    link_id: (*id).to_string(),
                    before_confidence: b_link.confidence,
                    after_confidence: a_link.confidence,
                    before_sources: b_sources,
                    after_sources: a_sources,
                    note,
                });
            }
        }
    }

    // 端口漂移检测：同一对设备同时出现旧链路消失 + 新链路新增
    let mut removed_by_pair: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for l in &removed_links {
        let pair = ordered_pair(&l.endpoint_a.device_id, &l.endpoint_b.device_id);
        removed_by_pair.entry(pair).or_default().push(l.id.clone());
    }
    let mut added_by_pair: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for l in &added_links {
        let pair = ordered_pair(&l.endpoint_a.device_id, &l.endpoint_b.device_id);
        added_by_pair.entry(pair).or_default().push(l.id.clone());
    }
    let mut port_drifts = Vec::new();
    for (pair, rem_ids) in removed_by_pair {
        if let Some(add_ids) = added_by_pair.remove(&pair) {
            port_drifts.push(PortDrift {
                device_a: pair.0,
                device_b: pair.1,
                removed_link_ids: rem_ids,
                added_link_ids: add_ids,
            });
        }
    }

    // 按稳定签名比较歧义增减（避免因自增编号偏移误报）
    let before_ambs: BTreeMap<String, &crate::model::Ambiguity> = before
        .ambiguities
        .iter()
        .map(|a| (ambiguity_signature(a), a))
        .collect();
    let after_ambs: BTreeMap<String, &crate::model::Ambiguity> = after
        .ambiguities
        .iter()
        .map(|a| (ambiguity_signature(a), a))
        .collect();

    let added_ambiguities: Vec<_> = after_ambs
        .iter()
        .filter(|(k, _)| !before_ambs.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();
    let resolved_ambiguities: Vec<_> = before_ambs
        .iter()
        .filter(|(k, _)| !after_ambs.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();

    let health_delta = after.health.score as i16 - before.health.score as i16;
    let summary = format!(
        "节点 +{} / -{}, 链路 +{} / -{} / ~{}, 端口漂移 {}, 歧义 +{} / -{}, 健康分变化 {:+}",
        added_nodes.len(),
        removed_nodes.len(),
        added_links.len(),
        removed_links.len(),
        changed_links.len(),
        port_drifts.len(),
        added_ambiguities.len(),
        resolved_ambiguities.len(),
        health_delta
    );

    TopologyDiff {
        added_nodes,
        removed_nodes,
        added_links,
        removed_links,
        changed_links,
        port_drifts,
        added_ambiguities,
        resolved_ambiguities,
        health_delta,
        summary,
    }
}

fn ordered_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn ambiguity_signature(a: &crate::model::Ambiguity) -> String {
    let mut devs = a.involved_devices.clone();
    devs.sort();
    let mut eps: Vec<String> = a.involved_endpoints.iter().map(|e| e.to_string()).collect();
    eps.sort();
    format!("{:?}|{}|{}", a.kind, devs.join(","), eps.join(","))
}
