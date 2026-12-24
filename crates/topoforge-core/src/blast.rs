//! 爆炸半径（Blast Radius）确定性分析：面向 AIOps 与 MCP Agent

use crate::model::{ApUplink, TopologyResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 单台设备失效的影响评估结果
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub target_device_id: String,
    pub max_hops: usize,
    pub direct_neighbors: Vec<String>,
    pub impacted_within_hops: Vec<String>,
    /// 移除目标节点后失去与最大连通分量可达性的孤岛设备
    pub isolated_after_removal: Vec<String>,
    pub is_single_point_of_failure: bool,
    pub affected_aps: Vec<String>,
}

/// 分析移除指定设备后的影响范围与单点风险
pub fn trace_blast_radius(
    result: &TopologyResult,
    target_device_id: &str,
    max_hops: Option<usize>,
) -> Option<BlastRadiusReport> {
    if !result.nodes.iter().any(|n| n.id == target_device_id) {
        return None;
    }

    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for n in &result.nodes {
        adj.entry(n.id.clone()).or_default();
    }
    for l in &result.links {
        let a = &l.endpoint_a.device_id;
        let b = &l.endpoint_b.device_id;
        adj.entry(a.clone()).or_default().insert(b.clone());
        adj.entry(b.clone()).or_default().insert(a.clone());
    }

    let direct_neighbors: Vec<String> = adj
        .get(target_device_id)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();

    // 1. N 跳内波及节点
    let hops = max_hops.unwrap_or(2);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(target_device_id.to_string());
    let mut frontier: BTreeSet<String> = BTreeSet::new();
    frontier.insert(target_device_id.to_string());
    for _ in 0..hops {
        let mut next = BTreeSet::new();
        for cur in &frontier {
            if let Some(peers) = adj.get(cur) {
                for p in peers {
                    if visited.insert(p.clone()) {
                        next.insert(p.clone());
                    }
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    visited.remove(target_device_id);
    let impacted_within_hops: Vec<String> = visited.into_iter().collect();

    // 2. 移除目标设备后计算原本与其同一连通分量的设备是否被切分为多块
    let original_comp = reachable_component(&adj, target_device_id, None);
    let mut remaining_seen: BTreeSet<String> = BTreeSet::new();
    let mut sub_comps: Vec<Vec<String>> = Vec::new();
    for node in &original_comp {
        if node == target_device_id || remaining_seen.contains(node) {
            continue;
        }
        let comp = reachable_component(&adj, node, Some(target_device_id));
        for x in &comp {
            remaining_seen.insert(x.clone());
        }
        sub_comps.push(comp);
    }
    sub_comps.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let is_spof = sub_comps.len() > 1;
    let isolated_after_removal: Vec<String> = if is_spof {
        sub_comps
            .into_iter()
            .skip(1)
            .flatten()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };

    // 3. 统计直接或因孤岛断联而受影响的 AP
    let mut impacted_dev_set: BTreeSet<&str> =
        isolated_after_removal.iter().map(|s| s.as_str()).collect();
    impacted_dev_set.insert(target_device_id);
    let affected_aps: Vec<String> = result
        .ap_uplinks
        .iter()
        .filter(|ap: &&ApUplink| impacted_dev_set.contains(ap.uplink_device_id.as_str()))
        .map(|ap| ap.ap_id.clone())
        .collect();

    Some(BlastRadiusReport {
        target_device_id: target_device_id.to_string(),
        max_hops: hops,
        direct_neighbors,
        impacted_within_hops,
        isolated_after_removal,
        is_single_point_of_failure: is_spof,
        affected_aps,
    })
}

fn reachable_component(
    adj: &BTreeMap<String, BTreeSet<String>>,
    start: &str,
    excluded: Option<&str>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(cur) = stack.pop() {
        if excluded == Some(cur.as_str()) {
            continue;
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        if let Some(peers) = adj.get(&cur) {
            for p in peers {
                if excluded != Some(p.as_str()) && !visited.contains(p) {
                    stack.push(p.clone());
                }
            }
        }
    }
    visited.into_iter().collect()
}
