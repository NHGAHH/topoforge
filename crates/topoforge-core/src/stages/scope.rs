//! Stage 7：确定性子图裁剪（按置信度、CIDR 网段白名单、种子与跳数 BFS）

use crate::model::{ScopeFilter, TopologyResult};
use crate::stages::index::DeviceIndex;
use std::collections::{BTreeMap, BTreeSet};

/// 根据 `ScopeFilter` 对完整拓扑结果执行确定性裁剪
pub fn apply_scope(result: &mut TopologyResult, scope: &ScopeFilter, index: &DeviceIndex) {
    let has_conf = scope.min_confidence.is_some();
    let has_cidr = !scope.cidr_allowlist.is_empty();
    let has_seeds = !scope.seeds.is_empty();
    if !has_conf && !has_cidr && !has_seeds {
        return;
    }

    // 1. 先按最低置信度过滤链路
    if let Some(min_conf) = scope.min_confidence {
        result.links.retain(|l| l.confidence >= min_conf);
    }

    // 2. CIDR 白名单限定候选节点集
    let mut allowed_nodes: BTreeSet<String> = result
        .nodes
        .iter()
        .filter(|n| {
            if !has_cidr {
                return true;
            }
            n.mgmt_ip
                .is_some_and(|ip| scope.cidr_allowlist.iter().any(|cidr| cidr.contains(&ip)))
        })
        .map(|n| n.id.clone())
        .collect();

    // 3. 种子 + 最大跳数 BFS 裁剪
    if has_seeds {
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for link in &result.links {
            let a = &link.endpoint_a.device_id;
            let b = &link.endpoint_b.device_id;
            if allowed_nodes.contains(a) && allowed_nodes.contains(b) {
                adj.entry(a.clone()).or_default().insert(b.clone());
                adj.entry(b.clone()).or_default().insert(a.clone());
            }
        }
        let mut frontier: BTreeSet<String> = BTreeSet::new();
        for seed in &scope.seeds {
            if let Some(id) = index.resolve_seed_device(seed) {
                allowed_nodes.insert(id.clone());
                frontier.insert(id);
            }
        }
        let mut visited: BTreeSet<String> = frontier.clone();
        let max_hops = scope.max_hops.unwrap_or(usize::MAX);
        let mut hop = 0usize;
        while hop < max_hops && !frontier.is_empty() {
            let mut next = BTreeSet::new();
            for cur in &frontier {
                if let Some(peers) = adj.get(cur) {
                    for peer in peers {
                        if allowed_nodes.contains(peer) && visited.insert(peer.clone()) {
                            next.insert(peer.clone());
                        }
                    }
                }
            }
            frontier = next;
            hop += 1;
        }
        allowed_nodes = visited;
    }

    result.nodes.retain(|n| allowed_nodes.contains(&n.id));
    result.links.retain(|l| {
        allowed_nodes.contains(&l.endpoint_a.device_id)
            && allowed_nodes.contains(&l.endpoint_b.device_id)
    });
    result
        .ap_uplinks
        .retain(|a| allowed_nodes.contains(&a.uplink_device_id));
    result.ambiguities.retain(|amb| {
        amb.involved_devices
            .iter()
            .any(|d| allowed_nodes.contains(d))
    });
    result.diagnostics.retain(|diag| {
        diag.device_id
            .as_ref()
            .is_none_or(|d| allowed_nodes.contains(d))
    });
}
