//! 确定性网络架构健康体检（Tarjan 割点/桥单点故障、模式错配、LAG 异常、未决歧义、孤立节点）

use crate::model::{
    Ambiguity, AmbiguityKind, Diagnostic, HealthFinding, HealthReport, HealthSeverity, Link,
    TopologyNode,
};
use std::collections::{BTreeMap, BTreeSet};

/// 对拓扑结果执行确定性健康分析并计算 0..=100 综合健康分
pub fn analyze_health(
    nodes: &[TopologyNode],
    links: &[Link],
    ambiguities: &[Ambiguity],
    diagnostics: &[Diagnostic],
) -> HealthReport {
    let mut findings = Vec::new();
    let mut score: i32 = 100;

    // 1. 构建设备级邻接图（并行多链路合并计边数以准确识别桥边）
    let mut adj: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for node in nodes {
        adj.entry(node.id.clone()).or_default();
    }
    for link in links {
        let a = &link.endpoint_a.device_id;
        let b = &link.endpoint_b.device_id;
        if a == b {
            continue;
        }
        adj.entry(a.clone())
            .or_default()
            .entry(b.clone())
            .or_default()
            .push(link.id.clone());
        adj.entry(b.clone())
            .or_default()
            .entry(a.clone())
            .or_default()
            .push(link.id.clone());
    }

    // 2. 孤立节点检测
    let isolated: Vec<String> = adj
        .iter()
        .filter_map(|(id, peers)| {
            if peers.is_empty() && nodes.len() > 1 {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect();
    if !isolated.is_empty() {
        score -= (isolated.len() as i32 * 3).min(15);
        findings.push(HealthFinding {
            code: "isolated_nodes".to_string(),
            severity: HealthSeverity::Warning,
            title: "存在孤立未连接设备".to_string(),
            description: format!(
                "共有 {} 台设备未推导到任何链路连接，请核查采集完整性",
                isolated.len()
            ),
            affected_devices: isolated,
            affected_links: Vec::new(),
        });
    }

    // 3. Tarjan 割点检测（SPOF 单点故障节点）
    let articulation_points = find_articulation_points(&adj);
    if !articulation_points.is_empty() {
        score -= (articulation_points.len() as i32 * 4).min(20);
        findings.push(HealthFinding {
            code: "spof_articulation_points".to_string(),
            severity: HealthSeverity::Warning,
            title: "检测到单点故障节点（图割点）".to_string(),
            description: format!(
                "节点 [{}] 失效将导致拓扑分裂为更多不连通子图，缺少冗余上联/备援路径",
                articulation_points.join(", ")
            ),
            affected_devices: articulation_points,
            affected_links: Vec::new(),
        });
    }

    // 4. 模式错配诊断
    let mode_mismatches: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|d| d.code == "mode_mismatch_rejected")
        .collect();
    if !mode_mismatches.is_empty() {
        score -= (mode_mismatches.len() as i32 * 8).min(24);
        findings.push(HealthFinding {
            code: "mode_mismatch".to_string(),
            severity: HealthSeverity::Critical,
            title: "检测到 Access/Trunk 端口模式冲突".to_string(),
            description: format!(
                "共拦截 {} 条已知 Access 与 Trunk 互斥候选，请核查接口配置",
                mode_mismatches.len()
            ),
            affected_devices: mode_mismatches
                .iter()
                .filter_map(|d| d.device_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            affected_links: Vec::new(),
        });
    }

    // 5. LAG 异常（无成员 / 单成员）
    let lag_issues: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|d| d.code == "lag_no_members" || d.code == "lag_single_member")
        .collect();
    if !lag_issues.is_empty() {
        score -= (lag_issues.len() as i32 * 4).min(12);
        findings.push(HealthFinding {
            code: "lag_redundancy_warning".to_string(),
            severity: HealthSeverity::Warning,
            title: "聚合组（LAG）存在成员缺失或单口无冗余".to_string(),
            description: format!("发现 {} 处 LAG 组配置异常", lag_issues.len()),
            affected_devices: lag_issues
                .iter()
                .filter_map(|d| d.device_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            affected_links: Vec::new(),
        });
    }

    // 6. 歧义与疑似未纳管节点告警
    let high_ambs: Vec<&Ambiguity> = ambiguities
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                AmbiguityKind::UnresolvedCycleOrUnmanagedHub
                    | AmbiguityKind::PortContention
                    | AmbiguityKind::MultiPortReverseMatch
                    | AmbiguityKind::CrossSourceConflict
            )
        })
        .collect();
    if !high_ambs.is_empty() {
        score -= (high_ambs.len() as i32 * 5).min(20);
        findings.push(HealthFinding {
            code: "unresolved_ambiguities".to_string(),
            severity: HealthSeverity::Critical,
            title: "存在未决拓扑歧义或疑似未纳管设备".to_string(),
            description: format!(
                "共 {} 项关键歧义未消解，可按附带 ProbePlan 执行最小补采",
                high_ambs.len()
            ),
            affected_devices: high_ambs
                .iter()
                .flat_map(|a| a.involved_devices.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            affected_links: Vec::new(),
        });
    }

    // 7. 低置信度链路提示
    let low_conf_links: Vec<String> = links
        .iter()
        .filter(|l| l.confidence < 0.65)
        .map(|l| l.id.clone())
        .collect();
    if !low_conf_links.is_empty() {
        score -= (low_conf_links.len() as i32 * 2).min(10);
        findings.push(HealthFinding {
            code: "low_confidence_links".to_string(),
            severity: HealthSeverity::Info,
            title: "存在低置信度推测链路（< 0.65）".to_string(),
            description: format!(
                "共 {} 条链路仅依赖较弱证据（如非 /30 双端同子网），建议补采 LLDP 验证",
                low_conf_links.len()
            ),
            affected_devices: Vec::new(),
            affected_links: low_conf_links,
        });
    }

    HealthReport {
        score: score.clamp(0, 100) as u8,
        findings,
    }
}

/// 迭代/递归 Tarjan 算法（使用 BTreeMap/BTreeSet 保持确定性顺序）查找全部割点
fn find_articulation_points(adj: &BTreeMap<String, BTreeMap<String, Vec<String>>>) -> Vec<String> {
    let nodes: Vec<String> = adj.keys().cloned().collect();
    let idx_map: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();
    let n = nodes.len();
    if n < 3 {
        return Vec::new();
    }

    let mut neighbors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, node) in nodes.iter().enumerate() {
        if let Some(peers) = adj.get(node) {
            for peer in peers.keys() {
                neighbors[i].push(idx_map[peer.as_str()]);
            }
        }
    }

    let mut disc = vec![0usize; n];
    let mut low = vec![0usize; n];
    let mut parent = vec![usize::MAX; n];
    let mut is_ap = vec![false; n];
    let mut timer = 0usize;

    // 显式栈实现 Tarjan DFS，避免超大规模链状网络触发栈溢出
    for start in 0..n {
        if disc[start] != 0 {
            continue;
        }
        timer += 1;
        disc[start] = timer;
        low[start] = timer;
        let mut root_children = 0usize;
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];

        while let Some((u, next_i)) = stack.last_mut() {
            let u = *u;
            if *next_i < neighbors[u].len() {
                let v = neighbors[u][*next_i];
                *next_i += 1;
                if disc[v] == 0 {
                    parent[v] = u;
                    if u == start {
                        root_children += 1;
                    }
                    timer += 1;
                    disc[v] = timer;
                    low[v] = timer;
                    stack.push((v, 0));
                } else if v != parent[u] {
                    low[u] = low[u].min(disc[v]);
                }
            } else {
                stack.pop();
                let p = parent[u];
                if p != usize::MAX {
                    low[p] = low[p].min(low[u]);
                    if p != start && low[u] >= disc[p] {
                        is_ap[p] = true;
                    }
                }
            }
        }
        if root_children > 1 {
            is_ap[start] = true;
        }
    }

    nodes
        .into_iter()
        .enumerate()
        .filter_map(|(i, id)| if is_ap[i] { Some(id) } else { None })
        .collect()
}
