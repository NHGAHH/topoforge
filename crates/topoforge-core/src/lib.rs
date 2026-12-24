//! `topoforge-core`：纯内存、零 I/O、顺序无关的多源网络拓扑自动发现核心引擎
//!
//! 本 crate 严格保持同步无运行时依赖，可同时原生编译至 Linux/macOS/Windows、
//! Python (PyO3) 与 WebAssembly (`wasm32-unknown-unknown`)。

pub mod blast;
pub mod diff;
pub mod export;
pub mod health;
pub mod model;
pub mod normalize;
pub mod stages;
pub mod synthetic;

pub use blast::{trace_blast_radius, BlastRadiusReport};
pub use diff::diff_topologies;
pub use export::{export_diff, export_topology};
pub use health::analyze_health;
pub use model::*;
pub use synthetic::generate_synthetic_campus;

use crate::stages::{
    ap::run_ap_uplinks, fusion::fuse_evidences, index::DeviceIndex, lag::LagIndex,
    layer2_fdb::run_layer2_fdb, layer3::run_layer3, neighbors::run_neighbors, scope::apply_scope,
    semantic::SemanticHintIndex,
};
use std::collections::BTreeMap;

/// 执行完整 7 阶段确定性拓扑发现（无计时写入，保证顺序无关输出逐字节一致）
pub fn discover(
    snapshot: &NetworkSnapshot,
    options: &DiscoverOptions,
    scope: Option<&ScopeFilter>,
) -> TopologyResult {
    // Stage 0：规范化索引 + 零 AI 软证据提取
    let index = DeviceIndex::build(snapshot);
    let semantic_hints = if options.enable_semantic_hints {
        SemanticHintIndex::extract(&index)
    } else {
        SemanticHintIndex::default()
    };

    let mut diagnostics: Vec<Diagnostic> = index
        .index_diagnostics
        .iter()
        .map(|(dev, port, code, msg)| Diagnostic {
            code: code.clone(),
            message: msg.clone(),
            device_id: dev.clone(),
            port: port.clone(),
        })
        .collect();
    let mut ambiguities: Vec<Ambiguity> = Vec::new();

    // Stage 1：LLDP / CDP 邻居表解析
    let neighbor_out = if options.enable_neighbors {
        run_neighbors(&snapshot.neighbor_entries, &index, &options.weights)
    } else {
        Default::default()
    };
    ambiguities.extend(neighbor_out.ambiguities);

    // Stage 2：LAG 聚合组逻辑口与物理成员双向索引
    let lag_index = LagIndex::build(&index);
    diagnostics.extend(lag_index.anomalies.clone());

    // Stage 3：VRF 隔离的 L3 同子网分组配对 + 路由下一跳推导
    let l3_out = run_layer3(&snapshot.route_entries, &index, options);
    diagnostics.extend(l3_out.diagnostics);

    // Stage 4：L2 MAC/FDB 批波迭代消解 + ARP 回退 + 模式排斥
    let l2_out = run_layer2_fdb(
        &snapshot.mac_entries,
        &snapshot.arp_entries,
        &index,
        &semantic_hints,
        options,
    );
    diagnostics.extend(l2_out.diagnostics);
    ambiguities.extend(l2_out.ambiguities);

    // Stage 5：端口级多源证据融合与跨源冲突仲裁
    let fusion_out = fuse_evidences(
        vec![neighbor_out.evidences, l3_out.evidences, l2_out.evidences],
        &index,
        &lag_index,
        &semantic_hints,
        options,
    );
    ambiguities.extend(fusion_out.ambiguities);

    // Stage 6：AP / 边缘终端上联识别
    let ap_out = run_ap_uplinks(
        &snapshot.access_points,
        &snapshot.mac_entries,
        &fusion_out.links,
        &index,
        &lag_index,
        options.enable_ap_uplinks,
    );
    ambiguities.extend(ap_out.ambiguities);

    // 组装标准节点列表（BTreeMap 保证按 ID 升序）
    let nodes: Vec<TopologyNode> = index
        .devices
        .values()
        .map(|d| TopologyNode {
            id: d.id.clone(),
            mgmt_ip: d.mgmt_ip,
            hostname: d.hostname.clone(),
            vendor: d.vendor.clone(),
            device_type: d.device_type.clone(),
            port_count: d.ports.len(),
            lag_count: d.lag_groups.len(),
            metadata: d.metadata.clone(),
        })
        .collect();

    // 按稳定排序规范化歧义与诊断（避免阶段/子集差异破坏确定性）
    ambiguities.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.involved_devices.cmp(&b.involved_devices))
            .then_with(|| a.involved_endpoints.cmp(&b.involved_endpoints))
            .then_with(|| a.summary.cmp(&b.summary))
    });
    for (idx, amb) in ambiguities.iter_mut().enumerate() {
        let new_id = format!("AMB-{:03}", idx + 1);
        amb.id = new_id.clone();
        amb.probe_plan.ambiguity_id = new_id;
    }

    diagnostics.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| a.device_id.cmp(&b.device_id))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut result = TopologyResult {
        nodes,
        links: fusion_out.links,
        ap_uplinks: ap_out.uplinks,
        ambiguities,
        diagnostics,
        health: HealthReport::default(),
        stats: TopologyStats {
            l2_iterations: l2_out.iterations,
            ..Default::default()
        },
    };

    // Stage 7：可选子图裁剪
    if let Some(filter) = scope {
        apply_scope(&mut result, filter, &index);
    }

    // 健康体检
    if options.enable_health_check {
        result.health = analyze_health(
            &result.nodes,
            &result.links,
            &result.ambiguities,
            &result.diagnostics,
        );
    }

    // 汇总统计指标
    let mut evidence_counts: BTreeMap<String, usize> = BTreeMap::new();
    for link in &result.links {
        for ev in &link.evidences {
            *evidence_counts
                .entry(ev.kind.short_label().to_string())
                .or_default() += 1;
        }
    }
    result.stats.node_count = result.nodes.len();
    result.stats.link_count = result.links.len();
    result.stats.ap_uplink_count = result.ap_uplinks.len();
    result.stats.ambiguity_count = result.ambiguities.len();
    result.stats.diagnostic_count = result.diagnostics.len();
    result.stats.evidence_counts = evidence_counts;

    result
}

/// 共享输入规模限制（供 REST / MCP 防范资源耗尽 DoS）
#[derive(Debug, Clone, Copy)]
pub struct InputLimits {
    pub max_devices: usize,
    pub max_ports_per_device: usize,
    pub max_mac_entries: usize,
    pub max_arp_entries: usize,
    pub max_neighbor_entries: usize,
    pub max_route_entries: usize,
    pub max_access_points: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_devices: 5_000,
            max_ports_per_device: 2_048,
            max_mac_entries: 100_000,
            max_arp_entries: 100_000,
            max_neighbor_entries: 50_000,
            max_route_entries: 100_000,
            max_access_points: 50_000,
        }
    }
}

/// 校验输入快照是否超出安全规模上限
pub fn validate_snapshot_limits(
    snapshot: &NetworkSnapshot,
    limits: &InputLimits,
) -> Result<(), String> {
    if snapshot.devices.len() > limits.max_devices {
        return Err(format!(
            "设备数量 {} 超过上限 {}",
            snapshot.devices.len(),
            limits.max_devices
        ));
    }
    for dev in &snapshot.devices {
        if dev.ports.len() > limits.max_ports_per_device {
            return Err(format!(
                "设备 `{}` 端口数量 {} 超过上限 {}",
                dev.id,
                dev.ports.len(),
                limits.max_ports_per_device
            ));
        }
    }
    if snapshot.mac_entries.len() > limits.max_mac_entries {
        return Err(format!(
            "MAC 条目数量 {} 超过上限 {}",
            snapshot.mac_entries.len(),
            limits.max_mac_entries
        ));
    }
    if snapshot.arp_entries.len() > limits.max_arp_entries {
        return Err(format!(
            "ARP 条目数量 {} 超过上限 {}",
            snapshot.arp_entries.len(),
            limits.max_arp_entries
        ));
    }
    if snapshot.neighbor_entries.len() > limits.max_neighbor_entries {
        return Err(format!(
            "邻居条目数量 {} 超过上限 {}",
            snapshot.neighbor_entries.len(),
            limits.max_neighbor_entries
        ));
    }
    if snapshot.route_entries.len() > limits.max_route_entries {
        return Err(format!(
            "路由条目数量 {} 超过上限 {}",
            snapshot.route_entries.len(),
            limits.max_route_entries
        ));
    }
    if snapshot.access_points.len() > limits.max_access_points {
        return Err(format!(
            "AP 数量 {} 超过上限 {}",
            snapshot.access_points.len(),
            limits.max_access_points
        ));
    }
    Ok(())
}

/// 简化入口：使用默认选项全网推导
pub fn discover_default(snapshot: &NetworkSnapshot) -> TopologyResult {
    discover(snapshot, &DiscoverOptions::default(), None)
}
