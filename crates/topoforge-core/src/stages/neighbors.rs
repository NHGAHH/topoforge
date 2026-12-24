//! Stage 1：LLDP / CDP 邻居表精确解析与双向互证

use crate::model::{
    Ambiguity, AmbiguityKind, CanonicalLinkKey, Endpoint, Evidence, EvidenceKind, EvidenceWeights,
    NeighborEntryInput, NeighborProtocol, ProbeAction, ProbePlan,
};
use crate::normalize::suggest_commands;
use crate::stages::index::DeviceIndex;
use std::collections::{BTreeMap, BTreeSet};

/// 邻居阶段输出
#[derive(Debug, Default)]
pub struct NeighborStageOutput {
    pub evidences: BTreeMap<CanonicalLinkKey, Vec<Evidence>>,
    pub ambiguities: Vec<Ambiguity>,
}

/// 解析 LLDP/CDP 邻居表，按规范化端口对输出双向/单向证据
pub fn run_neighbors(
    entries: &[NeighborEntryInput],
    index: &DeviceIndex,
    weights: &EvidenceWeights,
) -> NeighborStageOutput {
    let mut output = NeighborStageOutput::default();
    // 记录有向观测：(local_ep, remote_ep, protocol) -> source_device
    let mut directed: BTreeSet<(Endpoint, Endpoint, NeighborProtocol)> = BTreeSet::new();
    let mut unmatched_keys: BTreeSet<(String, String, String)> = BTreeSet::new();

    for entry in entries {
        if !index.devices.contains_key(&entry.local_device_id) {
            continue;
        }
        let local_port = index.resolve_port(&entry.local_device_id, &entry.local_port);
        if local_port.is_empty() {
            continue;
        }
        let local_ep = Endpoint::new(entry.local_device_id.clone(), local_port);

        let remote_dev = index.resolve_remote_device(
            entry.remote_device_id.as_deref(),
            entry.remote_mgmt_ip,
            entry.remote_hostname.as_deref(),
        );
        let Some(remote_device_id) = remote_dev else {
            let desc = format!(
                "{}({})",
                entry.remote_hostname.as_deref().unwrap_or("unknown"),
                entry
                    .remote_mgmt_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "no-ip".to_string())
            );
            if unmatched_keys.insert((
                local_ep.device_id.clone(),
                local_ep.port.clone(),
                desc.clone(),
            )) {
                let amb_id = format!("AMB-LLDP-{}-{}", local_ep.device_id, unmatched_keys.len());
                let vendor = index.vendor_hint(&local_ep.device_id);
                output.ambiguities.push(Ambiguity {
                    id: amb_id.clone(),
                    kind: AmbiguityKind::UnmatchedNeighborTarget,
                    involved_devices: vec![local_ep.device_id.clone()],
                    involved_endpoints: vec![local_ep.clone()],
                    summary: format!(
                        "{local_ep} 发现邻居 {desc}，但在已纳管设备清单中无法唯一匹配"
                    ),
                    probe_plan: ProbePlan {
                        ambiguity_id: amb_id,
                        priority: "low".to_string(),
                        actions: vec![ProbeAction {
                            target_device_id: local_ep.device_id.clone(),
                            vendor_hint: vendor.clone(),
                            command_type: "lldp".to_string(),
                            suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                            rationale:
                                "核实对端管理 IP 与系统名称，确认是否属于未纳管设备或主机名冲突"
                                    .to_string(),
                        }],
                        expected_resolution:
                            "确认对端是否需要纳管，或补充精确 mgmt_ip/hostname 映射".to_string(),
                    },
                });
            }
            continue;
        };

        if remote_device_id == entry.local_device_id {
            continue;
        }
        let Some(raw_remote_port) = entry.remote_port.as_deref() else {
            let desc = remote_device_id.clone();
            if unmatched_keys.insert((
                local_ep.device_id.clone(),
                local_ep.port.clone(),
                format!("missing-port:{desc}"),
            )) {
                let amb_id = format!("AMB-LLDP-{}-{}", local_ep.device_id, unmatched_keys.len());
                let vendor = index.vendor_hint(&local_ep.device_id);
                output.ambiguities.push(Ambiguity {
                    id: amb_id.clone(),
                    kind: AmbiguityKind::UnmatchedNeighborTarget,
                    involved_devices: vec![local_ep.device_id.clone(), remote_device_id],
                    involved_endpoints: vec![local_ep.clone()],
                    summary: format!("{local_ep} 的邻居记录缺少对端端口名，无法建立端口级链路"),
                    probe_plan: ProbePlan {
                        ambiguity_id: amb_id,
                        priority: "medium".to_string(),
                        actions: vec![ProbeAction {
                            target_device_id: local_ep.device_id.clone(),
                            vendor_hint: vendor.clone(),
                            command_type: "lldp".to_string(),
                            suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                            rationale: "补采 verbose 邻居详情以获取对端接口标识".to_string(),
                        }],
                        expected_resolution: "补齐 remote_port 后可升级为高置信邻居链路"
                            .to_string(),
                    },
                });
            }
            continue;
        };
        let remote_port = index.resolve_port(&remote_device_id, raw_remote_port);
        if remote_port.is_empty() {
            continue;
        }
        // 当设备存在完整端口清单时，拒绝指向不存在端口的邻居记录，避免幽灵端点
        let local_missing = index.device_has_port_inventory(&local_ep.device_id)
            && !index.has_port(&local_ep.device_id, &local_ep.port);
        let remote_missing = index.device_has_port_inventory(&remote_device_id)
            && !index.has_port(&remote_device_id, &remote_port);
        if local_missing || remote_missing {
            let desc = format!(
                "{}:{}->{}:{}",
                local_ep.device_id, local_ep.port, remote_device_id, remote_port
            );
            if unmatched_keys.insert((
                local_ep.device_id.clone(),
                local_ep.port.clone(),
                format!("unknown-port:{desc}"),
            )) {
                let amb_id = format!("AMB-LLDP-{}-{}", local_ep.device_id, unmatched_keys.len());
                let vendor = index.vendor_hint(&local_ep.device_id);
                output.ambiguities.push(Ambiguity {
                    id: amb_id.clone(),
                    kind: AmbiguityKind::UnmatchedNeighborTarget,
                    involved_devices: vec![local_ep.device_id.clone(), remote_device_id.clone()],
                    involved_endpoints: vec![local_ep.clone()],
                    summary: format!(
                        "邻居记录 {desc} 引用了端口清单中不存在的接口，已拒绝生成幽灵端点"
                    ),
                    probe_plan: ProbePlan {
                        ambiguity_id: amb_id,
                        priority: "medium".to_string(),
                        actions: vec![ProbeAction {
                            target_device_id: if remote_missing {
                                remote_device_id
                            } else {
                                local_ep.device_id.clone()
                            },
                            vendor_hint: vendor.clone(),
                            command_type: "lldp".to_string(),
                            suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                            rationale: "核查接口列表采集是否完整，或邻居表是否包含陈旧端口名"
                                .to_string(),
                        }],
                        expected_resolution: "补全端口清单后即可重新确认该邻居链路".to_string(),
                    },
                });
            }
            continue;
        }
        let remote_ep = Endpoint::new(remote_device_id, remote_port);
        directed.insert((local_ep, remote_ep, entry.protocol));
    }

    // 归并为双向互证或单向证据
    let mut visited: BTreeSet<(CanonicalLinkKey, NeighborProtocol)> = BTreeSet::new();
    for (local_ep, remote_ep, proto) in &directed {
        let (key, _) = CanonicalLinkKey::new(local_ep.clone(), remote_ep.clone());
        if !visited.insert((key.clone(), *proto)) {
            continue;
        }
        let has_reverse = directed.contains(&(remote_ep.clone(), local_ep.clone(), *proto));
        let (kind, weight, detail) = match (proto, has_reverse) {
            (NeighborProtocol::Lldp, true) => (
                EvidenceKind::LldpBidirectional,
                weights.lldp_bidirectional,
                format!("LLDP 双向互证: {local_ep} <-> {remote_ep}"),
            ),
            (NeighborProtocol::Lldp, false) => (
                EvidenceKind::LldpUnidirectional,
                weights.lldp_unidirectional,
                format!("LLDP 单向观测（仅 {} 侧上报）", local_ep.device_id),
            ),
            (NeighborProtocol::Cdp, true) => (
                EvidenceKind::CdpBidirectional,
                weights.cdp_bidirectional,
                format!("CDP 双向互证: {local_ep} <-> {remote_ep}"),
            ),
            (NeighborProtocol::Cdp, false) => (
                EvidenceKind::CdpUnidirectional,
                weights.cdp_unidirectional,
                format!("CDP 单向观测（仅 {} 侧上报）", local_ep.device_id),
            ),
        };
        output.evidences.entry(key).or_default().push(Evidence {
            kind,
            weight,
            detail,
            source_device: if has_reverse {
                None
            } else {
                Some(local_ep.device_id.clone())
            },
            vlan: None,
            vrf: None,
        });
    }

    output
}
