//! Stage 6：AP / 边缘终端上联识别（排除已确认互联口 + MAC 集合去重 + 多 AP 共口检测）

use crate::model::{
    AccessPointInput, Ambiguity, AmbiguityKind, ApUplink, Endpoint, Evidence, EvidenceKind, Link,
    MacAddr, ProbeAction, ProbePlan,
};
use crate::normalize::{is_excluded_l2_port, suggest_commands};
use crate::stages::index::DeviceIndex;
use crate::stages::lag::LagIndex;
use std::collections::{BTreeMap, BTreeSet};

/// AP 上联识别输出
#[derive(Debug, Default)]
pub struct ApStageOutput {
    pub uplinks: Vec<ApUplink>,
    pub ambiguities: Vec<Ambiguity>,
}

/// 识别各 AP 的上联受管设备端口
pub fn run_ap_uplinks(
    access_points: &[AccessPointInput],
    mac_entries: &[crate::model::MacEntryInput],
    confirmed_links: &[Link],
    index: &DeviceIndex,
    lag_index: &LagIndex,
    enabled: bool,
) -> ApStageOutput {
    let mut output = ApStageOutput::default();
    if !enabled || access_points.is_empty() {
        return output;
    }

    // 构建受管设备互联端口排除集（含 LAG 逻辑口与其所有物理成员口）
    let mut interconnect_ports: BTreeSet<Endpoint> = BTreeSet::new();
    for link in confirmed_links {
        interconnect_ports.insert(link.endpoint_a.clone());
        interconnect_ports.insert(link.endpoint_b.clone());
        for m in &link.lag_members_a {
            interconnect_ports.insert(Endpoint::new(link.endpoint_a.device_id.clone(), m.clone()));
        }
        for m in &link.lag_members_b {
            interconnect_ports.insert(Endpoint::new(link.endpoint_b.device_id.clone(), m.clone()));
        }
    }
    // 也反向检查成员口关联的逻辑口
    for ep in interconnect_ports.clone() {
        if let Some(logical) = lag_index.member_to_logical.get(&ep) {
            interconnect_ports.insert(Endpoint::new(ep.device_id, logical.clone()));
        }
    }

    let mut ap_by_mac: BTreeMap<MacAddr, &AccessPointInput> = BTreeMap::new();
    for ap in access_points {
        if ap.mac.is_valid_unicast() {
            ap_by_mac.insert(ap.mac, ap);
        }
    }

    // 按 `(device_id, norm_port)` 去重收集可见的受管设备 MAC 与 AP MAC
    let mut port_macs: BTreeMap<Endpoint, BTreeSet<MacAddr>> = BTreeMap::new();
    for entry in mac_entries {
        if !entry.is_dynamic || !index.devices.contains_key(&entry.device_id) {
            continue;
        }
        if !entry.mac.is_valid_unicast() {
            continue;
        }
        let is_managed = index.unique_mac_to_device.contains_key(&entry.mac);
        let is_ap = ap_by_mac.contains_key(&entry.mac);
        if !is_managed && !is_ap {
            continue;
        }
        let norm_port = index.resolve_port(&entry.device_id, &entry.port);
        if norm_port.is_empty()
            || is_excluded_l2_port(&norm_port, index.port_kind(&entry.device_id, &norm_port))
        {
            continue;
        }
        let ep = Endpoint::new(entry.device_id.clone(), norm_port);
        if interconnect_ports.contains(&ep) {
            continue;
        }
        port_macs.entry(ep).or_default().insert(entry.mac);
    }

    let mut multi_ap_seq = 0usize;
    let mut matched_by_ap: BTreeMap<String, Vec<ApUplink>> = BTreeMap::new();

    for (ep, macs) in port_macs {
        // 若该端口同时看到其他受管设备 MAC，说明它是级联/上联口而非纯粹 AP 接入
        let sees_other_managed = macs.iter().any(|m| {
            index
                .unique_mac_to_device
                .get(m)
                .is_some_and(|owner| owner != &ep.device_id)
        });
        if sees_other_managed {
            continue;
        }
        let visible_aps: Vec<&AccessPointInput> = macs
            .iter()
            .filter_map(|m| ap_by_mac.get(m).copied())
            .collect();
        if visible_aps.is_empty() {
            continue;
        }

        let suspected_unmanaged = visible_aps.len() > 1;
        let display_port = index.display_port(&ep.device_id, &ep.port);
        if suspected_unmanaged {
            multi_ap_seq += 1;
            let amb_id = format!("AMB-AP-{multi_ap_seq}");
            let ap_names = visible_aps
                .iter()
                .map(|a| a.name.as_deref().unwrap_or(a.id.as_str()))
                .collect::<Vec<_>>()
                .join(", ");
            let vendor = index.vendor_hint(&ep.device_id);
            output.ambiguities.push(Ambiguity {
                id: amb_id.clone(),
                kind: AmbiguityKind::MultiApSharedPort,
                involved_devices: vec![ep.device_id.clone()],
                involved_endpoints: vec![ep.clone()],
                summary: format!(
                    "非互联端口 {ep} 同时学到 {} 台 AP ({ap_names})，疑似下挂未纳管 PoE/接入交换机",
                    visible_aps.len()
                ),
                probe_plan: ProbePlan {
                    ambiguity_id: amb_id,
                    priority: "medium".to_string(),
                    actions: vec![ProbeAction {
                        target_device_id: ep.device_id.clone(),
                        vendor_hint: vendor.clone(),
                        command_type: "lldp".to_string(),
                        suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                        rationale: "核查该端口下是否存在未纳管接入交换机或 Hub".to_string(),
                    }],
                    expected_resolution: "确认或纳管中间接入交换机后可精确还原 AP 物理口归属"
                        .to_string(),
                },
            });
        }

        for ap in visible_aps {
            let confidence = if suspected_unmanaged { 0.55 } else { 0.90 };
            let detail = if suspected_unmanaged {
                format!("非互联口 {ep} 上同时存在多台 AP MAC（疑似经未纳管交换机接入）")
            } else {
                format!("非互联口 {ep} 去重后仅学到唯一 AP MAC {}", ap.mac)
            };
            matched_by_ap
                .entry(ap.id.clone())
                .or_default()
                .push(ApUplink {
                    ap_id: ap.id.clone(),
                    ap_mac: ap.mac,
                    ap_name: ap.name.clone(),
                    uplink_device_id: ep.device_id.clone(),
                    uplink_port: display_port.clone(),
                    confidence,
                    suspected_unmanaged_switch: suspected_unmanaged,
                    evidences: vec![Evidence {
                        kind: EvidenceKind::L2FdbSinglePort,
                        weight: confidence,
                        detail,
                        source_device: Some(ep.device_id.clone()),
                        vlan: None,
                        vrf: None,
                    }],
                });
        }
    }

    // 对每台 AP 选择置信度最高的上联归属（确定性字典序兜底）
    for (_ap_id, mut list) in matched_by_ap {
        list.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.uplink_device_id.cmp(&b.uplink_device_id))
                .then_with(|| a.uplink_port.cmp(&b.uplink_port))
        });
        if let Some(best) = list.into_iter().next() {
            output.uplinks.push(best);
        }
    }

    output
}
