//! Stage 4：顺序无关的 L2 MAC/FDB 批波迭代消解 + ARP 回退 + 模式排斥 + 歧义/ProbePlan 生成

use crate::model::{
    Ambiguity, AmbiguityKind, ArpEntryInput, CanonicalLinkKey, Diagnostic, DiscoverOptions,
    Endpoint, Evidence, EvidenceKind, MacAddr, MacEntryInput, PortMode, ProbeAction, ProbePlan,
    VrfName,
};
use crate::normalize::{is_excluded_l2_port, suggest_commands};
use crate::stages::index::DeviceIndex;
use crate::stages::semantic::SemanticHintIndex;
use std::collections::{BTreeMap, BTreeSet};

/// L2 阶段输出
#[derive(Debug, Default)]
pub struct Layer2Output {
    pub evidences: BTreeMap<CanonicalLinkKey, Vec<Evidence>>,
    pub ambiguities: Vec<Ambiguity>,
    pub diagnostics: Vec<Diagnostic>,
    pub iterations: usize,
}

/// 候选生成期间记录的局部未决项（仅在最终停滞仍未消解时转为正式歧义，避免瞬态噪声）
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum WaveIssue {
    MultiPortReverse {
        src: Endpoint,
        tgt_device: String,
        candidate_ports: Vec<String>,
    },
    ArpUnresolved {
        src: Endpoint,
        tgt_device: String,
        mac: MacAddr,
    },
}

/// 工作转发表：`device_id -> norm_port -> BTreeSet<(MacAddr, Option<u16>)>`
type WorkingFdb = BTreeMap<String, BTreeMap<String, BTreeSet<(MacAddr, Option<u16>)>>>;

/// 源端 ARP 索引：`(device_id, norm_port, mac) -> Vec<(VrfName, Ipv4Addr)>`
type SourceArpIndex = BTreeMap<(String, String, MacAddr), BTreeSet<(VrfName, std::net::Ipv4Addr)>>;

/// 运行 L2 批波迭代推导
pub fn run_layer2_fdb(
    mac_entries: &[MacEntryInput],
    arp_entries: &[ArpEntryInput],
    index: &DeviceIndex,
    semantic_hints: &SemanticHintIndex,
    options: &DiscoverOptions,
) -> Layer2Output {
    let mut output = Layer2Output::default();
    if !options.enable_l2_fdb {
        return output;
    }

    // 1. 清洗工作转发表：仅保留动态学习且归属唯一受管设备（排除自身端口 MAC、共享 MAC、SVI/Loopback）
    let mut working: WorkingFdb = BTreeMap::new();
    for entry in mac_entries {
        if !entry.is_dynamic {
            continue;
        }
        if !index.devices.contains_key(&entry.device_id) {
            continue;
        }
        if !entry.mac.is_valid_unicast() {
            continue;
        }
        let Some(owner) = index.unique_mac_to_device.get(&entry.mac) else {
            continue;
        };
        if owner == &entry.device_id {
            continue;
        }
        let norm_port = index.resolve_port(&entry.device_id, &entry.port);
        if norm_port.is_empty()
            || is_excluded_l2_port(&norm_port, index.port_kind(&entry.device_id, &norm_port))
        {
            continue;
        }
        working
            .entry(entry.device_id.clone())
            .or_default()
            .entry(norm_port)
            .or_default()
            .insert((entry.mac, entry.vlan));
    }

    // 2. 建立严格绑定源端与端口的 ARP 索引
    let mut arp_idx: SourceArpIndex = BTreeMap::new();
    for arp in arp_entries {
        if !index.devices.contains_key(&arp.device_id) || !arp.mac.is_valid_unicast() {
            continue;
        }
        let Some(raw_port) = arp.port.as_deref() else {
            continue;
        };
        let norm_port = index.resolve_port(&arp.device_id, raw_port);
        if norm_port.is_empty() {
            continue;
        }
        let vrf = VrfName::new(arp.vrf.as_deref().unwrap_or(""));
        arp_idx
            .entry((arp.device_id.clone(), norm_port, arp.mac))
            .or_default()
            .insert((vrf, arp.ip));
    }

    // 3. 批波固定点迭代（双端同时锁定，严格顺序无关）
    let mut locked_endpoints: BTreeSet<Endpoint> = BTreeSet::new();
    let mut emitted_mode_diags: BTreeSet<(Endpoint, Endpoint)> = BTreeSet::new();
    let mut pruned_devices: BTreeSet<String> = BTreeSet::new();
    let mut last_wave_issues: BTreeSet<WaveIssue> = BTreeSet::new();
    let mut last_contentions: BTreeMap<Endpoint, BTreeSet<CanonicalLinkKey>> = BTreeMap::new();
    let mut committed_keys: BTreeSet<CanonicalLinkKey> = BTreeSet::new();
    let max_iterations = index.devices.len().saturating_mul(4).saturating_add(16);

    while !working.is_empty() && output.iterations < max_iterations {
        output.iterations += 1;

        let mut candidates: BTreeMap<CanonicalLinkKey, Vec<Evidence>> = BTreeMap::new();
        let mut wave_issues: BTreeSet<WaveIssue> = BTreeSet::new();

        // 只读扫描本轮所有剩余设备端口
        for (src_dev, port_map) in &working {
            let src_macs = index
                .devices
                .get(src_dev)
                .map(|d| &d.unique_macs)
                .expect("device must exist in index");

            for (src_port, mac_vlan_set) in port_map {
                let src_ep = Endpoint::new(src_dev.clone(), src_port.clone());
                if locked_endpoints.contains(&src_ep) {
                    continue;
                }

                // 统计该端口可见受管 MAC 归属的目标设备集合
                let mut visible_devs: BTreeSet<&str> = BTreeSet::new();
                for (mac, _) in mac_vlan_set {
                    if let Some(owner) = index.unique_mac_to_device.get(mac) {
                        visible_devs.insert(owner.as_str());
                    }
                }
                if visible_devs.len() != 1 {
                    continue;
                }
                let tgt_dev = visible_devs.into_iter().next().unwrap().to_string();
                if tgt_dev == *src_dev {
                    continue;
                }
                let representative_mac = mac_vlan_set
                    .iter()
                    .next()
                    .map(|(m, _)| *m)
                    .expect("non-empty set");
                let sample_vlan = mac_vlan_set.iter().find_map(|(_, v)| *v);

                // 定位对端端口
                let resolution = resolve_peer_port(
                    &src_ep,
                    src_macs,
                    &tgt_dev,
                    representative_mac,
                    mac_vlan_set,
                    &working,
                    &locked_endpoints,
                    &arp_idx,
                    index,
                    options,
                );

                let (tgt_port, kind, weight, detail, vrf_opt) = match resolution {
                    PeerResolution::Found {
                        port,
                        kind,
                        weight,
                        detail,
                        vrf,
                    } => (port, kind, weight, detail, vrf),
                    PeerResolution::Issue(issue) => {
                        wave_issues.insert(issue);
                        continue;
                    }
                    PeerResolution::Skip => continue,
                };

                let tgt_ep = Endpoint::new(tgt_dev.clone(), tgt_port);
                if locked_endpoints.contains(&tgt_ep) {
                    continue;
                }

                // 剪枝前模式排斥检查：已知 Access vs Trunk 互斥时立即记录诊断并拒绝候选
                if options.reject_mode_mismatch {
                    let src_mode = index.port_mode(&src_ep.device_id, &src_ep.port);
                    let tgt_mode = index.port_mode(&tgt_ep.device_id, &tgt_ep.port);
                    if is_access_trunk_mismatch(src_mode, tgt_mode) {
                        let (key, _) = CanonicalLinkKey::new(src_ep.clone(), tgt_ep.clone());
                        if emitted_mode_diags.insert((key.a.clone(), key.b.clone())) {
                            output.diagnostics.push(Diagnostic {
                                code: "mode_mismatch_rejected".to_string(),
                                message: format!(
                                    "剪枝前拒绝模式冲突候选: {} ({src_mode:?}) <-> {} ({tgt_mode:?})",
                                    key.a, key.b
                                ),
                                device_id: Some(key.a.device_id),
                                port: Some(key.a.port),
                            });
                        }
                        continue;
                    }
                }

                let (key, _) = CanonicalLinkKey::new(src_ep.clone(), tgt_ep);
                if committed_keys.contains(&key) {
                    continue;
                }
                candidates.entry(key).or_default().push(Evidence {
                    kind,
                    weight,
                    detail,
                    source_device: Some(src_dev.clone()),
                    vlan: sample_vlan,
                    vrf: vrf_opt,
                });
            }
        }

        // 统计本轮批内每个端点被多少条不同候选边竞争
        let mut ep_to_keys: BTreeMap<Endpoint, BTreeSet<CanonicalLinkKey>> = BTreeMap::new();
        for key in candidates.keys() {
            ep_to_keys
                .entry(key.a.clone())
                .or_default()
                .insert(key.clone());
            ep_to_keys
                .entry(key.b.clone())
                .or_default()
                .insert(key.clone());
        }
        let contested_eps: BTreeSet<Endpoint> = ep_to_keys
            .iter()
            .filter_map(|(ep, keys)| {
                if keys.len() > 1 {
                    Some(ep.clone())
                } else {
                    None
                }
            })
            .collect();

        // 提交无冲突候选，双端同时锁定
        let mut committed_this_wave = Vec::new();
        for (key, evs) in candidates {
            if contested_eps.contains(&key.a) || contested_eps.contains(&key.b) {
                continue;
            }
            if locked_endpoints.contains(&key.a) || locked_endpoints.contains(&key.b) {
                continue;
            }
            committed_this_wave.push((key, evs));
        }

        if !committed_this_wave.is_empty() {
            for (key, evs) in committed_this_wave {
                committed_keys.insert(key.clone());
                // 双端同时锁定（根治旧版漏锁 tgt 的缺陷）
                locked_endpoints.insert(key.a.clone());
                locked_endpoints.insert(key.b.clone());

                // 仅保留本链路中最高优先级的证据类型去重，避免正反两方向重复塞入完全相同的单口证据
                let target_evs = output.evidences.entry(key.clone()).or_default();
                let has_mutual = evs.iter().any(|e| e.kind == EvidenceKind::L2FdbMutual);
                for ev in evs {
                    if has_mutual && ev.kind == EvidenceKind::L2FdbSinglePort {
                        continue;
                    }
                    if !target_evs
                        .iter()
                        .any(|x| x.kind == ev.kind && x.source_device == ev.source_device)
                    {
                        target_evs.push(ev);
                    }
                }

                // 清理工作表中已确认的两端端口记录
                remove_port(&mut working, &key.a);
                remove_port(&mut working, &key.b);
                // 若设备剩余工作表为空，剥离该设备全局 MAC
                peel_if_empty(&mut working, &key.a.device_id, index);
                peel_if_empty(&mut working, &key.b.device_id, index);
            }
            last_wave_issues = wave_issues;
            last_contentions = ep_to_keys
                .into_iter()
                .filter(|(_, ks)| ks.len() > 1)
                .collect();
            continue;
        }

        // 本轮无进展：先尝试安全剥离游离单端口末端设备（每台至多一次）
        last_wave_issues = wave_issues;
        last_contentions = ep_to_keys
            .into_iter()
            .filter(|(_, ks)| ks.len() > 1)
            .collect();

        // 若当前存在批内端口竞争或模式排斥，不再激进剥离涉事设备，以免丢失关键诊断现场
        let dangling_candidates: Vec<(String, String)> = working
            .iter()
            .filter_map(|(dev_id, ports)| {
                if ports.len() == 1 && !pruned_devices.contains(dev_id) {
                    let only_port = ports.keys().next()?.clone();
                    let ep = Endpoint::new(dev_id.clone(), only_port.clone());
                    // 仅剥离未卷入端口竞争的游离末端设备
                    if !contested_eps.contains(&ep) {
                        return Some((dev_id.clone(), only_port));
                    }
                }
                None
            })
            .collect();

        if !dangling_candidates.is_empty() {
            // 按顺序安全剥离游离单端口设备，记录诊断后重试
            for (dev_id, only_port) in dangling_candidates {
                pruned_devices.insert(dev_id.clone());
                working.remove(&dev_id);
                remove_device_macs_everywhere(&mut working, &dev_id, index);
                output.diagnostics.push(Diagnostic {
                    code: "dangling_leaf_pruned".to_string(),
                    message: format!(
                        "剥离游离单端口末端设备 {dev_id}:{only_port}（本轮停滞，清理其残留转发表 MAC）"
                    ),
                    device_id: Some(dev_id),
                    port: Some(only_port),
                });
            }
            continue;
        }

        // 无法再收敛，安全终止
        break;
    }

    // 4. 将最终未消解的问题与残留工作表转化为正式诊断 / Ambiguity + ProbePlan
    let mut amb_seq: usize = 0;

    for issue in last_wave_issues {
        match issue {
            WaveIssue::MultiPortReverse {
                src,
                tgt_device,
                candidate_ports,
            } => {
                amb_seq += 1;
                let amb_id = format!("AMB-L2-{amb_seq}");
                let mut endpoints = vec![src.clone()];
                for p in &candidate_ports {
                    endpoints.push(Endpoint::new(tgt_device.clone(), p.clone()));
                }
                let tgt_vendor = index.vendor_hint(&tgt_device);
                let hint_suffix = semantic_hints
                    .hint_summary(&src, &tgt_device)
                    .map(|h| format!("（软线索: {h}）"))
                    .unwrap_or_default();
                output.ambiguities.push(Ambiguity {
                    id: amb_id.clone(),
                    kind: AmbiguityKind::MultiPortReverseMatch,
                    involved_devices: vec![src.device_id.clone(), tgt_device.clone()],
                    involved_endpoints: endpoints,
                    summary: format!(
                        "{src} 指向设备 {tgt_device}，但对端在 {} 个端口 ({}) 同时反向学到源设备 MAC{hint_suffix}",
                        candidate_ports.len(),
                        candidate_ports.join(", ")
                    ),
                    probe_plan: ProbePlan {
                        ambiguity_id: amb_id,
                        priority: "high".to_string(),
                        actions: vec![
                            ProbeAction {
                                target_device_id: tgt_device.clone(),
                                vendor_hint: tgt_vendor.clone(),
                                command_type: "lldp".to_string(),
                                suggested_commands: suggest_commands(tgt_vendor.as_deref(), "lldp"),
                                rationale: "确认对端实际直连端口，排查是否存在二层环路、STP 倒换或未识别聚合组".to_string(),
                            },
                            ProbeAction {
                                target_device_id: tgt_device,
                                vendor_hint: tgt_vendor.clone(),
                                command_type: "stp".to_string(),
                                suggested_commands: suggest_commands(tgt_vendor.as_deref(), "stp"),
                                rationale: "检查冗余链路与阻塞端口状态".to_string(),
                            },
                        ],
                        expected_resolution: "补采 LLDP 或 STP 状态后可确定唯一物理端口或识别并行链路".to_string(),
                    },
                });
            }
            WaveIssue::ArpUnresolved {
                src,
                tgt_device,
                mac,
            } => {
                amb_seq += 1;
                let amb_id = format!("AMB-L2-{amb_seq}");
                let src_vendor = index.vendor_hint(&src.device_id);
                let tgt_vendor = index.vendor_hint(&tgt_device);
                output.ambiguities.push(Ambiguity {
                    id: amb_id.clone(),
                    kind: AmbiguityKind::ArpFallbackUnresolved,
                    involved_devices: vec![src.device_id.clone(), tgt_device.clone()],
                    involved_endpoints: vec![src.clone()],
                    summary: format!(
                        "{src} 可见无转发表设备 {tgt_device} 的 MAC {mac}，但源端绑定 ARP 回退无法唯一匹配目标接口 IP/VRF"
                    ),
                    probe_plan: ProbePlan {
                        ambiguity_id: amb_id,
                        priority: "medium".to_string(),
                        actions: vec![
                            ProbeAction {
                                target_device_id: src.device_id.clone(),
                                vendor_hint: src_vendor.clone(),
                                command_type: "arp".to_string(),
                                suggested_commands: suggest_commands(src_vendor.as_deref(), "arp"),
                                rationale: "补采源设备 ARP 与接口 IP/VRF 绑定关系".to_string(),
                            },
                            ProbeAction {
                                target_device_id: tgt_device,
                                vendor_hint: tgt_vendor.clone(),
                                command_type: "lldp".to_string(),
                                suggested_commands: suggest_commands(tgt_vendor.as_deref(), "lldp"),
                                rationale: "若对端支持 LLDP/CDP，可直接获取对端接口名".to_string(),
                            },
                        ],
                        expected_resolution: "补齐同 VRF 的源端 ARP 与对端接口 IP 后可唯一回退定位对端端口".to_string(),
                    },
                });
            }
        }
    }

    for (contested_ep, competing_keys) in last_contentions {
        amb_seq += 1;
        let amb_id = format!("AMB-L2-{amb_seq}");
        let mut devs: BTreeSet<String> = BTreeSet::new();
        let mut eps: BTreeSet<Endpoint> = BTreeSet::new();
        eps.insert(contested_ep.clone());
        devs.insert(contested_ep.device_id.clone());
        let mut peer_desc = Vec::new();
        for key in &competing_keys {
            let other = if key.a == contested_ep {
                &key.b
            } else {
                &key.a
            };
            devs.insert(other.device_id.clone());
            eps.insert(other.clone());
            let hint = semantic_hints
                .hint_summary(&contested_ep, &other.device_id)
                .map(|h| format!("[{h}]"))
                .unwrap_or_default();
            peer_desc.push(format!("{other}{hint}"));
        }
        let vendor = index.vendor_hint(&contested_ep.device_id);
        output.ambiguities.push(Ambiguity {
            id: amb_id.clone(),
            kind: AmbiguityKind::PortContention,
            involved_devices: devs.into_iter().collect(),
            involved_endpoints: eps.into_iter().collect(),
            summary: format!(
                "端口 {contested_ep} 在本轮存在多个竞争对端 ({})，为保证顺序无关未强制连边",
                peer_desc.join(", ")
            ),
            probe_plan: ProbePlan {
                ambiguity_id: amb_id,
                priority: "high".to_string(),
                actions: vec![ProbeAction {
                    target_device_id: contested_ep.device_id.clone(),
                    vendor_hint: vendor.clone(),
                    command_type: "lldp".to_string(),
                    suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                    rationale: "确认该端口真实直连对端，排查透明未纳管交换机或 MAC 表陈旧"
                        .to_string(),
                }],
                expected_resolution: "取得直接邻居信息后可消除竞争并锁定唯一物理链路".to_string(),
            },
        });
    }

    // 残留非空转发表 -> 按连通分量输出疑似环路/未纳管透明交换机诊断
    if !working.is_empty() {
        let components = residual_components(&working, index);
        for comp_devs in components {
            if comp_devs.is_empty() {
                continue;
            }
            amb_seq += 1;
            let amb_id = format!("AMB-L2-{amb_seq}");
            let mut endpoints = Vec::new();
            let mut actions = Vec::new();
            for dev_id in &comp_devs {
                if let Some(ports) = working.get(dev_id) {
                    for p in ports.keys() {
                        endpoints.push(Endpoint::new(dev_id.clone(), p.clone()));
                    }
                }
                let vendor = index.vendor_hint(dev_id);
                actions.push(ProbeAction {
                    target_device_id: dev_id.clone(),
                    vendor_hint: vendor.clone(),
                    command_type: "lldp".to_string(),
                    suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                    rationale: "核查残留子图内是否存在未纳管中间交换机、二层环路或缺失 LLDP"
                        .to_string(),
                });
            }
            output.ambiguities.push(Ambiguity {
                id: amb_id.clone(),
                kind: AmbiguityKind::UnresolvedCycleOrUnmanagedHub,
                involved_devices: comp_devs.clone(),
                involved_endpoints: endpoints,
                summary: format!(
                    "L2 批波消解在设备集合 [{}] 上未完全收敛，疑似存在二层环路、未纳管透明交换机或转发表不完整",
                    comp_devs.join(", ")
                ),
                probe_plan: ProbePlan {
                    ambiguity_id: amb_id,
                    priority: "high".to_string(),
                    actions,
                    expected_resolution: "对涉事设备补采 LLDP/CDP 或将中间透明交换机纳入采集范围后可完全消解".to_string(),
                },
            });
        }
    }

    output
}

enum PeerResolution {
    Found {
        port: String,
        kind: EvidenceKind,
        weight: f32,
        detail: String,
        vrf: Option<String>,
    },
    Issue(WaveIssue),
    Skip,
}

#[allow(clippy::too_many_arguments)]
fn resolve_peer_port(
    src_ep: &Endpoint,
    src_macs: &BTreeSet<MacAddr>,
    tgt_dev: &str,
    rep_mac: MacAddr,
    mac_vlan_set: &BTreeSet<(MacAddr, Option<u16>)>,
    working: &WorkingFdb,
    locked_endpoints: &BTreeSet<Endpoint>,
    arp_idx: &SourceArpIndex,
    index: &DeviceIndex,
    options: &DiscoverOptions,
) -> PeerResolution {
    if let Some(tgt_ports) = working.get(tgt_dev) {
        if !tgt_ports.is_empty() {
            // 策略 1：对端在当前工作表仅剩 1 个可见端口
            if tgt_ports.len() == 1 {
                let only_port = tgt_ports.keys().next().unwrap().clone();
                let only_ep = Endpoint::new(tgt_dev.to_string(), only_port.clone());
                if locked_endpoints.contains(&only_ep) {
                    return PeerResolution::Skip;
                }
                let reverse_sees_src = tgt_ports[&only_port].iter().any(|(m, rv)| {
                    reverse_matches_source(m, *rv, src_ep, src_macs, mac_vlan_set, index)
                });
                if reverse_sees_src {
                    return PeerResolution::Found {
                        port: only_port.clone(),
                        kind: EvidenceKind::L2FdbMutual,
                        weight: options.weights.l2_fdb_mutual,
                        detail: format!("L2 双向 FDB 互证: {src_ep} <-> {tgt_dev}:{only_port}"),
                        vrf: None,
                    };
                }
                return PeerResolution::Found {
                    port: only_port.clone(),
                    kind: EvidenceKind::L2FdbSinglePort,
                    weight: options.weights.l2_fdb_single_port,
                    detail: format!("L2 单端口边缘收敛: {src_ep} -> {tgt_dev}:{only_port}"),
                    vrf: None,
                };
            }

            // 策略 2：对端有多个剩余端口，查找反向学到源设备（且不专属其他端口）且 VLAN 兼容的端口
            let mut reverse_ports: BTreeSet<String> = BTreeSet::new();
            for (p, entries) in tgt_ports {
                if entries.iter().any(|(m, rv)| {
                    reverse_matches_source(m, *rv, src_ep, src_macs, mac_vlan_set, index)
                }) {
                    reverse_ports.insert(p.clone());
                }
            }
            if reverse_ports.len() == 1 {
                let port = reverse_ports.into_iter().next().unwrap();
                return PeerResolution::Found {
                    port: port.clone(),
                    kind: EvidenceKind::L2FdbMutual,
                    weight: options.weights.l2_fdb_mutual,
                    detail: format!("L2 双向 FDB 互证: {src_ep} <-> {tgt_dev}:{port}"),
                    vrf: None,
                };
            } else if reverse_ports.len() > 1 {
                return PeerResolution::Issue(WaveIssue::MultiPortReverse {
                    src: src_ep.clone(),
                    tgt_device: tgt_dev.to_string(),
                    candidate_ports: reverse_ports.into_iter().collect(),
                });
            }
            return PeerResolution::Skip;
        }
    }

    // 策略 3：仅在对端无剩余转发表记录时，触发严格源端绑定 + 同 VRF ARP 回退
    if !options.enable_arp_fallback {
        return PeerResolution::Skip;
    }

    let mut matched_targets: BTreeSet<(Endpoint, VrfName, std::net::Ipv4Addr)> = BTreeSet::new();
    for (mac, _) in mac_vlan_set {
        let Some(owner) = index.unique_mac_to_device.get(mac) else {
            continue;
        };
        if owner != tgt_dev {
            continue;
        }
        if let Some(arp_entries) =
            arp_idx.get(&(src_ep.device_id.clone(), src_ep.port.clone(), *mac))
        {
            for (vrf, ip) in arp_entries {
                if let Some(eps) = index.vrf_ip_to_endpoints.get(&(vrf.clone(), *ip)) {
                    // 仅当 `(vrf, ip)` 唯一归属目标设备 `tgt_dev` 的单个端口时才接受
                    if eps.len() == 1 {
                        let ep = eps.iter().next().unwrap();
                        if ep.device_id == tgt_dev {
                            matched_targets.insert((ep.clone(), vrf.clone(), *ip));
                        }
                    }
                }
            }
        }
    }

    if matched_targets.len() == 1 {
        let (ep, vrf, ip) = matched_targets.into_iter().next().unwrap();
        PeerResolution::Found {
            port: ep.port.clone(),
            kind: EvidenceKind::L2ArpFallback,
            weight: options.weights.l2_arp_fallback,
            detail: format!(
                "对端无剩余 FDB，源端绑定 ARP (VRF `{vrf}`, IP {ip}) 唯一回退 -> {}:{}",
                ep.device_id, ep.port
            ),
            vrf: Some(vrf.to_string()),
        }
    } else {
        PeerResolution::Issue(WaveIssue::ArpUnresolved {
            src: src_ep.clone(),
            tgt_device: tgt_dev.to_string(),
            mac: rep_mac,
        })
    }
}

fn is_access_trunk_mismatch(a: PortMode, b: PortMode) -> bool {
    matches!(
        (a, b),
        (PortMode::Access, PortMode::Trunk) | (PortMode::Trunk, PortMode::Access)
    )
}

/// 反向互证校验：要求 1）MAC 归属源设备，若该 MAC 独占绑定到源设备某一端口则必须就是 `src_ep`；
/// 2）若前向与反向均存在显式 VLAN 标签，则必须存在相同 VLAN 交集（防止跨 VLAN 误连）
fn reverse_matches_source(
    mac: &MacAddr,
    rev_vlan: Option<u16>,
    src_ep: &Endpoint,
    src_macs: &BTreeSet<MacAddr>,
    fwd_mac_vlans: &BTreeSet<(MacAddr, Option<u16>)>,
    index: &DeviceIndex,
) -> bool {
    if !src_macs.contains(mac) {
        return false;
    }
    if let Some(bound_ep) = index.unique_mac_to_endpoint.get(mac) {
        if bound_ep != src_ep {
            return false;
        }
    }
    let fwd_has_explicit_vlan = fwd_mac_vlans.iter().any(|(_, v)| v.is_some());
    match (fwd_has_explicit_vlan, rev_vlan) {
        (true, Some(rv)) => fwd_mac_vlans.iter().any(|(_, fv)| *fv == Some(rv)),
        _ => true,
    }
}

fn remove_port(working: &mut WorkingFdb, ep: &Endpoint) {
    if let Some(ports) = working.get_mut(&ep.device_id) {
        ports.remove(&ep.port);
        if ports.is_empty() {
            working.remove(&ep.device_id);
        }
    }
}

fn peel_if_empty(working: &mut WorkingFdb, dev_id: &str, index: &DeviceIndex) {
    let is_empty = working.get(dev_id).is_none_or(|m| m.is_empty());
    if is_empty {
        working.remove(dev_id);
        remove_device_macs_everywhere(working, dev_id, index);
    }
}

fn remove_device_macs_everywhere(working: &mut WorkingFdb, dev_id: &str, index: &DeviceIndex) {
    let Some(dev) = index.devices.get(dev_id) else {
        return;
    };
    if dev.unique_macs.is_empty() {
        return;
    }
    let mut empty_devs = Vec::new();
    for (other_dev, ports) in working.iter_mut() {
        let mut empty_ports = Vec::new();
        for (p, macs) in ports.iter_mut() {
            macs.retain(|(m, _)| !dev.unique_macs.contains(m));
            if macs.is_empty() {
                empty_ports.push(p.clone());
            }
        }
        for p in empty_ports {
            ports.remove(&p);
        }
        if ports.is_empty() {
            empty_devs.push(other_dev.clone());
        }
    }
    for d in empty_devs {
        working.remove(&d);
    }
}

/// 将残留工作表涉及的设备按互见关系划分为连通分量
fn residual_components(working: &WorkingFdb, index: &DeviceIndex) -> Vec<Vec<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (dev_id, ports) in working {
        adj.entry(dev_id.clone()).or_default();
        for entries in ports.values() {
            for (mac, _) in entries {
                if let Some(peer) = index.unique_mac_to_device.get(mac) {
                    if working.contains_key(peer) && peer != dev_id {
                        adj.entry(dev_id.clone()).or_default().insert(peer.clone());
                        adj.entry(peer.clone()).or_default().insert(dev_id.clone());
                    }
                }
            }
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut components = Vec::new();
    for node in adj.keys() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let mut comp = Vec::new();
        let mut queue = vec![node.clone()];
        while let Some(cur) = queue.pop() {
            comp.push(cur.clone());
            if let Some(neighbors) = adj.get(&cur) {
                for nxt in neighbors {
                    if visited.insert(nxt.clone()) {
                        queue.push(nxt.clone());
                    }
                }
            }
        }
        comp.sort();
        components.push(comp);
    }
    components
}
