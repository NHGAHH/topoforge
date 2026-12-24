//! Stage 5：端口级多源证据融合、概率互补置信度计算与跨源冲突仲裁

use crate::model::{
    Ambiguity, AmbiguityKind, CanonicalLinkKey, ConflictNote, DiscoverOptions, Endpoint, Evidence,
    EvidenceKind, Link, LinkLayer, ProbeAction, ProbePlan,
};
use crate::normalize::suggest_commands;
use crate::stages::index::DeviceIndex;
use crate::stages::lag::LagIndex;
use crate::stages::semantic::SemanticHintIndex;
use std::collections::{BTreeMap, BTreeSet};

/// 融合阶段输出
#[derive(Debug, Default)]
pub struct FusionOutput {
    pub links: Vec<Link>,
    pub ambiguities: Vec<Ambiguity>,
}

/// 合并多阶段硬证据，叠加零 AI `SemanticHint` 软证据，仲裁同端口跨源冲突
pub fn fuse_evidences(
    evidence_maps: Vec<BTreeMap<CanonicalLinkKey, Vec<Evidence>>>,
    index: &DeviceIndex,
    lag_index: &LagIndex,
    semantic_hints: &SemanticHintIndex,
    options: &DiscoverOptions,
) -> FusionOutput {
    let mut merged: BTreeMap<CanonicalLinkKey, Vec<Evidence>> = BTreeMap::new();
    for map in evidence_maps {
        for (key, evs) in map {
            merged.entry(key).or_default().extend(evs);
        }
    }

    // 构建候选链路列表（每条硬链路独立计算置信度）
    let mut all_links: BTreeMap<CanonicalLinkKey, Link> = BTreeMap::new();
    for (key, mut evs) in merged {
        // 仅当存在至少一条硬证据时才成立链路（SemanticHint 永不独立建边）
        if !evs.iter().any(|e| e.kind.is_hard_evidence()) {
            continue;
        }

        // 叠加匹配的软证据 SemanticHint
        if options.enable_semantic_hints {
            if let Some(hints) = semantic_hints.by_link.get(&key) {
                for h in hints {
                    evs.push(Evidence {
                        kind: EvidenceKind::SemanticHint,
                        weight: options.weights.semantic_hint,
                        detail: format!(
                            "端口描述匹配 {} -> {} (\"{}\")",
                            h.source_endpoint,
                            h.target_port
                                .as_deref()
                                .map(|p| format!("{}:{p}", h.target_device_id))
                                .unwrap_or_else(|| h.target_device_id.clone()),
                            h.raw_description
                        ),
                        source_device: Some(h.source_endpoint.device_id.clone()),
                        vlan: None,
                        vrf: None,
                    });
                }
            } else {
                // 若只命中了设备级描述而无端口号，也作为弱提示附加到已成立硬边
                for (src_ep, tgt_dev) in [(&key.a, &key.b.device_id), (&key.b, &key.a.device_id)] {
                    if let Some(hints) = semantic_hints
                        .by_src_and_target
                        .get(&(src_ep.clone(), tgt_dev.clone()))
                    {
                        if let Some(h) = hints.first() {
                            evs.push(Evidence {
                                kind: EvidenceKind::SemanticHint,
                                weight: options.weights.semantic_hint * 0.6,
                                detail: format!(
                                    "端口描述提及对端设备 {tgt_dev} (\"{}\")",
                                    h.raw_description
                                ),
                                source_device: Some(src_ep.device_id.clone()),
                                vlan: None,
                                vrf: None,
                            });
                        }
                    }
                }
            }
        }

        // 规范化证据排序（权重降序 -> 类型 -> 详情），确保输出顺序完全一致
        evs.sort_by(|a, b| {
            b.weight
                .total_cmp(&a.weight)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });

        // 互补概率合成置信度：1 - ∏(1 - w_i)，封顶 0.99
        let mut complement = 1.0f64;
        for ev in &evs {
            let w = (ev.weight as f64).clamp(0.0, 0.99);
            complement *= 1.0 - w;
        }
        let confidence = ((1.0 - complement).min(0.99) * 1000.0).round() as f32 / 1000.0;

        let lag_members_a = lag_index.members_of(&key.a);
        let lag_members_b = lag_index.members_of(&key.b);
        let has_lag = !lag_members_a.is_empty() || !lag_members_b.is_empty();
        let has_l2 = evs.iter().any(|e| {
            matches!(
                e.kind,
                EvidenceKind::LldpBidirectional
                    | EvidenceKind::LldpUnidirectional
                    | EvidenceKind::CdpBidirectional
                    | EvidenceKind::CdpUnidirectional
                    | EvidenceKind::L2FdbMutual
                    | EvidenceKind::L2FdbSinglePort
                    | EvidenceKind::L2ArpFallback
            )
        });
        let layer = if has_lag {
            LinkLayer::LagLogical
        } else if has_l2 {
            LinkLayer::L2
        } else {
            LinkLayer::L3
        };

        let display_port_a = index.display_port(&key.a.device_id, &key.a.port);
        let display_port_b = index.display_port(&key.b.device_id, &key.b.port);
        let link = Link {
            id: key.link_id(),
            endpoint_a: key.a.clone(),
            endpoint_b: key.b.clone(),
            display_port_a,
            display_port_b,
            layer,
            confidence,
            lag_members_a,
            lag_members_b,
            evidences: evs,
            conflicts: Vec::new(),
        };
        all_links.insert(key, link);
    }

    // 跨源端口独占仲裁：同一物理端口出现指向不同对端的边时，高置信度胜出并记录冲突
    let mut ranked_keys: Vec<CanonicalLinkKey> = all_links.keys().cloned().collect();
    ranked_keys.sort_by(|ka, kb| {
        let la = &all_links[ka];
        let lb = &all_links[kb];
        lb.confidence
            .total_cmp(&la.confidence)
            .then_with(|| lb.evidences.len().cmp(&la.evidences.len()))
            .then_with(|| ka.cmp(kb))
    });

    let mut claimed_ep_to_winner: BTreeMap<Endpoint, CanonicalLinkKey> = BTreeMap::new();
    let mut rejected_keys: BTreeSet<CanonicalLinkKey> = BTreeSet::new();
    let mut ambiguities = Vec::new();
    let mut conflict_seq = 0usize;

    for key in ranked_keys {
        // 允许同一物理口同时绑定自己的逻辑 LAG（不会发生，因端口名不同）
        let conflict_a = claimed_ep_to_winner.get(&key.a).cloned();
        let conflict_b = claimed_ep_to_winner.get(&key.b).cloned();

        if conflict_a.is_some() || conflict_b.is_some() {
            let loser = all_links[&key].clone();
            rejected_keys.insert(key.clone());

            for (ep, winner_key) in [(&key.a, conflict_a), (&key.b, conflict_b)] {
                let Some(wk) = winner_key else { continue };
                let competing_ep = if &key.a == ep { &key.b } else { &key.a };
                if let Some(winner) = all_links.get_mut(&wk) {
                    if let Some(top_ev) = loser.evidences.first() {
                        winner.conflicts.push(ConflictNote {
                            competing_endpoint: competing_ep.clone(),
                            evidence: top_ev.clone(),
                            reason: format!(
                                "端口 {ep} 存在跨源竞争：保留更高置信度边 {} ({:.3})，抑制竞争边 {} ({:.3})",
                                winner.id, winner.confidence, loser.id, loser.confidence
                            ),
                        });
                    }
                    conflict_seq += 1;
                    let amb_id = format!("AMB-CONF-{conflict_seq}");
                    let vendor = index.vendor_hint(&ep.device_id);
                    ambiguities.push(Ambiguity {
                        id: amb_id.clone(),
                        kind: AmbiguityKind::CrossSourceConflict,
                        involved_devices: {
                            let mut d = BTreeSet::new();
                            d.insert(winner.endpoint_a.device_id.clone());
                            d.insert(winner.endpoint_b.device_id.clone());
                            d.insert(competing_ep.device_id.clone());
                            d.into_iter().collect()
                        },
                        involved_endpoints: vec![
                            ep.clone(),
                            if winner.endpoint_a == *ep {
                                winner.endpoint_b.clone()
                            } else {
                                winner.endpoint_a.clone()
                            },
                            competing_ep.clone(),
                        ],
                        summary: format!(
                            "跨源冲突：端口 {ep} 同时被高置信边 {} ({:.3}) 与低置信边 {} ({:.3}) 声称连接",
                            winner.id, winner.confidence, loser.id, loser.confidence
                        ),
                        probe_plan: ProbePlan {
                            ambiguity_id: amb_id,
                            priority: "medium".to_string(),
                            actions: vec![ProbeAction {
                                target_device_id: ep.device_id.clone(),
                                vendor_hint: vendor.clone(),
                                command_type: "lldp".to_string(),
                                suggested_commands: suggest_commands(vendor.as_deref(), "lldp"),
                                rationale: "核验该端口真实对端，排除陈旧 ARP/L3 共享子网或过时邻居记录".to_string(),
                            }],
                            expected_resolution: "确认真实对端后消除低置信冲突源".to_string(),
                        },
                    });
                }
            }
            continue;
        }

        claimed_ep_to_winner.insert(key.a.clone(), key.clone());
        claimed_ep_to_winner.insert(key.b.clone(), key.clone());
    }

    let links: Vec<Link> = all_links
        .into_iter()
        .filter(|(k, _)| !rejected_keys.contains(k))
        .map(|(_, v)| v)
        .collect();

    FusionOutput { links, ambiguities }
}
