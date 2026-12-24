//! 多格式导出器：JSON / Graphviz DOT / Mermaid / Cytoscape.js / llm-compact

use crate::model::{ExportFormat, TopologyDiff, TopologyResult};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// 将拓扑结果导出为指定格式字符串
pub fn export_topology(result: &TopologyResult, format: ExportFormat) -> Result<String, String> {
    match format {
        ExportFormat::Json => {
            serde_json::to_string_pretty(result).map_err(|e| format!("JSON 序列化失败: {e}"))
        }
        ExportFormat::Dot => Ok(export_dot(result)),
        ExportFormat::Mermaid => Ok(export_mermaid(result)),
        ExportFormat::Cytoscape => export_cytoscape(result),
        ExportFormat::LlmCompact => Ok(export_llm_compact(result)),
    }
}

/// 将拓扑差异导出为 JSON 或极简 LLM Markdown 摘要
pub fn export_diff(diff: &TopologyDiff, format: ExportFormat) -> Result<String, String> {
    match format {
        ExportFormat::LlmCompact => {
            let mut out = String::new();
            let _ = writeln!(out, "# Topology Diff Summary");
            let _ = writeln!(out, "{}", diff.summary);
            if !diff.added_nodes.is_empty() {
                let _ = writeln!(out, "\n## Added Nodes ({})", diff.added_nodes.len());
                let _ = writeln!(out, "- {}", diff.added_nodes.join(", "));
            }
            if !diff.removed_nodes.is_empty() {
                let _ = writeln!(out, "\n## Removed Nodes ({})", diff.removed_nodes.len());
                let _ = writeln!(out, "- {}", diff.removed_nodes.join(", "));
            }
            if !diff.added_links.is_empty() {
                let _ = writeln!(out, "\n## Added Links ({})", diff.added_links.len());
                for l in &diff.added_links {
                    let _ = writeln!(
                        out,
                        "- + {}:{} <-> {}:{} [conf={:.2}]",
                        l.endpoint_a.device_id,
                        l.display_port_a,
                        l.endpoint_b.device_id,
                        l.display_port_b,
                        l.confidence
                    );
                }
            }
            if !diff.removed_links.is_empty() {
                let _ = writeln!(out, "\n## Removed Links ({})", diff.removed_links.len());
                for l in &diff.removed_links {
                    let _ = writeln!(
                        out,
                        "- - {}:{} <-> {}:{} [conf={:.2}]",
                        l.endpoint_a.device_id,
                        l.display_port_a,
                        l.endpoint_b.device_id,
                        l.display_port_b,
                        l.confidence
                    );
                }
            }
            if !diff.port_drifts.is_empty() {
                let _ = writeln!(out, "\n## Port Drifts ({})", diff.port_drifts.len());
                for d in &diff.port_drifts {
                    let _ = writeln!(
                        out,
                        "- {} <-> {}: removed [{}] -> added [{}]",
                        d.device_a,
                        d.device_b,
                        d.removed_link_ids.join(", "),
                        d.added_link_ids.join(", ")
                    );
                }
            }
            if !diff.changed_links.is_empty() {
                let _ = writeln!(out, "\n## Changed Links ({})", diff.changed_links.len());
                for c in &diff.changed_links {
                    let _ = writeln!(out, "- {}: {}", c.link_id, c.note);
                }
            }
            Ok(out)
        }
        _ => serde_json::to_string_pretty(diff).map_err(|e| format!("JSON 序列化失败: {e}")),
    }
}

fn export_dot(result: &TopologyResult) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "graph topology {{");
    let _ = writeln!(out, "  rankdir=LR;");
    let _ = writeln!(
        out,
        "  node [shape=box, style=rounded, fontname=\"sans-serif\"];"
    );
    let _ = writeln!(out, "  edge [fontname=\"sans-serif\", fontsize=10];");

    for node in &result.nodes {
        let label = match (&node.hostname, node.mgmt_ip) {
            (Some(h), Some(ip)) => format!("{h}\\n({ip})"),
            (Some(h), None) => h.clone(),
            (None, Some(ip)) => format!("{}\\n({ip})", node.id),
            (None, None) => node.id.clone(),
        };
        let _ = writeln!(
            out,
            "  \"{}\" [label=\"{}\"];",
            escape_dot(&node.id),
            escape_dot(&label)
        );
    }

    for link in &result.links {
        let srcs: BTreeSet<&str> = link
            .evidences
            .iter()
            .map(|e| e.kind.short_label())
            .collect();
        let src_str = srcs.into_iter().collect::<Vec<_>>().join("+");
        let style = if link.confidence < 0.65 || !link.conflicts.is_empty() {
            "dashed"
        } else {
            "solid"
        };
        let color = if !link.conflicts.is_empty() {
            "red"
        } else if link.confidence >= 0.85 {
            "darkgreen"
        } else if link.confidence >= 0.65 {
            "steelblue"
        } else {
            "gray50"
        };
        let label = format!(
            "{} <-> {}\\n{:.2} [{}]",
            link.display_port_a, link.display_port_b, link.confidence, src_str
        );
        let _ = writeln!(
            out,
            "  \"{}\" -- \"{}\" [label=\"{}\", style={style}, color={color}];",
            escape_dot(&link.endpoint_a.device_id),
            escape_dot(&link.endpoint_b.device_id),
            escape_dot(&label)
        );
    }

    for ap in &result.ap_uplinks {
        let style = if ap.suspected_unmanaged_switch {
            "dotted"
        } else {
            "solid"
        };
        let _ = writeln!(
            out,
            "  \"ap:{}\" [shape=ellipse, label=\"AP:{}\"];",
            escape_dot(&ap.ap_id),
            escape_dot(ap.ap_name.as_deref().unwrap_or(&ap.ap_id))
        );
        let _ = writeln!(
            out,
            "  \"{}\" -- \"ap:{}\" [label=\"{}\", style={style}];",
            escape_dot(&ap.uplink_device_id),
            escape_dot(&ap.ap_id),
            escape_dot(&ap.uplink_port)
        );
    }

    let _ = writeln!(out, "}}");
    out
}

fn export_mermaid(result: &TopologyResult) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "flowchart LR");
    for node in &result.nodes {
        let nid = safe_mermaid_id(&node.id);
        let title = match (&node.hostname, node.mgmt_ip) {
            (Some(h), Some(ip)) => format!("{h} ({ip})"),
            (Some(h), None) => h.clone(),
            (None, Some(ip)) => format!("{} ({ip})", node.id),
            (None, None) => node.id.clone(),
        };
        let _ = writeln!(out, "  {nid}[\"{}\"]", escape_mermaid_label(&title));
    }
    for link in &result.links {
        let a = safe_mermaid_id(&link.endpoint_a.device_id);
        let b = safe_mermaid_id(&link.endpoint_b.device_id);
        let srcs: BTreeSet<&str> = link
            .evidences
            .iter()
            .map(|e| e.kind.short_label())
            .collect();
        let src_str = srcs.into_iter().collect::<Vec<_>>().join("+");
        let arrow = if link.confidence < 0.65 || !link.conflicts.is_empty() {
            "-.->"
        } else {
            "---"
        };
        let label = format!(
            "{} <-> {} ({:.2} {src_str})",
            link.display_port_a, link.display_port_b, link.confidence
        );
        let _ = writeln!(
            out,
            "  {a} {arrow}|\"{}\"| {b}",
            escape_mermaid_label(&label)
        );
    }
    for ap in &result.ap_uplinks {
        let dev = safe_mermaid_id(&ap.uplink_device_id);
        let ap_id = safe_mermaid_id(&format!("ap_{}", ap.ap_id));
        let ap_label = ap.ap_name.as_deref().unwrap_or(&ap.ap_id);
        let _ = writeln!(
            out,
            "  {ap_id}([\"AP: {}\"])",
            escape_mermaid_label(ap_label)
        );
        let arrow = if ap.suspected_unmanaged_switch {
            "-.->"
        } else {
            "---"
        };
        let _ = writeln!(
            out,
            "  {dev} {arrow}|\"{}\"| {ap_id}",
            escape_mermaid_label(&ap.uplink_port)
        );
    }
    out
}

fn export_cytoscape(result: &TopologyResult) -> Result<String, String> {
    let mut nodes: Vec<serde_json::Value> = result
        .nodes
        .iter()
        .map(|n| {
            serde_json::json!({
                "data": {
                    "id": n.id,
                    "label": n.hostname.as_deref().unwrap_or(&n.id),
                    "mgmt_ip": n.mgmt_ip,
                    "vendor": n.vendor,
                    "device_type": n.device_type,
                    "port_count": n.port_count,
                    "lag_count": n.lag_count,
                    "kind": "device"
                }
            })
        })
        .collect();
    for ap in &result.ap_uplinks {
        nodes.push(serde_json::json!({
            "data": {
                "id": format!("ap:{}", ap.ap_id),
                "label": ap.ap_name.as_deref().unwrap_or(&ap.ap_id),
                "mac": ap.ap_mac,
                "kind": "ap",
                "suspected_unmanaged_switch": ap.suspected_unmanaged_switch
            }
        }));
    }

    let mut edges: Vec<serde_json::Value> = result
        .links
        .iter()
        .map(|l| {
            serde_json::json!({
                "data": {
                    "id": l.id,
                    "source": l.endpoint_a.device_id,
                    "target": l.endpoint_b.device_id,
                    "source_port": l.display_port_a,
                    "target_port": l.display_port_b,
                    "layer": l.layer,
                    "confidence": l.confidence,
                    "sources": l.evidences.iter().map(|e| e.kind.short_label()).collect::<Vec<_>>(),
                    "has_conflict": !l.conflicts.is_empty()
                }
            })
        })
        .collect();
    for ap in &result.ap_uplinks {
        edges.push(serde_json::json!({
            "data": {
                "id": format!("ap-link:{}", ap.ap_id),
                "source": ap.uplink_device_id,
                "target": format!("ap:{}", ap.ap_id),
                "source_port": ap.uplink_port,
                "layer": "access_uplink",
                "confidence": ap.confidence
            }
        }));
    }

    serde_json::to_string_pretty(&serde_json::json!({
        "elements": {
            "nodes": nodes,
            "edges": edges
        },
        "health": result.health,
        "ambiguities": result.ambiguities,
        "stats": result.stats
    }))
    .map_err(|e| format!("Cytoscape JSON 序列化失败: {e}"))
}

/// 面向 LLM / AI Agent 的高信息密度、极省 Token Markdown 摘要
fn export_llm_compact(result: &TopologyResult) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Topology Summary");
    let _ = writeln!(
        out,
        "nodes={} links={} ap_uplinks={} ambiguities={} health={}/100 l2_iters={}",
        result.stats.node_count,
        result.stats.link_count,
        result.stats.ap_uplink_count,
        result.stats.ambiguity_count,
        result.health.score,
        result.stats.l2_iterations
    );

    if !result.health.findings.is_empty() {
        let _ = writeln!(out, "\n## Health Findings");
        for f in &result.health.findings {
            let _ = writeln!(out, "- [{:?}] {}: {}", f.severity, f.title, f.description);
        }
    }

    if !result.links.is_empty() {
        let _ = writeln!(out, "\n## Links ({})", result.links.len());
        let mut sorted = result.links.clone();
        sorted.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.id.cmp(&b.id))
        });
        for l in &sorted {
            let srcs: BTreeSet<&str> = l.evidences.iter().map(|e| e.kind.short_label()).collect();
            let src_str = srcs.into_iter().collect::<Vec<_>>().join(",");
            let conflict_flag = if l.conflicts.is_empty() {
                ""
            } else {
                " !conflict"
            };
            let lag_flag = if l.lag_members_a.is_empty() && l.lag_members_b.is_empty() {
                String::new()
            } else {
                format!(
                    " lag=[{}|{}]",
                    l.lag_members_a.join(","),
                    l.lag_members_b.join(",")
                )
            };
            let _ = writeln!(
                out,
                "- {}:{} <-> {}:{} [{:.2} {src_str}{conflict_flag}]{lag_flag}",
                l.endpoint_a.device_id,
                l.display_port_a,
                l.endpoint_b.device_id,
                l.display_port_b,
                l.confidence
            );
        }
    }

    if !result.ap_uplinks.is_empty() {
        let _ = writeln!(out, "\n## AP Uplinks ({})", result.ap_uplinks.len());
        for ap in &result.ap_uplinks {
            let flag = if ap.suspected_unmanaged_switch {
                " !suspected_unmanaged_sw"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "- {}({}) -> {}:{} [{:.2}{flag}]",
                ap.ap_id, ap.ap_mac, ap.uplink_device_id, ap.uplink_port, ap.confidence
            );
        }
    }

    if !result.ambiguities.is_empty() {
        let _ = writeln!(
            out,
            "\n## Ambiguities & ProbePlans ({})",
            result.ambiguities.len()
        );
        for amb in &result.ambiguities {
            let _ = writeln!(
                out,
                "- {} [{:?}/{}]: {}",
                amb.id, amb.kind, amb.probe_plan.priority, amb.summary
            );
            for act in &amb.probe_plan.actions {
                let _ = writeln!(
                    out,
                    "  probe {}: `{}` ({})",
                    act.target_device_id,
                    act.suggested_commands.join(" ; "),
                    act.rationale
                );
            }
        }
    }

    out
}

fn escape_dot(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_mermaid_label(raw: &str) -> String {
    raw.replace('"', "'").replace('\n', " ")
}

fn safe_mermaid_id(raw: &str) -> String {
    // 对非 ASCII 字母数字字节采用可逆十六进制转义，避免 `a-b` 与 `a_b` 碰撞
    let mut s = String::with_capacity(raw.len() + 2);
    s.push('n');
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            s.push(b as char);
        } else {
            let _ = write!(s, "_{b:02x}");
        }
    }
    s
}
