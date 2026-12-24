//! `topoforge-wasm`：面向浏览器零后端 Playground 的 WebAssembly 绑定

use topoforge_core::{
    diff_topologies as core_diff, discover as core_discover, discover_default, export_topology,
    generate_synthetic_campus, trace_blast_radius as core_blast, DiscoverOptions, ExportFormat,
    NetworkSnapshot, ScopeFilter, TopologyResult,
};
use topoforge_parsers::{parse_bundle, RawDeviceInput};
use wasm_bindgen::prelude::*;

/// 从标准 IR 快照 JSON 推导拓扑，返回 JSON 字符串
#[wasm_bindgen]
pub fn discover_json(
    snapshot_json: &str,
    options_json: Option<String>,
    scope_json: Option<String>,
) -> Result<String, JsValue> {
    let snapshot: NetworkSnapshot = serde_json::from_str(snapshot_json)
        .map_err(|e| JsValue::from_str(&format!("snapshot JSON error: {e}")))?;
    let options: DiscoverOptions = match options_json.as_deref() {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .map_err(|e| JsValue::from_str(&format!("options JSON error: {e}")))?,
        _ => DiscoverOptions::default(),
    };
    let scope: Option<ScopeFilter> = match scope_json.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(
            serde_json::from_str(s)
                .map_err(|e| JsValue::from_str(&format!("scope JSON error: {e}")))?,
        ),
        _ => None,
    };
    let result = core_discover(&snapshot, &options, scope.as_ref());
    serde_json::to_string_pretty(&result)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// 从原始多厂商 CLI 文本包 JSON 推导拓扑
#[wasm_bindgen]
pub fn discover_raw_json(devices_json: &str) -> Result<String, JsValue> {
    let devices: Vec<RawDeviceInput> = serde_json::from_str(devices_json)
        .map_err(|e| JsValue::from_str(&format!("devices JSON error: {e}")))?;
    let parsed = parse_bundle(&devices);
    let topology = discover_default(&parsed.snapshot);
    serde_json::to_string_pretty(&serde_json::json!({
        "topology": topology,
        "parse_reports": parsed.reports
    }))
    .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// 单独解析原始 CLI 文本包为标准 IR JSON
#[wasm_bindgen]
pub fn parse_cli_json(devices_json: &str) -> Result<String, JsValue> {
    let devices: Vec<RawDeviceInput> = serde_json::from_str(devices_json)
        .map_err(|e| JsValue::from_str(&format!("devices JSON error: {e}")))?;
    let parsed = parse_bundle(&devices);
    serde_json::to_string_pretty(&parsed)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// 计算两份快照 JSON 的拓扑差异
#[wasm_bindgen]
pub fn diff_topologies_json(before_json: &str, after_json: &str) -> Result<String, JsValue> {
    let before: NetworkSnapshot = serde_json::from_str(before_json)
        .map_err(|e| JsValue::from_str(&format!("before JSON error: {e}")))?;
    let after: NetworkSnapshot = serde_json::from_str(after_json)
        .map_err(|e| JsValue::from_str(&format!("after JSON error: {e}")))?;
    let diff = core_diff(&discover_default(&before), &discover_default(&after));
    serde_json::to_string_pretty(&diff)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// 导出拓扑结果为指定格式（json / dot / mermaid / cytoscape / llm-compact）
#[wasm_bindgen]
pub fn export_graph_json(result_json: &str, format: &str) -> Result<String, JsValue> {
    let result: TopologyResult = serde_json::from_str(result_json)
        .map_err(|e| JsValue::from_str(&format!("result JSON error: {e}")))?;
    let fmt: ExportFormat = format.parse().map_err(|e: String| JsValue::from_str(&e))?;
    export_topology(&result, fmt).map_err(|e| JsValue::from_str(&e))
}

/// 合成快照最大设备数上限（防止浏览器实例 OOM/panic）
const MAX_SYNTHETIC_DEVICES: usize = 10_000;

/// 生成浏览器演示用合成快照 JSON
#[wasm_bindgen]
pub fn generate_demo_snapshot_json(device_count: usize, seed: u32) -> Result<String, JsValue> {
    if device_count > MAX_SYNTHETIC_DEVICES {
        return Err(JsValue::from_str(&format!(
            "device_count ({device_count}) exceeds limit {MAX_SYNTHETIC_DEVICES}"
        )));
    }
    let snap = generate_synthetic_campus(device_count, seed as u64);
    serde_json::to_string_pretty(&snap)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// 分析单台设备失效后的故障爆炸半径与 SPOF 状态
#[wasm_bindgen]
pub fn trace_blast_radius_json(
    snapshot_json: &str,
    device_id: &str,
    hops: usize,
) -> Result<String, JsValue> {
    let snapshot: NetworkSnapshot = serde_json::from_str(snapshot_json)
        .map_err(|e| JsValue::from_str(&format!("snapshot JSON error: {e}")))?;
    let result = discover_default(&snapshot);
    let report = core_blast(&result, device_id, Some(hops))
        .ok_or_else(|| JsValue::from_str(&format!("device not found: {device_id}")))?;
    serde_json::to_string_pretty(&report)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}
