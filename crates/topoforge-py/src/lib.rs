//! `topoforge-py`：通过 PyO3 暴露给 Python 运维与消融评测脚本的高性能绑定

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use topoforge_core::{
    diff_topologies as core_diff, discover as core_discover, discover_default, export_topology,
    trace_blast_radius as core_blast, DiscoverOptions, ExportFormat, NetworkSnapshot, ScopeFilter,
    TopologyResult,
};
use topoforge_parsers::{parse_bundle, RawDeviceInput};

/// 从标准化快照 JSON 字符串执行拓扑发现，返回结果 JSON 字符串
#[pyfunction]
#[pyo3(signature = (snapshot_json, options_json=None, scope_json=None))]
fn discover(
    snapshot_json: &str,
    options_json: Option<&str>,
    scope_json: Option<&str>,
) -> PyResult<String> {
    let snapshot: NetworkSnapshot = serde_json::from_str(snapshot_json)
        .map_err(|e| PyValueError::new_err(format!("snapshot JSON 解析失败: {e}")))?;
    let options: DiscoverOptions = match options_json {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .map_err(|e| PyValueError::new_err(format!("options JSON 解析失败: {e}")))?,
        _ => DiscoverOptions::default(),
    };
    let scope: Option<ScopeFilter> = match scope_json {
        Some(s) if !s.trim().is_empty() => Some(
            serde_json::from_str(s)
                .map_err(|e| PyValueError::new_err(format!("scope JSON 解析失败: {e}")))?,
        ),
        _ => None,
    };
    let result = core_discover(&snapshot, &options, scope.as_ref());
    serde_json::to_string(&result)
        .map_err(|e| PyValueError::new_err(format!("结果序列化失败: {e}")))
}

/// 从原始多厂商 CLI JSON 包直接解析并推导拓扑
#[pyfunction]
#[pyo3(signature = (devices_json, options_json=None))]
fn discover_raw(devices_json: &str, options_json: Option<&str>) -> PyResult<String> {
    let devices: Vec<RawDeviceInput> = serde_json::from_str(devices_json)
        .map_err(|e| PyValueError::new_err(format!("devices JSON 解析失败: {e}")))?;
    let options: DiscoverOptions = match options_json {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .map_err(|e| PyValueError::new_err(format!("options JSON 解析失败: {e}")))?,
        _ => DiscoverOptions::default(),
    };
    let parsed = parse_bundle(&devices);
    let topology = core_discover(&parsed.snapshot, &options, None);
    serde_json::to_string(&serde_json::json!({
        "topology": topology,
        "parse_reports": parsed.reports
    }))
    .map_err(|e| PyValueError::new_err(format!("结果序列化失败: {e}")))
}

/// 仅解析原始多厂商 CLI 文本包为标准 IR JSON
#[pyfunction]
fn parse_cli(devices_json: &str) -> PyResult<String> {
    let devices: Vec<RawDeviceInput> = serde_json::from_str(devices_json)
        .map_err(|e| PyValueError::new_err(format!("devices JSON 解析失败: {e}")))?;
    let parsed = parse_bundle(&devices);
    serde_json::to_string(&parsed)
        .map_err(|e| PyValueError::new_err(format!("解析结果序列化失败: {e}")))
}

/// 比较两份快照 JSON 的拓扑差异
#[pyfunction]
fn diff_topologies(before_snapshot_json: &str, after_snapshot_json: &str) -> PyResult<String> {
    let before: NetworkSnapshot = serde_json::from_str(before_snapshot_json)
        .map_err(|e| PyValueError::new_err(format!("before JSON 解析失败: {e}")))?;
    let after: NetworkSnapshot = serde_json::from_str(after_snapshot_json)
        .map_err(|e| PyValueError::new_err(format!("after JSON 解析失败: {e}")))?;
    let diff = core_diff(&discover_default(&before), &discover_default(&after));
    serde_json::to_string(&diff).map_err(|e| PyValueError::new_err(format!("Diff 序列化失败: {e}")))
}

/// 导出拓扑结果为指定格式（json/dot/mermaid/cytoscape/llm-compact）
#[pyfunction]
fn export_graph(result_json: &str, format: &str) -> PyResult<String> {
    let result: TopologyResult = serde_json::from_str(result_json)
        .map_err(|e| PyValueError::new_err(format!("result JSON 解析失败: {e}")))?;
    let fmt: ExportFormat = format.parse().map_err(PyValueError::new_err)?;
    export_topology(&result, fmt).map_err(PyValueError::new_err)
}

/// 计算单节点失效爆炸半径
#[pyfunction]
#[pyo3(signature = (snapshot_json, device_id, hops=2))]
fn blast_radius(snapshot_json: &str, device_id: &str, hops: usize) -> PyResult<String> {
    let snapshot: NetworkSnapshot = serde_json::from_str(snapshot_json)
        .map_err(|e| PyValueError::new_err(format!("snapshot JSON 解析失败: {e}")))?;
    let result = discover_default(&snapshot);
    let report = core_blast(&result, device_id, Some(hops))
        .ok_or_else(|| PyValueError::new_err(format!("未找到设备 `{device_id}`")))?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// 合成快照最大设备数上限（防止误传超大参数触发 OOM）
const MAX_SYNTHETIC_DEVICES: usize = 10_000;

/// 生成合成企业网快照 JSON（方便快速体验与基准测试）
#[pyfunction]
#[pyo3(signature = (devices=20, seed=42))]
fn synthetic_snapshot(devices: usize, seed: u64) -> PyResult<String> {
    if devices > MAX_SYNTHETIC_DEVICES {
        return Err(PyValueError::new_err(format!(
            "devices ({devices}) 超过安全上限 {MAX_SYNTHETIC_DEVICES}"
        )));
    }
    let snap = topoforge_core::generate_synthetic_campus(devices, seed);
    serde_json::to_string(&snap).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn topoforge(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(discover, m)?)?;
    m.add_function(wrap_pyfunction!(discover_raw, m)?)?;
    m.add_function(wrap_pyfunction!(parse_cli, m)?)?;
    m.add_function(wrap_pyfunction!(diff_topologies, m)?)?;
    m.add_function(wrap_pyfunction!(export_graph, m)?)?;
    m.add_function(wrap_pyfunction!(blast_radius, m)?)?;
    m.add_function(wrap_pyfunction!(synthetic_snapshot, m)?)?;
    Ok(())
}
