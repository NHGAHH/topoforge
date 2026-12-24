//! `topoforge-mcp`：面向 AI Agent 的纯 Rust 确定性 MCP Server（JSON-RPC 2.0 over stdio）
//!
//! 严格遵守 stdio 协议规范：仅向 `stdout` 输出合法 JSON-RPC 行，诊断日志只写入 `stderr`。

use serde::Serialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use topoforge_core::{
    diff_topologies, discover, discover_default, export_diff, export_topology, trace_blast_radius,
    validate_snapshot_limits, DiscoverOptions, ExportFormat, InputLimits, NetworkSnapshot,
    ScopeFilter,
};
use topoforge_parsers::{parse_bundle, RawDeviceInput};

/// MCP 协议版本
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// stdio 单行 JSON-RPC 最大字节数（16 MiB，防 OOM）
pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

/// 以有界 stdio 循环方式运行 MCP Server
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let mut limited = reader.by_ref().take((MAX_MCP_LINE_BYTES + 1) as u64);
        let bytes = limited.read_until(b'\n', &mut buf)?;
        if bytes == 0 {
            break;
        }
        if buf.len() > MAX_MCP_LINE_BYTES {
            // 使用 fill_buf/consume 零堆分配丢弃超长行剩余字节直至换行符，并返回 -32600 错误
            if !buf.ends_with(b"\n") {
                loop {
                    let chunk = reader.fill_buf()?;
                    if chunk.is_empty() {
                        break;
                    }
                    if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let len = chunk.len();
                    reader.consume(len);
                }
            }
            let err_resp = serde_json::to_string(&JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: format!("请求行超过最大限制 {MAX_MCP_LINE_BYTES} 字节"),
                }),
            })
            .unwrap();
            writeln!(writer, "{err_resp}")?;
            writer.flush()?;
            continue;
        }

        let raw = match std::str::from_utf8(&buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                let err_resp = serde_json::to_string(&JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: "输入包含非法 UTF-8 字节".to_string(),
                    }),
                })
                .unwrap();
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
                continue;
            }
        };
        if raw.is_empty() {
            continue;
        }
        if let Some(resp) = handle_json_rpc_line(raw) {
            let encoded = serde_json::to_string(&resp).unwrap_or_else(|e| {
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":e.to_string()}})
                    .to_string()
            });
            writeln!(writer, "{encoded}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// 处理单条 JSON-RPC 2.0 请求行（仅当确实不存在 `id` 字段且结构合法时视为通知返回 `None`）
pub fn handle_json_rpc_line(raw: &str) -> Option<Value> {
    if raw.len() > MAX_MCP_LINE_BYTES {
        return Some(invalid_request(
            Value::Null,
            format!("请求大小超过上限 {MAX_MCP_LINE_BYTES} 字节"),
        ));
    }
    let val: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                serde_json::to_value(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("JSON 解析失败: {e}"),
                    }),
                })
                .unwrap(),
            );
        }
    };

    let Some(obj) = val.as_object() else {
        return Some(invalid_request(
            Value::Null,
            "请求体必须是 JSON 对象".into(),
        ));
    };

    let id_field = obj.get("id");
    // 严格校验 jsonrpc == "2.0"
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(invalid_request(
            id_field.cloned().unwrap_or(Value::Null),
            "缺少或非法的 jsonrpc 字段（必须为 \"2.0\"）".into(),
        ));
    }

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Some(invalid_request(
            id_field.cloned().unwrap_or(Value::Null),
            "缺少或非法的 method 字段".into(),
        ));
    };

    // 区分“未携带 id 字段（通知）”与“显式携带 id: null（非法请求）”
    let id_val = id_field?;
    if id_val.is_null() {
        return Some(invalid_request(Value::Null, "请求 id 不能为 null".into()));
    }
    if !(id_val.is_string() || id_val.is_number()) {
        return Some(invalid_request(
            Value::Null,
            "请求 id 必须是字符串或数字".into(),
        ));
    }
    let id = id_val.clone();
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "topoforge-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "tools": list_tools() })),
            error: None,
        },
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(name, args) {
                Ok(text) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    })),
                    error: None,
                },
                Err(err) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("未知方法: {other}"),
            }),
        },
    };

    Some(serde_json::to_value(resp).unwrap())
}

fn invalid_request(id: Value, message: String) -> Value {
    serde_json::to_value(JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError {
            code: -32600,
            message,
        }),
    })
    .unwrap()
}

/// 返回全部 6 个面向 AI Agent 的确定性工具定义与 JSON Schema
pub fn list_tools() -> Value {
    json!([
        {
            "name": "discover_topology",
            "description": "Deterministically discover network topology from a normalized NetworkSnapshot JSON. Defaults to token-efficient llm-compact output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "object", "description": "Normalized NetworkSnapshot" },
                    "options": { "type": "object", "description": "Optional DiscoverOptions" },
                    "scope": { "type": "object", "description": "Optional ScopeFilter" },
                    "format": { "type": "string", "enum": ["llm-compact", "json", "mermaid", "dot", "cytoscape"], "default": "llm-compact" }
                },
                "required": ["snapshot"]
            }
        },
        {
            "name": "discover_from_cli",
            "description": "Parse raw H3C/Huawei/Cisco CLI command outputs and discover network topology with parse coverage reports.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "devices": { "type": "array", "items": { "type": "object" } },
                    "format": { "type": "string", "enum": ["llm-compact", "json", "mermaid", "dot", "cytoscape"], "default": "llm-compact" }
                },
                "required": ["devices"]
            }
        },
        {
            "name": "explain_link",
            "description": "Explain all evidences, confidence score, conflicts, and related ambiguities between two devices.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "object" },
                    "device_a": { "type": "string" },
                    "device_b": { "type": "string" }
                },
                "required": ["snapshot", "device_a", "device_b"]
            }
        },
        {
            "name": "inspect_ambiguities",
            "description": "Return all unresolved topology ambiguities with deterministic minimal ProbePlans (exact vendor CLI commands to collect next).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "object" }
                },
                "required": ["snapshot"]
            }
        },
        {
            "name": "trace_blast_radius",
            "description": "Analyze deterministic failure impact (neighbors within N hops, isolated islands, SPOF flag, affected APs) if a device goes offline.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "object" },
                    "device_id": { "type": "string" },
                    "hops": { "type": "integer", "minimum": 1, "default": 2 }
                },
                "required": ["snapshot", "device_id"]
            }
        },
        {
            "name": "diff_topologies",
            "description": "Compute deterministic diff between before and after network snapshots (added/removed links, port drifts, confidence changes, ambiguity delta).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "before": { "type": "object" },
                    "after": { "type": "object" },
                    "format": { "type": "string", "enum": ["llm-compact", "json"], "default": "llm-compact" }
                },
                "required": ["before", "after"]
            }
        }
    ])
}

fn call_tool(name: &str, args: Value) -> Result<String, String> {
    let limits = InputLimits::default();
    match name {
        "discover_topology" => {
            let snapshot: NetworkSnapshot =
                serde_json::from_value(args.get("snapshot").cloned().ok_or("缺少参数 `snapshot`")?)
                    .map_err(|e| format!("`snapshot` 解析失败: {e}"))?;
            validate_snapshot_limits(&snapshot, &limits)?;
            let options: DiscoverOptions = args
                .get("options")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| format!("`options` 解析失败: {e}"))?
                .unwrap_or_default();
            let scope: Option<ScopeFilter> = args
                .get("scope")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| format!("`scope` 解析失败: {e}"))?;
            let format: ExportFormat = args
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("llm-compact")
                .parse()?;
            let result = discover(&snapshot, &options, scope.as_ref());
            export_topology(&result, format)
        }
        "discover_from_cli" => {
            let devices: Vec<RawDeviceInput> =
                serde_json::from_value(args.get("devices").cloned().ok_or("缺少参数 `devices`")?)
                    .map_err(|e| format!("`devices` 解析失败: {e}"))?;
            if devices.len() > limits.max_devices {
                return Err(format!(
                    "设备数量 {} 超过上限 {}",
                    devices.len(),
                    limits.max_devices
                ));
            }
            let format: ExportFormat = args
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("llm-compact")
                .parse()?;
            let parsed = parse_bundle(&devices);
            validate_snapshot_limits(&parsed.snapshot, &limits)?;
            let result = discover_default(&parsed.snapshot);
            if format == ExportFormat::Json {
                serde_json::to_string_pretty(&json!({
                    "topology": result,
                    "parse_reports": parsed.reports
                }))
                .map_err(|e| e.to_string())
            } else {
                export_topology(&result, format)
            }
        }
        "explain_link" => {
            let snapshot: NetworkSnapshot =
                serde_json::from_value(args.get("snapshot").cloned().ok_or("缺少参数 `snapshot`")?)
                    .map_err(|e| format!("`snapshot` 解析失败: {e}"))?;
            validate_snapshot_limits(&snapshot, &limits)?;
            let dev_a = args
                .get("device_a")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 `device_a`")?;
            let dev_b = args
                .get("device_b")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 `device_b`")?;
            let result = discover_default(&snapshot);
            let matching_links: Vec<_> = result
                .links
                .iter()
                .filter(|l| {
                    (l.endpoint_a.device_id == dev_a && l.endpoint_b.device_id == dev_b)
                        || (l.endpoint_a.device_id == dev_b && l.endpoint_b.device_id == dev_a)
                })
                .collect();
            let matching_ambs: Vec<_> = result
                .ambiguities
                .iter()
                .filter(|a| {
                    a.involved_devices.contains(&dev_a.to_string())
                        && a.involved_devices.contains(&dev_b.to_string())
                })
                .collect();
            serde_json::to_string_pretty(&json!({
                "device_a": dev_a,
                "device_b": dev_b,
                "links": matching_links,
                "related_ambiguities": matching_ambs
            }))
            .map_err(|e| e.to_string())
        }
        "inspect_ambiguities" => {
            let snapshot: NetworkSnapshot =
                serde_json::from_value(args.get("snapshot").cloned().ok_or("缺少参数 `snapshot`")?)
                    .map_err(|e| format!("`snapshot` 解析失败: {e}"))?;
            validate_snapshot_limits(&snapshot, &limits)?;
            let result = discover_default(&snapshot);
            serde_json::to_string_pretty(&json!({
                "ambiguity_count": result.ambiguities.len(),
                "ambiguities": result.ambiguities,
                "diagnostics": result.diagnostics
            }))
            .map_err(|e| e.to_string())
        }
        "trace_blast_radius" => {
            let snapshot: NetworkSnapshot =
                serde_json::from_value(args.get("snapshot").cloned().ok_or("缺少参数 `snapshot`")?)
                    .map_err(|e| format!("`snapshot` 解析失败: {e}"))?;
            validate_snapshot_limits(&snapshot, &limits)?;
            let device_id = args
                .get("device_id")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 `device_id`")?;
            let hops = args
                .get("hops")
                .and_then(|v| v.as_u64())
                .map(|h| h as usize);
            let result = discover_default(&snapshot);
            let report = trace_blast_radius(&result, device_id, hops)
                .ok_or_else(|| format!("未在拓扑中找到设备 `{device_id}`"))?;
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
        }
        "diff_topologies" => {
            let before_s: NetworkSnapshot =
                serde_json::from_value(args.get("before").cloned().ok_or("缺少参数 `before`")?)
                    .map_err(|e| format!("`before` 解析失败: {e}"))?;
            let after_s: NetworkSnapshot =
                serde_json::from_value(args.get("after").cloned().ok_or("缺少参数 `after`")?)
                    .map_err(|e| format!("`after` 解析失败: {e}"))?;
            validate_snapshot_limits(&before_s, &limits)?;
            validate_snapshot_limits(&after_s, &limits)?;
            let format: ExportFormat = args
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("llm-compact")
                .parse()?;
            let diff = diff_topologies(&discover_default(&before_s), &discover_default(&after_s));
            export_diff(&diff, format)
        }
        other => Err(format!("未知工具: {other}")),
    }
}
