//! `topoforge-mcp` JSON-RPC 2.0 协议与全部 6 个工具集成测试

use serde_json::{json, Value};
use topoforge_core::generate_synthetic_campus;
use topoforge_mcp::handle_json_rpc_line;

#[test]
fn test_mcp_protocol_and_all_tools() {
    // 1. initialize
    let init = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        })
        .to_string(),
    )
    .expect("initialize response");
    assert_eq!(init["result"]["serverInfo"]["name"], "topoforge-mcp");

    // 2. 通知无响应
    assert!(handle_json_rpc_line(
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()
    )
    .is_none());

    // 3. tools/list
    let tools = handle_json_rpc_line(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string(),
    )
    .unwrap();
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 6);

    let snap = generate_synthetic_campus(8, 9);
    let snap_v: Value = serde_json::to_value(&snap).unwrap();

    // 4. discover_topology
    let r1 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "discover_topology",
                "arguments": { "snapshot": snap_v }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r1["result"]["isError"], false);
    assert!(r1["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Topology Summary"));

    // 5. discover_from_cli
    let r2 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "discover_from_cli",
                "arguments": {
                    "devices": [{
                        "device_id": "sw-1",
                        "commands": { "config": "sysname sw-1\n#\ninterface GE1/0/1\n#" }
                    }]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r2["result"]["isError"], false);

    // 6. explain_link
    let r3 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "explain_link",
                "arguments": { "snapshot": snap_v, "device_a": "core-0001", "device_b": "core-0002" }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r3["result"]["isError"], false);

    // 7. inspect_ambiguities
    let r4 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "inspect_ambiguities",
                "arguments": { "snapshot": snap_v }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r4["result"]["isError"], false);

    // 8. trace_blast_radius
    let r5 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "trace_blast_radius",
                "arguments": { "snapshot": snap_v, "device_id": "core-0001", "hops": 2 }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r5["result"]["isError"], false);

    // 9. diff_topologies
    let after_v: Value = serde_json::to_value(generate_synthetic_campus(10, 9)).unwrap();
    let r6 = handle_json_rpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "diff_topologies",
                "arguments": { "before": snap_v, "after": after_v }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(r6["result"]["isError"], false);

    // 10. 严格 JSON-RPC 2.0 校验：缺少 jsonrpc 版本与 id: null 均返回 -32600
    let bad_ver = handle_json_rpc_line(&json!({ "id": 9, "method": "ping" }).to_string())
        .expect("missing jsonrpc must error");
    assert_eq!(bad_ver["error"]["code"], -32600);

    let null_id = handle_json_rpc_line(
        &json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }).to_string(),
    )
    .expect("explicit null id must return -32600, not silence");
    assert_eq!(null_id["error"]["code"], -32600);
}
