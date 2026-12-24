# topoforge

<p align="center">
  <img src="./docs/assets/social-preview.png" alt="topoforge — Rust 确定性多源网络拓扑自动发现引擎" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/NHGAHH/topoforge/actions/workflows/ci.yml"><img src="https://github.com/NHGAHH/topoforge/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/rust-stable-orange.svg" alt="Rust" />
  <img src="https://img.shields.io/badge/MCP-Ready-22d3ee.svg" alt="MCP Ready" />
  <a href="https://nhgahh.github.io/topoforge/"><img src="https://img.shields.io/badge/WASM-Live%20Playground-10b981.svg" alt="WASM Playground" /></a>
</p>

[English](./README.md) | [简体中文](./README_zh.md) · [概要设计与图谱](./docs/DESIGN_zh.md) · [在线 WASM Playground](https://nhgahh.github.io/topoforge/)

**用 Rust 编写的确定性、输入顺序无关、多源融合、AI 原生的网络拓扑自动发现引擎。**

> **1 秒在线体验（零安装、零后端、数据不出浏览器）**：直接打开 [**Live WASM Playground**](https://nhgahh.github.io/topoforge/)，一键解析三厂商 CLI 文本、交互式查看置信度拓扑图、点击节点分析故障爆炸半径并查看 `ProbePlan` 补采建议。

`topoforge` 支持从标准化快照 JSON 或多厂商原始 CLI 回显（H3C Comware、Huawei VRP、Cisco IOS/IOS-XE）纯内存推导 L2/L3/LAG/AP 网络拓扑。与脆弱的旧脚本或易产生幻觉的 LLM 猜边不同，`topoforge` 坚持将核心图推断保持为 **100% 确定性计算**，并原生提供**完整证据链、置信度评分、最小补采计划 `ProbePlan`、拓扑差异分析 `TopologyDiff`、架构健康体检、面向大模型的极省 Token `llm-compact` 摘要，以及内置 stdio MCP Server**。

---

## 为什么选择 `topoforge`？

| 维度 | 传统重型网管 | 直接让 LLM 猜拓扑 | `topoforge` |
|---|---|---|---|
| **确定性与防幻觉** | 依赖遍历顺序的启发式脚本 | 非确定性，易编造假链路 | **100% 确定性，输出逐字节一致** |
| **部署体积** | 依赖 PG / Mongo / Redis | 需上传配置至外部 API | **单二进制 / 纯 WASM（零数据库）** |
| **速度（1,000 台设备）** | 秒级到分钟级 | 慢且消耗海量 Token | **中位数 ~30 ms（纯内存）** |
| **缺失 LLDP / 透明交换机** | 盲猜直连或静默丢边 | 幻觉补边 | **显式输出 `Ambiguity` + 最小 `ProbePlan`** |
| **AI Agent 集成** | 臃肿画布 JSON | 人工粘贴 Prompt | **内置 stdio MCP + `llm-compact` 摘要** |
| **跨平台复用** | 仅服务端 | 仅云端 | **CLI · Axum REST · MCP · Python · WASM** |

---

## 核心特性

- **100% 确定性与顺序无关**：核心推导全程使用 `BTreeMap`/`BTreeSet` 与批波固定点消解，任意打乱设备、端口、MAC、ARP 与邻居输入顺序，输出 JSON 逐字节完全一致。
- **端口级多源证据融合与置信度**：融合 LLDP/CDP 邻居（区分双向互证/单向观测）、L2 MAC/FDB 迭代剥离（含 VLAN 隔离与专属端口 MAC 校验）、同 VRF 源端绑定 ARP 回退、L3 全量分组同子网配对（根治三端共享子网假邻接）、L3 路由下一跳、LAG 聚合口与物理成员映射，以及 AP 上联识别（排除互联口、多 VLAN 去重、多 AP 共口识别疑似未纳管交换机）。
- **剪枝前模式校验与双端原子锁定**：在删除工作转发表前拦截已知 `Access` vs `Trunk` 冲突；成对锁定双端接口；遇到竞争/多端口反向命中/跨源冲突/环路或透明未纳管交换机时显式输出歧义诊断，绝不盲猜连边。
- **零 AI 软证据（`SemanticHint`）**：确定性从端口 `description` 中抽取对端设备/端口线索，仅用于证据补充与歧义辅助提示，永不单独伪造硬连接。
- **AI-Native 原生底座**：
  - **`ProbePlan`**：为每个未决歧义确定性生成按厂商定制的最小补采 CLI 命令清单，支撑「推导 → 定位信息缺口 → Agent 精准补采 → 确定性收敛」闭环。
  - **`llm-compact` 导出**：极省 Token 的结构化 Markdown 拓扑与 Diff 摘要。
  - **`topoforge-mcp`**：轻量纯 Rust stdio MCP Server，内置 6 个确定性工具（`discover_topology`、`discover_from_cli`、`explain_link`、`inspect_ambiguities`、`trace_blast_radius`、`diff_topologies`）。
  - **`TopologyDiff` 与健康体检**：端口漂移检测、置信度变化与迭代 Tarjan 割点 SPOF 分析。
- **全平台复用**：`topoforge-core` 与 `topoforge-parsers` 严格纯同步无 I/O，同一套代码可同时编译为单二进制 CLI、无状态 REST API（OpenAPI 3.1）、Python 扩展（PyO3）与 WebAssembly（`wasm32-unknown-unknown`）。

---

## 架构概览

完整的概要设计与 10 张 Mermaid 流程图/时序图/状态机/类图（7 阶段总流程、L2 批波消解、端点状态机、多源融合仲裁、领域模型类图、多厂商 CLI 解析、REST 安全护栏时序、MCP 主动补采自愈闭环、割接 Diff 与爆炸半径时序）见 [docs/DESIGN_zh.md](./docs/DESIGN_zh.md)（[English](./docs/DESIGN.md)）。

```mermaid
flowchart LR
    CLI_TXT["厂商原始 CLI 文本 (H3C / Huawei / Cisco)"] --> PARSER["topoforge-parsers"]
    IR["标准化快照 JSON"] --> CORE
    PARSER --> CORE["topoforge-core (纯 Rust 7 阶段引擎)"]
    CORE --> SERVER["topoforge-server (Axum + OpenAPI 3.1)"]
    CORE --> MCP["topoforge-mcp (stdio JSON-RPC 2.0)"]
    CORE --> CLI["topoforge-cli (统一单二进制)"]
    CORE --> PY["topoforge-py (PyO3 / maturin)"]
    CORE --> WASM["topoforge-wasm (wasm-bindgen)"]
```

---

## 快速开始

### 1. 预编译单二进制或源码构建（CLI）

可从 [GitHub Releases](https://github.com/NHGAHH/topoforge/releases) 直接下载 Linux (`x86_64`)、macOS (`arm64` / `x86_64`)、Windows (`x86_64`) 预编译单二进制，或本地源码编译：

```bash
# 编译 Release 单二进制
cargo build --release -p topoforge-cli

# 从标准快照推导（支持格式：json | dot | mermaid | cytoscape | llm-compact）
./target/release/topoforge discover -i examples/sample_snapshot.json -f llm-compact

# 从原始多厂商 CLI 回显一步完成解析与推导
./target/release/topoforge discover-raw -i examples/sample_cli_bundle.json -f mermaid

# 仅解析 CLI 文本并输出 ParseReport 覆盖率报告
./target/release/topoforge parse -i examples/sample_cli_bundle.json

# 运行内置合成网络性能基准测试
./target/release/topoforge bench --devices 1000 --seed 42
```

### 2. 纯无状态 REST API（OpenAPI 3.1）

```bash
./target/release/topoforge serve --bind 127.0.0.1:8080
# 文档页面：http://127.0.0.1:8080/docs
# Schema：  http://127.0.0.1:8080/openapi.json
```

安全与防滥用：默认 `16 MiB` 请求体上限、快照规模校验（超限返回 `413`）、`spawn_blocking` 并发配额（满载返回 `429`）、默认拒绝跨域 CORS（通过 `TOPOFORGE_CORS_ORIGINS` 白名单启用），以及可选 `TOPOFORGE_API_TOKEN` 鉴权（`Bearer` / `X-API-Key`，未通过返回 `401`）。

### 3. 接入 MCP Agent（Claude / Cursor / Antigravity）

```json
{
  "mcpServers": {
    "topoforge": {
      "command": "/path/to/topoforge",
      "args": ["mcp"]
    }
  }
}
```

### 4. Python（PyO3）与 WebAssembly

```bash
# Python 绑定
cd crates/topoforge-py && maturin develop --release

# WASM 本地构建（或直接访问 https://nhgahh.github.io/topoforge/）
cd crates/topoforge-wasm && wasm-pack build --target web --out-dir ../../examples/wasm-playground/pkg
```

---

## 实测性能基准

在 Linux x86_64（WSL2，Rust 1.100.1，合成三层园区网 `--seed 42`）下通过 `./target/release/topoforge bench` 实测：

| 设备数 | MAC 条目 | 邻居条目 | 还原链路 | AP 上联 | 歧义数 | 最快 | 中位数 | 最慢 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 212 | 10 | 99 | 16 | 0 | 1.50 ms | **1.55 ms** | 1.87 ms |
| 1,000 | 2,165 | 77 | 999 | 169 | 0 | 29.30 ms | **30.71 ms** | 38.93 ms |
| 5,000 | 10,845 | 377 | 4,999 | 849 | 0 | 520.54 ms | **541.88 ms** | 573.31 ms |

Release 产物体积：CLI `7.8 MB`，PyO3 扩展 `2.8 MB`，WASM 模块 `1.5 MB`（未经 `wasm-opt` 压缩）。

---

## 后续路线图（Roadmap）

- **v1.0（当前）**：7 阶段确定性核心引擎、三厂商 CLI 解析器、无状态 REST API + OpenAPI 3.1、stdio MCP Server、`ProbePlan`、零 AI `SemanticHint`、`TopologyDiff`、Tarjan SPOF 健康体检、`llm-compact`、CLI、PyO3 与 GitHub Pages 交互式 WASM Playground。
- **v1.5**：声明式 YAML/TextFSM 解析模板层 + 离线 LLM 辅助模板合成工作流，快速覆盖 Arista EOS / Juniper Junos / Fortinet / 锐捷 / MikroTik 等长尾厂商。
- **v2.0**：IPv6 ND 邻居发现与可选可插拔 AI 语义消歧适配器（BYOK）。

## 参与贡献与开源协议

欢迎贡献长尾厂商解析模板与测试用例，详见 [CONTRIBUTING.md](./CONTRIBUTING.md)。本项目采用 [MIT 协议](./LICENSE) 开源。
