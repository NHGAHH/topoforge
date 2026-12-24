# topoforge 概要设计与架构图谱

[English](./DESIGN.md) | [简体中文](./DESIGN_zh.md) · [返回 README](../README_zh.md)

本文档完整描述 `topoforge`（确定性、顺序无关、多源融合、AI 原生网络拓扑自动发现引擎）的总体架构、核心算法流程、状态机、数据模型、多厂商 CLI 解析流程、REST API 安全护栏以及 AI Agent MCP 闭环时序图。所有图表与符号名称均与当前源码实现严格一致。

## 图谱目录

1. [图 1 — 系统总体分层架构与跨目标编译图](#1-系统总体分层架构)
2. [图 2 — 7 阶段确定性拓扑发现总流程图](#2-7-阶段确定性拓扑发现总流程)
3. [图 3 — 核心 L2 MAC/FDB 批波迭代消解流程图](#3-核心-l2-macfdb-批波迭代消解流程)
4. [图 4 — 端口端点与链路推导状态机图](#4-端口端点与链路推导状态机)
5. [图 5 — 端口级多源证据融合与冲突仲裁流程图](#5-端口级多源证据融合与冲突仲裁)
6. [图 6 — 核心领域数据模型类图](#6-核心领域数据模型)
7. [图 7 — 多厂商 CLI 指纹识别与安全解析流程图](#7-多厂商-cli-指纹识别与安全解析流程)
8. [图 8 — REST API 无状态同步调用与安全护栏时序图](#8-rest-api-无状态同步调用与安全护栏时序)
9. [图 9 — AI Agent 与 topoforge-mcp 主动补采自愈闭环时序图](#9-ai-agent-与-topoforge-mcp-主动补采自愈闭环时序)
10. [图 10 — 割接变更审计与故障爆炸半径分析时序图](#10-割接变更审计与故障爆炸半径分析时序)

---

## 1. 系统总体分层架构

`topoforge` 采用“纯同步零 I/O 核心层 + 多形态薄适配层”的 Workspace 分层设计。`topoforge-core` 与 `topoforge-parsers` 不依赖 `tokio`、文件系统或网络套接字，从而可零改造复用到原生二进制、HTTP 服务、MCP stdio 服务、Python 扩展及浏览器 WebAssembly。

```mermaid
flowchart LR
    subgraph Inputs["输入层"]
        RAW["厂商原始 CLI 文本 (H3C / Huawei / Cisco)"]
        SNAP["标准 NetworkSnapshot IR JSON"]
    end

    subgraph PureCore["纯同步无 I/O 核心层 (原生 / PyO3 / WASM)"]
        PARSERS["topoforge-parsers (detect_vendor / parse_bundle / 凭据脱敏)"]
        CORE["topoforge-core (7 阶段引擎 / Diff / Tarjan 体检 / BlastRadius / 导出器)"]
    end

    subgraph Adapters["多形态适配层"]
        SERVER["topoforge-server (Axum REST + OpenAPI 3.1)"]
        MCP["topoforge-mcp (stdio JSON-RPC 2.0, 6 工具)"]
        CLI["topoforge-cli (统一单二进制: discover / parse / diff / serve / mcp / bench)"]
        PY["topoforge-py (PyO3 abi3-py39 扩展模块)"]
        WASM["topoforge-wasm (wasm-bindgen 浏览器模块)"]
    end

    subgraph Consumers["下游消费方"]
        OPS["运维人员 / CI 脚本"]
        AGENT["AI Agent (Claude / Cursor / AIOps)"]
        WEB["零后端 WASM Playground / 前端可视化"]
    end

    RAW --> PARSERS
    PARSERS -->|"NetworkSnapshot + ParseReport"| CORE
    SNAP --> CORE

    CORE --> SERVER
    CORE --> MCP
    CORE --> CLI
    CORE --> PY
    CORE --> WASM
    PARSERS --> SERVER
    PARSERS --> MCP
    PARSERS --> CLI
    PARSERS --> PY
    PARSERS --> WASM

    SERVER --> OPS
    CLI --> OPS
    PY --> OPS
    MCP --> AGENT
    WASM --> WEB
```

---

## 2. 7 阶段确定性拓扑发现总流程

对应入口函数 `topoforge_core::discover`。全程仅使用 `BTreeMap` 与 `BTreeSet` 驱动推导与输出排序，不在核心结果中写入时间戳或随机 ID，确保任意打乱输入切片顺序后 JSON 输出逐字节完全一致。

```mermaid
flowchart TD
    START(["输入: NetworkSnapshot + DiscoverOptions + 可选 ScopeFilter"])
    S0["Stage 0: DeviceIndex::build (MAC/端口全名归一, 排除共享虚拟 MAC, 构建 VRF+IP 索引)"]
    S0B["Stage 0b: SemanticHintIndex::extract (从 description 提取零 AI 软证据线索)"]
    S1["Stage 1: run_neighbors (LLDP/CDP 精确设备匹配, 端口存在性校验, 双向/单向分级)"]
    S2["Stage 2: LagIndex::build (逻辑口与物理成员双向映射, 空/单成员 LAG 异常诊断)"]
    S3["Stage 3: run_layer3 (3a: VRF+VLAN+CIDR 全量分组后配对; 3b: 同 VRF 非虚拟口路由下一跳)"]
    S4["Stage 4: run_layer2_fdb (顺序无关批波消解 + ARP 回退 + 模式排斥 + ProbePlan)"]
    S5["Stage 5: fuse_evidences (CanonicalLinkKey 并行边聚合 + SemanticHint 叠加 + 冲突仲裁)"]
    S6["Stage 6: run_ap_uplinks (排除互联口与 LAG 成员, 多 VLAN 去重, 多 AP 共口标记未纳管交换机)"]
    NORM["规范化排序 nodes / ambiguities (重编号 AMB-001...) / diagnostics"]
    S7{"是否提供 ScopeFilter?"}
    SCOPE["Stage 7: apply_scope (最低置信度过滤 + CIDR 白名单 + 确定性 BFS 跳数裁剪)"]
    HEALTH["analyze_health (孤立节点 / Tarjan 割点 SPOF / 模式冲突 / LAG 异常 / 综合评分)"]
    OUT(["输出: TopologyResult (可导出 JSON / DOT / Mermaid / Cytoscape / llm-compact)"])

    START --> S0 --> S0B --> S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> NORM --> S7
    S7 -->|"是"| SCOPE --> HEALTH
    S7 -->|"否"| HEALTH
    HEALTH --> OUT
```

### 各阶段职责与隔离维度速查

| 阶段 | 核心函数 | 隔离/键维度 | 典型输出 |
|---|---|---|---|
| Stage 0 | `DeviceIndex::build` | 规范化设备 ID / 端口名 / 单播独占 MAC / `(VRF, IP)` | 索引与 `shared_mac_excluded` / `duplicate_port_conflict` |
| Stage 0b | `SemanticHintIndex::extract` | `(source_endpoint, target_device_id)` | 低权重 `SemanticHint` 软线索（永不单独建边） |
| Stage 1 | `run_neighbors` | `(local_ep, remote_ep, protocol)` | `LldpBidirectional` / `LldpUnidirectional` / `Cdp*` |
| Stage 2 | `LagIndex::build` | `Endpoint <-> BTreeSet<member>` | 聚合绑定与 `lag_no_members` / `lag_single_member` |
| Stage 3 | `run_layer3` | `(VRF, VLAN, Ipv4Net)` / `(VRF, next_hop)` | `L3SubnetP2p` / `L3SubnetSharedPair` / `L3RouteNextHop` |
| Stage 4 | `run_layer2_fdb` | `device -> port -> (MAC, VLAN)` | `L2FdbMutual` / `L2FdbSinglePort` / `L2ArpFallback` / `ProbePlan` |
| Stage 5 | `fuse_evidences` | `CanonicalLinkKey`（无向规范端口对） | 最终链路、互补置信度、`ConflictNote`、`CrossSourceConflict` |
| Stage 6 | `run_ap_uplinks` | 非互联物理口 `BTreeSet<MacAddr>` | `ApUplink` 与 `MultiApSharedPort` 歧义 |
| Stage 7 | `apply_scope` + `analyze_health` | 种子 BFS / 设备邻接 Tarjan 割点 | 裁剪子图、`HealthReport`（0..=100 分） |

---

## 3. 核心 L2 MAC/FDB 批波迭代消解流程

对应 `stages/layer2_fdb.rs::run_layer2_fdb`。通过“只读批波扫描 → 剪枝前模式排斥 → 批内竞争检测 → 双端原子锁定提交”的设计，彻底消除老算法依赖遍历顺序、漏锁对端端口以及跨 VLAN/跨端口 MAC 误判的问题。

```mermaid
flowchart TD
    IN(["清洗 WorkingFdb: 动态单播, 归属唯一受管设备, 非自身 MAC, 非 SVI/Loopback"])
    LOOP{"WorkingFdb 非空 且 iterations < max_iterations?"}
    SCAN["本轮只读扫描全部未锁定端口 (S, P): 计算 visible_devs"]
    ONE{"visible_devs.len() == 1 (唯一对端 T)?"}
    HAS_T{"T 在 WorkingFdb 中有剩余端口?"}
    ONE_P{"T 仅剩 1 个未锁定端口 Q?"}
    REV_CHK["检查 reverse_matches_source: 专属端口 MAC 不串用 且 显式 VLAN 有交集"]
    MULTI_P["在 T 中查找所有满足 reverse_matches_source 的端口集合 reverse_ports"]
    REV_ONE{"reverse_ports 数量"}
    ARP["策略 3: 仅当 T 无剩余表时, 查源端绑定 ARP (S, P, mac) -> 同 VRF 唯一归属 (T, Q)?"]
    ISS_MR["记录 WaveIssue::MultiPortReverse"]
    ISS_ARP["记录 WaveIssue::ArpUnresolved"]
    MODE{"reject_mode_mismatch 且 (Access vs Trunk)?"}
    MODE_DIAG["立即记录 Diagnostic: mode_mismatch_rejected (不剪枝)"]
    CAND["加入本轮候选 map: CanonicalLinkKey -> Evidence"]
    CONTEND["统计每个端点被不同候选边引用次数; 引用 >= 2 标记为 contested_eps"]
    COMMIT_CHK{"存在无冲突且未锁定的候选边?"}
    COMMIT["批量提交: 双端原子写入 locked_endpoints, 移除两端工作表端口; 表空则全局剥离该设备 MAC"]
    DANGLING{"存在未卷入竞争且未剥离过的单端口末端设备?"}
    PRUNE["剥离游离单端口设备及全局 MAC, 记录 Diagnostic: dangling_leaf_pruned"]
    FINAL["将最终未决 WaveIssue / PortContention / 残留连通分量转为 Ambiguity + ProbePlan"]
    DONE(["输出 Layer2Output"])

    IN --> LOOP
    LOOP -->|"否"| FINAL --> DONE
    LOOP -->|"是"| SCAN --> ONE
    ONE -->|"否"| CONTEND
    ONE -->|"是"| HAS_T
    HAS_T -->|"是"| ONE_P
    ONE_P -->|"是"| REV_CHK -->|"升级 L2FdbMutual 或保留 L2FdbSinglePort"| MODE
    ONE_P -->|"否"| MULTI_P --> REV_ONE
    REV_ONE -->|"== 1"| MODE
    REV_ONE -->|"> 1"| ISS_MR --> CONTEND
    REV_ONE -->|"== 0"| CONTEND
    HAS_T -->|"否"| ARP
    ARP -->|"唯一命中 (L2ArpFallback)"| MODE
    ARP -->|"未唯一命中"| ISS_ARP --> CONTEND
    MODE -->|"是"| MODE_DIAG --> CONTEND
    MODE -->|"否"| CAND --> CONTEND
    CONTEND --> COMMIT_CHK
    COMMIT_CHK -->|"是"| COMMIT --> LOOP
    COMMIT_CHK -->|"否"| DANGLING
    DANGLING -->|"是"| PRUNE --> LOOP
    DANGLING -->|"否"| FINAL
```

---

## 4. 端口端点与链路推导状态机

展示单个物理端口端点在 L2 批波消解与 Stage 5 跨源融合期间的完整生命周期与终态分类。

```mermaid
stateDiagram-v2
    [*] --> Unresolved: "进入 WorkingFdb (动态单播受管 MAC)"
    Unresolved --> Candidate: "单归属对端且定位到唯一端口 Q"
    Unresolved --> Ambiguous: "多端口反向命中 / ARP 回退未唯一 / 停滞残留环路"
    Unresolved --> DanglingPruned: "停滞且未卷入竞争的单端口末端设备"

    Candidate --> ModeRejected: "已知 Access vs Trunk 互斥 (剪枝前拦截)"
    Candidate --> Contested: "批内多条不同候选边竞争同一端点"
    Candidate --> Locked: "批内无冲突且双端均未锁定 (双端原子锁定)"

    ModeRejected --> Unresolved: "不删除工作表, 等待后续诊断输出"
    Contested --> Unresolved: "整批暂不提交, 下一轮重试"
    Contested --> Ambiguous: "收敛停滞仍竞争 -> PortContention + ProbePlan"

    Locked --> FusedConfirmed: "Stage 5 成为最高置信主边 (可叠加 SemanticHint)"
    Locked --> CrossSourceConflict: "Stage 5 被更高置信度的他源边抑制"

    DanglingPruned --> [*]
    Ambiguous --> [*]
    FusedConfirmed --> [*]
    CrossSourceConflict --> [*]
```

---

## 5. 端口级多源证据融合与冲突仲裁

对应 `stages/fusion.rs::fuse_evidences`。按无向规范端口对 `CanonicalLinkKey` 融合，而不是按“设备对”一刀切压制，从而完整保留设备间的并行多链路（包括逻辑 LAG 边与物理成员边）。

```mermaid
flowchart TD
    E1["Stage 1 邻居证据 (LLDP/CDP 双向/单向)"] --> MERGE
    E3["Stage 3 三层证据 (L3SubnetP2p / SharedPair / RouteNextHop)"] --> MERGE
    E4["Stage 4 二层证据 (L2FdbMutual / SinglePort / ArpFallback)"] --> MERGE

    MERGE["按无向规范主键 CanonicalLinkKey 归并全部证据 (天然保留并行链路)"]
    HARD{"至少包含 1 条硬证据?"}
    DROP(["丢弃 (SemanticHint 永不单独成立连接)"])
    HINT["若 enable_semantic_hints: 叠加匹配的端口级/设备级 SemanticHint 软证据"]
    SORT["证据确定性排序 (weight 降序 -> kind -> detail)"]
    CONF["互补概率置信度合成: min(0.99, round(1 - Π(1 - w_i)))"]
    LAYER["标注链路层级: LagLogical / L2 / L3 并挂载 LAG 物理成员列表"]
    RANK["全部候选链路按 (confidence 降序, evidences 数量降序, CanonicalLinkKey) 排序"]
    CLAIM{"两端点均未被更高置信边占用?"}
    WIN["接受为主边, 双端写入 claimed_ep_to_winner"]
    LOSE["抑制竞争边: 在胜出边写入 ConflictNote, 并生成 CrossSourceConflict + ProbePlan"]
    OUT(["输出 FusionOutput (确定性 Link 列表 + 冲突歧义)"])

    MERGE --> HARD
    HARD -->|"否"| DROP
    HARD -->|"是"| HINT --> SORT --> CONF --> LAYER --> RANK --> CLAIM
    CLAIM -->|"是"| WIN --> OUT
    CLAIM -->|"否"| LOSE --> OUT
```

### 默认证据权重基准

| 证据类型 (`EvidenceKind`) | 简写标签 | 默认权重 | 备注 |
|---|---|---:|---|
| `LldpBidirectional` | `lldp-bi` | `0.98` | 双侧 LLDP 互证 |
| `CdpBidirectional` | `cdp-bi` | `0.96` | 双侧 CDP 互证 |
| `LldpUnidirectional` | `lldp-uni` | `0.88` | 单侧 LLDP 观测 |
| `CdpUnidirectional` | `cdp-uni` | `0.86` | 单侧 CDP 观测 |
| `L2FdbMutual` | `fdb-bi` | `0.85` | VLAN 兼容且不串用专属端口 MAC 的双向 FDB |
| `L3SubnetP2p` | `l3-p2p` | `0.82` | 同 VRF+VLAN 的 `/30` 或 `/31` 唯一双端 |
| `L2FdbSinglePort` | `fdb-1p` | `0.72` | 对端仅剩单端口收敛 |
| `L2ArpFallback` | `arp-fb` | `0.72` | 对端无剩余表时的同 VRF 源端绑定 ARP 回退 |
| `L3RouteNextHop` | `l3-nh` | `0.70` | 同 VRF 唯一非虚拟远端下一跳 |
| `L3SubnetSharedPair` | `l3-pair` | `0.55` | 非 `/30`/`/31` 双端同子网（低置信度提示） |
| `SemanticHint` | `hint` | `0.25` | 软证据（设备级无端口号时取 `0.15`），永不单独建边 |

---

## 6. 核心领域数据模型

对应 `crates/topoforge-core/src/model/`。输入与输出通过纯 Serde JSON 契约解耦，方便 REST、MCP、Python 与 WASM 无缝跨语言传输。

```mermaid
classDiagram
    class NetworkSnapshot {
        +Vec~DeviceInput~ devices
        +Vec~MacEntryInput~ mac_entries
        +Vec~ArpEntryInput~ arp_entries
        +Vec~NeighborEntryInput~ neighbor_entries
        +Vec~RouteEntryInput~ route_entries
        +Vec~AccessPointInput~ access_points
    }

    class DeviceInput {
        +String id
        +Option~Ipv4Addr~ mgmt_ip
        +Option~String~ hostname
        +Option~String~ vendor
        +Vec~PortInput~ ports
        +Vec~LagGroupInput~ lag_groups
    }

    class PortInput {
        +String name
        +Option~String~ alias
        +PortKind kind
        +PortMode mode
        +Option~MacAddr~ mac
        +Option~Ipv4Addr~ ipv4
        +Option~u8~ prefix_len
        +Option~String~ vrf
        +Option~u16~ vlan
        +Option~String~ description
    }

    class TopologyResult {
        +Vec~TopologyNode~ nodes
        +Vec~Link~ links
        +Vec~ApUplink~ ap_uplinks
        +Vec~Ambiguity~ ambiguities
        +Vec~Diagnostic~ diagnostics
        +HealthReport health
        +TopologyStats stats
    }

    class Link {
        +String id
        +Endpoint endpoint_a
        +Endpoint endpoint_b
        +LinkLayer layer
        +f32 confidence
        +Vec~String~ lag_members_a
        +Vec~String~ lag_members_b
        +Vec~Evidence~ evidences
        +Vec~ConflictNote~ conflicts
    }

    class Evidence {
        +EvidenceKind kind
        +f32 weight
        +String detail
        +Option~String~ source_device
        +Option~u16~ vlan
        +Option~String~ vrf
    }

    class Ambiguity {
        +String id
        +AmbiguityKind kind
        +Vec~String~ involved_devices
        +Vec~Endpoint~ involved_endpoints
        +String summary
        +ProbePlan probe_plan
    }

    class ProbePlan {
        +String ambiguity_id
        +String priority
        +Vec~ProbeAction~ actions
        +String expected_resolution
    }

    class ProbeAction {
        +String target_device_id
        +Option~String~ vendor_hint
        +String command_type
        +Vec~String~ suggested_commands
        +String rationale
    }

    class HealthReport {
        +u8 score
        +Vec~HealthFinding~ findings
    }

    class TopologyDiff {
        +Vec~String~ added_nodes
        +Vec~String~ removed_nodes
        +Vec~Link~ added_links
        +Vec~Link~ removed_links
        +Vec~LinkChange~ changed_links
        +Vec~PortDrift~ port_drifts
        +Vec~Ambiguity~ added_ambiguities
        +Vec~Ambiguity~ resolved_ambiguities
        +i16 health_delta
    }

    NetworkSnapshot "1" *-- "*" DeviceInput
    DeviceInput "1" *-- "*" PortInput
    TopologyResult "1" *-- "*" Link
    TopologyResult "1" *-- "*" Ambiguity
    TopologyResult "1" *-- "1" HealthReport
    Link "1" *-- "*" Evidence
    Ambiguity "1" *-- "1" ProbePlan
    ProbePlan "1" *-- "*" ProbeAction
```

---

## 7. 多厂商 CLI 指纹识别与安全解析流程

对应 `crates/topoforge-parsers/src/`。所有未识别行在写入 `ParseReport.unrecognized_samples` 前均经过 `redact_sensitive_line` 脱敏，防止 `password=...`、`token:...`、`secret`、`community` 等敏感信息随解析报告外泄。

```mermaid
flowchart TD
    IN(["输入: RawDeviceInput 列表 (可选显式 vendor 或 Vendor::Auto)"])
    CHK_V{"vendor == Auto?"}
    DETECT["detect_vendor: 关键字加权打分"]
    SCORE_H3C["H3C 强特征 (+4): bridge-aggregation / comware / vlan-interface / lldp neighbor-information"]
    SCORE_HW["Huawei 强特征 (+4): eth-trunk / vlanif / huawei / vrp / xgigabitethernet"]
    SCORE_CS["Cisco 强特征 (+4): switchport / port-channel / channel-group / device id: / local intf: / cdp"]
    ROUTE{"得分最高厂商"}

    P_H3C["h3c::parse_device (支持 verbose 与 list 双分支 LLDP 解析)"]
    P_HW["huawei::parse_device (支持 eth-trunk / brief LLDP / VRP 路由)"]
    P_CS["cisco::parse_device (支持 CDP/LLDP detail / EtherChannel / IOS 路由)"]

    NORM["公共归一化: normalize_port_name / parse_prefix_len / MacAddr 解析"]
    SKIP{"行未识别且非表头噪声?"}
    REDACT["redact_sensitive_line: 命中密码/密钥/团体名/Token 关键字时遮蔽为 REDACTED 标记"]
    REP["汇总 ParseReport (解析计数, skipped_lines, 前 20 条脱敏样例)"]
    OUT(["输出: ParseBundleResult (NetworkSnapshot + ParseReport 列表)"])

    IN --> CHK_V
    CHK_V -->|"是"| DETECT
    DETECT --> SCORE_H3C --> ROUTE
    DETECT --> SCORE_HW --> ROUTE
    DETECT --> SCORE_CS --> ROUTE
    CHK_V -->|"否"| ROUTE
    ROUTE -->|"H3c"| P_H3C --> NORM
    ROUTE -->|"Huawei"| P_HW --> NORM
    ROUTE -->|"Cisco"| P_CS --> NORM
    NORM --> SKIP
    SKIP -->|"是"| REDACT --> REP --> OUT
    SKIP -->|"否"| REP --> OUT
```

---

## 8. REST API 无状态同步调用与安全护栏时序

对应 `crates/topoforge-server/src/lib.rs`。无任何数据库或内存任务状态依赖，通过多层中间件与 `spawn_blocking` + `Semaphore` 保护异步运行时不被大请求打垮。

```mermaid
sequenceDiagram
    autonumber
    actor Client as "调用方 (CLI / UI / 集成系统)"
    participant MW as "Tower 中间件 (16 MiB / 30s / CORS 白名单)"
    participant Auth as "auth_middleware (TOPOFORGE_API_TOKEN)"
    participant Handler as "Axum Handler"
    participant Pool as "Semaphore (默认 4) + spawn_blocking"
    participant Engine as "topoforge-parsers / topoforge-core"

    Client->>MW: "POST /api/v1/topology/discover?format=llm-compact"
    alt "请求体 > 16 MiB"
        MW-->>Client: "413 Payload Too Large"
    else "跨站未在 TOPOFORGE_CORS_ORIGINS 白名单"
        MW-->>Client: "拒绝附加 Access-Control-Allow-Origin"
    end
    MW->>Auth: "转发请求"
    alt "已设置 TOPOFORGE_API_TOKEN 且恒定时间比较失败"
        Auth-->>Client: "401 Unauthorized"
    else "未配置 Token 或鉴权通过"
        Auth->>Handler: "进入路由处理器"
    end
    Handler->>Handler: "parse_format + validate_snapshot_limits"
    alt "format 非法"
        Handler-->>Client: "400 Bad Request (invalid_format)"
    else "设备/端口/FDB/ARP/邻居/路由超限"
        Handler-->>Client: "413 Payload Too Large (snapshot_limit_exceeded)"
    end
    Handler->>Pool: "try_acquire_owned()"
    alt "并发计算配额已满"
        Pool-->>Client: "429 Too Many Requests (compute_quota_exceeded)"
    else "获得计算许可"
        Pool->>Engine: "阻塞线程池内执行 parse_bundle + discover"
        Engine-->>Pool: "TopologyResult (含 elapsed_micros)"
        Pool-->>Handler: "释放许可并回传结果"
        Handler->>Engine: "export_topology(result, format)"
        Engine-->>Handler: "JSON / DOT / Mermaid / Cytoscape / llm-compact"
        Handler-->>Client: "200 OK"
    end
```

---

## 9. AI Agent 与 `topoforge-mcp` 主动补采自愈闭环时序

对应 `crates/topoforge-mcp/src/lib.rs`。核心引擎保持 100% 纯净确定性，AI Agent 通过 stdio JSON-RPC 2.0 协议消费高密度 `llm-compact` 摘要与 `ProbePlan`，实现“推导 → 定位最小信息缺口 → 精准补采 → 确定性收敛”。

```mermaid
sequenceDiagram
    autonumber
    actor Agent as "AI Agent (Claude / Cursor / AIOps)"
    participant MCP as "topoforge-mcp (stdio JSON-RPC 2.0)"
    participant Core as "topoforge-parsers + topoforge-core"
    participant Collector as "只读采集器 / 运维人员"

    Agent->>MCP: "initialize (protocolVersion: 2024-11-05)"
    MCP-->>Agent: "serverInfo + capabilities.tools"
    Agent->>MCP: "tools/list"
    MCP-->>Agent: "返回 6 个工具 Schema"

    Agent->>MCP: "tools/call: discover_from_cli (devices, format: llm-compact)"
    MCP->>MCP: "16 MiB 有界读取 + 严格 jsonrpc 2.0 与 InputLimits 校验"
    MCP->>Core: "parse_bundle + discover_default"
    Core-->>MCP: "TopologyResult + ParseReport (敏感行已脱敏)"
    MCP-->>Agent: "紧凑 Markdown 摘要 (含链路置信度、健康告警与歧义概览)"

    Agent->>MCP: "tools/call: inspect_ambiguities (snapshot)"
    MCP->>Core: "discover_default"
    Core-->>MCP: "Ambiguity 列表 + 确定性 ProbePlan 命令清单"
    MCP-->>Agent: "返回待补采设备与精确厂商 CLI 命令"

    Agent->>Collector: "请求执行最小补采命令 (如 display lldp neighbor-information verbose)"
    Collector-->>Agent: "回传新增只读 CLI 输出"

    Agent->>MCP: "tools/call: discover_from_cli (合并补采数据)"
    MCP->>Core: "重新执行确定性 7 阶段推导"
    Core-->>MCP: "歧义消解后的新拓扑"
    MCP-->>Agent: "更新后的 llm-compact 拓扑"

    Agent->>MCP: "tools/call: diff_topologies (before, after)"
    MCP->>Core: "diff_topologies"
    Core-->>MCP: "新增/收敛链路与 resolved_ambiguities"
    MCP-->>Agent: "输出可审计的收敛验证报告"
```

---

## 10. 割接变更审计与故障爆炸半径分析时序

对应 `diff.rs::diff_topologies`、`blast.rs::trace_blast_radius` 与 `export.rs::export_diff`，用于变更前后风险对比与故障影响评估。

```mermaid
sequenceDiagram
    autonumber
    actor User as "运维工程师 / AI Agent"
    participant Entry as "CLI / REST / MCP / Python"
    participant Core as "topoforge-core"

    User->>Entry: "提交变更前 before 快照与变更后 after 快照"
    Entry->>Core: "discover(before) 与 discover(after)"
    Core-->>Entry: "res_before, res_after"

    Entry->>Core: "diff_topologies(res_before, res_after)"
    Core->>Core: "比对节点集, CanonicalLinkKey 链路集, 置信度差 (>=0.05)"
    Core->>Core: "检测同设备对 PortDrift (旧边消失且新边新增)"
    Core->>Core: "按稳定签名比对歧义增减与 health_delta"
    Core-->>Entry: "TopologyDiff"

    opt "评估关键节点失效风险"
        User->>Entry: "请求 trace_blast_radius(snapshot, device_id, hops)"
        Entry->>Core: "trace_blast_radius(res_after, device_id, hops)"
        Core->>Core: "N 跳 BFS 波及集合 + 移除节点后连通分量分裂/孤岛检测"
        Core->>Core: "统计受影响的 AP 上联列表与 SPOF 标记"
        Core-->>Entry: "BlastRadiusReport"
    end

    Entry->>Core: "export_diff(diff, llm-compact)"
    Core-->>Entry: "输出变更审计与风险摘要 Markdown"
    Entry-->>User: "返回零幻觉的割接审计与影响范围报告"
```

---

## 附录：关键源码索引

- 核心引擎入口：[lib.rs](../crates/topoforge-core/src/lib.rs)
- 规范化与厂商命令建议：[normalize.rs](../crates/topoforge-core/src/normalize.rs)
- 7 阶段流水线：[stages/](../crates/topoforge-core/src/stages/)
- 差异分析 / 健康体检 / 爆炸半径 / 导出器：[diff.rs](../crates/topoforge-core/src/diff.rs) · [health.rs](../crates/topoforge-core/src/health.rs) · [blast.rs](../crates/topoforge-core/src/blast.rs) · [export.rs](../crates/topoforge-core/src/export.rs)
- 三厂商 CLI 解析器：[topoforge-parsers/src/](../crates/topoforge-parsers/src/)
- REST API 与 OpenAPI 3.1：[topoforge-server/src/lib.rs](../crates/topoforge-server/src/lib.rs)
- MCP Server：[topoforge-mcp/src/lib.rs](../crates/topoforge-mcp/src/lib.rs)
- CLI / Python / WASM：[topoforge-cli](../crates/topoforge-cli/src/main.rs) · [topoforge-py](../crates/topoforge-py/src/lib.rs) · [topoforge-wasm](../crates/topoforge-wasm/src/lib.rs)
