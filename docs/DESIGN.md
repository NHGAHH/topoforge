# topoforge High-Level Design & Architecture Diagrams

[English](./DESIGN.md) | [简体中文](./DESIGN_zh.md) · [Back to README](../README.md)

This document presents the architecture, core algorithmic flowcharts, state machine, domain model, multi-vendor parser pipeline, REST API security guardrails, and AI-agent MCP sequence diagrams for `topoforge`. Every diagram and symbol strictly matches the implemented Rust workspace.

## Diagram Index

1. [Figure 1 — Layered Architecture & Cross-Target Compilation](#1-layered-architecture)
2. [Figure 2 — 7-Stage Deterministic Discovery Pipeline](#2-7-stage-deterministic-discovery-pipeline)
3. [Figure 3 — L2 MAC/FDB Batch-Wave Fixed-Point Peeling](#3-l2-macfdb-batch-wave-peeling)
4. [Figure 4 — Port Endpoint & Link Inference State Machine](#4-endpoint-and-link-state-machine)
5. [Figure 5 — Port-Level Multi-Source Evidence Fusion & Arbitration](#5-multi-source-fusion-and-arbitration)
6. [Figure 6 — Core Domain Data Model](#6-core-domain-data-model)
7. [Figure 7 — Multi-Vendor CLI Fingerprinting & Redacted Parsing](#7-multi-vendor-cli-parsing)
8. [Figure 8 — Stateless REST API & Security Guardrails Sequence](#8-rest-api-sequence)
9. [Figure 9 — AI Agent & topoforge-mcp ProbePlan Self-Healing Loop](#9-ai-agent-mcp-self-healing-loop)
10. [Figure 10 — Change Audit Diff & Blast-Radius Analysis Sequence](#10-change-audit-and-blast-radius)

---

## 1. Layered Architecture

`topoforge-core` and `topoforge-parsers` are strictly synchronous and I/O-free, allowing clean reuse across native CLI, stateless Axum REST server, stdio MCP server, Python (PyO3), and WebAssembly (`wasm32-unknown-unknown`).

```mermaid
flowchart LR
    subgraph Inputs["Inputs"]
        RAW["Raw Vendor CLI Outputs (H3C / Huawei / Cisco)"]
        SNAP["Normalized NetworkSnapshot IR JSON"]
    end

    subgraph PureCore["Pure Sync Zero-I/O Core (Native / PyO3 / WASM)"]
        PARSERS["topoforge-parsers (detect_vendor / parse_bundle / redaction)"]
        CORE["topoforge-core (7-stage engine / Diff / Tarjan health / BlastRadius / exporters)"]
    end

    subgraph Adapters["Adapter Crates"]
        SERVER["topoforge-server (Axum REST + OpenAPI 3.1)"]
        MCP["topoforge-mcp (stdio JSON-RPC 2.0, 6 tools)"]
        CLI["topoforge-cli (discover / parse / diff / serve / mcp / bench)"]
        PY["topoforge-py (PyO3 abi3-py39)"]
        WASM["topoforge-wasm (wasm-bindgen)"]
    end

    subgraph Consumers["Consumers"]
        OPS["Operators / CI Pipelines"]
        AGENT["AI Agents (Claude / Cursor / AIOps)"]
        WEB["Zero-Backend WASM Playground"]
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

## 2. 7-Stage Deterministic Discovery Pipeline

Implemented in `topoforge_core::discover`. All inference loops use `BTreeMap` / `BTreeSet` with no timestamps or random IDs in the core result, guaranteeing byte-for-byte identical output regardless of input ordering.

```mermaid
flowchart TD
    START(["Input: NetworkSnapshot + DiscoverOptions + optional ScopeFilter"])
    S0["Stage 0: DeviceIndex::build (MAC/port normalization, exclude shared virtual MACs, VRF+IP index)"]
    S0B["Stage 0b: SemanticHintIndex::extract (zero-AI clues from interface descriptions)"]
    S1["Stage 1: run_neighbors (LLDP/CDP exact match, port inventory check, bi/uni grading)"]
    S2["Stage 2: LagIndex::build (logical <-> member mapping, empty/single-member anomalies)"]
    S3["Stage 3: run_layer3 (3a: full-group VRF+VLAN+CIDR pairing; 3b: VRF route next-hops)"]
    S4["Stage 4: run_layer2_fdb (order-independent batch-wave peeling + ARP fallback + ProbePlan)"]
    S5["Stage 5: fuse_evidences (CanonicalLinkKey parallel links + SemanticHint + conflict arbitration)"]
    S6["Stage 6: run_ap_uplinks (exclude interconnects & LAG members, dedup VLANs, multi-AP detection)"]
    NORM["Deterministic sort of nodes / ambiguities (AMB-001...) / diagnostics"]
    S7{"ScopeFilter provided?"}
    SCOPE["Stage 7: apply_scope (min_confidence + CIDR allowlist + BFS max_hops)"]
    HEALTH["analyze_health (isolated nodes / Tarjan SPOF / mode mismatch / LAG warnings / score)"]
    OUT(["Output: TopologyResult (JSON / DOT / Mermaid / Cytoscape / llm-compact)"])

    START --> S0 --> S0B --> S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> NORM --> S7
    S7 -->|"yes"| SCOPE --> HEALTH
    S7 -->|"no"| HEALTH
    HEALTH --> OUT
```

---

## 3. L2 MAC/FDB Batch-Wave Peeling

Implemented in `stages/layer2_fdb.rs::run_layer2_fdb`.

```mermaid
flowchart TD
    IN(["Clean WorkingFdb: dynamic unicast, unique managed owner, non-self, non-SVI/Loopback"])
    LOOP{"WorkingFdb non-empty AND iterations < max_iterations?"}
    SCAN["Read-only scan of all unlocked (S, P): compute visible_devs"]
    ONE{"visible_devs.len() == 1 (peer T)?"}
    HAS_T{"T still has ports in WorkingFdb?"}
    ONE_P{"T has exactly 1 unlocked port Q?"}
    REV_CHK["Check reverse_matches_source: exclusive port MAC check AND explicit VLAN overlap"]
    MULTI_P["Collect all ports on T satisfying reverse_matches_source"]
    REV_ONE{"reverse_ports count"}
    ARP["Strategy 3: T empty -> source-bound ARP (S, P, mac) -> unique same-VRF (T, Q)?"]
    ISS_MR["Record WaveIssue::MultiPortReverse"]
    ISS_ARP["Record WaveIssue::ArpUnresolved"]
    MODE{"reject_mode_mismatch AND (Access vs Trunk)?"}
    MODE_DIAG["Emit Diagnostic: mode_mismatch_rejected immediately (no pruning)"]
    CAND["Stage candidate: CanonicalLinkKey -> Evidence"]
    CONTEND["Count distinct candidates per endpoint; mark >= 2 as contested_eps"]
    COMMIT_CHK{"Any uncontested unlocked candidates?"}
    COMMIT["Batch commit: lock both endpoints atomically, remove ports, peel empty devices globally"]
    DANGLING{"Uncontested single-port dangling leaf not yet pruned?"}
    PRUNE["Prune leaf and its MACs globally, emit Diagnostic: dangling_leaf_pruned"]
    FINAL["Emit final WaveIssues / PortContention / residual components as Ambiguity + ProbePlan"]
    DONE(["Return Layer2Output"])

    IN --> LOOP
    LOOP -->|"no"| FINAL --> DONE
    LOOP -->|"yes"| SCAN --> ONE
    ONE -->|"no"| CONTEND
    ONE -->|"yes"| HAS_T
    HAS_T -->|"yes"| ONE_P
    ONE_P -->|"yes"| REV_CHK -->|"L2FdbMutual or L2FdbSinglePort"| MODE
    ONE_P -->|"no"| MULTI_P --> REV_ONE
    REV_ONE -->|"== 1"| MODE
    REV_ONE -->|"> 1"| ISS_MR --> CONTEND
    REV_ONE -->|"== 0"| CONTEND
    HAS_T -->|"no"| ARP
    ARP -->|"unique (L2ArpFallback)"| MODE
    ARP -->|"unresolved"| ISS_ARP --> CONTEND
    MODE -->|"yes"| MODE_DIAG --> CONTEND
    MODE -->|"no"| CAND --> CONTEND
    CONTEND --> COMMIT_CHK
    COMMIT_CHK -->|"yes"| COMMIT --> LOOP
    COMMIT_CHK -->|"no"| DANGLING
    DANGLING -->|"yes"| PRUNE --> LOOP
    DANGLING -->|"no"| FINAL
```

---

## 4. Endpoint and Link State Machine

```mermaid
stateDiagram-v2
    [*] --> Unresolved: "Enters WorkingFdb (dynamic unicast managed MAC)"
    Unresolved --> Candidate: "Unique peer device and port Q resolved"
    Unresolved --> Ambiguous: "Multi-port reverse / unresolved ARP / residual cycle"
    Unresolved --> DanglingPruned: "Stagnant uncontested single-port leaf"

    Candidate --> ModeRejected: "Known Access vs Trunk mismatch (pre-pruning)"
    Candidate --> Contested: "Multiple candidates compete for same endpoint"
    Candidate --> Locked: "Uncontested and both ends free (atomic dual lock)"

    ModeRejected --> Unresolved: "Working table preserved; diagnostic emitted"
    Contested --> Unresolved: "Deferred to next wave"
    Contested --> Ambiguous: "Still contested at stagnation -> PortContention + ProbePlan"

    Locked --> FusedConfirmed: "Wins Stage 5 arbitration (SemanticHint attached if present)"
    Locked --> CrossSourceConflict: "Suppressed by higher-confidence link in Stage 5"

    DanglingPruned --> [*]
    Ambiguous --> [*]
    FusedConfirmed --> [*]
    CrossSourceConflict --> [*]
```

---

## 5. Multi-Source Fusion and Arbitration

Implemented in `stages/fusion.rs::fuse_evidences`. Uses undirected port-pair `CanonicalLinkKey` so parallel links between the same pair of devices are preserved.

```mermaid
flowchart TD
    E1["Stage 1 Neighbors (LLDP/CDP bi/uni)"] --> MERGE
    E3["Stage 3 L3 (L3SubnetP2p / SharedPair / RouteNextHop)"] --> MERGE
    E4["Stage 4 L2 (L2FdbMutual / SinglePort / ArpFallback)"] --> MERGE

    MERGE["Group by undirected CanonicalLinkKey (preserves parallel links)"]
    HARD{"At least 1 hard evidence?"}
    DROP(["Discard (SemanticHint never stands alone)"])
    HINT["Attach matching SemanticHint soft evidence if enabled"]
    SORT["Deterministic sort (weight desc, kind, detail)"]
    CONF["Complementary probability: min(0.99, round(1 - product(1 - w_i)))"]
    LAYER["Assign LinkLayer: LagLogical / L2 / L3 with LAG members"]
    RANK["Sort candidates by (confidence desc, evidence count desc, CanonicalLinkKey)"]
    CLAIM{"Both endpoints unclaimed?"}
    WIN["Accept as primary link; claim both endpoints"]
    LOSE["Suppress loser; append ConflictNote and CrossSourceConflict + ProbePlan"]
    OUT(["Return FusionOutput"])

    MERGE --> HARD
    HARD -->|"no"| DROP
    HARD -->|"yes"| HINT --> SORT --> CONF --> LAYER --> RANK --> CLAIM
    CLAIM -->|"yes"| WIN --> OUT
    CLAIM -->|"no"| LOSE --> OUT
```

---

## 6. Core Domain Data Model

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

## 7. Multi-Vendor CLI Parsing

Implemented in `crates/topoforge-parsers/src/`. Unrecognized lines are redacted via `redact_sensitive_line` before being included in `ParseReport.unrecognized_samples`.

```mermaid
flowchart TD
    IN(["Input: RawDeviceInput list (explicit vendor or Vendor::Auto)"])
    CHK_V{"vendor == Auto?"}
    DETECT["detect_vendor: weighted keyword scoring"]
    SCORE_H3C["H3C (+4): bridge-aggregation / comware / vlan-interface / lldp neighbor-information"]
    SCORE_HW["Huawei (+4): eth-trunk / vlanif / huawei / vrp / xgigabitethernet"]
    SCORE_CS["Cisco (+4): switchport / port-channel / channel-group / device id: / local intf: / cdp"]
    ROUTE{"Highest score"}

    P_H3C["h3c::parse_device (verbose and list LLDP branches)"]
    P_HW["huawei::parse_device (eth-trunk / brief LLDP / VRP routes)"]
    P_CS["cisco::parse_device (CDP/LLDP detail / EtherChannel / IOS routes)"]

    NORM["Common normalizers: normalize_port_name / parse_prefix_len / MacAddr"]
    SKIP{"Unrecognized non-noise line?"}
    REDACT["redact_sensitive_line: mask password/secret/community/token as REDACTED marker"]
    REP["Build ParseReport (counts, skipped_lines, up to 20 redacted samples)"]
    OUT(["Output: ParseBundleResult (NetworkSnapshot + ParseReport list)"])

    IN --> CHK_V
    CHK_V -->|"yes"| DETECT
    DETECT --> SCORE_H3C --> ROUTE
    DETECT --> SCORE_HW --> ROUTE
    DETECT --> SCORE_CS --> ROUTE
    CHK_V -->|"no"| ROUTE
    ROUTE -->|"H3c"| P_H3C --> NORM
    ROUTE -->|"Huawei"| P_HW --> NORM
    ROUTE -->|"Cisco"| P_CS --> NORM
    NORM --> SKIP
    SKIP -->|"yes"| REDACT --> REP --> OUT
    SKIP -->|"no"| REP --> OUT
```

---

## 8. REST API Sequence

Implemented in `crates/topoforge-server/src/lib.rs`.

```mermaid
sequenceDiagram
    autonumber
    actor Client as "Client (CLI / UI / Service)"
    participant MW as "Tower Middleware (16 MiB / 30s / CORS allowlist)"
    participant Auth as "auth_middleware (TOPOFORGE_API_TOKEN)"
    participant Handler as "Axum Handler"
    participant Pool as "Semaphore (default 4) + spawn_blocking"
    participant Engine as "topoforge-parsers / topoforge-core"

    Client->>MW: "POST /api/v1/topology/discover?format=llm-compact"
    alt "Body > 16 MiB"
        MW-->>Client: "413 Payload Too Large"
    else "Origin not in TOPOFORGE_CORS_ORIGINS"
        MW-->>Client: "No Access-Control-Allow-Origin header"
    end
    MW->>Auth: "Forward request"
    alt "Token configured and constant-time check fails"
        Auth-->>Client: "401 Unauthorized"
    else "No token configured or check passes"
        Auth->>Handler: "Dispatch handler"
    end
    Handler->>Handler: "parse_format + validate_snapshot_limits"
    alt "Invalid format"
        Handler-->>Client: "400 Bad Request (invalid_format)"
    else "Snapshot exceeds InputLimits"
        Handler-->>Client: "413 Payload Too Large (snapshot_limit_exceeded)"
    end
    Handler->>Pool: "try_acquire_owned()"
    alt "Compute quota saturated"
        Pool-->>Client: "429 Too Many Requests (compute_quota_exceeded)"
    else "Permit acquired"
        Pool->>Engine: "Run parse_bundle + discover on blocking pool"
        Engine-->>Pool: "TopologyResult (with elapsed_micros)"
        Pool-->>Handler: "Release permit & return result"
        Handler->>Engine: "export_topology(result, format)"
        Engine-->>Handler: "JSON / DOT / Mermaid / Cytoscape / llm-compact"
        Handler-->>Client: "200 OK"
    end
```

---

## 9. AI Agent & MCP Self-Healing Loop

Implemented in `crates/topoforge-mcp/src/lib.rs`.

```mermaid
sequenceDiagram
    autonumber
    actor Agent as "AI Agent (Claude / Cursor / AIOps)"
    participant MCP as "topoforge-mcp (stdio JSON-RPC 2.0)"
    participant Core as "topoforge-parsers + topoforge-core"
    participant Collector as "Read-Only Collector / Operator"

    Agent->>MCP: "initialize (protocolVersion: 2024-11-05)"
    MCP-->>Agent: "serverInfo + capabilities.tools"
    Agent->>MCP: "tools/list"
    MCP-->>Agent: "6 deterministic tool schemas"

    Agent->>MCP: "tools/call: discover_from_cli (devices, format: llm-compact)"
    MCP->>MCP: "16 MiB bounded read + strict jsonrpc 2.0 & InputLimits check"
    MCP->>Core: "parse_bundle + discover_default"
    Core-->>MCP: "TopologyResult + redacted ParseReport"
    MCP-->>Agent: "Token-efficient Markdown summary"

    Agent->>MCP: "tools/call: inspect_ambiguities (snapshot)"
    MCP->>Core: "discover_default"
    Core-->>MCP: "Ambiguities + deterministic ProbePlan commands"
    MCP-->>Agent: "Minimal vendor CLI commands per target device"

    Agent->>Collector: "Collect only the missing read-only command(s)"
    Collector-->>Agent: "New CLI output"

    Agent->>MCP: "tools/call: discover_from_cli (merged outputs)"
    MCP->>Core: "Re-run deterministic 7-stage discovery"
    Core-->>MCP: "Converged topology"
    MCP-->>Agent: "Updated llm-compact topology"

    Agent->>MCP: "tools/call: diff_topologies (before, after)"
    MCP->>Core: "diff_topologies"
    Core-->>MCP: "Added links & resolved_ambiguities"
    MCP-->>Agent: "Auditable convergence report"
```

---

## 10. Change Audit and Blast Radius

Implemented in `diff.rs::diff_topologies`, `blast.rs::trace_blast_radius`, and `export.rs::export_diff`.

```mermaid
sequenceDiagram
    autonumber
    actor User as "Operator / AI Agent"
    participant Entry as "CLI / REST / MCP / Python"
    participant Core as "topoforge-core"

    User->>Entry: "Submit before & after snapshots"
    Entry->>Core: "discover(before) and discover(after)"
    Core-->>Entry: "res_before, res_after"

    Entry->>Core: "diff_topologies(res_before, res_after)"
    Core->>Core: "Compare nodes, CanonicalLinkKey links, confidence deltas (>= 0.05)"
    Core->>Core: "Detect PortDrift per device pair"
    Core->>Core: "Compare ambiguity signatures & health_delta"
    Core-->>Entry: "TopologyDiff"

    opt "Evaluate node failure impact"
        User->>Entry: "Request trace_blast_radius(snapshot, device_id, hops)"
        Entry->>Core: "trace_blast_radius(res_after, device_id, hops)"
        Core->>Core: "N-hop BFS + disconnected island detection after removal"
        Core->>Core: "Identify affected AP uplinks & SPOF status"
        Core-->>Entry: "BlastRadiusReport"
    end

    Entry->>Core: "export_diff(diff, llm-compact)"
    Core-->>Entry: "Markdown change & risk summary"
    Entry-->>User: "Zero-hallucination audit & blast-radius report"
```
