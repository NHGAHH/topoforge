# topoforge

<p align="center">
  <img src="./docs/assets/social-preview.png" alt="topoforge — Deterministic Network Topology Engine in Rust" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/NHGAHH/topoforge/actions/workflows/ci.yml"><img src="https://github.com/NHGAHH/topoforge/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/rust-stable-orange.svg" alt="Rust" />
  <img src="https://img.shields.io/badge/MCP-Ready-22d3ee.svg" alt="MCP Ready" />
  <a href="https://nhgahh.github.io/topoforge/"><img src="https://img.shields.io/badge/WASM-Live%20Playground-10b981.svg" alt="WASM Playground" /></a>
</p>

[English](./README.md) | [简体中文](./README_zh.md) · [Design Docs & Diagrams](./docs/DESIGN.md) · [Live WASM Playground](https://nhgahh.github.io/topoforge/)

**A deterministic, order-independent, multi-source, AI-native network topology discovery engine written in Rust.**

> **Try it in 1 second — zero install, zero backend:** Open the [**Live WASM Playground**](https://nhgahh.github.io/topoforge/) to parse multi-vendor CLI outputs, explore interactive confidence-colored graphs, inspect `ProbePlan`s, and run blast-radius analysis completely inside your browser.

`topoforge` reconstructs L2/L3/LAG/AP network topologies purely in memory from structured snapshots or raw multi-vendor CLI outputs (H3C Comware, Huawei VRP, Cisco IOS/IOS-XE). Unlike brittle legacy scripts or hallucination-prone LLM guessing, `topoforge` keeps graph inference 100% deterministic and exposes **evidence chains, confidence scores, minimal `ProbePlan` collection hints, `TopologyDiff`, health diagnostics, token-efficient `llm-compact` summaries, and a built-in stdio MCP Server** for AI agents.

---

## Why `topoforge`?

| Dimension | Legacy Heavy NMS | LLM-Only Guessing | `topoforge` |
|---|---|---|---|
| **Hallucination / Determinism** | Order-sensitive heuristics | Non-deterministic, prone to fake links | **100% deterministic, byte-identical output** |
| **Deployment Footprint** | DB + Redis + Mongo + Collectors | External API key & cloud upload | **Single binary / pure WASM (zero DB)** |
| **Speed (1,000 devices)** | Seconds to minutes | Slow & high token cost | **~30 ms median (pure memory)** |
| **Missing LLDP / Unmanaged Hub** | Silently guesses or drops | Invents links | **Explicit `Ambiguity` + minimal `ProbePlan`** |
| **AI Agent Integration** | Bloated JSON / UI only | Manual prompt pasting | **Built-in stdio MCP + `llm-compact` output** |
| **Cross-Platform** | Server-only | Cloud-only | **CLI · Axum REST · MCP · Python · WASM** |

---

## Key Features

- **100% Deterministic & Order-Independent**: Every core inference loop uses `BTreeMap`/`BTreeSet` with batch-wave fixed-point peeling — shuffling devices, ports, MAC, ARP, or neighbor lists yields byte-for-byte identical output.
- **Multi-Source Fusion with Auditable Confidence**: Combines LLDP/CDP neighbors (bidirectional vs. unidirectional), L2 MAC/FDB peeling with strict source-bound VRF-aware ARP fallback, L3 `/30`/`/31` and non-P2P subnet pairing (full-group-then-evaluate, zero false links on 3+ peer broadcast domains), L3 route next-hops, LAG logical/member mapping, and AP uplinks (deduplicated, interconnect-excluded, unmanaged switch detection).
- **Pre-Pruning Mode Validation & Dual-End Locking**: Rejects known `Access` vs. `Trunk` conflicts before mutating working FDB tables, locks both endpoints atomically, and surfaces `PortContention` / `MultiPortReverseMatch` / `CrossSourceConflict` / `UnresolvedCycleOrUnmanagedHub` instead of silently guessing.
- **Zero-AI Soft Evidence (`SemanticHint`)**: Deterministically extracts peer device/port clues from interface `description` fields to assist disambiguation and enrich evidence chains without ever fabricating hard links on its own.
- **AI-Native by Design**:
  - **`ProbePlan`**: Every ambiguity emits vendor-tailored minimal CLI commands to resolve the exact missing fact (`derive → pinpoint gap → agent collects → converge`).
  - **`llm-compact` format**: Token-efficient Markdown topology and diff summaries optimized for LLM context windows.
  - **`topoforge-mcp`**: Lightweight stdio MCP server exposing 6 deterministic tools (`discover_topology`, `discover_from_cli`, `explain_link`, `inspect_ambiguities`, `trace_blast_radius`, `diff_topologies`).
  - **`TopologyDiff` & Health Check**: Port drift detection, confidence deltas, and iterative Tarjan articulation-point SPOF analysis.
- **Run Anywhere**: Pure synchronous, zero-I/O `topoforge-core` & `topoforge-parsers` compile cleanly for native CLI, stateless Axum REST API (OpenAPI 3.1), Python (PyO3), and WebAssembly (`wasm32-unknown-unknown`).

---

## Architecture

For the full high-level design and 10 Mermaid diagrams (7-stage pipeline, L2 batch-wave peeling, state machine, evidence fusion, domain class diagram, multi-vendor parser flow, REST security sequence, MCP self-healing loop, and diff/blast-radius sequence), see [docs/DESIGN.md](./docs/DESIGN.md) ([中文版](./docs/DESIGN_zh.md)).

```mermaid
flowchart LR
    CLI_TXT["Raw CLI Outputs (H3C / Huawei / Cisco)"] --> PARSER["topoforge-parsers"]
    IR["Normalized Snapshot JSON"] --> CORE
    PARSER --> CORE["topoforge-core (7-stage pure Rust engine)"]
    CORE --> SERVER["topoforge-server (Axum + OpenAPI 3.1)"]
    CORE --> MCP["topoforge-mcp (stdio JSON-RPC 2.0)"]
    CORE --> CLI["topoforge-cli (single binary)"]
    CORE --> PY["topoforge-py (PyO3 / maturin)"]
    CORE --> WASM["topoforge-wasm (wasm-bindgen)"]
```

### 7-Stage Pipeline

0. **Normalize & Index**: Canonicalize MAC formats, vendor port aliases (`GE` → `GigabitEthernet`, `BAGG` → `Bridge-Aggregation`, etc.), isolate multi-device shared virtual MACs, and extract zero-AI `SemanticHint` clues.
1. **Neighbors (LLDP/CDP)**: Exact device resolution by ID → unique mgmt IP → unique hostname; detects bidirectional confirmation.
2. **LAG Index**: Bidirectional mapping between logical aggregation ports and physical members with anomaly checks (empty / single-member LAG).
3. **L3 Inference (VRF-Isolated)**: Full-group-first subnet pairing (skips SVIs, Loopbacks, Virtual ports, and 3+ peer broadcast domains) plus strict VRF-scoped route next-hop edges.
4. **L2 FDB Batch-Wave Peeling**: Order-independent fixed-point loop with pre-pruning `Access`/`Trunk` rejection, strict unique reverse matching (VLAN-isolated & exclusive port-MAC checked), VRF-bound source ARP fallback, atomic dual-end locking, dangling-leaf pruning, and explicit residual-component `Ambiguity` + `ProbePlan` reporting.
5. **Port-Level Fusion & Arbitration**: Canonical undirected port-pair keying preserves parallel links; computes complementary confidence $1 - \prod(1 - w_i)$ (capped at `0.99`) and reports cross-source conflicts.
6. **AP Uplinks**: Excludes confirmed interconnect ports (including LAG members), deduplicates multi-VLAN MACs, and flags multi-AP shared ports as suspected unmanaged switches.
7. **Optional Scope Filter & Health Check**: Deterministic BFS trimming (`seeds`, `max_hops`, `cidr_allowlist`, `min_confidence`) and iterative Tarjan SPOF health scoring.

---

## Quick Start

### 1. Prebuilt Binary or Build from Source (CLI)

Download prebuilt binaries for Linux (`x86_64`), macOS (`arm64` / `x86_64`), and Windows (`x86_64`) from [GitHub Releases](https://github.com/NHGAHH/topoforge/releases), or build from source:

```bash
# Build release binary
cargo build --release -p topoforge-cli

# Discover from normalized snapshot (outputs: json | dot | mermaid | cytoscape | llm-compact)
./target/release/topoforge discover -i examples/sample_snapshot.json -f llm-compact

# Parse raw multi-vendor CLI outputs and discover directly
./target/release/topoforge discover-raw -i examples/sample_cli_bundle.json -f mermaid

# Parse only into IR JSON + ParseReport
./target/release/topoforge parse -i examples/sample_cli_bundle.json

# Run built-in synthetic benchmark
./target/release/topoforge bench --devices 1000 --seed 42
```

### 2. Stateless REST API (OpenAPI 3.1)

```bash
./target/release/topoforge serve --bind 127.0.0.1:8080
# Docs:    http://127.0.0.1:8080/docs
# OpenAPI: http://127.0.0.1:8080/openapi.json
```

Endpoints:
- `GET /healthz`
- `POST /api/v1/topology/discover?format=json|dot|mermaid|cytoscape|llm-compact`
- `POST /api/v1/topology/discover/raw?format=...`
- `POST /api/v1/topology/diff?format=json|llm-compact`
- `POST /api/v1/parsers/parse`

Security & resource guardrails: `16 MiB` request body limit, structural `InputLimits` validation (`413`), `spawn_blocking` concurrency quota (`429`), deny-by-default CORS (set `TOPOFORGE_CORS_ORIGINS`), and optional Bearer / `X-API-Key` auth via `TOPOFORGE_API_TOKEN` (`401`).

### 3. MCP Server Integration (Claude / Cursor / AI Agents)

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

### 4. Python (PyO3)

```bash
cd crates/topoforge-py
maturin develop --release
```

```python
import json, topoforge

snap = topoforge.synthetic_snapshot(20, 42)
result_json = topoforge.discover(snap)
print(topoforge.export_graph(result_json, "llm-compact"))
```

### 5. WebAssembly

Try the hosted [Live WASM Playground](https://nhgahh.github.io/topoforge/), or build locally:

```bash
cd crates/topoforge-wasm
wasm-pack build --target web --out-dir ../../examples/wasm-playground/pkg
# Then serve examples/wasm-playground/ over HTTP
```

---

## Benchmarks

Measured with `./target/release/topoforge bench --seed 42` on Linux x86_64 (WSL2, Rust 1.100.1, synthetic 3-tier campus networks):

| Devices | MAC Entries | Neighbors | Links Recovered | AP Uplinks | Ambiguities | Min | Median | Max |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 212 | 10 | 99 | 16 | 0 | 1.50 ms | **1.55 ms** | 1.87 ms |
| 1,000 | 2,165 | 77 | 999 | 169 | 0 | 29.30 ms | **30.71 ms** | 38.93 ms |
| 5,000 | 10,845 | 377 | 4,999 | 849 | 0 | 520.54 ms | **541.88 ms** | 573.31 ms |

Release artifact sizes: CLI `7.8 MB`, PyO3 `libtopoforge.so` `2.8 MB`, WASM `topoforge_wasm.wasm` `1.5 MB` (pre-`wasm-opt`).

---

## Roadmap

- **v1.0 (Current)**: Pure Rust 7-stage deterministic core, H3C/Huawei/Cisco CLI parsers, stateless REST API + OpenAPI 3.1, stdio MCP Server, `ProbePlan`, zero-AI `SemanticHint`, `TopologyDiff`, Tarjan health check, `llm-compact`, CLI, PyO3, and interactive WASM Playground on GitHub Pages.
- **v1.5**: Declarative YAML/TextFSM-style parser templates + offline LLM-assisted template synthesis workflow for long-tail vendors (Arista EOS, Juniper Junos, Fortinet, Ruijie, MikroTik).
- **v2.0**: IPv6 ND neighbor discovery and optional pluggable AI semantic disambiguation adapter (BYOK).

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) and look for issues labeled `good first issue`. Released under the [MIT License](./LICENSE).
