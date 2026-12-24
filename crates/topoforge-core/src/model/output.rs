//! 拓扑发现输出模型：节点、链路、证据链、歧义、ProbePlan、健康体检与 Diff

use super::types::{Endpoint, LinkLayer, MacAddr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// 证据类型枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    LldpBidirectional,
    LldpUnidirectional,
    CdpBidirectional,
    CdpUnidirectional,
    L2FdbMutual,
    L2FdbSinglePort,
    L2ArpFallback,
    L3SubnetP2p,
    L3SubnetSharedPair,
    L3RouteNextHop,
    LagMemberBinding,
    SemanticHint,
}

impl EvidenceKind {
    /// 是否属于硬证据（`SemanticHint` 为软证据，不能单独成立连接）
    pub const fn is_hard_evidence(&self) -> bool {
        !matches!(self, Self::SemanticHint | Self::LagMemberBinding)
    }

    /// 简短标签（用于 llm-compact 与 DOT/Mermaid 展示）
    pub const fn short_label(&self) -> &'static str {
        match self {
            Self::LldpBidirectional => "lldp-bi",
            Self::LldpUnidirectional => "lldp-uni",
            Self::CdpBidirectional => "cdp-bi",
            Self::CdpUnidirectional => "cdp-uni",
            Self::L2FdbMutual => "fdb-bi",
            Self::L2FdbSinglePort => "fdb-1p",
            Self::L2ArpFallback => "arp-fb",
            Self::L3SubnetP2p => "l3-p2p",
            Self::L3SubnetSharedPair => "l3-pair",
            Self::L3RouteNextHop => "l3-nh",
            Self::LagMemberBinding => "lag",
            Self::SemanticHint => "hint",
        }
    }
}

/// 单条可审计证据
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub weight: f32,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

/// 跨源冲突说明
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConflictNote {
    pub competing_endpoint: Endpoint,
    pub evidence: Evidence,
    pub reason: String,
}

/// 输出节点信息
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mgmt_ip: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub port_count: usize,
    pub lag_count: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// 输出链路（规范化无向端口对，天然支持设备间并行多链路）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
    pub display_port_a: String,
    pub display_port_b: String,
    pub layer: LinkLayer,
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lag_members_a: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lag_members_b: Vec<String>,
    pub evidences: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictNote>,
}

/// AP / 边缘终端上联识别结果
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApUplink {
    pub ap_id: String,
    pub ap_mac: MacAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ap_name: Option<String>,
    pub uplink_device_id: String,
    pub uplink_port: String,
    pub confidence: f32,
    pub suspected_unmanaged_switch: bool,
    pub evidences: Vec<Evidence>,
}

/// 歧义类别
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguityKind {
    MultiPortReverseMatch,
    PortContention,
    ArpFallbackUnresolved,
    UnresolvedCycleOrUnmanagedHub,
    CrossSourceConflict,
    UnmatchedNeighborTarget,
    MultiApSharedPort,
}

/// 最小补充采集动作（面向运维人员或 AI Agent）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeAction {
    pub target_device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_hint: Option<String>,
    pub command_type: String,
    pub suggested_commands: Vec<String>,
    pub rationale: String,
}

/// 歧义消解最小补采计划
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbePlan {
    pub ambiguity_id: String,
    /// 优先级：high / medium / low
    pub priority: String,
    pub actions: Vec<ProbeAction>,
    pub expected_resolution: String,
}

/// 未决歧义条目
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ambiguity {
    pub id: String,
    pub kind: AmbiguityKind,
    pub involved_devices: Vec<String>,
    pub involved_endpoints: Vec<Endpoint>,
    pub summary: String,
    pub probe_plan: ProbePlan,
}

/// 结构化诊断信息
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
}

/// 健康告警严重级别
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthSeverity {
    Critical,
    Warning,
    Info,
}

/// 单条健康体检发现
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthFinding {
    pub code: String,
    pub severity: HealthSeverity,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_links: Vec<String>,
}

/// 确定性架构健康报告
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// 0..=100 综合健康分
    pub score: u8,
    pub findings: Vec<HealthFinding>,
}

impl Default for HealthReport {
    fn default() -> Self {
        Self {
            score: 100,
            findings: Vec::new(),
        }
    }
}

/// 运行统计信息（不写入随机/时间戳，保证顺序无关输出完全一致）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyStats {
    pub node_count: usize,
    pub link_count: usize,
    pub ap_uplink_count: usize,
    pub ambiguity_count: usize,
    pub diagnostic_count: usize,
    pub l2_iterations: usize,
    pub evidence_counts: BTreeMap<String, usize>,
    pub elapsed_micros: u64,
}

/// 拓扑发现完整结果
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TopologyResult {
    pub nodes: Vec<TopologyNode>,
    pub links: Vec<Link>,
    pub ap_uplinks: Vec<ApUplink>,
    pub ambiguities: Vec<Ambiguity>,
    pub diagnostics: Vec<Diagnostic>,
    pub health: HealthReport,
    pub stats: TopologyStats,
}

/// 链路变更详情
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkChange {
    pub link_id: String,
    pub before_confidence: f32,
    pub after_confidence: f32,
    pub before_sources: Vec<String>,
    pub after_sources: Vec<String>,
    pub note: String,
}

/// 端口漂移详情（同一设备对间的端口发生变化）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortDrift {
    pub device_a: String,
    pub device_b: String,
    pub removed_link_ids: Vec<String>,
    pub added_link_ids: Vec<String>,
}

/// 拓扑差异结果
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TopologyDiff {
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_links: Vec<Link>,
    pub removed_links: Vec<Link>,
    pub changed_links: Vec<LinkChange>,
    pub port_drifts: Vec<PortDrift>,
    pub added_ambiguities: Vec<Ambiguity>,
    pub resolved_ambiguities: Vec<Ambiguity>,
    pub health_delta: i16,
    pub summary: String,
}

/// 导出格式枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ExportFormat {
    #[default]
    Json,
    Dot,
    Mermaid,
    Cytoscape,
    LlmCompact,
}

impl std::str::FromStr for ExportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "dot" | "graphviz" => Ok(Self::Dot),
            "mermaid" | "mmd" => Ok(Self::Mermaid),
            "cytoscape" | "cyto" => Ok(Self::Cytoscape),
            "llm-compact" | "llm" | "compact" => Ok(Self::LlmCompact),
            other => Err(format!(
                "不支持的导出格式 `{other}`，可选值: json, dot, mermaid, cytoscape, llm-compact"
            )),
        }
    }
}
