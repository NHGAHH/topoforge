//! 标准化输入快照与发现选项模型

use super::types::{MacAddr, NeighborProtocol, PortKind, PortMode};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// 全网拓扑发现输入快照（与数据库和厂商方言解耦）
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    #[serde(default)]
    pub devices: Vec<DeviceInput>,
    #[serde(default)]
    pub mac_entries: Vec<MacEntryInput>,
    #[serde(default)]
    pub arp_entries: Vec<ArpEntryInput>,
    #[serde(default)]
    pub neighbor_entries: Vec<NeighborEntryInput>,
    #[serde(default)]
    pub route_entries: Vec<RouteEntryInput>,
    #[serde(default)]
    pub access_points: Vec<AccessPointInput>,
}

/// 受管网络设备输入
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceInput {
    pub id: String,
    #[serde(default)]
    pub mgmt_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub ports: Vec<PortInput>,
    #[serde(default)]
    pub lag_groups: Vec<LagGroupInput>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// 设备端口输入
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortInput {
    pub name: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub kind: PortKind,
    #[serde(default)]
    pub mode: PortMode,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    pub prefix_len: Option<u8>,
    #[serde(default)]
    pub virtual_ips: Vec<Ipv4Addr>,
    #[serde(default)]
    pub vrf: Option<String>,
    #[serde(default)]
    pub vlan: Option<u16>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub admin_up: bool,
}

fn default_true() -> bool {
    true
}

/// 链路聚合组输入（逻辑口 <-> 物理成员口）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LagGroupInput {
    pub logical_port: String,
    #[serde(default)]
    pub member_ports: Vec<String>,
}

/// 二层 MAC/FDB 转发表条目
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacEntryInput {
    pub device_id: String,
    pub port: String,
    pub mac: MacAddr,
    #[serde(default)]
    pub vlan: Option<u16>,
    #[serde(default = "default_true")]
    pub is_dynamic: bool,
}

/// ARP 表条目
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpEntryInput {
    pub device_id: String,
    #[serde(default)]
    pub port: Option<String>,
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    #[serde(default)]
    pub vrf: Option<String>,
}

/// LLDP / CDP 邻居表条目
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborEntryInput {
    pub local_device_id: String,
    pub local_port: String,
    #[serde(default)]
    pub protocol: NeighborProtocol,
    #[serde(default)]
    pub remote_device_id: Option<String>,
    #[serde(default)]
    pub remote_mgmt_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub remote_hostname: Option<String>,
    #[serde(default)]
    pub remote_port: Option<String>,
}

/// 三层路由表条目
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntryInput {
    pub device_id: String,
    #[serde(default)]
    pub vrf: Option<String>,
    #[serde(default)]
    pub destination_cidr: Option<String>,
    pub next_hop: Ipv4Addr,
    #[serde(default)]
    pub out_port: Option<String>,
    #[serde(default)]
    pub is_direct: bool,
}

/// 无线 AP 资产输入
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPointInput {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub mac: MacAddr,
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub controller_device_id: Option<String>,
}

/// 拓扑发现选项与证据权重配置
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverOptions {
    /// 是否启用 LLDP/CDP 邻居融合
    pub enable_neighbors: bool,
    /// 是否启用 L3 子网配对与路由下一跳推导
    pub enable_l3: bool,
    /// 是否允许非 /30、/31 的双端同子网配对（低置信度）
    pub enable_l3_non_p2p: bool,
    /// 是否启用 L2 MAC/FDB 批波迭代推导
    pub enable_l2_fdb: bool,
    /// 是否启用对端无转发表时的 ARP 回退
    pub enable_arp_fallback: bool,
    /// 是否在剪枝前拒绝已知 Access vs Trunk 模式冲突
    pub reject_mode_mismatch: bool,
    /// 是否启用基于端口 description 的零 AI 软证据提取
    pub enable_semantic_hints: bool,
    /// 是否启用 AP 上联识别
    pub enable_ap_uplinks: bool,
    /// 是否执行健康体检
    pub enable_health_check: bool,
    /// 各类证据基准权重
    pub weights: EvidenceWeights,
}

impl Default for DiscoverOptions {
    fn default() -> Self {
        Self {
            enable_neighbors: true,
            enable_l3: true,
            enable_l3_non_p2p: true,
            enable_l2_fdb: true,
            enable_arp_fallback: true,
            reject_mode_mismatch: true,
            enable_semantic_hints: true,
            enable_ap_uplinks: true,
            enable_health_check: true,
            weights: EvidenceWeights::default(),
        }
    }
}

/// 各类证据源的默认基准权重（范围 0.0..=1.0）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceWeights {
    pub lldp_bidirectional: f32,
    pub lldp_unidirectional: f32,
    pub cdp_bidirectional: f32,
    pub cdp_unidirectional: f32,
    pub l2_fdb_mutual: f32,
    pub l2_fdb_single_port: f32,
    pub l2_arp_fallback: f32,
    pub l3_subnet_p2p: f32,
    pub l3_subnet_shared_pair: f32,
    pub l3_route_next_hop: f32,
    pub semantic_hint: f32,
}

impl Default for EvidenceWeights {
    fn default() -> Self {
        Self {
            lldp_bidirectional: 0.98,
            lldp_unidirectional: 0.88,
            cdp_bidirectional: 0.96,
            cdp_unidirectional: 0.86,
            l2_fdb_mutual: 0.85,
            l2_fdb_single_port: 0.72,
            l2_arp_fallback: 0.72,
            l3_subnet_p2p: 0.82,
            l3_subnet_shared_pair: 0.55,
            l3_route_next_hop: 0.70,
            semantic_hint: 0.25,
        }
    }
}

/// 可选的子图裁剪过滤器
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeFilter {
    /// 种子设备 ID（或管理 IP）列表；为空时不做 BFS 裁剪
    pub seeds: Vec<String>,
    /// 从种子向外扩展的最大跳数
    pub max_hops: Option<usize>,
    /// 管理 IP CIDR 白名单；为空时不限制网段
    pub cidr_allowlist: Vec<Ipv4Net>,
    /// 保留链路的最低置信度阈值
    pub min_confidence: Option<f32>,
}
