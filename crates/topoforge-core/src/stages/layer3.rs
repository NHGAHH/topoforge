//! Stage 3：VRF 隔离的 L3 同子网全量分组配对 + 路由下一跳推导

use crate::model::{
    CanonicalLinkKey, Diagnostic, DiscoverOptions, Endpoint, Evidence, EvidenceKind,
    RouteEntryInput, VrfName,
};
use crate::normalize::is_excluded_l3_port;
use crate::stages::index::DeviceIndex;
use ipnet::Ipv4Net;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// L3 阶段输出
#[derive(Debug, Default)]
pub struct Layer3Output {
    pub evidences: BTreeMap<CanonicalLinkKey, Vec<Evidence>>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct L3Endpoint {
    device_id: String,
    port: String,
    ip: Ipv4Addr,
}

/// 运行 L3 子网配对与路由下一跳推导（先全量分组再统一判定，根治边读边配对假邻接）
pub fn run_layer3(
    routes: &[RouteEntryInput],
    index: &DeviceIndex,
    options: &DiscoverOptions,
) -> Layer3Output {
    let mut output = Layer3Output::default();
    if !options.enable_l3 {
        return output;
    }

    // Stage 3a：按 `(VRF, VLAN, 网络前缀)` 全量归组，防止跨 VLAN/租户误配对
    let mut subnet_groups: BTreeMap<(VrfName, Option<u16>, Ipv4Net), BTreeSet<L3Endpoint>> =
        BTreeMap::new();
    for dev in index.devices.values() {
        for port in dev.ports.values() {
            if is_excluded_l3_port(&port.norm_name, port.kind) {
                continue;
            }
            let (Some(ip), Some(prefix_len)) = (port.ipv4, port.prefix_len) else {
                continue;
            };
            if prefix_len == 0 || prefix_len >= 32 {
                continue;
            }
            let Ok(raw_net) = Ipv4Net::new(ip, prefix_len) else {
                output.diagnostics.push(Diagnostic {
                    code: "invalid_port_cidr".to_string(),
                    message: format!(
                        "接口 {}:{} 的 IPv4/掩码非法: {ip}/{prefix_len}",
                        dev.id, port.norm_name
                    ),
                    device_id: Some(dev.id.clone()),
                    port: Some(port.norm_name.clone()),
                });
                continue;
            };
            let network = raw_net.trunc();
            subnet_groups
                .entry((port.vrf.clone(), port.vlan, network))
                .or_default()
                .insert(L3Endpoint {
                    device_id: dev.id.clone(),
                    port: port.norm_name.clone(),
                    ip,
                });
        }
    }

    // 全部收集完毕后统一判定
    for ((vrf, vlan, network), members) in subnet_groups {
        if members.len() < 2 {
            continue;
        }
        let distinct_devices: BTreeSet<&str> =
            members.iter().map(|m| m.device_id.as_str()).collect();
        if members.len() > 2 || distinct_devices.len() > 2 {
            let desc = members
                .iter()
                .map(|m| format!("{}:{}({})", m.device_id, m.port, m.ip))
                .collect::<Vec<_>>()
                .join(", ");
            output.diagnostics.push(Diagnostic {
                code: "subnet_multi_peer".to_string(),
                message: format!(
                    "VRF `{vrf}` 网段 {network} 存在 {} 个三层接口，疑似共享广播域，跳过自动配对: {desc}",
                    members.len()
                ),
                device_id: None,
                port: None,
            });
            continue;
        }
        if distinct_devices.len() != 2 {
            continue;
        }
        let mut iter = members.into_iter();
        let (Some(a), Some(b)) = (iter.next(), iter.next()) else {
            continue;
        };
        if a.ip == b.ip {
            output.diagnostics.push(Diagnostic {
                code: "duplicate_subnet_ip".to_string(),
                message: format!(
                    "VRF `{vrf}` 网段 {network} 存在相同 IP {} ({}:{} 与 {}:{})，跳过配对",
                    a.ip, a.device_id, a.port, b.device_id, b.port
                ),
                device_id: None,
                port: None,
            });
            continue;
        }
        let is_p2p = matches!(network.prefix_len(), 30 | 31);
        if !is_p2p && !options.enable_l3_non_p2p {
            continue;
        }
        let (kind, weight, detail) = if is_p2p {
            (
                EvidenceKind::L3SubnetP2p,
                options.weights.l3_subnet_p2p,
                format!("VRF `{vrf}` 点对点子网 {network} ({} <-> {})", a.ip, b.ip),
            )
        } else {
            (
                EvidenceKind::L3SubnetSharedPair,
                options.weights.l3_subnet_shared_pair,
                format!(
                    "VRF `{vrf}` 非 /30|/31 双端同子网 {network} ({} <-> {})，需警惕未纳管节点",
                    a.ip, b.ip
                ),
            )
        };
        let (key, _) = CanonicalLinkKey::new(
            Endpoint::new(a.device_id, a.port),
            Endpoint::new(b.device_id, b.port),
        );
        output.evidences.entry(key).or_default().push(Evidence {
            kind,
            weight,
            detail,
            source_device: None,
            vlan,
            vrf: Some(vrf.to_string()),
        });
    }

    // Stage 3b：同 VRF 路由下一跳推导（支持多下一跳 ECMP）
    let mut seen_route_links: BTreeSet<(CanonicalLinkKey, String, Ipv4Addr)> = BTreeSet::new();
    for route in routes {
        if route.is_direct || !index.devices.contains_key(&route.device_id) {
            continue;
        }
        let Some(raw_out_port) = route.out_port.as_deref() else {
            continue;
        };
        let out_port = index.resolve_port(&route.device_id, raw_out_port);
        if out_port.is_empty()
            || is_excluded_l3_port(&out_port, index.port_kind(&route.device_id, &out_port))
        {
            continue;
        }
        let vrf = VrfName::new(route.vrf.as_deref().unwrap_or(""));
        let Some(candidates) = index
            .vrf_ip_to_endpoints
            .get(&(vrf.clone(), route.next_hop))
        else {
            continue;
        };
        // 严格要求下一跳 IP 在该 VRF 中唯一归属于对端设备的单个非虚拟端口
        let remote_eps: Vec<&Endpoint> = candidates
            .iter()
            .filter(|ep| {
                ep.device_id != route.device_id
                    && !is_excluded_l3_port(&ep.port, index.port_kind(&ep.device_id, &ep.port))
            })
            .collect();
        if remote_eps.len() != 1 {
            if remote_eps.len() > 1 {
                output.diagnostics.push(Diagnostic {
                    code: "route_next_hop_ambiguous".to_string(),
                    message: format!(
                        "设备 {} VRF `{vrf}` 路由下一跳 {} 命中多个受管接口，跳过自动连边",
                        route.device_id, route.next_hop
                    ),
                    device_id: Some(route.device_id.clone()),
                    port: Some(out_port),
                });
            }
            continue;
        }
        let remote_ep = remote_eps[0];
        let local_ep = Endpoint::new(route.device_id.clone(), out_port);
        let (key, _) = CanonicalLinkKey::new(local_ep, remote_ep.clone());
        if !seen_route_links.insert((key.clone(), vrf.to_string(), route.next_hop)) {
            continue;
        }
        output.evidences.entry(key).or_default().push(Evidence {
            kind: EvidenceKind::L3RouteNextHop,
            weight: options.weights.l3_route_next_hop,
            detail: format!(
                "VRF `{vrf}` 路由下一跳 {} -> {}:{}",
                route.next_hop, remote_ep.device_id, remote_ep.port
            ),
            source_device: Some(route.device_id.clone()),
            vlan: None,
            vrf: Some(vrf.to_string()),
        });
    }

    output
}
