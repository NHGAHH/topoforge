//! Huawei VRP CLI 解析器

use crate::common::{
    add_lag_member, is_cidr_token, is_noise_line, parse_prefix_len, try_parse_ipv4, try_parse_mac,
    upsert_port,
};
use crate::types::{ParseReport, RawDeviceInput, Vendor};
use std::collections::{BTreeMap, BTreeSet};
use topoforge_core::normalize::{format_lag_port, normalize_port_name};
use topoforge_core::{
    ArpEntryInput, DeviceInput, LagGroupInput, MacEntryInput, NeighborEntryInput, NeighborProtocol,
    PortInput, PortMode, RouteEntryInput,
};

type ParsedDevice = (
    DeviceInput,
    Vec<MacEntryInput>,
    Vec<ArpEntryInput>,
    Vec<NeighborEntryInput>,
    Vec<RouteEntryInput>,
    ParseReport,
);

/// 解析 Huawei VRP 设备回显
pub fn parse_device(raw: &RawDeviceInput) -> ParsedDevice {
    let mut report = ParseReport {
        device_id: raw.device_id.clone(),
        detected_vendor: Vendor::Huawei,
        ..Default::default()
    };
    let mut ports: Vec<PortInput> = Vec::new();
    let mut lags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut hostname = raw.hostname.clone();
    let mut macs = Vec::new();
    let mut arps = Vec::new();
    let mut neighbors = Vec::new();
    let mut routes = Vec::new();

    if let Some(cfg) = &raw.commands.config {
        parse_config(cfg, &mut hostname, &mut ports, &mut lags);
    }
    if let Some(intf_out) = &raw.commands.interfaces {
        parse_interfaces(intf_out, &mut ports);
    }
    if let Some(lag_out) = &raw.commands.lag {
        parse_eth_trunk(lag_out, &mut lags);
    }
    if let Some(mac_out) = &raw.commands.mac_table {
        parse_mac_table(&raw.device_id, mac_out, &mut macs, &mut report);
    }
    if let Some(arp_out) = &raw.commands.arp_table {
        parse_arp_table(&raw.device_id, arp_out, &mut arps, &mut report);
    }
    if let Some(lldp_out) = &raw.commands.lldp {
        parse_lldp(&raw.device_id, lldp_out, &mut neighbors, &mut report);
    }
    if let Some(route_out) = &raw.commands.routes {
        parse_routes(&raw.device_id, route_out, &mut routes, &mut report);
    }

    let lag_groups: Vec<LagGroupInput> = lags
        .into_iter()
        .map(|(logical_port, member_ports)| LagGroupInput {
            logical_port,
            member_ports: member_ports.into_iter().collect(),
        })
        .collect();

    report.parsed_ports = ports.len();
    report.parsed_lags = lag_groups.len();
    report.parsed_macs = macs.len();
    report.parsed_arps = arps.len();
    report.parsed_neighbors = neighbors.len();
    report.parsed_routes = routes.len();

    let dev = DeviceInput {
        id: raw.device_id.clone(),
        mgmt_ip: raw.mgmt_ip,
        hostname,
        vendor: Some("huawei".to_string()),
        device_type: None,
        ports,
        lag_groups,
        metadata: Default::default(),
    };
    (dev, macs, arps, neighbors, routes, report)
}

fn parse_config(
    cfg: &str,
    hostname: &mut Option<String>,
    ports: &mut Vec<PortInput>,
    lags: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut cur_port: Option<String> = None;
    for raw_line in cfg.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == "#" {
            if line == "#" {
                cur_port = None;
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if hostname.is_none() && lower.starts_with("sysname ") {
            if let Some(name) = line.split_whitespace().nth(1) {
                *hostname = Some(name.to_string());
            }
            continue;
        }
        if lower.starts_with("interface ") {
            if let Some(name) = line.split_whitespace().nth(1) {
                let norm = normalize_port_name(name);
                let _ = upsert_port(ports, &norm);
                cur_port = Some(norm);
            }
            continue;
        }
        let Some(port_name) = cur_port.clone() else {
            continue;
        };
        let p = upsert_port(ports, &port_name);
        if lower.starts_with("description ") {
            p.description = Some(line["description ".len()..].trim().to_string());
        } else if lower == "shutdown" {
            p.admin_up = false;
        } else if lower.starts_with("ip binding vpn-instance ") {
            if let Some(vrf) = line.split_whitespace().nth(3) {
                p.vrf = Some(vrf.to_string());
            }
        } else if lower.starts_with("ip address ") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                if let (Some(ip), Some(len)) =
                    (try_parse_ipv4(fields[2]), parse_prefix_len(fields[3]))
                {
                    if lower.contains(" sub") {
                        p.virtual_ips.push(ip);
                    } else {
                        p.ipv4 = Some(ip);
                        p.prefix_len = Some(len);
                    }
                }
            }
        } else if lower.starts_with("port link-type ") {
            if lower.contains("access") {
                p.mode = PortMode::Access;
            } else if lower.contains("trunk") {
                p.mode = PortMode::Trunk;
            } else if lower.contains("hybrid") {
                p.mode = PortMode::Hybrid;
            }
        } else if lower.starts_with("eth-trunk ") {
            if let Some(grp) = line.split_whitespace().nth(1) {
                let logical = format_lag_port(Some("huawei"), grp);
                add_lag_member(lags, &logical, &port_name);
            }
        }
    }
}

fn parse_interfaces(text: &str, ports: &mut Vec<PortInput>) {
    let mut cur_port: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            if let Some(first) = line.split_whitespace().next() {
                if (first.contains('/')
                    || lower.starts_with("vlanif")
                    || lower.starts_with("eth-trunk"))
                    && !first.contains(':')
                {
                    let norm = normalize_port_name(first);
                    let _ = upsert_port(ports, &norm);
                    cur_port = Some(norm);
                }
            }
        }
        let Some(port_name) = cur_port.clone() else {
            continue;
        };
        let p = upsert_port(ports, &port_name);
        if lower.contains("hardware address") {
            if let Some(mac) = line.split_whitespace().find_map(try_parse_mac) {
                p.mac = Some(mac);
            }
        } else if lower.starts_with("internet address is ") {
            if let Some(tok) = line.split_whitespace().find(|t| is_cidr_token(t)) {
                if let Some((ip_s, mask_s)) = tok.split_once('/') {
                    p.ipv4 = ip_s.parse().ok();
                    p.prefix_len = parse_prefix_len(mask_s);
                }
            }
        }
    }
}

fn parse_eth_trunk(text: &str, lags: &mut BTreeMap<String, BTreeSet<String>>) {
    let mut cur_agg: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("eth-trunk") {
            let after = line[pos..].split_whitespace().next().unwrap_or("");
            if after.chars().any(|c| c.is_ascii_digit()) {
                cur_agg = Some(normalize_port_name(
                    after.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()),
                ));
                continue;
            }
        }
        if let Some(agg) = &cur_agg {
            if let Some(first) = line.split_whitespace().next() {
                if first.contains('/')
                    && (first.starts_with("GigabitEthernet")
                        || first.starts_with("XGigabitEthernet")
                        || first.starts_with("GE")
                        || first.starts_with("XGE"))
                {
                    add_lag_member(lags, agg, first);
                }
            }
        }
    }
}

fn parse_mac_table(
    device_id: &str,
    text: &str,
    out: &mut Vec<MacEntryInput>,
    report: &mut ParseReport,
) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("mac address")
            || lower.starts_with("total")
            || lower.starts_with("vlan/vsi")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            if let Some(mac) = try_parse_mac(fields[0]) {
                let vlan = fields[1]
                    .split('/')
                    .next()
                    .and_then(|s| s.parse::<u16>().ok());
                let port = fields
                    .iter()
                    .skip(1)
                    .find(|f| f.contains('/') || f.to_ascii_lowercase().starts_with("eth-trunk"))
                    .copied()
                    .unwrap_or(fields[2]);
                let is_dynamic = fields.iter().any(|f| {
                    let fl = f.to_ascii_lowercase();
                    fl == "dynamic" || fl == "learned"
                });
                out.push(MacEntryInput {
                    device_id: device_id.to_string(),
                    port: normalize_port_name(port),
                    mac,
                    vlan,
                    is_dynamic,
                });
                continue;
            }
        }
        report.record_skipped(idx + 1, line);
    }
}

fn parse_arp_table(
    device_id: &str,
    text: &str,
    out: &mut Vec<ArpEntryInput>,
    report: &mut ParseReport,
) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("ip address")
            || lower.starts_with("total")
            || lower.starts_with("type:")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            if let (Some(ip), Some(mac)) = (try_parse_ipv4(fields[0]), try_parse_mac(fields[1])) {
                let port = fields
                    .iter()
                    .skip(2)
                    .find(|f| f.contains('/') || f.to_ascii_lowercase().starts_with("eth-trunk"))
                    .map(|p| normalize_port_name(p));
                let vrf = fields
                    .iter()
                    .skip(4)
                    .find(|f| f.starts_with("VPN") || f.to_ascii_lowercase().starts_with("vrf"))
                    .map(|v| (*v).to_string());
                out.push(ArpEntryInput {
                    device_id: device_id.to_string(),
                    port,
                    ip,
                    mac,
                    vrf,
                });
                continue;
            }
        }
        report.record_skipped(idx + 1, line);
    }
}

fn parse_lldp(
    device_id: &str,
    text: &str,
    out: &mut Vec<NeighborEntryInput>,
    report: &mut ParseReport,
) {
    // 华为 `display lldp neighbor brief` 表格：Local Intf | Neighbor Dev | Neighbor Intf | Exptime
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("local intf")
            || lower.starts_with("local interface")
            || lower.starts_with("display ")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 {
            out.push(NeighborEntryInput {
                local_device_id: device_id.to_string(),
                local_port: normalize_port_name(fields[0]),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: None,
                remote_mgmt_ip: None,
                remote_hostname: Some(fields[1].to_string()),
                remote_port: Some(normalize_port_name(fields[2])),
            });
        } else {
            report.record_skipped(idx + 1, line);
        }
    }
}

fn parse_routes(
    device_id: &str,
    text: &str,
    out: &mut Vec<RouteEntryInput>,
    report: &mut ParseReport,
) {
    let mut cur_vrf: Option<String> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("routing tables:") {
            if let Some((_, rest)) = line.split_once(':') {
                let name = rest.trim();
                cur_vrf = if name.eq_ignore_ascii_case("public") {
                    None
                } else {
                    Some(name.to_string())
                };
            }
            continue;
        }
        if lower.starts_with("destination") || lower.starts_with("destinations") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && is_cidr_token(fields[0]) {
            let is_direct = fields[1].eq_ignore_ascii_case("direct");
            if let Some(nh) = try_parse_ipv4(fields[5]).or_else(|| try_parse_ipv4(fields[4])) {
                let out_port = fields
                    .iter()
                    .skip(4)
                    .find(|f| f.contains('/') || f.to_ascii_lowercase().starts_with("eth-trunk"))
                    .map(|p| normalize_port_name(p));
                out.push(RouteEntryInput {
                    device_id: device_id.to_string(),
                    vrf: cur_vrf.clone(),
                    destination_cidr: Some(fields[0].to_string()),
                    next_hop: nh,
                    out_port,
                    is_direct,
                });
                continue;
            }
        }
        report.record_skipped(idx + 1, line);
    }
}
