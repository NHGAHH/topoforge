//! H3C Comware (V5/V7) CLI 解析器

use crate::common::{
    add_lag_member, is_cidr_token, is_noise_line, parse_prefix_len, try_parse_ipv4, try_parse_mac,
    upsert_port, value_after_colon,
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

/// 解析 H3C Comware 设备回显
pub fn parse_device(raw: &RawDeviceInput) -> ParsedDevice {
    let mut report = ParseReport {
        device_id: raw.device_id.clone(),
        detected_vendor: Vendor::H3c,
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
        parse_lag_verbose(lag_out, &mut lags);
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
        vendor: Some("h3c".to_string()),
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
        if hostname.is_none() {
            if let Some(rest) = lower.strip_prefix("sysname ") {
                let _ = rest;
                let name = line.split_whitespace().nth(1).unwrap_or("").trim();
                if !name.is_empty() {
                    *hostname = Some(name.to_string());
                }
                continue;
            }
        }
        if lower.starts_with("interface ") {
            let name = line.split_whitespace().nth(1).unwrap_or("");
            if !name.is_empty() {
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
        } else if lower.starts_with("ip address ") && !lower.contains("mad") {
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
        } else if lower.starts_with("port link-aggregation group ") {
            if let Some(grp) = line.split_whitespace().nth(3) {
                let logical = format_lag_port(Some("h3c"), grp);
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
        // 行首直接以接口名开头（非 `current state` 等缩进行）
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            if let Some(first) = line.split_whitespace().next() {
                if (first.contains('/')
                    || lower.starts_with("vlan-interface")
                    || lower.starts_with("bridge-aggregation"))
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
        } else if lower.contains("current state") && lower.contains("administratively down") {
            p.admin_up = false;
        } else if lower.starts_with("internet address is ") {
            if let Some(cidr_tok) = line.split_whitespace().find(|t| is_cidr_token(t)) {
                if let Some((ip_s, mask_s)) = cidr_tok.split_once('/') {
                    p.ipv4 = ip_s.parse().ok();
                    p.prefix_len = parse_prefix_len(mask_s);
                }
            }
        }
    }
}

fn parse_lag_verbose(text: &str, lags: &mut BTreeMap<String, BTreeSet<String>>) {
    let mut cur_agg: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("bridge-aggregation") {
            let tok = line[pos..].split_whitespace().next().unwrap_or("");
            if tok.chars().any(|c| c.is_ascii_digit()) {
                cur_agg = Some(normalize_port_name(tok.trim_end_matches(':')));
            }
        } else if let Some(pos) = lower.find("route-aggregation") {
            let tok = line[pos..].split_whitespace().next().unwrap_or("");
            if tok.chars().any(|c| c.is_ascii_digit()) {
                cur_agg = Some(normalize_port_name(tok.trim_end_matches(':')));
            }
        }
        if let Some(agg) = &cur_agg {
            if let Some(first) = line.split_whitespace().next() {
                if (first.starts_with("GE")
                    || first.starts_with("XGE")
                    || first.starts_with("GigabitEthernet")
                    || first.starts_with("Ten-GigabitEthernet")
                    || first.starts_with("FortyGigE")
                    || first.starts_with("HundredGigE"))
                    && first.contains('/')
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
            || lower.starts_with("display ")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            if let Some(mac) = try_parse_mac(fields[0]) {
                let vlan = fields[1].parse::<u16>().ok();
                let is_dynamic = fields.iter().any(|f| {
                    let fl = f.to_ascii_lowercase();
                    fl == "learned" || fl == "dynamic"
                });
                let port = fields
                    .iter()
                    .skip(2)
                    .find(|f| {
                        f.contains('/')
                            || f.to_ascii_lowercase().starts_with("bagg")
                            || f.to_ascii_lowercase().starts_with("bridge-aggregation")
                    })
                    .copied()
                    .unwrap_or(fields[3]);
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
            || lower.starts_with("type:")
            || lower.starts_with("display ")
            || lower.starts_with("total")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            if let (Some(ip), Some(mac)) = (try_parse_ipv4(fields[0]), try_parse_mac(fields[1])) {
                // H3C: IP MAC VLAN Interface Aging Type [VPN]
                let port = fields
                    .iter()
                    .skip(2)
                    .find(|f| {
                        f.contains('/')
                            || f.to_ascii_lowercase().starts_with("bagg")
                            || f.to_ascii_lowercase().starts_with("ragg")
                            || f.to_ascii_lowercase().starts_with("bridge-aggregation")
                            || f.to_ascii_lowercase().starts_with("route-aggregation")
                    })
                    .map(|p| normalize_port_name(p));
                let vrf = if fields.len() >= 7 {
                    let last = fields[fields.len() - 1];
                    if !last.eq_ignore_ascii_case("D") && !last.eq_ignore_ascii_case("S") {
                        Some(last.to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };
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
    // 仅在明确出现 verbose 段落头或带冒号的 `Port ID :`（且不是 list 表头 `Local Interface`）时按 verbose 解析
    let lower_text = text.to_ascii_lowercase();
    let is_verbose = lower_text.contains("lldp neighbor-information of port")
        || (lower_text.contains("port id")
            && lower_text.contains(':')
            && !lower_text.contains("local interface"));
    if is_verbose {
        let mut local_port: Option<String> = None;
        let mut remote_port: Option<String> = None;
        let mut remote_hostname: Option<String> = None;
        let mut remote_ip = None;
        let flush = |lp: &mut Option<String>,
                     rp: &mut Option<String>,
                     rh: &mut Option<String>,
                     rip: &mut Option<std::net::Ipv4Addr>,
                     out: &mut Vec<NeighborEntryInput>| {
            if let Some(local) = lp.clone() {
                if rp.is_some() || rh.is_some() || rip.is_some() {
                    out.push(NeighborEntryInput {
                        local_device_id: device_id.to_string(),
                        local_port: normalize_port_name(&local),
                        protocol: NeighborProtocol::Lldp,
                        remote_device_id: None,
                        remote_mgmt_ip: rip.take(),
                        remote_hostname: rh.take(),
                        remote_port: rp.take().map(|p| normalize_port_name(&p)),
                    });
                }
            }
        };

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if is_noise_line(line) {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("lldp neighbor-information of port") {
                flush(
                    &mut local_port,
                    &mut remote_port,
                    &mut remote_hostname,
                    &mut remote_ip,
                    out,
                );
                if let Some(bracket_start) = line.find('[') {
                    if let Some(bracket_end) = line[bracket_start..].find(']') {
                        local_port =
                            Some(line[bracket_start + 1..bracket_start + bracket_end].to_string());
                    }
                }
            } else if let Some(val) = value_after_colon(line, "port id") {
                remote_port = Some(val.to_string());
            } else if let Some(val) = value_after_colon(line, "system name") {
                remote_hostname = Some(val.to_string());
            } else if let Some(val) = value_after_colon(line, "management address") {
                if let Some(ip) = val.split_whitespace().find_map(try_parse_ipv4) {
                    remote_ip = Some(ip);
                }
            }
        }
        flush(
            &mut local_port,
            &mut remote_port,
            &mut remote_hostname,
            &mut remote_ip,
            out,
        );
        return;
    }

    // 表格 list 模式：Local Interface | Chassis ID | Port ID | System Name
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("local interface") || lower.starts_with("display ") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            out.push(NeighborEntryInput {
                local_device_id: device_id.to_string(),
                local_port: normalize_port_name(fields[0]),
                protocol: NeighborProtocol::Lldp,
                remote_device_id: None,
                remote_mgmt_ip: None,
                remote_hostname: Some(fields[3].to_string()),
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
        if lower.contains("routing table :") {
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
        if lower.starts_with("destination")
            || lower.starts_with("destinations")
            || lower.starts_with("routes")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && is_cidr_token(fields[0]) {
            let proto = fields[1].to_ascii_lowercase();
            let is_direct = proto == "direct";
            if let Some(nh) = try_parse_ipv4(fields[4]) {
                let out_port = Some(normalize_port_name(fields[5]));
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
