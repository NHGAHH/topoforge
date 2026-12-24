//! Cisco IOS / IOS-XE CLI 解析器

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

/// 解析 Cisco IOS / IOS-XE 设备回显
pub fn parse_device(raw: &RawDeviceInput) -> ParsedDevice {
    let mut report = ParseReport {
        device_id: raw.device_id.clone(),
        detected_vendor: Vendor::Cisco,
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
        parse_etherchannel(lag_out, &mut lags);
    }
    if let Some(mac_out) = &raw.commands.mac_table {
        parse_mac_table(&raw.device_id, mac_out, &mut macs, &mut report);
    }
    if let Some(arp_out) = &raw.commands.arp_table {
        parse_arp_table(&raw.device_id, arp_out, &mut arps, &mut report);
    }
    if let Some(lldp_out) = &raw.commands.lldp {
        parse_neighbor_detail(
            &raw.device_id,
            lldp_out,
            NeighborProtocol::Lldp,
            &mut neighbors,
        );
    }
    if let Some(cdp_out) = &raw.commands.cdp {
        parse_neighbor_detail(
            &raw.device_id,
            cdp_out,
            NeighborProtocol::Cdp,
            &mut neighbors,
        );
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
        vendor: Some("cisco".to_string()),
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
        if line.is_empty() || line == "!" {
            if line == "!" {
                cur_port = None;
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if hostname.is_none() && lower.starts_with("hostname ") {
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
        } else if lower.starts_with("ip vrf forwarding ") {
            if let Some(vrf) = line.split_whitespace().nth(3) {
                p.vrf = Some(vrf.to_string());
            }
        } else if lower.starts_with("vrf forwarding ") {
            if let Some(vrf) = line.split_whitespace().nth(2) {
                p.vrf = Some(vrf.to_string());
            }
        } else if lower.starts_with("ip address ") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                if let (Some(ip), Some(len)) =
                    (try_parse_ipv4(fields[2]), parse_prefix_len(fields[3]))
                {
                    if lower.contains("secondary") {
                        p.virtual_ips.push(ip);
                    } else {
                        p.ipv4 = Some(ip);
                        p.prefix_len = Some(len);
                    }
                }
            }
        } else if lower.starts_with("switchport mode access") {
            p.mode = PortMode::Access;
        } else if lower.starts_with("switchport mode trunk") {
            p.mode = PortMode::Trunk;
        } else if lower.starts_with("channel-group ") {
            if let Some(grp) = line.split_whitespace().nth(1) {
                let logical = format_lag_port(Some("cisco"), grp);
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
        if !raw_line.starts_with(' ') && lower.contains(" line protocol is ") {
            if let Some(name) = line.split_whitespace().next() {
                let norm = normalize_port_name(name);
                let _ = upsert_port(ports, &norm);
                cur_port = Some(norm);
            }
            if lower.contains("administratively down") {
                if let Some(pn) = &cur_port {
                    upsert_port(ports, pn).admin_up = false;
                }
            }
            continue;
        }
        let Some(port_name) = cur_port.clone() else {
            continue;
        };
        let p = upsert_port(ports, &port_name);
        if lower.starts_with("hardware is ") && lower.contains("address is ") {
            if let Some((_, after)) = line.split_once("address is ") {
                if let Some(mac) = after.split_whitespace().next().and_then(try_parse_mac) {
                    p.mac = Some(mac);
                }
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

fn parse_etherchannel(text: &str, lags: &mut BTreeMap<String, BTreeSet<String>>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[1].starts_with("Po") {
            let agg_raw = fields[1].split('(').next().unwrap_or(fields[1]);
            for member in &fields[3..] {
                let m = member.split('(').next().unwrap_or(member);
                if m.contains('/') {
                    add_lag_member(lags, agg_raw, m);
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
        if lower.starts_with("vlan")
            || lower.starts_with("mac address")
            || lower.starts_with("total")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            // Cisco: Vlan Mac Address Type Ports
            if let Some(mac) = try_parse_mac(fields[1]) {
                let vlan = fields[0].parse::<u16>().ok();
                let is_dynamic = fields[2].eq_ignore_ascii_case("dynamic");
                out.push(MacEntryInput {
                    device_id: device_id.to_string(),
                    port: normalize_port_name(fields[3]),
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
        if lower.starts_with("protocol") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Cisco: Internet 192.0.2.1 5 0200.0000.0001 ARPA GigabitEthernet0/1
        if fields.len() >= 6 && fields[0].eq_ignore_ascii_case("internet") {
            if let (Some(ip), Some(mac)) = (try_parse_ipv4(fields[1]), try_parse_mac(fields[3])) {
                out.push(ArpEntryInput {
                    device_id: device_id.to_string(),
                    port: Some(normalize_port_name(fields[5])),
                    ip,
                    mac,
                    vrf: None,
                });
                continue;
            }
        }
        report.record_skipped(idx + 1, line);
    }
}

fn parse_neighbor_detail(
    device_id: &str,
    text: &str,
    protocol: NeighborProtocol,
    out: &mut Vec<NeighborEntryInput>,
) {
    let mut local_port: Option<String> = None;
    let mut remote_port: Option<String> = None;
    let mut remote_hostname: Option<String> = None;
    let mut remote_ip = None;

    let flush = |lp: &mut Option<String>,
                 rp: &mut Option<String>,
                 rh: &mut Option<String>,
                 rip: &mut Option<std::net::Ipv4Addr>,
                 out: &mut Vec<NeighborEntryInput>| {
        if let Some(local) = lp.take() {
            if rp.is_some() || rh.is_some() || rip.is_some() {
                out.push(NeighborEntryInput {
                    local_device_id: device_id.to_string(),
                    local_port: normalize_port_name(&local),
                    protocol,
                    remote_device_id: None,
                    remote_mgmt_ip: rip.take(),
                    remote_hostname: rh.take(),
                    remote_port: rp.take().map(|p| normalize_port_name(&p)),
                });
            }
        } else {
            rp.take();
            rh.take();
            rip.take();
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with("-----") {
            flush(
                &mut local_port,
                &mut remote_port,
                &mut remote_hostname,
                &mut remote_ip,
                out,
            );
            continue;
        }
        if let Some(val) = value_after_colon(line, "device id") {
            remote_hostname = Some(val.to_string());
        } else if let Some(val) = value_after_colon(line, "system name") {
            remote_hostname = Some(val.to_string());
        } else if let Some(val) = value_after_colon(line, "local intf") {
            local_port = Some(val.to_string());
        } else if let Some(val) = value_after_colon(line, "port id") {
            remote_port = Some(val.to_string());
        } else if let Some(val) = value_after_colon(line, "interface") {
            // CDP: `Interface: GigabitEthernet0/1, Port ID (outgoing port): GigabitEthernet0/2`
            if let Some((left, right)) = val.split_once(',') {
                local_port = Some(left.trim().to_string());
                if let Some((_, rp)) = right.split_once(':') {
                    remote_port = Some(rp.trim().to_string());
                }
            } else {
                local_port = Some(val.to_string());
            }
        } else if let Some(val) = value_after_colon(line, "ip address") {
            if let Some(ip) = try_parse_ipv4(val) {
                remote_ip = Some(ip);
            }
        } else if let Some(val) = value_after_colon(line, "ip") {
            if let Some(ip) = try_parse_ipv4(val) {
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
}

fn parse_routes(
    device_id: &str,
    text: &str,
    out: &mut Vec<RouteEntryInput>,
    report: &mut ParseReport,
) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if is_noise_line(line) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("via ") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let dest = fields
                .iter()
                .find(|f| is_cidr_token(f))
                .map(|s| (*s).to_string());
            if let Some(via_pos) = fields.iter().position(|f| f.eq_ignore_ascii_case("via")) {
                if let Some(nh_tok) = fields.get(via_pos + 1) {
                    if let Some(nh) = try_parse_ipv4(nh_tok) {
                        let out_port = fields.last().and_then(|f| {
                            if f.contains('/') {
                                Some(normalize_port_name(f))
                            } else {
                                None
                            }
                        });
                        out.push(RouteEntryInput {
                            device_id: device_id.to_string(),
                            vrf: None,
                            destination_cidr: dest,
                            next_hop: nh,
                            out_port,
                            is_direct: false,
                        });
                        continue;
                    }
                }
            }
        }
        if !lower.starts_with("codes:") && !lower.starts_with("gateway") && !lower.starts_with("c ")
        {
            report.record_skipped(idx + 1, line);
        }
    }
}
