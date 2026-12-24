//! Stage 0：规范化索引构建（全程采用 BTreeMap/BTreeSet 保证输入顺序无关）

use crate::model::{
    DeviceInput, Endpoint, MacAddr, NetworkSnapshot, PortInput, PortKind, PortMode, VrfName,
};
use crate::normalize::{infer_port_kind, normalize_hostname, normalize_port_name, short_hostname};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// 规范化后的端口元数据记录
#[derive(Debug, Clone)]
pub struct PortRecord {
    pub norm_name: String,
    pub display_name: String,
    pub kind: PortKind,
    pub mode: PortMode,
    pub mac: Option<MacAddr>,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix_len: Option<u8>,
    pub virtual_ips: Vec<Ipv4Addr>,
    pub vrf: VrfName,
    pub vlan: Option<u16>,
    pub description: Option<String>,
    pub admin_up: bool,
}

/// 规范化后的设备元数据记录
#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: String,
    pub mgmt_ip: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub device_type: Option<String>,
    pub ports: BTreeMap<String, PortRecord>,
    /// 小写原始名/别名/规范名 -> 规范名
    pub alias_to_norm: BTreeMap<String, String>,
    pub lag_groups: BTreeMap<String, BTreeSet<String>>,
    pub metadata: BTreeMap<String, String>,
    pub unique_macs: BTreeSet<MacAddr>,
}

/// 全网确定性只读索引
#[derive(Debug, Clone)]
pub struct DeviceIndex {
    pub devices: BTreeMap<String, DeviceRecord>,
    pub ip_to_devices: BTreeMap<Ipv4Addr, BTreeSet<String>>,
    pub hostname_to_devices: BTreeMap<String, BTreeSet<String>>,
    pub short_hostname_to_devices: BTreeMap<String, BTreeSet<String>>,
    /// 单播物理 MAC -> 唯一归属设备 ID（共享虚拟 MAC 被排除）
    pub unique_mac_to_device: BTreeMap<MacAddr, String>,
    /// 单播物理 MAC -> 唯一归属端口端点（仅当该 MAC 仅绑定到单一设备的单个端口时收录）
    pub unique_mac_to_endpoint: BTreeMap<MacAddr, Endpoint>,
    /// 多设备共享的 MAC（如 VRRP/堆叠虚拟 MAC），防止误导 L2 剥离
    pub shared_macs: BTreeSet<MacAddr>,
    /// `(VRF, IPv4)` -> 受管端口端点集合（含主 IP 与 VIP）
    pub vrf_ip_to_endpoints: BTreeMap<(VrfName, Ipv4Addr), BTreeSet<Endpoint>>,
    /// 多设备共享或无效的诊断记录
    pub index_diagnostics: Vec<(Option<String>, Option<String>, String, String)>,
}

impl DeviceIndex {
    /// 从原始快照构建确定性索引
    pub fn build(snapshot: &NetworkSnapshot) -> Self {
        let mut devices: BTreeMap<String, DeviceRecord> = BTreeMap::new();
        let mut ip_to_devices: BTreeMap<Ipv4Addr, BTreeSet<String>> = BTreeMap::new();
        let mut hostname_to_devices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut short_hostname_to_devices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut mac_to_devices: BTreeMap<MacAddr, BTreeSet<String>> = BTreeMap::new();
        let mut mac_to_endpoints: BTreeMap<MacAddr, BTreeSet<Endpoint>> = BTreeMap::new();
        let mut vrf_ip_to_endpoints: BTreeMap<(VrfName, Ipv4Addr), BTreeSet<Endpoint>> =
            BTreeMap::new();
        let mut index_diagnostics = Vec::new();

        // 先按设备 ID 排序处理，消除输入列表顺序差异
        let mut sorted_devices: Vec<&DeviceInput> = snapshot.devices.iter().collect();
        sorted_devices.sort_by(|a, b| a.id.cmp(&b.id));

        for dev in sorted_devices {
            if dev.id.trim().is_empty() {
                continue;
            }
            let record = devices
                .entry(dev.id.clone())
                .or_insert_with(|| DeviceRecord {
                    id: dev.id.clone(),
                    mgmt_ip: dev.mgmt_ip,
                    hostname: dev.hostname.clone(),
                    vendor: dev.vendor.clone(),
                    device_type: dev.device_type.clone(),
                    ports: BTreeMap::new(),
                    alias_to_norm: BTreeMap::new(),
                    lag_groups: BTreeMap::new(),
                    metadata: dev.metadata.clone(),
                    unique_macs: BTreeSet::new(),
                });

            if let Some(ip) = dev.mgmt_ip {
                ip_to_devices.entry(ip).or_default().insert(dev.id.clone());
            }
            if let Some(host) = &dev.hostname {
                let norm = normalize_hostname(host);
                if !norm.is_empty() {
                    hostname_to_devices
                        .entry(norm.clone())
                        .or_default()
                        .insert(dev.id.clone());
                    if let Some(short) = short_hostname(&norm) {
                        if !short.is_empty() {
                            short_hostname_to_devices
                                .entry(short.to_string())
                                .or_default()
                                .insert(dev.id.clone());
                        }
                    }
                }
            }

            // 按端口规范名及完整字段做确定性排序，彻底消除重复规范端口输入顺序差异
            let mut sorted_ports: Vec<&PortInput> = dev.ports.iter().collect();
            sorted_ports.sort_by_key(|a| {
                (
                    normalize_port_name(&a.name),
                    a.name.trim().to_string(),
                    a.mode,
                    a.kind,
                    a.vlan,
                    a.vrf.as_deref().unwrap_or("").to_ascii_lowercase(),
                    a.ipv4,
                    a.prefix_len,
                    a.mac,
                    a.description.as_deref().unwrap_or("").to_string(),
                )
            });

            for port in sorted_ports {
                let norm = normalize_port_name(&port.name);
                if norm.is_empty() {
                    continue;
                }
                let kind = infer_port_kind(&norm, port.kind);
                let vrf = VrfName::new(port.vrf.as_deref().unwrap_or(""));

                // 选更完整名称作为展示名
                let display_name = if port.name.trim().len() >= norm.len() {
                    port.name.trim().to_string()
                } else {
                    norm.clone()
                };

                record
                    .alias_to_norm
                    .insert(port.name.trim().to_ascii_lowercase(), norm.clone());
                record
                    .alias_to_norm
                    .insert(norm.to_ascii_lowercase(), norm.clone());
                if let Some(alias) = &port.alias {
                    let alias_trimmed = alias.trim();
                    if !alias_trimmed.is_empty() {
                        record
                            .alias_to_norm
                            .insert(alias_trimmed.to_ascii_lowercase(), norm.clone());
                        record.alias_to_norm.insert(
                            normalize_port_name(alias_trimmed).to_ascii_lowercase(),
                            norm.clone(),
                        );
                    }
                }

                // 收集合法单播 MAC 用于设备及端口归属索引
                if let Some(mac) = port.mac {
                    if mac.is_valid_unicast() {
                        mac_to_devices
                            .entry(mac)
                            .or_default()
                            .insert(dev.id.clone());
                        mac_to_endpoints
                            .entry(mac)
                            .or_default()
                            .insert(Endpoint::new(dev.id.clone(), norm.clone()));
                    }
                }

                let ep = Endpoint::new(dev.id.clone(), norm.clone());
                if let Some(ip) = port.ipv4 {
                    vrf_ip_to_endpoints
                        .entry((vrf.clone(), ip))
                        .or_default()
                        .insert(ep.clone());
                }
                for vip in &port.virtual_ips {
                    vrf_ip_to_endpoints
                        .entry((vrf.clone(), *vip))
                        .or_default()
                        .insert(ep.clone());
                }

                record
                    .ports
                    .entry(norm.clone())
                    .and_modify(|existing| {
                        // 检测重复规范化端口的字段冲突并记录确定性诊断
                        if existing.mode != PortMode::Unknown
                            && port.mode != PortMode::Unknown
                            && existing.mode != port.mode
                        {
                            index_diagnostics.push((
                                Some(dev.id.clone()),
                                Some(norm.clone()),
                                "duplicate_port_conflict".to_string(),
                                format!(
                                    "重复端口 {}:{} 存在 mode 冲突 ({:?} vs {:?})，按确定性排序保留 {:?}",
                                    dev.id, norm, existing.mode, port.mode, existing.mode
                                ),
                            ));
                        }
                        if existing.vlan.is_some()
                            && port.vlan.is_some()
                            && existing.vlan != port.vlan
                        {
                            index_diagnostics.push((
                                Some(dev.id.clone()),
                                Some(norm.clone()),
                                "duplicate_port_conflict".to_string(),
                                format!(
                                    "重复端口 {}:{} 存在 vlan 冲突 ({:?} vs {:?})，按确定性排序保留 {:?}",
                                    dev.id, norm, existing.vlan, port.vlan, existing.vlan
                                ),
                            ));
                        }
                        if existing.ipv4.is_some()
                            && port.ipv4.is_some()
                            && existing.ipv4 != port.ipv4
                        {
                            index_diagnostics.push((
                                Some(dev.id.clone()),
                                Some(norm.clone()),
                                "duplicate_port_conflict".to_string(),
                                format!(
                                    "重复端口 {}:{} 存在 ipv4 冲突 ({:?} vs {:?})，按确定性排序保留 {:?}",
                                    dev.id, norm, existing.ipv4, port.ipv4, existing.ipv4
                                ),
                            ));
                        }
                        // 合并同一端口的互补字段（优先保留确定性排序后首条已知信息）
                        if existing.mac.is_none() {
                            existing.mac = port.mac;
                        }
                        if existing.ipv4.is_none() {
                            existing.ipv4 = port.ipv4;
                            existing.prefix_len = port.prefix_len;
                        }
                        if existing.mode == PortMode::Unknown && port.mode != PortMode::Unknown {
                            existing.mode = port.mode;
                        }
                        if existing.kind == PortKind::Unknown && kind != PortKind::Unknown {
                            existing.kind = kind;
                        }
                        if existing.description.is_none() {
                            existing.description = port.description.clone();
                        }
                        if existing.vlan.is_none() {
                            existing.vlan = port.vlan;
                        }
                        for vip in &port.virtual_ips {
                            if !existing.virtual_ips.contains(vip) {
                                existing.virtual_ips.push(*vip);
                            }
                        }
                        existing.virtual_ips.sort();
                    })
                    .or_insert_with(|| {
                        let mut vips = port.virtual_ips.clone();
                        vips.sort();
                        vips.dedup();
                        PortRecord {
                            norm_name: norm,
                            display_name,
                            kind,
                            mode: port.mode,
                            mac: port.mac,
                            ipv4: port.ipv4,
                            prefix_len: port.prefix_len,
                            virtual_ips: vips,
                            vrf,
                            vlan: port.vlan,
                            description: port.description.clone(),
                            admin_up: port.admin_up,
                        }
                    });
            }

            // 聚合组索引
            for lag in &dev.lag_groups {
                let logical_norm = normalize_port_name(&lag.logical_port);
                if logical_norm.is_empty() {
                    continue;
                }
                let members = record.lag_groups.entry(logical_norm.clone()).or_default();
                for member in &lag.member_ports {
                    let member_norm = normalize_port_name(member);
                    if !member_norm.is_empty() {
                        members.insert(member_norm);
                    }
                }
                record.alias_to_norm.insert(
                    lag.logical_port.trim().to_ascii_lowercase(),
                    logical_norm.clone(),
                );
                record
                    .alias_to_norm
                    .insert(logical_norm.to_ascii_lowercase(), logical_norm);
            }
        }

        // 区分独占 MAC 与多设备共享虚拟 MAC
        let mut unique_mac_to_device = BTreeMap::new();
        let mut shared_macs = BTreeSet::new();
        for (mac, dev_ids) in mac_to_devices {
            if dev_ids.len() == 1 {
                if let Some(dev_id) = dev_ids.into_iter().next() {
                    unique_mac_to_device.insert(mac, dev_id.clone());
                    if let Some(rec) = devices.get_mut(&dev_id) {
                        rec.unique_macs.insert(mac);
                    }
                }
            } else {
                shared_macs.insert(mac);
                let joined = dev_ids.into_iter().collect::<Vec<_>>().join(", ");
                index_diagnostics.push((
                    None,
                    None,
                    "shared_mac_excluded".to_string(),
                    format!("MAC {mac} 同时出现在多台受管设备 ({joined})，已排除出独占归属索引"),
                ));
            }
        }

        // 建立唯一 MAC -> 端口映射（防止跨端口 MAC 误作本端口反向互证）
        let mut unique_mac_to_endpoint = BTreeMap::new();
        for (mac, eps) in mac_to_endpoints {
            if eps.len() == 1 {
                if let Some(ep) = eps.into_iter().next() {
                    unique_mac_to_endpoint.insert(mac, ep);
                }
            }
        }

        Self {
            devices,
            ip_to_devices,
            hostname_to_devices,
            short_hostname_to_devices,
            unique_mac_to_device,
            unique_mac_to_endpoint,
            shared_macs,
            vrf_ip_to_endpoints,
            index_diagnostics,
        }
    }

    /// 归一化某设备的端口名（优先命中别名映射）
    pub fn resolve_port(&self, device_id: &str, raw_port: &str) -> String {
        let trimmed = raw_port.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Some(dev) = self.devices.get(device_id) {
            if let Some(norm) = dev.alias_to_norm.get(&trimmed.to_ascii_lowercase()) {
                return norm.clone();
            }
            let guessed = normalize_port_name(trimmed);
            if let Some(norm) = dev.alias_to_norm.get(&guessed.to_ascii_lowercase()) {
                return norm.clone();
            }
            guessed
        } else {
            normalize_port_name(trimmed)
        }
    }

    /// 获取端口的原始展示名
    pub fn display_port(&self, device_id: &str, norm_port: &str) -> String {
        self.devices
            .get(device_id)
            .and_then(|d| d.ports.get(norm_port))
            .map(|p| p.display_name.clone())
            .unwrap_or_else(|| norm_port.to_string())
    }

    /// 查询端口工作模式（未知端口返回 `PortMode::Unknown`）
    pub fn port_mode(&self, device_id: &str, norm_port: &str) -> PortMode {
        self.devices
            .get(device_id)
            .and_then(|d| d.ports.get(norm_port))
            .map(|p| p.mode)
            .unwrap_or(PortMode::Unknown)
    }

    /// 查询端口类型
    pub fn port_kind(&self, device_id: &str, norm_port: &str) -> PortKind {
        self.devices
            .get(device_id)
            .and_then(|d| d.ports.get(norm_port))
            .map(|p| p.kind)
            .unwrap_or(PortKind::Unknown)
    }

    /// 判断某设备的端口名是否在端口表或聚合组中真实存在
    pub fn has_port(&self, device_id: &str, norm_port: &str) -> bool {
        self.devices.get(device_id).is_some_and(|d| {
            d.ports.contains_key(norm_port) || d.lag_groups.contains_key(norm_port)
        })
    }

    /// 判断某设备是否声明了至少一个端口或聚合组
    pub fn device_has_port_inventory(&self, device_id: &str) -> bool {
        self.devices
            .get(device_id)
            .is_some_and(|d| !d.ports.is_empty() || !d.lag_groups.is_empty())
    }

    /// 查询设备厂商提示
    pub fn vendor_hint(&self, device_id: &str) -> Option<String> {
        self.devices.get(device_id).and_then(|d| d.vendor.clone())
    }

    /// 精确匹配邻居目标设备 ID（拒绝不安全的模糊前缀匹配）
    pub fn resolve_remote_device(
        &self,
        remote_id: Option<&str>,
        remote_ip: Option<Ipv4Addr>,
        remote_hostname: Option<&str>,
    ) -> Option<String> {
        if let Some(id) = remote_id {
            let trimmed = id.trim();
            if self.devices.contains_key(trimmed) {
                return Some(trimmed.to_string());
            }
        }
        if let Some(ip) = remote_ip {
            if let Some(devs) = self.ip_to_devices.get(&ip) {
                if devs.len() == 1 {
                    return devs.iter().next().cloned();
                }
            }
        }
        if let Some(host) = remote_hostname {
            let norm = normalize_hostname(host);
            if !norm.is_empty() {
                if let Some(devs) = self.hostname_to_devices.get(&norm) {
                    if devs.len() == 1 {
                        return devs.iter().next().cloned();
                    }
                }
                if let Some(short) = short_hostname(&norm) {
                    if let Some(devs) = self.short_hostname_to_devices.get(short) {
                        if devs.len() == 1 {
                            return devs.iter().next().cloned();
                        }
                    }
                }
            }
        }
        None
    }

    /// 根据节点 ID 或管理 IP 解析种子设备
    pub fn resolve_seed_device(&self, seed: &str) -> Option<String> {
        let trimmed = seed.trim();
        if self.devices.contains_key(trimmed) {
            return Some(trimmed.to_string());
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if let Some(devs) = self.ip_to_devices.get(&ip) {
                if devs.len() == 1 {
                    return devs.iter().next().cloned();
                }
            }
        }
        None
    }
}
