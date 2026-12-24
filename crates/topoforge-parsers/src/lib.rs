//! `topoforge-parsers`：H3C Comware / Huawei VRP / Cisco IOS 多厂商 CLI 文本解析器
//!
//! 保持纯同步、零 I/O 依赖，输出标准化 `NetworkSnapshot` 以及逐设备可审计 `ParseReport`。

pub mod cisco;
pub mod common;
pub mod detect;
pub mod h3c;
pub mod huawei;
pub mod types;

pub use types::*;

/// 解析多台设备的 CLI 命令包，输出标准化快照与逐设备解析报告
pub fn parse_bundle(inputs: &[RawDeviceInput]) -> ParseBundleResult {
    let mut snapshot = topoforge_core::NetworkSnapshot::default();
    let mut reports = Vec::with_capacity(inputs.len());

    for raw in inputs {
        let detected = match raw.vendor {
            Vendor::Auto => detect::detect_vendor(&raw.commands),
            explicit => explicit,
        };
        let (dev, macs, arps, neighbors, routes, report) = match detected {
            Vendor::H3c | Vendor::Auto => h3c::parse_device(raw),
            Vendor::Huawei => huawei::parse_device(raw),
            Vendor::Cisco => cisco::parse_device(raw),
        };
        snapshot.devices.push(dev);
        snapshot.mac_entries.extend(macs);
        snapshot.arp_entries.extend(arps);
        snapshot.neighbor_entries.extend(neighbors);
        snapshot.route_entries.extend(routes);
        reports.push(report);
    }

    ParseBundleResult { snapshot, reports }
}
