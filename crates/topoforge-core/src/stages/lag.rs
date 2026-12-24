//! Stage 2：聚合口（LAG）逻辑口与物理成员双向索引及异常检测

use crate::model::{Diagnostic, Endpoint};
use crate::stages::index::DeviceIndex;
use std::collections::{BTreeMap, BTreeSet};

/// LAG 映射与诊断集合
#[derive(Debug, Default)]
pub struct LagIndex {
    /// 逻辑聚合口 -> 物理成员端口规范名集合
    pub logical_to_members: BTreeMap<Endpoint, BTreeSet<String>>,
    /// 物理成员端口 -> 所属逻辑聚合口规范名
    pub member_to_logical: BTreeMap<Endpoint, String>,
    /// LAG 配置异常（用于健康体检）
    pub anomalies: Vec<Diagnostic>,
}

impl LagIndex {
    /// 从设备索引汇总全部聚合组
    pub fn build(index: &DeviceIndex) -> Self {
        let mut out = Self::default();
        for dev in index.devices.values() {
            for (logical_port, members) in &dev.lag_groups {
                let logical_ep = Endpoint::new(dev.id.clone(), logical_port.clone());
                let entry = out.logical_to_members.entry(logical_ep).or_default();
                for member in members {
                    entry.insert(member.clone());
                    out.member_to_logical.insert(
                        Endpoint::new(dev.id.clone(), member.clone()),
                        logical_port.clone(),
                    );
                }
                if entry.is_empty() {
                    out.anomalies.push(Diagnostic {
                        code: "lag_no_members".to_string(),
                        message: format!(
                            "设备 {} 的聚合口 {} 未绑定任何物理成员端口",
                            dev.id, logical_port
                        ),
                        device_id: Some(dev.id.clone()),
                        port: Some(logical_port.clone()),
                    });
                } else if entry.len() == 1 {
                    out.anomalies.push(Diagnostic {
                        code: "lag_single_member".to_string(),
                        message: format!(
                            "设备 {} 的聚合口 {} 仅包含 1 个物理成员口，失去链路冗余",
                            dev.id, logical_port
                        ),
                        device_id: Some(dev.id.clone()),
                        port: Some(logical_port.clone()),
                    });
                }
            }
        }
        out
    }

    /// 返回某端点的聚合组成员列表（若该端口是 LAG 逻辑口）
    pub fn members_of(&self, ep: &Endpoint) -> Vec<String> {
        self.logical_to_members
            .get(ep)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }
}
