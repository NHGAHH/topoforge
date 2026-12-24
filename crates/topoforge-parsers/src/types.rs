//! 解析器输入与报告模型

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use topoforge_core::NetworkSnapshot;

/// 设备厂商枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    #[default]
    Auto,
    H3c,
    Huawei,
    Cisco,
}

/// 单台设备的原始 CLI 回显集合（所有字段均可选）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCommands {
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub interfaces: Option<String>,
    #[serde(default)]
    pub mac_table: Option<String>,
    #[serde(default)]
    pub arp_table: Option<String>,
    #[serde(default)]
    pub lldp: Option<String>,
    #[serde(default)]
    pub cdp: Option<String>,
    #[serde(default)]
    pub lag: Option<String>,
    #[serde(default)]
    pub routes: Option<String>,
}

/// 单台待解析设备输入
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDeviceInput {
    pub device_id: String,
    #[serde(default)]
    pub mgmt_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub vendor: Vendor,
    #[serde(default)]
    pub commands: RawCommands,
}

/// 单台设备解析质量与覆盖率报告
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseReport {
    pub device_id: String,
    pub detected_vendor: Vendor,
    pub parsed_ports: usize,
    pub parsed_macs: usize,
    pub parsed_arps: usize,
    pub parsed_neighbors: usize,
    pub parsed_routes: usize,
    pub parsed_lags: usize,
    pub skipped_lines: usize,
    /// 未识别的非空数据行样例 `(行号, 内容)`，上限 20 条
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unrecognized_samples: Vec<(usize, String)>,
}

impl ParseReport {
    /// 记录一条未识别行（保留前 20 条，并对疑似凭据/密钥行做脱敏处理）
    pub fn record_skipped(&mut self, line_no: usize, line: &str) {
        self.skipped_lines += 1;
        if self.unrecognized_samples.len() < 20 {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let redacted = redact_sensitive_line(trimmed);
                let sample: String = redacted.chars().take(120).collect();
                self.unrecognized_samples.push((line_no, sample));
            }
        }
    }
}

/// 对可能包含密码、密钥、SNMP 团体名、令牌的未识别行执行脱敏，防止随报告泄露秘密
fn redact_sensitive_line(line: &str) -> String {
    const SENSITIVE_KEYWORDS: &[&str] = &[
        "password",
        "cipher",
        "secret",
        "community",
        "pre-shared-key",
        "psk",
        "private-key",
        "token",
        "auth-key",
        "authentication-key",
        "encryption-key",
        "api-key",
    ];
    let lower = line.to_ascii_lowercase();
    if SENSITIVE_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        // 不保留 `=` 或 `:` 后的任何内容（防止 `password=secret`、`token:xyz` 泄露）
        let first_tok = line.split_whitespace().next().unwrap_or("");
        if first_tok.is_empty()
            || first_tok.contains('=')
            || first_tok.contains(':')
            || SENSITIVE_KEYWORDS
                .iter()
                .any(|kw| first_tok.to_ascii_lowercase().contains(kw))
        {
            "<REDACTED>".to_string()
        } else {
            format!("{first_tok} <REDACTED>")
        }
    } else {
        line.to_string()
    }
}

/// 批量解析结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseBundleResult {
    pub snapshot: NetworkSnapshot,
    pub reports: Vec<ParseReport>,
}
