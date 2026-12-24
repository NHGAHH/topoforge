//! 强类型基础值：MAC 地址、端口模式、端口类型、链路层级、VRF、端点与规范链路键

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

/// 强类型 IEEE 802 MAC 地址，屏蔽不同厂商的分隔符与大小写差异
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    /// 由 6 字节构造 MAC 地址
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// 返回底层 6 字节数组
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// 是否全零地址
    pub const fn is_zero(&self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }

    /// 是否广播地址
    pub const fn is_broadcast(&self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
    }

    /// 是否组播地址（首字节最低位为 1，含广播）
    pub const fn is_multicast(&self) -> bool {
        (self.0[0] & 0x01) == 1
    }

    /// 是否合法的单播 MAC（排除全零、组播与广播）
    pub const fn is_valid_unicast(&self) -> bool {
        !self.is_zero() && !self.is_multicast()
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// MAC 解析错误
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("无效的 MAC 地址格式: {0}")]
pub struct ParseMacError(pub String);

impl FromStr for MacAddr {
    type Err = ParseMacError;

    /// 支持 `aa:bb:cc:dd:ee:ff`、`aabb-ccdd-eeff`、`aabb.ccdd.eeff`、`aa-bb-cc-dd-ee-ff`、`aabbccddeeff`
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let hex: String = trimmed
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
            .collect();
        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ParseMacError(trimmed.to_string()));
        }
        let mut bytes = [0u8; 6];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let start = i * 2;
            *slot = u8::from_str_radix(&hex[start..start + 2], 16)
                .map_err(|_| ParseMacError(trimmed.to_string()))?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        MacAddr::from_str(&raw).map_err(de::Error::custom)
    }
}

/// 端口工作模式
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum PortMode {
    Access,
    Trunk,
    Hybrid,
    Routed,
    #[default]
    Unknown,
}

/// 端口类型
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum PortKind {
    Physical,
    SubInterface,
    Lag,
    Svi,
    Loopback,
    Virtual,
    #[default]
    Unknown,
}

/// 链路层级分类
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkLayer {
    L2,
    L3,
    LagLogical,
    PhysicalMember,
    AccessUplink,
}

/// 邻居发现协议类型
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum NeighborProtocol {
    #[default]
    Lldp,
    Cdp,
}

/// VRF 名称（空字符串统一归一化为 `"default"`，并转为小写避免大小写串域）
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VrfName(String);

impl VrfName {
    /// 构造并归一化 VRF 名称
    pub fn new(raw: impl AsRef<str>) -> Self {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            Self("default".to_string())
        } else {
            Self(trimmed.to_ascii_lowercase())
        }
    }

    /// 返回归一化字符串切片
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 是否默认全局路由表
    pub fn is_default(&self) -> bool {
        self.0 == "default"
    }
}

impl Default for VrfName {
    fn default() -> Self {
        Self("default".to_string())
    }
}

impl fmt::Display for VrfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 归一化后的设备端口端点
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub device_id: String,
    pub port: String,
}

impl Endpoint {
    pub fn new(device_id: impl Into<String>, port: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            port: port.into(),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.device_id, self.port)
    }
}

/// 无向规范端口对键，确保 `(A:p1, B:p2)` 与 `(B:p2, A:p1)` 映射为同一主键
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalLinkKey {
    pub a: Endpoint,
    pub b: Endpoint,
}

impl CanonicalLinkKey {
    /// 按字典序规范化两端顺序，返回主键以及是否发生过交换
    pub fn new(ep1: Endpoint, ep2: Endpoint) -> (Self, bool) {
        match ep1.cmp(&ep2) {
            Ordering::Greater => (Self { a: ep2, b: ep1 }, true),
            _ => (Self { a: ep1, b: ep2 }, false),
        }
    }

    /// 构造确定性的可读链路 ID
    pub fn link_id(&self) -> String {
        format!("{}--{}", self.a, self.b)
    }

    /// 返回规范化无向设备对
    pub fn device_pair(&self) -> (&str, &str) {
        if self.a.device_id <= self.b.device_id {
            (&self.a.device_id, &self.b.device_id)
        } else {
            (&self.b.device_id, &self.a.device_id)
        }
    }
}
