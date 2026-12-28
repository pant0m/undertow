//! Schema, view types, and strict input validation for dynamic server listeners & active dials.

use std::net::SocketAddr;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use undertow_transport::endpoint::WireMode;
use undertow_transport::fill_random;
use undertow_transport::profile::{DecoyKind, WireProfile};

pub(super) const LISTENERS_STATE_VERSION: u32 = 1;
pub(super) const MAX_MANAGED_LISTENERS: usize = 32;
pub(super) const MAX_MANAGED_DIALS: usize = 32;

fn default_true() -> bool {
    true
}

fn default_raw() -> String {
    "raw".to_string()
}

pub(super) fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 6];
    let _ = fill_random(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerSpec {
    #[serde(default)]
    pub name: String,
    pub bind_addr: String,
    #[serde(default = "default_raw")]
    pub protocol: String,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub wire_profile: Option<WireProfile>,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActiveDialSpec {
    pub target_addr: String,
    #[serde(default = "default_raw")]
    pub protocol: String,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredListener {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub bind_addr: String,
    pub protocol: String,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub wire_profile: Option<WireProfile>,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

impl StoredListener {
    pub(super) fn to_view(&self, local_addr: SocketAddr, is_primary: bool) -> ServerListenerView {
        ServerListenerView {
            id: self.id.clone(),
            name: self.name.clone(),
            bind_addr: self.bind_addr.clone(),
            local_addr: local_addr.to_string(),
            protocol: self.protocol.clone(),
            tls_enable: self.tls_enable,
            ws_path: self.ws_path.clone(),
            domain: self.domain.clone(),
            wire_profile: self.wire_profile.clone(),
            is_primary,
            auto_restore: self.auto_restore,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredActiveDial {
    pub id: String,
    pub target_addr: String,
    pub protocol: String,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_true")]
    pub auto_restore: bool,
}

impl StoredActiveDial {
    pub(super) fn to_view(&self) -> ActiveDialView {
        ActiveDialView {
            id: self.id.clone(),
            target_addr: self.target_addr.clone(),
            protocol: self.protocol.clone(),
            tls_enable: self.tls_enable,
            ws_path: self.ws_path.clone(),
            domain: self.domain.clone(),
            auto_restore: self.auto_restore,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ListenersStateFile {
    pub version: u32,
    #[serde(default)]
    pub listeners: Vec<StoredListener>,
    #[serde(default)]
    pub active_dials: Vec<StoredActiveDial>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerListenerView {
    pub id: String,
    pub name: String,
    pub bind_addr: String,
    pub local_addr: String,
    pub protocol: String,
    pub tls_enable: bool,
    pub ws_path: Option<String>,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire_profile: Option<WireProfile>,
    pub is_primary: bool,
    pub auto_restore: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveDialView {
    pub id: String,
    pub target_addr: String,
    pub protocol: String,
    pub tls_enable: bool,
    pub ws_path: Option<String>,
    pub domain: String,
    pub auto_restore: bool,
}

pub(super) fn normalize_protocol(raw: &str, tls_flag: bool) -> Result<(String, WireMode, bool)> {
    let p = raw.trim().to_ascii_lowercase();
    let (norm, wm, implied_tls) = match p.as_str() {
        "" | "raw" => ("raw", WireMode::Raw, false),
        "ws" => ("ws", WireMode::Ws, false),
        "wss" => ("wss", WireMode::Ws, true),
        "grpc" => ("grpc", WireMode::Grpc, false),
        "grpcs" => ("grpcs", WireMode::Grpc, true),
        "quic" => ("quic", WireMode::Quic, true),
        "icmp" => ("icmp", WireMode::Icmp, false),
        "dns" => ("dns", WireMode::Dns, false),
        "doh" => ("doh", WireMode::Doh, true),
        other => bail!(
            "unsupported listener protocol {other:?} (use raw, ws, wss, grpc, grpcs, quic, icmp, dns, or doh)"
        ),
    };
    let tls = if matches!(wm, WireMode::Icmp | WireMode::Dns) {
        false
    } else {
        tls_flag || implied_tls
    };
    let display = if norm == "ws" && tls {
        "wss".to_string()
    } else if norm == "grpc" && tls {
        "grpcs".to_string()
    } else {
        norm.to_string()
    };
    Ok((display, wm, tls))
}

pub(super) fn validate_ws_path(ws_path: Option<&str>) -> Result<Option<String>> {
    let Some(s) = ws_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let valid = s.starts_with('/')
        && s.len() <= 256
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':')
        });
    if !valid {
        bail!(
            "invalid ws_path {s:?}: must start with '/' and contain only URL path characters (A-Z, a-z, 0-9, /, -, _, ., ~, :)"
        );
    }
    Ok(Some(s.to_string()))
}

pub(super) fn validate_dial_target_for_mode(raw: &str, wire_mode: WireMode) -> Result<String> {
    if wire_mode == WireMode::Icmp {
        let s = raw.trim();
        if s.is_empty() || s.len() > 255 || s.chars().any(char::is_whitespace) {
            bail!("invalid ICMP target_addr {raw:?}: expected IPv4, [IPv6], or host[:0]");
        }
        return Ok(s.to_string());
    }
    validate_dial_target(raw)
}

pub(super) fn validate_dial_target(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 255 || s.chars().any(char::is_whitespace) {
        bail!("invalid target_addr {raw:?}: expected host:port");
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once("]:") else {
            bail!("invalid IPv6 target_addr {raw:?}: expected [ipv6]:port");
        };
        (h, tail)
    } else {
        let Some((h, p)) = s.rsplit_once(':') else {
            bail!("invalid target_addr {raw:?}: expected host:port");
        };
        (h, p)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid target port in {raw:?}"))?;
    if host.is_empty() || port == 0 {
        bail!("invalid target_addr {raw:?}: host must be non-empty and port 1..=65535");
    }
    Ok(s.to_string())
}

pub(super) fn validate_listener_wire_profile(
    wire_mode: WireMode,
    mut p: WireProfile,
    ws_path: &mut Option<String>,
    domain: &mut String,
) -> Result<WireProfile> {
    if wire_mode != WireMode::Ws {
        bail!("隐蔽伪装（Covert WireProfile）仅支持 ws / wss 传输协议");
    }
    p.mode = "ws".to_string();
    if p.name.trim().is_empty() {
        p.name = "web-covert".to_string();
    }
    if p.host.trim().is_empty() && !domain.is_empty() {
        p.host = domain.clone();
    }
    if p.path.trim().is_empty() {
        p.path = ws_path
            .clone()
            .unwrap_or_else(|| "/api/v2/events".to_string());
    }
    p.validate()
        .map_err(|e| anyhow::anyhow!("隐蔽伪装配置无效：{e}"))?;
    match p.decoy.kind {
        DecoyKind::Static => {
            if let Some(dir) = &p.decoy.root {
                if !dir.is_dir() {
                    bail!("静态伪装目录不存在或不是目录：{}", dir.display());
                }
            }
        }
        DecoyKind::Proxy => {
            if let Some(up) = p.decoy.upstream.as_deref() {
                let trimmed = up.trim();
                if trimmed.is_empty() {
                    p.decoy.upstream = None;
                } else {
                    p.decoy.upstream = Some(validate_dial_target(trimmed)?);
                }
            }
        }
    }
    *ws_path = Some(p.path.clone());
    *domain = p.host.clone();
    Ok(p)
}
