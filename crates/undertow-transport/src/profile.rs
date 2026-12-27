//! Declarative `WireProfile` for covert transport (WS over TLS through CDN/redirector)
//! with decoy-site fallback and traffic padding.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::TransportError;

pub const DEFAULT_PROFILE_TICKET_TTL_SECS: u64 = 30;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileAuthKind {
    #[default]
    Cookie,
    Bearer,
    Subprotocol,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecoyKind {
    #[default]
    Proxy,
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyConfig {
    pub kind: DecoyKind,
    pub upstream: Option<String>,
    pub root: Option<PathBuf>,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self {
            kind: DecoyKind::Proxy,
            upstream: None,
            root: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PaddingConfig {
    pub buckets: Vec<usize>,
    pub max_pad: usize,
    pub jitter_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireProfile {
    pub name: String,
    pub mode: String,
    pub host: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub auth_kind: ProfileAuthKind,
    pub auth_name: Option<String>,
    pub subprotocol_value: Option<String>,
    pub decoy: DecoyConfig,
    pub padding: PaddingConfig,
    pub tls_webpki: bool,
    pub ticket_ttl_secs: u64,
}

impl Default for WireProfile {
    fn default() -> Self {
        Self {
            name: "default-api".to_string(),
            mode: "ws".to_string(),
            host: "localhost".to_string(),
            path: "/api/v2/events".to_string(),
            query: None,
            headers: BTreeMap::new(),
            auth_kind: ProfileAuthKind::Cookie,
            auth_name: None,
            subprotocol_value: None,
            decoy: DecoyConfig::default(),
            padding: PaddingConfig::default(),
            tls_webpki: false,
            ticket_ttl_secs: DEFAULT_PROFILE_TICKET_TTL_SECS,
        }
    }
}

impl WireProfile {
    pub fn preset(name: &str) -> Option<Self> {
        match name {
            "default-api" => Some(Self::default()),
            "events-ws" => Some(Self {
                name: "events-ws".into(),
                path: "/events".into(),
                auth_kind: ProfileAuthKind::Bearer,
                ..Self::default()
            }),
            _ => None,
        }
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, TransportError> {
        let p: Self = toml::from_str(raw)
            .map_err(|e| TransportError::TlsConfig(format!("invalid profile TOML: {e}")))?;
        p.validate()?;
        Ok(p)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, TransportError> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > 128 * 1024 {
            return Err(TransportError::TlsConfig("profile file too large".into()));
        }
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Resolves `--profile <preset|path>` (preset name or TOML file path).
    pub fn resolve(spec: &str) -> Result<Self, TransportError> {
        let trimmed = spec.trim();
        let p = if let Some(preset) = Self::preset(trimmed) {
            if Path::new(trimmed).exists() && trimmed.ends_with(".toml") {
                Self::load_from_file(Path::new(trimmed))?
            } else {
                preset
            }
        } else {
            Self::load_from_file(Path::new(trimmed))?
        };
        p.validate()?;
        Ok(p)
    }

    pub fn auth_header_name(&self) -> String {
        match self.auth_kind {
            ProfileAuthKind::Cookie => "cookie".to_string(),
            ProfileAuthKind::Bearer => "authorization".to_string(),
            ProfileAuthKind::Subprotocol => "sec-websocket-protocol".to_string(),
        }
    }

    pub fn cookie_name(&self) -> String {
        self.auth_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "session".to_string())
    }

    pub fn subprotocol_first(&self) -> String {
        self.subprotocol_value
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "chat".to_string())
    }

    pub fn expected_uri(&self) -> String {
        match self
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            Some(q) => format!("{}?{}", self.path, q.trim_start_matches('?')),
            None => self.path.clone(),
        }
    }

    pub fn padding_enabled(&self) -> bool {
        !self.padding.buckets.is_empty() || self.padding.max_pad > 0
    }

    pub fn validate(&self) -> Result<(), TransportError> {
        if !self.mode.eq_ignore_ascii_case("ws") {
            return Err(TransportError::TlsConfig(
                "cover profile mode currently supports `ws` (over plain or TLS TCP)".into(),
            ));
        }
        if self.path.is_empty()
            || !self.path.starts_with('/')
            || self.path.len() > 256
            || self
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(TransportError::TlsConfig(
                "profile.path must start with '/' and contain no whitespace".into(),
            ));
        }
        if self.host.trim().is_empty()
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(TransportError::TlsConfig("invalid profile.host".into()));
        }
        if let Some(q) = &self.query {
            if q.chars()
                .any(|c| c == '\r' || c == '\n' || c == '#' || c == ' ')
            {
                return Err(TransportError::TlsConfig("invalid profile.query".into()));
            }
        }

        let reserved = [
            "host",
            "connection",
            "upgrade",
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-protocol",
            "sec-websocket-extensions",
            "content-length",
        ];
        let auth_hdr = self.auth_header_name();
        for (k, v) in &self.headers {
            let lk = k.to_ascii_lowercase();
            if !lk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || reserved.contains(&lk.as_str())
                || lk == auth_hdr
            {
                return Err(TransportError::TlsConfig(format!(
                    "profile.headers key {k:?} is reserved or managed by auth_kind"
                )));
            }
            if v.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(TransportError::TlsConfig(format!(
                    "profile.headers value for {k} contains control characters"
                )));
            }
        }

        if matches!(self.auth_kind, ProfileAuthKind::Cookie) {
            let name = self.cookie_name();
            if !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(TransportError::TlsConfig("invalid cookie auth_name".into()));
            }
        }
        if matches!(self.auth_kind, ProfileAuthKind::Subprotocol) {
            let sp = self.subprotocol_first();
            if !sp.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            }) {
                return Err(TransportError::TlsConfig(
                    "subprotocol_value must be a valid RFC 7230 token".into(),
                ));
            }
        }

        if !(5..=300).contains(&self.ticket_ttl_secs) {
            return Err(TransportError::TlsConfig(
                "profile.ticket_ttl_secs must be in 5..=300".into(),
            ));
        }
        if self.padding.buckets.len() > 16
            || self.padding.buckets.iter().any(|b| *b < 64 || *b > 65536)
        {
            return Err(TransportError::TlsConfig(
                "padding buckets must be in 64..=65536 (max 16 buckets)".into(),
            ));
        }
        if self.padding.max_pad > 16384 || self.padding.jitter_ms > 200 {
            return Err(TransportError::TlsConfig(
                "padding.max_pad <= 16384 and jitter_ms <= 200 required".into(),
            ));
        }

        match self.decoy.kind {
            DecoyKind::Proxy => {
                let Some(up) = self
                    .decoy
                    .upstream
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(TransportError::TlsConfig(
                        "decoy kind=proxy requires decoy.upstream <ip:port>".into(),
                    ));
                };
                if up.contains(char::is_whitespace) {
                    return Err(TransportError::TlsConfig("invalid decoy.upstream".into()));
                }
            }
            DecoyKind::Static => {
                if let Some(root) = &self.decoy.root {
                    if root.exists() && !root.is_dir() {
                        return Err(TransportError::TlsConfig(
                            "decoy.root must be a directory".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Host comparison ignoring trailing `:port` when profile host has no port.
    pub fn host_matches(&self, header_host: &str) -> bool {
        let hh = header_host.trim().to_ascii_lowercase();
        let want = self.host.trim().to_ascii_lowercase();
        if want.contains(':') {
            hh == want
        } else {
            hh.split(':').next().unwrap_or("").to_ascii_lowercase() == want
                || (want == "localhost" && hh == "localhost")
        }
    }
}
