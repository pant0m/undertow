use std::net::SocketAddr;

use undertow_core::MetricsSnapshot;
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerMode {
    Passive { listen: String },
    Active { connect: String },
}

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub mode: ControllerMode,
    pub secret: String,
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub proxy: UpstreamProxy,
    pub heartbeat: bool,
    /// Whether `undertow-server` re-accepts/re-dials the root node after a root link drop with
    /// `is_reconnect = 1`, reusing topology IDs. Defaults to `true`.
    pub root_reconnect: bool,
    /// Delay between active root reconnect attempts in seconds.
    pub reconnect_interval_secs: u64,
}

impl ControllerConfig {
    pub fn new(mode: ControllerMode, secret: impl Into<String>) -> Self {
        Self {
            mode,
            secret: secret.into(),
            wire_mode: WireMode::Raw,
            tls_enable: false,
            domain: "localhost".to_string(),
            proxy: UpstreamProxy::Direct,
            heartbeat: false,
            root_reconnect: true,
            reconnect_interval_secs: 2,
        }
    }

    pub fn endpoint(&self) -> EndpointConfig {
        let domain = if !self.domain.is_empty() {
            self.domain.clone()
        } else if let ControllerMode::Active { connect } = &self.mode {
            connect
                .rsplit_once(':')
                .map(|(h, _)| h.trim_start_matches('[').to_string())
                .unwrap_or_else(|| "localhost".to_string())
        } else {
            "localhost".to_string()
        };
        EndpointConfig {
            wire_mode: self.wire_mode,
            tls_enable: self.tls_enable,
            domain,
            secret: self.secret.clone(),
            proxy: self.proxy.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerEvent {
    RootOnline {
        uuid: String,
        id_num: usize,
        reconnect: bool,
    },
    RootOffline {
        uuid: Option<String>,
    },
    NodeAdded {
        id_num: usize,
        uuid: String,
        parent_uuid: String,
    },
    NodeOffline {
        id_num: usize,
        uuid: String,
    },
    NodeReonline {
        id_num: usize,
        uuid: String,
    },
    NodeDetailUpdated {
        uuid: String,
    },
    MemoUpdated {
        uuid: String,
        memo: String,
    },
    Info(String),
    Warning(String),
}

#[derive(Debug, Clone)]
pub struct SocksServiceInfo {
    pub node_uuid: String,
    pub listen_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub active_conns: usize,
    pub metrics: MetricsSnapshot,
}

#[derive(Debug, Clone)]
pub struct ForwardServiceInfo {
    pub choice: usize,
    pub node_uuid: String,
    pub local_addr: SocketAddr,
    pub remote_addr: String,
    pub active_conns: usize,
    pub metrics: MetricsSnapshot,
}

#[derive(Debug, Clone)]
pub struct BackwardServiceInfo {
    pub choice: usize,
    pub node_uuid: String,
    pub rport: String,
    pub lport: String,
    pub active_conns: usize,
}

#[derive(Debug, Clone)]
pub struct NodeStatusReport {
    pub socks: Option<SocksServiceInfo>,
    pub forwards: Vec<ForwardServiceInfo>,
    pub backwards: Vec<BackwardServiceInfo>,
}
