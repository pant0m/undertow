use std::net::SocketAddr;
use std::path::PathBuf;

use undertow_core::{resolve_tls_domain, MetricsSnapshot};
use undertow_protocol::E2eKeyring;
use undertow_transport::channel::FrameObserver;
use undertow_transport::endpoint::{EndpointConfig, UpstreamProxy, WireMode};
use undertow_transport::preauth::HandshakeAuth;
use undertow_transport::IdentityKeyPair;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerMode {
    Passive { listen: String },
    Active { connect: String },
    ActiveList { connects: Vec<String> },
}

#[derive(Clone)]
pub struct ControllerConfig {
    pub mode: ControllerMode,
    pub secret: String,
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub ws_path: Option<String>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub tls_pin_sha256: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub revocation_file: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub proxy: UpstreamProxy,
    pub heartbeat: bool,
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub root_reconnect: bool,
    pub reconnect_interval_secs: u64,
    pub frame_observer: Option<FrameObserver>,
}

impl std::fmt::Debug for ControllerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerConfig")
            .field("mode", &self.mode)
            .field("wire_mode", &self.wire_mode)
            .field("tls_enable", &self.tls_enable)
            .field("domain", &self.domain)
            .field("heartbeat", &self.heartbeat)
            .finish_non_exhaustive()
    }
}

impl ControllerConfig {
    pub fn new(mode: ControllerMode, secret: impl Into<String>) -> Self {
        Self {
            mode,
            secret: secret.into(),
            wire_mode: WireMode::Raw,
            tls_enable: false,
            domain: "localhost".to_string(),
            ws_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_pin_sha256: None,
            identity_file: None,
            revocation_file: None,
            audit_log: None,
            proxy: UpstreamProxy::Direct,
            heartbeat: false,
            heartbeat_interval_secs: 10,
            heartbeat_timeout_secs: 0,
            root_reconnect: true,
            reconnect_interval_secs: 2,
            frame_observer: None,
        }
    }

    pub fn endpoint_with_security(
        &self,
        connect_addr: Option<&str>,
        server_identity: &IdentityKeyPair,
        keyring: &E2eKeyring,
    ) -> EndpointConfig {
        let domain = resolve_tls_domain(&self.domain, connect_addr);
        EndpointConfig {
            wire_mode: self.wire_mode,
            tls_enable: self.tls_enable,
            domain,
            secret: self.secret.clone(),
            proxy: self.proxy.clone(),
            ws_path: self.ws_path.clone(),
            tls_cert_path: self.tls_cert_path.clone(),
            tls_key_path: self.tls_key_path.clone(),
            tls_pin_sha256: self.tls_pin_sha256.clone(),
            handshake_auth: HandshakeAuth {
                local_identity: Some(server_identity.clone()),
                expected_peer_pubkey: None,
            },
            e2e_keyring: Some(keyring.clone()),
            frame_observer: self.frame_observer.clone(),
            ..Default::default()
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
    NodeRevoked {
        uuid: String,
        identity: String,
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
