use std::net::SocketAddr;
use std::path::PathBuf;

use undertow_core::{resolve_tls_domain, MetricsSnapshot};
use undertow_protocol::E2eKeyring;
use undertow_transport::channel::FrameObserver;
use undertow_transport::endpoint::{EndpointConfig, EndpointEnvelopeMode, UpstreamProxy, WireMode};
use undertow_transport::preauth::HandshakeAuth;
use undertow_transport::IdentityKeyPair;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerMode {
    Passive {
        listen: String,
    },
    Active {
        connect: String,
    },
    ActiveList {
        connects: Vec<String>,
    },
    /// Zero-listener boot: controller stays online while listeners/dials are added via Web Console.
    Standby,
}

#[derive(Clone)]
pub struct ControllerConfig {
    pub mode: ControllerMode,
    pub secret: String,
    pub wire_mode: WireMode,
    pub tls_enable: bool,
    pub domain: String,
    pub ws_path: Option<String>,
    pub dns_zone: String,
    pub tls_webpki: bool,
    pub wire_profile: Option<undertow_transport::profile::WireProfile>,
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
    pub require_cert: bool,
    pub allow_legacy_psk: bool,
    pub fleet_enabled: bool,
    pub fleet_state_file: Option<PathBuf>,
    pub fleet_snapshot_file: Option<PathBuf>,
    pub fleet_read_only: bool,
    pub fleet_enroll_enabled: bool,
    pub fleet_registry: Option<std::sync::Arc<crate::fleet::FleetRegistry>>,
    pub rotation_files: Vec<PathBuf>,
    pub tunnels_state_file: Option<PathBuf>,
    pub auto_restore_tunnels: bool,
    pub proxy_require_allowlist: bool,
    pub ha: crate::services::ha_sync::HaConfig,
    /// Test-only escape hatch allowing loopback HTTP webhooks in automated tests (never exposed via CLI/API).
    #[doc(hidden)]
    pub allow_private_webhooks_for_test: bool,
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
            dns_zone: "t.undertow.local".to_string(),
            tls_webpki: false,
            wire_profile: None,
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
            require_cert: false,
            allow_legacy_psk: true,
            fleet_enabled: false,
            fleet_state_file: None,
            fleet_snapshot_file: None,
            fleet_read_only: false,
            fleet_enroll_enabled: true,
            fleet_registry: None,
            rotation_files: Vec::new(),
            tunnels_state_file: None,
            auto_restore_tunnels: true,
            proxy_require_allowlist: false,
            ha: crate::services::ha_sync::HaConfig::default(),
            allow_private_webhooks_for_test: false,
        }
    }

    pub fn endpoint_with_security(
        &self,
        connect_addr: Option<&str>,
        server_identity: &IdentityKeyPair,
        keyring: &E2eKeyring,
    ) -> EndpointConfig {
        let domain = resolve_tls_domain(&self.domain, connect_addr);
        let fleet = self.fleet_registry.clone();
        let handshake_auth = match &fleet {
            Some(f) => HandshakeAuth {
                local_identity: Some(server_identity.clone()),
                expected_peer_pubkey: None,
                local_cert: Some(f.server_cert()),
                trust_roots: f.trust_roots(),
                expected_peer_scope: Some("relay".to_string()),
                require_cert: self.require_cert,
                allow_legacy_psk: self.allow_legacy_psk && !self.require_cert,
                revocation: Some(f.revocation_source()),
                enroll_handler: f.enroll_handler(self.fleet_enroll_enabled),
                enroll_trust_roots: Vec::new(),
                prefer_legacy_psk: self.allow_legacy_psk && !self.require_cert,
            },
            None => HandshakeAuth {
                local_identity: Some(server_identity.clone()),
                expected_peer_pubkey: None,
                allow_legacy_psk: self.allow_legacy_psk && !self.require_cert,
                require_cert: self.require_cert,
                ..Default::default()
            },
        };
        let envelope_mode = match &fleet {
            Some(f) => {
                let f_ref = std::sync::Arc::downgrade(f);
                EndpointEnvelopeMode::Controller {
                    lookup: std::sync::Arc::new(move |uuid: &str| {
                        f_ref.upgrade().and_then(|reg| reg.envelope_for_uuid(uuid))
                    }),
                }
            }
            None => EndpointEnvelopeMode::LegacyPsk,
        };
        let ticket_verifier = if self.wire_profile.is_some() {
            fleet.as_ref().map(|f| {
                let weak = std::sync::Arc::downgrade(f);
                std::sync::Arc::new(
                    move |payload: &undertow_transport::ticket::TicketV3Payload| {
                        weak.upgrade().is_some_and(|reg| {
                            reg.pubkey_authorized_for_ticket(&payload.signer_pub)
                        })
                    },
                ) as undertow_transport::ticket::TicketVerifier
            })
        } else {
            None
        };
        EndpointConfig {
            wire_mode: if self.wire_profile.is_some() {
                WireMode::Ws
            } else {
                self.wire_mode
            },
            tls_enable: self.tls_enable,
            domain,
            secret: self.secret.clone(),
            proxy: self.proxy.clone(),
            ws_path: self.ws_path.clone(),
            dns_zone: self.dns_zone.clone(),
            tls_webpki: self.tls_webpki,
            wire_profile: self.wire_profile.clone(),
            ticket_verifier,
            tls_cert_path: self.tls_cert_path.clone(),
            tls_key_path: self.tls_key_path.clone(),
            tls_pin_sha256: self.tls_pin_sha256.clone(),
            handshake_auth,
            envelope_mode,
            e2e_keyring: Some(keyring.clone()),
            frame_observer: self.frame_observer.clone(),
            ..Default::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn endpoint_for_override(
        &self,
        wire_mode: WireMode,
        tls_enable: bool,
        ws_path: Option<String>,
        domain_override: Option<&str>,
        wire_profile_override: Option<undertow_transport::profile::WireProfile>,
        connect_addr: Option<&str>,
        server_identity: &IdentityKeyPair,
        keyring: &E2eKeyring,
    ) -> EndpointConfig {
        let mut ep = self.endpoint_with_security(connect_addr, server_identity, keyring);
        ep.wire_mode = wire_mode;
        ep.tls_enable = tls_enable || matches!(wire_mode, WireMode::Quic | WireMode::Doh);
        ep.ws_path = ws_path;
        if let Some(d) = domain_override {
            ep.domain = d.to_string();
            if matches!(wire_mode, WireMode::Dns | WireMode::Doh) && !d.trim().is_empty() {
                ep.dns_zone = d.to_string();
            }
        }
        if wire_mode == WireMode::Ws {
            if let Some(p) = wire_profile_override {
                ep.ws_path = Some(p.path.clone());
                ep.domain = p.host.clone();
                ep.wire_profile = Some(p);
                ep.ticket_verifier = self.fleet_registry.as_ref().map(|f| {
                    let weak = std::sync::Arc::downgrade(f);
                    std::sync::Arc::new(
                        move |payload: &undertow_transport::ticket::TicketV3Payload| {
                            weak.upgrade().is_some_and(|reg| {
                                reg.pubkey_authorized_for_ticket(&payload.signer_pub)
                            })
                        },
                    ) as undertow_transport::ticket::TicketVerifier
                });
            } else {
                ep.wire_profile = None;
                ep.ticket_verifier = None;
            }
        } else {
            ep.wire_profile = None;
            ep.ticket_verifier = None;
        }
        ep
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
