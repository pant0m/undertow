//! Sanitized, secret-free JSON view DTOs and server-private `NodeObservation` store.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::app::fleet_api::FleetSummary;
use crate::audit::AuditHealth;
use crate::operators::OperatorRole;
use crate::services::desired_cascades::DesiredCascadeView;
use crate::services::desired_tunnels::DesiredTunnelView;
use crate::services::ha_sync::HaStatusView;
use crate::services::listeners::{ActiveDialView, ServerListenerView};
use crate::services::proxy_acl::ProxyAclView;
use crate::services::proxy_pool::ProxyPoolView;
use crate::services::tun::TunInterfaceView;
use crate::web_console::policy::CapabilityItem;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct NodeObs {
    pub first_seen_ms: u64,
    pub last_observed_ms: u64,
    pub memo_version: u64,
}

/// Server-private metadata observed for nodes (avoids changing `undertow-core` or wire opcodes).
#[derive(Default)]
pub struct NodeObservationStore {
    inner: Mutex<HashMap<String, NodeObs>>,
}

impl NodeObservationStore {
    pub fn touch(&self, uuid: &str) -> NodeObs {
        let now = now_unix_ms();
        let mut g = self.inner.lock().unwrap();
        let entry = g.entry(uuid.to_string()).or_insert(NodeObs {
            first_seen_ms: now,
            last_observed_ms: now,
            memo_version: 1,
        });
        entry.last_observed_ms = now;
        entry.clone()
    }

    pub fn bump_memo_version(&self, uuid: &str) -> u64 {
        let now = now_unix_ms();
        let mut g = self.inner.lock().unwrap();
        let entry = g.entry(uuid.to_string()).or_insert(NodeObs {
            first_seen_ms: now,
            last_observed_ms: now,
            memo_version: 1,
        });
        entry.memo_version = entry.memo_version.saturating_add(1);
        entry.last_observed_ms = now;
        entry.memo_version
    }

    pub fn memo_version(&self, uuid: &str) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .get(uuid)
            .map(|e| e.memo_version)
            .unwrap_or(1)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionView {
    pub actor: String,
    pub role: OperatorRole,
    pub is_shared: bool,
    pub mode: &'static str,
    pub is_https: bool,
    pub operators_configured: bool,
    pub operators_healthy: bool,
    pub auth_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    pub capabilities: Vec<CapabilityItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: String,
    pub numeric_id: usize,
    pub parent_id: Option<String>,
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan_ips: Vec<String>,
    pub user: String,
    pub hostname: String,
    pub memo: String,
    pub memo_etag: String,
    pub state: &'static str,
    pub auth_mode: &'static str,
    pub e2e_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pubkey_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_serial: Option<String>,
    pub connected_at_ms: u64,
    pub observed_ms: u64,
    pub descendants_count: usize,
    pub session_busy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    pub reconnect_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelServiceView {
    pub id: String,
    pub node_id: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choice: Option<usize>,
    pub source_label: String,
    pub target_label: String,
    pub active_conns: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<String>,
    pub has_auth: bool,
    pub auto_restore: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired_rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
    pub state: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotView {
    pub instance: String,
    pub revision: String,
    pub as_of_ms: u64,
    pub mode: &'static str,
    pub roots: Vec<String>,
    pub node_count: usize,
    pub socks_count: usize,
    pub forward_count: usize,
    pub backward_count: usize,
    pub desired_tunnels: Vec<DesiredTunnelView>,
    pub desired_cascades: Vec<DesiredCascadeView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cascades_load_error: Option<String>,
    pub listeners_count: usize,
    pub active_dials_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listeners_load_error: Option<String>,
    pub listeners: Vec<ServerListenerView>,
    pub active_dials: Vec<ActiveDialView>,
    pub proxy_pools_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_pools_load_error: Option<String>,
    pub proxy_pools: Vec<ProxyPoolView>,
    pub tun_interfaces: Vec<TunInterfaceView>,
    pub proxy_accounts_count: usize,
    pub proxy_accounts_require_auth: bool,
    pub webhooks_count: usize,
    pub ha_status: HaStatusView,
    pub proxy_acl: ProxyAclView,
    pub fleet: FleetSummary,
    pub audit_health: AuditHealth,
    pub operators_configured: bool,
    pub operators_healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operators_error: Option<String>,
    pub capabilities: Vec<CapabilityItem>,
}

pub fn short_fingerprint(hex_pk: &str) -> String {
    let up = hex_pk.to_ascii_uppercase();
    up.as_bytes()
        .chunks(4)
        .take(8)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join(" ")
}
