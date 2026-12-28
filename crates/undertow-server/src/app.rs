use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Context;
use tokio::sync::{broadcast, watch};
use tokio::time::{timeout, Instant};
use undertow_core::{parse_listen_addr, ProgressCallback, StreamMux, Topology};
use undertow_protocol::{Header, Message, CONTROLLER_UUID};
use undertow_transport::channel::FrameSender;
use undertow_transport::endpoint::EndpointConfig;

use crate::config::{ControllerConfig, ControllerEvent, ControllerMode};
use crate::roots::RootLinkRegistry;
use crate::security::NodeSecurityRegistry;
use crate::services::allowlist::ProxyAllowlistRegistry;
use crate::services::backward::BackwardRegistry;
use crate::services::common::{AckKind, AckRegistry, FinTracker};
use crate::services::desired_cascades::DesiredCascadeRegistry;
use crate::services::desired_tunnels::DesiredTunnelRegistry;
use crate::services::file::{self, ServerFileRegistry};
use crate::services::forward::ForwardRegistry;
use crate::services::ha_sync::{HaRole, HaSyncManager};
use crate::services::listeners::ServerListenerRegistry;
use crate::services::node_bins::BootstrapDownloadStore;
use crate::services::proxy_accounts::ProxyAccountRegistry;
use crate::services::proxy_acl::ProxyAclRegistry;
use crate::services::proxy_pool::ProxyPoolRegistry;
use crate::services::session::SessionRegistry;
use crate::services::socks::SocksRegistry;
use crate::services::telemetry::TelemetryRegistry;
use crate::services::tun::TunRegistry;
use crate::services::webhooks::WebhookRegistry;
use crate::{heartbeat, link, services};

pub mod fleet_api;
pub mod p2_api;
pub mod security;
mod tunnel_api;

pub(crate) struct ControllerInner {
    pub(crate) config: ControllerConfig,
    pub(crate) audit: Option<crate::audit::AuditSink>,
    pub(crate) audit_hub: crate::audit::AuditHub,
    pub(crate) security: NodeSecurityRegistry,
    pub(crate) endpoint: EndpointConfig,
    topology: RwLock<Topology>,
    pub(crate) roots: RootLinkRegistry,
    root_online_tx: watch::Sender<bool>,
    ready_tx: watch::Sender<bool>,
    epoch_tx: watch::Sender<u64>,
    events_tx: broadcast::Sender<ControllerEvent>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    link_drop_tx: watch::Sender<u64>,
    bound_local_addr: Mutex<Option<SocketAddr>>,
    next_seq: AtomicU64,
    pub(crate) fin_tracker: Arc<FinTracker>,

    pub(crate) acks: AckRegistry,
    pub(crate) sessions: SessionRegistry,
    pub(crate) files: ServerFileRegistry,
    pub(crate) socks: SocksRegistry,
    pub(crate) forwards: ForwardRegistry,
    pub(crate) backwards: BackwardRegistry,
    pub(crate) desired_tunnels: DesiredTunnelRegistry,
    pub(crate) desired_cascades: DesiredCascadeRegistry,
    pub(crate) allowlist: Arc<ProxyAllowlistRegistry>,
    pub(crate) proxy_accounts: Arc<ProxyAccountRegistry>,
    pub(crate) proxy_acl: ProxyAclRegistry,
    pub(crate) proxy_pools: ProxyPoolRegistry,
    pub(crate) tun: TunRegistry,
    pub(crate) listeners: ServerListenerRegistry,
    pub(crate) bootstrap_dl: Arc<BootstrapDownloadStore>,
    pub(crate) telemetry: Arc<TelemetryRegistry>,
    pub(crate) webhooks: Arc<WebhookRegistry>,
    pub(crate) ha_sync: Arc<HaSyncManager>,
    pub(crate) rtt: heartbeat::RttTracker,

    pub(crate) socks_tcp_mux: Arc<StreamMux>,
    pub(crate) forward_mux: Arc<StreamMux>,
    pub(crate) backward_mux: Arc<StreamMux>,
}

impl ControllerInner {
    pub(crate) fn next_global_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn bump_epoch(&self) {
        self.epoch_tx.send_modify(|e| *e += 1);
    }

    pub(crate) fn subscribe_epoch(&self) -> watch::Receiver<u64> {
        self.epoch_tx.subscribe()
    }

    pub(crate) fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    pub(crate) fn subscribe_link_drop(&self) -> watch::Receiver<u64> {
        self.link_drop_tx.subscribe()
    }

    pub(crate) fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.link_drop_tx.send_modify(|g| *g += 1);
        self.roots.disconnect_all();
        self.bump_epoch();
    }

    pub(crate) fn mark_shutdown_complete(&self) {
        let _ = self.shutdown_tx.send_replace(true);
    }

    pub(crate) fn notify_event(&self, ev: ControllerEvent) {
        let _ = self.events_tx.send(ev);
    }

    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_local_addr.lock().unwrap()
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        *self.shutdown_rx.borrow()
    }

    pub(crate) fn topology_snapshot(&self) -> Topology {
        self.topology.read().unwrap().clone()
    }

    pub(crate) fn topology_root_uuids(&self) -> Vec<String> {
        self.topology.read().unwrap().root_uuids()
    }

    pub(crate) fn endpoint_for_target(&self, connect_addr: Option<&str>) -> EndpointConfig {
        self.config.endpoint_with_security(
            connect_addr,
            self.security.server_identity(),
            self.security.e2e_keyring(),
        )
    }

    pub(crate) fn topology_child_count(&self, parent_uuid: &str) -> usize {
        self.topology.read().unwrap().child_count_for(parent_uuid)
    }

    pub(crate) fn is_descendant_of(&self, target_uuid: &str, ancestor_uuid: &str) -> bool {
        self.topology
            .read()
            .unwrap()
            .is_descendant_of(target_uuid, ancestor_uuid)
    }

    pub(crate) fn root_for_node(&self, node_uuid: &str) -> Option<String> {
        self.topology
            .read()
            .unwrap()
            .root_for(node_uuid)
            .map(str::to_string)
    }

    pub(crate) fn topology_node_uuids(&self) -> Vec<String> {
        self.topology
            .read()
            .unwrap()
            .iter_nodes()
            .map(|n| n.uuid.clone())
            .collect()
    }

    pub(crate) fn ensure_node_online(&self, node_uuid: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.route_and_sender(node_uuid).is_some(),
            "node {node_uuid} is not online"
        );
        Ok(())
    }

    pub(crate) fn route_for(&self, node_uuid: &str) -> Option<String> {
        self.topology
            .read()
            .unwrap()
            .get_route(node_uuid)
            .map(str::to_string)
    }

    /// Resolves `(route, root_sender)` for `node_uuid` across the multi-root forest.
    pub(crate) fn route_and_sender(&self, node_uuid: &str) -> Option<(String, FrameSender)> {
        let (route, root_uuid) = {
            let topo = self.topology.read().unwrap();
            let (r, root) = topo.route_and_root(node_uuid)?;
            (r.to_string(), root.to_string())
        };
        let tx = self.roots.sender_for(&root_uuid)?;
        Some((route, tx))
    }

    pub(crate) fn sender_for_node(&self, node_uuid: &str) -> Option<FrameSender> {
        self.route_and_sender(node_uuid).map(|(_, tx)| tx)
    }

    pub(crate) fn node_uuid_by_id(&self, id_num: usize) -> Option<String> {
        self.topology
            .read()
            .unwrap()
            .uuid_for_id(id_num)
            .map(str::to_string)
    }

    pub(crate) fn node_id_by_uuid(&self, uuid: &str) -> Option<usize> {
        self.topology.read().unwrap().id_for_uuid(uuid)
    }

    pub(crate) fn update_node_detail(
        &self,
        uuid: &str,
        username: String,
        hostname: String,
        memo: String,
        sys: (String, String, Vec<String>),
    ) -> bool {
        let mut topo = self.topology.write().unwrap();
        let ok = topo.update_detail(uuid, username, hostname, memo);
        let (os, arch, lan_ips) = sys;
        if ok && (!os.is_empty() || !arch.is_empty() || !lan_ips.is_empty()) {
            topo.update_sys_info(uuid, os, arch, lan_ips);
        }
        ok
    }

    pub(crate) fn add_child_node(
        &self,
        child_uuid: &str,
        ip: &str,
        parent_uuid: &str,
    ) -> Option<usize> {
        self.topology
            .write()
            .unwrap()
            .add_node(child_uuid, ip, parent_uuid, false)
    }

    pub(crate) fn remove_node_cascade(&self, uuid: &str) -> Vec<(usize, String)> {
        self.topology.write().unwrap().remove_node_cascade(uuid)
    }

    pub(crate) fn reonline_node(
        &self,
        uuid: &str,
        ip: &str,
        parent_uuid: &str,
        is_root: bool,
    ) -> Option<usize> {
        self.topology
            .write()
            .unwrap()
            .reonline_node(uuid, ip, parent_uuid, is_root)
    }

    pub(crate) fn update_node_memo(&self, uuid: &str, memo: String) {
        self.topology.write().unwrap().update_memo(uuid, memo);
    }

    pub(crate) async fn send_to_node(&self, node_uuid: &str, msg: &Message) -> anyhow::Result<()> {
        let (route, tx) = self.route_and_sender(node_uuid).ok_or_else(|| {
            if self.roots.is_empty() {
                anyhow::anyhow!("root link to node is offline")
            } else {
                anyhow::anyhow!("node {node_uuid} is not in topology")
            }
        })?;
        let hdr = Header::new(CONTROLLER_UUID, node_uuid, msg.message_type(), route)?;
        tx.send_message(hdr, msg).await?;
        Ok(())
    }

    pub(crate) fn mark_root_online(&self) {
        let _ = self.ready_tx.send_replace(true);
        let _ = self.root_online_tx.send_replace(true);
        self.bump_epoch();
    }

    pub(crate) fn set_root_online_state(&self, online: bool) {
        let _ = self.root_online_tx.send_replace(online);
        self.bump_epoch();
    }

    /// Removes `root_uuid` and its descendants from topology and cleans up ONLY local services
    /// bound to nodes in that subtree, leaving all other root devices and their tunnels intact.
    pub(crate) async fn clear_root_subtree(&self, root_uuid: &str) {
        if root_uuid.is_empty() {
            return;
        }
        let removed = self.remove_node_cascade(root_uuid);
        for (id_num, uuid) in removed {
            self.security.clear_node_e2e(&uuid);
            services::cleanup_node_services_ref(self, &uuid).await;
            self.notify_event(ControllerEvent::NodeOffline { id_num, uuid });
        }
        self.bump_epoch();
    }

    pub(crate) fn upsert_root_node(&self, node_uuid: &str, ip: &str) -> usize {
        let id = self
            .reonline_node(node_uuid, ip, CONTROLLER_UUID, true)
            .unwrap_or(0);
        self.bump_epoch();
        id
    }
}

async fn load_ssh_certificate(
    method: u16,
    key_path: Option<&str>,
    context_label: &str,
) -> anyhow::Result<Vec<u8>> {
    match method {
        0 => Ok(Vec::new()),
        1 => {
            let kp = key_path
                .ok_or_else(|| anyhow::anyhow!("private key path required for certificate auth"))?;
            tokio::fs::read(kp)
                .await
                .with_context(|| format!("failed to read private key file {kp}"))
        }
        _ => anyhow::bail!("{context_label} auth method must be 0 (password) or 1 (certificate)"),
    }
}

#[derive(Clone)]
pub struct Controller {
    pub(crate) inner: Arc<ControllerInner>,
    supervisor: Arc<tokio::task::JoinHandle<()>>,
}

impl Controller {
    pub async fn start(config: ControllerConfig) -> anyhow::Result<Self> {
        let mut config = config;
        if config.ha.role == HaRole::Standby {
            config.fleet_read_only = true;
        }
        let security = NodeSecurityRegistry::new(config.identity_file.as_deref())?
            .with_revocation_file(config.revocation_file.clone())?;
        let want_fleet = config.fleet_enabled
            || config.require_cert
            || config.fleet_state_file.is_some()
            || config.fleet_snapshot_file.is_some()
            || !config.rotation_files.is_empty()
            || config.wire_profile.is_some();
        if want_fleet {
            // Never write a shared `fleet_state.json` into cwd for ephemeral identities:
            // persist beside an explicit `identity_file`, or when `fleet_state_file` is set.
            let state_file = config.fleet_state_file.clone().or_else(|| {
                config.identity_file.as_deref().and_then(|id| {
                    id.parent().filter(|p| !p.as_os_str().is_empty()).map(|d| {
                        let stem = id
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "server".to_string());
                        d.join(format!("{stem}.fleet_state.json"))
                    })
                })
            });
            let fleet = std::sync::Arc::new(crate::fleet::FleetRegistry::open(
                security.server_identity().clone(),
                state_file,
                security.revocation_view(),
                config.fleet_read_only,
                config.fleet_enroll_enabled,
            )?);
            if let Some(snap_path) = &config.fleet_snapshot_file {
                fleet
                    .import_snapshot_file(snap_path)
                    .map_err(anyhow::Error::msg)?;
            }
            for rf in &config.rotation_files {
                let rec = undertow_protocol::fleet::ServerRotationRecord::load(rf)
                    .map_err(|e| anyhow::anyhow!("load rotation file {}: {e}", rf.display()))?;
                if rec.new_root_pub == fleet.root_pubkey() {
                    fleet
                        .accept_rotation_for_self(&rec)
                        .map_err(anyhow::Error::msg)?;
                } else {
                    fleet
                        .import_rotation_record(&rec)
                        .map_err(anyhow::Error::msg)?;
                }
            }
            config.fleet_registry = Some(fleet);
        }
        let connect_hint = match &config.mode {
            ControllerMode::Active { connect } => Some(connect.as_str()),
            ControllerMode::ActiveList { connects } => connects.first().map(String::as_str),
            ControllerMode::Passive { .. } | ControllerMode::Standby => None,
        };
        let endpoint = config.endpoint_with_security(
            connect_hint,
            security.server_identity(),
            security.e2e_keyring(),
        );
        let (passive_listener, bound_addr) = match &config.mode {
            ControllerMode::Passive { listen } => {
                let l = endpoint
                    .bind_listener(listen, false)
                    .await
                    .with_context(|| {
                        format!("failed to bind controller listen address {listen}")
                    })?;
                let addr = l.local_addr()?;
                (Some(l), Some(addr))
            }
            ControllerMode::Active { .. }
            | ControllerMode::ActiveList { .. }
            | ControllerMode::Standby => (None, None),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (root_online_tx, _) = watch::channel(false);
        let (ready_tx, _) = watch::channel(false);
        let (epoch_tx, _) = watch::channel(0u64);
        let (events_tx, _) = broadcast::channel(1024);
        let (link_drop_tx, _) = watch::channel(0u64);

        let audit = match &config.audit_log {
            Some(p) => Some(crate::audit::AuditSink::open(p)?),
            None => None,
        };
        let audit_hub = crate::audit::AuditHub::new(audit.is_some());
        let sibling_state = |suffix: &str| {
            config.identity_file.as_deref().map(|id| {
                let d = id
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let stem = id
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "server".to_string());
                d.join(format!("{stem}.{suffix}"))
            })
        };
        let tunnels_state_path = config
            .tunnels_state_file
            .clone()
            .or_else(|| sibling_state("tunnels_state.json"));
        let acl_state_path = sibling_state("proxy_acl.json");
        let pools_state_path = sibling_state("pools_state.json");
        let listeners_state_path = sibling_state("listeners_state.json");
        let cascades_state_path = sibling_state("cascades_state.json");
        let webhooks_state_path = sibling_state("webhooks_state.json");
        let accounts_state_path = sibling_state("proxy_accounts.json");
        let desired_tunnels = DesiredTunnelRegistry::open(
            security.server_identity(),
            tunnels_state_path,
            config.auto_restore_tunnels,
        )?;
        let desired_cascades =
            DesiredCascadeRegistry::open(cascades_state_path, config.auto_restore_tunnels);
        let allowlist = Arc::new(ProxyAllowlistRegistry::new(config.proxy_require_allowlist));
        let proxy_acl = ProxyAclRegistry::open(acl_state_path);
        let proxy_pools = ProxyPoolRegistry::open(
            security.server_identity(),
            pools_state_path,
            config.auto_restore_tunnels,
        );
        let listeners = ServerListenerRegistry::open(listeners_state_path);
        let state_dir = config
            .identity_file
            .as_deref()
            .and_then(|id| id.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf);
        let bootstrap_dl = Arc::new(BootstrapDownloadStore::new(state_dir));
        bootstrap_dl.start_expiry_reaper(std::time::Duration::from_secs(30));
        let p2 = p2_api::P2Registries::open(
            security.server_identity(),
            webhooks_state_path,
            accounts_state_path,
            config.allow_private_webhooks_for_test,
            config.ha.clone(),
        );
        if let Some(addr) = bound_addr {
            listeners.register_primary(
                addr,
                endpoint.wire_mode,
                endpoint.tls_enable,
                endpoint.ws_path.clone(),
                endpoint.domain.clone(),
                endpoint.wire_profile.clone(),
            );
        }
        let inner = Arc::new(ControllerInner {
            config,
            audit,
            audit_hub,
            security,
            endpoint,
            topology: RwLock::new(Topology::new()),
            roots: RootLinkRegistry::default(),
            root_online_tx,
            ready_tx,
            epoch_tx,
            events_tx,
            shutdown_tx,
            shutdown_rx,
            link_drop_tx,
            bound_local_addr: Mutex::new(bound_addr),
            next_seq: AtomicU64::new(1),
            fin_tracker: Arc::new(FinTracker::default()),
            acks: AckRegistry::default(),
            sessions: SessionRegistry::default(),
            files: ServerFileRegistry::default(),
            socks: SocksRegistry::default(),
            forwards: ForwardRegistry::default(),
            backwards: BackwardRegistry::default(),
            desired_tunnels,
            desired_cascades,
            allowlist,
            proxy_accounts: p2.proxy_accounts,
            proxy_acl,
            proxy_pools,
            tun: TunRegistry::default(),
            listeners,
            bootstrap_dl,
            telemetry: p2.telemetry,
            webhooks: p2.webhooks,
            ha_sync: p2.ha_sync,
            rtt: heartbeat::RttTracker::default(),
            socks_tcp_mux: Arc::new(StreamMux::new()),
            forward_mux: Arc::new(StreamMux::new()),
            backward_mux: Arc::new(StreamMux::new()),
        });

        let sup_inner = inner.clone();
        let sup_handle = tokio::spawn(async move {
            link::run_root_supervisor(sup_inner, passive_listener).await;
        });
        heartbeat::spawn_heartbeat_if_enabled(inner.clone());
        services::desired_tunnels::spawn_ttl_reaper(inner.clone());
        if inner.ha_sync.role() != HaRole::Standby {
            services::listeners::spawn_restore_persisted(inner.clone());
            services::proxy_pool::spawn_restore_persisted(inner.clone());
        }
        p2_api::spawn_p2_background_tasks(inner.clone());

        Ok(Self {
            inner,
            supervisor: Arc::new(sup_handle),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ControllerEvent> {
        self.inner.events_tx.subscribe()
    }

    pub fn subscribe_root_online(&self) -> watch::Receiver<bool> {
        self.inner.root_online_tx.subscribe()
    }

    pub fn is_root_online(&self) -> bool {
        !self.inner.roots.is_empty()
    }

    pub fn root_uuid(&self) -> Option<String> {
        self.inner.roots.first_root_uuid()
    }

    pub fn root_uuids(&self) -> Vec<String> {
        self.inner.roots.active_root_uuids()
    }

    pub fn root_count(&self) -> usize {
        self.inner.roots.count()
    }

    pub fn topology_snapshot(&self) -> Topology {
        self.inner.topology_snapshot()
    }

    pub fn node_uuid_by_id(&self, id_num: usize) -> Option<String> {
        self.inner.node_uuid_by_id(id_num)
    }

    pub fn node_id_by_uuid(&self, uuid: &str) -> Option<usize> {
        self.inner.node_id_by_uuid(uuid)
    }

    pub fn route_to(&self, node_uuid: &str) -> Option<String> {
        self.inner.route_for(node_uuid)
    }

    pub async fn wait_until_ready(&self, timeout_dur: Duration) -> anyhow::Result<()> {
        if *self.inner.ready_tx.borrow() {
            return Ok(());
        }
        let mut ready_rx = self.inner.ready_tx.subscribe();
        let fut = async {
            loop {
                if *ready_rx.borrow_and_update() {
                    return;
                }
                if ready_rx.changed().await.is_err() {
                    return;
                }
            }
        };
        timeout(timeout_dur, fut)
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for controller root node connection"))
    }

    pub async fn wait_for_topology<F>(&self, timeout_dur: Duration, pred: F) -> anyhow::Result<()>
    where
        F: Fn(&Topology) -> bool,
    {
        let deadline = Instant::now() + timeout_dur;
        let mut epoch_rx = self.inner.subscribe_epoch();
        loop {
            if pred(&self.topology_snapshot()) {
                return Ok(());
            }
            tokio::time::timeout_at(deadline, epoch_rx.changed())
                .await
                .map_err(|_| anyhow::anyhow!("timed out waiting for topology condition"))?
                .map_err(|_| anyhow::anyhow!("controller stopped while waiting for topology"))?;
        }
    }

    pub async fn upload(
        &self,
        node_uuid: &str,
        local_path: &str,
        remote_path: &str,
    ) -> anyhow::Result<u64> {
        self.upload_with_progress(node_uuid, local_path, remote_path, None)
            .await
    }

    pub async fn upload_with_progress(
        &self,
        node_uuid: &str,
        local_path: &str,
        remote_path: &str,
        cb: Option<ProgressCallback>,
    ) -> anyhow::Result<u64> {
        file::upload_file(&self.inner, node_uuid, local_path, remote_path, cb).await
    }

    pub async fn download(
        &self,
        node_uuid: &str,
        remote_path: &str,
        local_path: &str,
    ) -> anyhow::Result<u64> {
        self.download_with_progress(node_uuid, remote_path, local_path, None)
            .await
    }

    pub async fn download_with_progress(
        &self,
        node_uuid: &str,
        remote_path: &str,
        local_path: &str,
        cb: Option<ProgressCallback>,
    ) -> anyhow::Result<u64> {
        file::download_file(&self.inner, node_uuid, remote_path, local_path, cb).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn ssh_tunnel(
        &self,
        node_uuid: &str,
        method: u16,
        ssh_addr: &str,
        agent_port: &str,
        username: &str,
        password: &str,
        key_path: Option<&str>,
    ) -> anyhow::Result<()> {
        let (normal_ssh, _) = parse_listen_addr(ssh_addr)
            .map_err(|_| anyhow::anyhow!("invalid ssh server address {ssh_addr}"))?;
        let p: u16 = agent_port
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid target agent port {agent_port}"))?;
        anyhow::ensure!(p != 0, "target agent port must be non-zero");

        let certificate = load_ssh_certificate(method, key_path, "sshtunnel").await?;

        let ticket = self.inner.acks.register(AckKind::SshTunnel, node_uuid);
        if let Err(e) = self
            .inner
            .send_to_node(
                node_uuid,
                &Message::SSHTunnelReq {
                    method,
                    addr: normal_ssh,
                    port: agent_port.to_string(),
                    username: username.to_string(),
                    password: password.to_string(),
                    certificate,
                },
            )
            .await
        {
            self.inner
                .acks
                .cancel_ticket(AckKind::SshTunnel, node_uuid, ticket);
            return Err(e);
        }
        let ok = self
            .inner
            .acks
            .await_ack(
                AckKind::SshTunnel,
                node_uuid,
                ticket,
                Duration::from_secs(45),
            )
            .await;
        if !ok {
            anyhow::bail!("Fail to add target node via SSHTunnel");
        }
        Ok(())
    }

    pub async fn add_memo(&self, node_uuid: &str, memo: &str) -> anyhow::Result<()> {
        self.inner
            .send_to_node(
                node_uuid,
                &Message::MyMemo {
                    memo: memo.to_string(),
                },
            )
            .await?;
        self.inner.update_node_memo(node_uuid, memo.to_string());
        self.inner.bump_epoch();
        self.inner.notify_event(ControllerEvent::MemoUpdated {
            uuid: node_uuid.to_string(),
            memo: memo.to_string(),
        });
        Ok(())
    }

    pub async fn del_memo(&self, node_uuid: &str) -> anyhow::Result<()> {
        self.add_memo(node_uuid, "").await
    }

    pub fn bootstrap_download_store(&self) -> Arc<BootstrapDownloadStore> {
        self.inner.bootstrap_dl.clone()
    }

    pub fn force_disconnect_root(&self) {
        self.inner.link_drop_tx.send_modify(|g| *g += 1);
        self.inner.roots.disconnect_all();
    }

    pub fn force_disconnect_root_uuid(&self, root_uuid: &str) -> bool {
        self.inner.roots.disconnect_root(root_uuid)
    }

    pub fn shutdown(&self) {
        self.inner.request_shutdown();
    }

    pub fn is_shutdown(&self) -> bool {
        self.inner.is_shutdown()
    }

    pub async fn wait_until_shutdown(&self) {
        let mut rx = self.inner.subscribe_shutdown();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    pub async fn wait_stopped(&self, timeout_dur: Duration) -> bool {
        timeout(timeout_dur, async {
            while !self.supervisor.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }
}
