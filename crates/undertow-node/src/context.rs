use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use tokio::sync::{oneshot, watch};
use undertow_core::StreamMux;
use undertow_protocol::{E2eKeyring, Header, Message, CONTROLLER_UUID, TEMP_ROUTE, TEMP_UUID};
use undertow_transport::channel::FrameSender;
use undertow_transport::endpoint::EndpointConfig;
use undertow_transport::{
    constant_time_eq, derive_psk, verify_ed25519_signature, write_private_file, E2eSessionCipher,
    EphemeralX25519, IdentityKeyPair, TransportError, ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
};

pub(crate) use crate::registries::{
    BackwardListenerEntry, BackwardRegistry, NodeFileRegistry, NodeSessionKind,
    NodeSessionRegistry, PeerRegistry, SocksExitRegistry,
};
use crate::sandbox::NodeSandboxPolicy;

#[derive(Debug, Clone)]
pub enum NodeMode {
    Passive {
        listen_addr: String,
    },
    Active {
        connect_addr: String,
        reconnect_secs: u64,
    },
    ReusePassive {
        listen_addr: String,
        fallback_port: String,
    },
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub mode: NodeMode,
    pub upstream: EndpointConfig,
    pub downstream: EndpointConfig,
    pub initial_memo: String,
    pub reuse_host: Option<String>,
    pub report_port: Option<String>,
    pub charset: String,
    /// Optional persistent identity file (`0600`) storing `<uuid>:<ed25519_pkcs8_hex>` across reboots.
    pub id_file: Option<PathBuf>,
    /// Optional pinned server Ed25519 public key (`--server-pubkey`) preventing server spoofing
    /// even if the fleet secret is leaked from another node.
    pub server_pubkey: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Optional upstream inactivity timeout in seconds (0 = disabled).
    pub heartbeat_timeout_secs: u64,
    /// Capability and egress target lockdown rules.
    pub sandbox: NodeSandboxPolicy,
}

impl NodeConfig {
    pub fn basic(mode: NodeMode, upstream: EndpointConfig, downstream: EndpointConfig) -> Self {
        Self {
            mode,
            upstream,
            downstream,
            initial_memo: String::new(),
            reuse_host: None,
            report_port: None,
            charset: "utf-8".to_string(),
            id_file: None,
            server_pubkey: None,
            heartbeat_timeout_secs: 0,
            sandbox: NodeSandboxPolicy::default(),
        }
    }

    pub fn is_gbk(&self) -> bool {
        self.charset.eq_ignore_ascii_case("gbk")
    }
}

struct PendingE2eState {
    eph: EphemeralX25519,
    node_eph_pub: [u8; 32],
    ready_tx: oneshot::Sender<bool>,
}

pub struct NodeContext {
    pub config: NodeConfig,
    identity: IdentityKeyPair,
    e2e_keyring: E2eKeyring,
    pending_e2e: Mutex<Option<PendingE2eState>>,
    uuid: RwLock<String>,
    memo: RwLock<String>,
    upstream_tx: RwLock<Option<FrameSender>>,
    upstream_gen_tx: watch::Sender<u64>,

    pub(crate) peers: PeerRegistry,
    pub(crate) sessions: NodeSessionRegistry,
    pub(crate) backward: BackwardRegistry,
    pub(crate) socks: SocksExitRegistry,
    pub(crate) files: NodeFileRegistry,

    pub(crate) forward_mux: StreamMux,
    pub(crate) backward_mux: StreamMux,
    pub(crate) socks_tcp_mux: StreamMux,

    boot_instant: Instant,
    last_inbound_ms: AtomicU64,
    heartbeat_count: AtomicU64,
    bound_listen_addr: Mutex<Option<SocketAddr>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

fn load_node_identity_state(
    id_file: Option<&Path>,
    fallback_uuid: &str,
) -> (String, IdentityKeyPair) {
    if let Some(path) = id_file {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            if let Some((u, key_hex)) = trimmed.split_once(':') {
                if let Ok(kp) = IdentityKeyPair::from_pkcs8_hex(key_hex) {
                    let valid_u = if u.len() == 10 { u } else { fallback_uuid };
                    return (valid_u.to_string(), kp);
                }
            } else if let Ok(kp) = IdentityKeyPair::from_pkcs8_hex(trimmed) {
                return (fallback_uuid.to_string(), kp);
            }
        }
    }
    let kp = IdentityKeyPair::generate().expect("CSPRNG Ed25519 key generation");
    (fallback_uuid.to_string(), kp)
}

impl NodeContext {
    pub fn new(mut config: NodeConfig, initial_uuid: impl Into<String>) -> Arc<Self> {
        let init_u = initial_uuid.into();
        let cert_uuid = config
            .upstream
            .handshake_auth
            .local_cert
            .as_ref()
            .map(|c| c.uuid.clone());
        let fallback_uuid = cert_uuid.clone().unwrap_or(init_u);
        let (mut resolved_uuid, identity) =
            load_node_identity_state(config.id_file.as_deref(), &fallback_uuid);
        if let Some(cu) = cert_uuid {
            resolved_uuid = cu;
        }

        let e2e_keyring = E2eKeyring::for_node();
        config.upstream.e2e_keyring = Some(e2e_keyring.clone());
        config.upstream.handshake_auth.local_identity = Some(identity.clone());
        config.downstream.handshake_auth.local_identity = Some(identity.clone());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (upstream_gen_tx, _) = watch::channel(0u64);
        let memo = config.initial_memo.clone();
        let boot_instant = Instant::now();

        let ctx = Arc::new(Self {
            config,
            identity,
            e2e_keyring,
            pending_e2e: Mutex::new(None),
            uuid: RwLock::new(resolved_uuid),
            memo: RwLock::new(memo),
            upstream_tx: RwLock::new(None),
            upstream_gen_tx,
            peers: PeerRegistry::default(),
            sessions: NodeSessionRegistry::default(),
            backward: BackwardRegistry::default(),
            socks: SocksExitRegistry::default(),
            files: NodeFileRegistry::default(),
            forward_mux: StreamMux::new(),
            backward_mux: StreamMux::new(),
            socks_tcp_mux: StreamMux::new(),
            boot_instant,
            last_inbound_ms: AtomicU64::new(0),
            heartbeat_count: AtomicU64::new(0),
            bound_listen_addr: Mutex::new(None),
            shutdown_tx,
            shutdown_rx,
        });
        ctx.persist_identity_best_effort();
        ctx
    }

    pub fn identity_pubkey_hex(&self) -> String {
        self.identity.public_key_hex()
    }

    pub fn identity_pubkey_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.identity.public_key_bytes()
    }

    pub fn e2e_keyring(&self) -> &E2eKeyring {
        &self.e2e_keyring
    }

    /// Best-effort atomic persistence of `<uuid>:<ed25519_pkcs8_hex>` to `--id-file` (`0600`).
    /// Gracefully degrades without error on read-only/container filesystems.
    pub fn persist_identity_best_effort(&self) {
        let Some(path) = &self.config.id_file else {
            return;
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let cur_uuid = self.uuid();
        let key_hex = self.identity.to_pkcs8_hex();
        let content = format!("{cur_uuid}:{}\n", key_hex.as_str());
        if let Err(e) = write_private_file(path, content.as_bytes()) {
            tracing::debug!(path = %path.display(), error = %e, "skipping id_file persistence on read-only/restricted path");
        }
    }

    /// Initiates an end-to-end `X25519 + Ed25519` session key exchange with `CONTROLLER_UUID`.
    pub async fn begin_e2e_handshake(&self) -> Result<oneshot::Receiver<bool>, TransportError> {
        self.e2e_keyring.remove(CONTROLLER_UUID);
        let eph = EphemeralX25519::generate().map_err(|_| TransportError::InvalidSecret)?;
        let node_eph_pub = eph.public_key();
        let my_uuid = self.uuid();

        let mut sig_input = Vec::with_capacity(20 + my_uuid.len() + 32);
        sig_input.extend_from_slice(b"ut-v2-e2e-node:");
        sig_input.extend_from_slice(my_uuid.as_bytes());
        sig_input.extend_from_slice(&node_eph_pub);
        let sig = self
            .identity
            .sign(&sig_input)
            .map_err(|_| TransportError::InvalidSecret)?;

        let (ready_tx, ready_rx) = oneshot::channel();
        *self.pending_e2e.lock().unwrap() = Some(PendingE2eState {
            eph,
            node_eph_pub,
            ready_tx,
        });

        self.send_to_controller(&Message::E2eKeyAnnounce {
            node_eph_pub,
            node_identity_pub: self.identity.public_key_bytes(),
            signature: sig.to_vec(),
        })
        .await?;
        Ok(ready_rx)
    }

    /// Completes the E2E session handshake upon receiving `Message::E2eKeyEstablish` from the
    /// controller, strictly verifying `--server-pubkey` when configured.
    pub fn complete_e2e_handshake(&self, ctrl_eph_pub: [u8; 32], server_signature: &[u8]) -> bool {
        let Some(pending) = self.pending_e2e.lock().unwrap().take() else {
            return false;
        };

        let is_cert_mode = self.config.upstream.handshake_auth.local_cert.is_some();
        let mut candidate_keys: Vec<[u8; ED25519_PUBLIC_KEY_LEN]> = Vec::new();
        if let Some(pk) = &self.config.server_pubkey {
            candidate_keys.push(*pk);
        }
        if is_cert_mode {
            for r in &self.config.upstream.handshake_auth.trust_roots {
                if !candidate_keys.contains(r) {
                    candidate_keys.push(*r);
                }
            }
        }

        if !candidate_keys.is_empty() || is_cert_mode {
            let ok = if server_signature.len() != ED25519_SIGNATURE_LEN || candidate_keys.is_empty()
            {
                false
            } else {
                let mut sig_arr = [0u8; ED25519_SIGNATURE_LEN];
                sig_arr.copy_from_slice(server_signature);
                let my_uuid = self.uuid();
                let mut tr = Vec::with_capacity(20 + my_uuid.len() + 64);
                tr.extend_from_slice(b"ut-v2-e2e-ctrl:");
                tr.extend_from_slice(my_uuid.as_bytes());
                tr.extend_from_slice(&pending.node_eph_pub);
                tr.extend_from_slice(&ctrl_eph_pub);
                candidate_keys.iter().any(|expected_srv_pub| {
                    !constant_time_eq(expected_srv_pub, &[0u8; 32])
                        && verify_ed25519_signature(expected_srv_pub, &tr, &sig_arr).is_ok()
                })
            };
            if !ok {
                tracing::error!("controller Ed25519 signature failed trust root / --server-pubkey verification!");
                let _ = pending.ready_tx.send(false);
                return false;
            }
        }

        let Ok(shared) = pending.eph.diffie_hellman(&ctrl_eph_pub) else {
            let _ = pending.ready_tx.send(false);
            return false;
        };
        let psk_arr = if let Some(cert) = &self.config.upstream.handshake_auth.local_cert {
            undertow_protocol::fleet::e2e_domain_key(&cert.ed25519_pub)
        } else {
            match derive_psk(&self.config.upstream.secret) {
                Ok(p) => *p,
                Err(_) => {
                    let _ = pending.ready_tx.send(false);
                    return false;
                }
            }
        };
        let psk = &psk_arr;
        let my_uuid = self.uuid();
        let Ok(cipher) = E2eSessionCipher::from_shared_secret(&shared, psk, &my_uuid, false) else {
            let _ = pending.ready_tx.send(false);
            return false;
        };

        self.e2e_keyring.install(CONTROLLER_UUID, Arc::new(cipher));
        let _ = pending.ready_tx.send(true);
        true
    }

    pub fn uuid(&self) -> String {
        self.uuid.read().unwrap().clone()
    }

    pub fn set_uuid(&self, uuid: impl Into<String>) {
        let u = uuid.into();
        let changed = {
            let mut guard = self.uuid.write().unwrap();
            let diff = *guard != u;
            *guard = u.clone();
            diff
        };
        if changed && u != TEMP_UUID {
            self.persist_identity_best_effort();
        }
    }

    pub fn memo(&self) -> String {
        self.memo.read().unwrap().clone()
    }

    pub fn set_memo(&self, memo: impl Into<String>) {
        *self.memo.write().unwrap() = memo.into();
    }

    pub fn set_upstream(&self, tx: Option<FrameSender>) {
        *self.upstream_tx.write().unwrap() = tx;
    }

    pub fn subscribe_upstream_gen(&self) -> watch::Receiver<u64> {
        self.upstream_gen_tx.subscribe()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    pub fn upstream(&self) -> Option<FrameSender> {
        self.upstream_tx.read().unwrap().clone()
    }

    pub fn bound_listen_addr(&self) -> Option<SocketAddr> {
        *self.bound_listen_addr.lock().unwrap()
    }

    pub fn set_bound_listen_addr(&self, addr: SocketAddr) {
        *self.bound_listen_addr.lock().unwrap() = Some(addr);
    }

    pub fn touch_inbound_activity(&self) {
        let ms = self.boot_instant.elapsed().as_millis() as u64;
        self.last_inbound_ms.store(ms, Ordering::Relaxed);
    }

    pub fn millis_since_last_inbound(&self) -> u64 {
        let now_ms = self.boot_instant.elapsed().as_millis() as u64;
        now_ms.saturating_sub(self.last_inbound_ms.load(Ordering::Relaxed))
    }

    pub fn record_heartbeat(&self) {
        self.touch_inbound_activity();
        self.heartbeat_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn heartbeat_count(&self) -> u64 {
        self.heartbeat_count.load(Ordering::Relaxed)
    }

    pub fn has_active_shell(&self) -> bool {
        self.sessions.is_active(NodeSessionKind::Shell)
    }

    pub fn active_stream_counts(&self) -> (usize, usize, usize) {
        (
            self.socks_tcp_mux.active_count(),
            self.forward_mux.active_count(),
            self.backward_mux.active_count(),
        )
    }

    pub fn disconnect_child(&self, child_uuid: &str) -> bool {
        self.peers.disconnect_child(child_uuid)
    }

    pub async fn send_to_controller(&self, message: &Message) -> Result<(), TransportError> {
        let Some(tx) = self.upstream() else {
            return Err(TransportError::ChannelClosed);
        };
        let hdr = Header::new(
            self.uuid(),
            CONTROLLER_UUID,
            message.message_type(),
            TEMP_ROUTE,
        )
        .map_err(TransportError::Protocol)?;
        tx.send_message(hdr, message).await
    }

    pub async fn broadcast_to_children(&self, message: &Message) {
        let my_uuid = self.uuid();
        for peer in self.peers.snapshot() {
            if let Ok(hdr) = Header::new(&my_uuid, &peer.uuid, message.message_type(), TEMP_ROUTE) {
                let _ = peer.tx.send_message(hdr, message).await;
            }
        }
    }

    pub async fn tell_admin_children_reonline(&self) {
        for child in self.peers.snapshot() {
            let _ = self
                .send_to_controller(&Message::NodeReonline {
                    parent_uuid: self.uuid(),
                    uuid: child.uuid,
                    ip: child.peer_addr,
                })
                .await;
        }
    }

    pub fn reset_active_tunnels(&self) {
        self.e2e_keyring.remove(CONTROLLER_UUID);
        *self.pending_e2e.lock().unwrap() = None;
        self.sessions.clear_all();
        self.forward_mux.clear_all();
        self.backward.reset_all(&self.backward_mux);
        self.socks_tcp_mux.clear_all();
        self.socks
            .reset_with_credentials(String::new(), String::new());
        self.files.reset_all();
    }

    pub fn force_disconnect_upstream(&self) {
        if let Some(tx) = self.upstream() {
            tx.abort_writer();
        }
        self.upstream_gen_tx.send_modify(|g| *g += 1);
    }

    pub fn trigger_shutdown(&self) {
        if *self.shutdown_rx.borrow() {
            return;
        }
        self.reset_active_tunnels();
        self.peers.clear_ssh_tunnels();
        self.peers.abort_all_listeners();
        if let Some(tx) = self.upstream() {
            tx.abort_writer();
        }
        let _ = self.shutdown_tx.send_replace(true);
        self.upstream_gen_tx.send_modify(|g| *g += 1);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_rx.borrow()
    }
}

pub struct NodeRuntimeHandle {
    ctx: Arc<NodeContext>,
    join: tokio::task::JoinHandle<Result<(), TransportError>>,
}

impl NodeRuntimeHandle {
    pub fn new(
        ctx: Arc<NodeContext>,
        join: tokio::task::JoinHandle<Result<(), TransportError>>,
    ) -> Self {
        Self { ctx, join }
    }

    pub fn uuid(&self) -> String {
        self.ctx.uuid()
    }

    pub fn context(&self) -> Arc<NodeContext> {
        self.ctx.clone()
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.ctx.bound_listen_addr()
    }

    pub fn force_disconnect_upstream(&self) {
        self.ctx.force_disconnect_upstream();
    }

    pub fn shutdown(&self) {
        self.ctx.trigger_shutdown();
    }

    pub async fn wait(self) -> Result<(), TransportError> {
        match self.join.await {
            Ok(res) => res,
            Err(join_err) => Err(TransportError::Io(std::io::Error::other(format!(
                "node runtime task terminated unexpectedly: {join_err}"
            )))),
        }
    }
}
