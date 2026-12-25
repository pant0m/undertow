use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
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
use undertow_transport::listener::bind_reuse_tcp_listener;

use crate::config::{
    BackwardServiceInfo, ControllerConfig, ControllerEvent, ControllerMode, ForwardServiceInfo,
    NodeStatusReport, SocksServiceInfo,
};
use crate::services::backward::BackwardServiceEntry;
use crate::services::common::{AckMap, FinTracker};
use crate::services::file::{self, DownloadSession};
use crate::services::forward::ForwardServiceEntry;
use crate::services::socks::{self, SocksServiceEntry, UdpRelayEntry};
use crate::{heartbeat, link};

pub struct ControllerInner {
    pub config: ControllerConfig,
    pub endpoint: EndpointConfig,
    pub topology: RwLock<Topology>,
    pub upstream_tx: RwLock<Option<FrameSender>>,
    pub root_uuid: RwLock<Option<String>>,
    pub root_online_tx: watch::Sender<bool>,
    pub ready_tx: watch::Sender<bool>,
    pub epoch_tx: watch::Sender<u64>,
    pub events_tx: broadcast::Sender<ControllerEvent>,
    pub shutdown_tx: watch::Sender<bool>,
    pub shutdown_rx: watch::Receiver<bool>,
    pub link_drop_tx: watch::Sender<u64>,
    pub bound_local_addr: Mutex<Option<SocketAddr>>,
    pub next_seq: AtomicU64,
    pub fin_tracker: Arc<FinTracker>,

    pub socks_op_lock: tokio::sync::Mutex<()>,
    pub forward_op_lock: tokio::sync::Mutex<()>,
    pub backward_op_lock: tokio::sync::Mutex<()>,

    pub listen_acks: AckMap,
    pub connect_acks: AckMap,
    pub forward_test_acks: AckMap,
    pub socks_ready_acks: AckMap,
    pub backward_test_acks: AckMap,
    pub sshtunnel_acks: AckMap,
    pub upload_stat_acks: AckMap,
    pub shell_acks: AckMap,
    pub ssh_acks: AckMap,
    pub shell_sessions: Mutex<HashMap<String, crate::services::session::SessionSlot>>,
    pub ssh_sessions: Mutex<HashMap<String, crate::services::session::SessionSlot>>,

    pub socks_tcp_mux: Arc<StreamMux>,
    pub forward_mux: Arc<StreamMux>,
    pub backward_mux: Arc<StreamMux>,

    pub socks_services: Mutex<HashMap<String, SocksServiceEntry>>,
    pub socks_seq_owner: Mutex<HashMap<u64, String>>,
    pub socks_seq_local_ip: Mutex<HashMap<u64, IpAddr>>,
    pub socks_udp_relays: Mutex<HashMap<u64, UdpRelayEntry>>,
    pub forward_services: Mutex<HashMap<String, Vec<ForwardServiceEntry>>>,
    pub backward_services: Mutex<HashMap<String, Vec<BackwardServiceEntry>>>,
    pub backward_seq_rport: Mutex<HashMap<u64, String>>,
    pub backward_stop_seq: AtomicU64,

    pub upload_inflight: Mutex<HashMap<String, u64>>,
    pub downloads: Mutex<HashMap<String, Arc<DownloadSession>>>,
}

impl ControllerInner {
    pub fn next_global_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn bump_epoch(&self) {
        self.epoch_tx.send_modify(|e| *e += 1);
    }

    pub fn subscribe_epoch(&self) -> watch::Receiver<u64> {
        self.epoch_tx.subscribe()
    }

    pub fn notify_event(&self, ev: ControllerEvent) {
        let _ = self.events_tx.send(ev);
    }

    pub fn upstream(&self) -> Option<FrameSender> {
        self.upstream_tx.read().unwrap().clone()
    }

    pub fn is_shutdown(&self) -> bool {
        *self.shutdown_rx.borrow()
    }

    pub fn route_for(&self, node_uuid: &str) -> Option<String> {
        self.topology
            .read()
            .unwrap()
            .get_route(node_uuid)
            .map(str::to_string)
    }

    pub async fn send_to_node(&self, node_uuid: &str, msg: &Message) -> anyhow::Result<()> {
        let tx = self
            .upstream()
            .ok_or_else(|| anyhow::anyhow!("root link to node is offline"))?;
        let route = self
            .route_for(node_uuid)
            .ok_or_else(|| anyhow::anyhow!("node {node_uuid} is not in topology"))?;
        let hdr = Header::new(CONTROLLER_UUID, node_uuid, msg.message_type(), route)?;
        tx.send_message(hdr, msg).await?;
        Ok(())
    }

    pub fn register_root_link(&self, tx: &FrameSender, root_uuid: &str) {
        *self.upstream_tx.write().unwrap() = Some(tx.clone());
        *self.root_uuid.write().unwrap() = Some(root_uuid.to_string());
        let _ = self.ready_tx.send_replace(true);
        let _ = self.root_online_tx.send_replace(true);
        self.bump_epoch();
    }

    pub fn clear_root_link(&self, root_uuid: &str) {
        *self.upstream_tx.write().unwrap() = None;
        let _ = self.root_online_tx.send_replace(false);
        let removed = {
            let mut topo = self.topology.write().unwrap();
            topo.remove_node_cascade(root_uuid)
        };
        for (id_num, uuid) in removed {
            self.notify_event(ControllerEvent::NodeOffline { id_num, uuid });
        }
        *self.root_uuid.write().unwrap() = None;
        self.bump_epoch();
    }

    pub fn upsert_root_node(&self, node_uuid: &str, ip: &str) -> usize {
        let id = self
            .topology
            .write()
            .unwrap()
            .reonline_node(node_uuid, ip, CONTROLLER_UUID, true)
            .unwrap_or(0);
        self.bump_epoch();
        id
    }
}

#[derive(Clone)]
pub struct Controller {
    pub(crate) inner: Arc<ControllerInner>,
    supervisor: Arc<tokio::task::JoinHandle<()>>,
}

impl Controller {
    pub async fn start(config: ControllerConfig) -> anyhow::Result<Self> {
        let endpoint = config.endpoint();
        let (passive_listener, bound_addr) = match &config.mode {
            ControllerMode::Passive { listen } => {
                let l = bind_reuse_tcp_listener(listen, false)
                    .await
                    .with_context(|| {
                        format!("failed to bind controller listen address {listen}")
                    })?;
                let addr = l.local_addr()?;
                (Some(l), Some(addr))
            }
            ControllerMode::Active { .. } => (None, None),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (root_online_tx, _) = watch::channel(false);
        let (ready_tx, _) = watch::channel(false);
        let (epoch_tx, _) = watch::channel(0u64);
        let (events_tx, _) = broadcast::channel(1024);
        let (link_drop_tx, _) = watch::channel(0u64);

        let inner = Arc::new(ControllerInner {
            config,
            endpoint,
            topology: RwLock::new(Topology::new()),
            upstream_tx: RwLock::new(None),
            root_uuid: RwLock::new(None),
            root_online_tx,
            ready_tx,
            epoch_tx,
            events_tx,
            shutdown_tx,
            shutdown_rx: shutdown_rx.clone(),
            link_drop_tx,
            bound_local_addr: Mutex::new(bound_addr),
            next_seq: AtomicU64::new(1),
            fin_tracker: Arc::new(FinTracker::default()),
            socks_op_lock: tokio::sync::Mutex::new(()),
            forward_op_lock: tokio::sync::Mutex::new(()),
            backward_op_lock: tokio::sync::Mutex::new(()),
            listen_acks: AckMap::default(),
            connect_acks: AckMap::default(),
            forward_test_acks: AckMap::default(),
            socks_ready_acks: AckMap::default(),
            backward_test_acks: AckMap::default(),
            sshtunnel_acks: AckMap::default(),
            upload_stat_acks: AckMap::default(),
            shell_acks: AckMap::default(),
            ssh_acks: AckMap::default(),
            shell_sessions: Mutex::new(HashMap::new()),
            ssh_sessions: Mutex::new(HashMap::new()),
            socks_tcp_mux: Arc::new(StreamMux::new()),
            forward_mux: Arc::new(StreamMux::new()),
            backward_mux: Arc::new(StreamMux::new()),
            socks_services: Mutex::new(HashMap::new()),
            socks_seq_owner: Mutex::new(HashMap::new()),
            socks_seq_local_ip: Mutex::new(HashMap::new()),
            socks_udp_relays: Mutex::new(HashMap::new()),
            forward_services: Mutex::new(HashMap::new()),
            backward_services: Mutex::new(HashMap::new()),
            backward_seq_rport: Mutex::new(HashMap::new()),
            backward_stop_seq: AtomicU64::new(0),
            upload_inflight: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
        });

        let sup_inner = inner.clone();
        let sup_handle = tokio::spawn(async move {
            link::run_root_supervisor(sup_inner, passive_listener).await;
        });
        heartbeat::spawn_heartbeat_if_enabled(inner.clone());

        Ok(Self {
            inner,
            supervisor: Arc::new(sup_handle),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.inner.bound_local_addr.lock().unwrap()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ControllerEvent> {
        self.inner.events_tx.subscribe()
    }

    pub fn subscribe_root_online(&self) -> watch::Receiver<bool> {
        self.inner.root_online_tx.subscribe()
    }

    pub fn is_root_online(&self) -> bool {
        *self.inner.root_online_tx.borrow()
    }

    pub fn root_uuid(&self) -> Option<String> {
        self.inner.root_uuid.read().unwrap().clone()
    }

    pub fn topology_snapshot(&self) -> Topology {
        self.inner.topology.read().unwrap().clone()
    }

    pub fn node_uuid_by_id(&self, id_num: usize) -> Option<String> {
        self.inner
            .topology
            .read()
            .unwrap()
            .uuid_for_id(id_num)
            .map(str::to_string)
    }

    pub fn node_id_by_uuid(&self, uuid: &str) -> Option<usize> {
        self.inner.topology.read().unwrap().id_for_uuid(uuid)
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

    pub async fn listen(&self, node_uuid: &str, method: u16, addr: &str) -> anyhow::Result<()> {
        let final_addr = if method == 0 {
            parse_listen_addr(addr)
                .map_err(|_| anyhow::anyhow!("invalid listen address {addr}"))?
                .0
        } else {
            String::new()
        };
        let rx = self.inner.listen_acks.register(node_uuid);
        self.inner
            .send_to_node(
                node_uuid,
                &Message::ListenReq {
                    method,
                    addr: final_addr,
                },
            )
            .await?;
        let ok = match timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(v)) => v,
            _ => {
                self.inner.listen_acks.cancel(node_uuid);
                false
            }
        };
        if !ok {
            if method == 0 {
                anyhow::bail!("Node cannot listen on {addr}");
            } else {
                anyhow::bail!(
                    "Node cannot reusing port; node was not started with matching --rehost/--report"
                );
            }
        }
        Ok(())
    }

    pub async fn connect_node(&self, node_uuid: &str, addr: &str) -> anyhow::Result<()> {
        let (normal, _) = parse_listen_addr(addr)
            .map_err(|_| anyhow::anyhow!("invalid target node address {addr}"))?;
        let rx = self.inner.connect_acks.register(node_uuid);
        self.inner
            .send_to_node(node_uuid, &Message::ConnectStart { addr: normal })
            .await?;
        let ok = match timeout(Duration::from_secs(35), rx).await {
            Ok(Ok(v)) => v,
            _ => {
                self.inner.connect_acks.cancel(node_uuid);
                false
            }
        };
        if !ok {
            anyhow::bail!("Cannot connect to node {addr}");
        }
        Ok(())
    }

    pub async fn socks_start(
        &self,
        node_uuid: &str,
        bind_spec: &str,
        username: &str,
        password: &str,
    ) -> anyhow::Result<SocketAddr> {
        socks::start_socks(&self.inner, node_uuid, bind_spec, username, password).await
    }

    pub async fn socks_stop(&self, node_uuid: &str) -> anyhow::Result<bool> {
        socks::stop_socks(&self.inner, node_uuid).await
    }

    pub async fn shell_start(
        &self,
        node_uuid: &str,
    ) -> anyhow::Result<crate::services::session::InteractiveSessionHandle> {
        crate::services::session::start_shell(&self.inner, node_uuid).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn ssh_start(
        &self,
        node_uuid: &str,
        method: u16,
        addr: &str,
        username: &str,
        password: &str,
        key_path: Option<&str>,
    ) -> anyhow::Result<crate::services::session::InteractiveSessionHandle> {
        let certificate = match method {
            0 => Vec::new(),
            1 => {
                let kp = key_path.ok_or_else(|| {
                    anyhow::anyhow!("private key path required for certificate auth")
                })?;
                tokio::fs::read(kp)
                    .await
                    .with_context(|| format!("failed to read private key file {kp}"))?
            }
            _ => anyhow::bail!("ssh method must be 0 (password) or 1 (certificate)"),
        };
        crate::services::session::start_ssh(
            &self.inner,
            node_uuid,
            method,
            addr,
            username,
            password,
            certificate,
        )
        .await
    }

    pub fn socks_info(&self, node_uuid: &str) -> Option<SocksServiceInfo> {
        socks::socks_info(&self.inner, node_uuid)
    }

    pub fn all_socks_services(&self) -> Vec<SocksServiceInfo> {
        socks::all_socks_services(&self.inner)
    }

    pub async fn forward_start(
        &self,
        node_uuid: &str,
        local_bind_spec: &str,
        remote_addr: &str,
    ) -> anyhow::Result<SocketAddr> {
        crate::services::forward::start_forward(
            &self.inner,
            node_uuid,
            local_bind_spec,
            remote_addr,
        )
        .await
    }

    pub async fn forward_stop(&self, node_uuid: &str, choice: usize) -> anyhow::Result<usize> {
        crate::services::forward::stop_forward(&self.inner, node_uuid, choice).await
    }

    pub fn forward_info(&self, node_uuid: &str) -> Vec<ForwardServiceInfo> {
        crate::services::forward::forward_info(&self.inner, node_uuid)
    }

    pub fn all_forward_services(&self) -> Vec<ForwardServiceInfo> {
        crate::services::forward::all_forward_services(&self.inner)
    }

    /// `lport` = local target port on controller machine; `rport` = port opened on remote node.
    pub async fn backward_start(
        &self,
        node_uuid: &str,
        lport: &str,
        rport: &str,
    ) -> anyhow::Result<()> {
        crate::services::backward::start_backward(&self.inner, node_uuid, lport, rport).await
    }

    pub async fn backward_stop(
        &self,
        node_uuid: &str,
        choice: usize,
        rport: Option<String>,
    ) -> anyhow::Result<usize> {
        crate::services::backward::stop_backward(&self.inner, node_uuid, choice, rport).await
    }

    pub fn backward_info(&self, node_uuid: &str) -> Vec<BackwardServiceInfo> {
        crate::services::backward::backward_info(&self.inner, node_uuid)
    }

    pub fn all_backward_services(&self) -> Vec<BackwardServiceInfo> {
        crate::services::backward::all_backward_services(&self.inner)
    }

    pub fn node_status(&self, node_uuid: &str) -> NodeStatusReport {
        NodeStatusReport {
            socks: self.socks_info(node_uuid),
            forwards: self.forward_info(node_uuid),
            backwards: self.backward_info(node_uuid),
        }
    }

    pub fn active_stream_counts(&self) -> (usize, usize, usize) {
        (
            self.inner.socks_tcp_mux.active_count(),
            self.inner.forward_mux.active_count(),
            self.inner.backward_mux.active_count(),
        )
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

        let certificate = match method {
            0 => Vec::new(),
            1 => {
                let kp = key_path.ok_or_else(|| {
                    anyhow::anyhow!("private key path required for certificate auth")
                })?;
                tokio::fs::read(kp)
                    .await
                    .with_context(|| format!("failed to read private key file {kp}"))?
            }
            _ => anyhow::bail!("sshtunnel auth method must be 0 (password) or 1 (certificate)"),
        };

        let rx = self.inner.sshtunnel_acks.register(node_uuid);
        self.inner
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
            .await?;
        let ok = match timeout(Duration::from_secs(45), rx).await {
            Ok(Ok(v)) => v,
            _ => {
                self.inner.sshtunnel_acks.cancel(node_uuid);
                false
            }
        };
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
        self.inner
            .topology
            .write()
            .unwrap()
            .update_memo(node_uuid, memo.to_string());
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

    pub async fn shutdown_node(&self, node_uuid: &str) -> anyhow::Result<()> {
        self.inner
            .send_to_node(node_uuid, &Message::Shutdown { ok: 1 })
            .await
    }

    pub fn force_disconnect_root(&self) {
        self.inner.link_drop_tx.send_modify(|g| *g += 1);
        if let Some(tx) = self.inner.upstream() {
            tx.abort_writer();
        }
    }

    pub fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        self.inner.link_drop_tx.send_modify(|g| *g += 1);
        if let Some(tx) = self.inner.upstream() {
            tx.abort_writer();
        }
        self.inner.bump_epoch();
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
