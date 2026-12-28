//! Controller-side L3 TUN virtual NIC manager (Ligolo-ng style, zero node privileges).

#[cfg(feature = "tun")]
mod os_tun;
pub mod routes;
#[cfg(feature = "tun")]
pub mod stack;
#[cfg(feature = "tun")]
pub mod udp;

#[cfg(feature = "tun")]
use std::collections::HashMap;
#[cfg(feature = "tun")]
use std::net::Ipv4Addr;
#[cfg(feature = "tun")]
use std::sync::Mutex;
use std::sync::Arc;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
#[cfg(feature = "tun")]
use tokio::sync::watch;

use crate::app::ControllerInner;
#[cfg(feature = "tun")]
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};

pub use routes::{TunRouteSpec, TunRouteTarget, TunRouteView};
#[cfg(feature = "tun")]
pub use stack::PacketBridge;
#[cfg(feature = "tun")]
pub use udp::build_ipv4_udp_packet;

#[cfg(feature = "tun")]
use os_tun::{open_os_tun, validate_iface_name, OsTunHandle};
#[cfg(feature = "tun")]
use routes::TunRouteTable;
#[cfg(feature = "tun")]
use stack::{run_tun_stack, TunMetrics};

#[cfg(feature = "tun")]
const MAX_TUN_INTERFACES: usize = 8;

fn default_tun_cidr() -> String {
    "10.254.0.1/24".to_string()
}

fn default_mtu() -> u16 {
    1500
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunInterfaceSpec {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_tun_cidr")]
    pub cidr: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub routes: Vec<TunRouteSpec>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunInterfaceView {
    pub name: String,
    pub cidr: String,
    pub mtu: u16,
    pub virtual_only: bool,
    pub routes: Vec<TunRouteView>,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub active_tcp: u64,
    pub total_tcp: u64,
    pub active_udp: u64,
    pub acl_denied: u64,
    pub unrouted_drops: u64,
}

#[cfg(feature = "tun")]
struct ManagedTun {
    name: String,
    cidr: String,
    mtu: u16,
    virtual_only: bool,
    routes: Arc<TunRouteTable>,
    metrics: Arc<TunMetrics>,
    stop_tx: watch::Sender<bool>,
    stack_task: tokio::task::JoinHandle<()>,
    _os_handle: Option<OsTunHandle>,
}

#[cfg(feature = "tun")]
impl Drop for ManagedTun {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.stack_task.abort();
    }
}

#[derive(Default)]
pub(crate) struct TunRegistry {
    op_lock: tokio::sync::Mutex<()>,
    #[cfg(feature = "tun")]
    ifaces: Mutex<HashMap<String, ManagedTun>>,
}

#[cfg(feature = "tun")]
fn parse_iface_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8, String)> {
    let s = raw.trim();
    let (ip_s, pref_s) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid TUN CIDR {raw:?}: expected ipv4/prefix"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid TUN IPv4 address {ip_s:?}"))?;
    let prefix: u8 = pref_s
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid TUN prefix {pref_s:?}"))?;
    if !(8..=30).contains(&prefix) {
        bail!("TUN interface prefix must be between /8 and /30 (got /{prefix})");
    }
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        bail!("TUN interface IP {ip} cannot be unspecified, multicast, or broadcast");
    }
    Ok((ip, prefix, format!("{ip}/{prefix}")))
}

#[cfg(feature = "tun")]
impl TunRegistry {
    pub fn list_views(&self) -> Vec<TunInterfaceView> {
        use std::sync::atomic::Ordering;
        let g = self.ifaces.lock().unwrap();
        let mut out: Vec<TunInterfaceView> = g
            .values()
            .map(|m| TunInterfaceView {
                name: m.name.clone(),
                cidr: m.cidr.clone(),
                mtu: m.mtu,
                virtual_only: m.virtual_only,
                routes: m.routes.list_views(),
                rx_packets: m.metrics.rx_packets.load(Ordering::Relaxed),
                tx_packets: m.metrics.tx_packets.load(Ordering::Relaxed),
                rx_bytes: m.metrics.rx_bytes.load(Ordering::Relaxed),
                tx_bytes: m.metrics.tx_bytes.load(Ordering::Relaxed),
                active_tcp: m.metrics.active_tcp.load(Ordering::Relaxed),
                total_tcp: m.metrics.total_tcp.load(Ordering::Relaxed),
                active_udp: m.metrics.active_udp.load(Ordering::Relaxed),
                acl_denied: m.metrics.acl_denied.load(Ordering::Relaxed),
                unrouted_drops: m.metrics.unrouted_drops.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn add_route(&self, iface_name: &str, spec: TunRouteSpec) -> Result<TunRouteView> {
        let g = self.ifaces.lock().unwrap();
        let m = g
            .get(iface_name)
            .ok_or_else(|| anyhow::anyhow!("TUN interface {iface_name:?} not found"))?;
        m.routes.add_route(spec).map_err(anyhow::Error::msg)
    }

    pub fn remove_route(&self, iface_name: &str, route_id: &str) -> Result<bool> {
        let g = self.ifaces.lock().unwrap();
        let m = g
            .get(iface_name)
            .ok_or_else(|| anyhow::anyhow!("TUN interface {iface_name:?} not found"))?;
        Ok(m.routes.remove_route(route_id))
    }
}

#[cfg(not(feature = "tun"))]
impl TunRegistry {
    pub fn list_views(&self) -> Vec<TunInterfaceView> {
        Vec::new()
    }
    pub fn add_route(&self, _iface_name: &str, _spec: TunRouteSpec) -> Result<TunRouteView> {
        bail!("TUN feature is disabled in this build")
    }
    pub fn remove_route(&self, _iface_name: &str, _route_id: &str) -> Result<bool> {
        bail!("TUN feature is disabled in this build")
    }
}

#[cfg(feature = "tun")]
pub(crate) async fn create_os_tun(
    inner: &Arc<ControllerInner>,
    spec: TunInterfaceSpec,
) -> Result<TunInterfaceView> {
    let _op = inner.tun.op_lock.lock().await;
    let req_name = validate_iface_name(&spec.name)?;
    let (local_ip, prefix, cidr_norm) = parse_iface_ipv4_cidr(&spec.cidr)?;
    let mtu = spec.mtu.clamp(576, 9000);
    {
        let g = inner.tun.ifaces.lock().unwrap();
        if g.len() >= MAX_TUN_INTERFACES {
            bail!("TUN interface limit ({MAX_TUN_INTERFACES}) reached");
        }
        if let Some(ref n) = req_name {
            if g.contains_key(n) {
                bail!("TUN interface {n:?} already exists");
            }
        }
    }

    let routes = Arc::new(TunRouteTable::default());
    for r in spec.routes {
        routes.add_route(r).map_err(anyhow::Error::msg)?;
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let (os_handle, bridge) = open_os_tun(
        req_name.as_deref(),
        local_ip,
        prefix,
        mtu,
        stop_rx.clone(),
    )?;
    let actual_name = os_handle.actual_name.clone();
    {
        let g = inner.tun.ifaces.lock().unwrap();
        if g.contains_key(&actual_name) {
            let _ = stop_tx.send(true);
            drop(os_handle);
            bail!("TUN interface {actual_name:?} already exists");
        }
    }
    let metrics = Arc::new(TunMetrics::default());

    let stack_task = tokio::spawn(run_tun_stack(
        inner.clone(),
        actual_name.clone(),
        local_ip,
        prefix,
        mtu,
        routes.clone(),
        bridge,
        metrics.clone(),
        stop_rx,
    ));

    inner.tun.ifaces.lock().unwrap().insert(
        actual_name.clone(),
        ManagedTun {
            name: actual_name.clone(),
            cidr: cidr_norm.clone(),
            mtu,
            virtual_only: false,
            routes,
            metrics,
            stop_tx,
            stack_task,
            _os_handle: Some(os_handle),
        },
    );
    inner.bump_epoch();
    inner.audit_event(
        AuditEvent::new(AuditAction::TunnelOpened, AuditOutcome::Success)
            .with_subject(&actual_name)
            .with_detail(&format!("tun_os_created cidr={cidr_norm} mtu={mtu}")),
    );
    let view = inner
        .tun
        .list_views()
        .into_iter()
        .find(|v| v.name == actual_name)
        .unwrap();
    Ok(view)
}

/// Creates a rootless in-memory virtual TUN interface attached to `bridge` (for tests & embedded callers).
#[cfg(feature = "tun")]
pub(crate) async fn create_virtual_tun(
    inner: &Arc<ControllerInner>,
    spec: TunInterfaceSpec,
    bridge: PacketBridge,
) -> Result<TunInterfaceView> {
    let _op = inner.tun.op_lock.lock().await;
    let name = validate_iface_name(&spec.name)?.unwrap_or_else(|| "vtun0".to_string());
    let (local_ip, prefix, cidr_norm) = parse_iface_ipv4_cidr(&spec.cidr)?;
    let mtu = spec.mtu.clamp(576, 9000);
    {
        let g = inner.tun.ifaces.lock().unwrap();
        if g.len() >= MAX_TUN_INTERFACES {
            bail!("TUN interface limit ({MAX_TUN_INTERFACES}) reached");
        }
        if g.contains_key(&name) {
            bail!("TUN interface {name:?} already exists");
        }
    }

    let routes = Arc::new(TunRouteTable::default());
    for r in spec.routes {
        routes.add_route(r).map_err(anyhow::Error::msg)?;
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let metrics = Arc::new(TunMetrics::default());

    let stack_task = tokio::spawn(run_tun_stack(
        inner.clone(),
        name.clone(),
        local_ip,
        prefix,
        mtu,
        routes.clone(),
        bridge,
        metrics.clone(),
        stop_rx,
    ));

    inner.tun.ifaces.lock().unwrap().insert(
        name.clone(),
        ManagedTun {
            name: name.clone(),
            cidr: cidr_norm,
            mtu,
            virtual_only: true,
            routes,
            metrics,
            stop_tx,
            stack_task,
            _os_handle: None,
        },
    );
    inner.bump_epoch();
    let view = inner
        .tun
        .list_views()
        .into_iter()
        .find(|v| v.name == name)
        .unwrap();
    Ok(view)
}

#[cfg(not(feature = "tun"))]
pub(crate) async fn create_os_tun(
    _inner: &Arc<ControllerInner>,
    _spec: TunInterfaceSpec,
) -> Result<TunInterfaceView> {
    bail!("TUN feature is disabled in this build")
}

pub(crate) async fn delete_tun(inner: &Arc<ControllerInner>, name: &str) -> Result<bool> {
    let _op = inner.tun.op_lock.lock().await;
    #[cfg(feature = "tun")]
    {
        let removed = inner.tun.ifaces.lock().unwrap().remove(name);
        let Some(mut managed) = removed else {
            return Ok(false);
        };
        let _ = managed.stop_tx.send(true);
        let abort = managed.stack_task.abort_handle();
        if tokio::time::timeout(std::time::Duration::from_secs(2), &mut managed.stack_task)
            .await
            .is_err()
        {
            abort.abort();
        }
        drop(managed);
        inner.bump_epoch();
        inner.audit_event(
            AuditEvent::new(AuditAction::TunnelClosed, AuditOutcome::Success)
                .with_subject(name)
                .with_detail("tun_deleted"),
        );
        Ok(true)
    }
    #[cfg(not(feature = "tun"))]
    {
        let _ = (inner, name);
        Ok(false)
    }
}

pub(crate) async fn stop_all_tuns(inner: &ControllerInner) {
    let _op = inner.tun.op_lock.lock().await;
    #[cfg(feature = "tun")]
    {
        let drained: Vec<ManagedTun> = {
            let mut g = inner.tun.ifaces.lock().unwrap();
            g.drain().map(|(_, m)| m).collect()
        };
        for mut managed in drained {
            let _ = managed.stop_tx.send(true);
            let abort = managed.stack_task.abort_handle();
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut managed.stack_task)
                .await
                .is_err()
            {
                abort.abort();
            }
            drop(managed);
        }
    }
    #[cfg(not(feature = "tun"))]
    {
        let _ = inner;
    }
}
