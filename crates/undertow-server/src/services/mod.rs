use std::collections::HashSet;
use std::sync::Arc;

use crate::app::ControllerInner;

pub mod allowlist;
pub mod backward;
pub mod common;
pub mod desired_cascades;
pub mod desired_tunnels;
pub mod file;
pub mod forward;
pub mod ha_sync;
pub mod http_proxy;
pub mod listeners;
pub mod node_bins;
pub mod proxy_accounts;
pub mod proxy_acl;
pub mod proxy_pool;
pub mod session;
pub mod socks;
pub mod telemetry;
pub mod tun;
pub mod webhooks;

/// Stops local controller listeners/bridges tied to `node_uuid` (called on node offline and cleanup).
pub(crate) async fn cleanup_node_services(inner: &Arc<ControllerInner>, node_uuid: &str) {
    cleanup_node_services_ref(inner, node_uuid).await;
}

pub(crate) async fn cleanup_node_services_ref(inner: &ControllerInner, node_uuid: &str) {
    let _ = socks::stop_socks_inner(inner, node_uuid).await;
    inner.socks.clear_node_wire_creds(node_uuid);
    inner.socks_tcp_mux.remove_by_node(node_uuid);
    let _ = forward::stop_forward_inner(inner, node_uuid, 0).await;
    backward::cleanup_node_backward(inner, node_uuid);
    inner.desired_tunnels.mark_node_offline(node_uuid);
    inner.desired_cascades.mark_node_offline(node_uuid);
    file::cleanup_files_for_node(inner, node_uuid);
    session::cleanup_sessions_for_node(inner, node_uuid);
    inner.acks.cancel_node(node_uuid);
    inner.rtt.remove(node_uuid);
    inner.bump_epoch();
}

/// Tears down every local service and active stream on controller (invoked when root link drops).
pub(crate) async fn cleanup_all_services(inner: &Arc<ControllerInner>) {
    let mut nodes: HashSet<String> = inner.socks.active_nodes().into_iter().collect();
    nodes.extend(inner.forwards.active_nodes());
    nodes.extend(inner.backwards.active_nodes());
    nodes.extend(inner.topology_node_uuids());
    nodes.extend(inner.sessions.active_nodes());

    for u in nodes {
        cleanup_node_services(inner, &u).await;
    }
    proxy_pool::stop_all_pools(inner).await;
    tun::stop_all_tuns(inner).await;

    inner.socks.clear_all_relays_and_seqs();
    inner.backwards.clear_seqs();

    inner.fin_tracker.clear();
    inner.socks_tcp_mux.clear_all();
    inner.forward_mux.clear_all();
    inner.backward_mux.clear_all();

    inner.acks.clear_all();
    file::cleanup_all_files(inner);

    inner.bump_epoch();
}
