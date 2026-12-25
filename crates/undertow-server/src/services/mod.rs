use std::collections::HashSet;
use std::sync::Arc;

use crate::app::ControllerInner;

pub mod backward;
pub mod common;
pub mod file;
pub mod forward;
pub mod session;
pub mod socks;

/// Stops local controller listeners/bridges tied to `node_uuid` (called on node offline and cleanup).
pub async fn cleanup_node_services(inner: &Arc<ControllerInner>, node_uuid: &str) {
    let _ = socks::stop_socks_inner(inner, node_uuid).await;
    let _ = forward::stop_forward_inner(inner, node_uuid, 0).await;
    backward::cleanup_node_backward(inner, node_uuid);
    file::cleanup_files_for_node(inner, node_uuid);
    session::cleanup_sessions_for_node(inner, node_uuid);

    inner.listen_acks.cancel(node_uuid);
    inner.connect_acks.cancel(node_uuid);
    inner.forward_test_acks.cancel(node_uuid);
    inner.socks_ready_acks.cancel(node_uuid);
    inner.backward_test_acks.cancel(node_uuid);
    inner.sshtunnel_acks.cancel(node_uuid);
    inner.upload_stat_acks.cancel(node_uuid);

    inner.bump_epoch();
}

/// Tears down every local service and active stream on controller (invoked when root link drops).
pub async fn cleanup_all_services(inner: &Arc<ControllerInner>) {
    let mut nodes: HashSet<String> = inner
        .socks_services
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    nodes.extend(inner.forward_services.lock().unwrap().keys().cloned());
    nodes.extend(inner.backward_services.lock().unwrap().keys().cloned());
    nodes.extend(
        inner
            .topology
            .read()
            .unwrap()
            .iter_nodes()
            .map(|n| n.uuid.clone()),
    );
    nodes.extend(inner.shell_sessions.lock().unwrap().keys().cloned());
    nodes.extend(inner.ssh_sessions.lock().unwrap().keys().cloned());

    for u in nodes {
        cleanup_node_services(inner, &u).await;
    }

    let udp_relays: Vec<_> = inner
        .socks_udp_relays
        .lock()
        .unwrap()
        .drain()
        .map(|(_, e)| e)
        .collect();
    for relay in udp_relays {
        relay.abort.abort();
    }
    inner.socks_seq_owner.lock().unwrap().clear();
    inner.socks_seq_local_ip.lock().unwrap().clear();
    inner.backward_seq_rport.lock().unwrap().clear();

    inner.fin_tracker.clear();
    inner.socks_tcp_mux.clear_all();
    inner.forward_mux.clear_all();
    inner.backward_mux.clear_all();

    inner.listen_acks.clear();
    inner.connect_acks.clear();
    inner.forward_test_acks.clear();
    inner.socks_ready_acks.clear();
    inner.backward_test_acks.clear();
    inner.sshtunnel_acks.clear();
    inner.upload_stat_acks.clear();
    inner.shell_acks.clear();
    inner.ssh_acks.clear();
    inner.upload_inflight.lock().unwrap().clear();
    file::cleanup_all_files(inner);

    inner.bump_epoch();
}
