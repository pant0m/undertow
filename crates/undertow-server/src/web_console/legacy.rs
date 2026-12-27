//! Backward-compatible `/api/status`, `/api/nodes`, `/api/tunnels` endpoints and read-only guard.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

pub async fn get_legacy_status(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    Ok(Json(json!({
        "read_only": !st.mode.allows_manage(),
        "mode": st.mode.as_str(),
        "server_pubkey": st.controller.server_pubkey_hex(),
        "node_count": topo.iter_nodes().count(),
        "roots": topo.root_uuids(),
    })))
}

pub async fn get_legacy_nodes(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let topo = st.controller.topology_snapshot();
    let nodes: Vec<Value> = topo
        .iter_nodes()
        .map(|n| {
            json!({
                "id": n.id_num,
                "uuid": n.uuid,
                "parent_uuid": n.parent_uuid,
                "ip": n.current_ip,
                "user": n.current_user,
                "hostname": n.current_hostname,
                "memo": n.memo,
            })
        })
        .collect();
    Ok(Json(json!({ "nodes": nodes })))
}

pub async fn get_legacy_tunnels(
    State(st): State<SharedWebState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _p = st.authenticate_read(&headers, false)?;
    let socks: Vec<Value> = st
        .controller
        .all_socks_services()
        .into_iter()
        .map(|s| {
            json!({
                "node_uuid": s.node_uuid,
                "listen_addr": s.listen_addr.to_string(),
                "active_conns": s.active_conns,
            })
        })
        .collect();
    let forwards: Vec<Value> = st
        .controller
        .all_forward_services()
        .into_iter()
        .map(|f| {
            json!({
                "node_uuid": f.node_uuid,
                "local_addr": f.local_addr.to_string(),
                "remote_addr": f.remote_addr,
                "active_conns": f.active_conns,
            })
        })
        .collect();
    let backwards: Vec<Value> = st
        .controller
        .all_backward_services()
        .into_iter()
        .map(|b| {
            json!({
                "node_uuid": b.node_uuid,
                "rport": b.rport,
                "lport": b.lport,
                "active_conns": b.active_conns,
            })
        })
        .collect();
    Ok(Json(json!({
        "socks": socks,
        "forwards": forwards,
        "backwards": backwards,
    })))
}
