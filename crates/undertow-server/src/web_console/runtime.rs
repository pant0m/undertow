//! HTTP/1.1 + optional TLS server runtime, Host/security-header middleware, and router assembly.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::web_console::api_allowlist::PeerAddrExt;
use crate::web_console::error::ApiError;
use crate::web_console::origin::apply_security_headers;
use crate::web_console::state::SharedWebState;
use crate::web_console::{
    api_accounts, api_allowlist, api_cascade, api_files, api_fleet, api_ha, api_listeners,
    api_memo, api_operators, api_pools, api_read, api_revocations, api_telemetry, api_terminal, api_tun,
    api_tunnels, assets, auth, events, legacy,
};

pub fn build_router(state: SharedWebState) -> Router {
    let mut router = Router::new()
        .route("/", get(auth::get_root))
        .route("/login", get(assets::get_login).post(auth::post_login))
        .route("/style.css", get(assets::get_style_css))
        .route("/app.js", get(assets::get_app_js))
        .route("/views/{name}", get(assets::get_view_js))
        // Legacy compatible endpoints
        .route("/api/status", get(legacy::get_legacy_status))
        .route("/api/nodes", get(legacy::get_legacy_nodes))
        .route("/api/tunnels", get(legacy::get_legacy_tunnels))
        // V4 SSE & session endpoints
        .route("/api/events", get(events::get_events))
        .route("/api/logout", post(auth::post_logout))
        .route("/api/v1/session", get(auth::get_session))
        // V4 Read projection endpoints
        .route("/metrics", get(api_telemetry::get_prometheus_metrics))
        .route(
            "/api/v1/telemetry/series",
            get(api_telemetry::get_telemetry_series),
        )
        .route(
            "/api/v1/webhooks",
            get(api_telemetry::get_webhooks).post(api_telemetry::post_create_webhook),
        )
        .route(
            "/api/v1/webhooks/{id}",
            patch(api_telemetry::patch_webhook).delete(api_telemetry::delete_webhook),
        )
        .route(
            "/api/v1/webhooks/{id}/test",
            post(api_telemetry::post_test_webhook),
        )
        // P3-D Named Operator Account & Token Rotation Management (Admin only)
        .route(
            "/api/v1/operators",
            get(api_operators::get_operators).post(api_operators::post_create_operator),
        )
        .route(
            "/api/v1/operators/{name}/rotate",
            post(api_operators::post_rotate_operator),
        )
        .route(
            "/api/v1/operators/{name}",
            delete(api_operators::delete_operator),
        )
        .route("/api/v1/snapshot", get(api_read::get_snapshot))
        .route("/api/v1/nodes", get(api_read::get_nodes))
        .route("/api/v1/nodes/{id}", get(api_read::get_node_detail))
        .route("/api/v1/tunnels", get(api_read::get_tunnels))
        .route("/api/v1/fleet/summary", get(api_read::get_fleet_summary))
        .route("/api/v1/revocations", get(api_read::get_revocations))
        .route("/api/v1/audit", get(api_read::get_audit))
        // V4 Node Memo & Emergency Controls
        .route(
            "/api/v1/nodes/{id}/memo",
            get(api_memo::get_node_memo).put(api_memo::put_node_memo),
        )
        .route(
            "/api/v1/nodes/{id}/revocation",
            get(api_revocations::get_revocation_preview).put(api_revocations::put_revoke_node),
        )
        .route(
            "/api/v1/nodes/{id}/shutdown",
            post(api_revocations::post_shutdown_node),
        )
        // V4 Tunnels & Desired Tunnel Auto-Restore
        .route(
            "/api/v1/nodes/{id}/socks",
            post(api_tunnels::post_start_socks).delete(api_tunnels::delete_stop_socks),
        )
        .route(
            "/api/v1/nodes/{id}/forwards",
            post(api_tunnels::post_start_forward),
        )
        .route(
            "/api/v1/nodes/{id}/forwards/{choice}",
            delete(api_tunnels::delete_stop_forward),
        )
        .route(
            "/api/v1/nodes/{id}/backwards",
            post(api_tunnels::post_start_backward),
        )
        .route(
            "/api/v1/nodes/{id}/backwards/{choice}",
            delete(api_tunnels::delete_stop_backward),
        )
        .route(
            "/api/v1/desired-tunnels/{rule_id}",
            patch(api_tunnels::patch_desired_tunnel),
        )
        // V4 Cascade Child Node Management
        .route("/api/v1/nodes/{id}/listen", post(api_cascade::post_listen))
        .route("/api/v1/nodes/{id}/connect", post(api_cascade::post_connect))
        .route(
            "/api/v1/nodes/{id}/sshtunnel",
            post(api_cascade::post_sshtunnel),
        )
        .route(
            "/api/v1/desired-cascades/{rule_id}",
            delete(api_cascade::delete_desired_cascade),
        )
        // V4 Fleet Onboarding, Certs, Restore Grants, Snapshots & One-Time Delivery
        .route(
            "/api/v1/fleet/enroll-token",
            post(api_fleet::post_issue_enroll_token),
        )
        .route("/api/v1/fleet/issue-cert", post(api_fleet::post_issue_cert))
        .route(
            "/api/v1/fleet/restore-grant",
            post(api_fleet::post_issue_restore_grant),
        )
        .route(
            "/api/v1/fleet/snapshot/preview",
            post(api_fleet::post_preview_snapshot)
                .layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/api/v1/fleet/snapshot/import",
            post(api_fleet::post_import_snapshot)
                .layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/api/v1/fleet/snapshot/export",
            post(api_fleet::post_export_snapshot),
        )
        // P2 High-Availability (HA) Primary/Standby Sync & Promotion
        .route("/api/v1/ha/status", get(api_ha::get_ha_status))
        .route("/api/v1/ha/bundle", get(api_ha::get_ha_bundle))
        .route("/api/v1/ha/sync-now", post(api_ha::post_ha_sync_now))
        .route(
            "/api/v1/ha/apply-bundle",
            post(api_ha::post_ha_apply_bundle)
                .layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/ha/promote", post(api_ha::post_ha_promote))
        // V4.5 Dynamic Multi-Protocol Server Listeners, Active Dials & Proxy Destination ACL
        .route(
            "/api/v1/listeners",
            get(api_listeners::get_listeners).post(api_listeners::post_add_listener),
        )
        .route(
            "/api/v1/listeners/{id}",
            delete(api_listeners::delete_listener),
        )
        .route("/api/v1/dials", post(api_listeners::post_add_dial))
        .route("/api/v1/dials/{id}", delete(api_listeners::delete_dial))
        .route(
            "/api/v1/proxy-acl",
            get(api_listeners::get_proxy_acl).put(api_listeners::put_proxy_acl),
        )
        // P1 Multi-Node Proxy Pools & Smart Routing
        .route(
            "/api/v1/proxy-pools",
            get(api_pools::get_proxy_pools).post(api_pools::post_create_proxy_pool),
        )
        .route(
            "/api/v1/proxy-pools/{id}",
            delete(api_pools::delete_stop_proxy_pool),
        )
        // P2 Multi-Tenant Proxy Accounts & Quotas
        .route(
            "/api/v1/proxy-accounts",
            get(api_accounts::get_proxy_accounts).post(api_accounts::post_create_proxy_account),
        )
        .route(
            "/api/v1/proxy-accounts/policy",
            put(api_accounts::put_proxy_accounts_policy),
        )
        .route(
            "/api/v1/proxy-accounts/{id}",
            patch(api_accounts::patch_proxy_account).delete(api_accounts::delete_proxy_account),
        )
        .route(
            "/api/v1/proxy-accounts/{id}/reset-usage",
            post(api_accounts::post_reset_proxy_account_usage),
        )
        // P1 L3 TUN Virtual NIC & CIDR Transparent Routing
        .route(
            "/api/v1/tun",
            get(api_tun::get_tuns).post(api_tun::post_create_tun),
        )
        .route("/api/v1/tun/{name}", delete(api_tun::delete_tun))
        .route(
            "/api/v1/tun/{name}/routes",
            post(api_tun::post_add_tun_route),
        )
        .route(
            "/api/v1/tun/{name}/routes/{route_id}",
            delete(api_tun::delete_tun_route),
        )
        .route(
            "/api/v1/deliveries/{id}",
            get(api_fleet::get_one_time_delivery),
        )
        // V4 Controlled Staging File Transfers
        .route("/api/v1/jobs", get(api_files::get_jobs))
        .route(
            "/api/v1/nodes/{id}/files/upload",
            post(api_files::post_upload_to_node),
        )
        .route(
            "/api/v1/nodes/{id}/files/download",
            post(api_files::post_download_from_node),
        )
        .route(
            "/api/v1/jobs/{job_id}/download",
            get(api_files::get_job_download),
        )
        .route(
            "/api/v1/jobs/{job_id}/cancel",
            post(api_files::post_cancel_job),
        )
        // P3-B Hosted Node Binary Catalog & Direct Push to Online Node
        .route("/api/v1/node-bins", get(api_files::get_hosted_node_bins))
        .route(
            "/api/v1/nodes/{id}/push-binary",
            post(api_files::post_push_node_binary),
        )
        // V4 Isolated API-Key Dynamic IP Allowlist (curl knock + OpenResty stream check)
        .route(
            "/api/v1/allowlist/knock",
            post(api_allowlist::post_allowlist_knock),
        )
        .route(
            "/api/v1/allowlist/check",
            get(api_allowlist::get_allowlist_check),
        )
        .route("/api/v1/allowlist", get(api_allowlist::get_allowlist))
        .route(
            "/api/v1/allowlist/policy",
            put(api_allowlist::put_allowlist_policy),
        )
        .route(
            "/api/v1/allowlist/{ip}",
            delete(api_allowlist::delete_allowlist_ip),
        );
    // Independent exec switch: WebSocket terminal route is ONLY mounted when `--web-allow-exec` is active.
    if state.mode.allows_exec() {
        router = router.route(
            "/api/v1/nodes/{id}/terminal",
            get(api_terminal::ws_node_terminal),
        );
    }
    router
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_and_security_middleware,
        ))
        .with_state(state)
}

async fn host_and_security_middleware(
    State(st): State<SharedWebState>,
    req: Request,
    next: Next,
) -> Response {
    let is_https = st.origin.is_secure_transport();
    if !st.origin.host_allowed(req.headers()) {
        let mut resp = ApiError::forbidden("forbidden_host", "非法的 Host 头，已拒绝访问。")
            .into_response();
        apply_security_headers(&mut resp, is_https);
        return resp;
    }

    // Explicit read-only method gate in Monitor mode: every non-GET outside /login
    // (and isolated API-key knock when operators.toml is configured) returns 405!
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let allow_in_monitor = method == Method::GET
        || (method == Method::POST && path == "/login")
        || (method == Method::POST && path == "/api/v1/allowlist/knock" && st.operators.is_some());
    if !st.mode.allows_manage() && !allow_in_monitor {
        let mut resp = ApiError::read_only().into_response();
        apply_security_headers(&mut resp, is_https);
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_security_headers(&mut resp, is_https);
    resp
}

async fn fallback_handler(State(st): State<SharedWebState>, req: Request) -> Response {
    if req.method() != Method::GET {
        if !st.mode.allows_manage() {
            return ApiError::read_only().into_response();
        }
        return ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "不支持的请求方法。",
        )
        .into_response();
    }
    if req.uri().path().starts_with("/api/") {
        if st.authenticate_read(req.headers(), false).is_err() {
            return ApiError::unauthorized("请先登录。").into_response();
        }
        return ApiError::not_found("接口不存在。").into_response();
    }
    ApiError::not_found("页面不存在。").into_response()
}

pub fn spawn_http_server(
    listener: TcpListener,
    router: Router,
    state: SharedWebState,
    tls_acceptor: Option<TlsAcceptor>,
) -> JoinHandle<()> {
    let ctrl = state.controller.clone();
    tokio::spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(256));
        loop {
            tokio::select! {
                _ = ctrl.wait_until_shutdown() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let app = router.clone();
                    let acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let svc = TowerToHyperService::new(app.map_request(move |r: hyper::Request<hyper::body::Incoming>| {
                            let mut ax_req = r.map(axum::body::Body::new);
                            ax_req.extensions_mut().insert(PeerAddrExt(peer));
                            ax_req
                        }));
                        let mut builder = http1::Builder::new();
                        builder
                            .timer(TokioTimer::new())
                            .title_case_headers(true)
                            .header_read_timeout(Duration::from_secs(10))
                            .keep_alive(true);
                        if let Some(acc) = acceptor {
                            if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                acc.accept(stream),
                            )
                            .await
                            {
                                let io = TokioIo::new(tls_stream);
                                let _ = builder.serve_connection(io, svc).with_upgrades().await;
                            }
                        } else {
                            let io = TokioIo::new(stream);
                            let _ = builder.serve_connection(io, svc).with_upgrades().await;
                        }
                    });
                }
            }
        }
    })
}
