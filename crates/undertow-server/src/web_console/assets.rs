//! Embedded static asset serving (zero external CDN, zero inline scripts/styles).

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

pub const LOGIN_HTML: &str = include_str!("assets/login.html");
pub const LOGIN_FAIL_HTML: &str = include_str!("assets/login_fail.html");
pub const INDEX_HTML: &str = include_str!("assets/index.html");
pub const STYLE_CSS: &str = include_str!("assets/style.css");
pub const APP_JS: &str = include_str!("assets/app.js");
pub const VIEW_TOPOLOGY_JS: &str = include_str!("assets/view_topology.js");
pub const VIEW_MAPPINGS_JS: &str = include_str!("assets/view_mappings.js");
pub const VIEW_FILES_JS: &str = include_str!("assets/view_files.js");
pub const VIEW_SECURITY_JS: &str = include_str!("assets/view_security.js");
pub const VIEW_TERMINAL_JS: &str = include_str!("assets/view_terminal.js");

fn static_resp(status: StatusCode, content_type: &'static str, body: &'static str) -> Response {
    (status, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

pub async fn get_login() -> Response {
    static_resp(StatusCode::OK, "text/html; charset=utf-8", LOGIN_HTML)
}

pub fn login_fail_response() -> Response {
    static_resp(
        StatusCode::UNAUTHORIZED,
        "text/html; charset=utf-8",
        LOGIN_FAIL_HTML,
    )
}

pub fn index_response() -> Response {
    static_resp(StatusCode::OK, "text/html; charset=utf-8", INDEX_HTML)
}

pub async fn get_style_css() -> Response {
    static_resp(StatusCode::OK, "text/css; charset=utf-8", STYLE_CSS)
}

pub async fn get_app_js() -> Response {
    static_resp(
        StatusCode::OK,
        "application/javascript; charset=utf-8",
        APP_JS,
    )
}

pub async fn get_view_js(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    let body = match name.as_str() {
        "topology.js" => VIEW_TOPOLOGY_JS,
        "mappings.js" => VIEW_MAPPINGS_JS,
        "files.js" => VIEW_FILES_JS,
        "security.js" => VIEW_SECURITY_JS,
        "terminal.js" => VIEW_TERMINAL_JS,
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    static_resp(StatusCode::OK, "application/javascript; charset=utf-8", body)
}
