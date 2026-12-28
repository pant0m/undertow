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
    static_resp(
        StatusCode::OK,
        "application/javascript; charset=utf-8",
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn embedded_assets_obey_strict_csp_and_no_forced_reflow() {
        let htmls = [
            ("login.html", LOGIN_HTML),
            ("login_fail.html", LOGIN_FAIL_HTML),
            ("index.html", INDEX_HTML),
        ];
        for (name, src) in htmls {
            assert!(
                !src.contains("style="),
                "{name} must not contain inline style="
            );
            assert!(
                !src.contains("onclick=") && !src.contains("onerror="),
                "{name} must not contain inline event handlers"
            );
            assert!(
                !src.contains("<script>"),
                "{name} must not contain inline <script>"
            );
            assert!(
                !src.contains("http://") && !src.contains("https://"),
                "{name} must not reference external CDNs"
            );
        }

        let scripts = [
            ("app.js", APP_JS),
            ("view_topology.js", VIEW_TOPOLOGY_JS),
            ("view_mappings.js", VIEW_MAPPINGS_JS),
            ("view_files.js", VIEW_FILES_JS),
            ("view_security.js", VIEW_SECURITY_JS),
            ("view_terminal.js", VIEW_TERMINAL_JS),
        ];
        for (name, src) in scripts {
            assert!(
                !src.contains("style="),
                "{name} must not emit inline style= attributes"
            );
            assert!(
                !src.contains("onclick="),
                "{name} must not emit inline onclick= attributes"
            );
            assert!(
                !src.contains("javascript:"),
                "{name} must not contain javascript: URIs"
            );
            assert!(
                !src.lines().any(|l| l.contains("void ")
                    && (l.contains("offsetWidth") || l.contains("offsetHeight"))),
                "{name} must not force synchronous layout reflow via void *.offsetWidth"
            );
        }
    }

    #[test]
    fn style_css_dark_tokens_match_and_a11y_rules_present() {
        fn parse_vars(block: &str) -> BTreeMap<&str, &str> {
            let mut map = BTreeMap::new();
            for decl in block.split(';') {
                let decl = decl.trim();
                if let Some((k, v)) = decl.split_once(':') {
                    let k = k.trim();
                    if k.starts_with("--") {
                        map.insert(k, v.trim());
                    }
                }
            }
            map
        }

        let media_marker = "@media(prefers-color-scheme:dark)";
        let media_start = STYLE_CSS
            .find(media_marker)
            .expect("media dark block present");
        let media_sub = &STYLE_CSS[media_start..];
        let inner_open = media_sub
            .find(":root:not([data-theme=\"light\"]){")
            .expect("media dark selector present")
            + ":root:not([data-theme=\"light\"]){".len();
        let inner_end = media_sub[inner_open..].find('}').expect("media dark close") + inner_open;
        let media_vars = parse_vars(&media_sub[inner_open..inner_end]);

        let explicit_marker = ":root[data-theme=\"dark\"]{";
        let explicit_start = STYLE_CSS
            .find(explicit_marker)
            .expect("explicit dark block present")
            + explicit_marker.len();
        let explicit_end = STYLE_CSS[explicit_start..]
            .find('}')
            .expect("explicit dark close")
            + explicit_start;
        let explicit_vars = parse_vars(&STYLE_CSS[explicit_start..explicit_end]);

        assert!(
            media_vars.len() >= 40,
            "expected complete dark palette variables, found {}",
            media_vars.len()
        );
        assert_eq!(
            media_vars, explicit_vars,
            "prefers-color-scheme:dark and [data-theme=dark] CSS custom properties drifted"
        );
        assert!(STYLE_CSS.contains("@media(prefers-reduced-motion:reduce)"));
        assert!(STYLE_CSS.contains("@media(forced-colors:active)"));

        // Ensure every @keyframes rule is referenced somewhere in style.css.
        for chunk in STYLE_CSS.split("@keyframes ").skip(1) {
            if let Some(name) = chunk.split('{').next().map(str::trim) {
                let occurrences = STYLE_CSS.matches(name).count();
                assert!(
                    occurrences >= 2,
                    "unused @keyframes {name} left in style.css"
                );
            }
        }
    }
}
