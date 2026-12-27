pub mod client;
mod encrypted;
pub use encrypted::EncryptedControlStream;
pub mod protocol;
pub mod server;

use std::path::PathBuf;

pub use client::{run_attach_client, AttachClientOptions};
pub use server::{ControlEndpointConfig, ControlServer, ControlServerOptions};

/// Resolves the default user-scoped Unix domain socket path for `--daemon` / `attach`.
///
/// Prefers `$XDG_RUNTIME_DIR/undertow/server.sock`, then `$HOME/.undertow/server.sock` (when short
/// enough for OS `SUN_LEN` limits), falling back to a `0700` per-user directory under `/tmp`.
pub fn default_control_socket_path() -> PathBuf {
    const MAX_SUN_PATH: usize = 96;

    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(xdg).join("undertow").join("server.sock");
        if candidate.as_os_str().len() <= MAX_SUN_PATH {
            return candidate;
        }
    }

    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(home).join(".undertow").join("server.sock");
        if candidate.as_os_str().len() <= MAX_SUN_PATH {
            return candidate;
        }
    }

    let raw_user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "default".to_string());
    let safe_user: String = raw_user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(24)
        .collect();
    let tag = if safe_user.is_empty() {
        "default"
    } else {
        safe_user.as_str()
    };
    PathBuf::from(format!("/tmp/undertow-{tag}/server.sock"))
}

/// Default TCP control address used on non-Unix platforms when `--daemon` is invoked without
/// an explicit `--control-addr`.
pub const DEFAULT_TCP_CONTROL_ADDR: &str = "127.0.0.1:9989";
