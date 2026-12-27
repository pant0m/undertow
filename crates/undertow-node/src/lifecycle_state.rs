//! Persistent dynamic-listener state and server-signed TTL restore grants.
//!
//! Security semantics for `restore_listeners`:
//! - `off` (default): runtime dynamic listeners are never written to state and never auto-bound.
//! - `saved`: runtime dynamic listeners are saved to the `0600` state file as templates only;
//!   they are NEVER auto-bound after process/host restart (operator restores explicitly).
//! - `auto`: saved listeners are bound at startup ONLY when an unexpired, server-root-signed
//!   `ListenerRestoreGrant` covers `(node_uuid, listen_addr)`. Otherwise skipped.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use undertow_protocol::fleet::{now_unix_secs, ListenerRestoreGrantV1};
use undertow_transport::{lifecycle::RestoreMode, write_private_file};

use crate::context::NodeContext;

pub type ListenerRestoreGrant = ListenerRestoreGrantV1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedListenerState {
    pub version: u32,
    pub listeners: Vec<String>,
}

pub fn load_state_file(path: &Path) -> SavedListenerState {
    if !path.exists() || undertow_transport::validate_private_file(path).is_err() {
        return SavedListenerState {
            version: 1,
            listeners: Vec::new(),
        };
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return SavedListenerState {
            version: 1,
            listeners: Vec::new(),
        };
    };
    let mut s: SavedListenerState = serde_json::from_str(&raw).unwrap_or_default();
    s.listeners.sort();
    s.listeners.dedup();
    s.version = 1;
    s
}

pub fn write_state_file(path: &Path, listeners: &[String]) -> Result<(), String> {
    let mut sorted = listeners.to_vec();
    sorted.sort();
    sorted.dedup();
    let state = SavedListenerState {
        version: 1,
        listeners: sorted,
    };
    let mut bytes = serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_private_file(path, &bytes).map_err(|e| e.to_string())
}

pub fn record_listener_opened(ctx: &Arc<NodeContext>, bind_addr: &str) {
    let cfg = &ctx.config.downstream;
    if cfg.restore_listeners == RestoreMode::Off {
        return;
    }
    let Some(path) = &cfg.state_file else {
        return;
    };
    let mut listeners = load_state_file(path).listeners;
    listeners.push(bind_addr.to_string());
    if let Err(e) = write_state_file(path, &listeners) {
        tracing::warn!(error = %e, "failed to persist listener template state");
    }
}

pub fn save_grants_file(path: &Path, grants: &[ListenerRestoreGrant]) -> Result<(), String> {
    ListenerRestoreGrant::save_lines(path, grants).map_err(|e| e.to_string())
}

pub fn load_grants_file(path: &Path) -> Result<Vec<ListenerRestoreGrant>, String> {
    ListenerRestoreGrant::load_lines(path).map_err(|e| e.to_string())
}

/// Pure decision function: which listener specs are authorized to auto-bind right now?
pub fn plan_boot_restore_for(
    state_file: Option<&Path>,
    grants_file: Option<&Path>,
    mode: RestoreMode,
    uuid: &str,
    trust_roots: &[[u8; 32]],
) -> Vec<String> {
    if mode != RestoreMode::Auto {
        return Vec::new();
    }
    let Some(sf) = state_file else {
        return Vec::new();
    };
    let listeners = load_state_file(sf).listeners;
    if listeners.is_empty() {
        return Vec::new();
    }
    let Some(gf) = grants_file else {
        return Vec::new();
    };
    let Ok(grants) = load_grants_file(gf) else {
        return Vec::new();
    };
    let now = now_unix_secs();
    let mut out: Vec<String> = listeners
        .into_iter()
        .filter(|addr| {
            grants
                .iter()
                .any(|g| g.verify(uuid, addr, trust_roots, now))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub async fn restore_listeners_on_boot(ctx: &Arc<NodeContext>) {
    let cfg = &ctx.config.downstream;
    let mut trust_roots = cfg.handshake_auth.trust_roots.clone();
    if trust_roots.is_empty() {
        if let Some(pk) = &ctx.config.server_pubkey {
            trust_roots.push(*pk);
        }
    }
    let planned = plan_boot_restore_for(
        cfg.state_file.as_deref(),
        cfg.restore_grants_file.as_deref(),
        cfg.restore_listeners,
        &ctx.uuid(),
        &trust_roots,
    );
    for addr in planned {
        let ok = crate::handlers::peer::spawn_passive_listener(ctx, &addr, false).await;
        tracing::info!(listen_addr = %addr, ok, "boot listener restore completed");
    }
}

pub fn remove_files_best_effort(paths: &[Option<PathBuf>]) {
    for p in paths.iter().flatten() {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use undertow_transport::IdentityKeyPair;

    #[test]
    fn restore_grant_signature_expiry_and_binding_checks() {
        let root = IdentityKeyPair::generate().unwrap();
        let other = IdentityKeyPair::generate().unwrap();
        let roots = vec![root.public_key_bytes()];
        let now = now_unix_secs();
        let g = ListenerRestoreGrant::issue_at(&root, "abcdef0123", "127.0.0.1:19001", 60, now)
            .unwrap();
        assert!(g.verify("abcdef0123", "127.0.0.1:19001", &roots, now));
        assert!(!g.verify("abcdef0124", "127.0.0.1:19001", &roots, now));
        assert!(!g.verify("abcdef0123", "127.0.0.1:19002", &roots, now));
        assert!(!g.verify(
            "abcdef0123",
            "127.0.0.1:19001",
            &[other.public_key_bytes()],
            now
        ));
        assert!(!g.verify("abcdef0123", "127.0.0.1:19001", &roots, g.expires_at + 1));

        let mut forged = g.clone();
        forged.listen_addr = "0.0.0.0:9999".into();
        assert!(!forged.verify("abcdef0123", "0.0.0.0:9999", &roots, now));

        // Binary/hex roundtrip.
        assert_eq!(ListenerRestoreGrant::from_hex(&g.to_hex()).unwrap(), g);
    }

    #[test]
    fn restore_modes_off_saved_never_auto_bind_auto_requires_grant() {
        let dir = std::env::temp_dir().join(format!("ut3-lstate-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sf = dir.join("state.json");
        let gf = dir.join("grants.json");
        write_state_file(&sf, &["127.0.0.1:19555".into()]).unwrap();

        let root = IdentityKeyPair::generate().unwrap();
        let roots = vec![root.public_key_bytes()];
        let g = ListenerRestoreGrant::issue(&root, "abcdef0123", "127.0.0.1:19555", 60).unwrap();
        save_grants_file(&gf, std::slice::from_ref(&g)).unwrap();

        for mode in [RestoreMode::Off, RestoreMode::Saved] {
            assert!(
                plan_boot_restore_for(Some(&sf), Some(&gf), mode, "abcdef0123", &roots).is_empty()
            );
        }

        assert_eq!(
            plan_boot_restore_for(
                Some(&sf),
                Some(&gf),
                RestoreMode::Auto,
                "abcdef0123",
                &roots
            ),
            vec!["127.0.0.1:19555".to_string()]
        );
        assert!(
            plan_boot_restore_for(Some(&sf), None, RestoreMode::Auto, "abcdef0123", &roots)
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
