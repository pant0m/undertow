use super::{ReplResult, ReplSession};

pub(super) async fn try_handle_security_cmd(
    session: &ReplSession,
    cmd: &str,
    args: &[String],
) -> Option<ReplResult> {
    match cmd {
        "identity" => {
            if !args.is_empty() {
                return Some(ReplResult::err(vec!["Usage: identity".to_string()]));
            }
            Some(ReplResult::ok(vec![
                format!("[*] Server Ed25519 public key: {}", session.controller.server_pubkey_hex()),
                "[*] Pin on nodes with: --server-pubkey <hex> (prevents a leaked -s from impersonating the server)"
                    .to_string(),
            ]))
        }
        "revoked" => {
            if !args.is_empty() {
                return Some(ReplResult::err(vec!["Usage: revoked".to_string()]));
            }
            let list = session.controller.revoked_nodes();
            if list.is_empty() {
                Some(ReplResult::ok(vec!["[*] No revoked nodes.".to_string()]))
            } else {
                let mut lines = vec![format!("[*] Revoked identities ({}):", list.len())];
                lines.extend(list.into_iter().map(|r| format!("  {r}")));
                Some(ReplResult::ok(lines))
            }
        }
        "revoke" => {
            if args.len() != 1 {
                return Some(ReplResult::err(vec!["Usage: revoke <id|uuid>".to_string()]));
            }
            let target = args[0].trim();
            // Resolve numeric node id to stable UUID so we never persist a transient id number.
            let resolved_uuid = if let Ok(id_num) = target.parse::<usize>() {
                match session.controller.node_uuid_by_id(id_num) {
                    Some(u) => u,
                    None => {
                        return Some(ReplResult::err(vec![format!(
                            "[*] Node id {id_num} is not online; use a stable uuid to revoke offline nodes"
                        )]));
                    }
                }
            } else {
                target.to_string()
            };

            match session.controller.revoke_node(&resolved_uuid).await {
                Ok(label) => Some(ReplResult::ok(vec![format!(
                    "[*] Revoked node: {label} (active sessions terminated, future join rejected)"
                )])),
                Err(e) => Some(ReplResult::err(vec![format!(
                    "[*] Revocation failed to persist (node blocked in memory for this run): {e:#}"
                )])),
            }
        }
        _ => None,
    }
}
