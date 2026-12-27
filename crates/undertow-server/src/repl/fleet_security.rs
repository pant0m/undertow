//! REPL / attach fleet management commands.

use std::path::PathBuf;

use super::{ReplResult, ReplSession};
use crate::fleet_cli::parse_scopes_csv;

pub(super) async fn try_handle_fleet_cmd(
    session: &ReplSession,
    cmd: &str,
    args: &[String],
) -> Option<ReplResult> {
    match cmd {
        "fleet-roots" => {
            if !args.is_empty() {
                return Some(ReplResult::err(vec!["Usage: fleet-roots".to_string()]));
            }
            let roots = session.controller.fleet_trust_roots_hex();
            let mut lines = vec![format!("[*] Trusted fleet roots ({}):", roots.len())];
            lines.extend(roots.into_iter().map(|r| format!("  {r}")));
            Some(ReplResult::ok(lines))
        }
        "enroll-token" => {
            if args.is_empty() || args.len() > 3 {
                return Some(ReplResult::err(vec![
                    "Usage: enroll-token <out_path> [ttl_secs] [scopes_csv]".to_string(),
                ]));
            }
            let ttl = args
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(600);
            let scopes = args
                .get(2)
                .map(|s| parse_scopes_csv(s))
                .unwrap_or_else(|| vec!["relay".to_string()]);
            let out = PathBuf::from(&args[0]);
            match session
                .controller
                .fleet_issue_enroll_token(ttl, scopes, &out)
            {
                Ok(serial) => Some(ReplResult::ok(vec![
                    format!(
                        "[*] Issued one-time enroll token serial={serial} -> {} (0600)",
                        out.display()
                    ),
                    "[*] Node bootstrap: undertow-node --config node.toml --enroll-token-file <path> --connect <server:port> --server-pubkey <hex>".to_string(),
                ])),
                Err(e) => Some(ReplResult::err(vec![format!("[*] enroll-token failed: {e:#}")])),
            }
        }
        "issue-cert" => {
            if args.len() < 2 || args.len() > 4 {
                return Some(ReplResult::err(vec![
                    "Usage: issue-cert <node_pubkey_hex> <out_bundle_path> [ttl_secs] [scopes_csv]"
                        .to_string(),
                ]));
            }
            let ttl = args.get(2).and_then(|s| s.parse::<u64>().ok());
            let scopes = args
                .get(3)
                .map(|s| parse_scopes_csv(s))
                .unwrap_or_else(|| vec!["relay".to_string()]);
            let out = PathBuf::from(&args[1]);
            match session
                .controller
                .fleet_issue_cert_bundle(&args[0], ttl, scopes, &out)
            {
                Ok((uuid, serial)) => Some(ReplResult::ok(vec![format!(
                    "[*] Issued node bundle uuid={uuid} serial={serial} -> {} (0600)",
                    out.display()
                )])),
                Err(e) => Some(ReplResult::err(vec![format!(
                    "[*] issue-cert failed: {e:#}"
                )])),
            }
        }
        "fleet-snapshot" => {
            if args.len() != 1 {
                return Some(ReplResult::err(vec![
                    "Usage: fleet-snapshot <out_snapshot_path>".to_string(),
                ]));
            }
            let out = PathBuf::from(&args[0]);
            match session.controller.fleet_export_snapshot_to(&out) {
                Ok(rev) => Some(ReplResult::ok(vec![format!(
                    "[*] Exported signed fleet snapshot revision={rev} -> {} (0600)",
                    out.display()
                )])),
                Err(e) => Some(ReplResult::err(vec![format!(
                    "[*] fleet-snapshot failed: {e:#}"
                )])),
            }
        }
        "fleet-import" => {
            if args.len() != 1 {
                return Some(ReplResult::err(vec![
                    "Usage: fleet-import <snapshot_path>".to_string()
                ]));
            }
            match session
                .controller
                .fleet_import_snapshot_from(&PathBuf::from(&args[0]))
            {
                Ok(rev) => Some(ReplResult::ok(vec![format!(
                    "[*] Imported signed fleet snapshot revision={rev}"
                )])),
                Err(e) => Some(ReplResult::err(vec![format!(
                    "[*] fleet-import failed: {e:#}"
                )])),
            }
        }
        "rotate-identity" => {
            if args.len() < 2 || args.len() > 3 {
                return Some(ReplResult::err(vec![
                    "Usage: rotate-identity <new_id_file> <out_record_path> [grace_secs]"
                        .to_string(),
                ]));
            }
            let grace = args
                .get(2)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(86_400);
            let new_file = PathBuf::from(&args[0]);
            let out = PathBuf::from(&args[1]);
            match session
                .controller
                .fleet_rotate_identity_to(&new_file, &out, grace)
            {
                Ok(new_pub) => Some(ReplResult::ok(vec![
                    format!("[*] Rotation record written -> {} (new root {new_pub})", out.display()),
                    format!(
                        "[*] Planned restart: restart server with --id-file {} --rotation-file {} (grace {}s); then distribute rotation file to nodes",
                        new_file.display(),
                        out.display(),
                        grace
                    ),
                    "[!] If old server was compromised, DO NOT use rotation records: generate a fresh root and re-enroll nodes out-of-band.".to_string(),
                ])),
                Err(e) => Some(ReplResult::err(vec![format!(
                    "[*] rotate-identity failed: {e:#}"
                )])),
            }
        }
        _ => None,
    }
}
