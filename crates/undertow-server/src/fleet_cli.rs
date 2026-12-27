//! Offline fleet management subcommands and server CLI -> `ControllerConfig` mapping.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use undertow_protocol::fleet::{now_unix_secs, EnrollTokenV1};
use undertow_transport::{fill_random, IdentityKeyPair};

use crate::cli::{CliArgs, ServerSubcommand};
use crate::config::ControllerConfig;
use crate::fleet::{parse_pubkey_hex, FleetRegistry};
use crate::security::NodeSecurityRegistry;

pub fn parse_scopes_csv(raw: &str) -> Vec<String> {
    let v: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if v.is_empty() {
        vec!["relay".to_string()]
    } else {
        v
    }
}

fn sibling_path(anchor: &Path, name: &str) -> PathBuf {
    anchor
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join(name))
        .unwrap_or_else(|| PathBuf::from(name))
}

pub fn random_token_serial() -> Result<u64> {
    let mut raw = [0u8; 8];
    fill_random(&mut raw).map_err(|e| anyhow::anyhow!(e))?;
    Ok((u64::from_be_bytes(raw) & 0x7fff_ffff_ffff_ffff).max(1))
}

fn resolve_root_and_files(
    id_file: Option<&Path>,
    state_opt: Option<&Path>,
    args: &CliArgs,
) -> Result<(IdentityKeyPair, PathBuf, PathBuf)> {
    let Some(id_path) = id_file.or(args.id_file.as_deref()) else {
        bail!(
            "offline fleet commands require --id-file <path> (or [security].identity_file in --config)"
        );
    };
    let root = IdentityKeyPair::load_or_generate_file(id_path)
        .map_err(|e| anyhow::anyhow!("failed to load root identity {}: {e}", id_path.display()))?;
    let state = state_opt
        .map(Path::to_path_buf)
        .or_else(|| args.fleet_state.clone())
        .unwrap_or_else(|| sibling_path(id_path, "fleet_state.json"));
    let rev = args
        .revocation_file
        .clone()
        .unwrap_or_else(|| sibling_path(id_path, "revocations.json"));
    Ok((root, state, rev))
}

fn open_security_and_fleet(
    root: IdentityKeyPair,
    state: PathBuf,
    rev: PathBuf,
) -> Result<(NodeSecurityRegistry, FleetRegistry)> {
    let security =
        NodeSecurityRegistry::with_identity(root.clone()).with_revocation_file(Some(rev))?;
    let fleet = FleetRegistry::open(root, Some(state), security.revocation_view(), false, true)?;
    Ok((security, fleet))
}

pub async fn run_offline(sub: &ServerSubcommand, args: &CliArgs) -> Result<()> {
    match sub {
        ServerSubcommand::Init(a) => crate::init_cmd::run_init(a),
        ServerSubcommand::EnrollToken(a) => {
            let (root, _, _) = resolve_root_and_files(a.id_file.as_deref(), None, args)?;
            let serial = random_token_serial()?;
            let token = EnrollTokenV1::issue(
                &root,
                serial,
                parse_scopes_csv(&a.scopes),
                a.ttl_secs.clamp(30, 24 * 3600),
                now_unix_secs(),
            )
            .map_err(|e| anyhow::anyhow!("enroll token issue failed: {e}"))?;
            token
                .save(&a.out)
                .map_err(|e| anyhow::anyhow!("write {} failed: {e}", a.out.display()))?;
            println!(
                "[*] enroll token serial={serial} written to {} (0600)",
                a.out.display()
            );
            println!("[*] server pubkey: {}", root.public_key_hex());
            Ok(())
        }
        ServerSubcommand::IssueCert(a) => {
            let (root, state, rev) =
                resolve_root_and_files(a.id_file.as_deref(), a.fleet_state.as_deref(), args)?;
            let (_security, fleet) = open_security_and_fleet(root, state, rev)?;
            let pk = parse_pubkey_hex(&a.node_pubkey).map_err(anyhow::Error::msg)?;
            let bundle = fleet
                .issue_cert(
                    pk,
                    parse_scopes_csv(&a.scopes),
                    a.ttl_secs,
                    a.uuid.as_deref(),
                )
                .map_err(anyhow::Error::msg)?;
            bundle
                .save(&a.out)
                .map_err(|e| anyhow::anyhow!("write {} failed: {e}", a.out.display()))?;
            println!(
                "[*] issued node bundle uuid={} serial={} -> {} (0600)",
                bundle.uuid(),
                bundle.cert.serial,
                a.out.display()
            );
            println!(
                "[*] for a LIVE running server prefer attach: issue-cert <pubkey> <out> [ttl] [scopes]"
            );
            Ok(())
        }
        ServerSubcommand::FleetSnapshot(a) => {
            let (root, state, rev) =
                resolve_root_and_files(a.id_file.as_deref(), a.fleet_state.as_deref(), args)?;
            let (security, fleet) = open_security_and_fleet(root, state, rev)?;
            let snap = fleet
                .export_snapshot(&security)
                .map_err(anyhow::Error::msg)?;
            snap.save(&a.out)
                .map_err(|e| anyhow::anyhow!("write {} failed: {e}", a.out.display()))?;
            println!(
                "[*] signed fleet snapshot revision={} nodes={} -> {} (0600)",
                snap.revision,
                snap.nodes.len(),
                a.out.display()
            );
            Ok(())
        }
        ServerSubcommand::FleetImport(a) => {
            let (root, state, rev) =
                resolve_root_and_files(a.id_file.as_deref(), a.fleet_state.as_deref(), args)?;
            let (_security, fleet) = open_security_and_fleet(root, state, rev)?;
            fleet
                .import_snapshot_file(&a.snapshot)
                .map_err(anyhow::Error::msg)?;
            println!(
                "[*] imported signed fleet snapshot from {}",
                a.snapshot.display()
            );
            Ok(())
        }
        ServerSubcommand::OperatorToken(a) => {
            crate::operators::generate_operator_token_with_api_key_cli(
                &a.name,
                &a.role,
                &a.out,
                a.api_key_out.as_deref(),
            )?;
            Ok(())
        }
        ServerSubcommand::RestoreGrant(a) => {
            let (root, _, _) = resolve_root_and_files(a.id_file.as_deref(), None, args)?;
            let grant = undertow_protocol::fleet::ListenerRestoreGrantV1::issue(
                &root,
                &a.uuid,
                &a.listen,
                a.ttl_secs.max(1),
            )
            .map_err(|e| anyhow::anyhow!(e))?;
            let mut list = if a.out.exists() {
                undertow_protocol::fleet::ListenerRestoreGrantV1::load_lines(&a.out)
                    .map_err(|e| anyhow::anyhow!(e))?
            } else {
                Vec::new()
            };
            list.retain(|g| !g.same_subject(&grant));
            list.push(grant.clone());
            undertow_protocol::fleet::ListenerRestoreGrantV1::save_lines(&a.out, &list)
                .map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "[*] restore grant written to {} for uuid={} listen={} (TTL {}s)",
                a.out.display(),
                grant.uuid,
                grant.listen_addr,
                a.ttl_secs
            );
            Ok(())
        }
        ServerSubcommand::Attach(_) => bail!("internal: attach routed to offline handler"),
    }
}

pub fn apply_server_fleet_config(config: &mut ControllerConfig, args: &CliArgs) {
    config.require_cert = args.require_cert;
    config.allow_legacy_psk = !args.no_legacy_psk && !args.require_cert;
    config.fleet_enabled = true;
    config.fleet_state_file = args.fleet_state.clone();
    config.fleet_snapshot_file = args.fleet_snapshot.clone();
    config.fleet_read_only = args.fleet_read_only;
    config.fleet_enroll_enabled = !args.disable_enroll;
    config.rotation_files = args.rotation_file.clone();
}
