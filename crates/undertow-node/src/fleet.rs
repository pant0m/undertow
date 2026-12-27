//! Node-side fleet credential helpers: identity init, credential bundle loading,
//! online enrollment, and applying per-node cert settings onto endpoints.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{bail, Context, Result};
use undertow_protocol::fleet::{
    now_unix_secs, EnrollTokenV1, NodeIdentityBundle, ServerRotationRecord,
};
use undertow_transport::endpoint::{
    EndpointConfig, EndpointEnvelopeMode, WireMode as EndpointWireMode,
};
use undertow_transport::{
    parse_ed25519_pubkey_hex, validate_private_file, write_private_file, IdentityKeyPair,
    RevocationSource,
};

/// Loads `<uuid>:<pkcs8_hex>` (or raw pkcs8 hex) from `id_file`, or generates and persists a
/// fresh identity (`0600`) bound to `uuid_hint` when missing.
pub fn load_or_init_identity(id_file: Option<&Path>, uuid_hint: &str) -> Result<IdentityKeyPair> {
    if let Some(path) = id_file {
        if path.exists() {
            validate_private_file(path)
                .map_err(anyhow::Error::new)
                .with_context(|| format!("invalid id_file permissions: {}", path.display()))?;
            let raw = std::fs::read_to_string(path)?;
            let trimmed = raw.trim();
            if let Some((u, hex_key)) = trimmed.split_once(':') {
                if u.len() != 10 {
                    bail!("invalid uuid prefix in identity file {}", path.display());
                }
                return IdentityKeyPair::from_pkcs8_hex(hex_key)
                    .map_err(|e| anyhow::anyhow!("invalid Ed25519 key in id_file: {e}"));
            }
            return IdentityKeyPair::from_pkcs8_hex(trimmed)
                .map_err(|e| anyhow::anyhow!("invalid Ed25519 key in id_file: {e}"));
        }
    }

    let kp = IdentityKeyPair::generate().map_err(|e| anyhow::anyhow!(e))?;
    if let Some(path) = id_file {
        ensure_parent_private_dir(path)?;
        let content = format!("{uuid_hint}:{}\n", kp.to_pkcs8_hex().as_str());
        write_private_file(path, content.as_bytes())
            .map_err(|e| anyhow::anyhow!("failed to write id_file {}: {e}", path.display()))?;
    }
    Ok(kp)
}

pub fn ensure_parent_private_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    Ok(())
}

pub fn parse_trust_roots_hex(items: &[String]) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    for item in items {
        let pk = parse_ed25519_pubkey_hex(item).map_err(|_| {
            anyhow::anyhow!("invalid trust root public key (expected 64 hex chars): {item:?}")
        })?;
        if !out.contains(&pk) {
            out.push(pk);
        }
    }
    Ok(out)
}

/// Applies an issued `NodeIdentityBundle` to upstream and downstream endpoints.
/// `allow_legacy_psk` is false by default in cert mode (explicit opt-in migration switch only).
pub fn apply_bundle_to_endpoints(
    bundle: &NodeIdentityBundle,
    upstream: &mut EndpointConfig,
    downstream: &mut EndpointConfig,
    mut trust_roots: Vec<[u8; 32]>,
    revocation: Option<RevocationSource>,
    allow_legacy_psk: bool,
) {
    if !trust_roots.iter().any(|r| r == &bundle.cert.issuer_pub) {
        trust_roots.push(bundle.cert.issuer_pub);
    }
    let mut map = HashMap::new();
    map.insert(bundle.uuid().to_string(), bundle.envelope_key);
    let shared_keys = Arc::new(RwLock::new(map));

    for ep in [upstream, downstream] {
        ep.handshake_auth.local_cert = Some(bundle.cert.clone());
        ep.handshake_auth.trust_roots = trust_roots.clone();
        ep.handshake_auth.allow_legacy_psk = allow_legacy_psk;
        ep.handshake_auth.require_cert = !allow_legacy_psk;
        ep.handshake_auth.revocation = revocation.clone();
        ep.handshake_auth.expected_peer_pubkey = None;
        ep.handshake_auth.expected_peer_scope = None;
        ep.envelope_mode = EndpointEnvelopeMode::Node {
            keys: shared_keys.clone(),
        };
    }
}

/// Loads an existing bundle (or enrolls online with a one-time token) and returns it.
pub async fn load_or_enroll_bundle(
    bundle_file: Option<&Path>,
    enroll_token_file: Option<&Path>,
    id_file: Option<&Path>,
    connect_addr: Option<&str>,
    enroll_template: &EndpointConfig,
    identity: &IdentityKeyPair,
) -> Result<Option<NodeIdentityBundle>> {
    let derived_bundle = bundle_file.map(Path::to_path_buf).or_else(|| {
        if enroll_token_file.is_some() {
            Some(default_bundle_path(id_file))
        } else {
            None
        }
    });

    if let Some(ref path) = derived_bundle {
        if path.exists() {
            let bundle = NodeIdentityBundle::load(path).map_err(|e| {
                anyhow::anyhow!("failed to load node bundle {}: {e}", path.display())
            })?;
            if bundle.cert.ed25519_pub != identity.public_key_bytes() {
                bail!(
                    "node bundle {} public key does not match id_file identity key",
                    path.display()
                );
            }
            return Ok(Some(bundle));
        }
    }

    if let Some(bf) = bundle_file {
        if derived_bundle.as_ref().is_some_and(|p| !p.exists()) && enroll_token_file.is_none() {
            bail!(
                "--node-bundle {} does not exist and no --enroll-token-file was provided",
                bf.display()
            );
        }
    }

    let Some(token_path) = enroll_token_file else {
        return Ok(None);
    };
    let target = connect_addr.ok_or_else(|| {
        anyhow::anyhow!("online enrollment requires -c/--connect <ip:port> pointing at the server")
    })?;
    let token = EnrollTokenV1::load(token_path)
        .map_err(|e| anyhow::anyhow!("failed to load --enroll-token-file: {e}"))?;

    let mut ep = enroll_template.clone();
    ep.handshake_auth.local_identity = Some(identity.clone());
    let trust_roots = if !ep.handshake_auth.trust_roots.is_empty() {
        ep.handshake_auth.trust_roots.clone()
    } else if let Some(pk) = &ep.handshake_auth.expected_peer_pubkey {
        vec![*pk]
    } else {
        bail!("online enrollment requires pinned --server-pubkey or --trust-roots (fail-closed)");
    };
    ep.handshake_auth.enroll_trust_roots = trust_roots;

    let bundle = ep
        .connect_enroll(target, identity, &token)
        .await
        .map_err(|e| anyhow::anyhow!("online enrollment failed: {e}"))?;

    if bundle.cert.ed25519_pub != identity.public_key_bytes() {
        bail!("enrollment returned a certificate for a different public key");
    }
    if let Some(path) = derived_bundle.as_deref() {
        bundle
            .save(path)
            .map_err(|e| anyhow::anyhow!("failed to save node bundle {}: {e}", path.display()))?;
    }
    Ok(Some(bundle))
}

pub fn default_bundle_path(id_file: Option<&Path>) -> PathBuf {
    match id_file
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
    {
        Some(dir) => dir.join("node.bundle"),
        None => PathBuf::from("node.bundle"),
    }
}

pub fn default_revocation_path(
    bundle_file: Option<&Path>,
    id_file: Option<&Path>,
) -> Option<PathBuf> {
    let base = bundle_file.or(id_file);
    base.and_then(|p| p.parent())
        .map(|d| d.join("revocations.json"))
}

pub fn load_revocation_source(path: Option<&Path>) -> Result<Option<RevocationSource>> {
    let Some(p) = path else {
        return Ok(None);
    };
    if !p.exists() {
        return Ok(None);
    }
    let src = RevocationSource::from_file(p.to_path_buf())
        .map_err(|e| anyhow::anyhow!("invalid revocation file {}: {e}", p.display()))?;
    Ok(Some(src))
}

/// Merges a signed rotation record's new root into the current trust root set (verifying
/// both old-root and new-root signatures and the grace window).
pub fn merge_rotation_file(path: &Path, trust_roots: &mut Vec<[u8; 32]>) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let rec = ServerRotationRecord::load(path).map_err(|e| anyhow::anyhow!(e))?;
    rec.verify(trust_roots, now_unix_secs())
        .map_err(|e| anyhow::anyhow!("rotation record {} invalid: {e}", path.display()))?;
    if !trust_roots.contains(&rec.new_root_pub) {
        trust_roots.push(rec.new_root_pub);
    }
    Ok(())
}

/// Applies a `WireProfile` onto node upstream/downstream endpoints for covert WS transport.
pub fn apply_profile_to_endpoints(
    upstream: &mut EndpointConfig,
    downstream: &mut EndpointConfig,
    profile: undertow_transport::profile::WireProfile,
    allow_legacy_psk: bool,
) -> anyhow::Result<()> {
    profile
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid wire profile: {e}"))?;
    for ep in [upstream, downstream] {
        ep.wire_mode = EndpointWireMode::Ws;
        ep.wire_profile = Some(profile.clone());
        ep.ws_path = Some(profile.path.clone());
        ep.domain = profile
            .host
            .split(':')
            .next()
            .unwrap_or(&profile.host)
            .to_string();
        if ep.handshake_auth.local_cert.is_none() {
            ep.handshake_auth.allow_legacy_psk = allow_legacy_psk;
            ep.handshake_auth.require_cert = !allow_legacy_psk;
        }
    }
    Ok(())
}
