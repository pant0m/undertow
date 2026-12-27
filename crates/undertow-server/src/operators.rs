//! Operator accounts with hashed tokens (`0600` TOML), RBAC roles, and role rules.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use undertow_protocol::Sha256Hasher;
use undertow_transport::constant_time_eq;

pub const OPERATORS_FILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatorRole {
    Viewer,
    Operator,
    Admin,
}

impl OperatorRole {
    pub fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Operator => 2,
            Self::Admin => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorIdentity {
    pub name: String,
    pub role: OperatorRole,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorTomlEntry {
    name: String,
    role: String,
    token_sha256: String,
    #[serde(default)]
    api_key_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorsToml {
    version: u32,
    #[serde(default)]
    operators: Vec<OperatorTomlEntry>,
}

#[derive(Clone)]
struct HashEntry {
    name: String,
    role: OperatorRole,
    hash: [u8; 32],
    api_key_hash: Option<[u8; 32]>,
}

struct LoadedOperators {
    entries: Vec<HashEntry>,
    mtime: Option<SystemTime>,
    len: u64,
    content_hash: [u8; 32],
}
struct OperatorsInner {
    entries: Vec<HashEntry>,
    path: Option<PathBuf>,
    mtime: Option<SystemTime>,
    len: u64,
    content_hash: [u8; 32],
    revision: u64,
    healthy: bool,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct OperatorRegistry {
    inner: Arc<Mutex<OperatorsInner>>,
}

impl OperatorRegistry {
    pub fn hash_token(token: &str) -> String {
        hex::encode(hash_bytes(token.as_bytes()))
    }

    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let loaded = load_entries_from_file(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(OperatorsInner {
                entries: loaded.entries,
                path: Some(path.to_path_buf()),
                mtime: loaded.mtime,
                len: loaded.len,
                content_hash: loaded.content_hash,
                revision: 1,
                healthy: true,
                last_error: None,
            })),
        })
    }

    pub fn from_entries(pairs: &[(String, OperatorRole, String)]) -> anyhow::Result<Self> {
        let mut entries = Vec::new();
        let mut seen_hashes = std::collections::HashSet::new();
        for (name, role, token) in pairs {
            validate_name(name)?;
            if token.trim().is_empty() {
                anyhow::bail!("operator {name} token must be non-empty");
            }
            let digest = hash_bytes(token.as_bytes());
            if !seen_hashes.insert(digest) {
                anyhow::bail!("duplicate operator token digest detected for {name}");
            }
            entries.push(HashEntry {
                name: name.clone(),
                role: *role,
                hash: digest,
                api_key_hash: None,
            });
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(OperatorsInner {
                entries,
                path: None,
                mtime: None,
                len: 0,
                content_hash: [0u8; 32],
                revision: 1,
                healthy: true,
                last_error: None,
            })),
        })
    }

    /// Checks file permissions + content SHA-256 on every call so same-length replacements,
    /// permission widening (`0644`), corruption, or deletion immediately mark the registry
    /// unhealthy (fail-closed) and bump `revision` on any valid change.
    pub fn refresh_if_changed(&self) {
        let mut guard = self.inner.lock().unwrap();
        let Some(path) = guard.path.clone() else {
            return;
        };
        match load_entries_from_file(&path) {
            Ok(loaded) => {
                let changed = loaded.content_hash != guard.content_hash || !guard.healthy;
                guard.entries = loaded.entries;
                guard.mtime = loaded.mtime;
                guard.len = loaded.len;
                guard.content_hash = loaded.content_hash;
                guard.healthy = true;
                guard.last_error = None;
                if changed {
                    guard.revision = guard.revision.saturating_add(1);
                }
            }
            Err(e) => {
                guard.healthy = false;
                guard.last_error = Some(e.to_string());
                guard.revision = guard.revision.saturating_add(1);
            }
        }
    }

    pub fn state_snapshot(&self) -> (u64, bool, Option<String>) {
        self.refresh_if_changed();
        let g = self.inner.lock().unwrap();
        (g.revision, g.healthy, g.last_error.clone())
    }

    pub fn verify_session_actor(
        &self,
        name: &str,
        expected_role: OperatorRole,
        expected_rev: u64,
    ) -> bool {
        self.refresh_if_changed();
        let g = self.inner.lock().unwrap();
        if !g.healthy || g.revision != expected_rev {
            return false;
        }
        g.entries
            .iter()
            .any(|e| e.name == name && e.role == expected_role)
    }

    pub fn authenticate(&self, token: &str) -> Option<OperatorIdentity> {
        self.authenticate_with_revision(token).map(|(id, _)| id)
    }

    pub fn authenticate_with_revision(&self, token: &str) -> Option<(OperatorIdentity, u64)> {
        if token.is_empty() {
            return None;
        }
        self.refresh_if_changed();
        let digest = hash_bytes(token.as_bytes());
        let guard = self.inner.lock().unwrap();
        if !guard.healthy {
            return None;
        }
        for e in &guard.entries {
            if constant_time_eq(&e.hash, &digest) {
                return Some((
                    OperatorIdentity {
                        name: e.name.clone(),
                        role: e.role,
                    },
                    guard.revision,
                ));
            }
        }
        None
    }

    /// Authenticates an isolated proxy-knock API key strictly against `api_key_sha256`.
    /// Login tokens (`token_sha256`) are NEVER accepted here, enforcing strict credential separation.
    pub fn authenticate_api_key(&self, api_key: &str) -> Option<OperatorIdentity> {
        if api_key.is_empty() {
            return None;
        }
        self.refresh_if_changed();
        let digest = hash_bytes(api_key.as_bytes());
        let guard = self.inner.lock().unwrap();
        if !guard.healthy {
            return None;
        }
        for e in &guard.entries {
            if let Some(ak) = &e.api_key_hash {
                if constant_time_eq(ak, &digest) {
                    return Some(OperatorIdentity {
                        name: e.name.clone(),
                        role: e.role,
                    });
                }
            }
        }
        None
    }

    pub fn list_summary(&self) -> Vec<(String, OperatorRole)> {
        self.inner
            .lock()
            .unwrap()
            .entries
            .iter()
            .map(|e| (e.name.clone(), e.role))
            .collect()
    }
}

fn hash_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finish()
}

fn validate_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        anyhow::bail!("invalid operator name {name:?}");
    }
    Ok(())
}

fn load_entries_from_file(path: &Path) -> anyhow::Result<LoadedOperators> {
    undertow_transport::validate_private_file(path)?;
    let meta = std::fs::metadata(path)?;
    if meta.len() > 1024 * 1024 {
        anyhow::bail!("operators file too large: {}", path.display());
    }
    let mtime = meta.modified().ok();
    let len = meta.len();
    let raw = std::fs::read_to_string(path)?;
    let content_hash = hash_bytes(raw.as_bytes());
    let doc: OperatorsToml = toml::from_str(&raw)?;
    if doc.version != OPERATORS_FILE_VERSION {
        anyhow::bail!(
            "unsupported operators file version {} (expected {})",
            doc.version,
            OPERATORS_FILE_VERSION
        );
    }
    let mut entries = Vec::new();
    let mut names = std::collections::HashSet::new();
    let mut seen_hashes = std::collections::HashSet::new();
    let mut seen_api_hashes = std::collections::HashSet::new();
    for item in doc.operators {
        validate_name(&item.name)?;
        if !names.insert(item.name.clone()) {
            anyhow::bail!("duplicate operator name {:?}", item.name);
        }
        let role = OperatorRole::parse(&item.role).ok_or_else(|| {
            anyhow::anyhow!("invalid operator role {:?} for {}", item.role, item.name)
        })?;
        let hb = hex::decode(item.token_sha256.trim())?;
        if hb.len() != 32 {
            anyhow::bail!("token_sha256 must be 32-byte hex for {}", item.name);
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hb);
        if !seen_hashes.insert(hash) {
            anyhow::bail!("duplicate token_sha256 across operators ({})", item.name);
        }
        let api_key_hash = match item.api_key_sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(ak_hex) => {
                let ab = hex::decode(ak_hex)?;
                if ab.len() != 32 {
                    anyhow::bail!("api_key_sha256 must be 32-byte hex for {}", item.name);
                }
                let mut ak = [0u8; 32];
                ak.copy_from_slice(&ab);
                if constant_time_eq(&ak, &hash) {
                    anyhow::bail!(
                        "operator {} api_key_sha256 must be strictly distinct from token_sha256",
                        item.name
                    );
                }
                if !seen_api_hashes.insert(ak) {
                    anyhow::bail!("duplicate api_key_sha256 across operators ({})", item.name);
                }
                Some(ak)
            }
            None => None,
        };
        entries.push(HashEntry {
            name: item.name,
            role,
            hash,
            api_key_hash,
        });
    }
    Ok(LoadedOperators {
        entries,
        mtime,
        len,
        content_hash,
    })
}

/// RBAC matrix for REPL / control commands. Unknown commands default to `Admin` (fail-safe).
pub fn required_role_for_command(cmd: &str) -> OperatorRole {
    match cmd {
        "help" | "detail" | "topo" | "tunnels" | "status" | "identity" | "revoked"
        | "fleet-roots" | "back" | "exit" | "quit" | "detach" | "use" => OperatorRole::Viewer,
        "listen" | "connect" | "socks" | "stopsocks" | "forward" | "stopforward" | "backward"
        | "stopbackward" | "upload" | "download" | "shell" | "ssh" | "sshtunnel" | "addmemo"
        | "delmemo" => OperatorRole::Operator,
        _ => OperatorRole::Admin,
    }
}

/// Prepends a login command from a `0600` token file for non-interactive `attach` batches.
pub fn attach_exec_with_login(
    mut exec: Vec<String>,
    operator_token_file: Option<&Path>,
    json: bool,
) -> anyhow::Result<Vec<String>> {
    let Some(path) = operator_token_file else {
        return Ok(exec);
    };
    let token = undertow_transport::read_private_secret(path)?;
    if token.trim().is_empty() {
        anyhow::bail!("operator token file {} is empty", path.display());
    }
    if exec.is_empty() && !json {
        // Interactive TTY session: user runs `login token=...` inside the console.
        return Ok(exec);
    }
    exec.insert(0, format!("login token={}", token.trim()));
    Ok(exec)
}

/// Offline `operator-token` subcommand: generates a random token file (0600) and prints TOML hash entry.
pub fn generate_operator_token_cli(name: &str, role: &str, out_file: &Path) -> anyhow::Result<()> {
    generate_operator_token_with_api_key_cli(name, role, out_file, None)
}

/// Offline `operator-token` subcommand with optional isolated proxy-knock API key file (`0600`).
pub fn generate_operator_token_with_api_key_cli(
    name: &str,
    role: &str,
    out_file: &Path,
    api_key_out: Option<&Path>,
) -> anyhow::Result<()> {
    validate_name(name)?;
    let parsed_role = OperatorRole::parse(role)
        .ok_or_else(|| anyhow::anyhow!("role must be viewer, operator, or admin"))?;
    let mut raw = [0u8; 32];
    undertow_transport::fill_random(&mut raw)?;
    let token = hex::encode(raw);
    undertow_transport::write_private_file(out_file, format!("{token}\n").as_bytes())?;
    println!("[[operators]]");
    println!("name = {name:?}");
    println!("role = {:?}", parsed_role.as_str());
    println!("token_sha256 = {:?}", OperatorRegistry::hash_token(&token));
    if let Some(ak_file) = api_key_out {
        let mut ak_raw = [0u8; 32];
        undertow_transport::fill_random(&mut ak_raw)?;
        let api_key = hex::encode(ak_raw);
        undertow_transport::write_private_file(ak_file, format!("{api_key}\n").as_bytes())?;
        println!(
            "api_key_sha256 = {:?}",
            OperatorRegistry::hash_token(&api_key)
        );
        println!(
            "# isolated proxy knock API key written to {} (0600); knock via: curl -X POST <url>/api/v1/allowlist/knock -H \"Authorization: Bearer $(cat {})\"",
            ak_file.display(),
            ak_file.display()
        );
    }
    println!(
        "# login token written to {} (0600); login via: login token=$(cat {})",
        out_file.display(),
        out_file.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn role_hierarchy_and_unknown_command_default_admin() {
        assert!(OperatorRole::Admin.rank() > OperatorRole::Operator.rank());
        assert!(OperatorRole::Operator.rank() > OperatorRole::Viewer.rank());
        assert_eq!(required_role_for_command("detail"), OperatorRole::Viewer);
        assert_eq!(required_role_for_command("socks"), OperatorRole::Operator);
        assert_eq!(required_role_for_command("revoke"), OperatorRole::Admin);
        assert_eq!(
            required_role_for_command("brand-new-cmd"),
            OperatorRole::Admin
        );
    }

    #[test]
    fn registry_from_file_permissions_and_hot_reload() {
        let dir = std::env::temp_dir().join(format!("ut3-ops-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ops.toml");
        let write_ops = |token: &str| {
            let raw = format!(
                "version = 1\n[[operators]]\nname = \"alice\"\nrole = \"operator\"\ntoken_sha256 = \"{}\"\n",
                OperatorRegistry::hash_token(token)
            );
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(raw.as_bytes()).unwrap();
            drop(f);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        };
        write_ops("tok-one");
        let reg = OperatorRegistry::from_file(&path).unwrap();
        let id = reg.authenticate("tok-one").unwrap();
        assert_eq!(id.name, "alice");
        assert_eq!(id.role, OperatorRole::Operator);
        assert!(reg.authenticate("wrong").is_none());

        // 0644 rejected
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(OperatorRegistry::from_file(&path).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
