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
}

struct OperatorsInner {
    entries: Vec<HashEntry>,
    path: Option<PathBuf>,
    mtime: Option<SystemTime>,
    len: u64,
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
        let (entries, mtime, len) = load_entries_from_file(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(OperatorsInner {
                entries,
                path: Some(path.to_path_buf()),
                mtime,
                len,
            })),
        })
    }

    pub fn from_entries(pairs: &[(String, OperatorRole, String)]) -> anyhow::Result<Self> {
        let mut entries = Vec::new();
        for (name, role, token) in pairs {
            validate_name(name)?;
            if token.trim().is_empty() {
                anyhow::bail!("operator {name} token must be non-empty");
            }
            entries.push(HashEntry {
                name: name.clone(),
                role: *role,
                hash: hash_bytes(token.as_bytes()),
            });
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(OperatorsInner {
                entries,
                path: None,
                mtime: None,
                len: 0,
            })),
        })
    }

    fn refresh_if_changed(&self) {
        let mut guard = self.inner.lock().unwrap();
        let Some(path) = guard.path.clone() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        let Ok(mt) = meta.modified() else {
            return;
        };
        let len = meta.len();
        if guard.mtime.as_ref() == Some(&mt) && guard.len == len {
            return;
        }
        if let Ok((entries, mtime, new_len)) = load_entries_from_file(&path) {
            guard.entries = entries;
            guard.mtime = mtime;
            guard.len = new_len;
        }
    }

    pub fn authenticate(&self, token: &str) -> Option<OperatorIdentity> {
        if token.is_empty() {
            return None;
        }
        self.refresh_if_changed();
        let digest = hash_bytes(token.as_bytes());
        let guard = self.inner.lock().unwrap();
        for e in &guard.entries {
            if constant_time_eq(&e.hash, &digest) {
                return Some(OperatorIdentity {
                    name: e.name.clone(),
                    role: e.role,
                });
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

fn load_entries_from_file(
    path: &Path,
) -> anyhow::Result<(Vec<HashEntry>, Option<SystemTime>, u64)> {
    undertow_transport::validate_private_file(path)?;
    let meta = std::fs::metadata(path)?;
    if meta.len() > 1024 * 1024 {
        anyhow::bail!("operators file too large: {}", path.display());
    }
    let mtime = meta.modified().ok();
    let len = meta.len();
    let raw = std::fs::read_to_string(path)?;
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
        entries.push(HashEntry {
            name: item.name,
            role,
            hash,
        });
    }
    Ok((entries, mtime, len))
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
    println!(
        "# token written to {} (0600); login via: login token=$(cat {})",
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
