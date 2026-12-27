use std::path::Path;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use undertow_transport::{validate_private_file, write_private_file};

pub(crate) const REVOCATION_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevocationRecord {
    pub version: u32,
    pub uuids: Vec<String>,
    pub pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub serials: Vec<u64>,
}

impl Default for RevocationRecord {
    fn default() -> Self {
        Self {
            version: REVOCATION_VERSION,
            uuids: Vec::new(),
            pubkeys_hex: Vec::new(),
            serials: Vec::new(),
        }
    }
}

pub(crate) fn load_revocation_file(path: &Path) -> anyhow::Result<RevocationRecord> {
    if !path.exists() {
        return Ok(RevocationRecord::default());
    }
    validate_private_file(path)
        .map_err(anyhow::Error::new)
        .with_context(|| {
            format!(
                "invalid --revocation-file permissions/type: {}",
                path.display()
            )
        })?;
    let meta = std::fs::metadata(path)?;
    if meta.len() > 4 * 1024 * 1024 {
        bail!("revocation file too large: {}", path.display());
    }
    let raw = std::fs::read_to_string(path)?;
    let rec: RevocationRecord = serde_json::from_str(&raw)
        .with_context(|| format!("corrupt revocation file JSON: {}", path.display()))?;
    if rec.version != REVOCATION_VERSION {
        bail!(
            "unsupported revocation file version {} (expected {}) in {}",
            rec.version,
            REVOCATION_VERSION,
            path.display()
        );
    }
    for pk in &rec.pubkeys_hex {
        let bytes = hex::decode(pk).with_context(|| {
            format!(
                "invalid hex public key in revocation file {}",
                path.display()
            )
        })?;
        if bytes.len() != 32 {
            bail!(
                "revocation public key must decode to 32 bytes, got {} in {}",
                bytes.len(),
                path.display()
            );
        }
    }
    Ok(rec)
}

pub(crate) fn save_revocation_file(path: &Path, record: &RevocationRecord) -> anyhow::Result<()> {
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
    let mut bytes = serde_json::to_vec_pretty(record)?;
    bytes.push(b'\n');
    write_private_file(path, &bytes).map_err(anyhow::Error::new)?;
    Ok(())
}
