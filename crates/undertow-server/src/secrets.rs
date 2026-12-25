use std::path::Path;

use anyhow::{bail, Context};
use undertow_transport::read_private_secret;

/// Resolves a data-plane secret in strict precedence order:
/// explicit secret file (0600-verified) > non-empty CLI value > environment variable > "".
/// Explicitly pointing at an empty file never silently falls back to another source.
pub fn resolve_secret_from(
    secret_file: Option<&Path>,
    cli_secret: &str,
    env_var: &str,
) -> anyhow::Result<String> {
    if let Some(path) = secret_file {
        return read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read secret file {}", path.display()));
    }
    if !cli_secret.is_empty() {
        return Ok(cli_secret.to_string());
    }
    if let Ok(v) = std::env::var(env_var) {
        return Ok(v);
    }
    Ok(String::new())
}

/// Resolves the isolated management-plane admin token:
/// `--admin-token-file` (0600-verified) > `--admin-token` > `UNDERTOW_ADMIN_TOKEN` env.
/// Never falls back to the data-plane fleet secret.
pub fn resolve_admin_token(
    token_file: Option<&Path>,
    token: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if let Some(path) = token_file {
        let tok = read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read admin token file {}", path.display()))?;
        if tok.is_empty() {
            bail!("admin token file {} is empty", path.display());
        }
        return Ok(Some(tok));
    }
    if let Some(t) = token {
        if t.trim().is_empty() {
            bail!("--admin-token must not be empty");
        }
        return Ok(Some(t.to_string()));
    }
    match std::env::var("UNDERTOW_ADMIN_TOKEN") {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v)),
        _ => Ok(None),
    }
}
