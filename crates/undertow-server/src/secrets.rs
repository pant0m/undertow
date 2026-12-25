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
    resolve_secret_with_toml(secret_file, cli_secret, env_var, None)
}

/// Full precedence chain for the data-plane fleet secret:
/// `--secret-file` > non-empty `--secret` > environment variable > TOML `secret_file` > "".
pub fn resolve_secret_with_toml(
    secret_file: Option<&Path>,
    cli_secret: &str,
    env_var: &str,
    toml_secret_file: Option<&Path>,
) -> anyhow::Result<String> {
    let env_val = std::env::var(env_var).ok();
    resolve_secret_from_lookup(
        secret_file,
        cli_secret,
        env_val.as_deref(),
        toml_secret_file,
    )
}

/// Pure lookup-driven precedence resolver (testable without mutating process environment):
/// secret_file > non-empty cli_secret > non-empty env_secret > toml_secret_file > "".
pub fn resolve_secret_from_lookup(
    secret_file: Option<&Path>,
    cli_secret: &str,
    env_secret: Option<&str>,
    toml_secret_file: Option<&Path>,
) -> anyhow::Result<String> {
    if let Some(path) = secret_file {
        return read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read secret file {}", path.display()));
    }
    if !cli_secret.is_empty() {
        return Ok(cli_secret.to_string());
    }
    if let Some(v) = env_secret {
        return Ok(v.to_string());
    }
    if let Some(path) = toml_secret_file {
        return read_private_secret(path)
            .map_err(anyhow::Error::new)
            .with_context(|| format!("failed to read TOML secret file {}", path.display()));
    }
    Ok(String::new())
}

pub fn resolve_admin_token(
    token_file: Option<&Path>,
    token: Option<&str>,
) -> anyhow::Result<Option<String>> {
    resolve_admin_token_with_toml(token_file, token, None)
}

fn read_admin_token_file(path: &Path) -> anyhow::Result<String> {
    let tok = read_private_secret(path)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("failed to read admin token file {}", path.display()))?;
    if tok.is_empty() {
        bail!("admin token file {} is empty", path.display());
    }
    Ok(tok)
}

/// Strict management token precedence:
/// `--admin-token-file` > `--admin-token` > `UNDERTOW_ADMIN_TOKEN` > TOML `admin_token_file`.
/// Never falls back to the data-plane fleet secret.
pub fn resolve_admin_token_with_toml(
    token_file: Option<&Path>,
    token: Option<&str>,
    toml_token_file: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    let env_token = std::env::var("UNDERTOW_ADMIN_TOKEN").ok();
    resolve_admin_token_from_lookup(token_file, token, env_token.as_deref(), toml_token_file)
}

pub fn resolve_admin_token_from_lookup(
    token_file: Option<&Path>,
    token: Option<&str>,
    env_token: Option<&str>,
    toml_token_file: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    if let Some(path) = token_file {
        return Ok(Some(read_admin_token_file(path)?));
    }
    if let Some(t) = token {
        if t.trim().is_empty() {
            bail!("--admin-token must not be empty");
        }
        return Ok(Some(t.to_string()));
    }
    if let Some(v) = env_token.filter(|v| !v.trim().is_empty()) {
        return Ok(Some(v.to_string()));
    }
    if let Some(path) = toml_token_file {
        return Ok(Some(read_admin_token_file(path)?));
    }
    Ok(None)
}
