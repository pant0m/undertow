//! Cross-OS one-click install & run command generator (Linux, macOS, Windows PowerShell).
//!
//! Security properties:
//! - Payloads (`node.toml`, `enroll.token` / `node-<uuid>.bundle`) are RFC 4648 Base64-encoded
//!   so no shell/PowerShell metacharacter can ever break quoting.
//! - Optional `bin_url` is validated against a strict scheme + character allowlist (`https://` or
//!   `http://`, zero quotes/whitespace/shell metacharacters).
//! - All generated Unix scripts run with `set -eu; umask 077`, `chmod 700` dir and `chmod 600`
//!   files; Windows scripts lock directory ACLs via `icacls /inheritance:r` BEFORE writing secrets.
//! - Credentials are never passed on `undertow-node` process argv (`--config <path>` only).

use serde::Serialize;

use crate::web_console::error::ApiError;
use crate::web_console::state::SharedWebState;

const MAX_BIN_URL_LEN: usize = 256;

/// Builds a cross-OS one-click bootstrap bundle and stores it as a single-use JSON delivery.
pub fn store_bootstrap_delivery(
    st: &SharedWebState,
    actor: &str,
    node_toml: &str,
    cred_filename: &str,
    cred_content: &str,
    is_bundle: bool,
    bin_url: Option<&str>,
) -> Result<String, ApiError> {
    let bundle = build_bootstrap_bundle(node_toml, cred_filename, cred_content, is_bundle, bin_url)?;
    let bytes = serde_json::to_vec(&bundle)
        .map_err(|_| ApiError::unavailable("serialize_failed", "序列化一键安装命令失败。"))?;
    st.deliveries
        .put(
            actor.to_string(),
            "undertow-bootstrap.json".to_string(),
            "application/json; charset=utf-8".to_string(),
            bytes,
        )
        .map_err(|e| {
            if e.to_string().contains("delivery_budget_exceeded") {
                ApiError::new(
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    "delivery_budget_exceeded",
                    "当前待领取的一次性交付项占用内存已达上限，请先领取旧文件或稍后重试。",
                )
            } else {
                ApiError::unavailable("csprng_failed", "生成一次性交付 ID 失败。")
            }
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapBundle {
    pub default_os: &'static str,
    pub cred_filename: String,
    pub is_bundle: bool,
    pub bin_url: Option<String>,
    pub linux_daemon: String,
    pub linux_service: String,
    pub macos_daemon: String,
    pub macos_service: String,
    pub windows_daemon: String,
    pub windows_service: String,
    pub uninstall_linux: String,
    pub uninstall_macos: String,
    pub uninstall_windows: String,
}

/// Validates an optional binary/release base URL (`https://` or `http://`) against a strict
/// shell-safe character allowlist.
pub fn validate_optional_bin_url(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > MAX_BIN_URL_LEN {
        return Err(ApiError::bad_request(
            "节点程序下载地址过长（最多 256 个字符）。",
        ));
    }
    if !(s.starts_with("https://") || s.starts_with("http://")) {
        return Err(ApiError::bad_request(
            "节点程序下载地址必须以 https:// 或 http:// 开头。",
        ));
    }
    let after_scheme = if let Some(rest) = s.strip_prefix("https://") {
        rest
    } else {
        s.strip_prefix("http://").unwrap_or("")
    };
    if after_scheme.is_empty() || after_scheme.starts_with('/') {
        return Err(ApiError::bad_request(
            "节点程序下载地址缺少有效主机名。",
        ));
    }
    let valid_chars = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b':' | b'/' | b'?' | b'=' | b'%' | b'+'
            )
    });
    if !valid_chars {
        return Err(ApiError::bad_request(
            "节点程序下载地址包含非法字符（禁止空格、引号及 Shell 控制符）。",
        ));
    }
    Ok(Some(s.to_string()))
}

/// Resolves default server-side `UNDERTOW_NODE_BIN_URL` if set and valid.
pub fn env_default_bin_url() -> Option<String> {
    let raw = std::env::var("UNDERTOW_NODE_BIN_URL").ok()?;
    validate_optional_bin_url(Some(&raw)).ok().flatten()
}

/// Standard RFC 4648 Base64 encoder (zero extra dependencies).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn validate_cred_filename(name: &str) -> Result<&str, ApiError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(ApiError::bad_request("无效的节点凭据文件名。"));
    }
    Ok(name)
}

/// Builds the full cross-OS one-click install/run + uninstall command bundle.
pub fn build_bootstrap_bundle(
    node_toml: &str,
    cred_filename: &str,
    cred_content: &str,
    is_bundle: bool,
    bin_url: Option<&str>,
) -> Result<BootstrapBundle, ApiError> {
    let cred_file = validate_cred_filename(cred_filename)?;
    let validated_url = validate_optional_bin_url(bin_url)?;
    let url_str = validated_url.as_deref().unwrap_or("");
    let cfg_b64 = base64_encode(node_toml.as_bytes());
    let cred_b64 = base64_encode(cred_content.as_bytes());

    let linux_common = build_unix_setup(false, is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);
    let macos_common = build_unix_setup(true, is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);

    let linux_daemon = format!(
        " sh -c '{linux_common} cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] undertow-node running (dir=$D)\" && \"$B\" --config \"$D/node.toml\" --status'"
    );
    let linux_service = format!(
        " sh -c '{linux_common} {svc}'",
        svc = linux_systemd_tail()
    );

    let macos_daemon = format!(
        " sh -c '{macos_common} cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] undertow-node running (dir=$D)\" && \"$B\" --config \"$D/node.toml\" --status'"
    );
    let macos_service = format!(
        " sh -c '{macos_common} {svc}'",
        svc = macos_launchd_tail()
    );

    let windows_daemon =
        build_windows_script(false, is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);
    let windows_service =
        build_windows_script(true, is_bundle, cred_file, &cfg_b64, &cred_b64, url_str);

    let uninstall_linux = "sh -c 'set -eu; D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\"; if [ \"$(id -u)\" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then systemctl disable --now undertow-node 2>/dev/null || true; rm -f /etc/systemd/system/undertow-node.service; systemctl daemon-reload 2>/dev/null || true; elif command -v systemctl >/dev/null 2>&1; then systemctl --user disable --now undertow-node 2>/dev/null || true; rm -f \"$HOME/.config/systemd/user/undertow-node.service\"; systemctl --user daemon-reload 2>/dev/null || true; fi; if [ -f \"$D/node.pid\" ]; then B=\"$(command -v undertow-node 2>/dev/null || echo \"$D/undertow-node\")\"; [ -x \"$B\" ] && \"$B\" --config \"$D/node.toml\" --stop 2>/dev/null || true; fi; rm -rf \"$D\"; echo \"[OK] undertow-node stopped and removed ($D)\"'".to_string();

    let uninstall_macos = "sh -c 'set -eu; D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\"; P=\"$HOME/Library/LaunchAgents/io.undertow.node.plist\"; launchctl bootout \"gui/$(id -u)/io.undertow.node\" 2>/dev/null || launchctl unload \"$P\" 2>/dev/null || true; rm -f \"$P\"; if [ -f \"$D/node.pid\" ]; then B=\"$(command -v undertow-node 2>/dev/null || echo \"$D/undertow-node\")\"; [ -x \"$B\" ] && \"$B\" --config \"$D/node.toml\" --stop 2>/dev/null || true; fi; rm -rf \"$D\"; echo \"[OK] undertow-node stopped and removed ($D)\"'".to_string();

    let uninstall_windows = "& { $ErrorActionPreference='SilentlyContinue'; Stop-ScheduledTask -TaskName 'UndertowNode'; Unregister-ScheduledTask -TaskName 'UndertowNode' -Confirm:$false; foreach ($D in @($env:UNDERTOW_DIR, (Join-Path $env:LOCALAPPDATA 'Undertow'), 'C:\\ProgramData\\Undertow')) { if ($D -and (Test-Path $D)) { $B = Join-Path $D 'undertow-node.exe'; if (-not (Test-Path $B)) { $cmd = Get-Command undertow-node.exe -EA SilentlyContinue; if ($cmd) { $B = $cmd.Source } }; if ($B -and (Test-Path (Join-Path $D 'node.pid'))) { & $B --config (Join-Path $D 'node.toml') --stop | Out-Null }; Remove-Item -Recurse -Force $D } }; Write-Host '[OK] undertow-node stopped and removed' }".to_string();

    Ok(BootstrapBundle {
        default_os: "linux",
        cred_filename: cred_file.to_string(),
        is_bundle,
        bin_url: validated_url,
        linux_daemon,
        linux_service,
        macos_daemon,
        macos_service,
        windows_daemon,
        windows_service,
        uninstall_linux,
        uninstall_macos,
        uninstall_windows,
    })
}

/// Builds the POSIX `sh` setup prelude (strictly ZERO single quotes inside!).
fn build_unix_setup(
    is_macos: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    bin_url: &str,
) -> String {
    let dir_expr = if is_bundle {
        "D=\"${UNDERTOW_DIR:-$([ -f ./node.id ] && pwd || echo \"$HOME/.undertow-node\")}\""
    } else if is_macos {
        "D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\""
    } else {
        "D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\""
    };
    let archive_suffix = if is_macos {
        "apple-darwin.tar.gz"
    } else {
        "unknown-linux-musl.tar.gz"
    };
    let mac_xattr = if is_macos {
        "xattr -d com.apple.quarantine \"$B\" >/dev/null 2>&1 || true; "
    } else {
        ""
    };
    let bundle_guard = if is_bundle {
        "if [ ! -f \"$D/node.id\" ]; then echo \"[!] Offline cert bundle requires existing node.id in $D (run in the dir containing node.id or set UNDERTOW_DIR)\" >&2; exit 1; fi; "
    } else {
        ""
    };

    format!(
        "set -eu; umask 077; {dir_expr}; mkdir -p \"$D\"; chmod 700 \"$D\"; \
         b64d(){{ if echo YQ== | base64 -d >/dev/null 2>&1; then base64 -d; else base64 -D; fi; }}; \
         printf \"%s\" \"{cfg_b64}\" | b64d > \"$D/node.toml\"; \
         printf \"%s\" \"{cred_b64}\" | b64d > \"$D/{cred_file}\"; \
         chmod 600 \"$D/node.toml\" \"$D/{cred_file}\"; \
         {bundle_guard}\
         B=\"\"; \
         if [ -x \"$D/undertow-node\" ]; then B=\"$D/undertow-node\"; \
         elif command -v undertow-node >/dev/null 2>&1; then B=\"$(command -v undertow-node)\"; \
         elif [ -x /usr/local/bin/undertow-node ]; then B=\"/usr/local/bin/undertow-node\"; \
         elif [ -x ./undertow-node ]; then B=\"$(pwd)/undertow-node\"; fi; \
         if [ -z \"$B\" ]; then \
           U=\"${{UNDERTOW_BIN_URL:-{bin_url}}}\"; \
           if [ -z \"$U\" ]; then echo \"[!] Config written to $D (0600), but undertow-node binary not found. Put undertow-node in PATH or set UNDERTOW_BIN_URL=https://... and re-run.\" >&2; exit 1; fi; \
           A=\"$(uname -m)\"; case \"$A\" in x86_64|amd64) T=\"x86_64\";; aarch64|arm64) T=\"aarch64\";; *) echo \"Unsupported arch: $A\" >&2; exit 1;; esac; \
           case \"$U\" in *.tar.gz|*.tgz|*/undertow-node) DL=\"$U\";; *) DL=\"${{U%/}}/undertow-client-${{T}}-{archive_suffix}\";; esac; \
           TMP=\"$D/.undertow-node.dl\"; \
           if command -v curl >/dev/null 2>&1; then curl -fsSL \"$DL\" -o \"$TMP\"; \
           elif command -v wget >/dev/null 2>&1; then wget -qO \"$TMP\" \"$DL\"; \
           else echo \"[!] Need curl or wget to download $DL\" >&2; exit 1; fi; \
           case \"$DL\" in *.tar.gz|*.tgz) tar -xzf \"$TMP\" -C \"$D\" undertow-node && rm -f \"$TMP\";; *) mv -f \"$TMP\" \"$D/undertow-node\";; esac; \
           chmod 700 \"$D/undertow-node\"; B=\"$D/undertow-node\"; \
         fi; \
         {mac_xattr}\
         if [ -f \"$D/node.pid\" ]; then \"$B\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi;"
    )
}

fn linux_systemd_tail() -> &'static str {
    "if [ \"$(id -u)\" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then \
       printf \"[Unit]\\nDescription=Undertow Relay Node\\nAfter=network-online.target\\nWants=network-online.target\\n\\n[Service]\\nType=simple\\nWorkingDirectory=%s\\nExecStart=%s --config %s/node.toml\\nRestart=always\\nRestartSec=3\\n\\n[Install]\\nWantedBy=multi-user.target\\n\" \"$D\" \"$B\" \"$D\" > /etc/systemd/system/undertow-node.service; \
       chmod 644 /etc/systemd/system/undertow-node.service; \
       systemctl daemon-reload && systemctl enable --now undertow-node && echo \"[OK] systemd service undertow-node active (dir=$D)\"; \
     elif command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then \
       mkdir -p \"$HOME/.config/systemd/user\"; \
       printf \"[Unit]\\nDescription=Undertow Relay Node\\nAfter=network-online.target\\n\\n[Service]\\nType=simple\\nWorkingDirectory=%s\\nExecStart=%s --config %s/node.toml\\nRestart=always\\nRestartSec=3\\n\\n[Install]\\nWantedBy=default.target\\n\" \"$D\" \"$B\" \"$D\" > \"$HOME/.config/systemd/user/undertow-node.service\"; \
       systemctl --user daemon-reload && systemctl --user enable --now undertow-node && echo \"[OK] user systemd service undertow-node active (dir=$D)\"; \
     else \
       cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] systemd unavailable; running via --daemon (dir=$D)\"; \
     fi"
}

fn macos_launchd_tail() -> &'static str {
    "mkdir -p \"$HOME/Library/LaunchAgents\"; P=\"$HOME/Library/LaunchAgents/io.undertow.node.plist\"; \
     printf \"<?xml version=\\\"1.0\\\" encoding=\\\"UTF-8\\\"?>\\n<!DOCTYPE plist PUBLIC \\\"-//Apple//DTD PLIST 1.0//EN\\\" \\\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\\\">\\n<plist version=\\\"1.0\\\"><dict>\\n<key>Label</key><string>io.undertow.node</string>\\n<key>ProgramArguments</key><array><string>%s</string><string>--config</string><string>%s/node.toml</string></array>\\n<key>WorkingDirectory</key><string>%s</string>\\n<key>RunAtLoad</key><true/>\\n<key>KeepAlive</key><true/>\\n<key>StandardOutPath</key><string>%s/node.log</string>\\n<key>StandardErrorPath</key><string>%s/node.log</string>\\n</dict></plist>\\n\" \"$B\" \"$D\" \"$D\" \"$D\" \"$D\" > \"$P\"; \
     chmod 600 \"$P\"; \
     launchctl bootout \"gui/$(id -u)/io.undertow.node\" >/dev/null 2>&1 || launchctl unload \"$P\" >/dev/null 2>&1 || true; \
     launchctl bootstrap \"gui/$(id -u)\" \"$P\" >/dev/null 2>&1 || launchctl load -w \"$P\"; \
     echo \"[OK] macOS LaunchAgent io.undertow.node active (dir=$D)\""
}

fn build_windows_script(
    as_service: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    bin_url: &str,
) -> String {
    let dir_init = if is_bundle {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } elseif (Test-Path '.\\node.id') { (Get-Location).Path } else { Join-Path $env:LOCALAPPDATA 'Undertow' };"
    } else if as_service {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } elseif ($adm) { 'C:\\ProgramData\\Undertow' } else { Join-Path $env:LOCALAPPDATA 'Undertow' };"
    } else {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } else { Join-Path $env:LOCALAPPDATA 'Undertow' };"
    };
    let acl_line = if as_service {
        "if ($adm) { icacls $D /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null } else { icacls $D /inheritance:r /grant:r (\"$env:USERNAME\" + ':(OI)(CI)F') | Out-Null };"
    } else {
        "icacls $D /inheritance:r /grant:r (\"$env:USERNAME\" + ':(OI)(CI)F') | Out-Null;"
    };
    let bundle_guard = if is_bundle {
        "if (-not (Test-Path (Join-Path $D 'node.id'))) { throw \"Offline cert bundle requires existing node.id in $D (run in dir with node.id or set `$env:UNDERTOW_DIR)\" }; "
    } else {
        ""
    };
    let run_tail = if as_service {
        "$cfg = Join-Path $D 'node.toml'; \
         $act = New-ScheduledTaskAction -Execute $B -Argument ('--config \"' + $cfg + '\"') -WorkingDirectory $D; \
         $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero); \
         if ($adm) { \
           $trg = New-ScheduledTaskTrigger -AtStartup; \
           $prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
           Register-ScheduledTask -TaskName 'UndertowNode' -Action $act -Trigger $trg -Settings $set -Principal $prn -Force | Out-Null; \
         } else { \
           $trg = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; \
           Register-ScheduledTask -TaskName 'UndertowNode' -Action $act -Trigger $trg -Settings $set -Force | Out-Null; \
         }; \
         Start-ScheduledTask -TaskName 'UndertowNode'; \
         Write-Host \"[OK] ScheduledTask UndertowNode started (dir=$D)\""
    } else {
        "Push-Location $D; try { & $B --config (Join-Path $D 'node.toml') --daemon; Write-Host \"[OK] undertow-node running (dir=$D)\"; & $B --config (Join-Path $D 'node.toml') --status } finally { Pop-Location }"
    };

    format!(
        "& {{ $ErrorActionPreference='Stop'; \
         $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
         {dir_init} \
         New-Item -ItemType Directory -Force -Path $D | Out-Null; \
         {acl_line} \
         [IO.File]::WriteAllBytes((Join-Path $D 'node.toml'), [Convert]::FromBase64String('{cfg_b64}')); \
         [IO.File]::WriteAllBytes((Join-Path $D '{cred_file}'), [Convert]::FromBase64String('{cred_b64}')); \
         {bundle_guard}\
         $B = $null; \
         if (Test-Path (Join-Path $D 'undertow-node.exe')) {{ $B = Join-Path $D 'undertow-node.exe' }} \
         elseif (Get-Command undertow-node.exe -EA SilentlyContinue) {{ $B = (Get-Command undertow-node.exe).Source }} \
         elseif (Test-Path '.\\undertow-node.exe') {{ $B = (Resolve-Path '.\\undertow-node.exe').Path }}; \
         if (-not $B) {{ \
           $U = if ($env:UNDERTOW_BIN_URL) {{ $env:UNDERTOW_BIN_URL }} else {{ '{bin_url}' }}; \
           if (-not $U) {{ throw \"Config written to $D. Place undertow-node.exe there or set `$env:UNDERTOW_BIN_URL='https://...' and re-run.\" }}; \
           $dl = if ($U -match '\\.(zip|exe)$') {{ $U }} else {{ $U.TrimEnd('/') + '/undertow-client-x86_64-pc-windows-msvc.zip' }}; \
           [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
           $tmp = Join-Path $D '.undertow-node.dl'; \
           Invoke-WebRequest -UseBasicParsing -Uri $dl -OutFile $tmp; \
           if ($dl -match '\\.zip$') {{ Expand-Archive -Path $tmp -DestinationPath $D -Force; Remove-Item $tmp -Force }} \
           else {{ Move-Item $tmp (Join-Path $D 'undertow-node.exe') -Force }}; \
           $B = Join-Path $D 'undertow-node.exe'; \
         }}; \
         if (Test-Path (Join-Path $D 'node.pid')) {{ try {{ & $B --config (Join-Path $D 'node.toml') --stop | Out-Null }} catch {{}} }}; \
         {run_tail} }}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn bin_url_validation_blocks_injection_and_bad_schemes() {
        assert_eq!(validate_optional_bin_url(None).unwrap(), None);
        assert_eq!(validate_optional_bin_url(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_optional_bin_url(Some(
                "https://github.com/pant0m/Stowaway/releases/latest/download"
            ))
            .unwrap()
            .as_deref(),
            Some("https://github.com/pant0m/Stowaway/releases/latest/download")
        );
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://example.com/a;id",
            "https://example.com/$(whoami)",
            "https://example.com/a'b",
            "https://example.com/a\"b",
            "https://example.com/a b",
            "https://",
        ] {
            assert!(
                validate_optional_bin_url(Some(bad)).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn generated_scripts_are_quote_safe_and_contain_permissions() {
        let toml = "version = 2\n[network]\nconnect = \"1.2.3.4:443\"\nup = \"ws\"\n";
        let tok = "deadbeef0123456789\n";
        let b = build_bootstrap_bundle(
            toml,
            "enroll.token",
            tok,
            false,
            Some("https://dl.example.com/releases"),
        )
        .unwrap();

        for (label, cmd) in [
            ("linux_daemon", &b.linux_daemon),
            ("linux_service", &b.linux_service),
            ("macos_daemon", &b.macos_daemon),
            ("macos_service", &b.macos_service),
        ] {
            // Exactly 2 single quotes wrapping `sh -c '...'` -> zero unescaped inner single quotes!
            let sq_count = cmd.chars().filter(|&c| c == '\'').count();
            assert_eq!(sq_count, 2, "{label} must have exactly 2 single quotes: {cmd}");
            assert!(cmd.contains("umask 077"), "{label} missing umask 077");
            assert!(cmd.contains("chmod 600"), "{label} missing chmod 600");
            assert!(!cmd.contains('\n'), "{label} must be a single pasteable line");
        }
        assert!(b.macos_daemon.contains("com.apple.quarantine"));
        assert!(b.macos_service.contains("io.undertow.node.plist"));
        assert!(b.linux_service.contains("undertow-node.service"));
        assert!(b.windows_daemon.contains("icacls $D /inheritance:r"));
        assert!(b.windows_daemon.contains("--daemon"));
        assert!(b.windows_service.contains("Register-ScheduledTask"));
        assert!(!b.windows_daemon.contains('\n'));
        assert!(!b.windows_service.contains('\n'));
    }
}
