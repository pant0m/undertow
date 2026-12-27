//! Hardened POSIX `sh` (Linux / macOS) and Windows PowerShell (5.1 + 7+) bootstrap script builders.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::services::node_bins::NodeBinEntry;

#[derive(Debug, Clone)]
pub(super) struct ServerHttpTarget {
    pub scheme: &'static str,
    pub connect_host: String,
    pub port: u16,
    pub path: String,
    pub host_header: Option<String>,
    /// True for self-signed / IP-literal HTTPS endpoints (still protected by dual SHA-256 pinning).
    pub allow_insecure_tls: bool,
}

impl ServerHttpTarget {
    pub(super) fn is_ip_host(&self) -> bool {
        self.connect_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
    }

    /// Returns `(curl_cmd_prefix, wget_cmd_prefix, full_url_prefix)` with IPv6 brackets preserved
    /// in `--resolve` and strict TLS verification unless `allow_insecure_tls` is required.
    fn unix_fetch_parts(&self, token: &str) -> (String, Option<String>, String) {
        let host_port = format!("{}:{}", self.connect_host, self.port);
        let k_flag = if self.scheme == "https" && self.allow_insecure_tls {
            "k"
        } else {
            ""
        };
        let w_nocheck = if self.scheme == "https" && self.allow_insecure_tls {
            " --no-check-certificate"
        } else {
            ""
        };
        if let Some(dom) = &self.host_header {
            if self.scheme == "https" && self.is_ip_host() {
                // Keep brackets for IPv6 (curl requires `--resolve dom:port:[ipv6]`).
                let url = format!("https://{dom}:{}{}?_utb={token}", self.port, self.path);
                let curl_args = format!(
                    "-fsSL{k_flag} --resolve \"{dom}:{}:{}\"",
                    self.port, self.connect_host
                );
                // GNU/BusyBox wget cannot override TLS SNI when connecting by IP; require curl here.
                return (curl_args, None, url);
            }
            let url = format!("{}://{host_port}{}?_utb={token}", self.scheme, self.path);
            let curl_args = format!("-fsSL{k_flag} -H \"Host: {dom}\"");
            let wget_args = format!("{w_nocheck} --header=\"Host: {dom}\"");
            return (curl_args, Some(wget_args), url);
        }
        let url = format!("{}://{host_port}{}?_utb={token}", self.scheme, self.path);
        let curl_args = format!("-fsSL{k_flag}");
        let wget_args = w_nocheck.to_string();
        (curl_args, Some(wget_args), url)
    }

    fn ps_url_and_sni(&self, token: &str) -> (String, Option<String>, Option<String>) {
        let host_port = format!("{}:{}", self.connect_host, self.port);
        if let Some(dom) = &self.host_header {
            if self.scheme == "https" && self.is_ip_host() {
                let sni_url = format!("https://{dom}:{}{}?_utb={token}", self.port, self.path);
                let resolve_arg = format!("{dom}:{}:{}", self.port, self.connect_host);
                return (sni_url, Some(dom.clone()), Some(resolve_arg));
            }
            let url = format!("{}://{host_port}{}?_utb={token}", self.scheme, self.path);
            return (url, Some(dom.clone()), None);
        }
        let url = format!("{}://{host_port}{}?_utb={token}", self.scheme, self.path);
        (url, None, None)
    }
}

fn unix_download_stmt(
    target: &ServerHttpTarget,
    token: &str,
    kind_expr: &str,
    out_var: &str,
) -> String {
    let (curl_args, wget_opt, base_url) = target.unix_fetch_parts(token);
    let url = format!("{base_url}&t={kind_expr}");
    match wget_opt {
        Some(wget_args) => format!(
            "if command -v curl >/dev/null 2>&1; then curl {curl_args} \"{url}\" -o \"{out_var}\"; \
             elif command -v wget >/dev/null 2>&1; then wget -qO \"{out_var}\"{wget_args} \"{url}\"; \
             else echo \"[!] Need curl or wget to download Undertow\" >&2; exit 1; fi"
        ),
        None => format!(
            "if command -v curl >/dev/null 2>&1; then curl {curl_args} \"{url}\" -o \"{out_var}\"; \
             else echo \"[!] HTTPS CDN IP+SNI download requires curl\" >&2; exit 1; fi"
        ),
    }
}

/// Compact 1-line POSIX `sh` installer: fetches script from our proxy server, verifies exact
/// SHA-256 before executing, traps `EXIT INT TERM HUP`, and leaves zero single quotes inside.
pub(super) fn format_unix_curl_oneliner(
    target: &ServerHttpTarget,
    token: &str,
    script_kind: &str,
    script_sha: &str,
) -> String {
    let dl = unix_download_stmt(target, token, script_kind, "$f");
    format!(
        " sh -c 'set -eu; umask 077; f=$(mktemp); trap \"rm -f \\\"$f\\\"\" EXIT INT TERM HUP; \
         {dl}; \
         (echo \"{script_sha}  $f\" | sha256sum -c - >/dev/null 2>&1 || echo \"{script_sha}  $f\" | shasum -a 256 -c - >/dev/null 2>&1) || {{ echo \"[!] Bootstrap script SHA-256 verification failed\" >&2; exit 1; }}; \
         sh \"$f\"'"
    )
}

/// Compact 1-line Windows PowerShell (5.1 + 7+) installer with version-aware TLS handling,
/// `curl.exe --resolve` SNI support on HTTPS CDN IP edges, and exact raw-byte SHA-256 check.
pub(super) fn format_ps_oneliner(
    target: &ServerHttpTarget,
    token: &str,
    script_kind: &str,
    script_sha: &str,
) -> String {
    let (base_url, host_hdr, resolve_arg) = target.ps_url_and_sni(token);
    let full_url = format!("{base_url}&t={script_kind}");
    if let Some(res) = resolve_arg {
        let k = if target.allow_insecure_tls { " -k" } else { "" };
        return format!(
            "& {{ $ErrorActionPreference='Stop'; \
             $t=[IO.Path]::GetTempFileName(); \
             try {{ \
               & curl.exe -fsSL{k} --resolve '{res}' '{full_url}' -o $t; \
               if ($LASTEXITCODE -ne 0) {{ throw \"curl.exe failed: $LASTEXITCODE\" }}; \
               $b=[IO.File]::ReadAllBytes($t); \
               $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b))).Replace('-','').ToLower(); \
               if ($h -ne '{script_sha}') {{ throw 'Bootstrap script SHA-256 mismatch' }}; \
               iex ([Text.Encoding]::UTF8.GetString($b)) \
             }} finally {{ Remove-Item $t -Force -EA SilentlyContinue }} }}"
        );
    }

    let hdr_assign = match host_hdr {
        Some(dom) => format!("$w.Headers=@{{Host='{dom}'}}; "),
        None => String::new(),
    };
    let tls_start = if target.scheme == "https" {
        if target.allow_insecure_tls {
            "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; \
             $oldCb = [Net.ServicePointManager]::ServerCertificateValidationCallback; \
             if ($PSVersionTable.PSVersion.Major -ge 7) { $w.SkipCertificateCheck = $true } else { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }; "
        } else {
            "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; "
        }
    } else {
        ""
    };
    let tls_finally = if target.scheme == "https" && target.allow_insecure_tls {
        " finally { if ($PSVersionTable.PSVersion.Major -lt 7) { [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCb } }"
    } else {
        " finally {}"
    };

    format!(
        "& {{ $ErrorActionPreference='Stop'; $w=@{{UseBasicParsing=$true; Uri='{full_url}'}}; {hdr_assign}{tls_start}\
         try {{ \
           $r=Invoke-WebRequest @w; \
           $b=$r.RawContentStream.ToArray(); \
           $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b))).Replace('-','').ToLower(); \
           if ($h -ne '{script_sha}') {{ throw 'Bootstrap script SHA-256 mismatch' }}; \
           iex ([Text.Encoding]::UTF8.GetString($b)) \
         }}{tls_finally} }}"
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_hosted_unix_script(
    is_macos: bool,
    as_service: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    target: &ServerHttpTarget,
    token: &str,
    catalog: &HashMap<&'static str, NodeBinEntry>,
) -> String {
    let dir_expr = if is_bundle {
        "D=\"${UNDERTOW_DIR:-$([ -f ./node.id ] && pwd || echo \"$HOME/.undertow-node\")}\""
    } else if is_macos {
        "D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\""
    } else {
        "D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\""
    };
    let os_prefix = if is_macos { "darwin" } else { "linux" };
    let dl_bin = unix_download_stmt(target, token, "$PLAT", "$TMP");

    let mut case_arms = String::new();
    for arch in ["amd64", "arm64"] {
        let key = format!("{os_prefix}-{arch}");
        if let Some(entry) = catalog.get(key.as_str()) {
            let arc = if entry.is_archive { "1" } else { "0" };
            case_arms.push_str(&format!(
                "  {key}) EXP_SHA=\"{}\"; IS_ARC=\"{arc}\";;\n",
                entry.sha256_hex
            ));
        }
    }
    let mac_xattr = if is_macos {
        "xattr -d com.apple.quarantine \"$B\" >/dev/null 2>&1 || true\n"
    } else {
        ""
    };
    let bundle_guard = if is_bundle {
        "if [ ! -f \"$D/node.id\" ]; then echo \"[!] Offline cert bundle requires existing node.id in $D\" >&2; exit 1; fi\n"
    } else {
        ""
    };
    let run_tail = if as_service {
        if is_macos {
            macos_launchd_tail().to_string()
        } else {
            linux_systemd_tail().to_string()
        }
    } else {
        "cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] undertow-node running (dir=$D)\" && \"$B\" --config \"$D/node.toml\" --status".to_string()
    };

    format!(
        "#!/bin/sh\nset -eu\numask 077\n{dir_expr}\nmkdir -p \"$D\"\nchmod 700 \"$D\"\n\
         trap 'rm -rf \"$D/.undertow-node.dl\" \"$D/.ut-extract\"' EXIT INT TERM HUP\n\
         b64d(){{ if echo YQ== | base64 -d >/dev/null 2>&1; then base64 -d; else base64 -D; fi; }}\n\
         rm -f \"$D/node.toml\" \"$D/{cred_file}\"\n\
         printf \"%s\" \"{cfg_b64}\" | b64d > \"$D/node.toml\"\n\
         printf \"%s\" \"{cred_b64}\" | b64d > \"$D/{cred_file}\"\n\
         chmod 600 \"$D/node.toml\" \"$D/{cred_file}\"\n\
         {bundle_guard}\
         ARCH=\"$(uname -m)\"\n\
         case \"$ARCH\" in\n  x86_64|amd64) A=\"amd64\";;\n  aarch64|arm64) A=\"arm64\";;\n  *) echo \"Unsupported CPU arch: $ARCH\" >&2; exit 1;;\nesac\n\
         PLAT=\"{os_prefix}-$A\"\n\
         EXP_SHA=\"\"\nIS_ARC=\"0\"\n\
         case \"$PLAT\" in\n{case_arms}  *) ;;\nesac\n\
         B=\"\"\n\
         if [ -n \"$EXP_SHA\" ]; then\n\
           if [ \"$IS_ARC\" = \"0\" ] && [ -x \"$D/undertow-node\" ] && (echo \"$EXP_SHA  $D/undertow-node\" | sha256sum -c - >/dev/null 2>&1 || echo \"$EXP_SHA  $D/undertow-node\" | shasum -a 256 -c - >/dev/null 2>&1); then\n\
             B=\"$D/undertow-node\"\n\
           else\n\
             TMP=\"$D/.undertow-node.dl\"\n\
             {dl_bin}\n\
             if ! (echo \"$EXP_SHA  $TMP\" | sha256sum -c - >/dev/null 2>&1 || echo \"$EXP_SHA  $TMP\" | shasum -a 256 -c - >/dev/null 2>&1); then\n\
               rm -f \"$TMP\"; echo \"[!] Binary SHA-256 verification failed for $PLAT\" >&2; exit 1;\n\
             fi\n\
             if [ -f \"$D/node.pid\" ] && [ -x \"$D/undertow-node\" ]; then \"$D/undertow-node\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi\n\
             if [ \"$IS_ARC\" = \"1\" ]; then\n\
               rm -rf \"$D/.ut-extract\" && mkdir -p \"$D/.ut-extract\"\n\
               tar -xzf \"$TMP\" -C \"$D/.ut-extract\" undertow-node\n\
               chmod 700 \"$D/.ut-extract/undertow-node\"\n\
               mv -f \"$D/.ut-extract/undertow-node\" \"$D/undertow-node\"\n\
               rm -rf \"$D/.ut-extract\" \"$TMP\"\n\
             else\n\
               chmod 700 \"$TMP\"\n\
               mv -f \"$TMP\" \"$D/undertow-node\"\n\
             fi\n\
             B=\"$D/undertow-node\"\n\
           fi\n\
         else\n\
           if [ -x \"$D/undertow-node\" ]; then B=\"$D/undertow-node\";\n\
           elif command -v undertow-node >/dev/null 2>&1; then B=\"$(command -v undertow-node)\";\n\
           elif [ -x /usr/local/bin/undertow-node ]; then B=\"/usr/local/bin/undertow-node\";\n\
           else echo \"[!] Server has no hosted binary for $PLAT yet; place undertow-node-$PLAT in /etc/undertow/node-bins/ on server.\" >&2; exit 1; fi\n\
         fi\n\
         {mac_xattr}\
         if [ -f \"$D/node.pid\" ]; then \"$B\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi\n\
         {run_tail}\n"
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_hosted_windows_script(
    as_service: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    target: &ServerHttpTarget,
    token: &str,
    catalog: &HashMap<&'static str, NodeBinEntry>,
) -> String {
    let (base_url, host_hdr, resolve_arg) = target.ps_url_and_sni(token);
    let dir_init = if is_bundle {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } elseif (Test-Path '.\\node.id') { (Get-Location).Path } else { Join-Path $env:LOCALAPPDATA 'Undertow' }"
    } else if as_service {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } elseif ($adm) { 'C:\\ProgramData\\Undertow' } else { Join-Path $env:LOCALAPPDATA 'Undertow' }"
    } else {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } else { Join-Path $env:LOCALAPPDATA 'Undertow' }"
    };
    let acl_line = windows_acl_block(as_service);
    let bundle_guard = if is_bundle {
        "if (-not (Test-Path (Join-Path $D 'node.id'))) { throw \"Offline cert bundle requires existing node.id in $D\" }\n"
    } else {
        ""
    };
    let bin_block = if let Some(entry) = catalog.get("windows-amd64") {
        let tmp_name = if entry.is_archive {
            ".undertow-node.dl.zip"
        } else {
            ".undertow-node.dl"
        };
        let skip_check = if entry.is_archive {
            "$false"
        } else {
            "((Test-Path $B) -and ((Get-FileHash -Algorithm SHA256 $B).Hash.ToLower() -eq $exp))"
        };
        let dl_stmt = if let Some(res) = resolve_arg {
            let k = if target.allow_insecure_tls { " -k" } else { "" };
            format!(
                "& curl.exe -fsSL{k} --resolve '{res}' '{base_url}&t=windows-amd64' -o $tmp; \
                 if ($LASTEXITCODE -ne 0) {{ throw \"curl.exe failed: $LASTEXITCODE\" }}"
            )
        } else {
            let hdr_set = match host_hdr {
                Some(dom) => format!("$dw.Headers = @{{Host='{dom}'}}; "),
                None => String::new(),
            };
            let tls_prep = if target.scheme == "https" && target.allow_insecure_tls {
                "if ($PSVersionTable.PSVersion.Major -ge 7) { $dw.SkipCertificateCheck = $true }; "
            } else {
                ""
            };
            format!(
                "$dw = @{{ UseBasicParsing=$true; Uri='{base_url}&t=windows-amd64'; OutFile=$tmp }}; {hdr_set}{tls_prep}Invoke-WebRequest @dw"
            )
        };
        let install_stmt = if entry.is_archive {
            "Expand-Archive -Path $tmp -DestinationPath $D -Force"
        } else {
            "Move-Item -Path $tmp -Destination $B -Force"
        };
        format!(
            "$exp = '{}'\n\
             $B = Join-Path $D 'undertow-node.exe'\n\
             if (-not {skip_check}) {{\n\
               $tmp = Join-Path $D '{tmp_name}'\n\
               try {{\n\
                 {dl_stmt}\n\
                 if ((Get-FileHash -Algorithm SHA256 $tmp).Hash.ToLower() -ne $exp) {{ throw 'Binary SHA-256 verification failed' }}\n\
                 try {{ Stop-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue }} catch {{}}\n\
                 if ((Test-Path $B) -and (Test-Path (Join-Path $D 'node.pid'))) {{ try {{ & $B --config (Join-Path $D 'node.toml') --stop | Out-Null }} catch {{}}; Start-Sleep -Milliseconds 400 }}\n\
                 {install_stmt}\n\
               }} finally {{ Remove-Item $tmp -Force -EA SilentlyContinue }}\n\
             }}\n",
            entry.sha256_hex
        )
    } else {
        "$B = if (Test-Path (Join-Path $D 'undertow-node.exe')) { Join-Path $D 'undertow-node.exe' } elseif (Get-Command undertow-node.exe -EA SilentlyContinue) { (Get-Command undertow-node.exe).Source } else { throw 'Server has no hosted windows-amd64 binary yet; place undertow-node-windows-amd64.exe in /etc/undertow/node-bins/ on server.' }\n".to_string()
    };
    let run_tail = windows_run_tail(as_service);

    format!(
        "$ErrorActionPreference='Stop'\n\
         [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072\n\
         $oldCb = [Net.ServicePointManager]::ServerCertificateValidationCallback\n\
         try {{\n\
         {}\
         $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\n\
         {dir_init}\n\
         New-Item -ItemType Directory -Force -Path $D | Out-Null\n\
         {acl_line}\n\
         [IO.File]::WriteAllBytes((Join-Path $D 'node.toml'), [Convert]::FromBase64String('{cfg_b64}'))\n\
         [IO.File]::WriteAllBytes((Join-Path $D '{cred_file}'), [Convert]::FromBase64String('{cred_b64}'))\n\
         {bundle_guard}\
         {bin_block}\
         try {{ Stop-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue }} catch {{}}\n\
         if (Test-Path (Join-Path $D 'node.pid')) {{ try {{ & $B --config (Join-Path $D 'node.toml') --stop | Out-Null }} catch {{}}; Start-Sleep -Milliseconds 300 }}\n\
         {run_tail}\
         }} finally {{ if ($PSVersionTable.PSVersion.Major -lt 7) {{ [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCb }} }}\n",
        if target.scheme == "https" && target.allow_insecure_tls {
            "if ($PSVersionTable.PSVersion.Major -lt 7) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }\n"
        } else {
            ""
        }
    )
}

fn windows_acl_block(as_service: bool) -> &'static str {
    // Locale- and domain-independent SIDs: S-1-5-18 (SYSTEM), S-1-5-32-544 (Administrators), current user SID.
    if as_service {
        "if ($adm) { & icacls $D /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null } else { $sid = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value + ':(OI)(CI)F'; & icacls $D /inheritance:r /grant:r $sid | Out-Null }; if ($LASTEXITCODE -ne 0) { throw \"icacls failed: $LASTEXITCODE\" }"
    } else {
        "$sid = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value + ':(OI)(CI)F'; & icacls $D /inheritance:r /grant:r $sid | Out-Null; if ($LASTEXITCODE -ne 0) { throw \"icacls failed: $LASTEXITCODE\" }"
    }
}

fn windows_run_tail(as_service: bool) -> &'static str {
    if as_service {
        "$cfg = Join-Path $D 'node.toml'; \
         $act = New-ScheduledTaskAction -Execute $B -Argument ('--config \"' + $cfg + '\"') -WorkingDirectory $D; \
         $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero); \
         if ($adm) { \
           $trg = New-ScheduledTaskTrigger -AtStartup; \
           $prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
           Register-ScheduledTask -TaskName 'UndertowNode' -Action $act -Trigger $trg -Settings $set -Principal $prn -Force | Out-Null; \
         } else { \
           $curUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name; \
           $trg = New-ScheduledTaskTrigger -AtLogOn -User $curUser; \
           Register-ScheduledTask -TaskName 'UndertowNode' -Action $act -Trigger $trg -Settings $set -Force | Out-Null; \
         }; \
         Start-ScheduledTask -TaskName 'UndertowNode'; \
         Write-Host \"[OK] ScheduledTask UndertowNode started (dir=$D)\""
    } else {
        "Push-Location $D; try { & $B --config (Join-Path $D 'node.toml') --daemon; Write-Host \"[OK] undertow-node running (dir=$D)\"; & $B --config (Join-Path $D 'node.toml') --status } finally { Pop-Location }"
    }
}

pub(super) fn uninstall_linux_cmd() -> String {
    "sh -c 'set -eu; D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\"; case \"$D\" in \"\"|\"/\"|\"$HOME\") echo \"[!] Refusing unsafe UNDERTOW_DIR=$D\" >&2; exit 1;; esac; if [ \"$(id -u)\" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then systemctl disable --now undertow-node 2>/dev/null || true; rm -f /etc/systemd/system/undertow-node.service; systemctl daemon-reload 2>/dev/null || true; elif command -v systemctl >/dev/null 2>&1; then systemctl --user disable --now undertow-node 2>/dev/null || true; rm -f \"$HOME/.config/systemd/user/undertow-node.service\"; systemctl --user daemon-reload 2>/dev/null || true; fi; if [ -f \"$D/node.pid\" ]; then B=\"$([ -x \"$D/undertow-node\" ] && echo \"$D/undertow-node\" || command -v undertow-node 2>/dev/null || echo /usr/local/bin/undertow-node)\"; [ -x \"$B\" ] && \"$B\" --config \"$D/node.toml\" --stop 2>/dev/null || true; fi; rm -rf \"$D\"; echo \"[OK] undertow-node stopped and removed ($D)\"'".to_string()
}

pub(super) fn uninstall_macos_cmd() -> String {
    "sh -c 'set -eu; D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\"; case \"$D\" in \"\"|\"/\"|\"$HOME\") echo \"[!] Refusing unsafe UNDERTOW_DIR=$D\" >&2; exit 1;; esac; P=\"$HOME/Library/LaunchAgents/io.undertow.node.plist\"; launchctl bootout \"gui/$(id -u)/io.undertow.node\" 2>/dev/null || launchctl unload \"$P\" 2>/dev/null || true; rm -f \"$P\"; if [ -f \"$D/node.pid\" ]; then B=\"$([ -x \"$D/undertow-node\" ] && echo \"$D/undertow-node\" || command -v undertow-node 2>/dev/null || echo /usr/local/bin/undertow-node)\"; [ -x \"$B\" ] && \"$B\" --config \"$D/node.toml\" --stop 2>/dev/null || true; fi; rm -rf \"$D\"; echo \"[OK] undertow-node stopped and removed ($D)\"'".to_string()
}

pub(super) fn uninstall_windows_cmd() -> String {
    "& { $ErrorActionPreference='SilentlyContinue'; Stop-ScheduledTask -TaskName 'UndertowNode'; Unregister-ScheduledTask -TaskName 'UndertowNode' -Confirm:$false; Start-Sleep -Milliseconds 500; foreach ($D in @($env:UNDERTOW_DIR, (Join-Path $env:LOCALAPPDATA 'Undertow'), 'C:\\ProgramData\\Undertow')) { if ($D -and (Test-Path $D)) { $B = Join-Path $D 'undertow-node.exe'; if (-not (Test-Path $B)) { $cmd = Get-Command undertow-node.exe -EA SilentlyContinue; if ($cmd) { $B = $cmd.Source } }; if ($B -and (Test-Path (Join-Path $D 'node.pid'))) { & $B --config (Join-Path $D 'node.toml') --stop | Out-Null; Start-Sleep -Milliseconds 400 }; Remove-Item -Recurse -Force $D } }; Write-Host '[OK] undertow-node stopped and removed' }".to_string()
}

pub(super) fn build_unix_setup(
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
        "if [ ! -f \"$D/node.id\" ]; then echo \"[!] Offline cert bundle requires existing node.id in $D\" >&2; exit 1; fi; "
    } else {
        ""
    };

    format!(
        "set -eu; umask 077; {dir_expr}; mkdir -p \"$D\"; chmod 700 \"$D\"; \
         trap \"rm -rf \\\"$D/.undertow-node.dl\\\" \\\"$D/.ut-extract\\\"\" EXIT INT TERM HUP; \
         b64d(){{ if echo YQ== | base64 -d >/dev/null 2>&1; then base64 -d; else base64 -D; fi; }}; \
         rm -f \"$D/node.toml\" \"$D/{cred_file}\"; \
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
           case \"$DL\" in *.tar.gz|*.tgz) rm -rf \"$D/.ut-extract\" && mkdir -p \"$D/.ut-extract\" && tar -xzf \"$TMP\" -C \"$D/.ut-extract\" undertow-node && chmod 700 \"$D/.ut-extract/undertow-node\" && mv -f \"$D/.ut-extract/undertow-node\" \"$D/undertow-node\" && rm -rf \"$D/.ut-extract\" \"$TMP\";; *) chmod 700 \"$TMP\" && mv -f \"$TMP\" \"$D/undertow-node\";; esac; \
           B=\"$D/undertow-node\"; \
         fi; \
         {mac_xattr}\
         if [ -f \"$D/node.pid\" ]; then \"$B\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi;"
    )
}

pub(super) fn linux_systemd_tail() -> &'static str {
    "if [ \"$(id -u)\" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then \
       printf \"[Unit]\\nDescription=Undertow Relay Node\\nAfter=network-online.target\\nWants=network-online.target\\n\\n[Service]\\nType=simple\\nWorkingDirectory=\\\"%s\\\"\\nExecStart=\\\"%s\\\" --config \\\"%s/node.toml\\\"\\nRestart=always\\nRestartSec=3\\n\\n[Install]\\nWantedBy=multi-user.target\\n\" \"$D\" \"$B\" \"$D\" > /etc/systemd/system/undertow-node.service; \
       chmod 644 /etc/systemd/system/undertow-node.service; \
       systemctl daemon-reload && systemctl enable undertow-node && systemctl restart undertow-node && echo \"[OK] systemd service undertow-node active (dir=$D)\"; \
     elif command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then \
       mkdir -p \"$HOME/.config/systemd/user\"; \
       printf \"[Unit]\\nDescription=Undertow Relay Node\\nAfter=network-online.target\\n\\n[Service]\\nType=simple\\nWorkingDirectory=\\\"%s\\\"\\nExecStart=\\\"%s\\\" --config \\\"%s/node.toml\\\"\\nRestart=always\\nRestartSec=3\\n\\n[Install]\\nWantedBy=default.target\\n\" \"$D\" \"$B\" \"$D\" > \"$HOME/.config/systemd/user/undertow-node.service\"; \
       systemctl --user daemon-reload && systemctl --user enable undertow-node && systemctl --user restart undertow-node && echo \"[OK] user systemd service undertow-node active (dir=$D)\"; \
     else \
       cd \"$D\" && \"$B\" --config \"$D/node.toml\" --daemon && echo \"[OK] systemd unavailable; running via --daemon (dir=$D)\"; \
     fi"
}

pub(super) fn macos_launchd_tail() -> &'static str {
    "mkdir -p \"$HOME/Library/LaunchAgents\"; P=\"$HOME/Library/LaunchAgents/io.undertow.node.plist\"; \
     printf \"<?xml version=\\\"1.0\\\" encoding=\\\"UTF-8\\\"?>\\n<!DOCTYPE plist PUBLIC \\\"-//Apple//DTD PLIST 1.0//EN\\\" \\\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\\\">\\n<plist version=\\\"1.0\\\"><dict>\\n<key>Label</key><string>io.undertow.node</string>\\n<key>ProgramArguments</key><array><string>%s</string><string>--config</string><string>%s/node.toml</string></array>\\n<key>WorkingDirectory</key><string>%s</string>\\n<key>RunAtLoad</key><true/>\\n<key>KeepAlive</key><true/>\\n<key>StandardOutPath</key><string>%s/node.log</string>\\n<key>StandardErrorPath</key><string>%s/node.log</string>\\n</dict></plist>\\n\" \"$B\" \"$D\" \"$D\" \"$D\" \"$D\" > \"$P\"; \
     chmod 600 \"$P\"; \
     launchctl bootout \"gui/$(id -u)/io.undertow.node\" >/dev/null 2>&1 || launchctl unload \"$P\" >/dev/null 2>&1 || true; \
     launchctl bootstrap \"gui/$(id -u)\" \"$P\" >/dev/null 2>&1 || launchctl load -w \"$P\"; \
     echo \"[OK] macOS LaunchAgent io.undertow.node active (dir=$D)\""
}

pub(super) fn build_windows_script(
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
    let acl_line = windows_acl_block(as_service);
    let bundle_guard = if is_bundle {
        "if (-not (Test-Path (Join-Path $D 'node.id'))) { throw \"Offline cert bundle requires existing node.id in $D\" }; "
    } else {
        ""
    };
    let run_tail = windows_run_tail(as_service);

    format!(
        "& {{ $ErrorActionPreference='Stop'; \
         $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
         {dir_init} \
         New-Item -ItemType Directory -Force -Path $D | Out-Null; \
         {acl_line}; \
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
           [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; \
           $tmp = Join-Path $D $(if ($dl -match '\\.zip$') {{ '.undertow-node.dl.zip' }} else {{ '.undertow-node.dl' }}); \
           try {{ \
             Invoke-WebRequest -UseBasicParsing -Uri $dl -OutFile $tmp; \
             if ($dl -match '\\.zip$') {{ Expand-Archive -Path $tmp -DestinationPath $D -Force }} \
             else {{ Move-Item $tmp (Join-Path $D 'undertow-node.exe') -Force }}; \
           }} finally {{ Remove-Item $tmp -Force -EA SilentlyContinue }}; \
           $B = Join-Path $D 'undertow-node.exe'; \
         }}; \
         try {{ Stop-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue }} catch {{}}; \
         if (Test-Path (Join-Path $D 'node.pid')) {{ try {{ & $B --config (Join-Path $D 'node.toml') --stop | Out-Null }} catch {{}}; Start-Sleep -Milliseconds 300 }}; \
         {run_tail} }}"
    )
}
