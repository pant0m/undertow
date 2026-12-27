//! Hardened POSIX `sh` (Linux / macOS) bootstrap script builders & shared HTTP target helper.
//!
//! Security invariants enforced on every invocation:
//! - Rejects empty, relative-traversal (`..`/`.`), root, system, home, and symlinked path
//!   components BEFORE any `chmod` or file write.
//! - Runs `ls -A` outside `if`/`elif` (under `set -eu`) so an unreadable directory NEVER falls
//!   through into the empty-directory branch.
//! - Refuses to modify any pre-existing non-empty directory that lacks `.undertow-managed`
//!   (or, for offline bundles, solely a regular `node.id`).
//! - Uses exclusively created `mktemp`/`mktemp -d` paths for temporary download/extraction and
//!   NEVER removes pre-existing `.ut-extract` or `.undertow-node.dl` objects.
//! - Uninstall validates every path component + canonical path + `.undertow-managed`, matches
//!   service config arguments strictly (exact quoted/XML match), refuses non-regular manifest
//!   entries, deletes `.undertow-managed` LAST (only when all other deletions succeed), preserves
//!   unknown user files, and removes `$CD` only if empty (`rmdir`).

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

    pub(super) fn ps_url_and_sni(&self, token: &str) -> (String, Option<String>, Option<String>) {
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

/// Walks every path component of `$D` with globbing disabled (`set -f`) and rejects any symlink
/// component (allowing only macOS's OS-standard `/tmp`, `/var`, `/etc`), plus rejects newlines
/// and ASCII control characters upfront so `$(pwd -P)` can never strip a trailing newline.
/// Contains ZERO single quotes so it embeds safely inside `sh -c '...'`.
fn unix_validate_raw_path_and_components() -> &'static str {
    "NL=\"$(printf \"\\nX\")\"; NL=\"${NL%X}\"; \
     case \"$D\" in *\"$NL\"*) echo \"[!] Refusing newline in UNDERTOW_DIR\" >&2; exit 1;; esac; \
     if printf \"%s\" \"$D\" | LC_ALL=C grep -q \"[[:cntrl:]]\"; then echo \"[!] Refusing control character in UNDERTOW_DIR\" >&2; exit 1; fi; \
     if [ -z \"$D\" ] || [ -L \"$D\" ]; then echo \"[!] Refusing unsafe or symlinked UNDERTOW_DIR=$D\" >&2; exit 1; fi; \
     case \"/$D/\" in */../*|*/./*) echo \"[!] Refusing relative path segment in UNDERTOW_DIR=$D\" >&2; exit 1;; esac; \
     OSN=\"$(uname -s)\"; \
     set -f; \
     case \"$D\" in /*) W=\"\";; *) W=\".\";; esac; \
     OIFS=\"$IFS\"; IFS=\"/\"; \
     for seg in $D; do \
       [ -z \"$seg\" ] && continue; \
       W=\"$W/$seg\"; \
       if [ -L \"$W\" ]; then \
         case \"$OSN:$W\" in \
           Darwin:/tmp|Darwin:/var|Darwin:/etc) ;; \
           *) IFS=\"$OIFS\"; set +f; echo \"[!] Refusing symlink component in path: $W\" >&2; exit 1;; \
         esac; \
       fi; \
     done; \
     IFS=\"$OIFS\"; set +f"
}

/// Losslessly resolves `$D` to physical canonical path `$CD` (preserving sentinel `X` against
/// trailing-newline stripping) and verifies `$D` and `$CD` refer to the exact same inode.
fn unix_resolve_canonical_checked() -> &'static str {
    "CDX=\"$(cd -P -- \"$D\" && pwd -P && printf X)\"; \
     CD=\"${CDX%X}\"; CD=\"${CD%$NL}\"; \
     case \"$CD\" in *\"$NL\"*) echo \"[!] Refusing canonical path containing newline\" >&2; exit 1;; esac; \
     I1=\"$(ls -di -- \"$D\" | (read -r n _; printf \"%s\" \"$n\"))\"; \
     I2=\"$(ls -di -- \"$CD\" | (read -r n _; printf \"%s\" \"$n\"))\"; \
     if [ -z \"$I1\" ] || [ \"$I1\" != \"$I2\" ]; then echo \"[!] Path resolution mismatch: $D != $CD\" >&2; exit 1; fi"
}

/// Shared POSIX pre-flight guard (NO single quotes so it embeds safely inside `sh -c '...'`).
/// Validates `$D` control chars, path components, inode identity, readability, and
/// ownership/emptiness BEFORE any `chmod` or write.
fn unix_prepare_managed_dir(is_macos: bool, is_bundle: bool, cred_file: &str) -> String {
    let dir_expr = if is_macos {
        "D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\""
    } else {
        "D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\""
    };
    let walk = unix_validate_raw_path_and_components();
    let canon = unix_resolve_canonical_checked();
    let bundle_existing_check = if is_bundle {
        "elif [ \"$UT_LS\" = \"node.id\" ] && [ -f \"$CD/node.id\" ] && [ ! -L \"$CD/node.id\" ]; then :; "
    } else {
        ""
    };

    format!(
        "{dir_expr}; \
         {walk}; \
         HD=\"$(cd -P -- \"${{HOME:-/nonexistent}}\" 2>/dev/null && pwd -P || printf \"%s\" \"${{HOME:-}}\")\"; \
         case \"$D\" in /|\"$HOME\"|\"$HOME/\"|\"$HD\"|\"$HD/\"|/tmp|/tmp/|/private/tmp|/private/tmp/|/var|/var/|/private/var|/private/var/|/etc|/etc/|/private/etc|/private/etc/|/usr|/usr/|/opt|/opt/|/root|/root/|/home|/home/|/Users|/Users/) echo \"[!] Refusing unsafe UNDERTOW_DIR=$D\" >&2; exit 1;; esac; \
         if [ -e \"$D\" ]; then \
           if [ ! -d \"$D\" ] || [ -L \"$D\" ]; then echo \"[!] Refusing non-directory UNDERTOW_DIR=$D\" >&2; exit 1; fi; \
           {canon}; \
           case \"$CD\" in \"\"|/|\"$HD\"|/tmp|/private/tmp|/var|/private/var|/etc|/private/etc|/usr|/opt|/root|/home|/Users) echo \"[!] Refusing unsafe canonical UNDERTOW_DIR=$CD\" >&2; exit 1;; esac; \
           if [ -L \"$CD/.undertow-managed\" ]; then echo \"[!] Refusing symlinked marker in $CD\" >&2; exit 1; fi; \
           if [ -f \"$CD/.undertow-managed\" ]; then :; \
           else \
             UT_LS=\"$(ls -A -- \"$CD\")\" || {{ echo \"[!] Cannot enumerate $CD; refusing to modify permissions\" >&2; exit 1; }}; \
             if [ -z \"$UT_LS\" ]; then :; \
             {bundle_existing_check}\
             else echo \"[!] Refusing to modify non-empty unmanaged directory: $CD\" >&2; exit 1; fi; \
           fi; \
           for mf in node.toml {cred_file} undertow-node .undertow-managed; do \
             if [ -L \"$CD/$mf\" ] || [ -d \"$CD/$mf\" ]; then echo \"[!] Refusing symlink or directory target: $CD/$mf\" >&2; exit 1; fi; \
           done; \
           D=\"$CD\"; \
           chmod 700 \"$D\"; \
         else \
           P=\"$(dirname -- \"$D\")\"; \
           if [ ! -d \"$P\" ]; then mkdir -p -- \"$P\"; fi; \
           mkdir -m 700 -- \"$D\"; \
           {canon}; \
           case \"$CD\" in \"\"|/|\"$HD\"|/tmp|/private/tmp|/var|/private/var|/etc|/private/etc|/usr|/opt|/root|/home|/Users) rmdir -- \"$D\" 2>/dev/null || true; echo \"[!] Refusing unsafe canonical UNDERTOW_DIR=$CD\" >&2; exit 1;; esac; \
           D=\"$CD\"; \
         fi; \
         printf \"undertow-node-install-v1\\n\" > \"$D/.undertow-managed\"; \
         chmod 600 \"$D/.undertow-managed\""
    )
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
    let prep_dir = unix_prepare_managed_dir(is_macos, is_bundle, cred_file);
    let os_prefix = if is_macos { "darwin" } else { "linux" };
    let dl_bin = unix_download_stmt(target, token, "$PLAT", "$UT_TMP");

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
        "if [ ! -f \"$D/node.id\" ] || [ -L \"$D/node.id\" ]; then echo \"[!] Offline cert bundle requires existing regular node.id in $D\" >&2; exit 1; fi\n"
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
        "#!/bin/sh\nset -eu\numask 077\nUT_TMP=\"\"\nUT_EX=\"\"\n\
         trap '[ -n \"$UT_TMP\" ] && rm -f -- \"$UT_TMP\"; [ -n \"$UT_EX\" ] && rm -rf -- \"$UT_EX\"' EXIT INT TERM HUP\n\
         {prep_dir}\n\
         b64d(){{ if echo YQ== | base64 -d >/dev/null 2>&1; then base64 -d; else base64 -D; fi; }}\n\
         rm -f -- \"$D/node.toml\" \"$D/{cred_file}\"\n\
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
           if [ \"$IS_ARC\" = \"0\" ] && [ -x \"$D/undertow-node\" ] && [ ! -L \"$D/undertow-node\" ] && (echo \"$EXP_SHA  $D/undertow-node\" | sha256sum -c - >/dev/null 2>&1 || echo \"$EXP_SHA  $D/undertow-node\" | shasum -a 256 -c - >/dev/null 2>&1); then\n\
             B=\"$D/undertow-node\"\n\
           else\n\
             UT_TMP=\"$(mktemp \"$D/.ut-dl.XXXXXX\")\"\n\
             {dl_bin}\n\
             if ! (echo \"$EXP_SHA  $UT_TMP\" | sha256sum -c - >/dev/null 2>&1 || echo \"$EXP_SHA  $UT_TMP\" | shasum -a 256 -c - >/dev/null 2>&1); then\n\
               echo \"[!] Binary SHA-256 verification failed for $PLAT\" >&2; exit 1;\n\
             fi\n\
             if [ -f \"$D/node.pid\" ] && [ -x \"$D/undertow-node\" ]; then \"$D/undertow-node\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi\n\
             if [ \"$IS_ARC\" = \"1\" ]; then\n\
               UT_EX=\"$(mktemp -d \"$D/.ut-ex.XXXXXX\")\"\n\
               chmod 700 \"$UT_EX\"\n\
               tar -xzf \"$UT_TMP\" -C \"$UT_EX\" undertow-node\n\
               if [ -L \"$UT_EX/undertow-node\" ] || [ ! -f \"$UT_EX/undertow-node\" ]; then echo \"[!] Archive did not extract regular undertow-node\" >&2; exit 1; fi\n\
               chmod 700 \"$UT_EX/undertow-node\"\n\
               mv -f -- \"$UT_EX/undertow-node\" \"$D/undertow-node\"\n\
               rm -rf -- \"$UT_EX\" && UT_EX=\"\"\n\
               rm -f -- \"$UT_TMP\" && UT_TMP=\"\"\n\
             else\n\
               chmod 700 \"$UT_TMP\"\n\
               mv -f -- \"$UT_TMP\" \"$D/undertow-node\"\n\
               UT_TMP=\"\"\n\
             fi\n\
             B=\"$D/undertow-node\"\n\
           fi\n\
         else\n\
           if [ -x \"$D/undertow-node\" ] && [ ! -L \"$D/undertow-node\" ]; then B=\"$D/undertow-node\";\n\
           elif command -v undertow-node >/dev/null 2>&1; then B=\"$(command -v undertow-node)\";\n\
           elif [ -x /usr/local/bin/undertow-node ]; then B=\"/usr/local/bin/undertow-node\";\n\
           else echo \"[!] Server has no hosted binary for $PLAT yet; place undertow-node-$PLAT in /etc/undertow/node-bins/ on server.\" >&2; exit 1; fi\n\
         fi\n\
         {mac_xattr}\
         if [ -f \"$D/node.pid\" ]; then \"$B\" --config \"$D/node.toml\" --stop >/dev/null 2>&1 || true; fi\n\
         {run_tail}\n"
    )
}

/// Safe POSIX manifest-only uninstall body (NO single quotes; embeds inside `sh -c '...'`).
/// - Rejects any symlink path component before touching anything.
/// - Matches systemd/launchd config path strictly (exact quoted/XML argument, never substring).
/// - Validates all manifest item types, marks non-regular entries as failure, and deletes
///   `.undertow-managed` LAST (only when all other removals succeed so retry remains possible).
fn unix_safe_uninstall_body(is_macos: bool) -> String {
    let dir_expr = if is_macos {
        "D=\"${UNDERTOW_DIR:-$HOME/.undertow-node}\""
    } else {
        "D=\"${UNDERTOW_DIR:-$([ \"$(id -u)\" -eq 0 ] && echo /etc/undertow-node || echo \"$HOME/.undertow-node\")}\""
    };
    let walk = unix_validate_raw_path_and_components();
    let canon = unix_resolve_canonical_checked();
    let svc_stop = if is_macos {
        "P=\"$HOME/Library/LaunchAgents/io.undertow.node.plist\"; \
         if [ -f \"$P\" ] && [ ! -L \"$P\" ] && grep -Fq -- \"<string>$CD/node.toml</string>\" \"$P\" 2>/dev/null; then \
           launchctl bootout \"gui/$(id -u)/io.undertow.node\" 2>/dev/null || launchctl unload \"$P\" 2>/dev/null || true; \
           rm -f -- \"$P\"; \
         fi"
    } else {
        "if [ \"$(id -u)\" -eq 0 ] && [ -f /etc/systemd/system/undertow-node.service ] && [ ! -L /etc/systemd/system/undertow-node.service ] && grep -Fq -- \" --config \\\"$CD/node.toml\\\"\" /etc/systemd/system/undertow-node.service 2>/dev/null; then \
           command -v systemctl >/dev/null 2>&1 && systemctl disable --now undertow-node 2>/dev/null || true; \
           rm -f -- /etc/systemd/system/undertow-node.service; \
           command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true; \
         elif [ -f \"$HOME/.config/systemd/user/undertow-node.service\" ] && [ ! -L \"$HOME/.config/systemd/user/undertow-node.service\" ] && grep -Fq -- \" --config \\\"$CD/node.toml\\\"\" \"$HOME/.config/systemd/user/undertow-node.service\" 2>/dev/null; then \
           command -v systemctl >/dev/null 2>&1 && systemctl --user disable --now undertow-node 2>/dev/null || true; \
           rm -f -- \"$HOME/.config/systemd/user/undertow-node.service\"; \
           command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload 2>/dev/null || true; \
         fi"
    };

    format!(
        "set -eu; {dir_expr}; \
         {walk}; \
         if [ ! -d \"$D\" ]; then echo \"[!] Undertow directory not found: $D\" >&2; exit 1; fi; \
         {canon}; \
         HD=\"$(cd -P -- \"${{HOME:-/nonexistent}}\" 2>/dev/null && pwd -P || printf \"%s\" \"${{HOME:-}}\")\"; \
         case \"$CD\" in \"\"|/|\"$HD\"|/tmp|/private/tmp|/var|/private/var|/etc|/private/etc|/usr|/opt|/root|/home|/Users) echo \"[!] Refusing unsafe canonical UNDERTOW_DIR=$CD\" >&2; exit 1;; esac; \
         if [ -L \"$CD/.undertow-managed\" ] || [ ! -f \"$CD/.undertow-managed\" ]; then echo \"[!] Refusing uninstall: $CD is not a managed Undertow directory (.undertow-managed missing)\" >&2; exit 1; fi; \
         {svc_stop}; \
         if [ -f \"$CD/node.pid\" ] && [ ! -L \"$CD/node.pid\" ]; then \
           B=\"$([ -x \"$CD/undertow-node\" ] && [ ! -L \"$CD/undertow-node\" ] && echo \"$CD/undertow-node\" || command -v undertow-node 2>/dev/null || echo /usr/local/bin/undertow-node)\"; \
           if [ -x \"$B\" ]; then \"$B\" --config \"$CD/node.toml\" --stop || true; fi; \
         fi; \
         FAIL=0; \
         for mf in node.toml enroll.token node.bundle node.cert.bundle revocations.json node.id node.key node.cert node.pid node.state node.log node.log.1 node.log.2 node.log.3 node.log.4 node.log.5 undertow-node; do \
           FP=\"$CD/$mf\"; \
           if [ -L \"$FP\" ]; then echo \"[!] Unexpected symlink for manifest item in $CD: $mf\" >&2; FAIL=1; \
           elif [ -e \"$FP\" ] && [ ! -f \"$FP\" ]; then echo \"[!] Unexpected non-regular manifest item in $CD: $mf\" >&2; FAIL=1; \
           elif [ -f \"$FP\" ]; then rm -f -- \"$FP\" || {{ echo \"[!] Failed to remove $FP\" >&2; FAIL=1; }}; fi; \
         done; \
         if [ \"$FAIL\" -ne 0 ]; then echo \"[!] Uninstall incomplete; preserved .undertow-managed for retry in $CD\" >&2; exit 1; fi; \
         rm -f -- \"$CD/.undertow-managed\" || {{ echo \"[!] Failed to remove $CD/.undertow-managed\" >&2; exit 1; }}; \
         REM=\"$(ls -A -- \"$CD\")\" || {{ echo \"[!] Failed to verify remaining files in $CD\" >&2; exit 1; }}; \
         if [ -z \"$REM\" ]; then rmdir -- \"$CD\"; echo \"[OK] undertow-node stopped and removed ($CD)\"; \
         else echo \"[OK] undertow-node manifest removed; kept non-empty directory with unknown files ($CD)\"; fi"
    )
}

pub(super) fn uninstall_linux_cmd() -> String {
    format!("sh -c '{}'", unix_safe_uninstall_body(false))
}

pub(super) fn uninstall_macos_cmd() -> String {
    format!("sh -c '{}'", unix_safe_uninstall_body(true))
}

pub(super) fn build_unix_setup(
    is_macos: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    bin_url: &str,
) -> String {
    let prep_dir = unix_prepare_managed_dir(is_macos, is_bundle, cred_file);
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
        "if [ ! -f \"$D/node.id\" ] || [ -L \"$D/node.id\" ]; then echo \"[!] Offline cert bundle requires existing regular node.id in $D\" >&2; exit 1; fi; "
    } else {
        ""
    };

    format!(
        "set -eu; umask 077; UT_TMP=\"\"; UT_EX=\"\"; \
         trap \"[ -n \\\"\\$UT_TMP\\\" ] && rm -f -- \\\"\\$UT_TMP\\\"; [ -n \\\"\\$UT_EX\\\" ] && rm -rf -- \\\"\\$UT_EX\\\"\" EXIT INT TERM HUP; \
         {prep_dir}; \
         b64d(){{ if echo YQ== | base64 -d >/dev/null 2>&1; then base64 -d; else base64 -D; fi; }}; \
         rm -f -- \"$D/node.toml\" \"$D/{cred_file}\"; \
         printf \"%s\" \"{cfg_b64}\" | b64d > \"$D/node.toml\"; \
         printf \"%s\" \"{cred_b64}\" | b64d > \"$D/{cred_file}\"; \
         chmod 600 \"$D/node.toml\" \"$D/{cred_file}\"; \
         {bundle_guard}\
         B=\"\"; \
         if [ -x \"$D/undertow-node\" ] && [ ! -L \"$D/undertow-node\" ]; then B=\"$D/undertow-node\"; \
         elif command -v undertow-node >/dev/null 2>&1; then B=\"$(command -v undertow-node)\"; \
         elif [ -x /usr/local/bin/undertow-node ]; then B=\"/usr/local/bin/undertow-node\"; \
         elif [ -x ./undertow-node ]; then B=\"$(pwd)/undertow-node\"; fi; \
         if [ -z \"$B\" ]; then \
           U=\"${{UNDERTOW_BIN_URL:-{bin_url}}}\"; \
           if [ -z \"$U\" ]; then echo \"[!] Config written to $D (0600), but undertow-node binary not found. Put undertow-node in PATH or set UNDERTOW_BIN_URL=https://... and re-run.\" >&2; exit 1; fi; \
           A=\"$(uname -m)\"; case \"$A\" in x86_64|amd64) T=\"x86_64\";; aarch64|arm64) T=\"aarch64\";; *) echo \"Unsupported arch: $A\" >&2; exit 1;; esac; \
           case \"$U\" in *.tar.gz|*.tgz|*/undertow-node) DL=\"$U\";; *) DL=\"${{U%/}}/undertow-client-${{T}}-{archive_suffix}\";; esac; \
           UT_TMP=\"$(mktemp \"$D/.ut-dl.XXXXXX\")\"; \
           if command -v curl >/dev/null 2>&1; then curl -fsSL \"$DL\" -o \"$UT_TMP\"; \
           elif command -v wget >/dev/null 2>&1; then wget -qO \"$UT_TMP\" \"$DL\"; \
           else echo \"[!] Need curl or wget to download $DL\" >&2; exit 1; fi; \
           case \"$DL\" in *.tar.gz|*.tgz) UT_EX=\"$(mktemp -d \"$D/.ut-ex.XXXXXX\")\" && chmod 700 \"$UT_EX\" && tar -xzf \"$UT_TMP\" -C \"$UT_EX\" undertow-node && [ ! -L \"$UT_EX/undertow-node\" ] && [ -f \"$UT_EX/undertow-node\" ] && chmod 700 \"$UT_EX/undertow-node\" && mv -f -- \"$UT_EX/undertow-node\" \"$D/undertow-node\" && rm -rf -- \"$UT_EX\" && UT_EX=\"\" && rm -f -- \"$UT_TMP\" && UT_TMP=\"\";; *) chmod 700 \"$UT_TMP\" && mv -f -- \"$UT_TMP\" \"$D/undertow-node\" && UT_TMP=\"\";; esac; \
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
