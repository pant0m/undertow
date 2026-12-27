//! Hardened Windows PowerShell (5.1 + 7+) bootstrap install and safe uninstall script builders.
//!
//! Security invariants enforced on every invocation:
//! - Rejects empty, upward-traversal (`..`/`.`), root, system, profile, and ancestor/leaf
//!   reparse-point directories BEFORE any ACL or write.
//! - Refuses to modify or `icacls` any pre-existing non-empty directory that lacks the
//!   `.undertow-managed` ownership marker (or, for offline bundles, solely `node.id`).
//! - Uses exclusively created unique temporary file/directory names via `GetRandomFileName()`
//!   and NEVER removes pre-existing `.ut-extract` directories.
//! - Uses unambiguous PowerShell string concatenation (`'*' + $curSid + ':' + $suf`, never
//!   `"$curSid:$suf"` scope-prefix ambiguity) and verifies final `Get-Acl` SIDs on every secret.
//! - Uninstall operates on a single target directory only, checks exact ScheduledTask argument
//!   equality (never `-like` wildcards), uses `-LiteralPath` throughout, never invokes
//!   `Remove-Item -Recurse`, deletes `.undertow-managed` LAST (only after all other removals
//!   succeed), preserves unknown files, and reports residual failures with non-zero exit status.

use std::collections::HashMap;

use crate::services::node_bins::NodeBinEntry;

use super::scripts::ServerHttpTarget;

/// Shared PowerShell snippet that validates `$D` has no relative segments (`..`/`.`), resolves
/// canonical path without drive-relative `C:` pitfall, rejects dangerous roots/system/profile
/// directories, and walks ALL existing ancestor directories rejecting any `ReparsePoint`.
fn windows_validate_dir_path_block() -> &'static str {
    "if ([string]::IsNullOrWhiteSpace($D)) { throw 'Refusing empty UNDERTOW_DIR' }; \
     if ($D -match '(^|[\\\\/])\\.\\.?($|[\\\\/])') { throw \"Refusing relative path segment in UNDERTOW_DIR: $D\" }; \
     $norm = { param($x) $f = [IO.Path]::GetFullPath($x); $r = [IO.Path]::GetPathRoot($f); if ($f.Equals($r, [StringComparison]::OrdinalIgnoreCase)) { $r } else { $f.TrimEnd('\\','/') } }; \
     $D = & $norm $D; \
     $root = [IO.Path]::GetPathRoot($D); \
     $bad = @($root,$env:USERPROFILE,$env:LOCALAPPDATA,$env:APPDATA,$env:ProgramData,$env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)},$env:TEMP,$env:TMP) | Where-Object { $_ } | ForEach-Object { & $norm $_ }; \
     if ($bad -contains $D) { throw \"Refusing unsafe UNDERTOW_DIR: $D\" }; \
     $cur = $D; \
     while ($cur -and (-not $cur.Equals($root, [StringComparison]::OrdinalIgnoreCase))) { \
       if (Test-Path -LiteralPath $cur) { \
         $ci = Get-Item -LiteralPath $cur -Force; \
         if (($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw \"Refusing reparse point in path: $cur\" }; \
       }; \
       $parent = [IO.Path]::GetDirectoryName($cur); \
       if (-not $parent -or $parent.Equals($cur, [StringComparison]::OrdinalIgnoreCase)) { break }; \
       $cur = $parent; \
     }"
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
             }} finally {{ Remove-Item -LiteralPath $t -Force -EA SilentlyContinue }} }}"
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
    let prep_dir = windows_prepare_dir_and_helpers(as_service, is_bundle);
    let bundle_guard = if is_bundle {
        "$nid = Join-Path $D 'node.id'; if (-not (Test-Path -LiteralPath $nid -PathType Leaf) -or (((Get-Item -LiteralPath $nid -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw \"Offline cert bundle requires existing regular node.id in $D\" }; "
    } else {
        ""
    };
    let bin_block = if let Some(entry) = catalog.get("windows-amd64") {
        let tmp_suffix = if entry.is_archive { ".zip" } else { ".dl" };
        let skip_check = if entry.is_archive {
            "$false"
        } else {
            "((Test-Path -LiteralPath $B -PathType Leaf) -and ((Get-FileHash -Algorithm SHA256 -LiteralPath $B).Hash.ToLower() -eq $exp))"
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
            "$exDir = Join-Path $D ('.ut-ex-' + [IO.Path]::GetRandomFileName()); \
             if (Test-Path -LiteralPath $exDir) { throw ('Temp extract path unexpectedly exists: ' + $exDir) }; \
             [IO.Directory]::CreateDirectory($exDir) | Out-Null; \
             try { \
               Expand-Archive -LiteralPath $tmp -DestinationPath $exDir -Force; \
               $exBin = Join-Path $exDir 'undertow-node.exe'; \
               if (-not (Test-Path -LiteralPath $exBin -PathType Leaf) -or (((Get-Item -LiteralPath $exBin -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Archive missing regular undertow-node.exe' }; \
               Move-Item -LiteralPath $exBin -Destination $B -Force; \
             } finally { Remove-Item -LiteralPath $exDir -Recurse -Force -EA SilentlyContinue }"
        } else {
            "Move-Item -LiteralPath $tmp -Destination $B -Force"
        };
        format!(
            "$exp = '{}'\n\
             $B = Join-Path $D 'undertow-node.exe'\n\
             if (Test-Path -LiteralPath $B) {{ $bi = Get-Item -LiteralPath $B -Force; if ($bi.PSIsContainer -or (($bi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ throw \"Refusing unsafe binary path $B\" }} }}\n\
             if (-not {skip_check}) {{\n\
               $tmp = Join-Path $D ('.ut-dl-' + [IO.Path]::GetRandomFileName() + '{tmp_suffix}')\n\
               if (Test-Path -LiteralPath $tmp) {{ throw ('Temp download path unexpectedly exists: ' + $tmp) }}\n\
               try {{\n\
                 {dl_stmt}\n\
                 if ((Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLower() -ne $exp) {{ throw 'Binary SHA-256 verification failed' }}\n\
                 & $stopInst\n\
                 {install_stmt}\n\
                 & $lockAndVerify $B $false\n\
               }} finally {{ Remove-Item -LiteralPath $tmp -Force -EA SilentlyContinue }}\n\
             }}\n",
            entry.sha256_hex
        )
    } else {
        "$B = if (Test-Path -LiteralPath (Join-Path $D 'undertow-node.exe') -PathType Leaf) { Join-Path $D 'undertow-node.exe' } elseif (Get-Command undertow-node.exe -EA SilentlyContinue) { (Get-Command undertow-node.exe).Source } else { throw 'Server has no hosted windows-amd64 binary yet; place undertow-node-windows-amd64.exe in /etc/undertow/node-bins/ on server.' }\n".to_string()
    };
    let run_tail = windows_run_tail(as_service);

    format!(
        "$ErrorActionPreference='Stop'\n\
         [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072\n\
         $oldCb = [Net.ServicePointManager]::ServerCertificateValidationCallback\n\
         try {{\n\
         {}\
         {prep_dir}\n\
         & $writeSecret (Join-Path $D 'node.toml') ([Convert]::FromBase64String('{cfg_b64}'))\n\
         & $writeSecret (Join-Path $D '{cred_file}') ([Convert]::FromBase64String('{cred_b64}'))\n\
         {bundle_guard}\
         {bin_block}\
         & $stopInst\n\
         {run_tail}\n\
         }} finally {{ if ($PSVersionTable.PSVersion.Major -lt 7) {{ [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCb }} }}\n",
        if target.scheme == "https" && target.allow_insecure_tls {
            "if ($PSVersionTable.PSVersion.Major -lt 7) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }\n"
        } else {
            ""
        }
    )
}

pub(super) fn build_windows_script(
    as_service: bool,
    is_bundle: bool,
    cred_file: &str,
    cfg_b64: &str,
    cred_b64: &str,
    bin_url: &str,
) -> String {
    let prep_dir = windows_prepare_dir_and_helpers(as_service, is_bundle);
    let bundle_guard = if is_bundle {
        "$nid = Join-Path $D 'node.id'; if (-not (Test-Path -LiteralPath $nid -PathType Leaf) -or (((Get-Item -LiteralPath $nid -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw \"Offline cert bundle requires existing regular node.id in $D\" }; "
    } else {
        ""
    };
    let run_tail = windows_run_tail(as_service);

    format!(
        "& {{ $ErrorActionPreference='Stop'; \
         {prep_dir}; \
         & $writeSecret (Join-Path $D 'node.toml') ([Convert]::FromBase64String('{cfg_b64}')); \
         & $writeSecret (Join-Path $D '{cred_file}') ([Convert]::FromBase64String('{cred_b64}')); \
         {bundle_guard}\
         $B = $null; \
         $locBin = Join-Path $D 'undertow-node.exe'; \
         if (Test-Path -LiteralPath $locBin) {{ $bi = Get-Item -LiteralPath $locBin -Force; if ($bi.PSIsContainer -or (($bi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ throw \"Refusing unsafe binary path $locBin\" }}; $B = $locBin }} \
         elseif (Get-Command undertow-node.exe -EA SilentlyContinue) {{ $B = (Get-Command undertow-node.exe).Source }} \
         elseif (Test-Path -LiteralPath '.\\undertow-node.exe' -PathType Leaf) {{ $B = (Resolve-Path -LiteralPath '.\\undertow-node.exe').Path }}; \
         if (-not $B) {{ \
           $U = if ($env:UNDERTOW_BIN_URL) {{ $env:UNDERTOW_BIN_URL }} else {{ '{bin_url}' }}; \
           if (-not $U) {{ throw \"Config written to $D. Place undertow-node.exe there or set `$env:UNDERTOW_BIN_URL='https://...' and re-run.\" }}; \
           $dl = if ($U -match '\\.(zip|exe)$') {{ $U }} else {{ $U.TrimEnd('/') + '/undertow-client-x86_64-pc-windows-msvc.zip' }}; \
           [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; \
           $tmpSuf = if ($dl -match '\\.zip$') {{ '.zip' }} else {{ '.dl' }}; \
           $tmp = Join-Path $D ('.ut-dl-' + [IO.Path]::GetRandomFileName() + $tmpSuf); \
           if (Test-Path -LiteralPath $tmp) {{ throw ('Temp download path unexpectedly exists: ' + $tmp) }}; \
           try {{ \
             Invoke-WebRequest -UseBasicParsing -Uri $dl -OutFile $tmp; \
             if ($dl -match '\\.zip$') {{ \
               $exDir = Join-Path $D ('.ut-ex-' + [IO.Path]::GetRandomFileName()); \
               if (Test-Path -LiteralPath $exDir) {{ throw ('Temp extract path unexpectedly exists: ' + $exDir) }}; \
               [IO.Directory]::CreateDirectory($exDir) | Out-Null; \
               try {{ \
                 Expand-Archive -LiteralPath $tmp -DestinationPath $exDir -Force; \
                 $exBin = Join-Path $exDir 'undertow-node.exe'; \
                 if (-not (Test-Path -LiteralPath $exBin -PathType Leaf) -or (((Get-Item -LiteralPath $exBin -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ throw 'Archive missing regular undertow-node.exe' }}; \
                 Move-Item -LiteralPath $exBin -Destination $locBin -Force; \
               }} finally {{ Remove-Item -LiteralPath $exDir -Recurse -Force -EA SilentlyContinue }}; \
             }} else {{ Move-Item -LiteralPath $tmp -Destination $locBin -Force }}; \
             & $lockAndVerify $locBin $false; \
           }} finally {{ Remove-Item -LiteralPath $tmp -Force -EA SilentlyContinue }}; \
           $B = $locBin; \
         }}; \
         & $stopInst; \
         {run_tail} }}"
    )
}

/// Validates target directory ancestry and ownership/emptiness BEFORE any `icacls` or file write,
/// locks `$D`, writes `.undertow-managed`, and defines `$lockAndVerify`, `$writeSecret`, `$stopInst`.
fn windows_prepare_dir_and_helpers(as_service: bool, is_bundle: bool) -> String {
    let dir_init = if as_service && !is_bundle {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } elseif ($adm) { 'C:\\ProgramData\\Undertow' } else { Join-Path $env:LOCALAPPDATA 'Undertow' }"
    } else {
        "$D = if ($env:UNDERTOW_DIR) { $env:UNDERTOW_DIR } else { Join-Path $env:LOCALAPPDATA 'Undertow' }"
    };
    let path_guard = windows_validate_dir_path_block();
    let allow_svc = if as_service { "$true" } else { "$false" };
    let bundle_flag = if is_bundle { "$true" } else { "$false" };
    // Locale- and domain-independent SIDs: S-1-5-18 (SYSTEM), S-1-5-32-544 (Administrators), current user SID.
    // Note: construct grant args via explicit string concatenation (`'*' + $curSid + ':' + $suf`),
    // NEVER `"*$curSid:$suf"` which PowerShell parses as a variable scope/drive prefix!
    format!(
        "$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
         $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; \
         $useSvcAcl = ({allow_svc} -and $adm); \
         $allowedSids = if ($useSvcAcl) {{ @('S-1-5-18','S-1-5-32-544') }} else {{ @($curSid) }}; \
         {dir_init}; \
         {path_guard}; \
         $mk = Join-Path $D '.undertow-managed'; \
         if (Test-Path -LiteralPath $D) {{ \
           $di = Get-Item -LiteralPath $D -Force; \
           if (-not $di.PSIsContainer) {{ throw \"UNDERTOW_DIR is not a directory: $D\" }}; \
           $isManaged = (Test-Path -LiteralPath $mk -PathType Leaf) -and (((Get-Item -LiteralPath $mk -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0); \
           $entries = @(Get-ChildItem -LiteralPath $D -Force -ErrorAction Stop); \
           $isEmpty = ($entries.Count -eq 0); \
           $isBundleInit = ({bundle_flag} -and ($entries.Count -eq 1) -and ($entries[0].Name -eq 'node.id') -and (-not $entries[0].PSIsContainer) -and (($entries[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)); \
           if (-not ($isManaged -or $isEmpty -or $isBundleInit)) {{ throw \"Refusing to modify non-empty unmanaged directory: $D\" }}; \
         }} else {{ \
           [IO.Directory]::CreateDirectory($D) | Out-Null; \
           $di = Get-Item -LiteralPath $D -Force; \
           if (($di.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{ throw \"Refusing reparse point UNDERTOW_DIR: $D\" }}; \
         }}; \
         $lockAndVerify = {{ param($p, $isDir) \
           $it = Get-Item -LiteralPath $p -Force; \
           if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{ throw \"Refusing reparse point: $p\" }}; \
           $suf = if ($isDir) {{ '(OI)(CI)F' }} else {{ 'F' }}; \
           if ($useSvcAcl) {{ \
             $gSys = '*S-1-5-18:' + $suf; \
             $gAdm = '*S-1-5-32-544:' + $suf; \
             & icacls $p /inheritance:r /grant:r $gSys $gAdm | Out-Null; \
           }} else {{ \
             $gUsr = '*' + $curSid + ':' + $suf; \
             & icacls $p /inheritance:r /grant:r $gUsr | Out-Null; \
           }}; \
           if ($LASTEXITCODE -ne 0) {{ throw ('icacls failed on ' + $p + ' (' + $LASTEXITCODE + ')') }}; \
           $acl = Get-Acl -LiteralPath $p; \
           if (-not $acl.AreAccessRulesProtected) {{ throw \"ACL inheritance remained enabled on $p\" }}; \
           foreach ($rule in $acl.Access) {{ \
             $rsid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; \
             if ($allowedSids -notcontains $rsid) {{ throw \"Unexpected ACL principal $rsid on $p\" }}; \
           }} \
         }}; \
         $writeSecret = {{ param($fp, [byte[]]$bytes) \
           if (Test-Path -LiteralPath $fp) {{ \
             $fi = Get-Item -LiteralPath $fp -Force; \
             if ($fi.PSIsContainer -or (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ throw \"Refusing unsafe target file: $fp\" }}; \
             Remove-Item -LiteralPath $fp -Force; \
           }}; \
           [IO.File]::WriteAllBytes($fp, $bytes); \
           try {{ & $lockAndVerify $fp $false }} catch {{ Remove-Item -LiteralPath $fp -Force -EA SilentlyContinue; throw }} \
         }}; \
         $stopInst = {{ \
           $expArg = '--config \"' + (Join-Path $D 'node.toml') + '\"'; \
           $tk = Get-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue; \
           if ($tk -and (($tk.Actions | Where-Object {{ $_.Arguments -and $_.Arguments.Equals($expArg, [StringComparison]::OrdinalIgnoreCase) }}).Count -gt 0)) {{ Stop-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue }}; \
           $pidFile = Join-Path $D 'node.pid'; \
           if (Test-Path -LiteralPath $pidFile -PathType Leaf) {{ \
             $sb = if (Test-Path -LiteralPath (Join-Path $D 'undertow-node.exe') -PathType Leaf) {{ Join-Path $D 'undertow-node.exe' }} elseif (Get-Command undertow-node.exe -EA SilentlyContinue) {{ (Get-Command undertow-node.exe).Source }} else {{ $null }}; \
             if ($sb) {{ try {{ & $sb --config (Join-Path $D 'node.toml') --stop | Out-Null }} catch {{}}; Start-Sleep -Milliseconds 300 }}; \
           }} \
         }}; \
         & $lockAndVerify $D $true; \
         & $writeSecret $mk ([Text.Encoding]::UTF8.GetBytes(\"undertow-node-install-v1`n\"))"
    )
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
        "Push-Location -LiteralPath $D; try { & $B --config (Join-Path $D 'node.toml') --daemon; Write-Host \"[OK] undertow-node running (dir=$D)\"; & $B --config (Join-Path $D 'node.toml') --status } finally { Pop-Location }"
    }
}

/// Safe Windows PowerShell uninstall: validates raw path segments + ancestor reparse points +
/// `.undertow-managed`, matches ScheduledTask argument strictly by exact equality, deletes
/// manifest files first, deletes `.undertow-managed` LAST (preserving retry on partial failure),
/// preserves unknown user files, and never invokes `Remove-Item -Recurse`.
pub(super) fn uninstall_windows_cmd() -> String {
    let path_guard = windows_validate_dir_path_block();
    format!(
        "& {{ $ErrorActionPreference='Stop'; \
         $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
         $D = if ($env:UNDERTOW_DIR) {{ $env:UNDERTOW_DIR }} elseif ($adm -and (Test-Path -LiteralPath 'C:\\ProgramData\\Undertow\\.undertow-managed' -PathType Leaf)) {{ 'C:\\ProgramData\\Undertow' }} else {{ Join-Path $env:LOCALAPPDATA 'Undertow' }}; \
         {path_guard}; \
         if (-not (Test-Path -LiteralPath $D)) {{ throw \"Undertow directory not found: $D\" }}; \
         $di = Get-Item -LiteralPath $D -Force; \
         if (-not $di.PSIsContainer) {{ throw \"Refusing non-directory: $D\" }}; \
         $mk = Join-Path $D '.undertow-managed'; \
         if (-not (Test-Path -LiteralPath $mk -PathType Leaf) -or (((Get-Item -LiteralPath $mk -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ throw \"Refusing uninstall: $D is not a managed Undertow directory (.undertow-managed missing)\" }}; \
         $expArg = '--config \"' + (Join-Path $D 'node.toml') + '\"'; \
         $tk = Get-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue; \
         if ($tk -and (($tk.Actions | Where-Object {{ $_.Arguments -and $_.Arguments.Equals($expArg, [StringComparison]::OrdinalIgnoreCase) }}).Count -gt 0)) {{ Stop-ScheduledTask -TaskName 'UndertowNode' -EA SilentlyContinue; Unregister-ScheduledTask -TaskName 'UndertowNode' -Confirm:$false; Start-Sleep -Milliseconds 400 }}; \
         $pidFile = Join-Path $D 'node.pid'; \
         if (Test-Path -LiteralPath $pidFile -PathType Leaf) {{ \
           $B = Join-Path $D 'undertow-node.exe'; \
           if (-not (Test-Path -LiteralPath $B -PathType Leaf)) {{ $cmd = Get-Command undertow-node.exe -EA SilentlyContinue; $B = if ($cmd) {{ $cmd.Source }} else {{ $null }} }}; \
           if ($B) {{ & $B --config (Join-Path $D 'node.toml') --stop | Out-Null; Start-Sleep -Milliseconds 400 }}; \
         }}; \
         $manifest = @('node.toml','enroll.token','node.bundle','node.cert.bundle','revocations.json','node.id','node.key','node.cert','node.pid','node.state','node.log','node.log.1','node.log.2','node.log.3','node.log.4','node.log.5','undertow-node.exe'); \
         $residuals = @(); \
         foreach ($f in $manifest) {{ \
           $fp = Join-Path $D $f; \
           if (Test-Path -LiteralPath $fp) {{ \
             $fi = Get-Item -LiteralPath $fp -Force; \
             if ($fi.PSIsContainer -or (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{ $residuals += $f; continue }}; \
             try {{ Remove-Item -LiteralPath $fp -Force }} catch {{ $residuals += $f }}; \
           }}; \
         }}; \
         if ($residuals.Count -gt 0) {{ throw ('Uninstall incomplete (marker preserved for retry); residual items in ' + $D + ': ' + ($residuals -join ', ')) }}; \
         Remove-Item -LiteralPath $mk -Force; \
         $rem = @(Get-ChildItem -LiteralPath $D -Force -ErrorAction Stop); \
         if ($rem.Count -eq 0) {{ Remove-Item -LiteralPath $D; Write-Host \"[OK] undertow-node stopped and removed ($D)\" }} else {{ Write-Host \"[OK] undertow-node manifest removed; kept non-empty directory with unknown files ($D)\" }} }}"
    )
}
