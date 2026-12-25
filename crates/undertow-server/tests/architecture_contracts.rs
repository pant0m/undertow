//! Automated architecture contract tests enforcing workspace DAG boundaries,
//! state encapsulation invariants, workspace lint inheritance, and module size guardrails.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Parses internal `undertow-*` non-dev dependencies from a crate's `Cargo.toml`,
/// covering `[dependencies]`, `[target.*.dependencies]`, and `[dependencies.undertow-*]` tables.
fn parse_internal_normal_deps(cargo_toml: &str) -> BTreeSet<String> {
    let mut in_normal_deps = false;
    let mut deps = BTreeSet::new();

    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1];
            if header == "dependencies"
                || (header.starts_with("target.")
                    && header.ends_with(".dependencies")
                    && !header.ends_with(".dev-dependencies"))
            {
                in_normal_deps = true;
            } else if let Some(dep_name) = header.strip_prefix("dependencies.") {
                in_normal_deps = false;
                if dep_name.starts_with("undertow-") {
                    deps.insert(dep_name.to_string());
                }
            } else {
                in_normal_deps = false;
            }
            continue;
        }
        if in_normal_deps {
            if let Some((key, _)) = line.split_once('=') {
                let name = key.trim().trim_end_matches(".workspace").trim();
                if name.starts_with("undertow-") {
                    deps.insert(name.to_string());
                }
            }
        }
    }
    deps
}

#[test]
fn enforces_crate_dependency_dag() {
    let ws = workspace_root();
    let expected: BTreeMap<&str, &[&str]> = BTreeMap::from([
        ("undertow-crypto", &[][..]),
        ("undertow-protocol", &["undertow-crypto"][..]),
        ("undertow-core", &["undertow-protocol"][..]),
        (
            "undertow-transport",
            &["undertow-crypto", "undertow-protocol"][..],
        ),
        (
            "undertow-node",
            &["undertow-core", "undertow-protocol", "undertow-transport"][..],
        ),
        (
            "undertow-server",
            &["undertow-core", "undertow-protocol", "undertow-transport"][..],
        ),
    ]);

    for (crate_name, allowed_slice) in expected {
        let manifest_path = ws.join("crates").join(crate_name).join("Cargo.toml");
        let content = fs::read_to_string(&manifest_path)
            .unwrap_or_else(|e| panic!("failed to read {manifest_path:?}: {e}"));
        let actual = parse_internal_normal_deps(&content);
        let allowed: BTreeSet<String> = allowed_slice.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(
            actual, allowed,
            "crate `{crate_name}` violated architectural dependency DAG in [dependencies]"
        );
    }
}

#[test]
fn enforces_workspace_lint_and_msrv_inheritance() {
    let ws = workspace_root();
    let root_toml = fs::read_to_string(ws.join("Cargo.toml")).unwrap();
    assert!(
        root_toml.contains("unsafe_code = \"forbid\""),
        "root Cargo.toml must forbid unsafe_code under [workspace.lints.rust]"
    );

    for crate_name in [
        "undertow-crypto",
        "undertow-protocol",
        "undertow-core",
        "undertow-transport",
        "undertow-node",
        "undertow-server",
    ] {
        let manifest = ws.join("crates").join(crate_name).join("Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        assert!(
            text.contains("rust-version.workspace = true"),
            "{crate_name}/Cargo.toml must inherit rust-version.workspace = true"
        );
        assert!(
            text.contains("[lints]") && text.contains("workspace = true"),
            "{crate_name}/Cargo.toml must inherit [lints] workspace = true"
        );
    }
}

/// Scans struct bodies (including multi-line field definitions and lock type aliases) to ensure
/// no raw `Mutex`/`RwLock` field is exposed with `pub` or `pub(crate)`/`pub(super)` visibility.
#[test]
fn forbids_public_raw_lock_leakage_in_production_sources() {
    let ws = workspace_root();
    let mut files = Vec::new();
    for entry in fs::read_dir(ws.join("crates")).unwrap().flatten() {
        collect_rs_files(&entry.path().join("src"), &mut files);
    }
    assert!(!files.is_empty());

    let mut lock_aliases = BTreeSet::from([
        "Mutex<".to_string(),
        "RwLock<".to_string(),
        "StdMutex<".to_string(),
        "AsyncMutex<".to_string(),
    ]);

    for file in &files {
        let content = fs::read_to_string(file).unwrap();
        for raw_line in content.lines() {
            let trimmed = raw_line.split("//").next().unwrap_or("").trim();
            if let Some(rest) = trimmed
                .strip_prefix("type ")
                .or_else(|| trimmed.strip_prefix("pub type "))
                .or_else(|| trimmed.strip_prefix("pub(crate) type "))
            {
                if let Some((alias, rhs)) = rest.split_once('=') {
                    if ["Mutex<", "RwLock<", "StdMutex<", "AsyncMutex<"]
                        .iter()
                        .any(|m| rhs.contains(m))
                    {
                        let base = alias.split('<').next().unwrap_or("").trim();
                        if !base.is_empty() {
                            lock_aliases.insert(base.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut violations = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file).unwrap();
        let cleaned: String = content
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");

        let mut search_from = 0usize;
        while let Some(rel_idx) = cleaned[search_from..].find("struct ") {
            let struct_idx = search_from + rel_idx;
            let after_kw = &cleaned[struct_idx + "struct ".len()..];
            let Some(open_brace_rel) = after_kw.find(['{', ';']) else {
                break;
            };
            if after_kw.as_bytes()[open_brace_rel] == b';' {
                search_from = struct_idx + "struct ".len() + open_brace_rel + 1;
                continue;
            }
            let body_start = struct_idx + "struct ".len() + open_brace_rel + 1;
            let mut depth = 1i32;
            let mut pos = body_start;
            let bytes = cleaned.as_bytes();
            while pos < bytes.len() && depth > 0 {
                match bytes[pos] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                pos += 1;
            }
            let body = &cleaned[body_start..pos.saturating_sub(1)];
            // Split top-level struct fields by commas outside `<...>` / `(...)`.
            let mut angle = 0i32;
            let mut paren = 0i32;
            let mut field_start = 0usize;
            for (i, ch) in body.char_indices() {
                match ch {
                    '<' => angle += 1,
                    '>' => angle = (angle - 1).max(0),
                    '(' => paren += 1,
                    ')' => paren = (paren - 1).max(0),
                    ',' if angle == 0 && paren == 0 => {
                        check_struct_field(
                            &body[field_start..i],
                            &lock_aliases,
                            &file,
                            &ws,
                            &mut violations,
                        );
                        field_start = i + 1;
                    }
                    _ => {}
                }
            }
            check_struct_field(
                &body[field_start..],
                &lock_aliases,
                &file,
                &ws,
                &mut violations,
            );
            search_from = pos;
        }
    }

    assert!(
        violations.is_empty(),
        "raw Mutex/RwLock struct fields must remain private to their owning module/registry:\n{}",
        violations.join("\n")
    );
}

fn check_struct_field(
    raw_field: &str,
    lock_aliases: &BTreeSet<String>,
    file: &Path,
    ws: &Path,
    violations: &mut Vec<String>,
) {
    let collapsed = raw_field.split_whitespace().collect::<Vec<_>>().join(" ");
    let field = collapsed.trim();
    if field.is_empty() {
        return;
    }
    let is_vis = field.starts_with("pub ")
        || field.starts_with("pub(crate) ")
        || field.starts_with("pub(super) ");
    if !is_vis {
        return;
    }
    if let Some((_, ty_part)) = field.split_once(':') {
        if lock_aliases.iter().any(|needle| ty_part.contains(needle)) {
            let rel = file.strip_prefix(ws).unwrap_or(file);
            violations.push(format!("{}: {}", rel.display(), field));
        }
    }
}

#[test]
fn enforces_production_module_size_guardrails() {
    // ADR-01 explicitly exempts `crates/undertow-protocol/src/lib.rs` (54-frame wire table + tests).
    const MAX_PRODUCTION_LINES: usize = 800;
    let ws = workspace_root();
    let exempt = ws
        .join("crates")
        .join("undertow-protocol")
        .join("src")
        .join("lib.rs");

    let mut files = Vec::new();
    for entry in fs::read_dir(ws.join("crates")).unwrap().flatten() {
        collect_rs_files(&entry.path().join("src"), &mut files);
    }

    let mut oversized = Vec::new();
    for file in files {
        if file == exempt {
            continue;
        }
        let lines = fs::read_to_string(&file).unwrap().lines().count();
        if lines > MAX_PRODUCTION_LINES {
            let rel = file.strip_prefix(&ws).unwrap_or(&file);
            oversized.push(format!(
                "{} ({lines} lines > {MAX_PRODUCTION_LINES})",
                rel.display()
            ));
        }
    }

    assert!(
        oversized.is_empty(),
        "production source files exceeded {MAX_PRODUCTION_LINES}-line complexity ceiling:\n{}",
        oversized.join("\n")
    );
}

#[test]
fn enforces_wire_message_type_bijection_0_through_57() {
    use undertow_protocol::msg_type::*;
    let ids = [
        HI,
        UUID,
        CHILD_UUID_REQ,
        CHILD_UUID_RES,
        MY_INFO,
        MY_MEMO,
        SHELL_REQ,
        SHELL_RES,
        SHELL_COMMAND,
        SHELL_RESULT,
        SHELL_EXIT,
        LISTEN_REQ,
        LISTEN_RES,
        SSH_REQ,
        SSH_RES,
        SSH_COMMAND,
        SSH_RESULT,
        SSH_EXIT,
        SSHTUNNEL_REQ,
        SSHTUNNEL_RES,
        FILE_STAT_REQ,
        FILE_STAT_RES,
        FILE_DATA,
        FILE_ERR,
        FILE_DOWN_REQ,
        FILE_DOWN_RES,
        SOCKS_START,
        SOCKS_TCP_DATA,
        SOCKS_UDP_DATA,
        UDP_ASS_START,
        UDP_ASS_RES,
        SOCKS_TCP_FIN,
        SOCKS_READY,
        FORWARD_TEST,
        FORWARD_START,
        FORWARD_READY,
        FORWARD_DATA,
        FORWARD_FIN,
        BACKWARD_TEST,
        BACKWARD_START,
        BACKWARD_SEQ,
        BACKWARD_READY,
        BACKWARD_DATA,
        BACKWARD_FIN,
        BACKWARD_STOP,
        BACKWARD_STOP_DONE,
        CONNECT_START,
        CONNECT_DONE,
        NODE_OFFLINE,
        NODE_REONLINE,
        UPSTREAM_OFFLINE,
        UPSTREAM_REONLINE,
        SHUTDOWN,
        HEARTBEAT,
        HEARTBEAT_ACK,
        E2E_KEY_ANNOUNCE,
        E2E_KEY_ESTABLISH,
        SHELL_RESIZE,
    ];
    assert_eq!(ids.len(), 58);
    for (expected, &actual) in ids.iter().enumerate() {
        assert_eq!(
            actual, expected as u16,
            "wire discriminant mismatch at index {expected}"
        );
    }
}
