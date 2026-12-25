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

/// Parses internal `undertow-*` production `[dependencies]` from a crate's `Cargo.toml`.
fn parse_internal_normal_deps(cargo_toml: &str) -> BTreeSet<String> {
    let mut in_normal_deps = false;
    let mut deps = BTreeSet::new();

    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_normal_deps = line == "[dependencies]";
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

#[test]
fn forbids_public_raw_lock_leakage_in_production_sources() {
    let ws = workspace_root();
    let mut files = Vec::new();
    for entry in fs::read_dir(ws.join("crates")).unwrap().flatten() {
        let src_dir = entry.path().join("src");
        collect_rs_files(&src_dir, &mut files);
    }
    assert!(!files.is_empty());

    let mut violations = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file).unwrap();
        for (idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            let is_vis_field = (trimmed.starts_with("pub ")
                || trimmed.starts_with("pub(crate) ")
                || trimmed.starts_with("pub(super) "))
                && !trimmed.contains("fn ")
                && !trimmed.contains("struct ")
                && !trimmed.contains("enum ")
                && !trimmed.contains("type ")
                && !trimmed.contains("use ")
                && !trimmed.contains("mod ")
                && trimmed.contains(':');
            if !is_vis_field {
                continue;
            }
            let (_, ty_part) = trimmed.split_once(':').unwrap();
            let leaks_lock = [
                "Mutex<",
                "RwLock<",
                "StdMutex<",
                "AsyncMutex<",
            ]
            .iter()
            .any(|needle| ty_part.contains(needle));
            if leaks_lock {
                let rel = file.strip_prefix(&ws).unwrap_or(&file);
                violations.push(format!("{}:{}: {}", rel.display(), idx + 1, trimmed));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "raw Mutex/RwLock struct fields must remain private to their owning module/registry:\n{}",
        violations.join("\n")
    );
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
fn enforces_wire_message_type_bijection_0_through_53() {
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
    ];
    assert_eq!(ids.len(), 54);
    for (expected, &actual) in ids.iter().enumerate() {
        assert_eq!(
            actual, expected as u16,
            "wire discriminant mismatch at index {expected}"
        );
    }
}
