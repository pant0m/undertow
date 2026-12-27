mod common;

use common::TestDir;
use undertow_server::repl::ReplSession;
use undertow_server::security::NodeSecurityRegistry;
use undertow_server::{Controller, ControllerConfig, ControllerMode};
use undertow_transport::HandshakeAuth;
use undertow_transport::{read_private_secret, validate_private_file, IdentityKeyPair};

#[test]
fn private_config_rejects_group_readable_world_readable_and_symlink() {
    let dir = TestDir::new("privfile");
    let p = dir.join("secret.txt");
    std::fs::write(&p, b"top-secret-value\n").unwrap();

    #[cfg(not(unix))]
    {
        assert!(validate_private_file(&p).is_ok());
        assert_eq!(read_private_secret(&p).unwrap(), "top-secret-value");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_private_file(&p).is_ok());
        assert_eq!(read_private_secret(&p).unwrap(), "top-secret-value");

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(validate_private_file(&p).is_ok());

        for bad_mode in [0o640, 0o604, 0o644, 0o666] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                validate_private_file(&p).is_err(),
                "mode {bad_mode:o} must be rejected"
            );
            let err = read_private_secret(&p).unwrap_err().to_string();
            assert!(
                err.contains("insecure private file"),
                "unexpected err: {err}"
            );
            assert!(
                !err.contains("top-secret-value"),
                "error must not leak file contents: {err}"
            );
        }

        let link = dir.join("secret_link.txt");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            validate_private_file(&link).is_err(),
            "symlinked credential files must be rejected"
        );
    }
}

#[test]
fn identity_file_roundtrips_permissions_and_never_overwrites_corrupt_key() {
    let dir = TestDir::new("ident");
    let id_path = dir.join("server.identity");
    let id1 = IdentityKeyPair::load_or_generate_file(&id_path).unwrap();
    let id2 = IdentityKeyPair::load_or_generate_file(&id_path).unwrap();
    assert_eq!(id1.public_key_hex(), id2.public_key_hex());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&id_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(IdentityKeyPair::load_or_generate_file(&id_path).is_err());
        std::fs::set_permissions(&id_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Corrupt key material must fail closed (never auto-generate and overwrite identity).
    std::fs::write(&id_path, b"not-valid-pkcs8-hex").unwrap();
    assert!(IdentityKeyPair::load_or_generate_file(&id_path).is_err());
    assert_eq!(
        std::fs::read_to_string(&id_path).unwrap(),
        "not-valid-pkcs8-hex",
        "corrupt identity file must not be silently overwritten"
    );
}

#[test]
fn identity_debug_output_redacts_private_material() {
    let id = IdentityKeyPair::generate().unwrap();
    let dbg = format!("{id:?}");
    let pkcs8 = id.to_pkcs8_hex();
    assert!(!dbg.contains(pkcs8.as_str()));
    assert!(dbg.contains(&id.public_key_hex()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_server_pubkey_rejects_wrong_identity_and_accepts_matching_pin() {
    use tokio::net::{TcpListener, TcpStream};
    use undertow_transport::{active_handshake, passive_handshake_with_m1};

    assert!(undertow_transport::parse_ed25519_pubkey_hex("abcd").is_err());
    assert!(undertow_transport::parse_ed25519_pubkey_hex(&"00".repeat(32)).is_ok());

    let good_srv = IdentityKeyPair::generate().unwrap();
    let wrong_srv = IdentityKeyPair::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Case 1: node pins wrong_srv pubkey, server presents good_srv -> client must reject.
    let srv_id1 = good_srv.clone();
    let server_task1 = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = passive_handshake_with_m1(
            &mut s,
            "fleet-secret",
            &HandshakeAuth {
                local_identity: Some(srv_id1),
                expected_peer_pubkey: None,
                ..Default::default()
            },
            None,
        )
        .await;
    });
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let c_res1 = active_handshake(
        &mut c1,
        "fleet-secret",
        &HandshakeAuth {
            local_identity: None,
            expected_peer_pubkey: Some(wrong_srv.public_key_bytes()),
            ..Default::default()
        },
    )
    .await;
    assert!(
        c_res1.is_err(),
        "client must reject mismatched --server-pubkey"
    );
    server_task1.abort();

    // Case 2: matching pin succeeds and derives working bidirectional AEAD channels.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv_id3 = good_srv.clone();
    let server_task3 = tokio::spawn(async move {
        let (mut s, _) = listener3.accept().await.unwrap();
        let mut out = passive_handshake_with_m1(
            &mut s,
            "fleet-secret",
            &HandshakeAuth {
                local_identity: Some(srv_id3),
                expected_peer_pubkey: None,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        use tokio::io::AsyncReadExt;
        let ct_len = s.read_u32().await.unwrap() as usize;
        let mut ct = vec![0u8; ct_len];
        s.read_exact(&mut ct).await.unwrap();
        out.opener.open(b"pin-test", &ct).unwrap()
    });
    let mut c3 = TcpStream::connect(addr3).await.unwrap();
    let mut c_out3 = active_handshake(
        &mut c3,
        "fleet-secret",
        &HandshakeAuth {
            local_identity: None,
            expected_peer_pubkey: Some(good_srv.public_key_bytes()),
            ..Default::default()
        },
    )
    .await
    .expect("matching --server-pubkey must succeed");
    use tokio::io::AsyncWriteExt;
    let ct = c_out3.sealer.seal(b"pin-test", b"secure-hello").unwrap();
    c3.write_u32(ct.len() as u32).await.unwrap();
    c3.write_all(&ct).await.unwrap();
    assert_eq!(server_task3.await.unwrap(), b"secure-hello");
}

#[test]
fn revocation_roundtrips_uuid_and_pubkey_survives_restart_and_is_idempotent() {
    let dir = TestDir::new("revoke");
    let id_path = dir.join("server.identity");
    let rev_path = dir.join("revocations.json");

    let reg1 = NodeSecurityRegistry::new(Some(&id_path))
        .unwrap()
        .with_revocation_file(Some(rev_path.clone()))
        .unwrap();

    assert!(
        !rev_path.exists(),
        "revocation file only created on first revoke"
    );

    let l1 = reg1.revoke_node("a1b2c3d4e5").unwrap();
    assert_eq!(l1, "a1b2c3d4e5");
    let label_again = reg1.revoke_node("a1b2c3d4e5").unwrap();
    assert_eq!(label_again, l1, "revocation is idempotent");
    reg1.revoke_pubkey_bytes([0x42u8; 32]).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&rev_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let raw = std::fs::read_to_string(&rev_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["version"], 1);
    assert_eq!(
        parsed["uuids"].as_array().unwrap().len(),
        1,
        "idempotent revoke must not duplicate uuid entries"
    );

    // New registry instance (simulating server restart) loads persisted revocations.
    let reg2 = NodeSecurityRegistry::new(Some(&id_path))
        .unwrap()
        .with_revocation_file(Some(rev_path.clone()))
        .unwrap();
    assert!(reg2.is_revoked(Some("a1b2c3d4e5"), None));
    assert!(reg2.is_revoked(None, Some(&[0x42u8; 32])));
    assert!(!reg2.is_revoked(Some("othernode"), None));
}

#[test]
fn revocation_fails_closed_on_corrupt_unknown_version_bad_hex_and_loose_permissions() {
    let dir = TestDir::new("revbad");

    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, b"{not json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_registry_with_rev(&corrupt).is_err());

    let wrong_ver = dir.join("ver.json");
    std::fs::write(&wrong_ver, br#"{"version":99,"uuids":[],"pubkeys_hex":[]}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrong_ver, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_registry_with_rev(&wrong_ver).is_err());

    let bad_hex = dir.join("badhex.json");
    std::fs::write(
        &bad_hex,
        br#"{"version":1,"uuids":[],"pubkeys_hex":["zzzz"]}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_hex, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_registry_with_rev(&bad_hex).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose = dir.join("loose.json");
        std::fs::write(
            &loose,
            br#"{"version":1,"uuids":["a1b2c3d4e5"],"pubkeys_hex":[]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_registry_with_rev(&loose).is_err(),
            "group-readable revocation file must fail closed"
        );
    }
}

fn load_registry_with_rev(p: &std::path::Path) -> anyhow::Result<NodeSecurityRegistry> {
    NodeSecurityRegistry::new(None)?.with_revocation_file(Some(p.to_path_buf()))
}

#[cfg(unix)]
#[test]
fn revocation_write_failure_is_reported_as_error() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("revro");
    let subdir = dir.join("ro_dir");
    std::fs::create_dir(&subdir).unwrap();
    std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let rev_path = subdir.join("revocations.json");

    let reg = NodeSecurityRegistry::new(None)
        .unwrap()
        .with_revocation_file(Some(rev_path.clone()))
        .unwrap();

    // Make directory read-only so atomic temp-file creation fails.
    std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let res = reg.revoke_node("f6e7d8c9b0");
    // Restore before asserting so TestDir Drop can clean up regardless.
    std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(
        res.is_err(),
        "revoke must return Err when revocation file cannot be persisted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repl_revoke_revoked_and_identity_commands_enforce_and_persist() {
    use common::{spawn_active_node, wait_assigned_uuid};
    use undertow_transport::endpoint::WireMode;

    let dir = TestDir::new("revrepl");
    let id_path = dir.join("server.identity");
    let rev_path = dir.join("revocations.json");

    let mut cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "rev-repl-secret",
    );
    cfg.identity_file = Some(id_path.clone());
    cfg.revocation_file = Some(rev_path.clone());
    let ctrl = Controller::start(cfg).await.unwrap();

    let mut repl = ReplSession::new(ctrl.clone());
    let ident = repl.execute("identity").await;
    assert!(ident.ok, "identity command failed: {:?}", ident.lines);
    assert!(ident.lines.join("\n").contains(&ctrl.server_pubkey_hex()));

    // Bring up a real node and revoke it via REPL by numeric id (resolved to stable UUID).
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        "rev-repl-secret",
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    let node_uuid = wait_assigned_uuid(&n0).await;
    ctrl.wait_for_topology(std::time::Duration::from_secs(10), |t| t.len() == 1)
        .await
        .unwrap();

    let r = repl.execute("revoke 0").await;
    assert!(r.ok, "revoke by numeric id failed: {:?}", r.lines);
    assert!(ctrl.revoked_nodes().iter().any(|u| u.contains(&node_uuid)));

    // 10-char hex UUID whose characters happen to all be decimal digits must be treated as a UUID,
    // never misclassified as an offline numeric node ID.
    let all_digit_uuid = "8471920384";
    let r_digits = repl.execute(&format!("revoke {all_digit_uuid}")).await;
    assert!(
        r_digits.ok,
        "10-digit hex UUID revoke failed: {:?}",
        r_digits.lines
    );

    let list = repl.execute("revoked").await;
    assert!(list.ok);
    assert!(list.lines.join("\n").contains(&node_uuid));
    assert!(list.lines.join("\n").contains(all_digit_uuid));

    let bad_num = repl.execute("revoke 424242").await;
    assert!(!bad_num.ok);

    let persisted = std::fs::read_to_string(&rev_path).unwrap();
    assert!(persisted.contains(&node_uuid));
    assert!(persisted.contains(all_digit_uuid));
    assert!(!persisted.contains("\"0\""));
    assert!(!persisted.contains("424242"));

    // Revoked node reconnect attempts never regain a valid E2E session on the controller.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert!(
        !ctrl.has_e2e_session(&node_uuid),
        "revoked node must not re-establish E2E session after restart/reconnect"
    );

    n0.shutdown();
    ctrl.shutdown();
}
