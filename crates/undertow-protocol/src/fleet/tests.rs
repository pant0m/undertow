use super::*;
use undertow_crypto::IdentityKeyPair;

#[test]
fn node_cert_roundtrip_and_strict_validation() {
    let root = IdentityKeyPair::generate().unwrap();
    let wrong = IdentityKeyPair::generate().unwrap();
    let node = IdentityKeyPair::generate().unwrap();
    let now = 1_800_000_000u64;
    let cert = NodeCertV1::issue(
        &root,
        7,
        "abcdef0123",
        node.public_key_bytes(),
        vec!["relay".into(), "socks5".into()],
        3600,
        now,
    )
    .unwrap();

    let parsed = NodeCertV1::from_bytes(&cert.to_bytes()).unwrap();
    assert_eq!(parsed, cert);
    assert_eq!(NodeCertV1::from_hex(&cert.to_hex()).unwrap(), cert);
    cert.verify(&[root.public_key_bytes()], now + 10).unwrap();
    assert!(cert.require_scope("relay").is_ok());
    assert!(cert.require_scope("file").is_err());

    // Wrong root, expiry, not-yet-valid, tampered uuid/pubkey all rejected.
    assert!(cert.verify(&[wrong.public_key_bytes()], now + 10).is_err());
    assert!(cert.verify(&[root.public_key_bytes()], now + 3600).is_err());
    assert!(cert
        .verify(&[root.public_key_bytes()], now - CLOCK_SKEW_SECS - 10)
        .is_err());

    let mut tampered = cert.clone();
    tampered.uuid = "0000000000".into();
    assert!(tampered.verify(&[root.public_key_bytes()], now).is_err());
    let mut extra = cert.to_bytes();
    extra.push(0);
    assert!(NodeCertV1::from_bytes(&extra).is_err());
}

#[test]
fn bundle_file_roundtrip_enforces_private_permissions() {
    let dir = std::env::temp_dir().join(format!("ut3-fleet-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.bundle");
    let root = IdentityKeyPair::generate().unwrap();
    let node = IdentityKeyPair::generate().unwrap();
    let now = now_unix_secs();
    let cert = NodeCertV1::issue(
        &root,
        1,
        "1122334455",
        node.public_key_bytes(),
        vec!["relay".into()],
        3600,
        now,
    )
    .unwrap();
    let bundle = NodeIdentityBundle {
        cert,
        envelope_key: [9u8; 32],
    };
    bundle.save(&path).unwrap();
    assert_eq!(NodeIdentityBundle::load(&path).unwrap(), bundle);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(NodeIdentityBundle::load(&path).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enroll_token_and_request_proof() {
    let root = IdentityKeyPair::generate().unwrap();
    let node_a = IdentityKeyPair::generate().unwrap();
    let node_b = IdentityKeyPair::generate().unwrap();
    let now = now_unix_secs();
    let token = EnrollTokenV1::issue(&root, 42, vec!["relay".into()], 600, now).unwrap();
    assert_eq!(EnrollTokenV1::from_bytes(&token.to_bytes()).unwrap(), token);
    token.verify(&[root.public_key_bytes()], now).unwrap();
    assert!(token.verify(&[root.public_key_bytes()], now + 601).is_err());

    let mut req = EnrollRequest::new(&node_a, token, [5u8; 32], now).unwrap();
    req.verify_proof(now).unwrap();
    assert_eq!(EnrollRequest::from_bytes(&req.to_bytes()).unwrap(), req);
    req.node_pub = node_b.public_key_bytes();
    assert!(req.verify_proof(now).is_err());
}

#[test]
fn rotation_requires_both_keys_and_valid_window() {
    let old_root = IdentityKeyPair::generate().unwrap();
    let new_root = IdentityKeyPair::generate().unwrap();
    let now = now_unix_secs();
    let rec = ServerRotationRecord::issue(&old_root, &new_root, now - 10, 3600).unwrap();
    let parsed = ServerRotationRecord::from_bytes(&rec.to_bytes()).unwrap();
    assert_eq!(parsed, rec);
    rec.verify(&[old_root.public_key_bytes()], now).unwrap();
    assert!(rec.verify(&[new_root.public_key_bytes()], now).is_err());

    // Forge new_sig with a different key must fail.
    let attacker = IdentityKeyPair::generate().unwrap();
    let mut forged = rec.clone();
    forged.new_sig = attacker.sign(&forged.signing_bytes()).unwrap();
    assert!(forged.verify(&[old_root.public_key_bytes()], now).is_err());
}

#[test]
fn snapshot_canonical_order_and_monotonic_fields() {
    let root = IdentityKeyPair::generate().unwrap();
    let make = |serial: u64, u: &str| {
        let node = IdentityKeyPair::generate().unwrap();
        let cert = NodeCertV1::issue(
            &root,
            serial,
            u,
            node.public_key_bytes(),
            vec!["relay".into()],
            3600,
            now_unix_secs(),
        )
        .unwrap();
        FleetNodeRecord {
            uuid: u.to_string(),
            ed25519_pub: node.public_key_bytes(),
            cert,
            envelope_key: [serial as u8; 32],
        }
    };
    let mut a = FleetStateSnapshot {
        revision: 3,
        issued_at: 0,
        issuer_pub: [0u8; 32],
        trusted_roots: vec![],
        nodes: vec![make(1, "bbbbbbbbbb"), make(2, "aaaaaaaaaa")],
        revoked_uuids: vec![],
        revoked_pubkeys: vec![],
        revoked_serials: vec![9, 4, 9],
        used_enroll_serials: vec![],
        signature: [0u8; 64],
    };
    a.sign(&root, now_unix_secs()).unwrap();
    a.verify(&[root.public_key_bytes()]).unwrap();
    let loaded = FleetStateSnapshot::from_hex(&a.to_hex().unwrap()).unwrap();
    assert_eq!(loaded.nodes[0].uuid, "aaaaaaaaaa");
    assert_eq!(loaded.revoked_serials, vec![4, 9]);
    loaded.verify(&[root.public_key_bytes()]).unwrap();

    let mut b = a.clone();
    b.nodes.reverse();
    assert_eq!(b.signing_bytes().unwrap(), a.signing_bytes().unwrap());
}
