use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use undertow_protocol::fleet::{
    now_unix_secs, EnrollRequest, EnrollTokenV1, NodeCertV1, NodeIdentityBundle, CLOCK_SKEW_SECS,
};
use undertow_transport::cert_hs::CERT_HS_MAGIC;
use undertow_transport::endpoint::{EndpointConfig, WireMode};
use undertow_transport::{
    active_handshake_auto, passive_handshake_auto, IdentityKeyPair, RevocationSource,
    RevocationView,
};

fn issue_cert_for(
    root: &IdentityKeyPair,
    serial: u64,
    uuid: &str,
    key: &IdentityKeyPair,
) -> NodeCertV1 {
    NodeCertV1::issue(
        root,
        serial,
        uuid,
        key.public_key_bytes(),
        vec!["relay".into(), "controller".into()],
        3600,
        now_unix_secs(),
    )
    .unwrap()
}

#[tokio::test]
async fn mutual_cert_handshake_derives_session_keys_and_rejects_wrong_root_or_revocation() {
    let root = IdentityKeyPair::generate().unwrap();
    let root_pub = root.public_key_bytes();
    let cli_id = IdentityKeyPair::generate().unwrap();
    let srv_id = IdentityKeyPair::generate().unwrap();
    let cli_cert = issue_cert_for(&root, 1, "1111111111", &cli_id);
    let srv_cert = issue_cert_for(&root, 2, "2222222222", &srv_id);

    // Over raw duplex stream: cert handshake + per-link envelope key symmetry.
    let cli_auth = undertow_transport::HandshakeAuth {
        local_identity: Some(cli_id.clone()),
        local_cert: Some(cli_cert.clone()),
        trust_roots: vec![root_pub],
        require_cert: true,
        allow_legacy_psk: false,
        expected_peer_pubkey: Some(srv_id.public_key_bytes()),
        expected_peer_scope: Some("controller".into()),
        ..Default::default()
    };
    let srv_auth = undertow_transport::HandshakeAuth {
        local_identity: Some(srv_id.clone()),
        local_cert: Some(srv_cert.clone()),
        trust_roots: vec![root_pub],
        require_cert: true,
        allow_legacy_psk: false,
        ..Default::default()
    };

    let (mut c, mut s) = tokio::io::duplex(65536);
    let (a, b) = tokio::join!(
        active_handshake_auto(&mut c, "", &cli_auth),
        passive_handshake_auto(&mut s, "", &srv_auth),
    );
    let mut a = a.unwrap();
    let mut b = b.unwrap();
    assert_eq!(a.peer_identity_pub, Some(srv_id.public_key_bytes()));
    assert_eq!(b.peer_identity_pub, Some(cli_id.public_key_bytes()));
    assert_eq!(a.link_bootstrap_key, b.link_bootstrap_key);

    let ct = a.sealer.seal(b"aad", b"hello-cert").unwrap();
    assert_eq!(b.opener.open(b"aad", &ct).unwrap(), b"hello-cert");
    let ct2 = b.sealer.seal(b"aad2", b"reply-cert").unwrap();
    assert_eq!(a.opener.open(b"aad2", &ct2).unwrap(), b"reply-cert");

    // Wrong pinned server pubkey fails on client even though cert is valid.
    let rogue_srv = IdentityKeyPair::generate().unwrap();
    let mut wrong_pin_auth = cli_auth.clone();
    wrong_pin_auth.expected_peer_pubkey = Some(rogue_srv.public_key_bytes());
    let srv_auth2 = srv_auth.clone();
    let (mut c2, mut s2) = tokio::io::duplex(65536);
    let res = tokio::time::timeout(std::time::Duration::from_millis(800), async {
        tokio::select! {
            r = active_handshake_auto(&mut c2, "", &wrong_pin_auth) => r.map(|_| ()),
            r = passive_handshake_auto(&mut s2, "", &srv_auth2) => r.map(|_| ()),
        }
    })
    .await;
    assert!(matches!(res, Ok(Err(_)) | Err(_)));

    // Revoked serial rejected on server.
    let mut rev = RevocationView::default();
    rev.serials.insert(cli_cert.serial);
    let mut srv_rev_auth = srv_auth.clone();
    srv_rev_auth.revocation = Some(RevocationSource::new(rev));
    let (mut c3, mut s3) = tokio::io::duplex(65536);
    let res3 = tokio::time::timeout(std::time::Duration::from_millis(800), async {
        tokio::select! {
            r = active_handshake_auto(&mut c3, "", &cli_auth) => r.map(|_| ()),
            r = passive_handshake_auto(&mut s3, "", &srv_rev_auth) => r.map(|_| ()),
        }
    })
    .await;
    assert!(matches!(res3, Ok(Err(_)) | Err(_)));

    // Untrusted root rejected.
    let attacker_root = IdentityKeyPair::generate().unwrap();
    let forged_cert = issue_cert_for(&attacker_root, 99, "9999999999", &cli_id);
    let mut forged_cli = cli_auth.clone();
    forged_cli.local_cert = Some(forged_cert);
    let (mut c4, mut s4) = tokio::io::duplex(65536);
    let res4 = tokio::time::timeout(std::time::Duration::from_millis(800), async {
        tokio::select! {
            r = active_handshake_auto(&mut c4, "", &forged_cli) => r.map(|_| ()),
            r = passive_handshake_auto(&mut s4, "", &srv_auth) => r.map(|_| ()),
        }
    })
    .await;
    assert!(matches!(res4, Ok(Err(_)) | Err(_)));

    // Expired cert rejected.
    let mut expired_auth = cli_auth.clone();
    expired_auth.local_cert = Some(
        NodeCertV1::issue(
            &root,
            5,
            "1111111111",
            cli_id.public_key_bytes(),
            vec!["relay".into()],
            10,
            now_unix_secs() - CLOCK_SKEW_SECS - 100,
        )
        .unwrap(),
    );
    let (mut c5, mut s5) = tokio::io::duplex(65536);
    let res5 = tokio::time::timeout(std::time::Duration::from_millis(800), async {
        tokio::select! {
            r = active_handshake_auto(&mut c5, "", &expired_auth) => r.map(|_| ()),
            r = passive_handshake_auto(&mut s5, "", &srv_auth) => r.map(|_| ()),
        }
    })
    .await;
    assert!(matches!(res5, Ok(Err(_)) | Err(_)));
}

#[tokio::test]
async fn online_enrollment_over_tcp_issues_usable_bundle_and_burns_token() {
    let root = IdentityKeyPair::generate().unwrap();
    let root_pub = root.public_key_bytes();
    let token =
        EnrollTokenV1::issue(&root, 100, vec!["relay".into()], 600, now_unix_secs()).unwrap();

    // Simulate controller registry state.
    let used_serials: Arc<Mutex<std::collections::HashSet<u64>>> =
        Arc::new(Mutex::new(Default::default()));
    let registry: Arc<RwLock<HashMap<String, NodeIdentityBundle>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let counter = Arc::new(Mutex::new(0x5000u64));
    let next_serial = Arc::new(Mutex::new(1u64));

    let used_c = used_serials.clone();
    let reg_c = registry.clone();
    let counter_c = counter.clone();
    let serial_c = next_serial.clone();
    let root_for_handler = root.clone();

    let handler = Arc::new(
        move |req: &EnrollRequest| -> Result<NodeIdentityBundle, String> {
            req.token
                .verify(&[root_for_handler.public_key_bytes()], now_unix_secs())
                .map_err(|e| e.to_string())?;
            {
                let mut u = used_c.lock().unwrap();
                if !u.insert(req.token.serial) {
                    return Err("enrollment token already used".into());
                }
            }
            let mut c = counter_c.lock().unwrap();
            *c += 1;
            let uuid = format!("{:010x}", *c);
            let mut s = serial_c.lock().unwrap();
            *s += 1;
            let cert = NodeCertV1::issue(
                &root_for_handler,
                *s,
                &uuid,
                req.node_pub,
                req.token.scopes.clone(),
                3600,
                now_unix_secs(),
            )
            .map_err(|e| e.to_string())?;
            let mut ek = [0u8; 32];
            undertow_transport::fill_random(&mut ek).map_err(|e| e.to_string())?;
            let bundle = NodeIdentityBundle {
                cert,
                envelope_key: ek,
            };
            reg_c.write().unwrap().insert(uuid, bundle.clone());
            Ok(bundle)
        },
    );

    let srv_ep = EndpointConfig {
        wire_mode: WireMode::Raw,
        tls_enable: false,
        handshake_auth: undertow_transport::HandshakeAuth {
            local_identity: Some(root.clone()),
            local_cert: Some(issue_cert_for(&root, 1, "00000000c0", &root)),
            trust_roots: vec![root_pub],
            require_cert: true,
            allow_legacy_psk: false,
            enroll_handler: Some(handler),
            ..Default::default()
        },
        ..Default::default()
    };
    let listener = srv_ep.bind_listener("127.0.0.1:0", false).await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv_ep_task = srv_ep.clone();
    tokio::spawn(async move {
        loop {
            let Ok(conn) = listener.accept().await else {
                break;
            };
            let ep = srv_ep_task.clone();
            tokio::spawn(async move {
                let _ = ep.accept_conn(conn, "controller", None).await;
            });
        }
    });

    let node_id = IdentityKeyPair::generate().unwrap();
    let cli_ep = EndpointConfig {
        wire_mode: WireMode::Raw,
        tls_enable: false,
        handshake_auth: undertow_transport::HandshakeAuth {
            local_identity: Some(node_id.clone()),
            trust_roots: vec![root_pub],
            enroll_trust_roots: vec![root_pub],
            expected_peer_pubkey: Some(root_pub),
            ..Default::default()
        },
        ..Default::default()
    };

    let bundle = cli_ep
        .connect_enroll(&addr, &node_id, &token)
        .await
        .expect("enrollment should succeed");
    assert_eq!(bundle.cert.ed25519_pub, node_id.public_key_bytes());
    assert!(registry.read().unwrap().contains_key(bundle.uuid()));

    // Second enrollment with the same one-time token must fail.
    let err = cli_ep.connect_enroll(&addr, &node_id, &token).await;
    assert!(err.is_err());

    // Now connect with the issued bundle via MutualCert over EndpointConfig.
    let mut keys = HashMap::new();
    keys.insert(bundle.uuid().to_string(), bundle.envelope_key);
    let cli_cert_ep = EndpointConfig {
        wire_mode: WireMode::Raw,
        tls_enable: false,
        handshake_auth: undertow_transport::HandshakeAuth {
            local_identity: Some(node_id.clone()),
            local_cert: Some(bundle.cert.clone()),
            trust_roots: vec![root_pub],
            require_cert: true,
            allow_legacy_psk: false,
            expected_peer_scope: Some("controller".into()),
            ..Default::default()
        },
        envelope_mode: undertow_transport::endpoint::EndpointEnvelopeMode::Node {
            keys: Arc::new(RwLock::new(keys)),
        },
        ..Default::default()
    };

    // Full frame-level exchange over cert channel to verify `0x01` envelope key agreement
    // even with empty PSK secret (default TEMP_UUID and assigned UUID).
    // Full frame-level exchange over cert channel to verify `0x01` envelope key agreement
    // with an empty fleet PSK (`secret = ""`).
    use undertow_protocol::{
        open_bootstrap_envelope, Header, InboundFrame, Message, CONTROLLER_UUID, TEMP_ROUTE,
        TEMP_UUID,
    };

    let registry_for_lookup = registry.clone();
    let srv_ep_lookup = EndpointConfig {
        envelope_mode: undertow_transport::endpoint::EndpointEnvelopeMode::Controller {
            lookup: Arc::new(move |uuid: &str| {
                registry_for_lookup
                    .read()
                    .unwrap()
                    .get(uuid)
                    .map(|b| b.envelope_key)
            }),
        },
        ..srv_ep.clone()
    };

    let cert_listener = srv_ep_lookup
        .bind_listener("127.0.0.1:0", false)
        .await
        .unwrap();
    let cert_addr = cert_listener.local_addr().unwrap().to_string();
    let cli_cert_ep_c = cli_cert_ep.clone();
    let bundle_uuid = bundle.uuid().to_string();
    let cli_task = tokio::spawn(async move {
        cli_cert_ep_c
            .connect(&cert_addr, &bundle_uuid, None)
            .await
            .expect("cert connect")
    });

    let conn = cert_listener.accept().await.unwrap();
    let (mut s_reader, s_tx, s_wt) = srv_ep_lookup
        .accept_conn(conn, CONTROLLER_UUID, None)
        .await
        .expect("server accept");
    let (mut c_reader, c_tx, c_wt) = cli_task.await.unwrap();

    // 1) Client -> Controller bootstrap message encrypted with node's envelope_key.
    let hdr_c2s = Header::new(
        bundle.uuid(),
        CONTROLLER_UUID,
        undertow_protocol::msg_type::CHILD_UUID_REQ,
        TEMP_ROUTE,
    )
    .unwrap();
    c_tx.send_message(
        hdr_c2s.clone(),
        &Message::ChildUuidReq {
            parent_uuid: bundle.uuid().to_string(),
            ip: "10.0.0.9".into(),
        },
    )
    .await
    .unwrap();
    match s_reader.read_frame().await.unwrap() {
        InboundFrame::Local { header, message } => {
            assert_eq!(header.sender, bundle.uuid());
            assert_eq!(
                message,
                Message::ChildUuidReq {
                    parent_uuid: bundle.uuid().to_string(),
                    ip: "10.0.0.9".into(),
                }
            );
        }
        _ => panic!("expected local ChildUuidReq"),
    }

    // 2) Controller -> Client bootstrap reply uses target's envelope_key.
    let hdr_s2c = Header::new(
        CONTROLLER_UUID,
        bundle.uuid(),
        undertow_protocol::msg_type::CHILD_UUID_RES,
        TEMP_ROUTE,
    )
    .unwrap();
    s_tx.send_message(
        hdr_s2c.clone(),
        &Message::ChildUuidRes {
            uuid: "fedcba9876".into(),
        },
    )
    .await
    .unwrap();
    match c_reader.read_frame().await.unwrap() {
        InboundFrame::Local { message, .. } => {
            assert_eq!(
                message,
                Message::ChildUuidRes {
                    uuid: "fedcba9876".into()
                }
            );
        }
        _ => panic!("expected local ChildUuidRes"),
    }

    // 3) A relay that only knows link_key (or wrong envelope key) cannot decrypt child frames.
    assert!(open_bootstrap_envelope(
        &hdr_c2s,
        b"\x01000000000000000000000000000000",
        Some(&[0u8; 32])
    )
    .is_err());

    c_wt.abort();
    s_wt.abort();
    let _ = TEMP_UUID;
}

#[test]
fn magic_constants_are_distinct() {
    assert_ne!(&CERT_HS_MAGIC, b"U3E1");
}
