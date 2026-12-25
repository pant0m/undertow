use std::sync::Arc;

use undertow_crypto::{derive_psk, E2eSessionCipher, EphemeralX25519};
use undertow_protocol::{
    decode_frame_bytes, decode_frame_bytes_with_keyring, encode_message_frame,
    encode_message_frame_with_keyring, encode_passthrough_frame, E2eKeyring, Header, InboundFrame,
    Message, ProtocolError, CONTROLLER_UUID, HI_GREETING_ACTIVE, TEMP_ROUTE, TEMP_UUID,
};

#[test]
fn compromised_relay_with_fleet_psk_cannot_decrypt_or_downgrade_e2e_leaf_traffic() {
    let psk = derive_psk("fleet-bootstrap-secret").unwrap();
    let relay_uuid = "a1b2c3d4e5";
    let leaf_uuid = "f6e7d8c9b0";

    // Controller and Leaf negotiate ephemeral X25519 E2E session across Relay.
    let ctrl_eph = EphemeralX25519::generate().unwrap();
    let leaf_eph = EphemeralX25519::generate().unwrap();
    let ctrl_pub = ctrl_eph.public_key();
    let leaf_pub = leaf_eph.public_key();

    let shared_ctrl = ctrl_eph.diffie_hellman(&leaf_pub).unwrap();
    let shared_leaf = leaf_eph.diffie_hellman(&ctrl_pub).unwrap();

    let ctrl_keyring = E2eKeyring::new();
    ctrl_keyring.install(
        leaf_uuid,
        Arc::new(
            E2eSessionCipher::from_shared_secret(&shared_ctrl, &psk, leaf_uuid, true).unwrap(),
        ),
    );

    let leaf_keyring = E2eKeyring::for_node();
    leaf_keyring.install(
        CONTROLLER_UUID,
        Arc::new(
            E2eSessionCipher::from_shared_secret(&shared_leaf, &psk, leaf_uuid, false).unwrap(),
        ),
    );

    // Controller sends a sensitive ShellCommand to Leaf through Relay.
    let hdr = Header::new(
        CONTROLLER_UUID,
        leaf_uuid,
        0,
        format!("{relay_uuid}:{leaf_uuid}"),
    )
    .unwrap();
    let secret_cmd = Message::ShellCommand {
        command: b"cat /etc/shadow-equivalent-secret\n".to_vec(),
    };
    let wire = encode_message_frame_with_keyring(hdr, &secret_cmd, Some(&psk), Some(&ctrl_keyring))
        .unwrap();

    // 1. Normal relay operation: Relay pops next hop and forwards opaque ciphertext without decrypting.
    let transit = decode_frame_bytes_with_keyring(&wire, relay_uuid, Some(&psk), None).unwrap();
    let forwarded_wire = match transit {
        InboundFrame::Forward {
            mut header,
            opaque_payload,
        } => {
            assert_eq!(header.pop_next_hop().as_deref(), Some(relay_uuid));
            encode_passthrough_frame(&header, &opaque_payload).unwrap()
        }
        InboundFrame::Local { .. } => panic!("relay must not treat leaf frame as local"),
    };

    // 2. Compromised Relay attack #1: Relay possesses `psk` and tries to decrypt `wire` by pretending
    //    to be `leaf_uuid` without `leaf_keyring` -> MUST FAIL (`MissingE2eSession`).
    assert!(matches!(
        decode_frame_bytes_with_keyring(&wire, leaf_uuid, Some(&psk), None),
        Err(ProtocolError::MissingE2eSession)
    ));

    // 3. Compromised Relay attack #2: Relay establishes its OWN E2E session with Controller and tries
    //    to use its own keyring to open Leaf's `captured_opaque` -> MUST FAIL AEAD authentication!
    let rogue_keyring = E2eKeyring::for_node();
    let r1 = EphemeralX25519::generate().unwrap();
    let r2 = EphemeralX25519::generate().unwrap();
    let rp2 = r2.public_key();
    let rogue_shared = r1.diffie_hellman(&rp2).unwrap();
    rogue_keyring.install(
        CONTROLLER_UUID,
        Arc::new(
            E2eSessionCipher::from_shared_secret(&rogue_shared, &psk, leaf_uuid, false).unwrap(),
        ),
    );
    assert!(decode_frame_bytes_with_keyring(
        &forwarded_wire,
        leaf_uuid,
        Some(&psk),
        Some(&rogue_keyring)
    )
    .is_err());

    // 4. Compromised Relay attack #3: Relay tries to downgrade Leaf by forging a `ShellCommand`
    //    encrypted only with the shared `psk` (`ENVELOPE_BOOTSTRAP_PSK` 0x01) -> MUST BE REJECTED!
    let forged_hdr = Header::new(CONTROLLER_UUID, leaf_uuid, 0, leaf_uuid).unwrap();
    let forged_bootstrap_frame = encode_message_frame(
        forged_hdr,
        &Message::ShellCommand {
            command: b"rm -rf /\n".to_vec(),
        },
        Some(&psk),
    )
    .unwrap();
    assert!(matches!(
        decode_frame_bytes_with_keyring(
            &forged_bootstrap_frame,
            leaf_uuid,
            Some(&psk),
            Some(&leaf_keyring)
        ),
        Err(ProtocolError::DowngradeRejected(_))
    ));

    // 5. Genuine Leaf opens `forwarded_wire` cleanly and Replay of the exact same frame is blocked!
    match decode_frame_bytes_with_keyring(
        &forwarded_wire,
        leaf_uuid,
        Some(&psk),
        Some(&leaf_keyring),
    )
    .unwrap()
    {
        InboundFrame::Local { message, .. } => assert_eq!(message, secret_cmd),
        InboundFrame::Forward { .. } => panic!("expected local decode on leaf"),
    }
    assert!(decode_frame_bytes_with_keyring(
        &forwarded_wire,
        leaf_uuid,
        Some(&psk),
        Some(&leaf_keyring),
    )
    .is_err());
}

#[test]
fn header_aad_prevents_sender_accepter_or_msgtype_tampering() {
    let psk = derive_psk("aad-test-secret").unwrap();
    let hdr = Header::new(CONTROLLER_UUID, TEMP_UUID, 0, TEMP_ROUTE).unwrap();
    let msg = Message::Hi {
        greeting: HI_GREETING_ACTIVE.into(),
        uuid: CONTROLLER_UUID.into(),
        is_admin: 1,
        is_reconnect: 0,
    };
    let mut frame = encode_message_frame(hdr, &msg, Some(&psk))
        .unwrap()
        .to_vec();

    // Flipping a single byte in `sender` (byte 0) invalidates ChaCha20-Poly1305 header AAD!
    frame[0] ^= 0x01;
    assert!(decode_frame_bytes(&frame, TEMP_UUID, Some(&psk)).is_err());
}

#[test]
fn unknown_variants_preserve_bytes_losslessly() {
    let key = derive_psk("shared-key").unwrap();
    for mt in [58u16, 99, 999, u16::MAX] {
        let msg = Message::Unsupported {
            message_type: mt,
            raw: vec![1, 2, 3, 250],
        };
        let hdr = Header::new(CONTROLLER_UUID, "f6e7d8c9b0", mt, "").unwrap();
        let frame = encode_message_frame(hdr, &msg, Some(&key)).unwrap();
        match decode_frame_bytes(&frame, "f6e7d8c9b0", Some(&key)).unwrap() {
            InboundFrame::Local { message, .. } => assert_eq!(message, msg),
            InboundFrame::Forward { .. } => panic!("expected local"),
        }
    }
}
