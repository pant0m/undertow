use undertow_crypto::pad_key;
use undertow_protocol::{
    decode_frame_bytes, encode_message_frame, Header, InboundFrame, Message, CONTROLLER_UUID,
    TEMP_ROUTE, TEMP_UUID,
};

#[test]
fn decodes_golden_gzip_aes_gcm_wire_vectors() {
    let key = pad_key(b"interop-secret").unwrap();
    let node = "a1b2c3d4e5";

    let cases: &[(&str, &str, Header, Message)] = &[
        (
            "49414d41444d494e584449414d4e45574845524500000000000e544845524549534e4f524f555445000000000000004c3a879a8b5ae735d5a256af81b79b193f3660301be631b740890419d912e4c9468b71bcd311162309904efbd8c14147e1de228ea6cf2d6df5764d6ed4c3e78282e3ecdb5f6dd3c73e45a4dd70",
            TEMP_UUID,
            Header::new(CONTROLLER_UUID, TEMP_UUID, 0, TEMP_ROUTE).unwrap(),
            Message::Hi {
                greeting: "hello".into(),
                uuid: CONTROLLER_UUID.into(),
                is_admin: 1,
                is_reconnect: 0,
            },
        ),
        (
            "6131623263336434653549414d41444d494e584400040000000e544845524549534e4f524f55544500000000000000695ee37f6b93328b87b0ad430965f74104911a1a4eb2629b52fc112a8600c4def796f776a23b564061dc5ac2ce9b5ba062d4de955d175dd83f53fd18a32ace61c5d1d90ece613d6396018d001adeece41f0ecb94204ba41a492e631f1605fd39c088cf694972f54d9fb8",
            CONTROLLER_UUID,
            Header::new(node, CONTROLLER_UUID, 4, TEMP_ROUTE).unwrap(),
            Message::MyInfo {
                uuid: node.into(),
                username: "alice".into(),
                hostname: "edge-01".into(),
                memo: "prod".into(),
            },
        ),
        (
            "49414d41444d494e58446131623263336434653500140000000a613162326333643465350000000000000051313bfe9b218d3351fdf7f1f3c473f4c7f442ce646c5680a865a0c1b84072e0e7f50125bf80791b566fbae8af6ebb04f5e27cbc293accec023ccd1747d122027e74270887114ac770fa134802083d8fbbda",
            node,
            Header::new(CONTROLLER_UUID, node, 20, node).unwrap(),
            Message::FileStatReq {
                filename: "data.bin".into(),
                file_size: 98765,
                slice_num: 4,
            },
        ),
        (
            "6131623263336434653549414d41444d494e5844001e0000000e544845524549534e4f524f555445000000000000004fbd72337fe2e902a5c5e868ca5d2eb07676b034224e5b828214cda63da83738c8a41b19c78ba11caa3105988c30859e7d45d48f98a54212f3fed7464ae7a281b000c87b9a4a9032a1f61fe8459f5663",
            CONTROLLER_UUID,
            Header::new(node, CONTROLLER_UUID, 30, TEMP_ROUTE).unwrap(),
            Message::UdpAssRes {
                seq: 77,
                ok: 1,
                addr: "127.0.0.1:5353".into(),
            },
        ),
        (
            "6131623263336434653549414d41444d494e5844002d0000000e544845524549534e4f524f5554450000000000000049611dacafc98d8f102f6e6ad0b0abb36432a4680ca721d2473077851a075e750f3bfce66de6e6653e56b02fc29ece248b2fd5ef80a3a60f8cbc9816d029da110a13a63ca4c6bfdce224",
            CONTROLLER_UUID,
            Header::new(node, CONTROLLER_UUID, 45, TEMP_ROUTE).unwrap(),
            Message::BackwardStopDone {
                all: 0,
                uuid: node.into(),
                rport: "8080".into(),
            },
        ),
        (
            "3030303030303030303049414d41444d494e584400310000000e544845524549534e4f524f555445000000000000005dcadeb9e58363c7529104b4359fd831876772ef598d7af6be35f1dda4f1bb216c1eae4f0c81ceb53d5a1a3223ea18cfdba2e65e7c67b479e1084dde74e0d42c57b75586708d1790a3cf2c032bdd94807e734dbc793f2f4d5fd5249fd303",
            CONTROLLER_UUID,
            Header::new("0000000000", CONTROLLER_UUID, 49, TEMP_ROUTE).unwrap(),
            Message::NodeReonline {
                parent_uuid: "0000000000".into(),
                uuid: node.into(),
                ip: "10.0.0.5:41000".into(),
            },
        ),
        (
            "49414d41444d494e58446131623263336434653500350000000000000000000000373d48cbfa19a5469854d0da7fbfde885574d6d5c6a5405c3bc864249cbf99c6e4729291383d3bc8c7120a1aaa975fc209d554374cc476c3",
            node,
            Header::new(CONTROLLER_UUID, node, 53, "").unwrap(),
            Message::Heartbeat { ping: 1 },
        ),
        (
            "49414d41444d494e58446131623263336434653500120000000e544845524549534e4f524f555445000000000000006d4f7a3f7359466e6c35a075a10cf31966a8ec7caf1d1bfa813c8de1506bde3899e7fcdbc3a44ec6f9b1785282f2bbd70a2f299cc4974fe75cc28169773bccd185b9d071977c23066f878a8fc9257eb8e2edaa9b93f47031574771a92cf7567793d579abb01538858126da79d96f",
            node,
            Header::new(CONTROLLER_UUID, node, 18, TEMP_ROUTE).unwrap(),
            Message::SSHTunnelReq {
                method: 0,
                addr: "127.0.0.1:2222".into(),
                port: "9000".into(),
                username: "user".into(),
                password: "pass".into(),
                certificate: vec![],
            },
        ),
        (
            "49414d41444d494e58446232633364346535663600120000000a613162326333643465350000000000000074663286642e754549c8db7175cbe0496e6dccc0c0574cd89b6ee9c5e7082d00b29eb104a8b3a36a71f7d3321c47ea77b765b2e413446b0514ae635017b76a2a1ef81254678798a8cf18e0b22de8804ae36933691e312a34ccfca069168ec951df185fdbb9fe0c67e3223b39e00e4767b45cacfd80",
            "b2c3d4e5f6",
            Header::new(CONTROLLER_UUID, "b2c3d4e5f6", 18, "a1b2c3d4e5").unwrap(),
            Message::SSHTunnelReq {
                method: 1,
                addr: "10.0.0.8:22".into(),
                port: "8080".into(),
                username: "certus".into(),
                password: String::new(),
                certificate: b"FAKEKEYBYTES".to_vec(),
            },
        ),
        (
            "6131623263336434653549414d41444d494e584400130000000e544845524549534e4f524f5554450000000000000037b272febf759201a3ad647dd004588b16845cc6779afa61cabfa1bae1f1d7992b2e0ef31430d31a5c1bbd43bc54c784f3ed05f745d21f90",
            CONTROLLER_UUID,
            Header::new(node, CONTROLLER_UUID, 19, TEMP_ROUTE).unwrap(),
            Message::SSHTunnelRes { ok: 1 },
        ),
    ];

    for (hex_wire, local_id, expected_hdr, expected_msg) in cases {
        let raw = hex::decode(hex_wire).unwrap();
        let decoded = decode_frame_bytes(&raw, local_id, Some(&key)).unwrap();
        match decoded {
            InboundFrame::Local { header, message } => {
                assert_eq!(&header, expected_hdr);
                assert_eq!(&message, expected_msg);
            }
            InboundFrame::Forward { .. } => {
                panic!("expected local decode for {}", expected_hdr.message_type)
            }
        }

        let reencoded =
            encode_message_frame(expected_hdr.clone(), expected_msg, Some(&key)).unwrap();
        match decode_frame_bytes(&reencoded, local_id, Some(&key)).unwrap() {
            InboundFrame::Local { header, message } => {
                assert_eq!(&header, expected_hdr);
                assert_eq!(&message, expected_msg);
            }
            InboundFrame::Forward { .. } => panic!("re-encoded frame must decode locally"),
        }
    }
}

#[test]
fn decodes_shell_and_ssh_golden_wire_vectors() {
    let key = pad_key(b"interop-secret").unwrap();
    let node = "a1b2c3d4e5";
    let admin = CONTROLLER_UUID;
    let ssh_addr = "127.0.0.1:2222";
    let cases: &[(&str, &str, Header, Message)] = &[
        (
            "49414d41444d494e584461316232633364346535000600000000000000000000003785c0931abb475adc2d37cd8e15e398dd6ad1fd17d389acdecfb6f26b2a34daff48a56b18491ff856be28fa058f656f1ee4e604afeadaf0",
            node,
            Header::new(admin, node, 6, "").unwrap(),
            Message::ShellReq { start: 1 },
        ),
        (
            "6131623263336434653549414d41444d494e584400070000000000000000000000372ef942bce8b4d9de78429a536668d718db22d3943974dfd833dcd8b7cfcaa8d4903a1db803b2bdd1719c06973059163b03d9c55b19b5ad",
            admin,
            Header::new(node, admin, 7, "").unwrap(),
            Message::ShellRes { ok: 1 },
        ),
        (
            "49414d41444d494e5844613162326333643465350008000000000000000000000048ab2cfd5b9ef70566000a4fe8297abc9ecd47556d1c0deb7a1f220ca852576a0b410f344d8366f8d6e32646ac0fe48ddc68ad2eba35833bdbf50099bcc370be1dc9d64e44f220b7f7",
            node,
            Header::new(admin, node, 8, "").unwrap(),
            Message::ShellCommand { command: b"echo hello\n".to_vec() },
        ),
        (
            "6131623263336434653549414d41444d494e5844000900000000000000000000004abbb7464f7e5365a4180b8f12071a363649e78f1dcf59115655e9cae340c4e0fb6c6719d44a2651eb088bc9e5676d4b41820caa30cdac1166cb03fa988b9004176049fde665bc5a3596b2",
            admin,
            Header::new(node, admin, 9, "").unwrap(),
            Message::ShellResult { result: "hello 中文\n".as_bytes().to_vec() },
        ),
        (
            "6131623263336434653549414d41444d494e5844000a000000000000000000000037d6d58ba3dfcf1e61d52e2eb4f41ac7237aba94452d12b609d36a13eb23e178d82172112b1101a5e3ec2da54b9996265b61f2860ade3e52",
            admin,
            Header::new(node, admin, 10, "").unwrap(),
            Message::ShellExit { ok: 1 },
        ),
        (
            "49414d41444d494e584461316232633364346535000d0000000000000000000000670c6b2495aeb44e286bd0333c60cd938b6b2c8989780d636f3660b584f63b84a436df9da37b0cba7115169369fc0c36556f935b7081f552596f74a4a678d035656c4c41f306c1e92ee0269e33dc73720af452afee7cd89f9dc4fd1061b729bfa1186ba75d4d28c1",
            node,
            Header::new(admin, node, 13, "").unwrap(),
            Message::SSHReq {
                method: 0,
                addr: ssh_addr.into(),
                username: "root".into(),
                password: "toor".into(),
                certificate: Vec::new(),
            },
        ),
        (
            "6131623263336434653549414d41444d494e5844000e0000000000000000000000371e3be7409e388eb2633e74a0eb671e69043914d3d84343d80cf3dd96842e765e64b86c1ca5cf4efa3085ce4298211e12b48807af0bc4a0",
            admin,
            Header::new(node, admin, 14, "").unwrap(),
            Message::SSHRes { ok: 1 },
        ),
        (
            "49414d41444d494e584461316232633364346535000f000000000000000000000040dae26c9fc2b711fe55ae0a6ab399cbff40b3537a5e88c9a6086462ca07a8e9fd7623bd81de47ef20d4efdb53fb9dd4aafc46c7dbb737a7000de86375be4b0f70",
            node,
            Header::new(admin, node, 15, "").unwrap(),
            Message::SSHCommand { command: b"id\n".to_vec() },
        ),
        (
            "6131623263336434653549414d41444d494e58440010000000000000000000000049268b4fec3039ef6501b301bba3d313eb06598f3385371a39ef3f14d116c7a5e9ab85c946fb53f4fa49737842713a6db0bf677c6a6a1be25ebd8ca028e7169152854cc566a364e74287",
            admin,
            Header::new(node, admin, 16, "").unwrap(),
            Message::SSHResult { result: b"uid=0(root)\n".to_vec() },
        ),
        (
            "6131623263336434653549414d41444d494e58440011000000000000000000000037b6d24e72c3292069f120f23512d9e1bbee4354cde38774f0f5d1c68ce07f4ee2c1fd2ea9c044b79ec6760980ad2f5c305063d867edda77",
            admin,
            Header::new(node, admin, 17, "").unwrap(),
            Message::SSHExit { ok: 1 },
        ),
    ];

    for (hex_wire, local_id, expected_hdr, expected_msg) in cases {
        let raw = hex::decode(hex_wire).unwrap();
        match decode_frame_bytes(&raw, local_id, Some(&key)).unwrap() {
            InboundFrame::Local { header, message } => {
                assert_eq!(&header, expected_hdr);
                assert_eq!(&message, expected_msg);
            }
            InboundFrame::Forward { .. } => {
                panic!("expected local decode for {}", expected_hdr.message_type)
            }
        }
        let rust_wire =
            encode_message_frame(expected_hdr.clone(), expected_msg, Some(&key)).unwrap();
        match decode_frame_bytes(&rust_wire, local_id, Some(&key)).unwrap() {
            InboundFrame::Local { header, message } => {
                assert_eq!(&header, expected_hdr);
                assert_eq!(&message, expected_msg);
            }
            InboundFrame::Forward { .. } => panic!("frame did not decode locally"),
        }
    }
}

#[test]
fn unknown_variants_preserve_bytes_losslessly() {
    let key = pad_key(b"shared-key").unwrap();
    for mt in [54u16, 99, 999, u16::MAX] {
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
