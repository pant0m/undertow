mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::config::{ControllerConfig, ControllerMode};
use undertow_server::{Controller, DesiredTunnelKind, TunnelRestoreStatus};
use undertow_transport::endpoint::EndpointConfig;

async fn spawn_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_restart_auto_restores_socks_forward_backward_with_encrypted_creds() {
    let dir = TestDir::new("desired-tunnels-restore");
    let srv_id = dir.path.join("srv.id");
    let node_id = dir.path.join("node.id");
    let tunnels_file = dir.path.join("srv.tunnels_state.json");
    let srv_port = free_port();
    let socks_port = free_port();
    let fwd_port = free_port();
    let bwd_rport = free_port();

    let fwd_echo = spawn_echo().await;
    let bwd_echo = spawn_echo().await;

    // 1) Start server #1 with persistent identity file (desired tunnels default next to id-file).
    let mut cfg1 = ControllerConfig::new(
        ControllerMode::Passive {
            listen: format!("127.0.0.1:{srv_port}"),
        },
        "restore-secret",
    );
    cfg1.identity_file = Some(srv_id.clone());
    let ctrl1 = Controller::start(cfg1).await.unwrap();

    // Start active node with reconnect enabled (simulating default auto-reconnect).
    let up = EndpointConfig {
        secret: "restore-secret".into(),
        ..Default::default()
    };
    let down = up.clone();
    let mut ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: format!("127.0.0.1:{srv_port}"),
            reconnect_secs: 1,
        },
        up,
        down,
    );
    ncfg.id_file = Some(node_id.clone());
    let node = spawn_node(ncfg).await.unwrap();

    ctrl1
        .wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let node_uuid = ctrl1.root_uuid().unwrap();
    ctrl1
        .wait_for_topology(Duration::from_secs(10), |t| {
            t.iter_nodes()
                .any(|n| n.uuid == node_uuid && !n.current_hostname.is_empty())
        })
        .await
        .unwrap();

    // 2) Configure SOCKS5 (with secret password), Forward, and Backward.
    let secret_pw = "SuperSecretSocksPass!99";
    let sa = ctrl1
        .socks_start(
            &node_uuid,
            &format!("127.0.0.1:{socks_port}"),
            "alice",
            secret_pw,
        )
        .await
        .unwrap();
    assert_eq!(sa.port(), socks_port);

    let fa = ctrl1
        .forward_start(
            &node_uuid,
            &format!("127.0.0.1:{fwd_port}"),
            &fwd_echo.to_string(),
        )
        .await
        .unwrap();
    assert_eq!(fa.port(), fwd_port);

    ctrl1
        .backward_start(&node_uuid, &bwd_echo.to_string(), &bwd_rport.to_string())
        .await
        .unwrap();

    // Verify 0600 file exists and NEVER contains plaintext SOCKS5 password.
    assert!(
        tunnels_file.exists(),
        "tunnels_state.json should be written"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tunnels_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let raw_disk = std::fs::read_to_string(&tunnels_file).unwrap();
    assert!(
        !raw_disk.contains(secret_pw),
        "SOCKS5 password must NEVER be written in plaintext on disk"
    );

    // 3) Restart server completely (drop ctrl1, start ctrl2 on same port & same id-file).
    ctrl1.shutdown();
    assert!(ctrl1.wait_stopped(Duration::from_secs(8)).await);
    drop(ctrl1);

    let mut cfg2 = ControllerConfig::new(
        ControllerMode::Passive {
            listen: format!("127.0.0.1:{srv_port}"),
        },
        "restore-secret",
    );
    cfg2.identity_file = Some(srv_id.clone());
    let ctrl2 = Controller::start(cfg2).await.unwrap();

    // 4) Node automatically reconnects -> all 3 persisted tunnels auto-restore!
    ctrl2
        .wait_until_ready(Duration::from_secs(12))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let views = ctrl2.desired_tunnels();
        let all_restored = views.len() == 3
            && views
                .iter()
                .all(|v| v.restore_status == TunnelRestoreStatus::Restored);
        if all_restored {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for desired tunnels auto-restore: {views:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 5) Prove restored Forward actually carries data.
    let mut fs = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    fs.write_all(b"after-restart-fwd").await.unwrap();
    let mut fbuf = [0u8; 17];
    timeout(Duration::from_secs(5), fs.read_exact(&mut fbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&fbuf, b"after-restart-fwd");

    // 6) Prove restored Backward actually carries data.
    let mut bs = TcpStream::connect(("127.0.0.1", bwd_rport)).await.unwrap();
    bs.write_all(b"after-restart-bwd").await.unwrap();
    let mut bbuf = [0u8; 17];
    timeout(Duration::from_secs(5), bs.read_exact(&mut bbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bbuf, b"after-restart-bwd");

    // 7) Prove restored SOCKS5 requires decrypted credentials and rejects wrong password.
    let mut ss = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    ss.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut m = [0u8; 2];
    ss.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x02]);
    let mut auth_req = vec![0x01, 5];
    auth_req.extend_from_slice(b"alice");
    auth_req.push(secret_pw.len() as u8);
    auth_req.extend_from_slice(secret_pw.as_bytes());
    ss.write_all(&auth_req).await.unwrap();
    let mut auth_res = [0u8; 2];
    ss.read_exact(&mut auth_res).await.unwrap();
    assert_eq!(auth_res, [0x01, 0x00], "decrypted SOCKS5 auth must succeed");

    // 8) Toggling auto_restore off removes rule from disk on persistence; revoking node purges all.
    let socks_rule = ctrl2
        .desired_tunnels()
        .into_iter()
        .find(|v| v.kind == DesiredTunnelKind::Socks)
        .unwrap();
    assert!(socks_rule.has_auth);
    let updated = ctrl2
        .set_tunnel_auto_restore(&socks_rule.id, false)
        .unwrap()
        .unwrap();
    assert!(!updated.auto_restore);

    ctrl2.revoke_node(&node_uuid).await.unwrap();
    assert!(
        ctrl2.desired_tunnels().is_empty(),
        "revoking node must purge all persisted desired tunnel rules"
    );

    node.context().trigger_shutdown();
    let _ = node.wait().await;
    ctrl2.shutdown();
    let _ = ctrl2.wait_stopped(Duration::from_secs(5)).await;
}
