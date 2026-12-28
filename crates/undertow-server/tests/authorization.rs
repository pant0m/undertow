mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use undertow_core::StreamMux;
use undertow_node::NodeSandboxPolicy;
use undertow_protocol::Message;
use undertow_transport::endpoint::WireMode;

async fn wait_for_node_e2e_ready(
    ctrl: &undertow_server::Controller,
    node: &undertow_node::NodeRuntimeHandle,
    uuid: &str,
) {
    timeout(Duration::from_secs(10), async {
        loop {
            if node.context().upstream().is_some() && ctrl.has_e2e_session(uuid) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("node upstream and E2E session must become ready");
}

async fn start_hit_counter_listener() -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_t = hits.clone();
    let handle = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            hits_t.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    (addr, hits, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rogue_node_backward_start_cannot_ssrf_or_override_authorized_target() {
    let secret = "rogue-backward-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let n0 = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let node_uuid = ctrl.root_uuid().unwrap();
    wait_for_node_e2e_ready(&ctrl, &n0, &node_uuid).await;

    // Two local services on the controller's machine:
    // - `trap` represents a sensitive internal service an attacker wants the server to connect to.
    // - `legit` represents the operator-approved local target for a backward mapping.
    let (trap_addr, trap_hits, _h1) = start_hit_counter_listener().await;
    let (legit_addr, legit_hits, _h2) = start_hit_counter_listener().await;

    // 1. Unregistered rport -> server must NOT connect anywhere on behalf of client.
    let forged1 = Message::BackwardStart {
        uuid: node_uuid.clone(),
        lport: trap_addr.to_string(),
        rport: free_port().to_string(),
    };
    n0.context()
        .send_to_controller(&forged1)
        .await
        .expect("send forged BackwardStart #1");
    sleep(Duration::from_millis(400)).await;
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "unregistered BackwardStart caused server local TCP connection (SSRF)"
    );
    assert_eq!(legit_hits.load(Ordering::SeqCst), 0);

    // 2. Register a legitimate operator mapping lport=legit_addr on rport.
    let rport = backward_free_port_bounded(&ctrl, &node_uuid, &legit_addr.to_string())
        .await
        .expect("operator backward_start succeeds");
    sleep(Duration::from_millis(200)).await;
    legit_hits.store(0, Ordering::SeqCst);
    trap_hits.store(0, Ordering::SeqCst);

    // Compromised node now sends forged BackwardStart with rport of registered mapping, but
    // attacker-chosen lport (trap_addr) and spoofed msg uuid!
    let forged2 = Message::BackwardStart {
        uuid: "deadbeef00".to_string(),
        lport: trap_addr.to_string(),
        rport: rport.to_string(),
    };
    n0.context()
        .send_to_controller(&forged2)
        .await
        .expect("send forged BackwardStart #2");

    timeout(Duration::from_secs(8), async {
        while legit_hits.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("server connected to its authorized local lport for legitimate mapping");

    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "client-supplied lport overrode server-authorized lport (SSRF bypass!)"
    );

    let _ = ctrl.backward_stop(&node_uuid, 0, None).await;
    ctrl.shutdown();
    n0.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rogue_node_cannot_kick_sibling_or_overwrite_sibling_metadata_or_claim_parent() {
    let secret = "rogue-topology-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;
    let na = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    let nb = spawn_active_node(
        ctrl.local_addr().unwrap(),
        secret,
        WireMode::Raw,
        WireMode::Raw,
        false,
        1,
    )
    .await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| {
        t.len() == 2 && t.iter_nodes().all(|n| !n.current_hostname.is_empty())
    })
    .await
    .unwrap();

    let uuid_a = wait_assigned_uuid(&na).await;
    let uuid_b = wait_assigned_uuid(&nb).await;
    wait_for_node_e2e_ready(&ctrl, &na, &uuid_a).await;
    wait_for_node_e2e_ready(&ctrl, &nb, &uuid_b).await;
    assert_ne!(uuid_a, uuid_b);

    let hostname_b_before = ctrl
        .topology_snapshot()
        .node_by_uuid(&uuid_b)
        .unwrap()
        .current_hostname
        .clone();

    // Node A attempts to evict sibling Node B by sending NodeOffline { uuid: uuid_b }.
    na.context()
        .send_to_controller(&Message::NodeOffline {
            uuid: uuid_b.clone(),
        })
        .await
        .unwrap();

    // Node A attempts to overwrite Node B's metadata via forged MyInfo.
    na.context()
        .send_to_controller(&Message::MyInfo {
            uuid: uuid_b.clone(),
            username: "spoofed".into(),
            hostname: "spoofed-host".into(),
            memo: "spoofed-memo".into(),
            os: String::new(),
            arch: String::new(),
            lan_ips: Vec::new(),
        })
        .await
        .unwrap();

    // Node A attempts to claim child registration under Node B's parent_uuid.
    na.context()
        .send_to_controller(&Message::ChildUuidReq {
            parent_uuid: uuid_b.clone(),
            ip: "127.0.0.1:40000".into(),
        })
        .await
        .unwrap();

    sleep(Duration::from_millis(500)).await;
    let topo = ctrl.topology_snapshot();
    assert_eq!(
        topo.len(),
        2,
        "sibling node was evicted or spoofed child added"
    );
    assert!(
        topo.node_by_uuid(&uuid_b).is_some(),
        "node B must remain online"
    );
    let nb_info = topo.node_by_uuid(&uuid_b).unwrap();
    assert_eq!(
        nb_info.current_hostname, hostname_b_before,
        "node A overwrote node B's hostname"
    );
    assert_ne!(nb_info.memo, "spoofed-memo");

    ctrl.shutdown();
    na.shutdown();
    nb.shutdown();
}

#[test]
fn stream_mux_enforces_seq_ownership_for_delivery_and_removal() {
    let mux = StreamMux::new();
    let _rx = mux.register_stream(4242, "node-a-uuid", 16);
    assert!(mux.is_owned_by(4242, "node-a-uuid"));

    assert!(
        !mux.try_deliver_from(4242, "rogue-node", Bytes::from_static(b"evil")),
        "non-owner must not deliver bytes into another node's stream"
    );
    assert!(
        !mux.remove_if_owned_by(4242, "rogue-node"),
        "non-owner must not close another node's stream"
    );
    assert!(
        mux.is_owned_by(4242, "node-a-uuid"),
        "stream survived rogue close"
    );

    assert!(mux.try_deliver_from(4242, "node-a-uuid", Bytes::from_static(b"ok")));
    assert!(mux.remove_if_owned_by(4242, "node-a-uuid"));
    assert!(!mux.is_owned_by(4242, "node-a-uuid"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sandbox_disable_shell_and_file_reject_without_side_effects() {
    let secret = "sandbox-disable-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;

    let dir = TestDir::new("sbdisable");
    let outside_target_on_node = dir.join("should_never_be_created.bin");
    let local_src = dir.join("local_src.bin");
    std::fs::write(&local_src, b"upload-payload").unwrap();
    let local_dl_dest = dir.join("should_not_download.bin");
    std::fs::write(dir.join("remote_existing.bin"), b"remote-content").unwrap();

    let mut cfg = make_node_config(
        undertow_node::NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 1,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret,
    );
    cfg.sandbox = NodeSandboxPolicy {
        disable_shell: true,
        disable_ssh: true,
        disable_file: true,
        ..Default::default()
    };
    let node = undertow_node::spawn_node(cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let uuid = ctrl.root_uuid().unwrap();

    // Shell disabled -> node replies ShellRes{ok:0} immediately (not a 30s timeout) and spawns nothing.
    let sh_res = timeout(Duration::from_secs(3), ctrl.shell_start(&uuid))
        .await
        .expect("shell_start must fail fast via policy ack");
    assert!(sh_res.is_err(), "disabled shell must not start a session");

    // File disabled -> upload and download rejected and target files never touched.
    let up = ctrl
        .upload(
            &uuid,
            local_src.to_str().unwrap(),
            outside_target_on_node.to_str().unwrap(),
        )
        .await;
    assert!(up.is_err(), "upload must fail when --disable-file is set");

    let dl = ctrl
        .download(
            &uuid,
            dir.join("remote_existing.bin").to_str().unwrap(),
            local_dl_dest.to_str().unwrap(),
        )
        .await;
    assert!(dl.is_err(), "download must fail when --disable-file is set");

    assert!(
        !outside_target_on_node.exists(),
        "disabled upload must not create remote file"
    );
    assert!(
        !local_dl_dest.exists(),
        "disabled download must not write local file"
    );

    ctrl.shutdown();
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sandbox_file_root_allows_inside_and_blocks_escape_without_side_effects() {
    let secret = "sandbox-root-secret";
    let ctrl = start_controller_passive(secret, WireMode::Raw, false).await;

    let dir = TestDir::new("sbroot");
    let root = dir.join("jail_root");
    std::fs::create_dir_all(&root).unwrap();
    let inside_file = root.join("allowed.txt");
    std::fs::write(&inside_file, b"allowed-inside-jail").unwrap();
    let outside_file = dir.join("outside_secret.txt");
    std::fs::write(&outside_file, b"outside-secret-data").unwrap();

    let mut cfg = make_node_config(
        undertow_node::NodeMode::Active {
            connect_addr: ctrl.local_addr().unwrap().to_string(),
            reconnect_secs: 1,
        },
        WireMode::Raw,
        WireMode::Raw,
        false,
        secret,
    );
    cfg.sandbox = NodeSandboxPolicy {
        file_root: Some(root.clone()),
        disable_shell: true,
        ..Default::default()
    };
    let node = undertow_node::spawn_node(cfg).await.unwrap();
    ctrl.wait_until_ready(Duration::from_secs(10))
        .await
        .unwrap();
    let uuid = ctrl.root_uuid().unwrap();

    // 1. Legitimate file inside jail downloads and uploads cleanly (zero false positives).
    let dl_ok_local = dir.join("downloaded_ok.txt");
    let got = ctrl
        .download(
            &uuid,
            inside_file.to_str().unwrap(),
            dl_ok_local.to_str().unwrap(),
        )
        .await
        .expect("legitimate download inside file_root must succeed");
    assert_eq!(got, b"allowed-inside-jail".len() as u64);

    // 2. Traversal outside jail via `../` is rejected and no local destination written.
    let escape_remote = format!("{}/../outside_secret.txt", root.display());
    let blocked_local = dir.join("must_not_exist.txt");
    let r = ctrl
        .download(&uuid, &escape_remote, blocked_local.to_str().unwrap())
        .await;
    assert!(r.is_err(), "escape via .. must be blocked");
    assert!(
        !blocked_local.exists(),
        "blocked download must not create local file"
    );

    // 3. Upload path escaping jail via ../ must not write outside jail_root.
    let src_local = dir.join("up.bin");
    std::fs::write(&src_local, b"should-stay-out-of-escape").unwrap();
    let escape_dest = format!("{}/../pwned.bin", root.display());
    let up = ctrl
        .upload(&uuid, src_local.to_str().unwrap(), &escape_dest)
        .await;
    assert!(up.is_err(), "upload outside file_root must be blocked");
    assert!(
        !dir.join("pwned.bin").exists(),
        "blocked upload must not write outside jail_root"
    );
    // Note `pwned.bin` path relative to node process cwd vs root parent:
    assert!(!root.parent().unwrap().join("pwned.bin").exists());

    ctrl.shutdown();
    node.shutdown();
}
