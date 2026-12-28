#![cfg(feature = "tun")]

mod common;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant as StdInstant};

use common::*;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, UdpPacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use undertow_node::{spawn_node, NodeConfig, NodeMode};
use undertow_server::config::{ControllerConfig, ControllerMode};
use undertow_server::operators::{OperatorRegistry, OperatorRole};
use undertow_server::web_console::{spawn_web_console_v4, WebConsoleMode, WebConsoleOptions};
use undertow_server::{
    build_ipv4_udp_packet, Controller, PacketBridge, PoolStrategy, ProxyAclPolicy, ProxyPoolSpec,
    TunInterfaceSpec, TunRouteSpec, TunRouteTarget,
};
use undertow_transport::endpoint::WireMode;

struct ClientPhy {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct CliRx(Vec<u8>);
impl RxToken for CliRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct CliTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for CliTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for ClientPhy {
    type RxToken<'a>
        = CliRx
    where
        Self: 'a;
    type TxToken<'a>
        = CliTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((CliRx(p), CliTx(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(CliTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

async fn http_req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(head.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let txt = String::from_utf8_lossy(&raw).into_owned();
    let (h, b) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let st = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (st, b.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_l3_transparent_tcp_udp_pool_routing_acl_and_rbac_rootless() {
    init_test_tracing();
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let cfg = ControllerConfig::new(
        ControllerMode::Passive {
            listen: "127.0.0.1:0".to_string(),
        },
        "tun-secret",
    );
    let ctrl = Controller::start(cfg).await.unwrap();
    let srv_addr = ctrl.local_addr().unwrap();

    // Unprivileged Undertow node connects to controller.
    let ncfg = NodeConfig::basic(
        NodeMode::Active {
            connect_addr: srv_addr.to_string(),
            reconnect_secs: 0,
        },
        make_endpoint(WireMode::Raw, false, "tun-secret"),
        make_endpoint(WireMode::Raw, false, "tun-secret"),
    );
    let node = spawn_node(ncfg).await.unwrap();
    let node_uuid = wait_assigned_uuid(&node).await;
    ctrl.wait_for_topology(Duration::from_secs(10), |t| t.iter_nodes().count() == 1)
        .await
        .unwrap();

    // Also create a proxy pool backed by `node_uuid` so we prove TUN routes can target a Pool!
    let pool = ctrl
        .create_proxy_pool(ProxyPoolSpec {
            name: "tun-egress-pool".into(),
            listen_addr: "127.0.0.1:0".into(),
            members: vec![node_uuid.clone()],
            strategy: PoolStrategy::LowestRtt,
            rules: vec![],
            username: String::new(),
            password: String::new(),
            max_conns: 16,
            bandwidth_limit_bps: 0,
            auto_restore: false,
        })
        .await
        .unwrap();

    // Create a rootless virtual TUN device with longest-prefix CIDR route to `127.0.0.1/32` via pool!
    let (to_tun_tx, to_tun_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_tun_tx, mut from_tun_rx) = mpsc::channel::<Vec<u8>>(256);
    let view = ctrl
        .create_virtual_tun(
            TunInterfaceSpec {
                name: "vtun0".into(),
                cidr: "10.254.0.1/24".into(),
                mtu: 1500,
                routes: vec![TunRouteSpec {
                    cidr: "127.0.0.1/32".into(),
                    target: TunRouteTarget::Pool {
                        pool_id: pool.id.clone(),
                    },
                }],
            },
            PacketBridge {
                in_rx: to_tun_rx,
                out_tx: from_tun_tx,
            },
        )
        .await
        .unwrap();
    assert_eq!(view.name, "vtun0");
    assert_eq!(view.routes.len(), 1);

    // 1. Real client-side smoltcp L3 TCP stack (`10.254.0.2`) opens transparent TCP to `127.0.0.1:tcp_echo.port()`!
    let start = StdInstant::now();
    let now = |s: StdInstant| SmolInstant::from_micros(s.elapsed().as_micros() as i64);
    let mut cli_phy = ClientPhy {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
    icfg.random_seed = 0x1122_3344_5566_7788;
    let mut cli_iface = Interface::new(icfg, &mut cli_phy, now(start));
    cli_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(10, 254, 0, 2), 24));
    });
    let _ = cli_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 254, 0, 1));

    let mut cli_sockets = SocketSet::new(vec![]);
    let tcp_sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 32 * 1024]),
        TcpSocketBuffer::new(vec![0u8; 32 * 1024]),
    );
    let h = cli_sockets.add(tcp_sock);
    cli_sockets
        .get_mut::<TcpSocket>(h)
        .connect(
            cli_iface.context(),
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), tcp_echo.port()),
            45_001,
        )
        .unwrap();

    let payload: Vec<u8> = (0..8192).map(|i| ((i * 31) % 256) as u8).collect();
    let mut sent = 0usize;
    let mut received = Vec::with_capacity(payload.len());
    let deadline = StdInstant::now() + Duration::from_secs(10);

    while received.len() < payload.len() {
        assert!(
            StdInstant::now() < deadline,
            "L3 transparent TCP timed out (sent={sent}, recv={})",
            received.len()
        );
        while let Ok(pkt) = from_tun_rx.try_recv() {
            cli_phy.rx.push_back(pkt);
        }
        cli_iface.poll(now(start), &mut cli_phy, &mut cli_sockets);
        {
            let sock = cli_sockets.get_mut::<TcpSocket>(h);
            if sent < payload.len() && sock.can_send() {
                if let Ok(n) = sock.send_slice(&payload[sent..]) {
                    sent += n;
                }
            }
            if sock.can_recv() {
                let _ = sock.recv(|data| {
                    received.extend_from_slice(data);
                    (data.len(), ())
                });
            }
        }
        cli_iface.poll(now(start), &mut cli_phy, &mut cli_sockets);
        while let Some(pkt) = cli_phy.tx.pop_front() {
            to_tun_tx.send(pkt).await.unwrap();
        }
        if received.len() < payload.len() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert_eq!(received, payload, "L3 TUN TCP payload mismatch");

    // 2. Real raw IPv4 + UDP datagram (`10.254.0.2:41234 -> 127.0.0.1:udp_echo.port()`) through TUN -> Node!
    let udp_msg = b"undertow-l3-tun-udp-works!";
    let raw_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 254, 0, 2),
        41_234,
        Ipv4Addr::LOCALHOST,
        udp_echo.port(),
        udp_msg,
    )
    .unwrap();
    to_tun_tx.send(raw_udp).await.unwrap();

    let udp_reply_payload = timeout(Duration::from_secs(5), async {
        loop {
            let pkt = from_tun_rx.recv().await.unwrap();
            if let Ok(ip4) = Ipv4Packet::new_checked(&pkt) {
                if ip4.next_header() == IpProtocol::Udp {
                    if let Ok(u) = UdpPacket::new_checked(ip4.payload()) {
                        if u.dst_port() == 41_234 && u.src_port() == udp_echo.port() {
                            return u.payload().to_vec();
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("timed out waiting for L3 TUN UDP echo reply");
    assert_eq!(udp_reply_payload, udp_msg);

    // 3. SSRF ACL enforcement on L3 TUN packets!
    ctrl.update_proxy_acl(
        ProxyAclPolicy {
            enabled: true,
            block_cloud_metadata: true,
            block_loopback: true,
            block_private_lan: false,
            allow_rules: vec![],
            deny_rules: vec![],
        },
        None,
    )
    .unwrap();
    let blocked_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 254, 0, 2),
        41_999,
        Ipv4Addr::LOCALHOST,
        udp_echo.port(),
        b"blocked-by-acl",
    )
    .unwrap();
    to_tun_tx.send(blocked_udp).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let tun_snap = ctrl
        .list_tun_interfaces()
        .into_iter()
        .find(|t| t.name == "vtun0")
        .unwrap();
    assert!(
        tun_snap.acl_denied >= 1,
        "expected L3 TUN ACL to block loopback UDP packet"
    );
    assert!(tun_snap.total_tcp >= 1);

    // 4. Web V4 `/api/v1/tun` RBAC (Operator -> 403, Admin -> 400 on /0 default route, 201 on valid CIDR).
    let op_tok = "tun_op_token_1234567890abcdef";
    let adm_tok = "tun_adm_token_1234567890abcdef";
    let operators = OperatorRegistry::from_entries(&[
        ("op1".into(), OperatorRole::Operator, op_tok.into()),
        ("adm1".into(), OperatorRole::Admin, adm_tok.into()),
    ])
    .unwrap();
    let web = spawn_web_console_v4(
        ctrl.clone(),
        WebConsoleOptions {
            bind: "127.0.0.1:0".parse().unwrap(),
            mode: WebConsoleMode::Manage,
            token_file: None,
            operators: Some(operators),
            tls_cert: None,
            tls_key: None,
            trusted_proxy: false,
            public_origin: None,
            file_root: None,
            staging_dir: None,
            staging_max_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let wport = web.local_addr.port();

    let route_body = serde_json::json!({
        "cidr": "10.88.0.0/16",
        "kind": "node",
        "node_uuid": node_uuid,
    })
    .to_string();
    let (st_op, _) = http_req(
        wport,
        "POST",
        "/api/v1/tun/vtun0/routes",
        &[
            ("Authorization", &format!("Bearer {op_tok}")),
            ("Content-Type", "application/json"),
        ],
        route_body.as_bytes(),
    )
    .await;
    assert_eq!(st_op, 403, "operator must not mutate TUN routes");

    let bad_zero = serde_json::json!({
        "cidr": "0.0.0.0/0",
        "kind": "node",
        "node_uuid": node_uuid,
    })
    .to_string();
    let (st_zero, _) = http_req(
        wport,
        "POST",
        "/api/v1/tun/vtun0/routes",
        &[
            ("Authorization", &format!("Bearer {adm_tok}")),
            ("Content-Type", "application/json"),
        ],
        bad_zero.as_bytes(),
    )
    .await;
    assert_eq!(st_zero, 400, "/0 default route takeover must be rejected");

    let (st_ok, _) = http_req(
        wport,
        "POST",
        "/api/v1/tun/vtun0/routes",
        &[
            ("Authorization", &format!("Bearer {adm_tok}")),
            ("Content-Type", "application/json"),
        ],
        route_body.as_bytes(),
    )
    .await;
    assert_eq!(st_ok, 201);

    let (st_del, _) = http_req(
        wport,
        "DELETE",
        "/api/v1/tun/vtun0",
        &[("Authorization", &format!("Bearer {adm_tok}"))],
        &[],
    )
    .await;
    assert_eq!(st_del, 200);
    assert!(ctrl.list_tun_interfaces().is_empty());

    drop(web);
    ctrl.shutdown();
    assert!(ctrl.wait_stopped(Duration::from_secs(5)).await);
    node.shutdown();
}
