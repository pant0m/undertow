use std::sync::Arc;
use std::time::Duration;

use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tokio::time::timeout;
use undertow_protocol::{Message, CONTROLLER_UUID};
use undertow_transport::{active_handshake_auto, BoxStream};

use crate::context::NodeContext;
use crate::handshake::handle_dialed_child_stream;

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct SshClientHandler;

impl russh::client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

pub fn handle_ssh_tunnel_req(
    ctx: Arc<NodeContext>,
    method: u16,
    addr: String,
    port: String,
    username: String,
    password: String,
    certificate: Vec<u8>,
) {
    if ctx.config.sandbox.disable_ssh {
        tokio::spawn(async move {
            let _ = ctx
                .send_to_controller(&Message::SSHTunnelRes { ok: 0 })
                .await;
        });
        return;
    }
    tokio::spawn(async move {
        tracing::debug!(method, %addr, %port, %username, "sshtunnel request received");
        let res = start_ssh_tunnel(
            &ctx,
            method,
            &addr,
            &port,
            &username,
            &password,
            &certificate,
        )
        .await;
        match res {
            Ok(child_uuid) => {
                tracing::info!(child_uuid = %child_uuid, %addr, "sshtunnel child attached");
                let _ = ctx
                    .send_to_controller(&Message::SSHTunnelRes { ok: 1 })
                    .await;
            }
            Err(e) => {
                tracing::warn!(%addr, error = %e, "sshtunnel failed");
                let _ = ctx
                    .send_to_controller(&Message::SSHTunnelRes { ok: 0 })
                    .await;
            }
        }
    });
}

async fn start_ssh_tunnel(
    ctx: &Arc<NodeContext>,
    method: u16,
    addr: &str,
    port: &str,
    username: &str,
    password: &str,
    certificate: &[u8],
) -> Result<String, String> {
    let target_port: u16 = port
        .parse()
        .map_err(|_| format!("invalid target port {port}"))?;
    if target_port == 0 {
        return Err("target port must be non-zero".into());
    }
    let addrs = ctx
        .config
        .sandbox
        .resolve_permitted_target(addr)
        .await
        .map_err(|_| "target prohibited by node sandbox policy".to_string())?;

    let handle = connect_ssh_client(&addrs, method, username, password, certificate).await?;
    let handle = Arc::new(tokio::sync::Mutex::new(handle));

    let channel = timeout(
        SSH_CONNECT_TIMEOUT,
        handle.lock().await.channel_open_direct_tcpip(
            "127.0.0.1",
            target_port as u32,
            "127.0.0.1",
            0,
        ),
    )
    .await
    .map_err(|_| "direct-tcpip channel open timed out".to_string())?
    .map_err(|e| format!("direct-tcpip channel failed: {e}"))?;

    let mut stream: BoxStream = Box::new(channel.into_stream());
    let outcome = active_handshake_auto(
        &mut stream,
        &ctx.config.downstream.secret,
        &ctx.config.downstream.handshake_auth,
    )
    .await
    .map_err(|e| format!("sshtunnel handshake to target failed: {e}"))?;

    let (reader, tx, writer_task) =
        ctx.config
            .downstream
            .spawn_channel_with_outcome(stream, CONTROLLER_UUID, outcome);
    let peer_label = format!("127.0.0.1:{target_port}");
    let child_uuid = handle_dialed_child_stream(
        ctx.clone(),
        reader,
        tx,
        writer_task,
        peer_label,
        Some(handle),
    )
    .await
    .map_err(|e| format!("target node handshake over sshtunnel failed: {e}"))?;

    Ok(child_uuid)
}

pub async fn connect_ssh_client(
    addrs: &[std::net::SocketAddr],
    method: u16,
    username: &str,
    password: &str,
    certificate: &[u8],
) -> Result<russh::client::Handle<SshClientHandler>, String> {
    let key = match method {
        0 => None,
        1 => {
            let text = std::str::from_utf8(certificate)
                .map_err(|_| "private key is not valid UTF-8 PEM".to_string())?;
            Some(
                decode_secret_key(text, None)
                    .map_err(|e| format!("failed to decode private key: {e}"))?,
            )
        }
        _ => return Err(format!("unsupported ssh auth method {method}")),
    };

    let mut cfg = russh::client::Config::default();
    cfg.nodelay = true;
    cfg.inactivity_timeout = None;
    cfg.keepalive_interval = Some(Duration::from_secs(15));
    let cfg = Arc::new(cfg);

    let mut handle = timeout(
        SSH_CONNECT_TIMEOUT,
        russh::client::connect(cfg, addrs, SshClientHandler),
    )
    .await
    .map_err(|_| "SSH connect timed out".to_string())?
    .map_err(|e| format!("SSH connect failed: {e}"))?;

    let auth_ok = match key {
        None => handle
            .authenticate_password(username.to_string(), password.to_string())
            .await
            .map_err(|e| format!("password auth error: {e}"))?
            .success(),
        Some(k) => {
            let hash: Option<HashAlg> = if k.algorithm().is_rsa() {
                Some(HashAlg::Sha256)
            } else {
                None
            };
            let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(k), hash);
            handle
                .authenticate_publickey(username.to_string(), key_with_hash)
                .await
                .map_err(|e| format!("publickey auth error: {e}"))?
                .success()
        }
    };
    if !auth_ok {
        return Err("SSH authentication rejected".into());
    }
    Ok(handle)
}
