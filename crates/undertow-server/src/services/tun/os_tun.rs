//! Cross-platform OS TUN adapter backed by `tun-rs` (Linux `/dev/net/tun`, macOS `utun`, Windows `wintun`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`): delegates platform ioctl/netlink/wintun calls to `tun-rs`.

use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::sync::{mpsc, watch};

use super::stack::PacketBridge;

pub(super) struct OsTunHandle {
    pub actual_name: String,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for OsTunHandle {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

pub fn validate_iface_name(raw: &str) -> Result<Option<String>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 15 {
        bail!("TUN interface name {s:?} exceeds 15 characters (IFNAMSIZ limit)");
    }
    if s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!(
            "TUN interface name {s:?} must start with an alphanumeric/'_' and contain only A-Z, a-z, 0-9, _, -"
        );
    }
    Ok(Some(s.to_string()))
}

pub(super) fn open_os_tun(
    requested_name: Option<&str>,
    local_ip: Ipv4Addr,
    prefix: u8,
    mtu: u16,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(OsTunHandle, PacketBridge)> {
    let mut builder = tun_rs::DeviceBuilder::new()
        .ipv4(local_ip, prefix, None)
        .mtu(mtu);
    if let Some(name) = requested_name {
        builder = builder.name(name);
    }
    let dev = builder.build_async().with_context(|| {
        "failed to create OS TUN interface (requires root / CAP_NET_ADMIN on Linux, root on macOS, or Administrator + wintun.dll on Windows)"
    })?;
    let actual_name = dev
        .name()
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| requested_name.map(str::to_string))
        .unwrap_or_else(|| "undertow-tun".to_string());

    let dev = Arc::new(dev);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);

    let dev_r = dev.clone();
    let mut stop_r = stop_rx.clone();
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; (mtu as usize).max(1500) + 128];
        loop {
            tokio::select! {
                biased;
                res = stop_r.changed() => {
                    if res.is_err() || *stop_r.borrow() {
                        break;
                    }
                }
                res = dev_r.recv(&mut buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    });

    let dev_w = dev;
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                maybe = out_rx.recv() => {
                    match maybe {
                        Some(pkt) => {
                            let _ = dev_w.send(&pkt).await;
                        }
                        None => break,
                    }
                }
            }
        }
    });

    Ok((
        OsTunHandle {
            actual_name,
            reader_task,
            writer_task,
        },
        PacketBridge { in_rx, out_tx },
    ))
}
