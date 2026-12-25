use std::sync::Arc;
use std::time::Duration;

use tokio::time::sleep;
use tracing::warn;
use undertow_protocol::Message;

use crate::app::ControllerInner;

pub(crate) fn spawn_heartbeat_if_enabled(inner: Arc<ControllerInner>) {
    if !inner.config.heartbeat && inner.config.heartbeat_timeout_secs == 0 {
        return;
    }

    let interval_secs = inner.config.heartbeat_interval_secs.max(1);
    let timeout_secs = if inner.config.heartbeat_timeout_secs > 0 {
        inner.config.heartbeat_timeout_secs
    } else if inner.config.heartbeat {
        interval_secs.saturating_mul(3).saturating_add(5)
    } else {
        0
    };

    tokio::spawn(async move {
        let mut shutdown_rx = inner.subscribe_shutdown();
        let mut ping_seq: u16 = 1;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = sleep(Duration::from_secs(interval_secs)) => {
                    if inner.is_shutdown() {
                        break;
                    }
                    if timeout_secs > 0 {
                        for stale_uuid in inner.roots.stale_roots(timeout_secs.saturating_mul(1000)) {
                            warn!(
                                uuid = %stale_uuid,
                                timeout_secs,
                                "bidirectional heartbeat timeout exceeded; severing unresponsive root link"
                            );
                            inner.roots.disconnect_root(&stale_uuid);
                        }
                    }
                    if inner.config.heartbeat {
                        let cur_ping = ping_seq;
                        ping_seq = ping_seq.wrapping_add(1).max(1);
                        let mut targets = inner.roots.active_root_uuids();
                        for uuid in inner.topology_node_uuids() {
                            if !targets.contains(&uuid) && inner.security.has_e2e_session(&uuid) {
                                targets.push(uuid);
                            }
                        }
                        for uuid in targets {
                            let _ = inner
                                .send_to_node(&uuid, &Message::Heartbeat { ping: cur_ping })
                                .await;
                        }
                    }
                }
            }
        }
    });
}
