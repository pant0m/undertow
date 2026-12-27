use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::time::sleep;
use tracing::warn;
use undertow_protocol::Message;

use crate::app::ControllerInner;

#[derive(Default, Clone)]
struct NodeRttState {
    in_flight: Option<(u16, Instant)>,
    last_rtt_ms: Option<u64>,
    reconnect_count: u64,
}

/// Tracks real measured per-node RTT latency (via existing Heartbeat/HeartbeatAck frames)
/// and cumulative reconnect count for topology observability.
#[derive(Default)]
pub(crate) struct RttTracker {
    nodes: Mutex<HashMap<String, NodeRttState>>,
}

impl RttTracker {
    pub fn record_ping_sent(&self, node_uuid: &str, ping_id: u16) {
        let mut g = self.nodes.lock().unwrap();
        let st = g.entry(node_uuid.to_string()).or_default();
        st.in_flight = Some((ping_id, Instant::now()));
    }

    /// Returns `true` when RTT changed meaningfully (or was measured for the first time).
    pub fn record_pong(&self, node_uuid: &str, pong_id: u16) -> bool {
        let mut g = self.nodes.lock().unwrap();
        let Some(st) = g.get_mut(node_uuid) else {
            return false;
        };
        let Some((sent_id, sent_at)) = st.in_flight else {
            return false;
        };
        if sent_id != pong_id {
            return false;
        }
        st.in_flight = None;
        let ms = sent_at.elapsed().as_millis() as u64;
        let prev = st.last_rtt_ms;
        st.last_rtt_ms = Some(ms);
        match prev {
            None => true,
            Some(p) => p.abs_diff(ms) >= 3,
        }
    }

    pub fn record_reconnect(&self, node_uuid: &str) {
        let mut g = self.nodes.lock().unwrap();
        let st = g.entry(node_uuid.to_string()).or_default();
        st.reconnect_count = st.reconnect_count.saturating_add(1);
    }

    pub fn snapshot(&self, node_uuid: &str) -> (Option<u64>, u64) {
        let g = self.nodes.lock().unwrap();
        g.get(node_uuid)
            .map(|s| (s.last_rtt_ms, s.reconnect_count))
            .unwrap_or((None, 0))
    }

    pub fn remove(&self, node_uuid: &str) {
        self.nodes.lock().unwrap().remove(node_uuid);
    }
}

pub(crate) fn spawn_heartbeat_if_enabled(inner: Arc<ControllerInner>) {
    // Honor disabled heartbeat strictly (P1-11): emit zero unsolicited probe frames when disabled.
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
    let initial_delay = Duration::from_secs(interval_secs.min(2));

    tokio::spawn(async move {
        let mut shutdown_rx = inner.subscribe_shutdown();
        let mut ping_seq: u16 = 1;
        let mut first = true;
        loop {
            let wait = if first {
                first = false;
                initial_delay
            } else {
                Duration::from_secs(interval_secs)
            };
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = sleep(wait) => {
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
                            inner.rtt.record_ping_sent(&uuid, cur_ping);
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
