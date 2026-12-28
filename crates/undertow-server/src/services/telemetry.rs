//! Real-time observability: bounded Prometheus `/metrics` exposition and 10-minute ring-buffer
//! time-series collector for Web Console throughput & latency trend charts.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::time::sleep;

use crate::app::ControllerInner;
use crate::audit::{AuditAction, AuditEvent, AuditOutcome};

pub const TELEMETRY_SAMPLE_INTERVAL_SECS: u64 = 5;
const MAX_SERIES_POINTS: usize = 120; // 10 minutes at 5-second cadence
const RTT_BUCKETS_MS: [u64; 9] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500];

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySample {
    pub ts_ms: u64,
    pub nodes_online: usize,
    pub active_conns: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_p50_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_p95_ms: Option<u64>,
    pub policy_denials: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySummary {
    pub nodes_online: usize,
    pub active_conns: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_p50_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_p95_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_p99_ms: Option<u64>,
    pub total_reconnects: u64,
    pub security_denials_total: u64,
    pub webhook_success_total: u64,
    pub webhook_error_total: u64,
    pub webhook_ssrf_blocked_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySeriesView {
    pub interval_secs: u64,
    pub summary: TelemetrySummary,
    pub points: Vec<TelemetrySample>,
}

#[derive(Default)]
struct MonotonicTracker {
    last_live: u64,
    total: u64,
}

impl MonotonicTracker {
    fn observe(&mut self, live: u64) -> u64 {
        // Live sum may decrease when a tunnel/pool/node closes: saturating_sub preserves monotonicity.
        let delta = live.saturating_sub(self.last_live);
        self.last_live = live;
        self.total = self.total.saturating_add(delta);
        self.total
    }
}

#[derive(Default)]
struct MonotonicMetrics {
    reconnects: MonotonicTracker,
    traffic_tx: [MonotonicTracker; 5],
    traffic_rx: [MonotonicTracker; 5],
    pool_decisions: [MonotonicTracker; 4],
    rtt_buckets: [u64; 9],
    rtt_sum: u64,
    rtt_count: u64,
}

#[derive(Default)]
struct SeriesState {
    points: VecDeque<TelemetrySample>,
    last_ts_ms: u64,
    last_tx_bytes: u64,
    last_rx_bytes: u64,
    last_denials: u64,
    mono: MonotonicMetrics,
}

#[derive(Debug, Clone, Copy)]
pub enum AccountDenyReason {
    Auth,
    Expired,
    Quota,
    Conns,
    Scope,
}

/// Cohesive owner of bounded Prometheus counters and 10-minute ring-buffer telemetry series.
pub struct TelemetryRegistry {
    started_at_secs: u64,
    series: Mutex<SeriesState>,
    // Bounded AuditAction counters (indexed 0..16 by audit_action_index).
    audit_counts: [AtomicU64; 16],
    security_denials: AtomicU64,
    // Bounded webhook outcome counters.
    webhook_ok: AtomicU64,
    webhook_err: AtomicU64,
    webhook_ssrf_blocked: AtomicU64,
    // Bounded proxy-account denial reason counters.
    acct_deny_auth: AtomicU64,
    acct_deny_expired: AtomicU64,
    acct_deny_quota: AtomicU64,
    acct_deny_conns: AtomicU64,
    acct_deny_scope: AtomicU64,
    // Bounded HA sync counters.
    ha_sync_ok: AtomicU64,
    ha_sync_err: AtomicU64,
    ha_sync_last_ok_secs: AtomicU64,
    ha_sync_revision: AtomicU64,
}

impl Default for TelemetryRegistry {
    fn default() -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            started_at_secs: now_secs,
            series: Mutex::new(SeriesState::default()),
            audit_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            security_denials: AtomicU64::new(0),
            webhook_ok: AtomicU64::new(0),
            webhook_err: AtomicU64::new(0),
            webhook_ssrf_blocked: AtomicU64::new(0),
            acct_deny_auth: AtomicU64::new(0),
            acct_deny_expired: AtomicU64::new(0),
            acct_deny_quota: AtomicU64::new(0),
            acct_deny_conns: AtomicU64::new(0),
            acct_deny_scope: AtomicU64::new(0),
            ha_sync_ok: AtomicU64::new(0),
            ha_sync_err: AtomicU64::new(0),
            ha_sync_last_ok_secs: AtomicU64::new(0),
            ha_sync_revision: AtomicU64::new(0),
        }
    }
}

fn audit_action_slot(action: AuditAction) -> (usize, &'static str) {
    match action {
        AuditAction::NodeOnline => (0, "node_online"),
        AuditAction::NodeReonline => (1, "node_reonline"),
        AuditAction::NodeOffline => (2, "node_offline"),
        AuditAction::NodeRevoked => (3, "node_revoked"),
        AuditAction::ControlAccessAccepted => (4, "control_access_accepted"),
        AuditAction::ControlAccessRejected => (5, "control_access_rejected"),
        AuditAction::TunnelOpened => (6, "tunnel_opened"),
        AuditAction::TunnelClosed => (7, "tunnel_closed"),
        AuditAction::PolicyDenied => (8, "policy_denied"),
        AuditAction::FleetCertIssued => (9, "fleet_cert_issued"),
        AuditAction::FleetTokenIssued => (10, "fleet_token_issued"),
        AuditAction::FleetIdentityRotated => (11, "fleet_identity_rotated"),
        AuditAction::FleetSnapshotExported => (12, "fleet_snapshot_exported"),
        AuditAction::SessionOpened => (13, "session_opened"),
        AuditAction::SessionClosed => (14, "session_closed"),
        AuditAction::OperatorCommand => (15, "operator_command"),
    }
}

const ALL_AUDIT_ACTIONS: [AuditAction; 16] = [
    AuditAction::NodeOnline,
    AuditAction::NodeReonline,
    AuditAction::NodeOffline,
    AuditAction::NodeRevoked,
    AuditAction::ControlAccessAccepted,
    AuditAction::ControlAccessRejected,
    AuditAction::TunnelOpened,
    AuditAction::TunnelClosed,
    AuditAction::PolicyDenied,
    AuditAction::FleetCertIssued,
    AuditAction::FleetTokenIssued,
    AuditAction::FleetIdentityRotated,
    AuditAction::FleetSnapshotExported,
    AuditAction::SessionOpened,
    AuditAction::SessionClosed,
    AuditAction::OperatorCommand,
];

impl TelemetryRegistry {
    pub fn record_audit(&self, event: &AuditEvent) {
        let (idx, _) = audit_action_slot(event.action);
        self.audit_counts[idx].fetch_add(1, Ordering::Relaxed);
        if matches!(event.outcome, AuditOutcome::Denied)
            || matches!(
                event.action,
                AuditAction::ControlAccessRejected | AuditAction::PolicyDenied
            )
        {
            self.security_denials.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_webhook_ok(&self) {
        self.webhook_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_webhook_err(&self) {
        self.webhook_err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_webhook_ssrf_blocked(&self) {
        self.webhook_ssrf_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_account_deny(&self, reason: AccountDenyReason) {
        let ctr = match reason {
            AccountDenyReason::Auth => &self.acct_deny_auth,
            AccountDenyReason::Expired => &self.acct_deny_expired,
            AccountDenyReason::Quota => &self.acct_deny_quota,
            AccountDenyReason::Conns => &self.acct_deny_conns,
            AccountDenyReason::Scope => &self.acct_deny_scope,
        };
        ctr.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ha_sync_ok(&self, revision: u64, ts_secs: u64) {
        self.ha_sync_ok.fetch_add(1, Ordering::Relaxed);
        self.ha_sync_revision.store(revision, Ordering::Relaxed);
        self.ha_sync_last_ok_secs.store(ts_secs, Ordering::Relaxed);
    }

    pub fn record_ha_sync_err(&self) {
        self.ha_sync_err.fetch_add(1, Ordering::Relaxed);
    }

    /// Collects live aggregate figures across nodes, tunnels, proxy pools, and TUN interfaces.
    fn collect_live(&self, inner: &ControllerInner) -> LiveSnapshot {
        let topo = inner.topology_snapshot();
        let mut nodes_online = 0usize;
        let mut rtts_ms = Vec::new();
        let mut total_reconnects = 0u64;

        for node in topo.iter_nodes() {
            nodes_online += 1;
            let (rtt, recon) = inner.rtt.snapshot(&node.uuid);
            total_reconnects = total_reconnects.saturating_add(recon);
            if let Some(ms) = rtt {
                rtts_ms.push(ms);
            }
        }
        rtts_ms.sort_unstable();

        let socks = inner.socks.all_info();
        let mut socks_conns = 0u64;
        let mut socks_tx = 0u64;
        let mut socks_rx = 0u64;
        for s in &socks {
            socks_conns = socks_conns.saturating_add(s.active_conns as u64);
            socks_tx = socks_tx.saturating_add(s.metrics.tx_bytes);
            socks_rx = socks_rx.saturating_add(s.metrics.rx_bytes);
        }

        let fwds = inner.forwards.all_info();
        let mut fwd_conns = 0u64;
        let mut fwd_tx = 0u64;
        let mut fwd_rx = 0u64;
        for f in &fwds {
            fwd_conns = fwd_conns.saturating_add(f.active_conns as u64);
            fwd_tx = fwd_tx.saturating_add(f.metrics.tx_bytes);
            fwd_rx = fwd_rx.saturating_add(f.metrics.rx_bytes);
        }

        let (bwd_count, bwd_conns, bwd_tx, bwd_rx) = inner.backwards.totals();

        let pools = inner.proxy_pools.list_views(inner);
        let mut pool_conns = 0u64;
        let mut pool_tx = 0u64;
        let mut pool_rx = 0u64;
        let mut pool_direct = 0u64;
        let mut pool_reject = 0u64;
        let mut pool_limit = 0u64;
        let mut pool_member_hits = 0u64;
        for p in &pools {
            pool_conns = pool_conns.saturating_add(p.active_conns);
            pool_tx = pool_tx.saturating_add(p.tx_bytes);
            pool_rx = pool_rx.saturating_add(p.rx_bytes);
            pool_direct = pool_direct.saturating_add(p.direct_hits);
            pool_reject = pool_reject.saturating_add(p.rejected_hits);
            pool_limit = pool_limit.saturating_add(p.rejected_conns);
            for &h in p.per_member_hits.values() {
                pool_member_hits = pool_member_hits.saturating_add(h);
            }
        }

        let tuns = inner.tun.list_views();
        let mut tun_conns = 0u64;
        let mut tun_tx = 0u64;
        let mut tun_rx = 0u64;
        for t in &tuns {
            tun_conns = tun_conns
                .saturating_add(t.active_tcp)
                .saturating_add(t.active_udp);
            tun_tx = tun_tx.saturating_add(t.tx_bytes);
            tun_rx = tun_rx.saturating_add(t.rx_bytes);
        }

        let total_conns = socks_conns
            .saturating_add(fwd_conns)
            .saturating_add(bwd_conns)
            .saturating_add(pool_conns)
            .saturating_add(tun_conns);
        let total_tx = socks_tx
            .saturating_add(fwd_tx)
            .saturating_add(bwd_tx)
            .saturating_add(pool_tx)
            .saturating_add(tun_tx);
        let total_rx = socks_rx
            .saturating_add(fwd_rx)
            .saturating_add(bwd_rx)
            .saturating_add(pool_rx)
            .saturating_add(tun_rx);

        LiveSnapshot {
            nodes_online,
            rtts_ms,
            total_reconnects,
            socks_count: socks.len(),
            socks_conns,
            socks_tx,
            socks_rx,
            fwd_count: fwds.len(),
            fwd_conns,
            fwd_tx,
            fwd_rx,
            bwd_count,
            bwd_conns,
            bwd_tx,
            bwd_rx,
            pool_count: pools.len(),
            pool_conns,
            pool_tx,
            pool_rx,
            pool_member_hits,
            pool_direct,
            pool_reject,
            pool_limit,
            tun_count: tuns.len(),
            tun_conns,
            tun_tx,
            tun_rx,
            total_conns,
            total_tx,
            total_rx,
        }
    }

    pub fn sample_now(&self, inner: &ControllerInner) {
        let live = self.collect_live(inner);
        let now_ms = now_unix_ms();
        let denials = self.security_denials.load(Ordering::Relaxed);
        let mut g = self.series.lock().unwrap();
        let (tx_bps, rx_bps, denials_delta) = if g.last_ts_ms > 0 && now_ms > g.last_ts_ms {
            let dt_ms = (now_ms - g.last_ts_ms).max(1);
            let dtx = live.total_tx.saturating_sub(g.last_tx_bytes);
            let drx = live.total_rx.saturating_sub(g.last_rx_bytes);
            let dden = denials.saturating_sub(g.last_denials);
            (
                dtx.saturating_mul(1000) / dt_ms,
                drx.saturating_mul(1000) / dt_ms,
                dden,
            )
        } else {
            (0, 0, 0)
        };
        g.last_ts_ms = now_ms;
        g.last_tx_bytes = live.total_tx;
        g.last_rx_bytes = live.total_rx;
        g.last_denials = denials;
        Self::fold_monotonic_locked(&mut g.mono, &live, true);

        if g.points.len() >= MAX_SERIES_POINTS {
            g.points.pop_front();
        }
        g.points.push_back(TelemetrySample {
            ts_ms: now_ms,
            nodes_online: live.nodes_online,
            active_conns: live.total_conns,
            tx_bps,
            rx_bps,
            rtt_p50_ms: percentile(&live.rtts_ms, 50),
            rtt_p95_ms: percentile(&live.rtts_ms, 95),
            policy_denials: denials_delta,
        });
    }

    fn fold_monotonic_locked(m: &mut MonotonicMetrics, live: &LiveSnapshot, observe_rtt: bool) {
        let _ = m.reconnects.observe(live.total_reconnects);
        let txs = [live.socks_tx, live.fwd_tx, live.bwd_tx, live.pool_tx, live.tun_tx];
        let rxs = [live.socks_rx, live.fwd_rx, live.bwd_rx, live.pool_rx, live.tun_rx];
        for i in 0..5 {
            let _ = m.traffic_tx[i].observe(txs[i]);
            let _ = m.traffic_rx[i].observe(rxs[i]);
        }
        let pd = [live.pool_member_hits, live.pool_direct, live.pool_reject, live.pool_limit];
        for (slot, val) in m.pool_decisions.iter_mut().zip(pd) {
            let _ = slot.observe(val);
        }
        if observe_rtt {
            for &ms in &live.rtts_ms {
                for (bi, &b) in RTT_BUCKETS_MS.iter().enumerate() {
                    if ms <= b {
                        m.rtt_buckets[bi] = m.rtt_buckets[bi].saturating_add(1);
                    }
                }
                m.rtt_sum = m.rtt_sum.saturating_add(ms);
                m.rtt_count = m.rtt_count.saturating_add(1);
            }
        }
    }

    pub fn series_view(&self, inner: &ControllerInner) -> TelemetrySeriesView {
        let live = self.collect_live(inner);
        let g = self.series.lock().unwrap();
        let last = g.points.back();
        let summary = TelemetrySummary {
            nodes_online: live.nodes_online,
            active_conns: live.total_conns,
            total_tx_bytes: live.total_tx,
            total_rx_bytes: live.total_rx,
            tx_bps: last.map(|p| p.tx_bps).unwrap_or(0),
            rx_bps: last.map(|p| p.rx_bps).unwrap_or(0),
            rtt_p50_ms: percentile(&live.rtts_ms, 50),
            rtt_p95_ms: percentile(&live.rtts_ms, 95),
            rtt_p99_ms: percentile(&live.rtts_ms, 99),
            total_reconnects: live.total_reconnects,
            security_denials_total: self.security_denials.load(Ordering::Relaxed),
            webhook_success_total: self.webhook_ok.load(Ordering::Relaxed),
            webhook_error_total: self.webhook_err.load(Ordering::Relaxed),
            webhook_ssrf_blocked_total: self.webhook_ssrf_blocked.load(Ordering::Relaxed),
        };
        TelemetrySeriesView {
            interval_secs: TELEMETRY_SAMPLE_INTERVAL_SECS,
            summary,
            points: g.points.iter().cloned().collect(),
        }
    }

    /// Renders bounded-cardinality Prometheus exposition format (`version=0.0.4`).
    pub fn render_prometheus(&self, inner: &ControllerInner) -> String {
        let live = self.collect_live(inner);
        let (reconnects_total, tx_totals, rx_totals, pool_dec, rtt_buckets, rtt_sum, rtt_count) = {
            let mut g = self.series.lock().unwrap();
            Self::fold_monotonic_locked(&mut g.mono, &live, false);
            let m = &g.mono;
            (
                m.reconnects.total,
                std::array::from_fn::<u64, 5, _>(|i| m.traffic_tx[i].total),
                std::array::from_fn::<u64, 5, _>(|i| m.traffic_rx[i].total),
                std::array::from_fn::<u64, 4, _>(|i| m.pool_decisions[i].total),
                m.rtt_buckets,
                m.rtt_sum,
                m.rtt_count,
            )
        };
        let mut out = String::with_capacity(4096);

        let _ = writeln!(out, "# HELP undertow_up Whether the Undertow controller process is up.");
        let _ = writeln!(out, "# TYPE undertow_up gauge");
        let _ = writeln!(out, "undertow_up 1");

        let _ = writeln!(out, "# HELP undertow_process_start_time_seconds Controller start timestamp.");
        let _ = writeln!(out, "# TYPE undertow_process_start_time_seconds gauge");
        let _ = writeln!(out, "undertow_process_start_time_seconds {}", self.started_at_secs);

        let _ = writeln!(out, "# HELP undertow_nodes_online Currently connected nodes across all roots.");
        let _ = writeln!(out, "# TYPE undertow_nodes_online gauge");
        let _ = writeln!(out, "undertow_nodes_online {}", live.nodes_online);

        let _ = writeln!(out, "# HELP undertow_nodes_reconnects_total Cumulative observed node reconnects.");
        let _ = writeln!(out, "# TYPE undertow_nodes_reconnects_total counter");
        let _ = writeln!(out, "undertow_nodes_reconnects_total {reconnects_total}");

        // Cumulative node RTT latency histogram with fixed buckets (strictly monotonic).
        let _ = writeln!(out, "# HELP undertow_node_rtt_ms Cumulative sampled RTT distribution across online nodes.");
        let _ = writeln!(out, "# TYPE undertow_node_rtt_ms histogram");
        for (i, b) in RTT_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(out, "undertow_node_rtt_ms_bucket{{le=\"{b}\"}} {}", rtt_buckets[i]);
        }
        let _ = writeln!(out, "undertow_node_rtt_ms_bucket{{le=\"+Inf\"}} {rtt_count}");
        let _ = writeln!(out, "undertow_node_rtt_ms_sum {rtt_sum}");
        let _ = writeln!(out, "undertow_node_rtt_ms_count {rtt_count}");

        let _ = writeln!(out, "# HELP undertow_tunnels_active Active tunnel services by kind.");
        let _ = writeln!(out, "# TYPE undertow_tunnels_active gauge");
        let _ = writeln!(out, "undertow_tunnels_active{{kind=\"socks\"}} {}", live.socks_count);
        let _ = writeln!(out, "undertow_tunnels_active{{kind=\"forward\"}} {}", live.fwd_count);
        let _ = writeln!(out, "undertow_tunnels_active{{kind=\"backward\"}} {}", live.bwd_count);
        let _ = writeln!(out, "undertow_tunnels_active{{kind=\"pool\"}} {}", live.pool_count);
        let _ = writeln!(out, "undertow_tunnels_active{{kind=\"tun\"}} {}", live.tun_count);

        let _ = writeln!(out, "# HELP undertow_tunnel_connections_active Active proxied connections by kind.");
        let _ = writeln!(out, "# TYPE undertow_tunnel_connections_active gauge");
        let _ = writeln!(out, "undertow_tunnel_connections_active{{kind=\"socks\"}} {}", live.socks_conns);
        let _ = writeln!(out, "undertow_tunnel_connections_active{{kind=\"forward\"}} {}", live.fwd_conns);
        let _ = writeln!(out, "undertow_tunnel_connections_active{{kind=\"backward\"}} {}", live.bwd_conns);
        let _ = writeln!(out, "undertow_tunnel_connections_active{{kind=\"pool\"}} {}", live.pool_conns);
        let _ = writeln!(out, "undertow_tunnel_connections_active{{kind=\"tun\"}} {}", live.tun_conns);

        let _ = writeln!(out, "# HELP undertow_traffic_bytes_total Cumulative traffic bytes by direction and kind.");
        let _ = writeln!(out, "# TYPE undertow_traffic_bytes_total counter");
        for (i, kind) in ["socks", "forward", "backward", "pool", "tun"].iter().enumerate() {
            let _ = writeln!(out, "undertow_traffic_bytes_total{{direction=\"tx\",kind=\"{kind}\"}} {}", tx_totals[i]);
            let _ = writeln!(out, "undertow_traffic_bytes_total{{direction=\"rx\",kind=\"{kind}\"}} {}", rx_totals[i]);
        }

        let _ = writeln!(out, "# HELP undertow_proxy_pool_decisions_total Proxy pool routing and admission outcomes.");
        let _ = writeln!(out, "# TYPE undertow_proxy_pool_decisions_total counter");
        let _ = writeln!(out, "undertow_proxy_pool_decisions_total{{outcome=\"pool\"}} {}", pool_dec[0]);
        let _ = writeln!(out, "undertow_proxy_pool_decisions_total{{outcome=\"direct\"}} {}", pool_dec[1]);
        let _ = writeln!(out, "undertow_proxy_pool_decisions_total{{outcome=\"reject\"}} {}", pool_dec[2]);
        let _ = writeln!(out, "undertow_proxy_pool_decisions_total{{outcome=\"limit\"}} {}", pool_dec[3]);

        let _ = writeln!(out, "# HELP undertow_proxy_account_denials_total Multi-tenant proxy account denials by reason.");
        let _ = writeln!(out, "# TYPE undertow_proxy_account_denials_total counter");
        let _ = writeln!(out, "undertow_proxy_account_denials_total{{reason=\"auth\"}} {}", self.acct_deny_auth.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_proxy_account_denials_total{{reason=\"expired\"}} {}", self.acct_deny_expired.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_proxy_account_denials_total{{reason=\"quota\"}} {}", self.acct_deny_quota.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_proxy_account_denials_total{{reason=\"conns\"}} {}", self.acct_deny_conns.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_proxy_account_denials_total{{reason=\"scope\"}} {}", self.acct_deny_scope.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP undertow_security_events_total Structured audit events by action.");
        let _ = writeln!(out, "# TYPE undertow_security_events_total counter");
        for action in ALL_AUDIT_ACTIONS {
            let (idx, label) = audit_action_slot(action);
            let v = self.audit_counts[idx].load(Ordering::Relaxed);
            let _ = writeln!(out, "undertow_security_events_total{{action=\"{label}\"}} {v}");
        }

        let _ = writeln!(out, "# HELP undertow_webhook_deliveries_total Alert webhook delivery attempts by status.");
        let _ = writeln!(out, "# TYPE undertow_webhook_deliveries_total counter");
        let _ = writeln!(out, "undertow_webhook_deliveries_total{{status=\"success\"}} {}", self.webhook_ok.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_webhook_deliveries_total{{status=\"error\"}} {}", self.webhook_err.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_webhook_deliveries_total{{status=\"ssrf_blocked\"}} {}", self.webhook_ssrf_blocked.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP undertow_ha_sync_revision Last applied HA synchronization revision.");
        let _ = writeln!(out, "# TYPE undertow_ha_sync_revision gauge");
        let _ = writeln!(out, "undertow_ha_sync_revision {}", self.ha_sync_revision.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP undertow_ha_sync_last_success_timestamp_seconds Unix timestamp of last successful HA sync.");
        let _ = writeln!(out, "# TYPE undertow_ha_sync_last_success_timestamp_seconds gauge");
        let _ = writeln!(out, "undertow_ha_sync_last_success_timestamp_seconds {}", self.ha_sync_last_ok_secs.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP undertow_ha_sync_total Cumulative HA synchronization outcomes.");
        let _ = writeln!(out, "# TYPE undertow_ha_sync_total counter");
        let _ = writeln!(out, "undertow_ha_sync_total{{status=\"success\"}} {}", self.ha_sync_ok.load(Ordering::Relaxed));
        let _ = writeln!(out, "undertow_ha_sync_total{{status=\"error\"}} {}", self.ha_sync_err.load(Ordering::Relaxed));

        out
    }
}

struct LiveSnapshot {
    nodes_online: usize,
    rtts_ms: Vec<u64>,
    total_reconnects: u64,
    socks_count: usize,
    socks_conns: u64,
    socks_tx: u64,
    socks_rx: u64,
    fwd_count: usize,
    fwd_conns: u64,
    fwd_tx: u64,
    fwd_rx: u64,
    bwd_count: usize,
    bwd_conns: u64,
    bwd_tx: u64,
    bwd_rx: u64,
    pool_count: usize,
    pool_conns: u64,
    pool_tx: u64,
    pool_rx: u64,
    pool_member_hits: u64,
    pool_direct: u64,
    pool_reject: u64,
    pool_limit: u64,
    tun_count: usize,
    tun_conns: u64,
    tun_tx: u64,
    tun_rx: u64,
    total_conns: u64,
    total_tx: u64,
    total_rx: u64,
}

fn percentile(sorted: &[u64], pct: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len().saturating_sub(1)) * pct).div_ceil(100);
    Some(sorted[idx.min(sorted.len() - 1)])
}

pub(crate) fn spawn_telemetry_sampler(inner: Arc<ControllerInner>) {
    inner.telemetry.sample_now(&inner);
    tokio::spawn(async move {
        let mut shutdown_rx = inner.subscribe_shutdown();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                _ = sleep(Duration::from_secs(TELEMETRY_SAMPLE_INTERVAL_SECS)) => {
                    if inner.is_shutdown() {
                        break;
                    }
                    inner.telemetry.sample_now(&inner);
                }
            }
        }
    });
}
