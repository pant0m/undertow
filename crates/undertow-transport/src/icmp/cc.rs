//! AIMD/CUBIC-inspired dynamic congestion control and RFC 6298 (Jacobson/Karels) adaptive RTO
//! estimator for the ICMP Selective-Repeat ARQ engine.

use std::time::Duration;

use tokio::time::Instant;

/// Floor at 8 packets so SACK Fast Retransmit (>=2 higher SACKed packets) remains effective even
/// on harsh 20%-loss wireless / lossy-ICMP links instead of collapsing into RTO timeouts.
pub(crate) const MIN_CWND: usize = 8;
pub(crate) const INIT_CWND: usize = 16;
pub(crate) const MAX_CWND: usize = 32;

pub(crate) const MIN_RTO: Duration = Duration::from_millis(80);
pub(crate) const INIT_RTO: Duration = Duration::from_millis(220);
pub(crate) const MAX_RTO: Duration = Duration::from_millis(1600);
const MIN_LOSS_COOLDOWN: Duration = Duration::from_millis(120);

/// Adaptive window + RTO controller with Karn-safe RTT sampling and per-RTT loss cooldown.
pub(crate) struct CongestionControl {
    cwnd: usize,
    ssthresh: usize,
    ack_credit: usize,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    last_loss_reduction: Option<Instant>,
}

impl Default for CongestionControl {
    fn default() -> Self {
        Self::new()
    }
}

impl CongestionControl {
    pub fn new() -> Self {
        Self {
            cwnd: INIT_CWND,
            ssthresh: MAX_CWND,
            ack_credit: 0,
            srtt: None,
            rttvar: Duration::from_millis(50),
            rto: INIT_RTO,
            last_loss_reduction: None,
        }
    }

    #[inline]
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    #[inline]
    pub fn rto(&self) -> Duration {
        self.rto
    }

    /// Updates SRTT/RTTVAR/RTO per RFC 6298 using a Karn-safe (non-retransmitted) RTT sample.
    pub fn on_rtt_sample(&mut self, sample: Duration) {
        let clamped = sample.clamp(Duration::from_millis(1), Duration::from_secs(5));
        match self.srtt {
            None => {
                self.srtt = Some(clamped);
                self.rttvar = clamped / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(clamped);
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = Some((srtt * 7 + clamped) / 8);
            }
        }
        let srtt = self.srtt.unwrap_or(INIT_RTO);
        let k_var = (self.rttvar * 4).max(Duration::from_millis(40));
        self.rto = (srtt + k_var).clamp(MIN_RTO, MAX_RTO);
    }

    /// Slow-start up to `ssthresh`, then additive increase (+1 per full `cwnd` cleanly ACKed).
    pub fn on_clean_acks(&mut self, newly_acked: usize) {
        if newly_acked == 0 || self.cwnd >= MAX_CWND {
            return;
        }
        if self.cwnd < self.ssthresh {
            let room = self.ssthresh - self.cwnd;
            let grow = newly_acked.min(room);
            self.cwnd = (self.cwnd + grow).min(MAX_CWND);
            let rem = newly_acked - grow;
            if rem == 0 {
                return;
            }
            self.ack_credit = self.ack_credit.saturating_add(rem);
        } else {
            self.ack_credit = self.ack_credit.saturating_add(newly_acked);
        }
        while self.ack_credit >= self.cwnd && self.cwnd < MAX_CWND {
            self.ack_credit -= self.cwnd;
            self.cwnd += 1;
        }
    }

    /// Multiplicative decrease on timeout or fast-retransmit loss, throttled to at most once per
    /// RTT so a single burst loss never collapses the window.
    pub fn on_loss_event(&mut self, now: Instant, is_timeout: bool) -> bool {
        let cooldown = self.srtt.unwrap_or(INIT_RTO).max(MIN_LOSS_COOLDOWN);
        if let Some(prev) = self.last_loss_reduction {
            if now.duration_since(prev) < cooldown {
                return false;
            }
        }
        self.last_loss_reduction = Some(now);
        let next = if is_timeout {
            (self.cwnd / 2).max(MIN_CWND)
        } else {
            // CUBIC-style 0.75x reduction on SACK fast-retransmit (non-catastrophic single drop).
            ((self.cwnd * 3) / 4).max(MIN_CWND)
        };
        self.ssthresh = next.max(MIN_CWND);
        self.cwnd = next;
        self.ack_credit = 0;
        true
    }
}
