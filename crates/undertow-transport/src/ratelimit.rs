use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_TRACKED_IPS: usize = 8192;
const MAX_CACHED_NONCES: usize = 16384;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Bounded per-IP handshake token-bucket rate limiter protecting passive listeners against
/// brute-force handshake and file-descriptor exhaustion floods.
#[derive(Clone)]
pub struct IpRateLimiter {
    inner: Arc<Mutex<RateLimiterState>>,
    capacity: f64,
    refill_per_sec: f64,
}

struct RateLimiterState {
    buckets: HashMap<IpAddr, Bucket>,
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        // Generous burst (512) for legitimate 200+ device fleet reconnect storms on NAT gateways,
        // while throttling sustained single-IP floods.
        Self::new(512.0, 256.0)
    }
}

impl IpRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
            })),
            capacity: capacity.max(1.0),
            refill_per_sec: refill_per_sec.max(1.0),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        if guard.buckets.len() >= MAX_TRACKED_IPS && !guard.buckets.contains_key(&ip) {
            let cutoff = Duration::from_secs(30);
            guard
                .buckets
                .retain(|_, b| now.duration_since(b.last_refill) < cutoff);
            if guard.buckets.len() >= MAX_TRACKED_IPS {
                guard.buckets.clear();
            }
        }

        let bucket = guard.buckets.entry(ip).or_insert(Bucket {
            tokens: self.capacity,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Bounded FIFO anti-replay cache for one-time HTTP/WebSocket upgrade nonces.
#[derive(Clone, Default)]
pub struct NonceReplayCache {
    inner: Arc<Mutex<NonceCacheInner>>,
}

struct NonceEntry {
    nonce: [u8; 16],
    expires_at: Instant,
}

#[derive(Default)]
struct NonceCacheInner {
    order: VecDeque<NonceEntry>,
}

impl NonceReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `nonce` is fresh and records it with default 10-minute TTL.
    pub fn check_and_record(&self, nonce: [u8; 16]) -> bool {
        self.check_and_record_with_ttl(nonce, Duration::from_secs(600))
    }

    /// Records `nonce` with bounded TTL. Expired entries are pruned on lookup so a short-lived
    /// token cannot be replayed later after its TTL elapsed, and stale entries never crowd out
    /// fresh nonces.
    pub fn check_and_record_with_ttl(&self, nonce: [u8; 16], ttl: Duration) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        while guard
            .order
            .front()
            .is_some_and(|e| now >= e.expires_at || guard.order.len() > MAX_CACHED_NONCES)
        {
            guard.order.pop_front();
        }
        for e in &guard.order {
            if e.nonce == nonce {
                return false;
            }
        }
        guard.order.push_back(NonceEntry {
            nonce,
            expires_at: now + ttl,
        });
        while guard.order.len() > MAX_CACHED_NONCES {
            guard.order.pop_front();
        }
        true
    }
}
