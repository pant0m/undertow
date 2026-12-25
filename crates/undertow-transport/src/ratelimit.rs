use std::collections::{HashMap, HashSet, VecDeque};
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

#[derive(Default)]
struct NonceCacheInner {
    set: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl NonceReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `nonce` is fresh and records it; returns `false` if replayed.
    pub fn check_and_record(&self, nonce: [u8; 16]) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if !guard.set.insert(nonce) {
            return false;
        }
        guard.order.push_back(nonce);
        while guard.order.len() > MAX_CACHED_NONCES {
            if let Some(oldest) = guard.order.pop_front() {
                guard.set.remove(&oldest);
            }
        }
        true
    }
}
