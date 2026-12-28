//! Ephemeral server-side sessions (opaque 256-bit SID + CSRF token), login failure
//! rate limiting, idempotency tracking, and single-use download delivery store.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use undertow_protocol::Sha256Hasher;
use undertow_transport::{constant_time_eq, fill_random};

use crate::operators::OperatorRole;

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const ABS_TIMEOUT: Duration = Duration::from_secs(8 * 3600);
const MAX_SESSIONS: usize = 256;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILS_PER_SOURCE: usize = 5;
const MAX_FAILS_GLOBAL: usize = 30;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(10 * 60);
const DELIVERY_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_DELIVERY_ITEMS: usize = 128;
const MAX_TOTAL_DELIVERY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ACTOR_DELIVERY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub actor: String,
    pub role: OperatorRole,
    pub is_shared: bool,
    pub auth_revision: u64,
    pub csrf_token: String,
    pub created_at: Instant,
    pub last_active: Instant,
    pub expires_unix_ms: u64,
}

#[derive(Default)]
struct SessionInner {
    by_sid_hash: HashMap<[u8; 32], SessionRecord>,
}

/// Server-side session table; raw SIDs are hashed before indexing and never persisted.
#[derive(Default)]
pub struct SessionStore {
    inner: Mutex<SessionInner>,
}

fn sha256_bytes(s: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(s);
    h.finish()
}

pub fn random_hex_32() -> anyhow::Result<String> {
    let mut raw = [0u8; 32];
    fill_random(&mut raw).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    Ok(hex::encode(raw))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl SessionStore {
    pub fn create(
        &self,
        actor: String,
        role: OperatorRole,
        is_shared: bool,
        auth_revision: u64,
    ) -> anyhow::Result<(String, SessionRecord)> {
        let sid = random_hex_32()?;
        let csrf_token = random_hex_32()?;
        let now = Instant::now();
        let rec = SessionRecord {
            actor,
            role,
            is_shared,
            auth_revision,
            csrf_token,
            created_at: now,
            last_active: now,
            expires_unix_ms: now_unix_ms().saturating_add(ABS_TIMEOUT.as_millis() as u64),
        };
        let sid_hash = sha256_bytes(sid.as_bytes());
        let mut g = self.inner.lock().unwrap();
        g.by_sid_hash.retain(|_, v| {
            now.duration_since(v.created_at) < ABS_TIMEOUT
                && now.duration_since(v.last_active) < IDLE_TIMEOUT
        });
        if g.by_sid_hash.len() >= MAX_SESSIONS {
            if let Some(oldest) = g
                .by_sid_hash
                .iter()
                .min_by_key(|(_, v)| v.last_active)
                .map(|(k, _)| *k)
            {
                g.by_sid_hash.remove(&oldest);
            }
        }
        g.by_sid_hash.insert(sid_hash, rec.clone());
        Ok((sid, rec))
    }

    /// Looks up a session. `touch = false` for passive reads/SSE heartbeats so passive refreshes
    /// do not keep an idle session alive indefinitely.
    pub fn lookup(&self, raw_sid: &str, touch: bool) -> Option<SessionRecord> {
        if raw_sid.len() < 32 {
            return None;
        }
        let sid_hash = sha256_bytes(raw_sid.as_bytes());
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        let expired = g.by_sid_hash.get(&sid_hash).is_some_and(|v| {
            now.duration_since(v.created_at) >= ABS_TIMEOUT
                || now.duration_since(v.last_active) >= IDLE_TIMEOUT
        });
        if expired {
            g.by_sid_hash.remove(&sid_hash);
            return None;
        }
        let rec = g.by_sid_hash.get_mut(&sid_hash)?;
        if touch {
            rec.last_active = now;
        }
        Some(rec.clone())
    }

    pub fn destroy(&self, raw_sid: &str) -> bool {
        let sid_hash = sha256_bytes(raw_sid.as_bytes());
        self.inner
            .lock()
            .unwrap()
            .by_sid_hash
            .remove(&sid_hash)
            .is_some()
    }

    pub fn invalidate_for_revision(&self, current_rev: u64) {
        self.inner
            .lock()
            .unwrap()
            .by_sid_hash
            .retain(|_, v| v.is_shared || v.auth_revision == current_rev);
    }

    /// Advances active sessions at `expected_prev_rev` (excluding `exclude_actor`, if any)
    /// to `new_rev` after an in-app operator mutation, then invalidates remaining older sessions.
    pub fn advance_for_operator_mutation(
        &self,
        expected_prev_rev: u64,
        new_rev: u64,
        exclude_actor: Option<&str>,
    ) {
        let mut g = self.inner.lock().unwrap();
        for rec in g.by_sid_hash.values_mut() {
            if !rec.is_shared
                && rec.auth_revision == expected_prev_rev
                && exclude_actor.is_none_or(|ex| rec.actor != ex)
            {
                rec.auth_revision = new_rev;
            }
        }
        g.by_sid_hash
            .retain(|_, v| v.is_shared || v.auth_revision == new_rev);
    }

    pub fn verify_csrf(rec: &SessionRecord, provided: Option<&str>) -> bool {
        provided
            .map(str::trim)
            .is_some_and(|p| constant_time_eq(p.as_bytes(), rec.csrf_token.as_bytes()))
    }
}

#[derive(Default)]
struct RateInner {
    per_source: HashMap<String, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

/// Dual-budget login failure limiter (per source + global).
#[derive(Default)]
pub struct LoginRateLimiter {
    inner: Mutex<RateInner>,
}

impl LoginRateLimiter {
    pub fn check_allowed(&self, source_key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        prune_queue(&mut g.global, now);
        if g.global.len() >= MAX_FAILS_GLOBAL {
            return Err(retry_secs(&g.global, now));
        }
        if let Some(q) = g.per_source.get_mut(source_key) {
            prune_queue(q, now);
            if q.len() >= MAX_FAILS_PER_SOURCE {
                return Err(retry_secs(q, now));
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, source_key: &str) {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        prune_queue(&mut g.global, now);
        g.global.push_back(now);
        let q = g.per_source.entry(source_key.to_string()).or_default();
        prune_queue(q, now);
        q.push_back(now);
        if g.per_source.len() > 1024 {
            g.per_source.retain(|_, v| !v.is_empty());
        }
    }
}

fn prune_queue(q: &mut VecDeque<Instant>, now: Instant) {
    while q
        .front()
        .is_some_and(|t| now.duration_since(*t) >= RATE_WINDOW)
    {
        q.pop_front();
    }
}

fn retry_secs(q: &VecDeque<Instant>, now: Instant) -> u64 {
    q.front()
        .map(|t| {
            RATE_WINDOW
                .saturating_sub(now.duration_since(*t))
                .as_secs()
                .max(1)
        })
        .unwrap_or(60)
}

#[derive(Clone)]
struct IdempotencyEntry {
    request_hash: [u8; 32],
    status_code: u16,
    body_json: String,
    created_at: Instant,
}

/// Stores sanitized non-secret JSON outcomes for idempotent mutations.
#[derive(Default)]
pub struct IdempotencyStore {
    inner: Mutex<HashMap<String, IdempotencyEntry>>,
}

pub enum IdempotencyLookup {
    Miss,
    Hit(u16, String),
    Conflict,
}

impl IdempotencyStore {
    pub fn check(&self, composite_key: &str, body_bytes: &[u8]) -> IdempotencyLookup {
        let hash = sha256_bytes(body_bytes);
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.retain(|_, v| now.duration_since(v.created_at) < IDEMPOTENCY_TTL);
        match g.get(composite_key) {
            None => IdempotencyLookup::Miss,
            Some(e) if constant_time_eq(&e.request_hash, &hash) => {
                IdempotencyLookup::Hit(e.status_code, e.body_json.clone())
            }
            Some(_) => IdempotencyLookup::Conflict,
        }
    }

    pub fn store(
        &self,
        composite_key: String,
        body_bytes: &[u8],
        status_code: u16,
        body_json: String,
    ) {
        let mut g = self.inner.lock().unwrap();
        if g.len() > 512 {
            let now = Instant::now();
            g.retain(|_, v| now.duration_since(v.created_at) < IDEMPOTENCY_TTL);
        }
        g.insert(
            composite_key,
            IdempotencyEntry {
                request_hash: sha256_bytes(body_bytes),
                status_code,
                body_json,
                created_at: Instant::now(),
            },
        );
    }
}

/// One-time download delivery store: fetching once consumes and erases the payload.
struct DeliveryItem {
    owner_actor: String,
    filename: String,
    content_type: String,
    bytes: Vec<u8>,
    created_at: Instant,
}

#[derive(Default)]
pub struct OneTimeDeliveryStore {
    inner: Mutex<HashMap<String, DeliveryItem>>,
}

impl OneTimeDeliveryStore {
    pub fn put(
        &self,
        owner_actor: String,
        filename: String,
        content_type: String,
        bytes: Vec<u8>,
    ) -> anyhow::Result<String> {
        let id = format!("dlv_{}", &random_hex_32()?[..24]);
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.retain(|_, v| now.duration_since(v.created_at) < DELIVERY_TTL);
        let total_bytes: usize = g.values().map(|v| v.bytes.len()).sum();
        let actor_bytes: usize = g
            .values()
            .filter(|v| v.owner_actor == owner_actor)
            .map(|v| v.bytes.len())
            .sum();
        if g.len() >= MAX_DELIVERY_ITEMS
            || total_bytes.saturating_add(bytes.len()) > MAX_TOTAL_DELIVERY_BYTES
            || actor_bytes.saturating_add(bytes.len()) > MAX_ACTOR_DELIVERY_BYTES
        {
            anyhow::bail!("delivery_budget_exceeded");
        }
        g.insert(
            id.clone(),
            DeliveryItem {
                owner_actor,
                filename,
                content_type,
                bytes,
                created_at: now,
            },
        );
        Ok(id)
    }

    pub fn take_once(&self, id: &str, actor: &str) -> Option<(String, String, Vec<u8>)> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.retain(|_, v| now.duration_since(v.created_at) < DELIVERY_TTL);
        let matches = g.get(id).is_some_and(|v| v.owner_actor == actor);
        if !matches {
            return None;
        }
        g.remove(id).map(|v| (v.filename, v.content_type, v.bytes))
    }
}
