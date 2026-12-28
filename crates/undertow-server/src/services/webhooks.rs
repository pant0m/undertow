//! Multi-channel alert webhook dispatcher (Feishu, DingTalk, Telegram, Slack, Generic JSON)
//! with hard SSRF defenses (DNS resolution validation + IP-pinned dialing + no redirects),
//! per-event cooldown debouncing, and AEAD-encrypted `0600` persistence.

mod deliver;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use undertow_transport::{
    chacha_open_random_nonce, chacha_seal_random_nonce, fill_random, hkdf_sha256,
    validate_private_file, write_private_file, IdentityKeyPair,
};
use zeroize::Zeroizing;

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::services::telemetry::TelemetryRegistry;

pub(crate) use deliver::parse_url_parts;
pub use deliver::redact_webhook_url;
use deliver::{deliver_once, parse_and_validate_url};

const WEBHOOKS_STATE_VERSION: u32 = 1;
const MAX_WEBHOOKS: usize = 32;
const QUEUE_CAPACITY: usize = 64;
const DEFAULT_COOLDOWN_SECS: u64 = 30;
const MAX_COOLDOWN_SECS: u64 = 3600;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn default_true() -> bool {
    true
}

fn default_cooldown() -> u64 {
    DEFAULT_COOLDOWN_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookChannel {
    Generic,
    Feishu,
    Dingtalk,
    Telegram,
    Slack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEventKind {
    NodeOffline,
    NodeReonline,
    SecurityAlert,
    PoolFailover,
    QuotaExceeded,
    HaAlert,
    Test,
}

impl WebhookEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NodeOffline => "node_offline",
            Self::NodeReonline => "node_reonline",
            Self::SecurityAlert => "security_alert",
            Self::PoolFailover => "pool_failover",
            Self::QuotaExceeded => "quota_exceeded",
            Self::HaAlert => "ha_alert",
            Self::Test => "test",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::NodeOffline | Self::SecurityAlert | Self::PoolFailover | Self::HaAlert => "page",
            Self::NodeReonline | Self::QuotaExceeded | Self::Test => "ticket",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateWebhookSpec {
    #[serde(default)]
    pub name: String,
    pub channel: WebhookChannel,
    pub url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub events: Vec<WebhookEventKind>,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatchWebhookSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub events: Option<Vec<WebhookEventKind>>,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
}

/// Sanitized, secret-free JSON view (URL tokens/query params and signing secrets are NEVER exposed).
#[derive(Debug, Clone, Serialize)]
pub struct WebhookView {
    pub id: String,
    pub name: String,
    pub channel: WebhookChannel,
    pub url_redacted: String,
    pub has_secret: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub chat_id: String,
    pub events: Vec<WebhookEventKind>,
    pub cooldown_secs: u64,
    pub enabled: bool,
    pub sent_ok: u64,
    pub sent_err: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sent_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookDeliveryResult {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredWebhook {
    pub id: String,
    pub name: String,
    pub channel: WebhookChannel,
    pub url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub chat_id: String,
    pub events: Vec<WebhookEventKind>,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedWebhooks {
    version: u32,
    items: Vec<StoredWebhook>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedWebhookFile {
    version: u32,
    ciphertext_hex: String,
}

#[derive(Default, Clone)]
struct DeliveryStats {
    sent_ok: u64,
    sent_err: u64,
    last_sent_ms: Option<u64>,
    last_status: Option<u16>,
    last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct AlertPayload {
    pub kind: WebhookEventKind,
    pub title: String,
    pub message: String,
    pub subject: Option<String>,
    pub detail: Option<String>,
    pub timestamp_unix_ms: u64,
}

struct DispatchJob {
    webhook: StoredWebhook,
    payload: AlertPayload,
}

struct WebhookState {
    items: Vec<StoredWebhook>,
    stats: HashMap<String, DeliveryStats>,
    cooldowns: HashMap<(String, WebhookEventKind), Instant>,
    load_error: Option<String>,
}

/// Cohesive owner of alert webhooks, SSRF-safe delivery queue, and encrypted persistence.
pub struct WebhookRegistry {
    state_path: Option<PathBuf>,
    aead_key: Zeroizing<[u8; 32]>,
    allow_private_for_test: bool,
    telemetry: Arc<TelemetryRegistry>,
    state: Mutex<WebhookState>,
    tx: Mutex<Option<mpsc::Sender<DispatchJob>>>,
}

impl WebhookRegistry {
    pub fn open(
        server_identity: &IdentityKeyPair,
        state_path: Option<PathBuf>,
        telemetry: Arc<TelemetryRegistry>,
        allow_private_for_test: bool,
    ) -> Self {
        let aead_key = derive_webhook_aead_key(server_identity);
        let (items, load_error) = match &state_path {
            Some(path) if path.exists() => match load_encrypted(path, &aead_key) {
                Ok(list) => (list, None),
                Err(e) => (
                    Vec::new(),
                    Some(format!("webhooks state load failed (fail-closed): {e}")),
                ),
            },
            _ => (Vec::new(), None),
        };
        Self {
            state_path,
            aead_key,
            allow_private_for_test,
            telemetry,
            state: Mutex::new(WebhookState {
                items,
                stats: HashMap::new(),
                cooldowns: HashMap::new(),
                load_error,
            }),
            tx: Mutex::new(None),
        }
    }

    pub fn load_error(&self) -> Option<String> {
        self.state.lock().unwrap().load_error.clone()
    }

    pub fn list_views(&self) -> Vec<WebhookView> {
        let g = self.state.lock().unwrap();
        g.items
            .iter()
            .map(|w| to_view(w, g.stats.get(&w.id)))
            .collect()
    }

    pub(crate) fn export_stored(&self) -> Vec<StoredWebhook> {
        self.state.lock().unwrap().items.clone()
    }

    pub(crate) fn validate_import_stored(&self, items: &[StoredWebhook]) -> Result<()> {
        for w in items.iter().take(MAX_WEBHOOKS) {
            validate_spec(
                w.channel,
                &w.url,
                &w.chat_id,
                &w.events,
                self.allow_private_for_test,
            )?;
        }
        Ok(())
    }

    pub(crate) fn import_stored(&self, items: Vec<StoredWebhook>) -> Result<()> {
        let mut bounded = items;
        bounded.truncate(MAX_WEBHOOKS);
        for w in &mut bounded {
            w.url = w.url.trim().to_string();
            w.chat_id = w.chat_id.trim().to_string();
            w.cooldown_secs = w.cooldown_secs.min(MAX_COOLDOWN_SECS);
            validate_spec(
                w.channel,
                &w.url,
                &w.chat_id,
                &w.events,
                self.allow_private_for_test,
            )?;
        }
        let mut g = self.state.lock().unwrap();
        self.persist_locked(&bounded)?;
        let keep_ids: HashSet<String> = bounded.iter().map(|w| w.id.clone()).collect();
        g.stats.retain(|id, _| keep_ids.contains(id));
        g.cooldowns.retain(|(id, _), _| keep_ids.contains(id));
        g.items = bounded;
        g.load_error = None;
        Ok(())
    }

    pub fn create(&self, spec: CreateWebhookSpec) -> Result<WebhookView> {
        validate_spec(
            spec.channel,
            &spec.url,
            &spec.chat_id,
            &spec.events,
            self.allow_private_for_test,
        )?;
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("webhooks state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        if g.items.len() >= MAX_WEBHOOKS {
            bail!("maximum webhooks ({MAX_WEBHOOKS}) reached");
        }
        let mut id_raw = [0u8; 6];
        fill_random(&mut id_raw).map_err(|e| anyhow::anyhow!("csprng failed: {e}"))?;
        let id = format!("wh_{}", hex::encode(id_raw));
        let name = if spec.name.trim().is_empty() {
            format!("{:?}-alert", spec.channel)
        } else {
            spec.name.trim().chars().take(64).collect()
        };
        let events = normalize_events(spec.events);
        let stored = StoredWebhook {
            id: id.clone(),
            name,
            channel: spec.channel,
            url: spec.url.trim().to_string(),
            secret: spec.secret,
            chat_id: spec.chat_id.trim().to_string(),
            events,
            cooldown_secs: spec.cooldown_secs.min(MAX_COOLDOWN_SECS),
            enabled: spec.enabled,
        };
        let view = to_view(&stored, None);
        let mut next_items = g.items.clone();
        next_items.push(stored);
        self.persist_locked(&next_items)?;
        g.items = next_items;
        Ok(view)
    }

    pub fn update(&self, id: &str, patch: PatchWebhookSpec) -> Result<Option<WebhookView>> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("webhooks state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        let Some(pos) = g.items.iter().position(|w| w.id == id) else {
            return Ok(None);
        };
        let mut next = g.items[pos].clone();
        if let Some(name) = patch.name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                next.name = trimmed.chars().take(64).collect();
            }
        }
        if let Some(en) = patch.enabled {
            next.enabled = en;
        }
        if let Some(evs) = patch.events {
            next.events = normalize_events(evs);
        }
        if let Some(cd) = patch.cooldown_secs {
            next.cooldown_secs = cd.min(MAX_COOLDOWN_SECS);
        }
        if let Some(url) = patch.url {
            next.url = url.trim().to_string();
        }
        if let Some(sec) = patch.secret {
            next.secret = sec;
        }
        if let Some(cid) = patch.chat_id {
            next.chat_id = cid.trim().to_string();
        }
        validate_spec(
            next.channel,
            &next.url,
            &next.chat_id,
            &next.events,
            self.allow_private_for_test,
        )?;
        let stats = g.stats.get(&next.id).cloned();
        let view = to_view(&next, stats.as_ref());
        let mut next_items = g.items.clone();
        next_items[pos] = next;
        self.persist_locked(&next_items)?;
        g.items = next_items;
        Ok(Some(view))
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        let mut g = self.state.lock().unwrap();
        if let Some(err) = &g.load_error {
            bail!("webhooks state file is corrupt/unreadable; refusing to overwrite: {err}");
        }
        let mut next_items = g.items.clone();
        let before = next_items.len();
        next_items.retain(|w| w.id != id);
        if next_items.len() == before {
            return Ok(false);
        }
        self.persist_locked(&next_items)?;
        g.items = next_items;
        g.stats.remove(id);
        g.cooldowns.retain(|(wid, _), _| wid != id);
        Ok(true)
    }

    pub fn dispatch_audit_event(&self, event: &AuditEvent) {
        let Some(payload) = classify_audit_event(event) else {
            return;
        };
        self.dispatch_payload(payload);
    }

    fn dispatch_payload(&self, payload: AlertPayload) {
        let Some(tx) = self.tx.lock().unwrap().clone() else {
            return;
        };
        let now = Instant::now();
        let targets: Vec<StoredWebhook> = {
            let mut g = self.state.lock().unwrap();
            let mut out = Vec::new();
            let items_snapshot = g.items.clone();
            for w in items_snapshot {
                if !w.enabled || !w.events.contains(&payload.kind) {
                    continue;
                }
                let key = (w.id.clone(), payload.kind);
                if w.cooldown_secs > 0 {
                    if let Some(&last) = g.cooldowns.get(&key) {
                        if now.duration_since(last) < Duration::from_secs(w.cooldown_secs) {
                            continue;
                        }
                    }
                }
                g.cooldowns.insert(key, now);
                out.push(w);
            }
            out
        };
        for webhook in targets {
            let _ = tx.try_send(DispatchJob {
                webhook,
                payload: payload.clone(),
            });
        }
    }

    pub async fn test_webhook(&self, id: &str) -> Result<Option<WebhookDeliveryResult>> {
        let webhook = {
            let g = self.state.lock().unwrap();
            g.items.iter().find(|w| w.id == id).cloned()
        };
        let Some(wh) = webhook else {
            return Ok(None);
        };
        let payload = AlertPayload {
            kind: WebhookEventKind::Test,
            title: "Undertow 告警通道测试".to_string(),
            message: format!("告警通道「{}」连通性测试成功。", wh.name),
            subject: Some(wh.id.clone()),
            detail: Some("webhook_test_fire".to_string()),
            timestamp_unix_ms: now_unix_ms(),
        };
        let res = deliver_once(&wh, &payload, self.allow_private_for_test, &self.telemetry).await;
        self.record_delivery_stat(&wh.id, &res);
        Ok(Some(res))
    }

    fn record_delivery_stat(&self, id: &str, res: &WebhookDeliveryResult) {
        let mut g = self.state.lock().unwrap();
        let entry = g.stats.entry(id.to_string()).or_default();
        if res.ok {
            entry.sent_ok = entry.sent_ok.saturating_add(1);
            entry.last_error = None;
        } else {
            entry.sent_err = entry.sent_err.saturating_add(1);
            entry.last_error = res.error.clone();
        }
        entry.last_sent_ms = Some(now_unix_ms());
        entry.last_status = res.status_code;
    }

    fn persist_locked(&self, items: &[StoredWebhook]) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let plain = serde_json::to_vec(&PersistedWebhooks {
            version: WEBHOOKS_STATE_VERSION,
            items: items.to_vec(),
        })?;
        let ct = chacha_seal_random_nonce(&plain, b"undertow-webhooks-v1", Some(&*self.aead_key))
            .map_err(|e| anyhow::anyhow!("encrypt webhooks state failed: {e}"))?;
        let env = EncryptedWebhookFile {
            version: WEBHOOKS_STATE_VERSION,
            ciphertext_hex: hex::encode(ct),
        };
        let bytes = serde_json::to_vec_pretty(&env)?;
        write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }
}

pub(crate) fn spawn_webhook_worker(
    registry: Arc<WebhookRegistry>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let (tx, mut rx) = mpsc::channel::<DispatchJob>(QUEUE_CAPACITY);
    *registry.tx.lock().unwrap() = Some(tx);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                maybe_job = rx.recv() => {
                    let Some(job) = maybe_job else { break; };
                    let res = deliver_once(
                        &job.webhook,
                        &job.payload,
                        registry.allow_private_for_test,
                        &registry.telemetry,
                    ).await;
                    registry.record_delivery_stat(&job.webhook.id, &res);
                }
            }
        }
    });
}

fn derive_webhook_aead_key(id: &IdentityKeyPair) -> Zeroizing<[u8; 32]> {
    let pkcs8 = id.to_pkcs8_hex();
    hkdf_sha256(
        b"undertow-webhooks-v1-salt",
        pkcs8.as_bytes(),
        b"undertow-webhooks-aead-key",
    )
    .expect("hkdf-sha256")
}

fn load_encrypted(path: &PathBuf, key: &[u8; 32]) -> Result<Vec<StoredWebhook>> {
    validate_private_file(path).map_err(anyhow::Error::new)?;
    let raw = std::fs::read_to_string(path)?;
    let env: EncryptedWebhookFile = serde_json::from_str(&raw)?;
    if env.version != WEBHOOKS_STATE_VERSION {
        bail!("unsupported webhooks state version {}", env.version);
    }
    let ct = hex::decode(env.ciphertext_hex.trim())?;
    let plain = chacha_open_random_nonce(&ct, b"undertow-webhooks-v1", Some(key))
        .map_err(|e| anyhow::anyhow!("decrypt webhooks state failed: {e}"))?;
    let parsed: PersistedWebhooks = serde_json::from_slice(&plain)?;
    if parsed.version != WEBHOOKS_STATE_VERSION {
        bail!("unsupported webhooks payload version {}", parsed.version);
    }
    Ok(parsed.items)
}

fn normalize_events(events: Vec<WebhookEventKind>) -> Vec<WebhookEventKind> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for ev in events {
        if ev != WebhookEventKind::Test && seen.insert(ev) {
            out.push(ev);
        }
    }
    if out.is_empty() {
        out.extend([
            WebhookEventKind::NodeOffline,
            WebhookEventKind::SecurityAlert,
            WebhookEventKind::PoolFailover,
            WebhookEventKind::QuotaExceeded,
            WebhookEventKind::HaAlert,
        ]);
    }
    out
}

fn validate_spec(
    channel: WebhookChannel,
    url: &str,
    chat_id: &str,
    events: &[WebhookEventKind],
    allow_private_for_test: bool,
) -> Result<()> {
    let _ = parse_and_validate_url(url, allow_private_for_test)?;
    if channel == WebhookChannel::Telegram && chat_id.trim().is_empty() {
        bail!("Telegram webhook requires non-empty chat_id");
    }
    if events.len() > 16 {
        bail!("too many webhook event subscriptions");
    }
    Ok(())
}

fn classify_audit_event(ev: &AuditEvent) -> Option<AlertPayload> {
    let detail = ev.detail.as_deref().unwrap_or("");
    let (kind, title) = if detail.contains("quota_exceeded") {
        (WebhookEventKind::QuotaExceeded, "代理租户配额已耗尽")
    } else if detail.contains("pool_failover") {
        (WebhookEventKind::PoolFailover, "代理池触发故障转移")
    } else if detail.starts_with("ha_") {
        (WebhookEventKind::HaAlert, "控制端 HA 主备状态告警")
    } else {
        match ev.action {
            AuditAction::NodeOffline => (WebhookEventKind::NodeOffline, "节点离线告警"),
            AuditAction::NodeReonline => (WebhookEventKind::NodeReonline, "节点重连恢复"),
            AuditAction::ControlAccessRejected
            | AuditAction::PolicyDenied
            | AuditAction::NodeRevoked => (WebhookEventKind::SecurityAlert, "安全拦截或身份吊销"),
            _ if ev.outcome == AuditOutcome::Denied => {
                (WebhookEventKind::SecurityAlert, "安全策略拒绝访问")
            }
            _ => return None,
        }
    };
    let subj = ev.subject_id.as_deref().unwrap_or("system");
    let message = format!(
        "[Undertow][{}] {title} | 目标: {subj}{}",
        kind.severity().to_uppercase(),
        if detail.is_empty() {
            String::new()
        } else {
            format!(" | 详情: {detail}")
        }
    );
    Some(AlertPayload {
        kind,
        title: title.to_string(),
        message,
        subject: ev.subject_id.clone(),
        detail: ev.detail.clone(),
        timestamp_unix_ms: ev.timestamp_unix_ms,
    })
}

fn to_view(w: &StoredWebhook, stats: Option<&DeliveryStats>) -> WebhookView {
    let st = stats.cloned().unwrap_or_default();
    WebhookView {
        id: w.id.clone(),
        name: w.name.clone(),
        channel: w.channel,
        url_redacted: redact_webhook_url(&w.url),
        has_secret: !w.secret.is_empty(),
        chat_id: w.chat_id.clone(),
        events: w.events.clone(),
        cooldown_secs: w.cooldown_secs,
        enabled: w.enabled,
        sent_ok: st.sent_ok,
        sent_err: st.sent_err,
        last_sent_ms: st.last_sent_ms,
        last_status: st.last_status,
        last_error: st.last_error,
    }
}
