//! Multi-tenant proxy authentication & admission decision engine shared by single-node
//! SOCKS5/HTTP proxies and multi-node proxy pools.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use base64::Engine as _;
use undertow_transport::{constant_time_eq, hmac_sha256, verify_pbkdf2_hmac_sha256};

use crate::audit::{AuditAction, AuditEvent, AuditOutcome};
use crate::app::ControllerInner;
use crate::services::telemetry::AccountDenyReason;

use super::{
    now_unix_ms, ProxyAccountLease, ProxyAccountRegistry, AUTH_CACHE_MAX,
};

pub(crate) enum ProxyAuthOutcome {
    StaticOrAnonymous,
    Tenant(ProxyAccountLease),
    AuthRequired,
    Denied(&'static str),
}

/// Extracts `(username, password)` from an HTTP `Proxy-Authorization: Basic ...` header.
pub(crate) fn extract_basic_creds(header_val: Option<&str>) -> Option<(String, String)> {
    let raw = header_val?.trim();
    let mut parts = raw.splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let b64 = parts.next()?.trim();
    if !scheme.eq_ignore_ascii_case("basic") || b64.is_empty() || b64.len() > 1024 {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (u, p) = s.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

impl ProxyAccountRegistry {
    /// Evaluates proxy authentication against static listener/pool credentials AND the
    /// multi-tenant `ProxyAccountRegistry`, enforcing enabled/expiry/scope/quota/concurrency.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn authenticate_connection(
        self: &Arc<Self>,
        inner: &ControllerInner,
        static_user: &str,
        static_pass: &str,
        provided: Option<(&str, &str)>,
        node_uuid: Option<&str>,
        pool_id: Option<&str>,
        pool_members: &[String],
    ) -> ProxyAuthOutcome {
        let has_static = !static_user.is_empty() || !static_pass.is_empty();
        let require_acct = self.require_auth();

        let Some((u, p)) = provided else {
            if has_static || require_acct {
                return ProxyAuthOutcome::AuthRequired;
            }
            return ProxyAuthOutcome::StaticOrAnonymous;
        };

        // 1. Static listener/pool credentials still work when configured.
        if has_static
            && constant_time_eq(u.as_bytes(), static_user.as_bytes())
            && constant_time_eq(p.as_bytes(), static_pass.as_bytes())
        {
            return ProxyAuthOutcome::StaticOrAnonymous;
        }

        // 2. Lookup multi-tenant proxy account.
        let snapshot = {
            let g = self.state.lock().unwrap();
            let Some(id) = g.by_username.get(u) else {
                self.telemetry.record_account_deny(AccountDenyReason::Auth);
                return ProxyAuthOutcome::AuthRequired;
            };
            let Some(entry) = g.by_id.get(id) else {
                self.telemetry.record_account_deny(AccountDenyReason::Auth);
                return ProxyAuthOutcome::AuthRequired;
            };
            let cache_tag = hmac_sha256(
                &*self.cache_key,
                format!("{}:{}:{}", entry.stored.id, entry.stored.salt_hex, p).as_bytes(),
            );
            let cached_ok = g.auth_cache.contains(&cache_tag);
            (
                entry.stored.id.clone(),
                entry.stored.salt_hex.clone(),
                entry.stored.hash_hex.clone(),
                entry.stored.iterations,
                entry.runtime.clone(),
                cache_tag,
                cached_ok,
            )
        };

        let (acct_id, salt_hex, hash_hex, iterations, snap_rt, cache_tag, cached_ok) = snapshot;

        // Verify password (cache hit or bounded off-thread PBKDF2-HMAC-SHA256 outside the lock!).
        let pw_ok = if cached_ok {
            true
        } else {
            let Ok(_pbkdf2_permit) = self.pbkdf2_sem.clone().try_acquire_owned() else {
                snap_rt.denied_conns.fetch_add(1, Ordering::Relaxed);
                self.telemetry.record_account_deny(AccountDenyReason::Auth);
                return ProxyAuthOutcome::Denied("proxy authentication concurrency limit reached");
            };
            let Ok(salt) = hex::decode(&salt_hex) else {
                return ProxyAuthOutcome::AuthRequired;
            };
            let Ok(hash_vec) = hex::decode(&hash_hex) else {
                return ProxyAuthOutcome::AuthRequired;
            };
            let Ok(expected): Result<[u8; 32], _> = hash_vec.try_into() else {
                return ProxyAuthOutcome::AuthRequired;
            };
            let pass_bytes = p.as_bytes().to_vec();
            tokio::task::spawn_blocking(move || {
                verify_pbkdf2_hmac_sha256(&pass_bytes, &salt, iterations, &expected)
            })
            .await
            .unwrap_or(false)
        };

        if !pw_ok {
            snap_rt.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.telemetry.record_account_deny(AccountDenyReason::Auth);
            return ProxyAuthOutcome::AuthRequired;
        }

        // Re-check live account state under lock after off-thread PBKDF2 to close TOCTOU window (P1-2).
        let (enabled, expires_at_ms, rt) = {
            let mut g = self.state.lock().unwrap();
            let Some(entry) = g.by_id.get(&acct_id) else {
                self.telemetry.record_account_deny(AccountDenyReason::Auth);
                return ProxyAuthOutcome::AuthRequired;
            };
            if entry.stored.salt_hex != salt_hex {
                // Password rotated mid-flight: force re-authentication against new hash.
                self.telemetry.record_account_deny(AccountDenyReason::Auth);
                return ProxyAuthOutcome::AuthRequired;
            }
            let enabled = entry.stored.enabled;
            let exp = entry.stored.expires_at_ms;
            let rt = entry.runtime.clone();
            if !cached_ok && enabled {
                if g.auth_cache.len() >= AUTH_CACHE_MAX {
                    g.auth_cache.clear();
                }
                g.auth_cache.insert(cache_tag);
            }
            (enabled, exp, rt)
        };

        if !enabled || rt.revoked.load(Ordering::Acquire) {
            rt.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.telemetry.record_account_deny(AccountDenyReason::Auth);
            return ProxyAuthOutcome::Denied("proxy account is disabled");
        }

        let now = now_unix_ms();
        if let Some(exp) = expires_at_ms {
            if exp > 0 && now >= exp {
                rt.denied_conns.fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .record_account_deny(AccountDenyReason::Expired);
                return ProxyAuthOutcome::Denied("proxy account has expired");
            }
        }

        if !rt.permits_entry(node_uuid, pool_id, pool_members) {
            rt.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.telemetry.record_account_deny(AccountDenyReason::Scope);
            return ProxyAuthOutcome::Denied("proxy account not permitted on this node or pool");
        }

        if rt.is_quota_exhausted() {
            rt.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.telemetry.record_account_deny(AccountDenyReason::Quota);
            if !rt.quota_alerted.swap(true, Ordering::Relaxed) {
                inner.audit_event(
                    AuditEvent::new(AuditAction::PolicyDenied, AuditOutcome::Denied)
                        .with_subject(&rt.username)
                        .with_detail(&format!(
                            "proxy_account_quota_exceeded:{}:limit={}",
                            rt.username, rt.quota_bytes
                        )),
                );
            }
            return ProxyAuthOutcome::Denied("proxy account traffic quota exceeded");
        }

        let Ok(permit) = rt.sem.clone().try_acquire_owned() else {
            rt.denied_conns.fetch_add(1, Ordering::Relaxed);
            self.telemetry.record_account_deny(AccountDenyReason::Conns);
            return ProxyAuthOutcome::Denied("proxy account concurrent connection limit reached");
        };

        rt.active_conns.fetch_add(1, Ordering::Relaxed);
        rt.total_conns.fetch_add(1, Ordering::Relaxed);
        rt.last_used_ms.store(now, Ordering::Relaxed);
        ProxyAuthOutcome::Tenant(ProxyAccountLease {
            runtime: rt,
            registry: self.clone(),
            _permit: permit,
        })
    }
}
