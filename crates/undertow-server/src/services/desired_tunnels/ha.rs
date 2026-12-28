//! HA state export/import helpers for `DesiredTunnelRegistry`.

use anyhow::{bail, Result};

use super::{
    now_ms, DesiredTunnelRegistry, RuleEntry, StoredTunnelFile, TunnelRestoreStatus,
    MAX_DESIRED_RULES, TUNNELS_STATE_VERSION,
};

impl DesiredTunnelRegistry {
    pub(crate) fn export_ha_json(&self) -> Result<String> {
        let g = self.inner.lock().unwrap();
        let rules = g
            .rules
            .iter()
            .filter(|e| e.stored.auto_restore)
            .map(|e| e.stored.clone())
            .collect();
        Ok(serde_json::to_string(&StoredTunnelFile {
            version: TUNNELS_STATE_VERSION,
            rules,
        })?)
    }

    pub(crate) fn import_ha_json(&self, raw: &str) -> Result<usize> {
        let doc: StoredTunnelFile = serde_json::from_str(raw)?;
        if doc.version != TUNNELS_STATE_VERSION {
            bail!("unsupported desired tunnels HA payload version {}", doc.version);
        }
        let now = now_ms();
        let mut g = self.inner.lock().unwrap();
        let mut next = Vec::new();
        for r in doc.rules.into_iter().take(MAX_DESIRED_RULES) {
            if r.expires_at_ms.is_some_and(|exp| exp <= now) || !r.auto_restore {
                continue;
            }
            next.push(RuleEntry {
                stored: r,
                status: TunnelRestoreStatus::WaitingNode,
            });
        }
        let count = next.len();
        g.rules = next;
        self.persist_locked(&g.rules);
        Ok(count)
    }
}
