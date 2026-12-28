//! Controller delegation facade and lifecycle helpers for P2 capabilities:
//! - Observability (Prometheus `/metrics`, telemetry series, Webhook alerting)
//! - Multi-tenant proxy accounts & quotas
//! - HA Controller primary/standby live state synchronization & promotion

use std::path::PathBuf;
use std::sync::Arc;

use undertow_transport::{read_private_secret, IdentityKeyPair};
use zeroize::Zeroizing;

use crate::app::{Controller, ControllerInner};
use crate::cli::CliArgs;
use crate::config::ControllerConfig;
use crate::services::ha_sync::{
    HaConfig, HaRole, HaStatusView, HaSyncApplySummary, HaSyncBundle, HaSyncManager,
};
use crate::services::proxy_accounts::{
    CreateProxyAccountSpec, PatchProxyAccountSpec, ProxyAccountRegistry, ProxyAccountView,
};
use crate::services::telemetry::{TelemetryRegistry, TelemetrySeriesView};
use crate::services::webhooks::{
    CreateWebhookSpec, PatchWebhookSpec, WebhookDeliveryResult, WebhookRegistry, WebhookView,
};

pub(crate) struct P2Registries {
    pub telemetry: Arc<TelemetryRegistry>,
    pub webhooks: Arc<WebhookRegistry>,
    pub proxy_accounts: Arc<ProxyAccountRegistry>,
    pub ha_sync: Arc<HaSyncManager>,
}

impl P2Registries {
    pub(crate) fn open(
        identity: &IdentityKeyPair,
        webhooks_state_path: Option<PathBuf>,
        accounts_state_path: Option<PathBuf>,
        allow_private_webhooks_for_test: bool,
        ha_cfg: HaConfig,
    ) -> Self {
        let ha_state_path = webhooks_state_path.as_ref().map(|p| {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "server.webhooks_state.json".to_string());
            let next_name = name
                .strip_suffix("webhooks_state.json")
                .map(|prefix| format!("{prefix}ha_state.json"))
                .unwrap_or_else(|| "ha_state.json".to_string());
            p.with_file_name(next_name)
        });
        let telemetry = Arc::new(TelemetryRegistry::default());
        let webhooks = Arc::new(WebhookRegistry::open(
            identity,
            webhooks_state_path,
            telemetry.clone(),
            allow_private_webhooks_for_test,
        ));
        let proxy_accounts = Arc::new(ProxyAccountRegistry::open(
            identity,
            accounts_state_path,
            telemetry.clone(),
        ));
        let ha_sync = Arc::new(HaSyncManager::new(identity, ha_cfg, ha_state_path));
        Self {
            telemetry,
            webhooks,
            proxy_accounts,
            ha_sync,
        }
    }
}

pub(crate) fn spawn_p2_background_tasks(inner: Arc<ControllerInner>) {
    crate::services::telemetry::spawn_telemetry_sampler(inner.clone());
    crate::services::webhooks::spawn_webhook_worker(
        inner.webhooks.clone(),
        inner.subscribe_shutdown(),
    );
    crate::services::proxy_accounts::spawn_usage_flusher(
        inner.proxy_accounts.clone(),
        inner.subscribe_shutdown(),
    );
    crate::services::ha_sync::spawn_ha_sync_worker(inner);
}

pub fn apply_server_ha_config(config: &mut ControllerConfig, args: &CliArgs) -> anyhow::Result<()> {
    let role = HaRole::parse_str(&args.ha_role)?;
    let sync_token = match args.ha_sync_token_file.as_deref() {
        Some(p) => {
            let tok = read_private_secret(p).map_err(anyhow::Error::new)?;
            anyhow::ensure!(
                !tok.trim().is_empty(),
                "--ha-sync-token-file {} is empty",
                p.display()
            );
            Some(Zeroizing::new(tok.trim().to_string()))
        }
        None => None,
    };
    if role == HaRole::Standby {
        config.fleet_read_only = true;
    }
    config.ha = HaConfig {
        role,
        primary_url: args.ha_primary_url.clone(),
        sync_token,
        sync_interval_secs: args.ha_sync_interval.clamp(1, 300),
        tls_pin_sha256: args.ha_tls_pin_sha256.clone(),
        auto_promote_after_failures: args.ha_auto_promote,
    };
    Ok(())
}

impl Controller {
    pub fn render_prometheus_metrics(&self) -> String {
        self.inner.telemetry.render_prometheus(&self.inner)
    }

    pub fn telemetry_series(&self) -> TelemetrySeriesView {
        self.inner.telemetry.series_view(&self.inner)
    }

    pub fn sample_telemetry_now(&self) {
        self.inner.telemetry.sample_now(&self.inner);
    }

    pub fn list_webhooks(&self) -> Vec<WebhookView> {
        self.inner.webhooks.list_views()
    }

    pub fn webhooks_load_error(&self) -> Option<String> {
        self.inner.webhooks.load_error()
    }

    pub fn create_webhook(&self, spec: CreateWebhookSpec) -> anyhow::Result<WebhookView> {
        self.inner.webhooks.create(spec)
    }

    pub fn update_webhook(
        &self,
        id: &str,
        patch: PatchWebhookSpec,
    ) -> anyhow::Result<Option<WebhookView>> {
        self.inner.webhooks.update(id, patch)
    }

    pub fn delete_webhook(&self, id: &str) -> anyhow::Result<bool> {
        self.inner.webhooks.delete(id)
    }

    pub async fn test_webhook(&self, id: &str) -> anyhow::Result<Option<WebhookDeliveryResult>> {
        self.inner.webhooks.test_webhook(id).await
    }

    pub fn list_proxy_accounts(&self) -> Vec<ProxyAccountView> {
        self.inner.proxy_accounts.list_views()
    }

    pub fn proxy_accounts_require_auth(&self) -> bool {
        self.inner.proxy_accounts.require_auth()
    }

    pub fn proxy_accounts_load_error(&self) -> Option<String> {
        self.inner.proxy_accounts.load_error()
    }

    pub fn create_proxy_account(
        &self,
        spec: CreateProxyAccountSpec,
    ) -> anyhow::Result<(ProxyAccountView, Option<String>)> {
        self.inner.proxy_accounts.create(spec)
    }

    pub fn update_proxy_account(
        &self,
        id: &str,
        patch: PatchProxyAccountSpec,
    ) -> anyhow::Result<Option<ProxyAccountView>> {
        self.inner.proxy_accounts.update(id, patch)
    }

    pub fn delete_proxy_account(&self, id: &str) -> anyhow::Result<bool> {
        self.inner.proxy_accounts.delete(id)
    }

    pub fn reset_proxy_account_usage(&self, id: &str) -> anyhow::Result<Option<ProxyAccountView>> {
        self.inner.proxy_accounts.reset_usage(id)
    }

    pub fn set_proxy_accounts_require_auth(&self, require_auth: bool) -> anyhow::Result<()> {
        self.inner.proxy_accounts.set_require_auth(require_auth)
    }

    pub fn ha_role(&self) -> HaRole {
        self.inner.ha_sync.role()
    }

    pub fn ha_status(&self) -> HaStatusView {
        self.inner.ha_sync.status_view(&self.inner)
    }

    pub fn export_ha_bundle(&self) -> anyhow::Result<HaSyncBundle> {
        self.inner.ha_sync.export_bundle(&self.inner)
    }

    pub fn apply_ha_bundle(&self, bundle: &HaSyncBundle) -> anyhow::Result<HaSyncApplySummary> {
        self.inner.ha_sync.apply_bundle(&self.inner, bundle)
    }

    pub async fn ha_sync_once(&self) -> anyhow::Result<HaSyncApplySummary> {
        self.inner.ha_sync.sync_once(&self.inner).await
    }

    pub fn promote_ha_to_primary(&self, trigger: &str) -> anyhow::Result<HaStatusView> {
        self.inner.ha_sync.promote_to_primary(&self.inner, trigger)
    }
}
