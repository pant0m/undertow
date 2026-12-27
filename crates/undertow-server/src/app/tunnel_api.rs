use std::net::{IpAddr, SocketAddr};

use crate::config::{BackwardServiceInfo, ForwardServiceInfo, NodeStatusReport, SocksServiceInfo};
use crate::services::allowlist::AllowlistEntryView;
use crate::services::desired_tunnels::DesiredTunnelView;
use crate::services::session::InteractiveSessionHandle;
use crate::services::{backward, forward, session, socks};

use super::{load_ssh_certificate, Controller};

impl Controller {
    pub async fn socks_start(
        &self,
        node_uuid: &str,
        bind_spec: &str,
        username: &str,
        password: &str,
    ) -> anyhow::Result<SocketAddr> {
        self.socks_start_with_meta(node_uuid, bind_spec, username, password, "", true)
            .await
            .map(|(addr, _)| addr)
    }

    pub async fn socks_start_with_meta(
        &self,
        node_uuid: &str,
        bind_spec: &str,
        username: &str,
        password: &str,
        name: &str,
        auto_restore: bool,
    ) -> anyhow::Result<(SocketAddr, String)> {
        let addr = socks::start_socks(&self.inner, node_uuid, bind_spec, username, password).await?;
        let id = self.inner.desired_tunnels.record_socks(
            node_uuid,
            &addr.to_string(),
            username,
            password,
            name,
            auto_restore,
        );
        self.inner.bump_epoch();
        Ok((addr, id))
    }

    pub async fn socks_stop(&self, node_uuid: &str) -> anyhow::Result<bool> {
        let stopped = socks::stop_socks(&self.inner, node_uuid).await?;
        self.inner.desired_tunnels.remove_socks(node_uuid);
        self.inner.bump_epoch();
        Ok(stopped)
    }

    pub async fn shell_start(&self, node_uuid: &str) -> anyhow::Result<InteractiveSessionHandle> {
        session::start_shell(&self.inner, node_uuid).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn ssh_start(
        &self,
        node_uuid: &str,
        method: u16,
        addr: &str,
        username: &str,
        password: &str,
        key_path: Option<&str>,
    ) -> anyhow::Result<InteractiveSessionHandle> {
        let certificate = load_ssh_certificate(method, key_path, "ssh").await?;
        session::start_ssh(
            &self.inner,
            node_uuid,
            method,
            addr,
            username,
            password,
            certificate,
        )
        .await
    }

    pub fn socks_info(&self, node_uuid: &str) -> Option<SocksServiceInfo> {
        self.inner.socks.info(node_uuid)
    }

    pub fn all_socks_services(&self) -> Vec<SocksServiceInfo> {
        self.inner.socks.all_info()
    }

    pub async fn forward_start(
        &self,
        node_uuid: &str,
        local_bind_spec: &str,
        remote_addr: &str,
    ) -> anyhow::Result<SocketAddr> {
        self.forward_start_with_meta(node_uuid, local_bind_spec, remote_addr, "", true)
            .await
            .map(|(addr, _)| addr)
    }

    pub async fn forward_start_with_meta(
        &self,
        node_uuid: &str,
        local_bind_spec: &str,
        remote_addr: &str,
        name: &str,
        auto_restore: bool,
    ) -> anyhow::Result<(SocketAddr, String)> {
        let addr =
            forward::start_forward(&self.inner, node_uuid, local_bind_spec, remote_addr).await?;
        let id = self.inner.desired_tunnels.record_forward(
            node_uuid,
            &addr.to_string(),
            remote_addr,
            name,
            auto_restore,
        );
        self.inner.bump_epoch();
        Ok((addr, id))
    }

    pub async fn forward_stop(&self, node_uuid: &str, choice: usize) -> anyhow::Result<usize> {
        let before = self.inner.forwards.info(node_uuid);
        let removed = forward::stop_forward(&self.inner, node_uuid, choice).await?;
        if choice == 0 {
            self.inner
                .desired_tunnels
                .remove_forward_matching(node_uuid, None);
        } else {
            let after: std::collections::HashSet<String> = self
                .inner
                .forwards
                .info(node_uuid)
                .into_iter()
                .map(|f| f.local_addr.to_string())
                .collect();
            for prev in before {
                let s = prev.local_addr.to_string();
                if !after.contains(&s) {
                    self.inner
                        .desired_tunnels
                        .remove_forward_matching(node_uuid, Some(&s));
                }
            }
        }
        self.inner.bump_epoch();
        Ok(removed)
    }

    pub fn forward_info(&self, node_uuid: &str) -> Vec<ForwardServiceInfo> {
        self.inner.forwards.info(node_uuid)
    }

    pub fn all_forward_services(&self) -> Vec<ForwardServiceInfo> {
        self.inner.forwards.all_info()
    }

    /// `lport` = local target port on controller machine; `rport` = port opened on remote node.
    pub async fn backward_start(
        &self,
        node_uuid: &str,
        lport: &str,
        rport: &str,
    ) -> anyhow::Result<()> {
        self.backward_start_with_meta(node_uuid, lport, rport, "", true)
            .await
            .map(|_| ())
    }

    pub async fn backward_start_with_meta(
        &self,
        node_uuid: &str,
        lport: &str,
        rport: &str,
        name: &str,
        auto_restore: bool,
    ) -> anyhow::Result<String> {
        backward::start_backward(&self.inner, node_uuid, lport, rport).await?;
        let id = self
            .inner
            .desired_tunnels
            .record_backward(node_uuid, rport, lport, name, auto_restore);
        self.inner.bump_epoch();
        Ok(id)
    }

    pub async fn backward_stop(
        &self,
        node_uuid: &str,
        choice: usize,
        rport: Option<String>,
    ) -> anyhow::Result<usize> {
        let before = self.inner.backwards.info(node_uuid);
        let removed = backward::stop_backward(&self.inner, node_uuid, choice, rport.clone()).await?;
        if choice == 0 && rport.is_none() {
            self.inner
                .desired_tunnels
                .remove_backward_matching(node_uuid, None);
        } else {
            let after: std::collections::HashSet<String> = self
                .inner
                .backwards
                .info(node_uuid)
                .into_iter()
                .map(|b| b.rport)
                .collect();
            for prev in before {
                if !after.contains(&prev.rport) {
                    self.inner
                        .desired_tunnels
                        .remove_backward_matching(node_uuid, Some(&prev.rport));
                }
            }
        }
        self.inner.bump_epoch();
        Ok(removed)
    }

    pub fn desired_tunnels(&self) -> Vec<DesiredTunnelView> {
        self.inner.desired_tunnels.list_views()
    }

    pub fn set_tunnel_auto_restore(&self, rule_id: &str, enabled: bool) -> Option<DesiredTunnelView> {
        let res = self.inner.desired_tunnels.set_auto_restore(rule_id, enabled);
        if res.is_some() {
            self.inner.bump_epoch();
        }
        res
    }

    pub fn allowlist_enforced(&self) -> bool {
        self.inner.allowlist.is_enforced()
    }

    pub fn set_allowlist_enforced(&self, enabled: bool) {
        self.inner.allowlist.set_enforced(enabled);
        self.inner.bump_epoch();
    }

    pub fn allowlist_grant(&self, ip: IpAddr, owner: &str, ttl_secs: u64) -> AllowlistEntryView {
        let entry = self.inner.allowlist.grant(ip, owner, ttl_secs);
        self.inner.bump_epoch();
        entry
    }

    pub fn allowlist_revoke(&self, ip: IpAddr) -> Option<String> {
        let prev = self.inner.allowlist.revoke_ip(ip);
        if prev.is_some() {
            self.inner.bump_epoch();
        }
        prev
    }

    pub fn allowlist_check(&self, ip: IpAddr) -> Option<AllowlistEntryView> {
        self.inner.allowlist.check_ip(ip)
    }

    pub fn allowlist_list(&self) -> Vec<AllowlistEntryView> {
        self.inner.allowlist.list()
    }

    pub fn backward_info(&self, node_uuid: &str) -> Vec<BackwardServiceInfo> {
        self.inner.backwards.info(node_uuid)
    }

    pub fn all_backward_services(&self) -> Vec<BackwardServiceInfo> {
        self.inner.backwards.all_info()
    }

    pub fn node_status(&self, node_uuid: &str) -> NodeStatusReport {
        NodeStatusReport {
            socks: self.socks_info(node_uuid),
            forwards: self.forward_info(node_uuid),
            backwards: self.backward_info(node_uuid),
        }
    }

    pub fn active_stream_counts(&self) -> (usize, usize, usize) {
        (
            self.inner.socks_tcp_mux.active_count(),
            self.inner.forward_mux.active_count(),
            self.inner.backward_mux.active_count(),
        )
    }
}
