use std::net::{IpAddr, SocketAddr};

use crate::config::{BackwardServiceInfo, ForwardServiceInfo, NodeStatusReport, SocksServiceInfo};
use crate::services::allowlist::{AllowlistEntryView, AllowlistUserStatsView};
use crate::services::desired_cascades::{self, DesiredCascadeKind, DesiredCascadeView};
use crate::services::desired_tunnels::DesiredTunnelView;
use crate::services::listeners::{
    ActiveDialSpec, ActiveDialView, ListenerSpec, ServerListenerView,
};
use crate::services::proxy_acl::{ProxyAclPolicy, ProxyAclView};
use crate::services::proxy_pool::{ProxyPoolSpec, ProxyPoolView};
use crate::services::session::InteractiveSessionHandle;
use crate::services::tun::{TunInterfaceSpec, TunInterfaceView, TunRouteSpec, TunRouteView};
use crate::services::{backward, forward, listeners, proxy_pool, session, socks, tun};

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
        self.socks_start_with_ttl(
            node_uuid,
            bind_spec,
            username,
            password,
            name,
            auto_restore,
            None,
        )
        .await
        .map(|(addr, id, _)| (addr, id))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn socks_start_with_ttl(
        &self,
        node_uuid: &str,
        bind_spec: &str,
        username: &str,
        password: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<(SocketAddr, String, Option<u64>)> {
        let addr =
            socks::start_socks(&self.inner, node_uuid, bind_spec, username, password).await?;
        let (id, eff_ttl) = self.inner.desired_tunnels.record_socks_with_ttl(
            node_uuid,
            &addr.to_string(),
            username,
            password,
            name,
            auto_restore,
            ttl_secs,
        );
        self.inner.bump_epoch();
        Ok((addr, id, eff_ttl))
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
        self.forward_start_with_ttl(
            node_uuid,
            local_bind_spec,
            remote_addr,
            name,
            auto_restore,
            None,
        )
        .await
        .map(|(addr, id, _)| (addr, id))
    }

    pub async fn forward_start_with_ttl(
        &self,
        node_uuid: &str,
        local_bind_spec: &str,
        remote_addr: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<(SocketAddr, String, Option<u64>)> {
        let addr =
            forward::start_forward(&self.inner, node_uuid, local_bind_spec, remote_addr).await?;
        let (id, eff_ttl) = self.inner.desired_tunnels.record_forward_with_ttl(
            node_uuid,
            &addr.to_string(),
            remote_addr,
            name,
            auto_restore,
            ttl_secs,
        );
        self.inner.bump_epoch();
        Ok((addr, id, eff_ttl))
    }

    pub async fn forward_stop(&self, node_uuid: &str, choice: usize) -> anyhow::Result<usize> {
        self.forward_stop_verified(node_uuid, choice, None).await
    }

    pub async fn forward_stop_verified(
        &self,
        node_uuid: &str,
        choice: usize,
        expected_addr: Option<&str>,
    ) -> anyhow::Result<usize> {
        let before = self.inner.forwards.info(node_uuid);
        let removed =
            forward::stop_forward_verified(&self.inner, node_uuid, choice, expected_addr).await?;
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
        self.backward_start_with_ttl(node_uuid, lport, rport, name, auto_restore, None)
            .await
            .map(|(id, _)| id)
    }

    pub async fn backward_start_with_ttl(
        &self,
        node_uuid: &str,
        lport: &str,
        rport: &str,
        name: &str,
        auto_restore: bool,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<(String, Option<u64>)> {
        backward::start_backward(&self.inner, node_uuid, lport, rport).await?;
        let (id, eff_ttl) = self.inner.desired_tunnels.record_backward_with_ttl(
            node_uuid,
            rport,
            lport,
            name,
            auto_restore,
            ttl_secs,
        );
        self.inner.bump_epoch();
        Ok((id, eff_ttl))
    }

    pub async fn backward_stop(
        &self,
        node_uuid: &str,
        choice: usize,
        rport: Option<String>,
    ) -> anyhow::Result<usize> {
        let before = self.inner.backwards.info(node_uuid);
        let removed =
            backward::stop_backward(&self.inner, node_uuid, choice, rport.clone()).await?;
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

    pub fn set_tunnel_auto_restore(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> anyhow::Result<Option<DesiredTunnelView>> {
        let res = self
            .inner
            .desired_tunnels
            .set_auto_restore(rule_id, enabled)?;
        if res.is_some() {
            self.inner.bump_epoch();
        }
        Ok(res)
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

    pub fn allowlist_user_stats(&self) -> Vec<AllowlistUserStatsView> {
        self.inner.allowlist.user_stats()
    }

    pub fn proxy_acl_view(&self) -> ProxyAclView {
        self.inner.proxy_acl.view()
    }

    pub async fn create_proxy_pool(&self, spec: ProxyPoolSpec) -> anyhow::Result<ProxyPoolView> {
        proxy_pool::create_pool(&self.inner, spec).await
    }

    pub async fn stop_proxy_pool(&self, pool_id: &str) -> anyhow::Result<bool> {
        proxy_pool::stop_pool(&self.inner, pool_id).await
    }

    pub fn list_proxy_pools(&self) -> Vec<ProxyPoolView> {
        self.inner.proxy_pools.list_views(&self.inner)
    }

    pub fn proxy_pools_load_error(&self) -> Option<String> {
        self.inner.proxy_pools.load_error()
    }

    pub async fn create_tun(&self, spec: TunInterfaceSpec) -> anyhow::Result<TunInterfaceView> {
        tun::create_os_tun(&self.inner, spec).await
    }

    #[cfg(feature = "tun")]
    pub async fn create_virtual_tun(
        &self,
        spec: TunInterfaceSpec,
        bridge: tun::PacketBridge,
    ) -> anyhow::Result<TunInterfaceView> {
        tun::create_virtual_tun(&self.inner, spec, bridge).await
    }

    pub async fn delete_tun(&self, name: &str) -> anyhow::Result<bool> {
        tun::delete_tun(&self.inner, name).await
    }

    pub fn list_tun_interfaces(&self) -> Vec<TunInterfaceView> {
        self.inner.tun.list_views()
    }

    pub fn add_tun_route(
        &self,
        iface_name: &str,
        spec: TunRouteSpec,
    ) -> anyhow::Result<TunRouteView> {
        let view = self.inner.tun.add_route(iface_name, spec)?;
        self.inner.bump_epoch();
        Ok(view)
    }

    pub fn remove_tun_route(&self, iface_name: &str, route_id: &str) -> anyhow::Result<bool> {
        let removed = self.inner.tun.remove_route(iface_name, route_id)?;
        if removed {
            self.inner.bump_epoch();
        }
        Ok(removed)
    }

    pub fn update_proxy_acl(
        &self,
        policy: ProxyAclPolicy,
        expected_version: Option<u64>,
    ) -> anyhow::Result<ProxyAclView> {
        let view = self.inner.proxy_acl.update(policy, expected_version)?;
        self.inner.bump_epoch();
        Ok(view)
    }

    pub fn node_rtt(&self, node_uuid: &str) -> (Option<u64>, u64) {
        self.inner.rtt.snapshot(node_uuid)
    }

    pub async fn add_listener(&self, spec: ListenerSpec) -> anyhow::Result<ServerListenerView> {
        listeners::add_listener(&self.inner, spec).await
    }

    pub async fn remove_listener(&self, id: &str) -> anyhow::Result<bool> {
        listeners::remove_listener(&self.inner, id).await
    }

    pub fn list_listeners(&self) -> Vec<ServerListenerView> {
        self.inner.listeners.list_listeners()
    }

    pub async fn add_active_dial(&self, spec: ActiveDialSpec) -> anyhow::Result<ActiveDialView> {
        listeners::add_active_dial(&self.inner, spec).await
    }

    pub async fn remove_active_dial(&self, id: &str) -> anyhow::Result<bool> {
        listeners::remove_active_dial(&self.inner, id).await
    }

    pub fn list_active_dials(&self) -> Vec<ActiveDialView> {
        self.inner.listeners.list_active_dials()
    }

    pub fn listeners_load_error(&self) -> Option<String> {
        self.inner.listeners.load_error()
    }

    pub async fn listen(&self, node_uuid: &str, method: u16, addr: &str) -> anyhow::Result<()> {
        self.listen_with_auto(node_uuid, method, addr, false)
            .await
            .map(|_| ())
    }

    pub async fn listen_with_auto(
        &self,
        node_uuid: &str,
        method: u16,
        addr: &str,
        auto_restore: bool,
    ) -> anyhow::Result<Option<String>> {
        let final_addr =
            desired_cascades::send_listen_to_node(&self.inner, node_uuid, method, addr).await?;
        let rule_id = if auto_restore && method == 0 && !final_addr.is_empty() {
            let id = self.inner.desired_cascades.record_rule(
                node_uuid,
                DesiredCascadeKind::Listen,
                &final_addr,
                true,
                None,
            )?;
            self.inner.bump_epoch();
            Some(id)
        } else {
            None
        };
        Ok(rule_id)
    }

    pub async fn connect_node(&self, node_uuid: &str, addr: &str) -> anyhow::Result<()> {
        self.connect_node_with_auto(node_uuid, addr, false)
            .await
            .map(|_| ())
    }

    pub async fn connect_node_with_auto(
        &self,
        node_uuid: &str,
        addr: &str,
        auto_restore: bool,
    ) -> anyhow::Result<Option<String>> {
        let normal = desired_cascades::send_connect_to_node(&self.inner, node_uuid, addr).await?;
        let matched_child = self
            .inner
            .topology_snapshot()
            .iter_nodes()
            .find(|n| n.parent_uuid == node_uuid && n.current_ip == normal)
            .map(|n| n.uuid.clone());
        if let Some(ref cu) = matched_child {
            self.inner
                .desired_cascades
                .note_child_attached(node_uuid, cu, &normal);
        }
        let rule_id = if auto_restore {
            let id = self.inner.desired_cascades.record_rule(
                node_uuid,
                DesiredCascadeKind::Connect,
                &normal,
                true,
                matched_child,
            )?;
            self.inner.bump_epoch();
            Some(id)
        } else {
            None
        };
        Ok(rule_id)
    }

    pub fn desired_cascades(&self) -> Vec<DesiredCascadeView> {
        self.inner.desired_cascades.list_views()
    }

    pub fn remove_desired_cascade(&self, rule_id: &str) -> anyhow::Result<bool> {
        let removed = self.inner.desired_cascades.remove_rule(rule_id)?;
        if removed {
            self.inner.bump_epoch();
        }
        Ok(removed)
    }

    pub fn cascades_load_error(&self) -> Option<String> {
        self.inner.desired_cascades.load_error()
    }

    pub fn subscribe_epoch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.subscribe_epoch()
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
