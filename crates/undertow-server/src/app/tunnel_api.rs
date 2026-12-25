use std::net::SocketAddr;

use crate::config::{BackwardServiceInfo, ForwardServiceInfo, NodeStatusReport, SocksServiceInfo};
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
        socks::start_socks(&self.inner, node_uuid, bind_spec, username, password).await
    }

    pub async fn socks_stop(&self, node_uuid: &str) -> anyhow::Result<bool> {
        socks::stop_socks(&self.inner, node_uuid).await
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
        forward::start_forward(&self.inner, node_uuid, local_bind_spec, remote_addr).await
    }

    pub async fn forward_stop(&self, node_uuid: &str, choice: usize) -> anyhow::Result<usize> {
        forward::stop_forward(&self.inner, node_uuid, choice).await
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
        backward::start_backward(&self.inner, node_uuid, lport, rport).await
    }

    pub async fn backward_stop(
        &self,
        node_uuid: &str,
        choice: usize,
        rport: Option<String>,
    ) -> anyhow::Result<usize> {
        backward::stop_backward(&self.inner, node_uuid, choice, rport).await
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
