use undertow_core::{format_bytes, Topology};

use crate::app::Controller;
use crate::config::{ControllerEvent, NodeStatusReport};

pub(crate) fn colorize_line(line: String) -> String {
    let trimmed = line.trim_start_matches(['\r', '\n']);
    if !trimmed.starts_with("[*]") {
        return line;
    }
    let lower = trimmed.to_lowercase();
    let fail_markers = [
        "unknown command",
        "format error",
        "error",
        "failed",
        "cannot be started",
        "isn't running",
        "doesn't exist",
        "please input",
        "unable",
        "usage:",
        "parse error",
        "not online",
        "not in topology",
        "interactive",
        "fail to",
        "went offline",
        "invalid",
        "must be",
        "missing",
    ];
    let success_markers = [
        "successfully",
        "completed",
        "bye!",
        "memo added",
        "memo deleted",
        "established",
        "now using",
        "returned to",
        "is listening",
        "shutdown command sent",
    ];
    let color = if fail_markers.iter().any(|m| lower.contains(m)) {
        "\x1b[31m"
    } else if success_markers.iter().any(|m| lower.contains(m)) {
        "\x1b[32m"
    } else {
        "\x1b[33m"
    };
    format!("{color}{line}\x1b[0m")
}

pub fn format_detail(topo: &Topology) -> Vec<String> {
    let mut lines = vec![format!("Connected nodes: {}", topo.len())];
    for node in topo.iter_nodes() {
        lines.push(format!(
            "[{}] uuid={} parent={} ip={} user={} host={} memo=\"{}\"",
            node.id_num,
            node.uuid,
            node.parent_uuid,
            node.current_ip,
            node.current_user,
            node.current_hostname,
            node.memo
        ));
    }
    lines
}

pub fn format_node_status(report: &NodeStatusReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("Socks status:".to_string());
    if let Some(s) = &report.socks {
        lines.push(format!(
            "  ListenAddr: {} Username: {} Password: {} ActiveConnections: {} Tx: {} Rx: {}",
            s.listen_addr,
            s.username,
            s.password,
            s.active_conns,
            format_bytes(s.metrics.tx_bytes),
            format_bytes(s.metrics.rx_bytes)
        ));
    } else {
        lines.push("  (not running)".to_string());
    }

    lines.push("Forward status:".to_string());
    if report.forwards.is_empty() {
        lines.push("  (none)".to_string());
    } else {
        for f in &report.forwards {
            lines.push(format!(
                "  [{}] Listening Addr: {} , Remote Addr: {} , Active Connections: {}",
                f.choice, f.local_addr, f.remote_addr, f.active_conns
            ));
        }
    }

    lines.push("Backward status:".to_string());
    if report.backwards.is_empty() {
        lines.push("  (none)".to_string());
    } else {
        for b in &report.backwards {
            lines.push(format!(
                "  [{}] Remote Port: {} , Local Port: {} , Active Connections: {}",
                b.choice, b.rport, b.lport, b.active_conns
            ));
        }
    }
    lines
}

pub fn format_event(ev: &ControllerEvent) -> Option<String> {
    match ev {
        ControllerEvent::RootOnline {
            uuid,
            id_num,
            reconnect,
        } => Some(format!(
            "[*] Root node online: id={id_num} uuid={uuid} (reconnect={reconnect})"
        )),
        ControllerEvent::RootOffline { uuid } => Some(format!(
            "[*] Root node offline: uuid={}",
            uuid.as_deref().unwrap_or("<none>")
        )),
        ControllerEvent::NodeAdded {
            id_num,
            uuid,
            parent_uuid,
        } => Some(format!(
            "[*] New node online! Node id is {id_num} (uuid={uuid}, parent={parent_uuid})"
        )),
        ControllerEvent::NodeOffline { id_num, uuid } => {
            Some(format!("[*] Node offline: id={id_num} uuid={uuid}"))
        }
        ControllerEvent::NodeReonline { id_num, uuid } => {
            Some(format!("[*] Node {id_num} is reonline! (uuid={uuid})"))
        }
        ControllerEvent::NodeDetailUpdated { .. } => None,
        ControllerEvent::MemoUpdated { .. } => None,
        ControllerEvent::NodeRevoked { uuid, identity } => Some(format!(
            "[*] Node revoked permanently: uuid={uuid} ({identity})"
        )),
        ControllerEvent::Info(s) | ControllerEvent::Warning(s) => Some(format!("[*] {s}")),
    }
}

pub(crate) fn format_global_tunnels(controller: &Controller) -> Vec<String> {
    let mut lines = Vec::new();
    let socks = controller.all_socks_services();
    let forwards = controller.all_forward_services();
    let backwards = controller.all_backward_services();
    let (st_socks, st_fwd, st_bwd) = controller.active_stream_counts();

    lines.push(format!(
        "Active tunnels: socks={} (streams={st_socks}), forward={} (streams={st_fwd}), backward={} (streams={st_bwd})",
        socks.len(),
        forwards.len(),
        backwards.len(),
    ));

    for s in &socks {
        let id_str = controller
            .node_id_by_uuid(&s.node_uuid)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".to_string());
        lines.push(format!(
            "  socks node={id_str} listen={} user={} pass={} active_conns={} tx={} rx={}",
            s.listen_addr,
            s.username,
            s.password,
            s.active_conns,
            format_bytes(s.metrics.tx_bytes),
            format_bytes(s.metrics.rx_bytes),
        ));
    }
    for f in &forwards {
        let id_str = controller
            .node_id_by_uuid(&f.node_uuid)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".to_string());
        lines.push(format!(
            "  forward node={id_str} [{}] local={} -> remote={} active_conns={} tx={} rx={}",
            f.choice,
            f.local_addr,
            f.remote_addr,
            f.active_conns,
            format_bytes(f.metrics.tx_bytes),
            format_bytes(f.metrics.rx_bytes),
        ));
    }
    for b in &backwards {
        let id_str = controller
            .node_id_by_uuid(&b.node_uuid)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".to_string());
        lines.push(format!(
            "  backward node={id_str} [{}] remote_port={} -> local_port={} active_conns={}",
            b.choice, b.rport, b.lport, b.active_conns,
        ));
    }
    lines
}
