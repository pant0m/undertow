use std::collections::{BTreeMap, HashMap};

use undertow_protocol::CONTROLLER_UUID;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    pub id_num: usize,
    pub uuid: String,
    pub parent_uuid: String,
    pub children_uuids: Vec<String>,
    pub current_user: String,
    pub current_hostname: String,
    pub current_ip: String,
    pub memo: String,
    pub os: String,
    pub arch: String,
    pub lan_ips: Vec<String>,
}

impl NodeRecord {
    pub fn new(
        id_num: usize,
        uuid: impl Into<String>,
        parent_uuid: impl Into<String>,
        ip: impl Into<String>,
    ) -> Self {
        Self {
            id_num,
            uuid: uuid.into(),
            parent_uuid: parent_uuid.into(),
            children_uuids: Vec::new(),
            current_user: String::new(),
            current_hostname: String::new(),
            current_ip: ip.into(),
            memo: String::new(),
            os: String::new(),
            arch: String::new(),
            lan_ips: Vec::new(),
        }
    }
}

/// Multi-hop node topology and route table manager.
///
/// Uses `BTreeMap<usize, NodeRecord>` so iteration by numeric node ID is always sorted
/// without manual bubble-sorting.
#[derive(Debug, Default, Clone)]
pub struct Topology {
    next_id_num: usize,
    nodes: BTreeMap<usize, NodeRecord>,
    uuid_to_id: HashMap<String, usize>,
    routes: HashMap<String, String>,
    root_ancestors: HashMap<String, String>,
    history: HashMap<String, usize>,
    history_meta: HashMap<String, (String, String, String)>,
}

impl Topology {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn uuid_for_id(&self, id_num: usize) -> Option<&str> {
        self.nodes.get(&id_num).map(|n| n.uuid.as_str())
    }

    pub fn id_for_uuid(&self, uuid: &str) -> Option<usize> {
        self.uuid_to_id.get(uuid).copied()
    }

    pub fn node_by_id(&self, id_num: usize) -> Option<&NodeRecord> {
        self.nodes.get(&id_num)
    }

    pub fn node_by_uuid(&self, uuid: &str) -> Option<&NodeRecord> {
        self.id_for_uuid(uuid).and_then(|id| self.nodes.get(&id))
    }

    pub fn root_uuids(&self) -> Vec<String> {
        self.nodes
            .values()
            .filter(|n| n.parent_uuid == CONTROLLER_UUID)
            .map(|n| n.uuid.clone())
            .collect()
    }

    pub fn iter_nodes(&self) -> impl Iterator<Item = &NodeRecord> {
        self.nodes.values()
    }

    /// Registers a newly connected node.
    /// When `is_root` is true, its parent is set to `CONTROLLER_UUID`.
    /// Returns the assigned numeric ID (`None` if `!is_root` and `parent_uuid` is unknown).
    pub fn add_node(
        &mut self,
        uuid: impl Into<String>,
        ip: impl Into<String>,
        parent_uuid: &str,
        is_root: bool,
    ) -> Option<usize> {
        let uuid = uuid.into();
        if let Some(existing_id) = self.uuid_to_id.get(&uuid).copied() {
            return Some(existing_id);
        }
        let actual_parent = if is_root || parent_uuid == CONTROLLER_UUID {
            CONTROLLER_UUID.to_string()
        } else {
            let parent_id = self.id_for_uuid(parent_uuid)?;
            if let Some(parent) = self.nodes.get_mut(&parent_id) {
                if !parent.children_uuids.contains(&uuid) {
                    parent.children_uuids.push(uuid.clone());
                }
            }
            parent_uuid.to_string()
        };

        let id_num = self.next_id_num;
        self.next_id_num += 1;

        let record = NodeRecord::new(id_num, uuid.clone(), actual_parent, ip);
        self.nodes.insert(id_num, record);
        self.uuid_to_id.insert(uuid.clone(), id_num);
        self.history.insert(uuid, id_num);
        self.recalculate_routes();
        Some(id_num)
    }

    /// Re-attaches a reconnected node, preserving its historical numeric `id_num` when known.
    pub fn reonline_node(
        &mut self,
        uuid: impl Into<String>,
        ip: impl Into<String>,
        parent_uuid: &str,
        is_root: bool,
    ) -> Option<usize> {
        let uuid = uuid.into();
        let actual_parent = if is_root || parent_uuid == CONTROLLER_UUID {
            CONTROLLER_UUID.to_string()
        } else {
            parent_uuid.to_string()
        };

        let id_num = match self.history.get(&uuid).copied() {
            Some(existing_id) => existing_id,
            None => {
                let fresh = self.next_id_num;
                self.next_id_num += 1;
                self.history.insert(uuid.clone(), fresh);
                fresh
            }
        };

        // Preserve previously learned children and metadata if this node is re-announcing
        // on a still-living subtree link, or restore historical user/host/memo after mid-tier cascade offline.
        let existing = self.nodes.get(&id_num).cloned();
        let mut record = NodeRecord::new(id_num, uuid.clone(), actual_parent, ip);
        if let Some(prev) = existing {
            record.children_uuids = prev.children_uuids;
            record.current_user = prev.current_user;
            record.current_hostname = prev.current_hostname;
            record.memo = prev.memo;
        } else if let Some((u, h, m)) = self.history_meta.get(&uuid).cloned() {
            record.current_user = u;
            record.current_hostname = h;
            record.memo = m;
        }
        self.nodes.insert(id_num, record);
        self.uuid_to_id.insert(uuid, id_num);
        self.recalculate_routes();
        Some(id_num)
    }

    pub fn update_detail(
        &mut self,
        uuid: &str,
        username: impl Into<String>,
        hostname: impl Into<String>,
        memo: impl Into<String>,
    ) -> bool {
        let Some(id_num) = self.id_for_uuid(uuid) else {
            return false;
        };
        if let Some(node) = self.nodes.get_mut(&id_num) {
            node.current_user = username.into();
            node.current_hostname = hostname.into();
            node.memo = memo.into();
            self.history_meta.insert(
                node.uuid.clone(),
                (
                    node.current_user.clone(),
                    node.current_hostname.clone(),
                    node.memo.clone(),
                ),
            );
            true
        } else {
            false
        }
    }

    pub fn update_sys_info(
        &mut self,
        uuid: &str,
        os: impl Into<String>,
        arch: impl Into<String>,
        lan_ips: Vec<String>,
    ) -> bool {
        let Some(id_num) = self.id_for_uuid(uuid) else {
            return false;
        };
        if let Some(node) = self.nodes.get_mut(&id_num) {
            node.os = os.into();
            node.arch = arch.into();
            node.lan_ips = lan_ips;
            true
        } else {
            false
        }
    }

    pub fn update_memo(&mut self, uuid: &str, memo: impl Into<String>) -> bool {
        let Some(id_num) = self.id_for_uuid(uuid) else {
            return false;
        };
        if let Some(node) = self.nodes.get_mut(&id_num) {
            node.memo = memo.into();
            self.history_meta.insert(
                node.uuid.clone(),
                (
                    node.current_user.clone(),
                    node.current_hostname.clone(),
                    node.memo.clone(),
                ),
            );
            true
        } else {
            false
        }
    }

    /// Removes `uuid` and cascades removal to all of its descendants.
    /// Returns `(id_num, uuid)` pairs of all offline nodes (descendants first, target last).
    pub fn remove_node_cascade(&mut self, uuid: &str) -> Vec<(usize, String)> {
        let Some(target_id) = self.id_for_uuid(uuid) else {
            return Vec::new();
        };

        // Detach from parent if parent is an active node (safely handles root disconnects too).
        let parent_uuid = self.nodes[&target_id].parent_uuid.clone();
        if let Some(parent_id) = self.id_for_uuid(&parent_uuid) {
            if let Some(parent) = self.nodes.get_mut(&parent_id) {
                parent.children_uuids.retain(|child| child != uuid);
            }
        }

        let mut to_remove_ids = Vec::new();
        self.collect_descendants(target_id, &mut to_remove_ids);
        to_remove_ids.push(target_id);

        let mut removed = Vec::with_capacity(to_remove_ids.len());
        for id in to_remove_ids {
            if let Some(record) = self.nodes.remove(&id) {
                self.uuid_to_id.remove(&record.uuid);
                removed.push((id, record.uuid));
            }
        }

        self.recalculate_routes();
        removed
    }

    fn collect_descendants(&self, id_num: usize, acc: &mut Vec<usize>) {
        if let Some(node) = self.nodes.get(&id_num) {
            for child_uuid in &node.children_uuids {
                if let Some(child_id) = self.id_for_uuid(child_uuid) {
                    acc.push(child_id);
                    self.collect_descendants(child_id, acc);
                }
            }
        }
    }

    /// Recomputes `:`-delimited hop routes from root node(s) down to every active node.
    /// Direct root child (Node 0) has route `""`; deeper nodes have `"hop1_uuid:...:target_uuid"`.
    pub fn recalculate_routes(&mut self) {
        for record in self.nodes.values_mut() {
            record.children_uuids.clear();
        }
        let links: Vec<(String, String)> = self
            .nodes
            .values()
            .map(|n| (n.parent_uuid.clone(), n.uuid.clone()))
            .collect();
        for (parent_uuid, child_uuid) in links {
            if parent_uuid == CONTROLLER_UUID {
                continue;
            }
            if let Some(parent_id) = self.uuid_to_id.get(&parent_uuid).copied() {
                if let Some(parent) = self.nodes.get_mut(&parent_id) {
                    if !parent.children_uuids.contains(&child_uuid) {
                        parent.children_uuids.push(child_uuid);
                    }
                }
            }
        }

        let mut new_routes = HashMap::with_capacity(self.nodes.len());
        let mut new_roots = HashMap::with_capacity(self.nodes.len());
        for (&id_num, node) in &self.nodes {
            if node.parent_uuid == CONTROLLER_UUID {
                new_routes.insert(node.uuid.clone(), String::new());
                new_roots.insert(node.uuid.clone(), node.uuid.clone());
                continue;
            }

            let mut hops = Vec::new();
            let mut cursor_id = id_num;
            let mut root_ancestor: Option<String> = None;
            let mut valid = true;
            let max_hops = self.nodes.len();
            while let Some(cur) = self.nodes.get(&cursor_id) {
                if cur.parent_uuid == CONTROLLER_UUID {
                    root_ancestor = Some(cur.uuid.clone());
                    break;
                }
                if hops.len() >= max_hops {
                    valid = false;
                    break;
                }
                hops.push(cur.uuid.clone());
                match self.id_for_uuid(&cur.parent_uuid) {
                    Some(parent_id) => cursor_id = parent_id,
                    None => {
                        valid = false;
                        break;
                    }
                }
            }

            if valid {
                if let Some(root_uuid) = root_ancestor {
                    hops.reverse();
                    new_routes.insert(node.uuid.clone(), hops.join(":"));
                    new_roots.insert(node.uuid.clone(), root_uuid);
                }
            }
        }
        self.routes = new_routes;
        self.root_ancestors = new_roots;
    }

    pub fn get_route(&self, uuid: &str) -> Option<&str> {
        self.routes.get(uuid).map(String::as_str)
    }

    /// Returns the direct root ancestor UUID (`parent_uuid == CONTROLLER_UUID`) for `uuid`.
    pub fn root_for(&self, uuid: &str) -> Option<&str> {
        self.root_ancestors.get(uuid).map(String::as_str)
    }

    /// Returns `(route, root_uuid)` for `uuid` in `O(1)` time.
    pub fn route_and_root(&self, uuid: &str) -> Option<(&str, &str)> {
        Some((
            self.routes.get(uuid)?.as_str(),
            self.root_ancestors.get(uuid)?.as_str(),
        ))
    }

    /// Returns `true` if `target_uuid` is a strict descendant of `ancestor_uuid` in the topology.
    pub fn is_descendant_of(&self, target_uuid: &str, ancestor_uuid: &str) -> bool {
        if target_uuid == ancestor_uuid {
            return false;
        }
        let Some(mut cur_id) = self.id_for_uuid(target_uuid) else {
            return false;
        };
        let max_steps = self.nodes.len();
        for _ in 0..max_steps {
            let Some(node) = self.nodes.get(&cur_id) else {
                return false;
            };
            if node.parent_uuid == ancestor_uuid {
                return true;
            }
            if node.parent_uuid == CONTROLLER_UUID {
                return false;
            }
            let Some(parent_id) = self.id_for_uuid(&node.parent_uuid) else {
                return false;
            };
            cur_id = parent_id;
        }
        false
    }

    pub fn child_count_for(&self, parent_uuid: &str) -> usize {
        self.node_by_uuid(parent_uuid)
            .map(|n| n.children_uuids.len())
            .unwrap_or(0)
    }

    /// Renders an ASCII/Unicode box-drawing topology tree showing node hierarchy, IP,
    /// `user@hostname`, and optional memo.
    pub fn render_ascii_tree(&self) -> String {
        if self.nodes.is_empty() {
            return "controller (no active relay nodes)\n".to_string();
        }

        let mut out = String::from("controller\n");
        let roots: Vec<&NodeRecord> = self
            .nodes
            .values()
            .filter(|n| n.parent_uuid == CONTROLLER_UUID)
            .collect();

        for (idx, root) in roots.iter().enumerate() {
            let is_last = idx + 1 == roots.len();
            self.render_subtree(root, "", is_last, &mut out);
        }
        out
    }

    fn render_subtree(&self, node: &NodeRecord, prefix: &str, is_last: bool, out: &mut String) {
        let connector = if is_last { "└── " } else { "├── " };
        let identity = match (
            node.current_user.is_empty(),
            node.current_hostname.is_empty(),
        ) {
            (true, true) => "pending".to_string(),
            (false, true) => node.current_user.clone(),
            (true, false) => node.current_hostname.clone(),
            (false, false) => format!("{}@{}", node.current_user, node.current_hostname),
        };
        let memo_part = if node.memo.is_empty() {
            String::new()
        } else {
            format!("  \"{}\"", node.memo)
        };

        out.push_str(&format!(
            "{prefix}{connector}[{}] {} ({identity}){memo_part}\n",
            node.id_num, node.current_ip
        ));

        let child_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
        let active_children: Vec<&NodeRecord> = node
            .children_uuids
            .iter()
            .filter_map(|u| self.id_for_uuid(u).and_then(|id| self.nodes.get(&id)))
            .collect();

        for (c_idx, child) in active_children.iter().enumerate() {
            let child_last = c_idx + 1 == active_children.len();
            self.render_subtree(child, &child_prefix, child_last, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multihop_routes_cascade_and_reonline_preserve_ids() {
        let mut topo = Topology::new();
        let n0 = "0000000000";
        let n1 = "1111111111";
        let n2 = "2222222222";
        let n3 = "3333333333";

        assert_eq!(topo.add_node(n0, "10.0.0.1:5000", "", true), Some(0));
        assert_eq!(topo.add_node(n1, "10.0.1.2:5001", n0, false), Some(1));
        assert_eq!(topo.add_node(n2, "10.0.2.3:5002", n1, false), Some(2));
        assert_eq!(topo.add_node(n3, "10.0.1.4:5003", n0, false), Some(3));

        // Direct node has empty route; children exclude node 0 and join remaining hops with ':'
        assert_eq!(topo.get_route(n0), Some(""));
        assert_eq!(topo.get_route(n1), Some("1111111111"));
        assert_eq!(topo.get_route(n2), Some("1111111111:2222222222"));
        assert_eq!(topo.get_route(n3), Some("3333333333"));

        // Cascade offline on n1 removes n2 and n1, leaving n0 and n3 intact
        let removed = topo.remove_node_cascade(n1);
        assert_eq!(removed, vec![(2, n2.to_string()), (1, n1.to_string())]);
        assert_eq!(topo.len(), 2);
        assert_eq!(topo.get_route(n1), None);
        assert_eq!(topo.get_route(n2), None);
        assert_eq!(topo.get_route(n3), Some("3333333333"));

        // Reconnect n1 reuses historical ID 1 instead of allocating ID 4
        assert_eq!(topo.reonline_node(n1, "10.0.1.2:6001", n0, false), Some(1));
        assert_eq!(topo.get_route(n1), Some("1111111111"));

        // Root node disconnect cascades cleanly across all descendants
        let all_offline = topo.remove_node_cascade(n0);
        assert_eq!(all_offline.len(), 3);
        assert!(topo.is_empty());
    }

    #[test]
    fn reonline_out_of_order_grandchild_before_parent_still_builds_routes() {
        let mut topo = Topology::new();
        topo.add_node("0000000000", "1.1.1.1:1", "", true);
        topo.add_node("1111111111", "1.1.1.2:1", "0000000000", false);
        topo.add_node("2222222222", "1.1.1.3:1", "1111111111", false);
        topo.remove_node_cascade("0000000000");
        assert!(topo.is_empty());

        // Root reonlines via reonline_node; grandchild announces before its parent.
        assert_eq!(
            topo.reonline_node("0000000000", "1.1.1.1:2", "", true),
            Some(0)
        );
        assert_eq!(
            topo.reonline_node("2222222222", "1.1.1.3:2", "1111111111", false),
            Some(2)
        );
        assert_eq!(
            topo.reonline_node("1111111111", "1.1.1.2:2", "0000000000", false),
            Some(1)
        );

        assert_eq!(topo.get_route("1111111111"), Some("1111111111"));
        assert_eq!(topo.get_route("2222222222"), Some("1111111111:2222222222"));
        assert_eq!(
            topo.node_by_id(0).unwrap().children_uuids,
            vec!["1111111111"]
        );
        assert_eq!(
            topo.node_by_id(1).unwrap().children_uuids,
            vec!["2222222222"]
        );
    }

    #[test]
    fn deep_six_tier_metadata_recovery_and_cycle_guard() {
        let mut topo = Topology::new();
        let ids = [
            "n000000000",
            "n111111111",
            "n222222222",
            "n333333333",
            "n444444444",
            "n555555555",
        ];
        topo.add_node(ids[0], "10.0.0.0:1", "", true);
        for i in 1..ids.len() {
            topo.add_node(ids[i], format!("10.0.0.{i}:1"), ids[i - 1], false);
            topo.update_detail(ids[i], "ops", format!("tier-{i}"), format!("memo-{i}"));
        }
        assert_eq!(
            topo.get_route(ids[5]),
            Some("n111111111:n222222222:n333333333:n444444444:n555555555")
        );

        // Mid-tier cascade offline at tier 1 removes tiers 1..=5; reonline restores historical IDs & metadata.
        topo.remove_node_cascade(ids[1]);
        assert_eq!(topo.len(), 1);
        for i in (1..ids.len()).rev() {
            // Reonline even in reverse (deepest leaf first) must converge cleanly without hanging.
            assert_eq!(
                topo.reonline_node(ids[i], format!("10.0.0.{i}:2"), ids[i - 1], false),
                Some(i)
            );
        }
        assert_eq!(
            topo.get_route(ids[5]),
            Some("n111111111:n222222222:n333333333:n444444444:n555555555")
        );
        assert_eq!(topo.node_by_id(5).unwrap().memo, "memo-5");
        assert_eq!(topo.node_by_id(5).unwrap().current_hostname, "tier-5");

        // Adversarial cyclic parent_uuid between two non-root nodes must never infinite-loop.
        topo.reonline_node(ids[1], "10.0.0.1:9", ids[2], false);
        assert_eq!(topo.get_route(ids[1]), None);
        assert_eq!(topo.get_route(ids[5]), None);
    }

    #[test]
    fn multi_root_forest_routes_and_isolated_cascade_offline() {
        let mut topo = Topology::new();
        assert_eq!(topo.add_node("r000000000", "10.1.0.1:1", "", true), Some(0));
        assert_eq!(topo.add_node("r111111111", "10.2.0.1:1", "", true), Some(1));
        assert_eq!(topo.add_node("r222222222", "10.3.0.1:1", "", true), Some(2));
        assert_eq!(
            topo.add_node("c100000000", "10.2.1.1:1", "r111111111", false),
            Some(3)
        );
        assert_eq!(
            topo.add_node("g100000000", "10.2.2.1:1", "c100000000", false),
            Some(4)
        );
        assert_eq!(
            topo.add_node("c200000000", "10.3.1.1:1", "r222222222", false),
            Some(5)
        );

        assert_eq!(topo.root_uuids().len(), 3);
        assert_eq!(topo.route_and_root("r000000000"), Some(("", "r000000000")));
        assert_eq!(
            topo.route_and_root("g100000000"),
            Some(("c100000000:g100000000", "r111111111"))
        );
        assert_eq!(
            topo.route_and_root("c200000000"),
            Some(("c200000000", "r222222222"))
        );

        // Dropping root 1 only cascades its own subtree; roots 0 and 2 remain online and routable.
        let removed = topo.remove_node_cascade("r111111111");
        assert_eq!(removed.len(), 3);
        assert_eq!(topo.route_and_root("g100000000"), None);
        assert_eq!(topo.route_and_root("r000000000"), Some(("", "r000000000")));
        assert_eq!(
            topo.route_and_root("c200000000"),
            Some(("c200000000", "r222222222"))
        );
    }
}
