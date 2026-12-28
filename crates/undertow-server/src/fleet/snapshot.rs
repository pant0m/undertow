//! Signed cold-standby snapshot export/import and atomic `0600` state persistence for `FleetRegistry`.

use std::path::Path;

use undertow_protocol::fleet::{now_unix_secs, FleetStateSnapshot};
use undertow_transport::write_private_file;

use super::{FleetInner, FleetRegistry, PersistedFleetState, PersistedNode, FLEET_FILE_VERSION};
use crate::security::NodeSecurityRegistry;

impl FleetRegistry {
    pub fn export_snapshot(
        &self,
        security: &NodeSecurityRegistry,
    ) -> Result<FleetStateSnapshot, String> {
        let trust_roots = self.trust_roots();
        let inner = self.inner.lock().unwrap();
        let nodes = inner.nodes.values().cloned().collect();
        let revision = inner.revision.max(1);
        let used_enroll_serials: Vec<u64> = inner.used_enroll_serials.iter().copied().collect();
        drop(inner);

        // Lossless union of both Fleet revocation source and NodeSecurityRegistry (P0-08):
        // preserves off-roster UUIDs, imported pubkeys, and imported serials across round-trips.
        let fleet_view = self.revocation.snapshot_view();
        let sec_view = security.revocation_view();
        let mut uuids: Vec<String> = fleet_view.uuids.union(&sec_view.uuids).cloned().collect();
        uuids.sort();
        let mut pubkeys: Vec<[u8; 32]> = fleet_view
            .pubkeys
            .union(&sec_view.pubkeys)
            .copied()
            .collect();
        pubkeys.sort();
        let mut serials: Vec<u64> = fleet_view
            .serials
            .union(&sec_view.serials)
            .copied()
            .collect();
        serials.sort_unstable();

        let mut snap = FleetStateSnapshot {
            revision,
            issued_at: 0,
            issuer_pub: self.root_pubkey(),
            trusted_roots: trust_roots,
            nodes,
            revoked_uuids: uuids,
            revoked_pubkeys: pubkeys,
            revoked_serials: serials,
            used_enroll_serials,
            signature: [0u8; 64],
        };
        snap.sign(&self.root, now_unix_secs())
            .map_err(|e| e.to_string())?;
        Ok(snap)
    }

    /// Imports a signed snapshot from a primary replica; monotonic revision and union-merge of revocations.
    pub fn import_snapshot(&self, snap: &FleetStateSnapshot) -> Result<(), String> {
        snap.verify(&self.trust_roots())
            .map_err(|e| format!("snapshot signature verification failed: {e}"))?;
        let mut inner = self.inner.lock().unwrap();
        if snap.revision < inner.revision {
            return Err(format!(
                "refusing snapshot rollback: incoming revision {} < local {}",
                snap.revision, inner.revision
            ));
        }
        let mut new_nodes = inner.nodes.clone();
        let mut new_by_pk = inner.by_pubkey.clone();
        for rec in &snap.nodes {
            if let Some(existing_node) = new_nodes.get(&rec.uuid) {
                if existing_node.ed25519_pub != rec.ed25519_pub {
                    return Err(format!(
                        "snapshot key binding conflict for uuid {}",
                        rec.uuid
                    ));
                }
            }
            if let Some(existing) = new_by_pk.get(&rec.ed25519_pub) {
                if existing != &rec.uuid {
                    return Err(format!(
                        "snapshot key binding conflict for pubkey {}",
                        hex::encode(rec.ed25519_pub)
                    ));
                }
            }
            new_by_pk.insert(rec.ed25519_pub, rec.uuid.clone());
            new_nodes.insert(rec.uuid.clone(), rec.clone());
        }
        inner.nodes = new_nodes;
        inner.by_pubkey = new_by_pk;
        inner
            .used_enroll_serials
            .extend(snap.used_enroll_serials.iter().copied());
        for r in &snap.trusted_roots {
            if *r != self.root_pubkey() {
                inner.extra_trust_roots.entry(*r).or_insert(0);
            }
        }
        let max_serial = inner
            .nodes
            .values()
            .map(|r| r.cert.serial)
            .max()
            .unwrap_or(0);
        inner.next_serial = inner.next_serial.max(max_serial.saturating_add(1));
        inner.revision = snap.revision;

        // Union-merge revocations so importing a snapshot can never un-revoke a node.
        self.revocation.add_entries(None, None, None);
        {
            let mut merged = self.revocation.snapshot_view();
            merged.uuids.extend(snap.revoked_uuids.iter().cloned());
            merged.pubkeys.extend(snap.revoked_pubkeys.iter().copied());
            merged.serials.extend(snap.revoked_serials.iter().copied());
            self.revocation.replace_view(merged);
        }
        self.persist_locked(&inner).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn import_snapshot_file(&self, path: &Path) -> Result<(), String> {
        let snap = FleetStateSnapshot::load(path).map_err(|e| e.to_string())?;
        self.import_snapshot(&snap)
    }

    pub(super) fn persist_locked(&self, inner: &FleetInner) -> anyhow::Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let mut nodes: Vec<PersistedNode> = inner
            .nodes
            .values()
            .map(|r| PersistedNode {
                uuid: r.uuid.clone(),
                pubkey_hex: hex::encode(r.ed25519_pub),
                cert_hex: r.cert.to_hex(),
                envelope_key_hex: hex::encode(r.envelope_key),
            })
            .collect();
        nodes.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        let mut used: Vec<u64> = inner.used_enroll_serials.iter().copied().collect();
        used.sort_unstable();
        let mut trusted: Vec<(String, u64)> = inner
            .extra_trust_roots
            .iter()
            .map(|(k, v)| (hex::encode(k), *v))
            .collect();
        trusted.sort_by(|a, b| a.0.cmp(&b.0));
        let rev = self.revocation.snapshot_view();
        let (mut revoked_serials, mut revoked_uuids, mut revoked_pubkeys): (
            Vec<u64>,
            Vec<String>,
            Vec<String>,
        ) = (
            rev.serials.into_iter().collect(),
            rev.uuids.into_iter().collect(),
            rev.pubkeys.into_iter().map(hex::encode).collect(),
        );
        revoked_serials.sort_unstable();
        revoked_uuids.sort();
        revoked_pubkeys.sort();

        let state = PersistedFleetState {
            version: FLEET_FILE_VERSION,
            root_pubkey_hex: self.root.public_key_hex(),
            next_serial: inner.next_serial,
            revision: inner.revision,
            nodes,
            used_enroll_serials: used,
            trusted_roots: trusted,
            revoked_serials,
            revoked_uuids,
            revoked_pubkeys,
            rotation_records: inner.rotation_records.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&state)?;
        bytes.push(b'\n');
        write_private_file(path, &bytes).map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }
}
