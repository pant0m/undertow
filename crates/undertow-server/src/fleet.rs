//! Server-side fleet registry: per-node certificate issuance, online enrollment with
//! one-time token burning, durable `uuid <-> pubkey` bindings, serial revocation,
//! dual-signed root rotation, and signed cold-standby fleet snapshots.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use undertow_core::generate_node_uuid;
use undertow_protocol::fleet::{
    is_valid_node_uuid, now_unix_secs, EnrollRequest, FleetNodeRecord, FleetStateSnapshot,
    NodeCertV1, NodeIdentityBundle, ServerRotationRecord, SCOPE_CONTROLLER, SCOPE_RELAY,
};
use undertow_transport::{
    write_private_file, EnrollHandler, IdentityKeyPair, RevocationSource, RevocationView,
};

use crate::security::NodeSecurityRegistry;

const FLEET_FILE_VERSION: u32 = 1;
const DEFAULT_NODE_CERT_TTL: u64 = NodeCertV1::DEFAULT_TTL_SECS;
const MAX_CERT_TTL: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedNode {
    uuid: String,
    pubkey_hex: String,
    cert_hex: String,
    envelope_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedFleetState {
    version: u32,
    root_pubkey_hex: String,
    next_serial: u64,
    revision: u64,
    nodes: Vec<PersistedNode>,
    used_enroll_serials: Vec<u64>,
    /// Root pubkey hex -> grace expiry timestamp (0 means permanent current root).
    trusted_roots: Vec<(String, u64)>,
    revoked_serials: Vec<u64>,
    #[serde(default)]
    revoked_uuids: Vec<String>,
    #[serde(default)]
    revoked_pubkeys: Vec<String>,
    #[serde(default)]
    rotation_records: Vec<String>,
}

#[derive(Clone)]
struct FleetInner {
    next_serial: u64,
    revision: u64,
    nodes: HashMap<String, FleetNodeRecord>, // by uuid
    by_pubkey: HashMap<[u8; 32], String>,    // pubkey -> uuid
    used_enroll_serials: HashSet<u64>,
    /// Extra trusted roots (e.g. newly rotated-in roots during grace): pubkey -> expires_at (0 = permanent).
    extra_trust_roots: HashMap<[u8; 32], u64>,
    rotation_records: Vec<String>,
}

pub struct FleetRegistry {
    root: IdentityKeyPair,
    inner: Mutex<FleetInner>,
    state_file: Option<PathBuf>,
    revocation: RevocationSource,
    read_only: AtomicBool,
    enroll_enabled: bool,
}

impl std::fmt::Debug for FleetRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetRegistry")
            .field("root", &self.root.public_key_hex())
            .field("state_file", &self.state_file)
            .field("read_only", &self.read_only.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl FleetRegistry {
    pub fn open(
        root: IdentityKeyPair,
        state_file: Option<PathBuf>,
        mut initial_revocation: RevocationView,
        read_only: bool,
        enroll_enabled: bool,
    ) -> anyhow::Result<Self> {
        let root_pub = root.public_key_bytes();
        let mut inner = FleetInner {
            next_serial: 1,
            revision: 0,
            nodes: HashMap::new(),
            by_pubkey: HashMap::new(),
            used_enroll_serials: HashSet::new(),
            extra_trust_roots: HashMap::new(),
            rotation_records: Vec::new(),
        };

        if let Some(ref path) = state_file {
            if path.exists() {
                undertow_transport::validate_private_file(path)?;
                let raw = std::fs::read_to_string(path)?;
                let p: PersistedFleetState = serde_json::from_str(&raw)?;
                if p.version != FLEET_FILE_VERSION {
                    anyhow::bail!("unsupported fleet state file version {}", p.version);
                }
                let mut accepted_old_root_for_new: Option<[u8; 32]> = None;
                let state_root_pk: [u8; 32] = hex::decode(&p.root_pubkey_hex)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid root pubkey hex in fleet state"))?;
                for rec_hex in &p.rotation_records {
                    if let Ok(rec) = ServerRotationRecord::from_hex(rec_hex) {
                        if rec.verify(&[state_root_pk], now_unix_secs()).is_ok() {
                            inner.rotation_records.push(rec_hex.clone());
                            if rec.new_root_pub == root.public_key_bytes() {
                                accepted_old_root_for_new = Some(rec.old_root_pub);
                            }
                            inner
                                .extra_trust_roots
                                .insert(rec.new_root_pub, rec.expires_at);
                            inner
                                .extra_trust_roots
                                .insert(rec.old_root_pub, rec.expires_at);
                        }
                    }
                }
                if p.root_pubkey_hex != root.public_key_hex() && accepted_old_root_for_new.is_none()
                {
                    anyhow::bail!(
                        "fleet state file {} belongs to a different root identity (no valid rotation record chain)",
                        path.display()
                    );
                }
                inner.next_serial = p.next_serial.max(1);
                inner.revision = p.revision;
                for n in p.nodes {
                    let cb = hex::decode(&n.cert_hex)?;
                    let cert = NodeCertV1::from_bytes(&cb)
                        .map_err(|e| anyhow::anyhow!("bad cert in fleet state: {e}"))?;
                    let pk_bytes = hex::decode(&n.pubkey_hex)?;
                    let ek_bytes = hex::decode(&n.envelope_key_hex)?;
                    if pk_bytes.len() != 32 || ek_bytes.len() != 32 || cert.uuid != n.uuid {
                        anyhow::bail!("corrupt node record in fleet state");
                    }
                    if cert.ed25519_pub.as_slice() != pk_bytes.as_slice() {
                        anyhow::bail!("cert pubkey mismatch in fleet state");
                    }
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&pk_bytes);
                    let mut ek = [0u8; 32];
                    ek.copy_from_slice(&ek_bytes);
                    let rec = FleetNodeRecord {
                        uuid: n.uuid.clone(),
                        ed25519_pub: pk,
                        cert: cert.clone(),
                        envelope_key: ek,
                    };
                    inner.by_pubkey.insert(pk, n.uuid.clone());
                    inner.nodes.insert(n.uuid, rec);
                    inner.next_serial = inner.next_serial.max(cert.serial.saturating_add(1));
                }
                inner.used_enroll_serials.extend(p.used_enroll_serials);
                for (pk_hex, exp) in p.trusted_roots {
                    let b = hex::decode(&pk_hex)?;
                    if b.len() == 32 && b.as_slice() != root_pub {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&b);
                        inner.extra_trust_roots.insert(arr, exp);
                    }
                }
                for s in p.revoked_serials {
                    initial_revocation.serials.insert(s);
                }
                for u in p.revoked_uuids {
                    initial_revocation.uuids.insert(u);
                }
                for pk_hex in p.revoked_pubkeys {
                    if let Ok(b) = hex::decode(&pk_hex) {
                        if b.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&b);
                            initial_revocation.pubkeys.insert(arr);
                        }
                    }
                }
            }
        }

        let revocation = RevocationSource::new(initial_revocation);
        let reg = Self {
            root,
            inner: Mutex::new(inner),
            state_file,
            revocation,
            read_only: AtomicBool::new(read_only),
            enroll_enabled,
        };
        reg.persist_locked(&inner_snapshot(&reg.inner))?;
        Ok(reg)
    }

    pub fn root_pubkey(&self) -> [u8; 32] {
        self.root.public_key_bytes()
    }

    pub fn root_pubkey_hex(&self) -> String {
        self.root.public_key_hex()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Release);
    }

    pub fn revocation_source(&self) -> RevocationSource {
        self.revocation.clone()
    }

    pub fn trust_roots(&self) -> Vec<[u8; 32]> {
        let now = now_unix_secs();
        let mut roots = vec![self.root_pubkey()];
        let inner = self.inner.lock().unwrap();
        for (pk, exp) in &inner.extra_trust_roots {
            if (*exp == 0 || now < *exp) && !roots.iter().any(|r| r == pk) {
                roots.push(*pk);
            }
        }
        roots
    }

    pub fn trust_roots_hex(&self) -> Vec<String> {
        self.trust_roots().iter().map(hex::encode).collect()
    }

    fn ensure_writable(&self) -> Result<(), String> {
        if self.read_only.load(Ordering::Acquire) {
            return Err("fleet registry is in read-only cold-standby mode".into());
        }
        Ok(())
    }

    fn build_server_cert(&self) -> NodeCertV1 {
        NodeCertV1::issue(
            &self.root,
            1,
            "controller",
            self.root_pubkey(),
            vec![SCOPE_CONTROLLER.to_string()],
            365 * 24 * 3600,
            now_unix_secs(),
        )
        .expect("valid server self cert")
    }

    pub fn server_cert(&self) -> NodeCertV1 {
        self.build_server_cert()
    }

    /// Issues (or renews, if `node_pubkey` already enrolled) a certificate for a node.
    pub fn issue_cert(
        &self,
        node_pubkey: [u8; 32],
        scopes: Vec<String>,
        ttl_secs: Option<u64>,
        requested_uuid: Option<&str>,
    ) -> Result<NodeIdentityBundle, String> {
        self.ensure_writable()?;
        if node_pubkey.iter().all(|b| *b == 0) {
            return Err("node public key must be non-zero".into());
        }
        if self.revocation.is_key_revoked(&node_pubkey) {
            return Err("cannot issue certificate for a revoked public key".into());
        }
        let mut inner = self.inner.lock().unwrap();
        let scopes_clean = normalize_scopes(&scopes)?;
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_NODE_CERT_TTL)
            .clamp(60, MAX_CERT_TTL);

        let (uuid, envelope_key) =
            if let Some(existing_uuid) = inner.by_pubkey.get(&node_pubkey).cloned() {
                let existing = inner
                    .nodes
                    .get(&existing_uuid)
                    .ok_or_else(|| "stale pubkey index".to_string())?;
                (existing_uuid, existing.envelope_key)
            } else {
                let u = requested_uuid
                    .map(str::trim)
                    .map(str::to_string)
                    .unwrap_or_else(generate_node_uuid);
                if !is_valid_node_uuid(&u) || u == "controller" {
                    return Err(format!(
                        "invalid node uuid {u:?} (expected 10 lowercase hex/digits)"
                    ));
                }
                if inner.nodes.contains_key(&u) {
                    return Err(format!(
                        "node uuid {u} is already bound to another public key"
                    ));
                }
                let mut ek = [0u8; 32];
                undertow_transport::fill_random(&mut ek).map_err(|e| e.to_string())?;
                (u, ek)
            };

        let serial = inner.next_serial;
        let cert = NodeCertV1::issue(
            &self.root,
            serial,
            &uuid,
            node_pubkey,
            scopes_clean,
            ttl,
            now_unix_secs(),
        )
        .map_err(|e| e.to_string())?;
        let rec = FleetNodeRecord {
            uuid: uuid.clone(),
            ed25519_pub: node_pubkey,
            cert: cert.clone(),
            envelope_key,
        };
        inner.next_serial = inner.next_serial.saturating_add(1);
        inner.revision = inner.revision.saturating_add(1);
        inner.by_pubkey.insert(node_pubkey, uuid.clone());
        inner.nodes.insert(uuid, rec);
        self.persist_locked(&inner).map_err(|e| e.to_string())?;
        Ok(NodeIdentityBundle { cert, envelope_key })
    }

    pub fn enroll(&self, req: &EnrollRequest) -> Result<NodeIdentityBundle, String> {
        self.ensure_writable()?;
        if !self.enroll_enabled {
            return Err("online enrollment is disabled on this controller".into());
        }
        let now = now_unix_secs();
        req.token
            .verify(&self.trust_roots(), now)
            .map_err(|e| format!("token verification failed: {e}"))?;
        req.verify_proof(now)
            .map_err(|e| format!("key proof failed: {e}"))?;
        if self.revocation.is_key_revoked(&req.node_pub) {
            return Err("node public key is revoked".into());
        }

        // Atomically burn token serial and issue cert under one mutex + persistence barrier.
        let mut inner = self.inner.lock().unwrap();
        if inner.used_enroll_serials.contains(&req.token.serial) {
            return Err("enrollment token has already been used".into());
        }
        inner.used_enroll_serials.insert(req.token.serial);
        // Persist burned token immediately before minting so a crash cannot replay it.
        if let Err(e) = self.persist_locked(&inner) {
            return Err(format!("failed to persist token consumption: {e}"));
        }
        drop(inner);

        self.issue_cert(req.node_pub, req.token.scopes.clone(), None, None)
    }

    pub fn enroll_handler(self: &Arc<Self>, allow_enroll: bool) -> Option<EnrollHandler> {
        if !allow_enroll || !self.enroll_enabled {
            return None;
        }
        let this = Arc::clone(self);
        Some(Arc::new(move |req: &EnrollRequest| this.enroll(req)))
    }

    pub fn envelope_for_uuid(&self, uuid: &str) -> Option<[u8; 32]> {
        self.inner
            .lock()
            .unwrap()
            .nodes
            .get(uuid)
            .map(|r| r.envelope_key)
    }

    /// Checks that a public key belongs to a non-revoked, unexpired enrolled node cert
    /// with `relay` scope (used to authorize covert profile tickets before upgrade).
    pub fn pubkey_authorized_for_ticket(&self, pubkey: &[u8; 32]) -> bool {
        let inner = self.inner.lock().unwrap();
        let Some(uuid) = inner.by_pubkey.get(pubkey) else {
            return false;
        };
        let Some(rec) = inner.nodes.get(uuid) else {
            return false;
        };
        if self.revocation.is_cert_revoked(&rec.cert) || !rec.cert.has_scope(SCOPE_RELAY) {
            return false;
        }
        let cert = rec.cert.clone();
        drop(inner);
        let trust = self.trust_roots();
        cert.verify(&trust, now_unix_secs()).is_ok()
    }

    pub fn uuid_for_pubkey(&self, pubkey: &[u8; 32]) -> Option<String> {
        self.inner.lock().unwrap().by_pubkey.get(pubkey).cloned()
    }

    pub fn contains_uuid(&self, uuid: &str) -> bool {
        self.inner.lock().unwrap().nodes.contains_key(uuid)
    }

    pub fn cert_for_uuid(&self, uuid: &str) -> Option<NodeCertV1> {
        self.inner
            .lock()
            .unwrap()
            .nodes
            .get(uuid)
            .map(|r| r.cert.clone())
    }

    pub fn validate_root_binding(&self, uuid: &str, pubkey: &[u8; 32]) -> Result<(), String> {
        let inner = self.inner.lock().unwrap();
        let rec = inner
            .nodes
            .get(uuid)
            .ok_or_else(|| format!("node uuid {uuid} is not enrolled in the fleet registry"))?;
        if rec.ed25519_pub != *pubkey {
            return Err("presented node key does not match enrolled public key for UUID".into());
        }
        Ok(())
    }

    /// Validates a node's E2E announcement against its enrolled cert, key binding, and revocation.
    pub fn validate_e2e_node(&self, uuid: &str, pubkey: &[u8; 32]) -> Result<(), String> {
        self.validate_root_binding(uuid, pubkey)?;
        let cert = self
            .cert_for_uuid(uuid)
            .ok_or_else(|| "missing certificate for node".to_string())?;
        if self.revocation.is_cert_revoked(&cert) {
            return Err("node certificate is revoked".into());
        }
        cert.verify(&self.trust_roots(), now_unix_secs())
            .map_err(|e| format!("node certificate invalid: {e}"))?;
        cert.require_scope(SCOPE_RELAY)
            .map_err(|e| format!("node lacks relay scope: {e}"))?;
        Ok(())
    }

    pub fn record_revocation(&self, uuid: &str, serial: Option<u64>, pubkey: Option<[u8; 32]>) {
        let _ = self.record_revocation_detailed(uuid, serial, pubkey);
    }

    /// Records revocation in FleetRegistry and returns durability outcome:
    /// `Ok(true)` persisted to `state_file`, `Ok(false)` no `state_file` configured,
    /// `Err(msg)` write failed (in-memory revocation still applied).
    pub fn record_revocation_detailed(
        &self,
        uuid: &str,
        serial: Option<u64>,
        pubkey: Option<[u8; 32]>,
    ) -> Result<bool, String> {
        self.ensure_writable()?;
        self.revocation.add_entries(Some(uuid), pubkey, serial);
        let mut inner = self.inner.lock().unwrap();
        inner.revision = inner.revision.saturating_add(1);
        if self.state_file.is_none() {
            return Ok(false);
        }
        self.persist_locked(&inner)
            .map(|()| true)
            .map_err(|e| e.to_string())
    }

    pub fn stats_snapshot(&self) -> (u64, usize, usize, bool, bool, bool) {
        let inner = self.inner.lock().unwrap();
        (
            inner.revision,
            inner.nodes.len(),
            inner.used_enroll_serials.len(),
            self.read_only.load(Ordering::Acquire),
            self.enroll_enabled,
            self.state_file.is_some(),
        )
    }

    /// Read-only verification and diff summary of a signed cold-standby snapshot prior to import.
    pub fn preview_snapshot(
        &self,
        snap: &FleetStateSnapshot,
    ) -> Result<(u64, u64, usize, usize, usize, usize), String> {
        snap.verify(&self.trust_roots())
            .map_err(|e| e.to_string())?;
        let inner = self.inner.lock().unwrap();
        if snap.revision < inner.revision {
            return Err(format!(
                "snapshot revision {} is older than local revision {}",
                snap.revision, inner.revision
            ));
        }
        let mut new_nodes = 0usize;
        let mut conflicts = 0usize;
        for rec in &snap.nodes {
            let uuid_conflict = inner
                .nodes
                .get(&rec.uuid)
                .is_some_and(|existing| existing.ed25519_pub != rec.ed25519_pub);
            let pk_conflict = inner
                .by_pubkey
                .get(&rec.ed25519_pub)
                .is_some_and(|existing_uuid| existing_uuid != &rec.uuid);
            if uuid_conflict || pk_conflict {
                conflicts += 1;
            } else if !inner.nodes.contains_key(&rec.uuid) {
                new_nodes += 1;
            }
        }
        let rev_view = self.revocation.snapshot_view();
        let added_revs = snap
            .revoked_uuids
            .iter()
            .filter(|u| !rev_view.uuids.contains(*u))
            .count()
            + snap
                .revoked_pubkeys
                .iter()
                .filter(|pk| !rev_view.pubkeys.contains(*pk))
                .count()
            + snap
                .revoked_serials
                .iter()
                .filter(|s| !rev_view.serials.contains(*s))
                .count();
        Ok((
            inner.revision,
            snap.revision,
            snap.nodes.len(),
            new_nodes,
            conflicts,
            added_revs,
        ))
    }

    pub fn rotation_record(
        &self,
        new_root: &IdentityKeyPair,
        grace_secs: u64,
    ) -> Result<ServerRotationRecord, String> {
        self.ensure_writable()?;
        let now = now_unix_secs();
        let rec = ServerRotationRecord::issue(&self.root, new_root, now, grace_secs)
            .map_err(|e| e.to_string())?;
        self.import_rotation_record(&rec)?;
        Ok(rec)
    }

    /// Used at startup when this controller is already running as the NEW root key.
    pub fn accept_rotation_for_self(&self, rec: &ServerRotationRecord) -> Result<(), String> {
        if rec.new_root_pub != self.root_pubkey() {
            return Err(
                "rotation record's new_root_pub does not match this server's root key".into(),
            );
        }
        undertow_transport::verify_ed25519_signature(
            &rec.old_root_pub,
            &rec.signing_bytes(),
            &rec.old_sig,
        )
        .map_err(|_| "rotation old_root signature invalid".to_string())?;
        undertow_transport::verify_ed25519_signature(
            &rec.new_root_pub,
            &rec.signing_bytes(),
            &rec.new_sig,
        )
        .map_err(|_| "rotation new_root signature invalid".to_string())?;
        let now = now_unix_secs();
        if now >= rec.expires_at || now + 300 < rec.effective_at {
            return Err("rotation record is outside its validity window".into());
        }
        let mut inner = self.inner.lock().unwrap();
        let hx = rec.to_hex();
        if !inner.rotation_records.contains(&hx) {
            inner.rotation_records.push(hx);
        }
        inner
            .extra_trust_roots
            .insert(rec.old_root_pub, rec.expires_at);
        inner.revision = inner.revision.saturating_add(1);
        self.persist_locked(&inner).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn import_rotation_record(&self, rec: &ServerRotationRecord) -> Result<(), String> {
        self.ensure_writable()?;
        rec.verify(&self.trust_roots(), now_unix_secs())
            .map_err(|e| format!("rotation record verification failed: {e}"))?;
        let mut inner = self.inner.lock().unwrap();
        let hex_rec = rec.to_hex();
        if !inner.rotation_records.contains(&hex_rec) {
            inner.rotation_records.push(hex_rec);
        }
        inner
            .extra_trust_roots
            .insert(rec.new_root_pub, rec.expires_at);
        inner
            .extra_trust_roots
            .insert(rec.old_root_pub, rec.expires_at);
        inner.revision = inner.revision.saturating_add(1);
        self.persist_locked(&inner).map_err(|e| e.to_string())?;
        Ok(())
    }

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
        let mut pubkeys: Vec<[u8; 32]> = fleet_view.pubkeys.union(&sec_view.pubkeys).copied().collect();
        pubkeys.sort();
        let mut serials: Vec<u64> = fleet_view.serials.union(&sec_view.serials).copied().collect();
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

    fn persist_locked(&self, inner: &FleetInner) -> anyhow::Result<()> {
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
        let mut trusted: Vec<(String, u64)> = inner.extra_trust_roots.iter().map(|(k, v)| (hex::encode(k), *v)).collect();
        trusted.sort_by(|a, b| a.0.cmp(&b.0));
        let rev = self.revocation.snapshot_view();
        let (mut revoked_serials, mut revoked_uuids, mut revoked_pubkeys): (Vec<u64>, Vec<String>, Vec<String>) = (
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

fn inner_snapshot(m: &Mutex<FleetInner>) -> FleetInner {
    m.lock().unwrap().clone()
}

fn normalize_scopes(scopes: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    if out.is_empty() || !out.iter().any(|s| s == SCOPE_RELAY || s == "*") {
        out.push(SCOPE_RELAY.to_string());
    }
    Ok(out)
}

pub fn parse_pubkey_hex(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|_| "invalid hex public key".to_string())?;
    if raw.len() != 32 {
        return Err("public key must be 32 bytes (64 hex chars)".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}
