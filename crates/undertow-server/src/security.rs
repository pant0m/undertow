use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use undertow_protocol::E2eKeyring;
use undertow_transport::RevocationView;
use undertow_transport::{
    constant_time_eq, derive_psk, verify_ed25519_signature, E2eSessionCipher, EphemeralX25519,
    IdentityKeyPair, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
};

use crate::revocation::{
    load_revocation_file, save_revocation_file, RevocationRecord, REVOCATION_VERSION,
};

pub const MAX_CHILDREN_PER_NODE: usize = 1024;

pub type PreparedE2eSession = (Arc<E2eSessionCipher>, [u8; 32], Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreDurability {
    Saved,
    Failed,
    NotConfigured,
    NotApplicable,
}

/// Central zero-trust identity, TOFU public-key binding, E2E keyring, and node revocation authority.
pub struct NodeSecurityRegistry {
    server_identity: IdentityKeyPair,
    e2e_keyring: E2eKeyring,
    node_pubkeys: RwLock<HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>>,
    revoked_pubkeys: RwLock<HashSet<[u8; ED25519_PUBLIC_KEY_LEN]>>,
    revoked_uuids: RwLock<HashSet<String>>,
    revoked_serials: RwLock<HashSet<u64>>,
    revocation_file: Option<PathBuf>,
    persist_mu: Mutex<()>,
}

impl NodeSecurityRegistry {
    pub fn new(identity_file: Option<&Path>) -> anyhow::Result<Self> {
        let server_identity = match identity_file {
            Some(p) => IdentityKeyPair::load_or_generate_file(p)?,
            None => IdentityKeyPair::generate()?,
        };
        Ok(Self {
            server_identity,
            e2e_keyring: E2eKeyring::new(),
            node_pubkeys: RwLock::new(HashMap::new()),
            revoked_pubkeys: RwLock::new(HashSet::new()),
            revoked_uuids: RwLock::new(HashSet::new()),
            revoked_serials: RwLock::new(HashSet::new()),
            revocation_file: None,
            persist_mu: Mutex::new(()),
        })
    }

    pub fn with_identity(server_identity: IdentityKeyPair) -> Self {
        Self {
            server_identity,
            e2e_keyring: E2eKeyring::new(),
            node_pubkeys: RwLock::new(HashMap::new()),
            revoked_pubkeys: RwLock::new(HashSet::new()),
            revoked_uuids: RwLock::new(HashSet::new()),
            revoked_serials: RwLock::new(HashSet::new()),
            revocation_file: None,
            persist_mu: Mutex::new(()),
        }
    }

    /// Attaches a persistent revocation file (`0600` on Unix). Loads existing revocations before
    /// serving traffic and fails closed on corrupt JSON, bad hex keys, or unsafe permissions.
    pub fn with_revocation_file(
        mut self,
        revocation_file: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        if let Some(ref path) = revocation_file {
            let rec = load_revocation_file(path)?;
            {
                let mut uuids = self.revoked_uuids.write().unwrap();
                for u in rec.uuids {
                    uuids.insert(u);
                }
            }
            {
                let mut pks = self.revoked_pubkeys.write().unwrap();
                for pk_hex in rec.pubkeys_hex {
                    let bytes = hex::decode(&pk_hex)?;
                    let mut arr = [0u8; ED25519_PUBLIC_KEY_LEN];
                    arr.copy_from_slice(&bytes);
                    pks.insert(arr);
                }
            }
            {
                self.revoked_serials.write().unwrap().extend(rec.serials);
            }
        }
        self.revocation_file = revocation_file;
        Ok(self)
    }

    fn persist_revocations_locked(&self) -> anyhow::Result<()> {
        if let Some(ref path) = self.revocation_file {
            let mut uuids: Vec<String> =
                self.revoked_uuids.read().unwrap().iter().cloned().collect();
            uuids.sort();
            let mut pubkeys_hex: Vec<String> = self
                .revoked_pubkeys
                .read()
                .unwrap()
                .iter()
                .map(hex::encode)
                .collect();
            pubkeys_hex.sort();
            let mut serials: Vec<u64> = self
                .revoked_serials
                .read()
                .unwrap()
                .iter()
                .copied()
                .collect();
            serials.sort_unstable();
            save_revocation_file(
                path,
                &RevocationRecord {
                    version: REVOCATION_VERSION,
                    uuids,
                    pubkeys_hex,
                    serials,
                },
            )?;
        }
        Ok(())
    }

    pub fn server_identity(&self) -> &IdentityKeyPair {
        &self.server_identity
    }

    pub fn server_pubkey_hex(&self) -> String {
        self.server_identity.public_key_hex()
    }

    pub fn e2e_keyring(&self) -> &E2eKeyring {
        &self.e2e_keyring
    }

    pub fn has_e2e_session(&self, node_uuid: &str) -> bool {
        self.e2e_keyring.has_session(node_uuid)
    }

    pub fn clear_node_e2e(&self, node_uuid: &str) {
        self.e2e_keyring.remove(node_uuid);
    }

    pub fn pubkey_hex_for(&self, node_uuid: &str) -> Option<String> {
        self.node_pubkeys
            .read()
            .unwrap()
            .get(node_uuid)
            .map(hex::encode)
    }

    pub fn is_revoked(
        &self,
        uuid: Option<&str>,
        pubkey: Option<&[u8; ED25519_PUBLIC_KEY_LEN]>,
    ) -> bool {
        if let Some(u) = uuid {
            if self.revoked_uuids.read().unwrap().contains(u) {
                return true;
            }
        }
        if let Some(pk) = pubkey {
            if self.revoked_pubkeys.read().unwrap().contains(pk) {
                return true;
            }
        }
        false
    }

    /// Revokes `node_uuid` and its bound Ed25519 public key (if known), wipes its E2E session key,
    /// and atomically persists the revocation record when `--revocation-file` is configured.
    /// If persistence fails, returns `Err` so callers never report durable success.
    pub fn revoke_node(&self, node_uuid: &str) -> anyhow::Result<String> {
        let (label, durability, err_msg, _) = self.revoke_node_detailed(node_uuid, None, None);
        if durability == StoreDurability::Failed {
            anyhow::bail!(
                "{}",
                err_msg.unwrap_or_else(|| "revocation persistence failed".into())
            );
        }
        Ok(label)
    }

    /// Blocks `node_uuid` (plus optional fleet pubkey & cert serial) in memory FIRST and then
    /// attempts a single atomic persistence write, returning `(label, durability, err_msg, had_key)`
    /// without short-circuiting so callers can continue disconnect/cleanup/audit honestly.
    pub fn revoke_node_detailed(
        &self,
        node_uuid: &str,
        extra_serial: Option<u64>,
        extra_pk: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
    ) -> (String, StoreDurability, Option<String>, bool) {
        let _guard = self.persist_mu.lock().unwrap();
        self.revoked_uuids
            .write()
            .unwrap()
            .insert(node_uuid.to_string());
        self.e2e_keyring.remove(node_uuid);
        let pk_opt = self
            .node_pubkeys
            .read()
            .unwrap()
            .get(node_uuid)
            .copied()
            .or(extra_pk);
        let had_key = pk_opt.is_some();
        let label = if let Some(pk) = pk_opt {
            self.revoked_pubkeys.write().unwrap().insert(pk);
            format!("{node_uuid}:{}", hex::encode(pk))
        } else {
            node_uuid.to_string()
        };
        if let Some(serial) = extra_serial {
            self.revoked_serials.write().unwrap().insert(serial);
        }
        if self.revocation_file.is_none() {
            return (label, StoreDurability::NotConfigured, None, had_key);
        }
        match self.persist_revocations_locked() {
            Ok(()) => (label, StoreDurability::Saved, None, had_key),
            Err(e) => (label, StoreDurability::Failed, Some(e.to_string()), had_key),
        }
    }

    pub fn revocation_counts(&self) -> (usize, usize, usize) {
        (
            self.revoked_uuids.read().unwrap().len(),
            self.revoked_pubkeys.read().unwrap().len(),
            self.revoked_serials.read().unwrap().len(),
        )
    }

    pub fn revoke_pubkey_bytes(&self, pubkey: [u8; ED25519_PUBLIC_KEY_LEN]) -> anyhow::Result<()> {
        let _guard = self.persist_mu.lock().unwrap();
        self.revoked_pubkeys.write().unwrap().insert(pubkey);
        self.persist_revocations_locked()?;
        Ok(())
    }

    pub fn revoke_serial(&self, serial: u64) -> anyhow::Result<()> {
        let _guard = self.persist_mu.lock().unwrap();
        self.revoked_serials.write().unwrap().insert(serial);
        self.persist_revocations_locked()?;
        Ok(())
    }

    pub fn is_serial_revoked(&self, serial: u64) -> bool {
        self.revoked_serials.read().unwrap().contains(&serial)
    }

    pub fn revocation_view(&self) -> RevocationView {
        RevocationView {
            uuids: self.revoked_uuids.read().unwrap().clone(),
            pubkeys: self.revoked_pubkeys.read().unwrap().clone(),
            serials: self.revoked_serials.read().unwrap().clone(),
        }
    }

    pub fn revoked_serials_list(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .revoked_serials
            .read()
            .unwrap()
            .iter()
            .copied()
            .collect();
        v.sort_unstable();
        v
    }

    pub fn revoked_list(&self) -> Vec<String> {
        let mut out: Vec<String> = self.revoked_uuids.read().unwrap().iter().cloned().collect();
        for pk in self.revoked_pubkeys.read().unwrap().iter() {
            out.push(format!("pubkey:{}", hex::encode(pk)));
        }
        out.sort();
        out
    }

    /// Validates a node's `E2eKeyAnnounce` (revocation, TOFU binding, signature) and derives the
    /// candidate `E2eSessionCipher` WITHOUT activating it in `e2e_keyring` yet. The caller must
    /// send and flush `E2eKeyEstablish` to the node first, then call `install_prepared_e2e`, so
    /// that no `0x02` frame can ever precede `E2eKeyEstablish` on the wire.
    pub fn verify_and_prepare_e2e(
        &self,
        node_uuid: &str,
        fleet_secret: &str,
        node_eph_pub: [u8; 32],
        node_identity_pub: [u8; ED25519_PUBLIC_KEY_LEN],
        signature: &[u8],
    ) -> Result<PreparedE2eSession, String> {
        let psk = derive_psk(fleet_secret).map_err(|_| "PSK derivation failed".to_string())?;
        self.verify_and_prepare_e2e_domain(
            node_uuid,
            &psk,
            node_eph_pub,
            node_identity_pub,
            signature,
        )
    }

    pub fn verify_and_prepare_e2e_domain(
        &self,
        node_uuid: &str,
        domain_psk: &[u8; 32],
        node_eph_pub: [u8; 32],
        node_identity_pub: [u8; ED25519_PUBLIC_KEY_LEN],
        signature: &[u8],
    ) -> Result<PreparedE2eSession, String> {
        if self.is_revoked(Some(node_uuid), Some(&node_identity_pub)) {
            return Err(format!("node {node_uuid} is revoked"));
        }
        if signature.len() != ED25519_SIGNATURE_LEN {
            return Err("invalid node Ed25519 signature length".to_string());
        }
        let mut sig_arr = [0u8; ED25519_SIGNATURE_LEN];
        sig_arr.copy_from_slice(signature);

        let mut node_sig_in = Vec::with_capacity(20 + node_uuid.len() + 32);
        node_sig_in.extend_from_slice(b"ut-v2-e2e-node:");
        node_sig_in.extend_from_slice(node_uuid.as_bytes());
        node_sig_in.extend_from_slice(&node_eph_pub);
        verify_ed25519_signature(&node_identity_pub, &node_sig_in, &sig_arr)
            .map_err(|_| "node Ed25519 signature verification failed".to_string())?;

        // TOFU public-key binding: prevent another node from hijacking an established UUID.
        {
            let mut map = self.node_pubkeys.write().unwrap();
            if let Some(existing) = map.get(node_uuid) {
                if !constant_time_eq(existing, &node_identity_pub) {
                    return Err(format!(
                        "TOFU public-key mismatch for node {node_uuid} (UUID hijack blocked)"
                    ));
                }
            } else {
                map.insert(node_uuid.to_string(), node_identity_pub);
            }
        }

        let ctrl_eph = EphemeralX25519::generate()
            .map_err(|_| "failed to generate controller X25519 key".to_string())?;
        let ctrl_eph_pub = ctrl_eph.public_key();
        let shared = ctrl_eph
            .diffie_hellman(&node_eph_pub)
            .map_err(|_| "X25519 key agreement failed".to_string())?;
        let cipher = E2eSessionCipher::from_shared_secret(&shared, domain_psk, node_uuid, true)
            .map_err(|_| "E2E cipher initialization failed".to_string())?;

        let mut srv_sig_in = Vec::with_capacity(20 + node_uuid.len() + 64);
        srv_sig_in.extend_from_slice(b"ut-v2-e2e-ctrl:");
        srv_sig_in.extend_from_slice(node_uuid.as_bytes());
        srv_sig_in.extend_from_slice(&node_eph_pub);
        srv_sig_in.extend_from_slice(&ctrl_eph_pub);
        let srv_sig = self
            .server_identity
            .sign(&srv_sig_in)
            .map_err(|_| "server Ed25519 signing failed".to_string())?;

        Ok((Arc::new(cipher), ctrl_eph_pub, srv_sig.to_vec()))
    }

    pub fn install_prepared_e2e(&self, node_uuid: &str, cipher: Arc<E2eSessionCipher>) {
        if !self.is_revoked(Some(node_uuid), None) {
            self.e2e_keyring.install(node_uuid, cipher);
        }
    }
}
