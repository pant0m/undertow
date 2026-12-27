use super::cert::NodeCertV1;
use super::codec::*;
use super::error::FleetError;
use super::{
    is_valid_node_uuid, FLEET_FORMAT_VERSION, MAX_CERT_BYTES, MAX_SNAPSHOT_BYTES, TAG_SNAP,
};
use undertow_crypto::{constant_time_eq, fill_random, verify_ed25519_signature, IdentityKeyPair};

#[derive(Clone, PartialEq, Eq)]
pub struct FleetNodeRecord {
    pub uuid: String,
    pub ed25519_pub: [u8; 32],
    pub cert: NodeCertV1,
    pub envelope_key: [u8; 32],
}

impl FleetNodeRecord {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), FleetError> {
        if !is_valid_node_uuid(&self.uuid) || self.cert.uuid != self.uuid {
            return Err(FleetError::InvalidUuid);
        }
        out.extend_from_slice(self.uuid.as_bytes());
        push_bytes32(out, &self.ed25519_pub);
        let cb = self.cert.to_bytes();
        push_u32_be(out, cb.len() as u32);
        out.extend_from_slice(&cb);
        push_bytes32(out, &self.envelope_key);
        Ok(())
    }

    fn decode_from(c: &mut Cursor<'_>) -> Result<Self, FleetError> {
        let uuid = String::from_utf8(c.take(10)?.to_vec()).map_err(|_| FleetError::InvalidUuid)?;
        let ed25519_pub = c.arr32()?;
        let clen = c.u32()? as usize;
        if clen > MAX_CERT_BYTES {
            return Err(FleetError::LengthExceeded(clen));
        }
        let cert = NodeCertV1::from_bytes(c.take(clen)?)?;
        let envelope_key = c.arr32()?;
        if !is_valid_node_uuid(&uuid) || cert.uuid != uuid || cert.ed25519_pub != ed25519_pub {
            return Err(FleetError::InvalidState("node record cert mismatch"));
        }
        Ok(Self {
            uuid,
            ed25519_pub,
            cert,
            envelope_key,
        })
    }
}

/// Root-signed snapshot for cold standby replicas (signed canonical order, monotonic revision).
#[derive(Clone, PartialEq, Eq)]
pub struct FleetStateSnapshot {
    pub revision: u64,
    pub issued_at: u64,
    pub issuer_pub: [u8; 32],
    pub trusted_roots: Vec<[u8; 32]>,
    pub nodes: Vec<FleetNodeRecord>,
    pub revoked_uuids: Vec<String>,
    pub revoked_pubkeys: Vec<[u8; 32]>,
    pub revoked_serials: Vec<u64>,
    pub used_enroll_serials: Vec<u64>,
    pub signature: [u8; 64],
}

impl std::fmt::Debug for FleetStateSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetStateSnapshot")
            .field("revision", &self.revision)
            .field("nodes", &self.nodes.len())
            .field("revoked_serials", &self.revoked_serials.len())
            .finish_non_exhaustive()
    }
}

impl FleetStateSnapshot {
    pub fn canonicalize(&mut self) {
        self.nodes.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        self.revoked_uuids.sort();
        self.revoked_uuids.dedup();
        self.revoked_pubkeys.sort();
        self.revoked_pubkeys.dedup();
        self.revoked_serials.sort_unstable();
        self.revoked_serials.dedup();
        self.used_enroll_serials.sort_unstable();
        self.used_enroll_serials.dedup();
        self.trusted_roots.sort();
        self.trusted_roots.dedup();
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, FleetError> {
        let mut canonical = self.clone();
        canonical.canonicalize();
        if canonical.nodes.len() > 100_000
            || canonical.revoked_uuids.len() > 100_000
            || canonical.revoked_pubkeys.len() > 100_000
            || canonical.revoked_serials.len() > 100_000
            || canonical.used_enroll_serials.len() > 1_000_000
        {
            return Err(FleetError::LengthExceeded(canonical.nodes.len()));
        }
        let mut out = Vec::with_capacity(256 + canonical.nodes.len() * 220);
        out.extend_from_slice(TAG_SNAP);
        out.push(FLEET_FORMAT_VERSION);
        push_u64_be(&mut out, canonical.revision);
        push_u64_be(&mut out, canonical.issued_at);
        push_bytes32(&mut out, &canonical.issuer_pub);
        push_u32_be(&mut out, canonical.trusted_roots.len() as u32);
        for r in &canonical.trusted_roots {
            push_bytes32(&mut out, r);
        }
        push_u32_be(&mut out, canonical.nodes.len() as u32);
        for n in &canonical.nodes {
            n.encode_into(&mut out)?;
        }
        push_u32_be(&mut out, canonical.revoked_uuids.len() as u32);
        for u in &canonical.revoked_uuids {
            push_str(&mut out, u)?;
        }
        push_u32_be(&mut out, canonical.revoked_pubkeys.len() as u32);
        for pk in &canonical.revoked_pubkeys {
            push_bytes32(&mut out, pk);
        }
        push_u32_be(&mut out, canonical.revoked_serials.len() as u32);
        for s in &canonical.revoked_serials {
            push_u64_be(&mut out, *s);
        }
        push_u32_be(&mut out, canonical.used_enroll_serials.len() as u32);
        for s in &canonical.used_enroll_serials {
            push_u64_be(&mut out, *s);
        }
        Ok(out)
    }

    pub fn sign(&mut self, root: &IdentityKeyPair, now: u64) -> Result<(), FleetError> {
        self.issued_at = now;
        self.issuer_pub = root.public_key_bytes();
        self.canonicalize();
        let body = self.signing_bytes()?;
        self.signature = root.sign(&body)?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, FleetError> {
        let mut out = self.signing_bytes()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(FleetError::LengthExceeded(bytes.len()));
        }
        let mut c = Cursor::new(bytes);
        if c.take(TAG_SNAP.len())? != TAG_SNAP {
            return Err(FleetError::InvalidFormat("bad snapshot domain tag"));
        }
        if c.u8()? != FLEET_FORMAT_VERSION {
            return Err(FleetError::InvalidFormat("unsupported snapshot version"));
        }
        let revision = c.u64()?;
        let issued_at = c.u64()?;
        let issuer_pub = c.arr32()?;
        let root_count = c.u32()? as usize;
        if root_count > 256 {
            return Err(FleetError::LengthExceeded(root_count));
        }
        let mut trusted_roots = Vec::with_capacity(root_count);
        for _ in 0..root_count {
            trusted_roots.push(c.arr32()?);
        }
        let node_count = c.u32()? as usize;
        if node_count > 100_000 {
            return Err(FleetError::LengthExceeded(node_count));
        }
        let mut nodes = Vec::with_capacity(node_count.min(4096));
        for _ in 0..node_count {
            nodes.push(FleetNodeRecord::decode_from(&mut c)?);
        }
        let u_count = c.u32()? as usize;
        if u_count > 100_000 {
            return Err(FleetError::LengthExceeded(u_count));
        }
        let mut revoked_uuids = Vec::with_capacity(u_count.min(4096));
        for _ in 0..u_count {
            revoked_uuids.push(c.string(64)?);
        }
        let pk_count = c.u32()? as usize;
        if pk_count > 100_000 {
            return Err(FleetError::LengthExceeded(pk_count));
        }
        let mut revoked_pubkeys = Vec::with_capacity(pk_count.min(4096));
        for _ in 0..pk_count {
            revoked_pubkeys.push(c.arr32()?);
        }
        let s_count = c.u32()? as usize;
        if s_count > 100_000 {
            return Err(FleetError::LengthExceeded(s_count));
        }
        let mut revoked_serials = Vec::with_capacity(s_count.min(4096));
        for _ in 0..s_count {
            revoked_serials.push(c.u64()?);
        }
        let t_count = c.u32()? as usize;
        if t_count > 1_000_000 {
            return Err(FleetError::LengthExceeded(t_count));
        }
        let mut used_enroll_serials = Vec::with_capacity(t_count.min(4096));
        for _ in 0..t_count {
            used_enroll_serials.push(c.u64()?);
        }
        let signature = c.arr64()?;
        c.finish()?;
        Ok(Self {
            revision,
            issued_at,
            issuer_pub,
            trusted_roots,
            nodes,
            revoked_uuids,
            revoked_pubkeys,
            revoked_serials,
            used_enroll_serials,
            signature,
        })
    }

    pub fn to_hex(&self) -> Result<String, FleetError> {
        Ok(hex::encode(self.to_bytes()?))
    }

    pub fn from_hex(s: &str) -> Result<Self, FleetError> {
        let raw =
            hex::decode(s.trim()).map_err(|_| FleetError::InvalidFormat("bad snapshot hex"))?;
        Self::from_bytes(&raw)
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), FleetError> {
        let bytes = self.to_bytes()?;
        write_hex_file(path, &bytes)
    }

    pub fn load(path: &std::path::Path) -> Result<Self, FleetError> {
        let raw = read_hex_file(path, MAX_SNAPSHOT_BYTES)?;
        Self::from_bytes(&raw)
    }

    pub fn verify(&self, trust_roots: &[[u8; 32]]) -> Result<(), FleetError> {
        if !trust_roots
            .iter()
            .any(|r| constant_time_eq(r, &self.issuer_pub))
        {
            return Err(FleetError::UntrustedRoot);
        }
        verify_ed25519_signature(&self.issuer_pub, &self.signing_bytes()?, &self.signature)?;
        Ok(())
    }

    pub fn random_envelope_key() -> Result<[u8; 32], FleetError> {
        let mut k = [0u8; 32];
        fill_random(&mut k)?;
        Ok(k)
    }
}
