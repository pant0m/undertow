//! Server-signed TTL listener restore grants for `restore_listeners = "auto"`.

use undertow_crypto::{constant_time_eq, verify_ed25519_signature, IdentityKeyPair};

use super::{now_unix_secs, FleetError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerRestoreGrantV1 {
    pub uuid: String,
    pub listen_addr: String,
    pub expires_at: u64,
    pub signature: [u8; 64],
}

impl ListenerRestoreGrantV1 {
    fn signing_bytes_for(uuid: &str, listen_addr: &str, expires_at: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + uuid.len() + listen_addr.len());
        v.extend_from_slice(b"UT3-RESTORE-GRANT\0");
        v.extend_from_slice(uuid.as_bytes());
        v.push(b'|');
        v.extend_from_slice(listen_addr.as_bytes());
        v.push(b'|');
        v.extend_from_slice(&expires_at.to_be_bytes());
        v
    }

    pub fn issue(
        root: &IdentityKeyPair,
        uuid: &str,
        listen_addr: &str,
        ttl_secs: u64,
    ) -> Result<Self, FleetError> {
        Self::issue_at(root, uuid, listen_addr, ttl_secs, now_unix_secs())
    }

    pub fn issue_at(
        root: &IdentityKeyPair,
        uuid: &str,
        listen_addr: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Self, FleetError> {
        if listen_addr.trim().is_empty() || listen_addr.contains('\n') || listen_addr.len() > 256 {
            return Err(FleetError::InvalidFormat("invalid grant listen_addr"));
        }
        let expires_at = now.saturating_add(ttl_secs.max(1));
        let signature = root.sign(&Self::signing_bytes_for(uuid, listen_addr, expires_at))?;
        Ok(Self {
            uuid: uuid.to_string(),
            listen_addr: listen_addr.to_string(),
            expires_at,
            signature,
        })
    }

    pub fn verify(
        &self,
        uuid: &str,
        listen_addr: &str,
        trust_roots: &[[u8; 32]],
        now: u64,
    ) -> bool {
        if self.uuid != uuid || self.listen_addr != listen_addr || now >= self.expires_at {
            return false;
        }
        let msg = Self::signing_bytes_for(&self.uuid, &self.listen_addr, self.expires_at);
        trust_roots.iter().any(|pk| {
            pk.iter().any(|b| *b != 0)
                && verify_ed25519_signature(pk, &msg, &self.signature).is_ok()
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(120);
        out.push(1u8);
        out.push(self.uuid.len() as u8);
        out.extend_from_slice(self.uuid.as_bytes());
        let alen = u16::try_from(self.listen_addr.len()).unwrap_or(0);
        out.extend_from_slice(&alen.to_be_bytes());
        out.extend_from_slice(self.listen_addr.as_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        if bytes.len() < 1 + 1 + 10 + 2 + 1 + 8 + 64 || bytes[0] != 1 {
            return Err(FleetError::InvalidFormat("bad grant header"));
        }
        let ulen = bytes[1] as usize;
        let pos = 2 + ulen;
        if pos + 2 > bytes.len() {
            return Err(FleetError::InvalidFormat("truncated grant uuid"));
        }
        let uuid =
            String::from_utf8(bytes[2..pos].to_vec()).map_err(|_| FleetError::InvalidUuid)?;
        let alen = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        let astart = pos + 2;
        let aend = astart + alen;
        if aend + 8 + 64 != bytes.len() {
            return Err(FleetError::InvalidFormat("grant length mismatch"));
        }
        let listen_addr = String::from_utf8(bytes[astart..aend].to_vec())
            .map_err(|_| FleetError::InvalidFormat("non-utf8 listen_addr"))?;
        let expires_at = u64::from_be_bytes(bytes[aend..aend + 8].try_into().unwrap());
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[aend + 8..]);
        Ok(Self {
            uuid,
            listen_addr,
            expires_at,
            signature,
        })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, FleetError> {
        let raw = hex::decode(s.trim()).map_err(|_| FleetError::InvalidFormat("bad grant hex"))?;
        Self::from_bytes(&raw)
    }

    pub fn save_lines(path: &std::path::Path, grants: &[Self]) -> Result<(), FleetError> {
        let body = grants
            .iter()
            .map(|g| g.to_hex())
            .collect::<Vec<_>>()
            .join("\n");
        let text = format!("{body}\n");
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !parent.exists() {
                std::fs::create_dir_all(parent).map_err(undertow_crypto::CryptoError::Io)?;
            }
        }
        undertow_crypto::write_private_file(path, text.as_bytes())?;
        Ok(())
    }

    pub fn load_lines(path: &std::path::Path) -> Result<Vec<Self>, FleetError> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        undertow_crypto::validate_private_file(path)?;
        let meta = std::fs::metadata(path).map_err(undertow_crypto::CryptoError::Io)?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err(FleetError::LengthExceeded(meta.len() as usize));
        }
        let raw = std::fs::read_to_string(path).map_err(undertow_crypto::CryptoError::Io)?;
        let mut out = Vec::new();
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            out.push(Self::from_hex(line)?);
        }
        Ok(out)
    }

    pub fn same_subject(&self, other: &Self) -> bool {
        constant_time_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
            && self.listen_addr == other.listen_addr
    }
}
