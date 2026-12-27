use super::codec::*;
use super::error::FleetError;
use super::{
    CLOCK_SKEW_SECS, FLEET_FORMAT_VERSION, MAX_SCOPES, MAX_SCOPE_LEN, MAX_TOKEN_BYTES, TAG_REQ,
    TAG_ROT, TAG_TOKEN,
};
use undertow_crypto::{constant_time_eq, verify_ed25519_signature, IdentityKeyPair};

/// One-time, root-signed enrollment token used to bootstrap a node cert online.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollTokenV1 {
    pub serial: u64,
    pub issuer_pub: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub scopes: Vec<String>,
    pub signature: [u8; 64],
}

impl std::fmt::Debug for EnrollTokenV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollTokenV1")
            .field("serial", &self.serial)
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl EnrollTokenV1 {
    pub fn issue(
        root: &IdentityKeyPair,
        serial: u64,
        scopes: Vec<String>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Self, FleetError> {
        if ttl_secs == 0 {
            return Err(FleetError::InvalidValidityWindow);
        }
        validate_scopes(&scopes)?;
        let mut t = Self {
            serial,
            issuer_pub: root.public_key_bytes(),
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
            scopes,
            signature: [0u8; 64],
        };
        t.signature = root.sign(&t.signing_bytes())?;
        Ok(t)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(180);
        out.extend_from_slice(TAG_TOKEN);
        out.push(FLEET_FORMAT_VERSION);
        push_u64_be(&mut out, self.serial);
        push_bytes32(&mut out, &self.issuer_pub);
        push_u64_be(&mut out, self.issued_at);
        push_u64_be(&mut out, self.expires_at);
        let _ = push_str_list(&mut out, &self.scopes);
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_bytes();
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(FleetError::LengthExceeded(bytes.len()));
        }
        let mut c = Cursor::new(bytes);
        if c.take(TAG_TOKEN.len())? != TAG_TOKEN {
            return Err(FleetError::InvalidFormat("bad token domain tag"));
        }
        if c.u8()? != FLEET_FORMAT_VERSION {
            return Err(FleetError::InvalidFormat("unsupported token version"));
        }
        let serial = c.u64()?;
        let issuer_pub = c.arr32()?;
        let issued_at = c.u64()?;
        let expires_at = c.u64()?;
        let scopes = c.str_list(MAX_SCOPES, MAX_SCOPE_LEN)?;
        let signature = c.arr64()?;
        c.finish()?;
        let t = Self {
            serial,
            issuer_pub,
            issued_at,
            expires_at,
            scopes,
            signature,
        };
        validate_pubkey(&t.issuer_pub)?;
        validate_scopes(&t.scopes)?;
        if t.expires_at <= t.issued_at {
            return Err(FleetError::InvalidValidityWindow);
        }
        Ok(t)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, FleetError> {
        let raw = hex::decode(s.trim()).map_err(|_| FleetError::InvalidFormat("bad token hex"))?;
        Self::from_bytes(&raw)
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), FleetError> {
        write_hex_file(path, &self.to_bytes())
    }

    pub fn load(path: &std::path::Path) -> Result<Self, FleetError> {
        let raw = read_hex_file(path, MAX_TOKEN_BYTES)?;
        Self::from_bytes(&raw)
    }

    pub fn verify(&self, trust_roots: &[[u8; 32]], now: u64) -> Result<(), FleetError> {
        if !trust_roots
            .iter()
            .any(|r| constant_time_eq(r, &self.issuer_pub))
        {
            return Err(FleetError::UntrustedRoot);
        }
        verify_ed25519_signature(&self.issuer_pub, &self.signing_bytes(), &self.signature)?;
        if now.saturating_add(CLOCK_SKEW_SECS) < self.issued_at {
            return Err(FleetError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(FleetError::Expired);
        }
        Ok(())
    }
}

/// Client-side enrollment request; `proof_sig` proves possession of the node Ed25519 private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollRequest {
    pub token: EnrollTokenV1,
    pub node_pub: [u8; 32],
    pub nonce: [u8; 32],
    pub timestamp: u64,
    pub proof_sig: [u8; 64],
}

impl EnrollRequest {
    pub fn new(
        identity: &IdentityKeyPair,
        token: EnrollTokenV1,
        nonce: [u8; 32],
        now: u64,
    ) -> Result<Self, FleetError> {
        let mut r = Self {
            token,
            node_pub: identity.public_key_bytes(),
            nonce,
            timestamp: now,
            proof_sig: [0u8; 64],
        };
        r.proof_sig = identity.sign(&r.proof_bytes())?;
        Ok(r)
    }

    pub fn proof_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(TAG_REQ);
        push_u64_be(&mut out, self.token.serial);
        push_bytes32(&mut out, &self.node_pub);
        push_bytes32(&mut out, &self.nonce);
        push_u64_be(&mut out, self.timestamp);
        out
    }

    pub fn verify_proof(&self, now: u64) -> Result<(), FleetError> {
        validate_pubkey(&self.node_pub)?;
        if now.abs_diff(self.timestamp) > CLOCK_SKEW_SECS {
            return Err(FleetError::InvalidKeyProof);
        }
        verify_ed25519_signature(&self.node_pub, &self.proof_bytes(), &self.proof_sig)
            .map_err(|_| FleetError::InvalidKeyProof)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let tb = self.token.to_bytes();
        let mut out = Vec::with_capacity(4 + tb.len() + 32 + 32 + 8 + 64);
        push_u32_be(&mut out, tb.len() as u32);
        out.extend_from_slice(&tb);
        push_bytes32(&mut out, &self.node_pub);
        push_bytes32(&mut out, &self.nonce);
        push_u64_be(&mut out, self.timestamp);
        out.extend_from_slice(&self.proof_sig);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        if bytes.len() > MAX_TOKEN_BYTES + 256 {
            return Err(FleetError::LengthExceeded(bytes.len()));
        }
        let mut c = Cursor::new(bytes);
        let tlen = c.u32()? as usize;
        if tlen > MAX_TOKEN_BYTES {
            return Err(FleetError::LengthExceeded(tlen));
        }
        let token = EnrollTokenV1::from_bytes(c.take(tlen)?)?;
        let node_pub = c.arr32()?;
        let nonce = c.arr32()?;
        let timestamp = c.u64()?;
        let proof_sig = c.arr64()?;
        c.finish()?;
        Ok(Self {
            token,
            node_pub,
            nonce,
            timestamp,
            proof_sig,
        })
    }
}

/// Dual-signed server root rotation record: old root signs handover and new root signs acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRotationRecord {
    pub old_root_pub: [u8; 32],
    pub new_root_pub: [u8; 32],
    pub effective_at: u64,
    pub expires_at: u64,
    pub old_sig: [u8; 64],
    pub new_sig: [u8; 64],
}

impl ServerRotationRecord {
    pub fn issue(
        old_root: &IdentityKeyPair,
        new_root: &IdentityKeyPair,
        effective_at: u64,
        grace_secs: u64,
    ) -> Result<Self, FleetError> {
        if grace_secs == 0 {
            return Err(FleetError::InvalidValidityWindow);
        }
        let mut r = Self {
            old_root_pub: old_root.public_key_bytes(),
            new_root_pub: new_root.public_key_bytes(),
            effective_at,
            expires_at: effective_at.saturating_add(grace_secs),
            old_sig: [0u8; 64],
            new_sig: [0u8; 64],
        };
        let body = r.signing_bytes();
        r.old_sig = old_root.sign(&body)?;
        r.new_sig = new_root.sign(&body)?;
        Ok(r)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(TAG_ROT);
        out.push(FLEET_FORMAT_VERSION);
        push_bytes32(&mut out, &self.old_root_pub);
        push_bytes32(&mut out, &self.new_root_pub);
        push_u64_be(&mut out, self.effective_at);
        push_u64_be(&mut out, self.expires_at);
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_bytes();
        out.extend_from_slice(&self.old_sig);
        out.extend_from_slice(&self.new_sig);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        let mut c = Cursor::new(bytes);
        if c.take(TAG_ROT.len())? != TAG_ROT {
            return Err(FleetError::InvalidFormat("bad rotation domain tag"));
        }
        if c.u8()? != FLEET_FORMAT_VERSION {
            return Err(FleetError::InvalidFormat("unsupported rotation version"));
        }
        let old_root_pub = c.arr32()?;
        let new_root_pub = c.arr32()?;
        let effective_at = c.u64()?;
        let expires_at = c.u64()?;
        let old_sig = c.arr64()?;
        let new_sig = c.arr64()?;
        c.finish()?;
        if expires_at <= effective_at {
            return Err(FleetError::InvalidValidityWindow);
        }
        validate_pubkey(&old_root_pub)?;
        validate_pubkey(&new_root_pub)?;
        Ok(Self {
            old_root_pub,
            new_root_pub,
            effective_at,
            expires_at,
            old_sig,
            new_sig,
        })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, FleetError> {
        let raw =
            hex::decode(s.trim()).map_err(|_| FleetError::InvalidFormat("bad rotation hex"))?;
        Self::from_bytes(&raw)
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), FleetError> {
        write_hex_file(path, &self.to_bytes())
    }

    pub fn load(path: &std::path::Path) -> Result<Self, FleetError> {
        let raw = read_hex_file(path, 1024)?;
        Self::from_bytes(&raw)
    }

    /// Verifies both signatures; old root must be in `currently_trusted_roots`.
    pub fn verify(&self, currently_trusted_roots: &[[u8; 32]], now: u64) -> Result<(), FleetError> {
        if !currently_trusted_roots
            .iter()
            .any(|r| constant_time_eq(r, &self.old_root_pub))
        {
            return Err(FleetError::UntrustedRoot);
        }
        let body = self.signing_bytes();
        verify_ed25519_signature(&self.old_root_pub, &body, &self.old_sig)?;
        verify_ed25519_signature(&self.new_root_pub, &body, &self.new_sig)?;
        if now.saturating_add(CLOCK_SKEW_SECS) < self.effective_at || now >= self.expires_at {
            return Err(FleetError::Expired);
        }
        Ok(())
    }
}
