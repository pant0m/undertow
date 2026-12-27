use super::codec::*;
use super::error::FleetError;
use super::{
    is_valid_node_uuid, CLOCK_SKEW_SECS, FLEET_FORMAT_VERSION, MAX_BUNDLE_BYTES, MAX_CERT_BYTES,
    MAX_SCOPES, MAX_SCOPE_LEN, TAG_CERT,
};
use undertow_crypto::{constant_time_eq, verify_ed25519_signature, IdentityKeyPair};

/// Root-signed node certificate binding a 10-character UUID to an Ed25519 identity key.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeCertV1 {
    pub serial: u64,
    pub uuid: String,
    pub ed25519_pub: [u8; 32],
    pub issuer_pub: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub scopes: Vec<String>,
    pub signature: [u8; 64],
}

impl std::fmt::Debug for NodeCertV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCertV1")
            .field("serial", &self.serial)
            .field("uuid", &self.uuid)
            .field("ed25519_pub", &hex::encode(self.ed25519_pub))
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl NodeCertV1 {
    pub const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;

    pub fn issue(
        root: &IdentityKeyPair,
        serial: u64,
        uuid: &str,
        ed25519_pub: [u8; 32],
        scopes: Vec<String>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Self, FleetError> {
        if ttl_secs == 0 {
            return Err(FleetError::InvalidValidityWindow);
        }
        let mut cert = Self {
            serial,
            uuid: uuid.to_string(),
            ed25519_pub,
            issuer_pub: root.public_key_bytes(),
            issued_at: now,
            expires_at: now.saturating_add(ttl_secs),
            scopes,
            signature: [0u8; 64],
        };
        cert.validate_fields()?;
        cert.signature = root.sign(&cert.signing_bytes())?;
        Ok(cert)
    }

    fn validate_fields(&self) -> Result<(), FleetError> {
        validate_pubkey(&self.ed25519_pub)?;
        validate_pubkey(&self.issuer_pub)?;
        if !is_valid_node_uuid(&self.uuid) {
            return Err(FleetError::InvalidUuid);
        }
        if self.expires_at <= self.issued_at {
            return Err(FleetError::InvalidValidityWindow);
        }
        validate_scopes(&self.scopes)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(200);
        out.extend_from_slice(TAG_CERT);
        out.push(FLEET_FORMAT_VERSION);
        push_u64_be(&mut out, self.serial);
        out.extend_from_slice(self.uuid.as_bytes());
        push_bytes32(&mut out, &self.ed25519_pub);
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
        if bytes.len() > MAX_CERT_BYTES {
            return Err(FleetError::LengthExceeded(bytes.len()));
        }
        let mut c = Cursor::new(bytes);
        if c.take(TAG_CERT.len())? != TAG_CERT {
            return Err(FleetError::InvalidFormat("bad cert domain tag"));
        }
        if c.u8()? != FLEET_FORMAT_VERSION {
            return Err(FleetError::InvalidFormat("unsupported cert version"));
        }
        let serial = c.u64()?;
        let uuid = String::from_utf8(c.take(10)?.to_vec())
            .map_err(|_| FleetError::InvalidFormat("bad uuid"))?;
        let ed25519_pub = c.arr32()?;
        let issuer_pub = c.arr32()?;
        let issued_at = c.u64()?;
        let expires_at = c.u64()?;
        let scopes = c.str_list(MAX_SCOPES, MAX_SCOPE_LEN)?;
        let signature = c.arr64()?;
        c.finish()?;
        let cert = Self {
            serial,
            uuid,
            ed25519_pub,
            issuer_pub,
            issued_at,
            expires_at,
            scopes,
            signature,
        };
        cert.validate_fields()?;
        Ok(cert)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, FleetError> {
        let raw = hex::decode(s.trim()).map_err(|_| FleetError::InvalidFormat("bad cert hex"))?;
        Self::from_bytes(&raw)
    }

    pub fn verify(&self, trust_roots: &[[u8; 32]], now: u64) -> Result<(), FleetError> {
        self.validate_fields()?;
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

    pub fn has_scope(&self, wanted: &str) -> bool {
        self.scopes.iter().any(|s| s == "*" || s == wanted)
    }

    pub fn require_scope(&self, wanted: &str) -> Result<(), FleetError> {
        if self.has_scope(wanted) {
            Ok(())
        } else {
            Err(FleetError::MissingScope(wanted.to_string()))
        }
    }
}

/// Private per-node credential bundle: signed certificate plus a random 32-byte per-node
/// bootstrap envelope key shared only with the controller (never with relays).
#[derive(Clone, PartialEq, Eq)]
pub struct NodeIdentityBundle {
    pub cert: NodeCertV1,
    pub envelope_key: [u8; 32],
}

impl std::fmt::Debug for NodeIdentityBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentityBundle")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

impl NodeIdentityBundle {
    pub fn uuid(&self) -> &str {
        &self.cert.uuid
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let cert = self.cert.to_bytes();
        let mut out = Vec::with_capacity(1 + 4 + cert.len() + 32);
        out.push(FLEET_FORMAT_VERSION);
        push_u32_be(&mut out, cert.len() as u32);
        out.extend_from_slice(&cert);
        push_bytes32(&mut out, &self.envelope_key);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FleetError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(FleetError::LengthExceeded(bytes.len()));
        }
        let mut c = Cursor::new(bytes);
        if c.u8()? != FLEET_FORMAT_VERSION {
            return Err(FleetError::InvalidFormat("unsupported bundle version"));
        }
        let cert_len = c.u32()? as usize;
        if cert_len > MAX_CERT_BYTES {
            return Err(FleetError::LengthExceeded(cert_len));
        }
        let cert = NodeCertV1::from_bytes(c.take(cert_len)?)?;
        let envelope_key = c.arr32()?;
        c.finish()?;
        Ok(Self { cert, envelope_key })
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), FleetError> {
        write_hex_file(path, &self.to_bytes())
    }

    pub fn load(path: &std::path::Path) -> Result<Self, FleetError> {
        let raw = read_hex_file(path, MAX_BUNDLE_BYTES)?;
        Self::from_bytes(&raw)
    }
}
