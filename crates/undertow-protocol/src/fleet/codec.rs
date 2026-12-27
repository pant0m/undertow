use super::error::FleetError;

pub(super) fn push_bytes32(out: &mut Vec<u8>, v: &[u8; 32]) {
    out.extend_from_slice(v);
}

pub(super) fn push_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(super) fn push_u32_be(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(super) fn push_u64_be(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(super) fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), FleetError> {
    let len = u16::try_from(s.len()).map_err(|_| FleetError::LengthExceeded(s.len()))?;
    push_u16_be(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

pub(super) fn push_str_list(out: &mut Vec<u8>, items: &[String]) -> Result<(), FleetError> {
    let count = u16::try_from(items.len()).map_err(|_| FleetError::LengthExceeded(items.len()))?;
    push_u16_be(out, count);
    for item in items {
        push_str(out, item)?;
    }
    Ok(())
}

pub(super) struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], FleetError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(FleetError::InvalidFormat("length overflow"))?;
        if end > self.data.len() {
            return Err(FleetError::InvalidFormat("unexpected end of input"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, FleetError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, FleetError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, FleetError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, FleetError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn arr32(&mut self) -> Result<[u8; 32], FleetError> {
        let s = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn arr64(&mut self) -> Result<[u8; 64], FleetError> {
        let s = self.take(64)?;
        let mut out = [0u8; 64];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn string(&mut self, max_len: usize) -> Result<String, FleetError> {
        let len = self.u16()? as usize;
        if len > max_len {
            return Err(FleetError::LengthExceeded(len));
        }
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec()).map_err(|_| FleetError::InvalidFormat("non-UTF-8 string"))
    }

    pub fn str_list(
        &mut self,
        max_count: usize,
        max_item_len: usize,
    ) -> Result<Vec<String>, FleetError> {
        let count = self.u16()? as usize;
        if count > max_count {
            return Err(FleetError::LengthExceeded(count));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.string(max_item_len)?);
        }
        Ok(out)
    }

    pub fn finish(self) -> Result<(), FleetError> {
        if self.pos != self.data.len() {
            return Err(FleetError::TrailingBytes);
        }
        Ok(())
    }
}

pub(super) fn read_hex_file(
    path: &std::path::Path,
    max_bytes: usize,
) -> Result<Vec<u8>, FleetError> {
    undertow_crypto::validate_private_file(path)?;
    let meta = std::fs::metadata(path).map_err(undertow_crypto::CryptoError::Io)?;
    if meta.len() > (max_bytes * 2 + 16) as u64 {
        return Err(FleetError::LengthExceeded(max_bytes));
    }
    let raw = undertow_crypto::read_private_secret(path)?;
    hex::decode(raw.trim()).map_err(|_| FleetError::InvalidFormat("invalid hex file"))
}

pub(super) fn write_hex_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), FleetError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            std::fs::create_dir_all(parent).map_err(undertow_crypto::CryptoError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    undertow_crypto::write_private_file(path, format!("{}\n", hex::encode(bytes)).as_bytes())?;
    Ok(())
}

pub(super) fn validate_pubkey(pk: &[u8; 32]) -> Result<(), FleetError> {
    if pk.iter().all(|b| *b == 0) {
        return Err(FleetError::InvalidPubkey);
    }
    Ok(())
}

pub(super) fn validate_scopes(scopes: &[String]) -> Result<(), FleetError> {
    if scopes.is_empty() || scopes.len() > super::MAX_SCOPES {
        return Err(FleetError::InvalidFormat("invalid scope count"));
    }
    for s in scopes {
        if s.is_empty()
            || s.len() > super::MAX_SCOPE_LEN
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'*' | b'.'))
        {
            return Err(FleetError::InvalidFormat("invalid scope string"));
        }
    }
    Ok(())
}
