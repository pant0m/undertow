use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::agreement::{
    agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey as AgreementPublicKey, X25519,
};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::hmac::{self, Key as HmacKey, HMAC_SHA256};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use zeroize::Zeroizing;

use crate::CryptoError;

pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const X25519_PUBLIC_KEY_LEN: usize = 32;
pub const HMAC_TAG_LEN: usize = 32;

struct KeyLen32;

impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Fills `dest` with cryptographically secure random bytes via `ring::rand::SystemRandom`.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new()
        .fill(dest)
        .map_err(|_| CryptoError::RngFailed)
}

/// Generates a 32-byte cryptographic random nonce/challenge.
pub fn random_bytes_32() -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    fill_random(&mut out)?;
    Ok(out)
}

/// Generates a 10-character lowercase hex node identifier backed by 40 bits of OS CSPRNG entropy.
pub fn random_hex_id_10() -> String {
    let mut raw = [0u8; 5];
    if fill_random(&mut raw).is_err() {
        static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
        let v = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        raw.copy_from_slice(&v.to_le_bytes()[..5]);
    }
    hex::encode(raw)
}

/// Streaming SHA-256 hasher backed by `ring::digest::SHA256` (`O(1)` memory for multi-GiB files).
pub struct Sha256Hasher {
    ctx: ring::digest::Context,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            ctx: ring::digest::Context::new(&ring::digest::SHA256),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Constant-time byte slice equality comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Derives a 32-byte key using RFC 5869 HKDF-SHA256, wrapped in `Zeroizing` for automatic wipe on drop.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm);
    let info_parts = [info];
    let okm = prk
        .expand(&info_parts, KeyLen32)
        .map_err(|_| CryptoError::KdfFailed)?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(out.as_mut()).map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

/// Derives a domain-separated 32-byte Pre-Shared Key from a user secret passphrase (even if empty).
pub fn derive_psk(secret: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    hkdf_sha256(
        b"undertow-v2-psk-salt-2026",
        secret.as_bytes(),
        b"undertow-v2-psk",
    )
}

/// Computes a 32-byte HMAC-SHA256 tag.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_TAG_LEN] {
    let k = HmacKey::new(HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; HMAC_TAG_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verifies an HMAC-SHA256 tag in constant time.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected_tag: &[u8]) -> bool {
    let k = HmacKey::new(HMAC_SHA256, key);
    hmac::verify(&k, data, expected_tag).is_ok()
}

/// Derives a 32-byte PBKDF2-HMAC-SHA256 password hash (iterations clamped to 10_000..=1_000_000).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = std::num::NonZeroU32::new(iterations.clamp(10_000, 1_000_000)).unwrap();
    let mut out = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iters, salt, password, &mut out);
    out
}

/// Verifies a password against a PBKDF2-HMAC-SHA256 hash in constant time.
pub fn verify_pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    expected: &[u8; 32],
) -> bool {
    let Some(iters) = std::num::NonZeroU32::new(iterations.clamp(10_000, 1_000_000)) else {
        return false;
    };
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iters, salt, password, expected).is_ok()
}

/// Ed25519 long-term identity keypair whose PKCS#8 private key material is automatically
/// wiped from memory when dropped.
#[derive(Clone)]
pub struct IdentityKeyPair {
    pkcs8_der: Zeroizing<Vec<u8>>,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public_key", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| CryptoError::KeyGenFailed)?;
        Self::from_pkcs8_bytes(doc.as_ref())
    }

    pub fn from_pkcs8_bytes(der: &[u8]) -> Result<Self, CryptoError> {
        let kp = Ed25519KeyPair::from_pkcs8(der).map_err(|_| CryptoError::InvalidKey)?;
        let mut public_key = [0u8; ED25519_PUBLIC_KEY_LEN];
        public_key.copy_from_slice(kp.public_key().as_ref());
        Ok(Self {
            pkcs8_der: Zeroizing::new(der.to_vec()),
            public_key,
        })
    }

    pub fn from_pkcs8_hex(hex_str: &str) -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(hex::decode(hex_str.trim()).map_err(|_| CryptoError::InvalidKey)?);
        Self::from_pkcs8_bytes(&raw)
    }

    pub fn to_pkcs8_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.pkcs8_der))
    }

    /// Loads an existing Ed25519 identity keypair from `path`, or atomically generates and saves
    /// a new one with strict `0600` permissions on Unix.
    pub fn load_or_generate_file(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            validate_private_file(path)?;
            let text = Zeroizing::new(std::fs::read_to_string(path).map_err(CryptoError::Io)?);
            return Self::from_pkcs8_hex(&text);
        }

        let generated = Self::generate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !parent.exists() {
                std::fs::create_dir_all(parent).map_err(CryptoError::Io)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }

        let hex_key = generated.to_pkcs8_hex();
        write_private_file(path, hex_key.as_bytes())?;
        Ok(generated)
    }

    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.public_key
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key)
    }

    pub fn sign(&self, message: &[u8]) -> Result<[u8; ED25519_SIGNATURE_LEN], CryptoError> {
        let kp =
            Ed25519KeyPair::from_pkcs8(&self.pkcs8_der).map_err(|_| CryptoError::InvalidKey)?;
        let sig = kp.sign(message);
        let mut out = [0u8; ED25519_SIGNATURE_LEN];
        out.copy_from_slice(sig.as_ref());
        Ok(out)
    }
}

fn private_file_permission_error(path: &Path, detail: &str) -> CryptoError {
    CryptoError::Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("insecure private file {}: {detail}", path.display()),
    ))
}

/// Verifies that `path` is a regular file (not a symlink) and, on Unix, is readable only by its
/// owner (e.g. `0600` or `0400`, no group/other permission bits).
pub fn validate_private_file(path: &Path) -> Result<(), CryptoError> {
    let meta = std::fs::symlink_metadata(path).map_err(CryptoError::Io)?;
    if !meta.file_type().is_file() {
        return Err(private_file_permission_error(
            path,
            "expected a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(private_file_permission_error(
                path,
                "group or other permission bits set (expected 0600 or 0400)",
            ));
        }
    }
    Ok(())
}

/// Reads a private credential file after verifying strict owner-only permissions, rejecting
/// unexpectedly large files and stripping only trailing CR/LF line endings.
pub fn read_private_secret(path: &Path) -> Result<String, CryptoError> {
    validate_private_file(path)?;
    let meta = std::fs::metadata(path).map_err(CryptoError::Io)?;
    if meta.len() > 64 * 1024 {
        return Err(CryptoError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("private credential file too large: {}", path.display()),
        )));
    }
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(CryptoError::Io)?);
    Ok(raw.trim_end_matches(['\r', '\n']).to_string())
}

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `contents` to `path` with `0600` permissions on Unix (temp file + fsync +
/// rename in the same directory), so concurrent readers never observe partial key material.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "private".to_string());
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.tmp.{}.{}", std::process::id(), seq));

    let result = (|| -> Result<(), CryptoError> {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(CryptoError::Io)?;
            f.write_all(contents).map_err(CryptoError::Io)?;
            f.sync_all().map_err(CryptoError::Io)?;
            drop(f);
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp, contents).map_err(CryptoError::Io)?;
        }
        std::fs::rename(&tmp, path).map_err(CryptoError::Io)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn parse_ed25519_pubkey_hex(
    hex_str: &str,
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], CryptoError> {
    let bytes = hex::decode(hex_str.trim()).map_err(|_| CryptoError::InvalidKey)?;
    if bytes.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let mut out = [0u8; ED25519_PUBLIC_KEY_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn verify_ed25519_signature(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// One-time ephemeral X25519 keypair providing Perfect Forward Secrecy (PFS).
pub struct EphemeralX25519 {
    private: EphemeralPrivateKey,
    public: [u8; X25519_PUBLIC_KEY_LEN],
}

impl EphemeralX25519 {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let private =
            EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::KeyGenFailed)?;
        let pub_key = private
            .compute_public_key()
            .map_err(|_| CryptoError::KeyGenFailed)?;
        let mut public = [0u8; X25519_PUBLIC_KEY_LEN];
        public.copy_from_slice(pub_key.as_ref());
        Ok(Self { private, public })
    }

    pub fn public_key(&self) -> [u8; X25519_PUBLIC_KEY_LEN] {
        self.public
    }

    pub fn diffie_hellman(
        self,
        peer_public: &[u8; X25519_PUBLIC_KEY_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let peer = AgreementPublicKey::new(&X25519, peer_public);
        let shared = agree_ephemeral(self.private, &peer, |secret| {
            let mut z = Zeroizing::new([0u8; 32]);
            z.copy_from_slice(secret);
            z
        })
        .map_err(|_| CryptoError::KeyAgreementFailed)?;

        let mut non_zero = 0u8;
        for &b in shared.iter() {
            non_zero |= b;
        }
        if non_zero == 0 {
            return Err(CryptoError::KeyAgreementFailed);
        }
        Ok(shared)
    }
}
