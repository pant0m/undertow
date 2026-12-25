use std::io::{Read, Write};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use md5::{Digest, Md5};
use rand::RngCore;
use thiserror::Error;

pub const AES_KEY_LEN: usize = 32;
pub const GCM_NONCE_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
pub const PREAUTH_TOKEN_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("ciphertext too short for AES-256-GCM nonce and tag: {0} bytes")]
    CiphertextTooShort(usize),
    #[error("AES-256-GCM encryption failed")]
    EncryptFailed,
    #[error("AES-256-GCM authentication or decryption failed")]
    DecryptFailed,
    #[error("gzip compression failed: {0}")]
    GzipCompress(#[source] std::io::Error),
    #[error("gzip decompression failed: {0}")]
    GzipDecompress(#[source] std::io::Error),
}

/// Derives a 32-byte AES-256 key compatible with the legacy `KeyPadding` behavior:
/// - Empty secret returns `None` (plaintext passthrough).
/// - Secrets longer than 32 bytes are truncated to 32 bytes.
/// - Secrets shorter than 32 bytes are right-padded with `0x00`.
pub fn pad_key(secret: &[u8]) -> Option<[u8; AES_KEY_LEN]> {
    if secret.is_empty() {
        return None;
    }
    let mut out = [0u8; AES_KEY_LEN];
    let copy_len = secret.len().min(AES_KEY_LEN);
    out[..copy_len].copy_from_slice(&secret[..copy_len]);
    Some(out)
}

/// Encrypts `plaintext` with AES-256-GCM, prepending a random 12-byte nonce:
/// `nonce (12B) || ciphertext || tag (16B)`.
/// When `key` is `None`, returns `plaintext` unchanged.
pub fn aes_encrypt(
    plaintext: &[u8],
    key: Option<&[u8; AES_KEY_LEN]>,
) -> Result<Vec<u8>, CryptoError> {
    let Some(key_bytes) = key else {
        return Ok(plaintext.to_vec());
    };
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    aes_encrypt_with_nonce(plaintext, key_bytes, &nonce_bytes)
}

/// Deterministic helper for vector verification tests using an explicit 12-byte nonce.
pub fn aes_encrypt_with_nonce(
    plaintext: &[u8],
    key: &[u8; AES_KEY_LEN],
    nonce_bytes: &[u8; GCM_NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = Vec::with_capacity(GCM_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts `nonce (12B) || ciphertext || tag (16B)` using AES-256-GCM.
/// When `key` is `None`, returns `ciphertext` unchanged.
pub fn aes_decrypt(
    ciphertext: &[u8],
    key: Option<&[u8; AES_KEY_LEN]>,
) -> Result<Vec<u8>, CryptoError> {
    let Some(key_bytes) = key else {
        return Ok(ciphertext.to_vec());
    };
    if ciphertext.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
        return Err(CryptoError::CiphertextTooShort(ciphertext.len()));
    }
    let (nonce_bytes, body) = ciphertext.split_at(GCM_NONCE_LEN);
    let cipher = Aes256Gcm::new(key_bytes.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, body)
        .map_err(|_| CryptoError::DecryptFailed)
}

/// Compresses bytes using standard Gzip framing.
pub fn gzip_compress(src: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(src).map_err(CryptoError::GzipCompress)?;
    encoder.finish().map_err(CryptoError::GzipCompress)
}

/// Decompresses standard Gzip bytes.
pub fn gzip_decompress(src: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut decoder = GzDecoder::new(src);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(CryptoError::GzipDecompress)?;
    Ok(out)
}

/// Computes lowercase hex MD5 of `input` (32 ASCII characters).
pub fn md5_hex(input: &[u8]) -> String {
    let digest = Md5::digest(input);
    hex::encode(digest)
}

/// Derives the 16-byte ASCII pre-authentication token (first 16 chars of lowercase hex MD5).
pub fn derive_preauth_token(secret: &str) -> [u8; PREAUTH_TOKEN_LEN] {
    let hex_str = md5_hex(secret.as_bytes());
    let mut token = [0u8; PREAUTH_TOKEN_LEN];
    token.copy_from_slice(&hex_str.as_bytes()[..PREAUTH_TOKEN_LEN]);
    token
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_padding_matches_legacy_rules() {
        assert_eq!(pad_key(b""), None);

        let short = pad_key(b"mysecret").unwrap();
        assert_eq!(&short[..8], b"mysecret");
        assert_eq!(&short[8..], &[0u8; 24]);

        let exact = [0x42u8; 32];
        assert_eq!(pad_key(&exact).unwrap(), exact);

        let long = [0x99u8; 48];
        assert_eq!(pad_key(&long).unwrap(), [0x99u8; 32]);
    }

    #[test]
    fn aes_gcm_roundtrip_and_passthrough() {
        let msg = b"undertow wire frame payload";
        assert_eq!(aes_encrypt(msg, None).unwrap(), msg);
        assert_eq!(aes_decrypt(msg, None).unwrap(), msg);

        let key = pad_key(b"s3cr3t").unwrap();
        let encrypted = aes_encrypt(msg, Some(&key)).unwrap();
        assert_eq!(encrypted.len(), GCM_NONCE_LEN + msg.len() + GCM_TAG_LEN);

        let decrypted = aes_decrypt(&encrypted, Some(&key)).unwrap();
        assert_eq!(decrypted, msg);

        let wrong_key = pad_key(b"wrong").unwrap();
        assert!(aes_decrypt(&encrypted, Some(&wrong_key)).is_err());
    }

    #[test]
    fn gzip_roundtrip() {
        let data = b"hello world ".repeat(128);
        let compressed = gzip_compress(&data).unwrap();
        assert!(compressed.len() < data.len());
        let decompressed = gzip_decompress(&compressed).unwrap();
        assert_eq!(decompressed, data);
    }

    #[test]
    fn preauth_token_is_ascii_hex_prefix() {
        // MD5("") = d41d8cd98f00b204e9800998ecf8427e -> first 16 chars: d41d8cd98f00b204
        assert_eq!(&derive_preauth_token(""), b"d41d8cd98f00b204");
        // MD5("secret") = 5ebe2294ecd0e0f08eab7690d2a6ee69 -> first 16 chars: 5ebe2294ecd0e0f0
        assert_eq!(&derive_preauth_token("secret"), b"5ebe2294ecd0e0f0");
    }
}
