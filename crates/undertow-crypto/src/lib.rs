pub mod aead;
pub mod compress;
pub mod identity;

use thiserror::Error;
use zeroize::Zeroizing;

pub use aead::{
    chacha_open_random_nonce, chacha_seal_random_nonce, DirectionalOpener, DirectionalSealer,
    E2eSessionCipher, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN,
};
pub use compress::{
    compress_adaptive, decompress_adaptive, decompress_adaptive_with_limit,
    MAX_DECOMPRESSED_FRAME_LEN,
};
pub use identity::{
    constant_time_eq, derive_psk, fill_random, hkdf_sha256, hmac_sha256, parse_ed25519_pubkey_hex,
    random_bytes_32, read_private_secret, validate_private_file, verify_ed25519_signature,
    verify_hmac_sha256, write_private_file, EphemeralX25519, IdentityKeyPair,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, HMAC_TAG_LEN, X25519_PUBLIC_KEY_LEN,
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("system CSPRNG failure")]
    RngFailed,
    #[error("key generation failed")]
    KeyGenFailed,
    #[error("invalid cryptographic key format")]
    InvalidKey,
    #[error("X25519 key agreement failed")]
    KeyAgreementFailed,
    #[error("HKDF key derivation failed")]
    KdfFailed,
    #[error("Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("ciphertext too short for AEAD nonce/tag: {0} bytes")]
    CiphertextTooShort(usize),
    #[error("ChaCha20-Poly1305 encryption failed")]
    EncryptFailed,
    #[error("ChaCha20-Poly1305 authentication or decryption failed")]
    DecryptFailed,
    #[error("packet replay or out-of-window sequence detected")]
    ReplayDetected,
    #[error("64-bit directional nonce counter exhausted")]
    NonceExhausted,
    #[error("decompressed payload ({declared} bytes) exceeds maximum allowed ({max} bytes)")]
    DecompressedTooLarge { declared: usize, max: usize },
    #[error("LZ4 decompression failed: {0}")]
    DecompressFailed(String),
    #[error("I/O error handling key file: {0}")]
    Io(#[source] std::io::Error),
}

/// Derives a 32-byte key from a non-empty secret passphrase via HKDF-SHA256.
/// Returns `None` only when `secret` is empty (used when caller delegates confidentiality to hop/E2E layer).
pub fn derive_bootstrap_key(secret: &str) -> Option<Zeroizing<[u8; AEAD_KEY_LEN]>> {
    if secret.is_empty() {
        None
    } else {
        derive_psk(secret).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_identity_sign_verify_and_hex_roundtrip() {
        let id = IdentityKeyPair::generate().unwrap();
        let pub_hex = id.public_key_hex();
        assert_eq!(pub_hex.len(), 64);

        let msg = b"undertow-v2-server-identity-proof";
        let sig = id.sign(msg).unwrap();
        let parsed_pub = parse_ed25519_pubkey_hex(&pub_hex).unwrap();
        verify_ed25519_signature(&parsed_pub, msg, &sig).unwrap();

        let mut tampered = sig;
        tampered[0] ^= 0xff;
        assert!(verify_ed25519_signature(&parsed_pub, msg, &tampered).is_err());

        let reloaded = IdentityKeyPair::from_pkcs8_hex(&id.to_pkcs8_hex()).unwrap();
        assert_eq!(reloaded.public_key_bytes(), id.public_key_bytes());
    }

    #[test]
    fn x25519_ephemeral_ecdh_and_directional_chacha_counters() {
        let alice = EphemeralX25519::generate().unwrap();
        let bob = EphemeralX25519::generate().unwrap();
        let alice_pub = alice.public_key();
        let bob_pub = bob.public_key();

        let s1 = alice.diffie_hellman(&bob_pub).unwrap();
        let s2 = bob.diffie_hellman(&alice_pub).unwrap();
        assert_eq!(&*s1, &*s2);

        let key = hkdf_sha256(b"salt", &*s1, b"hop-key").unwrap();
        let mut sealer = DirectionalSealer::new(&key, *b"I2R0").unwrap();
        let mut opener = DirectionalOpener::new(&key, *b"I2R0").unwrap();

        let c0 = sealer.seal(b"aad-0", b"frame-zero").unwrap();
        let c1 = sealer.seal(b"aad-1", b"frame-one").unwrap();

        // Out-of-order / replay must fail because counter expects seq 0 first!
        assert!(opener.open(b"aad-1", &c1).is_err());
        assert_eq!(opener.open(b"aad-0", &c0).unwrap(), b"frame-zero");
        assert_eq!(opener.open(b"aad-1", &c1).unwrap(), b"frame-one");
        // Replaying c1 now fails because counter advanced to 2!
        assert!(opener.open(b"aad-1", &c1).is_err());
    }

    #[test]
    fn e2e_session_cipher_prevents_replay_and_aad_transplantation() {
        let a = EphemeralX25519::generate().unwrap();
        let b = EphemeralX25519::generate().unwrap();
        let ap = a.public_key();
        let bp = b.public_key();
        let shared_a = a.diffie_hellman(&bp).unwrap();
        let shared_b = b.diffie_hellman(&ap).unwrap();
        let psk = derive_psk("fleet-secret").unwrap();

        let ctrl_e2e =
            E2eSessionCipher::from_shared_secret(&shared_a, &psk, "a1b2c3d4e5", true).unwrap();
        let node_e2e =
            E2eSessionCipher::from_shared_secret(&shared_b, &psk, "a1b2c3d4e5", false).unwrap();

        let aad = b"CTRL->a1b2c3d4e5:SHELL_CMD";
        let pkt1 = ctrl_e2e.seal(aad, b"id && uname -a").unwrap();
        let pkt2 = ctrl_e2e.seal(aad, b"ls -la").unwrap();

        // Out-of-order delivery across async tasks works within sliding window:
        assert_eq!(node_e2e.open(aad, &pkt2).unwrap(), b"ls -la");
        assert_eq!(node_e2e.open(aad, &pkt1).unwrap(), b"id && uname -a");

        // Replay of pkt1 or pkt2 is strictly rejected!
        assert!(matches!(
            node_e2e.open(aad, &pkt1),
            Err(CryptoError::ReplayDetected)
        ));
        assert!(matches!(
            node_e2e.open(aad, &pkt2),
            Err(CryptoError::ReplayDetected)
        ));

        // Compromised relay modifying target node AAD fails AEAD tag check!
        let pkt3 = ctrl_e2e.seal(aad, b"whoami").unwrap();
        assert!(node_e2e.open(b"CTRL->9999999999:SHELL_CMD", &pkt3).is_err());
    }

    #[test]
    fn adaptive_lz4_skips_small_and_incompressible_and_blocks_bombs() {
        // Small frame (<128B) stays uncompressed (tag 0x00)
        let small = b"short-control-msg";
        let c_small = compress_adaptive(small).unwrap();
        assert_eq!(c_small[0], 0x00);
        assert_eq!(decompress_adaptive(&c_small).unwrap(), small);

        // Repetitive large payload compresses with LZ4 (tag 0x01)
        let text = b"undertow-high-speed-lz4-payload-".repeat(128);
        let c_text = compress_adaptive(&text).unwrap();
        assert_eq!(c_text[0], 0x01);
        assert!(c_text.len() < text.len() / 4);
        assert_eq!(decompress_adaptive(&c_text).unwrap(), text);

        // High-entropy random block does NOT expand (falls back to tag 0x00)
        let mut random_block = vec![0u8; 4096];
        fill_random(&mut random_block).unwrap();
        let c_rand = compress_adaptive(&random_block).unwrap();
        assert_eq!(c_rand[0], 0x00);
        assert_eq!(c_rand.len(), 1 + random_block.len());
        assert_eq!(decompress_adaptive(&c_rand).unwrap(), random_block);

        // Forged 1 GiB LZ4 decompression bomb header is rejected BEFORE allocation!
        let mut bomb = vec![0x01];
        bomb.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes());
        bomb.extend_from_slice(&[0u8; 8]);
        assert!(matches!(
            decompress_adaptive_with_limit(&bomb, 1024 * 1024),
            Err(CryptoError::DecompressedTooLarge { .. })
        ));
    }
}
