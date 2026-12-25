use std::sync::atomic::{AtomicU64, Ordering};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use zeroize::Zeroizing;

use crate::identity::{fill_random, hkdf_sha256};
use crate::CryptoError;

pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;

fn build_chacha_key(key_bytes: &[u8; AEAD_KEY_LEN]) -> Result<LessSafeKey, CryptoError> {
    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    Ok(LessSafeKey::new(unbound))
}

fn counter_nonce(domain_prefix: [u8; 4], seq: u64) -> Nonce {
    let mut raw = [0u8; AEAD_NONCE_LEN];
    raw[..4].copy_from_slice(&domain_prefix);
    raw[4..].copy_from_slice(&seq.to_le_bytes());
    Nonce::assume_unique_for_key(raw)
}

/// Ordered per-hop directional AEAD sealer using `ChaCha20-Poly1305` and a strict monotonic 64-bit
/// counter nonce (zero per-frame nonce wire overhead, zero birthday-bound collision risk).
pub struct DirectionalSealer {
    key: LessSafeKey,
    domain: [u8; 4],
    seq: u64,
}

impl DirectionalSealer {
    pub fn new(key_bytes: &[u8; AEAD_KEY_LEN], domain: [u8; 4]) -> Result<Self, CryptoError> {
        Ok(Self {
            key: build_chacha_key(key_bytes)?,
            domain,
            seq: 0,
        })
    }

    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seq = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(CryptoError::NonceExhausted)?;
        let nonce = counter_nonce(self.domain, seq);
        let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        buf.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::EncryptFailed)?;
        Ok(buf)
    }
}

/// Ordered per-hop directional AEAD opener matching `DirectionalSealer`.
/// Automatically rejects any replayed, dropped, or reordered frame.
pub struct DirectionalOpener {
    key: LessSafeKey,
    domain: [u8; 4],
    seq: u64,
}

impl DirectionalOpener {
    pub fn new(key_bytes: &[u8; AEAD_KEY_LEN], domain: [u8; 4]) -> Result<Self, CryptoError> {
        Ok(Self {
            key: build_chacha_key(key_bytes)?,
            domain,
            seq: 0,
        })
    }

    pub fn expected_seq(&self) -> u64 {
        self.seq
    }

    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(CryptoError::CiphertextTooShort(ciphertext.len()));
        }
        let seq = self.seq;
        let nonce = counter_nonce(self.domain, seq);
        let mut buf = ciphertext.to_vec();
        let plain_len = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::DecryptFailed)?
            .len();
        self.seq = self.seq.checked_add(1).ok_or(CryptoError::NonceExhausted)?;
        buf.truncate(plain_len);
        Ok(buf)
    }
}

/// End-to-end session cipher shared exclusively between `Controller` and one target `Node`
/// across arbitrary untrusted intermediate relay hops.
///
/// Concurrent senders (`AtomicU64` sequence) prepend the 8-byte `seq` and authenticate `aad`
/// (binding `sender || accepter || msg_type`), while the receiver enforces a 4,032-packet
/// WireGuard-style ring-bitmap sliding anti-replay window so high-concurrency multi-stream frames
/// never suffer false drops under scheduler jitter while replays remain strictly rejected.
pub struct E2eSessionCipher {
    tx_key: LessSafeKey,
    rx_key: LessSafeKey,
    tx_domain: [u8; 4],
    rx_domain: [u8; 4],
    tx_seq: AtomicU64,
    replay_window: std::sync::Mutex<SlidingReplayWindow>,
}

const REPLAY_WINDOW_WORDS: usize = 64;
const REPLAY_WINDOW_MASK: u64 = (REPLAY_WINDOW_WORDS as u64) - 1;
pub const E2E_REPLAY_WINDOW_SIZE: u64 = ((REPLAY_WINDOW_WORDS as u64) - 1) * 64; // 4,032 packets

struct SlidingReplayWindow {
    highest_seen: Option<u64>,
    words: [u64; REPLAY_WINDOW_WORDS],
}

impl Default for SlidingReplayWindow {
    fn default() -> Self {
        Self {
            highest_seen: None,
            words: [0u64; REPLAY_WINDOW_WORDS],
        }
    }
}

impl SlidingReplayWindow {
    fn check_and_accept(&mut self, seq: u64) -> bool {
        let word_idx = ((seq >> 6) & REPLAY_WINDOW_MASK) as usize;
        let bit_mask = 1u64 << (seq & 63);

        let Some(highest) = self.highest_seen else {
            self.highest_seen = Some(seq);
            self.words[word_idx] = bit_mask;
            return true;
        };

        if seq > highest {
            let old_word = highest >> 6;
            let new_word = seq >> 6;
            let words_to_clear = (new_word - old_word).min(REPLAY_WINDOW_WORDS as u64);
            for step in 1..=words_to_clear {
                let idx = ((old_word + step) & REPLAY_WINDOW_MASK) as usize;
                self.words[idx] = 0;
            }
            self.words[word_idx] |= bit_mask;
            self.highest_seen = Some(seq);
            true
        } else {
            if highest - seq >= E2E_REPLAY_WINDOW_SIZE {
                return false;
            }
            if (self.words[word_idx] & bit_mask) != 0 {
                return false;
            }
            self.words[word_idx] |= bit_mask;
            true
        }
    }
}

impl E2eSessionCipher {
    /// Derives symmetric directional E2E keys from an X25519 shared secret and PSK context.
    /// Set `is_controller = true` on the controller and `false` on the target node.
    pub fn from_shared_secret(
        ecdh_shared: &[u8; 32],
        psk: &[u8; 32],
        node_uuid: &str,
        is_controller: bool,
    ) -> Result<Self, CryptoError> {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(ecdh_shared);
        ikm[32..].copy_from_slice(psk);

        let c2n = hkdf_sha256(
            node_uuid.as_bytes(),
            &ikm[..],
            b"undertow-v2-e2e-ctrl-to-node",
        )?;
        let n2c = hkdf_sha256(
            node_uuid.as_bytes(),
            &ikm[..],
            b"undertow-v2-e2e-node-to-ctrl",
        )?;

        let (tx_raw, rx_raw, tx_dom, rx_dom) = if is_controller {
            (&*c2n, &*n2c, *b"EC2N", *b"EN2C")
        } else {
            (&*n2c, &*c2n, *b"EN2C", *b"EC2N")
        };

        Ok(Self {
            tx_key: build_chacha_key(tx_raw)?,
            rx_key: build_chacha_key(rx_raw)?,
            tx_domain: tx_dom,
            rx_domain: rx_dom,
            tx_seq: AtomicU64::new(1),
            replay_window: std::sync::Mutex::new(SlidingReplayWindow::default()),
        })
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let nonce = counter_nonce(self.tx_domain, seq);
        let mut out = Vec::with_capacity(8 + plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&seq.to_be_bytes());
        let mut body = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        body.extend_from_slice(plaintext);
        self.tx_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut body)
            .map_err(|_| CryptoError::EncryptFailed)?;
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], packet: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if packet.len() < 8 + AEAD_TAG_LEN {
            return Err(CryptoError::CiphertextTooShort(packet.len()));
        }
        let seq = u64::from_be_bytes([
            packet[0], packet[1], packet[2], packet[3], packet[4], packet[5], packet[6], packet[7],
        ]);
        let nonce = counter_nonce(self.rx_domain, seq);
        let mut buf = packet[8..].to_vec();
        let plain_len = self
            .rx_key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::DecryptFailed)?
            .len();

        if !self.replay_window.lock().unwrap().check_and_accept(seq) {
            return Err(CryptoError::ReplayDetected);
        }
        buf.truncate(plain_len);
        Ok(buf)
    }
}

/// Stateless random-nonce `ChaCha20-Poly1305` seal (`nonce (12B) || ciphertext || tag (16B)`),
/// used only for bootstrap frames before an `E2eSessionCipher` is established.
pub fn chacha_seal_random_nonce(
    plaintext: &[u8],
    aad: &[u8],
    key: Option<&[u8; AEAD_KEY_LEN]>,
) -> Result<Vec<u8>, CryptoError> {
    let Some(key_bytes) = key else {
        return Ok(plaintext.to_vec());
    };
    let cipher = build_chacha_key(key_bytes)?;
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce_bytes)?;
    chacha_seal_with_nonce(plaintext, aad, &cipher, &nonce_bytes)
}

pub fn chacha_seal_with_nonce(
    plaintext: &[u8],
    aad: &[u8],
    cipher: &LessSafeKey,
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(AEAD_NONCE_LEN + plaintext.len() + AEAD_TAG_LEN);
    out.extend_from_slice(nonce_bytes);
    let mut body = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    body.extend_from_slice(plaintext);
    cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut body,
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn chacha_open_random_nonce(
    ciphertext: &[u8],
    aad: &[u8],
    key: Option<&[u8; AEAD_KEY_LEN]>,
) -> Result<Vec<u8>, CryptoError> {
    let Some(key_bytes) = key else {
        return Ok(ciphertext.to_vec());
    };
    if ciphertext.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
        return Err(CryptoError::CiphertextTooShort(ciphertext.len()));
    }
    let cipher = build_chacha_key(key_bytes)?;
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    nonce_bytes.copy_from_slice(&ciphertext[..AEAD_NONCE_LEN]);
    let mut buf = ciphertext[AEAD_NONCE_LEN..].to_vec();
    let plain_len = cipher
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError::DecryptFailed)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}
