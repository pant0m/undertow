//! Pure safe Rust (`#![forbid(unsafe_code)]`) MS-NLMP (NTLMv2) client handshake implementation
//! for enterprise HTTP CONNECT (`407 Proxy-Authenticate: NTLM`) proxy authentication.
//!
//! Implements RFC 1320 MD4, RFC 1321 MD5, RFC 2104 HMAC-MD5, and MS-NLMP §2.2 / §3.3.2
//! Type 1 (NEGOTIATE) → Type 2 (CHALLENGE) → Type 3 (AUTHENTICATE, NTLMv2 + LMv2).

use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroize;

use crate::TransportError;

const NTLMSSP_SIG: &[u8; 8] = b"NTLMSSP\0";

// MS-NLMP Negotiate Flags (§2.2.2.5)
const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLMSSP_REQUEST_TARGET: u32 = 0x0000_0004;
const NTLMSSP_NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NTLMSSP_NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NTLMSSP_NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const NTLMSSP_NEGOTIATE_128: u32 = 0x2000_0000;
const NTLMSSP_NEGOTIATE_56: u32 = 0x8000_0000;

/// Parsed MS-NLMP Type 2 (CHALLENGE_MESSAGE) fields.
#[derive(Debug, Clone)]
pub struct NtlmChallenge {
    pub server_challenge: [u8; 8],
    pub flags: u32,
    pub target_info: Vec<u8>,
}

/// Splits `DOMAIN\user` or `DOMAIN/user` into `(domain, user)`; bare `user` returns `("", user)`.
pub fn split_domain_user(raw: &str) -> (&str, &str) {
    if let Some((dom, usr)) = raw.split_once('\\') {
        (dom, usr)
    } else if let Some((dom, usr)) = raw.split_once('/') {
        (dom, usr)
    } else {
        ("", raw)
    }
}

/// Builds a 32-byte MS-NLMP Type 1 (NEGOTIATE_MESSAGE) requesting NTLMv2 + Unicode + TargetInfo.
pub fn build_negotiate_type1() -> Vec<u8> {
    let flags = NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56;
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(NTLMSSP_SIG);
    out.extend_from_slice(&1u32.to_le_bytes()); // MessageType = 1
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]); // DomainNameFields (8B) + WorkstationFields (8B)
    out
}

/// Parses and bounds-checks an MS-NLMP Type 2 (CHALLENGE_MESSAGE).
pub fn parse_challenge_type2(raw: &[u8]) -> Result<NtlmChallenge, TransportError> {
    if raw.len() < 32 || &raw[0..8] != NTLMSSP_SIG {
        return Err(TransportError::Proxy(
            "invalid NTLM Type 2 signature or truncated header".into(),
        ));
    }
    let msg_type = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if msg_type != 2 {
        return Err(TransportError::Proxy(format!(
            "expected NTLM Type 2 challenge, got type {msg_type}"
        )));
    }
    let flags = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&raw[24..32]);

    let mut target_info = Vec::new();
    if (flags & NTLMSSP_NEGOTIATE_TARGET_INFO) != 0 && raw.len() >= 48 {
        let len = usize::from(u16::from_le_bytes([raw[40], raw[41]]));
        let offset = u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]) as usize;
        if len > 0 {
            let end = offset.checked_add(len).ok_or_else(|| {
                TransportError::Proxy("NTLM Type 2 TargetInfo offset overflow".into())
            })?;
            if end > raw.len() || len > 8192 {
                return Err(TransportError::Proxy(
                    "NTLM Type 2 TargetInfo out of bounds".into(),
                ));
            }
            target_info.extend_from_slice(&raw[offset..end]);
        }
    }

    Ok(NtlmChallenge {
        server_challenge,
        flags,
        target_info,
    })
}

/// Returns current Windows FILETIME (100-nanosecond ticks since 1601-01-01 UTC).
pub fn current_windows_filetime() -> u64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    dur.as_secs()
        .saturating_add(EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(dur.subsec_nanos() / 100))
}

/// Computes MS-NLMP §3.3.2 `NTOWFv2(Passwd, User, UserDom)` = HMAC-MD5(MD4(UTF16LE(Passwd)), UTF16LE(UPPER(User) + UserDom)).
pub fn ntowfv2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let mut pw_utf16 = encode_utf16le(password);
    let mut nt_hash = md4(&pw_utf16);
    pw_utf16.zeroize();
    let user_dom = format!("{}{}", user.to_uppercase(), domain);
    let user_dom_utf16 = encode_utf16le(&user_dom);
    let res = hmac_md5(&nt_hash, &user_dom_utf16);
    nt_hash.zeroize();
    res
}

fn extract_target_info_timestamp(target_info: &[u8]) -> Option<u64> {
    let mut pos = 0usize;
    while pos + 4 <= target_info.len() {
        let av_id = u16::from_le_bytes([target_info[pos], target_info[pos + 1]]);
        let av_len = u16::from_le_bytes([target_info[pos + 2], target_info[pos + 3]]) as usize;
        pos += 4;
        if av_id == 0 {
            break;
        }
        if pos + av_len > target_info.len() {
            break;
        }
        if av_id == 0x0007 && av_len == 8 {
            return Some(u64::from_le_bytes(
                target_info[pos..pos + 8].try_into().ok()?,
            ));
        }
        pos += av_len;
    }
    None
}

/// Builds an MS-NLMP Type 3 (AUTHENTICATE_MESSAGE) carrying NTLMv2 + LMv2 responses.
#[allow(clippy::too_many_arguments)]
pub fn build_authenticate_type3(
    domain: &str,
    user: &str,
    password: &str,
    workstation: &str,
    challenge: &NtlmChallenge,
    client_challenge: [u8; 8],
    filetime: u64,
) -> Vec<u8> {
    let mut resp_key = ntowfv2(password, user, domain);
    let effective_time = extract_target_info_timestamp(&challenge.target_info).unwrap_or(filetime);

    // NTLMv2 client blob (§2.2.2.7 NTLMv2_CLIENT_CHALLENGE)
    let ti = if challenge.target_info.is_empty() {
        &[0u8; 4][..] // MsvAvEOL
    } else {
        challenge.target_info.as_slice()
    };
    let mut blob = Vec::with_capacity(28 + ti.len() + 4);
    blob.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // RespType=1, HiRespType=1, Reserved1=0
    blob.extend_from_slice(&[0u8; 4]); // Reserved2
    blob.extend_from_slice(&effective_time.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0u8; 4]); // Reserved3
    blob.extend_from_slice(ti);
    blob.extend_from_slice(&[0u8; 4]); // Trailing 0

    let mut nt_input = Vec::with_capacity(8 + blob.len());
    nt_input.extend_from_slice(&challenge.server_challenge);
    nt_input.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&resp_key, &nt_input);

    let mut nt_resp = Vec::with_capacity(16 + blob.len());
    nt_resp.extend_from_slice(&nt_proof);
    nt_resp.extend_from_slice(&blob);

    // LMv2 response = HMAC-MD5(resp_key, ServerChallenge || ClientChallenge) || ClientChallenge
    let mut lm_input = [0u8; 16];
    lm_input[..8].copy_from_slice(&challenge.server_challenge);
    lm_input[8..16].copy_from_slice(&client_challenge);
    let lm_hash = hmac_md5(&resp_key, &lm_input);
    let mut lm_resp = Vec::with_capacity(24);
    lm_resp.extend_from_slice(&lm_hash);
    lm_resp.extend_from_slice(&client_challenge);
    resp_key.zeroize();

    let dom_bytes = encode_utf16le(domain);
    let usr_bytes = encode_utf16le(user);
    let ws_bytes = encode_utf16le(workstation);

    // Fixed 72-byte Type 3 header (v1/v2 with 8-byte fields) + payload buffers
    let mut offset = 72usize;
    let lm_off = offset;
    offset += lm_resp.len();
    let nt_off = offset;
    offset += nt_resp.len();
    let dom_off = offset;
    offset += dom_bytes.len();
    let usr_off = offset;
    offset += usr_bytes.len();
    let ws_off = offset;
    offset += ws_bytes.len();
    let sk_off = offset;

    let flags = NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56
        | (challenge.flags & (NTLMSSP_REQUEST_TARGET | NTLMSSP_NEGOTIATE_TARGET_INFO));

    let mut out = Vec::with_capacity(offset);
    out.extend_from_slice(NTLMSSP_SIG);
    out.extend_from_slice(&3u32.to_le_bytes()); // MessageType = 3
    put_sec_buf(&mut out, lm_resp.len(), lm_off);
    put_sec_buf(&mut out, nt_resp.len(), nt_off);
    put_sec_buf(&mut out, dom_bytes.len(), dom_off);
    put_sec_buf(&mut out, usr_bytes.len(), usr_off);
    put_sec_buf(&mut out, ws_bytes.len(), ws_off);
    put_sec_buf(&mut out, 0, sk_off); // EncryptedRandomSessionKey (empty)
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]); // Version placeholder (zeroed)

    out.extend_from_slice(&lm_resp);
    out.extend_from_slice(&nt_resp);
    out.extend_from_slice(&dom_bytes);
    out.extend_from_slice(&usr_bytes);
    out.extend_from_slice(&ws_bytes);
    out
}

fn put_sec_buf(out: &mut Vec<u8>, len: usize, offset: usize) {
    let l16 = len as u16;
    out.extend_from_slice(&l16.to_le_bytes());
    out.extend_from_slice(&l16.to_le_bytes());
    out.extend_from_slice(&(offset as u32).to_le_bytes());
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Pure safe Rust RFC 1320 MD4 (used solely for NTLMv2 NT hash derivation).
pub fn md4(input: &[u8]) -> [u8; 16] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            x[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);

        for i in 0..16 {
            let f = (b & c) | ((!b) & d);
            let s = [3u32, 7, 11, 19][i % 4];
            let t = a.wrapping_add(f).wrapping_add(x[i]).rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = t;
        }
        const G_IDX: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for (i, &k) in G_IDX.iter().enumerate() {
            let g = (b & c) | (b & d) | (c & d);
            let s = [3u32, 5, 9, 13][i % 4];
            let t = a
                .wrapping_add(g)
                .wrapping_add(x[k])
                .wrapping_add(0x5a82_7999)
                .rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = t;
        }
        const H_IDX: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (i, &k) in H_IDX.iter().enumerate() {
            let h = b ^ c ^ d;
            let s = [3u32, 9, 11, 15][i % 4];
            let t = a
                .wrapping_add(h)
                .wrapping_add(x[k])
                .wrapping_add(0x6ed9_eba1)
                .rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = t;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    msg.zeroize();
    out
}

/// Pure safe Rust RFC 1321 MD5 (used solely for NTLMv2 HMAC-MD5).
pub fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    msg.zeroize();
    out
}

/// Pure safe Rust RFC 2104 HMAC-MD5.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut hashed = md5(key);
        k_block[..16].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let mut inner_hash = md5(&inner);

    let mut outer = [0u8; 80];
    outer[..64].copy_from_slice(&opad);
    outer[64..80].copy_from_slice(&inner_hash);
    let res = md5(&outer);
    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner.zeroize();
    inner_hash.zeroize();
    outer.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1320_md4_rfc1321_md5_rfc2202_hmac_md5_and_ms_nlmp_v2_vectors() {
        // RFC 1320 MD4 vectors
        assert_eq!(hex::encode(md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex::encode(md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex::encode(md4(b"message digest")),
            "d9130a8164549fe818874806e1c7014b"
        );

        // RFC 1321 MD5 vectors
        assert_eq!(hex::encode(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex::encode(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex::encode(md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );

        // RFC 2202 HMAC-MD5 Case 1 & 2
        assert_eq!(
            hex::encode(hmac_md5(&[0x0bu8; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex::encode(hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );

        // MS-NLMP Section 4.2.4 NTLMv2 official test vector (User="User", Domain="Domain", Pass="Password")
        let key_nt = ntowfv2("Password", "User", "Domain");
        assert_eq!(hex::encode(key_nt), "0c868a403bfd7a93a3001ef22ef02e3f");

        let ch = NtlmChallenge {
            server_challenge: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            flags: NTLMSSP_NEGOTIATE_UNICODE
                | NTLMSSP_NEGOTIATE_NTLM
                | NTLMSSP_NEGOTIATE_TARGET_INFO,
            target_info: vec![
                0x02, 0x00, 0x0c, 0x00, b'D', 0, b'o', 0, b'm', 0, b'a', 0, b'i', 0, b'n', 0, 0x01,
                0x00, 0x0c, 0x00, b'S', 0, b'e', 0, b'r', 0, b'v', 0, b'e', 0, b'r', 0, 0x00, 0x00,
                0x00, 0x00,
            ],
        };
        let t3 = build_authenticate_type3(
            "Domain",
            "User",
            "Password",
            "WORKSTATION",
            &ch,
            [0xaa; 8],
            0,
        );
        assert_eq!(&t3[0..8], NTLMSSP_SIG);
        assert_eq!(u32::from_le_bytes([t3[8], t3[9], t3[10], t3[11]]), 3);
        let nt_off = u32::from_le_bytes([t3[24], t3[25], t3[26], t3[27]]) as usize;
        // Official MS-NLMP §4.2.4.2.2 NTProofStr:
        assert_eq!(
            hex::encode(&t3[nt_off..nt_off + 16]),
            "68cd0ab851e51c96aabc927bebef6a1c"
        );
    }
}
