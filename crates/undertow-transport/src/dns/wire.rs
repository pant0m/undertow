//! Pure safe Rust RFC 1035 DNS wire codec with Base32 QNAME upstream and Base64 TXT downstream.
//!
//! Security properties:
//! - Zero `unsafe`, zero external DNS crate dependencies.
//! - Strict RFC 1035 bounds checks and compression pointer loop immunity (max 16 pointer hops,
//!   strict backward-only pointer targets, max 63-byte labels, max 255-byte expanded QNAME).
//! - Case-insensitive Base32 QNAME decoding (tolerates DNS 0x20 resolver case randomization).
//! - Appends a per-query random nonce label before `zone` so recursive resolvers never cache polls.

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;

pub const DNS_HEADER_LEN: usize = 12;
pub const QTYPE_TXT: u16 = 16;
pub const QCLASS_IN: u16 = 1;
pub const MAX_DNS_MSG_LEN: usize = 4096;
pub const MAX_TXT_RDATA_BYTES: usize = 2048;
pub const DEFAULT_DNS_ZONE: &str = "t.undertow.local";

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_RD: u16 = 0x0100;
const RCODE_NXDOMAIN: u16 = 0x0003;
const MAX_QNAME_WIRE_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const DATA_LABEL_CHUNK: usize = 60;
const MAX_PTR_HOPS: usize = 16;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Validates and normalizes a configured DNS tunnel zone (e.g. `"t.undertow.local"`).
pub fn normalize_dns_zone(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err(format!("invalid dns_zone {raw:?}: length must be 1..=120"));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.is_empty() {
        return Err(format!("invalid dns_zone {raw:?}"));
    }
    for label in &labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(format!("invalid label {label:?} in dns_zone {raw:?}"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("illegal character in dns_zone {raw:?}"));
        }
    }
    Ok(labels.join("."))
}

/// Computes the exact maximum tunnel **payload** bytes (AFTER reserving the 15-byte tunnel
/// header, Base32 expansion, per-label length octets, 8-char nonce label, and `zone`) that fit
/// strictly within the 255-byte RFC 1035 wire QNAME ceiling.
pub fn max_upstream_payload_for_zone(zone: &str, tunnel_hdr_len: usize) -> usize {
    let norm = normalize_dns_zone(zone).unwrap_or_else(|_| DEFAULT_DNS_ZONE.to_string());
    // Zone wire bytes: each label contributes (1 + len) = norm.len() + 1; plus 1 root zero + 9 bytes for 8-char nonce label.
    let fixed_wire = norm.len() + 1 + 1 + 9;
    let mut best = 16usize;
    for payload_len in 1..=110usize {
        let raw_len = payload_len + tunnel_hdr_len;
        let b32_chars = (raw_len * 8).div_ceil(5);
        let label_count = b32_chars.div_ceil(DATA_LABEL_CHUNK);
        let total_wire = fixed_wire + b32_chars + label_count;
        if total_wire <= MAX_QNAME_WIRE_LEN + 2 {
            best = payload_len;
        } else {
            break;
        }
    }
    best
}

/// Encodes arbitrary bytes into DNS-safe lowercase RFC 4648 Base32 (no padding).
pub fn base32_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in input {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(B32_ALPHABET[idx] as char);
    }
    out
}

/// Case-insensitive RFC 4648 Base32 decoder (no padding).
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'a'..=b'z' => b - b'a',
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

fn write_qname(out: &mut Vec<u8>, labels: &[&str]) -> Result<(), String> {
    let mut total = 1usize; // root zero byte
    for label in labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err("invalid DNS label length".to_string());
        }
        total += 1 + label.len();
        if total > MAX_QNAME_WIRE_LEN + 2 {
            return Err("DNS QNAME exceeds 255-byte RFC 1035 ceiling".to_string());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Safely decodes a DNS domain name from `packet` starting at `offset`, enforcing strict
/// backward-only pointer targets and bounded hop count to prevent compression loops.
pub fn decode_qname(packet: &[u8], offset: usize) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut end_offset: Option<usize> = None;
    let mut hops = 0usize;
    let mut total_wire_len = 1usize;

    loop {
        let len = *packet.get(pos)?;
        if len == 0 {
            let final_next = end_offset.unwrap_or(pos + 1);
            return Some((labels, final_next));
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *packet.get(pos + 1)?;
            let ptr = (((len & 0x3F) as usize) << 8) | (b2 as usize);
            // Strict backward-only pointer target prevents forward/self/mutual loops.
            if ptr >= pos || ptr < DNS_HEADER_LEN {
                return None;
            }
            hops += 1;
            if hops > MAX_PTR_HOPS {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None; // Reserved label bits 01/10.
        }
        let llen = len as usize;
        if llen > MAX_LABEL_LEN {
            return None;
        }
        total_wire_len += 1 + llen;
        if total_wire_len > MAX_QNAME_WIRE_LEN + 2 {
            return None;
        }
        let start = pos + 1;
        let end = start.checked_add(llen)?;
        let bytes = packet.get(start..end)?;
        let s = std::str::from_utf8(bytes).ok()?;
        labels.push(s.to_ascii_lowercase());
        pos = end;
    }
}

/// Encodes a binary tunnel packet into an RFC 1035 TXT query message.
pub fn encode_dns_query(
    tx_id: u16,
    payload: &[u8],
    nonce: u32,
    zone: &str,
) -> Result<Vec<u8>, String> {
    let norm_zone = normalize_dns_zone(zone)?;
    let b32 = base32_encode(payload);
    let nonce_label = format!("{nonce:08x}");

    let mut label_storage: Vec<&str> = Vec::new();
    let mut rest = b32.as_str();
    while !rest.is_empty() {
        let take = rest.len().min(DATA_LABEL_CHUNK);
        label_storage.push(&rest[..take]);
        rest = &rest[take..];
    }
    label_storage.push(&nonce_label);
    for z in norm_zone.split('.') {
        label_storage.push(z);
    }

    let mut msg = Vec::with_capacity(DNS_HEADER_LEN + 260);
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&FLAG_RD.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    write_qname(&mut msg, &label_storage)?;
    msg.extend_from_slice(&QTYPE_TXT.to_be_bytes());
    msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(msg)
}

pub struct DecodedDnsQuery<'a> {
    pub tx_id: u16,
    pub flags: u16,
    pub raw_question: &'a [u8],
    pub payload: Option<Vec<u8>>,
}

/// Parses an incoming RFC 1035 DNS query and extracts the tunnel payload if its QNAME ends in `zone`.
/// Returns `None` if the packet is syntactically malformed; returns `Some(DecodedDnsQuery { payload: None, .. })`
/// if it is a valid DNS query outside `zone` (so caller can reply `NXDOMAIN`).
pub fn decode_dns_query<'a>(packet: &'a [u8], zone: &str) -> Option<DecodedDnsQuery<'a>> {
    if packet.len() < DNS_HEADER_LEN || packet.len() > MAX_DNS_MSG_LEN {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & FLAG_QR) != 0 {
        return None; // Not a query.
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if !(1..=4).contains(&qdcount) {
        return None;
    }
    let (labels, after_qname) = decode_qname(packet, DNS_HEADER_LEN)?;
    if after_qname + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[after_qname], packet[after_qname + 1]]);
    let qclass = u16::from_be_bytes([packet[after_qname + 2], packet[after_qname + 3]]);
    let raw_question = &packet[DNS_HEADER_LEN..after_qname + 4];

    if qtype != QTYPE_TXT || qclass != QCLASS_IN {
        return Some(DecodedDnsQuery {
            tx_id,
            flags,
            raw_question,
            payload: None,
        });
    }

    let zone_labels: Vec<&str> = zone.split('.').collect();
    // Need at least: 1 data label + 1 nonce label + zone_labels.
    if labels.len() < zone_labels.len() + 2 {
        return Some(DecodedDnsQuery {
            tx_id,
            flags,
            raw_question,
            payload: None,
        });
    }
    let zone_start = labels.len() - zone_labels.len();
    for (got, want) in labels[zone_start..].iter().zip(zone_labels.iter()) {
        if got != want {
            return Some(DecodedDnsQuery {
                tx_id,
                flags,
                raw_question,
                payload: None,
            });
        }
    }
    // Strip trailing anti-cache nonce label at `zone_start - 1`.
    let data_labels = &labels[..zone_start - 1];
    let joined: String = data_labels.iter().map(String::as_str).collect();
    let payload = base32_decode(&joined);
    Some(DecodedDnsQuery {
        tx_id,
        flags,
        raw_question,
        payload,
    })
}

/// Builds an RFC 1035 TXT response carrying `payload` as Base64 character-strings.
pub fn encode_dns_txt_response(
    tx_id: u16,
    req_flags: u16,
    raw_question: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let encoded = STANDARD_NO_PAD.encode(payload);
    let bytes = encoded.as_bytes();
    let mut rdata = Vec::with_capacity(bytes.len() + (bytes.len() / 255) + 2);
    if bytes.is_empty() {
        rdata.push(0);
    } else {
        for chunk in bytes.chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
    }
    let resp_flags = FLAG_QR | FLAG_AA | (req_flags & FLAG_RD);
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + raw_question.len() + 12 + rdata.len());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(raw_question);
    // Answer RR: pointer to question QNAME at offset 12 (0xC00C).
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&QTYPE_TXT.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0 (no caching)
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

/// Builds a standards-compliant `NXDOMAIN` response for unrecognized or non-tunnel DNS queries.
pub fn encode_dns_nxdomain(tx_id: u16, req_flags: u16, raw_question: &[u8]) -> Vec<u8> {
    let resp_flags = FLAG_QR | FLAG_AA | (req_flags & FLAG_RD) | RCODE_NXDOMAIN;
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + raw_question.len());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(raw_question);
    out
}

/// Decodes the Base64-encoded binary tunnel payload from an RFC 1035 TXT response matching `expected_tx_id`.
pub fn decode_dns_txt_response(packet: &[u8], expected_tx_id: u16) -> Option<Vec<u8>> {
    if packet.len() < DNS_HEADER_LEN || packet.len() > MAX_DNS_MSG_LEN {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & FLAG_QR) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 4 || ancount == 0 || ancount > 16 {
        return None;
    }
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = decode_qname(packet, pos)?;
        pos = next.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        let (_, next) = decode_qname(packet, pos)?;
        if next + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rtype == QTYPE_TXT && rdlen <= MAX_TXT_RDATA_BYTES {
            let mut b64 = Vec::with_capacity(rdlen);
            let mut rp = rdata_start;
            while rp < rdata_end {
                let clen = packet[rp] as usize;
                rp += 1;
                if rp + clen > rdata_end {
                    return None;
                }
                b64.extend_from_slice(&packet[rp..rp + clen]);
                rp += clen;
            }
            return STANDARD_NO_PAD.decode(&b64).ok();
        }
        pos = rdata_end;
    }
    None
}
