//! ICMP Echo wire packet codec, RFC 1071 checksum, IPv4 header stripping, and address helpers.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// Distinct direction magics so clients automatically ignore kernel-reflected Echo Replies
/// (which mirror `MAGIC_C2S`) with zero `sysctl` changes required on Linux/macOS/Windows!
pub const MAGIC_C2S: [u8; 4] = *b"UT4>";
pub const MAGIC_S2C: [u8; 4] = *b"UT4<";

pub const FLAG_SYN: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x02;
pub const FLAG_DATA: u8 = 0x04;
pub const FLAG_FIN: u8 = 0x08;
pub const FLAG_RST: u8 = 0x10;
pub const FLAG_POLL: u8 = 0x20;

/// 28-byte Undertow reliable tunnel header inside ICMP Echo payload:
/// `[0..4] magic | [4..12] conn_id | [12] flags | [13] rsv | [14..16] payload_len`
/// `[16..20] seq | [20..24] ack | [24..28] sack_bits`
pub const TUN_HDR_LEN: usize = 28;
/// Max application payload per ICMP Echo packet (total IPv4 packet <= 1088 bytes; zero IP frag).
pub const MAX_CHUNK_LEN: usize = 1024;
pub const MAX_ICMP_PACKET_BUF: usize = 2048;

#[derive(Debug, Clone)]
pub struct IcmpTunnelPacket {
    pub icmp_type: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub magic: [u8; 4],
    pub conn_id: u64,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub sack_bits: u32,
    pub payload: Bytes,
}

/// Computes standard RFC 1071 16-bit one's complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Encodes an `IcmpTunnelPacket` into a full ICMPv4 packet (8-byte ICMP header + 28-byte tunnel
/// header + payload) with valid RFC 1071 checksum.
pub fn encode_icmp_packet(pkt: &IcmpTunnelPacket) -> Vec<u8> {
    let plen = pkt.payload.len().min(MAX_CHUNK_LEN);
    let mut out = BytesMut::with_capacity(8 + TUN_HDR_LEN + plen);
    out.put_u8(pkt.icmp_type);
    out.put_u8(0); // ICMP code 0
    out.put_u16(0); // checksum placeholder
    out.put_u16(pkt.icmp_id);
    out.put_u16(pkt.icmp_seq);

    out.put_slice(&pkt.magic);
    out.put_u64(pkt.conn_id);
    out.put_u8(pkt.flags);
    out.put_u8(0);
    out.put_u16(plen as u16);
    out.put_u32(pkt.seq);
    out.put_u32(pkt.ack);
    out.put_u32(pkt.sack_bits);
    out.put_slice(&pkt.payload[..plen]);

    let csum = internet_checksum(&out);
    out[2] = (csum >> 8) as u8;
    out[3] = (csum & 0xff) as u8;
    out.to_vec()
}

/// Decodes an incoming ICMP datagram (automatically stripping an optional leading IPv4 header on
/// `SOCK_RAW` / macOS `SOCK_DGRAM` sockets) and validates checksum, magic, and length.
pub fn decode_icmp_packet(raw: &[u8], expected_type: u8, expected_magic: [u8; 4]) -> Option<IcmpTunnelPacket> {
    // Detect optional IPv4 header (`version == 4`, `protocol == 1 (ICMP)`).
    let (icmp, has_ipv4_hdr) = if raw.len() >= 28 && (raw[0] >> 4) == 4 && raw[9] == 1 {
        let ihl = usize::from(raw[0] & 0x0f) * 4;
        if ihl < 20 || ihl + 8 > raw.len() {
            return None;
        }
        (&raw[ihl..], true)
    } else {
        (raw, false)
    };

    if icmp.len() < 8 + TUN_HDR_LEN {
        return None;
    }
    if icmp[0] != expected_type || icmp[1] != 0 {
        return None;
    }
    // Validate RFC 1071 checksum on raw IPv4 captures (unprivileged Linux DGRAM sockets already
    // passed kernel checksum validation and may zero/rewrite header fields).
    if has_ipv4_hdr && internet_checksum(icmp) != 0 {
        return None;
    }

    let icmp_id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let icmp_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let body = &icmp[8..];
    if body[0..4] != expected_magic {
        return None;
    }

    let conn_id = u64::from_be_bytes([
        body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
    ]);
    let flags = body[12];
    let payload_len = usize::from(u16::from_be_bytes([body[14], body[15]]));
    if payload_len > MAX_CHUNK_LEN || TUN_HDR_LEN + payload_len > body.len() {
        return None;
    }
    let seq = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
    let ack = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
    let sack_bits = u32::from_be_bytes([body[24], body[25], body[26], body[27]]);
    let payload = Bytes::copy_from_slice(&body[TUN_HDR_LEN..TUN_HDR_LEN + payload_len]);

    Some(IcmpTunnelPacket {
        icmp_type: icmp[0],
        icmp_id,
        icmp_seq,
        magic: expected_magic,
        conn_id,
        flags,
        seq,
        ack,
        sack_bits,
        payload,
    })
}

/// RFC 1982 serial number less-than comparison for wrapping 32-bit sequence numbers.
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// Parses an ICMP bind spec (`"0.0.0.0"`, `"0.0.0.0:0"`, `"127.0.0.1"`, `"0"`, or `"ip:port"`).
pub fn parse_icmp_bind_ipv4(spec: &str) -> io::Result<Ipv4Addr> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed == ":0" {
        return Ok(Ipv4Addr::UNSPECIFIED);
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if let Ok(sa) = trimmed.parse::<SocketAddrV4>() {
        return Ok(*sa.ip());
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Ok(Ipv4Addr::UNSPECIFIED);
        }
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid ICMP IPv4 bind address {spec:?} (expected IPv4 or IPv4:0)"),
    ))
}

/// Resolves an ICMP target (`"1.2.3.4"`, `"1.2.3.4:0"`, `"host.example.com"`, or `"host:0"`) to IPv4.
pub async fn resolve_icmp_target_ipv4(target: &str) -> io::Result<Ipv4Addr> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty ICMP target address",
        ));
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if let Ok(sa) = trimmed.parse::<SocketAddrV4>() {
        return Ok(*sa.ip());
    }
    let host = trimmed
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(trimmed);
    let mut resolved = tokio::net::lookup_host((host, 0u16)).await?;
    for addr in &mut resolved {
        if let SocketAddr::V4(v4) = addr {
            return Ok(*v4.ip());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("cannot resolve ICMP target {target:?} to an IPv4 address"),
    ))
}

/// Opens a non-blocking async ICMPv4 socket via `socket2` -> `tokio::net::UdpSocket` (zero unsafe).
/// On client side (`allow_dgram_fallback = true`), falls back to unprivileged `SOCK_DGRAM`
/// `IPPROTO_ICMP` if `SOCK_RAW` returns `PermissionDenied`.
pub fn open_async_icmp_socket(
    bind_ip: Ipv4Addr,
    allow_dgram_fallback: bool,
) -> io::Result<tokio::net::UdpSocket> {
    let raw_res = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4));
    let sock = match raw_res {
        Ok(s) => s,
        Err(e)
            if allow_dgram_fallback
                && matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                ) =>
        {
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).map_err(|e2| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "ICMP socket failed (SOCK_RAW: {e}; SOCK_DGRAM fallback: {e2}); root or CAP_NET_RAW may be required"
                    ),
                )
            })?
        }
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "failed to open raw ICMPv4 socket (requires root / CAP_NET_RAW / Administrator): {e}"
                ),
            ));
        }
    };
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(bind_ip, 0));
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_udp: std::net::UdpSocket = sock.into();
    std_udp.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_udp)
}
