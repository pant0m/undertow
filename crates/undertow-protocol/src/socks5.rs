//! Canonical RFC 1928 / RFC 1929 SOCKS5 wire framing primitives.
//!
//! Shared across upstream proxy dialing (`undertow-transport`), remote exit node handling
//! (`undertow-node`), and protocol verification suites so ATYP address encoding/decoding,
//! reply framing, and UDP ASSOCIATE datagram envelopes have a single source of truth.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

pub const SOCKS5_VERSION: u8 = 0x05;
pub const USERPASS_VERSION: u8 = 0x01;

pub const AUTH_NO_AUTH: u8 = 0x00;
pub const AUTH_USERPASS: u8 = 0x02;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xff;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Socks5Error {
    #[error("truncated SOCKS5 buffer")]
    Truncated,
    #[error("unsupported SOCKS5 address type {0:#x}")]
    UnsupportedAtyp(u8),
    #[error("domain or credential field exceeds 255 bytes ({0})")]
    FieldTooLong(usize),
    #[error("invalid UTF-8 in SOCKS5 domain")]
    InvalidDomainUtf8,
    #[error("invalid target address specification: {0}")]
    InvalidTargetAddr(String),
    #[error("invalid SOCKS5 UDP datagram header (non-zero RSV or FRAG)")]
    InvalidUdpHeader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksHost {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksAddr {
    pub host: SocksHost,
    pub port: u16,
}

impl SocksAddr {
    pub fn from_socket_addr(sa: SocketAddr) -> Self {
        match sa {
            SocketAddr::V4(v4) => Self {
                host: SocksHost::Ipv4(*v4.ip()),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => Self {
                host: SocksHost::Ipv6(*v6.ip()),
                port: v6.port(),
            },
        }
    }

    pub fn ipv4(octets: [u8; 4], port: u16) -> Self {
        Self {
            host: SocksHost::Ipv4(Ipv4Addr::from(octets)),
            port,
        }
    }

    pub fn domain(domain: impl Into<String>, port: u16) -> Result<Self, Socks5Error> {
        let d = domain.into();
        if d.len() > u8::MAX as usize {
            return Err(Socks5Error::FieldTooLong(d.len()));
        }
        Ok(Self {
            host: SocksHost::Domain(d),
            port,
        })
    }

    /// Parses `"host:port"` or `"[ipv6]:port"` into a `SocksAddr`.
    /// Rejects unbracketed IPv6 literals, mismatched brackets, and invalid domain characters.
    pub fn parse_target(target_addr: &str) -> Result<Self, Socks5Error> {
        let trimmed = target_addr.trim();
        if let Some(rest) = trimmed.strip_prefix('[') {
            let (host, port_part) = rest
                .split_once(']')
                .ok_or_else(|| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
            let port_str = port_part
                .strip_prefix(':')
                .ok_or_else(|| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
            let v6: Ipv6Addr = host
                .parse()
                .map_err(|_| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
            let port: u16 = port_str
                .parse()
                .map_err(|_| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
            return Ok(Self {
                host: SocksHost::Ipv6(v6),
                port,
            });
        }

        let (host, port_str) = trimmed
            .split_once(':')
            .ok_or_else(|| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
        if host.is_empty()
            || port_str.contains(':')
            || host.contains(['[', ']'])
            || host.chars().any(char::is_whitespace)
        {
            return Err(Socks5Error::InvalidTargetAddr(target_addr.to_string()));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| Socks5Error::InvalidTargetAddr(target_addr.to_string()))?;
        match host.parse::<Ipv4Addr>() {
            Ok(v4) => Ok(Self {
                host: SocksHost::Ipv4(v4),
                port,
            }),
            Err(_) => Self::domain(host, port),
        }
    }

    pub fn host_string(&self) -> String {
        match &self.host {
            SocksHost::Ipv4(v4) => v4.to_string(),
            SocksHost::Domain(d) => d.clone(),
            SocksHost::Ipv6(v6) => v6.to_string(),
        }
    }

    pub fn to_host_port_string(&self) -> String {
        match &self.host {
            SocksHost::Ipv4(v4) => format!("{v4}:{}", self.port),
            SocksHost::Domain(d) => format!("{d}:{}", self.port),
            SocksHost::Ipv6(v6) => format!("[{v6}]:{}", self.port),
        }
    }

    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        match &self.host {
            SocksHost::Ipv4(v4) => Some(SocketAddr::new(IpAddr::V4(*v4), self.port)),
            SocksHost::Ipv6(v6) => Some(SocketAddr::new(IpAddr::V6(*v6), self.port)),
            SocksHost::Domain(_) => None,
        }
    }

    pub fn is_ipv6(&self) -> bool {
        matches!(self.host, SocksHost::Ipv6(_))
    }

    /// Appends `ATYP || ADDR || PORT_BE` to `dst`.
    pub fn write_to(&self, dst: &mut Vec<u8>) -> Result<(), Socks5Error> {
        match &self.host {
            SocksHost::Ipv4(v4) => {
                dst.push(ATYP_IPV4);
                dst.extend_from_slice(&v4.octets());
            }
            SocksHost::Domain(d) => {
                if d.len() > u8::MAX as usize {
                    return Err(Socks5Error::FieldTooLong(d.len()));
                }
                dst.push(ATYP_DOMAIN);
                dst.push(d.len() as u8);
                dst.extend_from_slice(d.as_bytes());
            }
            SocksHost::Ipv6(v6) => {
                dst.push(ATYP_IPV6);
                dst.extend_from_slice(&v6.octets());
            }
        }
        dst.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }

    /// Decodes `ATYP || ADDR || PORT_BE` from `src`, returning `(addr, remaining)`.
    pub fn decode_from(src: &[u8]) -> Result<(Self, &[u8]), Socks5Error> {
        let (&atyp, rest) = src.split_first().ok_or(Socks5Error::Truncated)?;
        match atyp {
            ATYP_IPV4 => {
                if rest.len() < 6 {
                    return Err(Socks5Error::Truncated);
                }
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Ok((
                    Self {
                        host: SocksHost::Ipv4(ip),
                        port,
                    },
                    &rest[6..],
                ))
            }
            ATYP_DOMAIN => {
                let (&dlen_u8, after_len) = rest.split_first().ok_or(Socks5Error::Truncated)?;
                let dlen = dlen_u8 as usize;
                if after_len.len() < dlen + 2 {
                    return Err(Socks5Error::Truncated);
                }
                let domain = std::str::from_utf8(&after_len[..dlen])
                    .map_err(|_| Socks5Error::InvalidDomainUtf8)?
                    .to_string();
                let port = u16::from_be_bytes([after_len[dlen], after_len[dlen + 1]]);
                Ok((
                    Self {
                        host: SocksHost::Domain(domain),
                        port,
                    },
                    &after_len[dlen + 2..],
                ))
            }
            ATYP_IPV6 => {
                if rest.len() < 18 {
                    return Err(Socks5Error::Truncated);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                Ok((
                    Self {
                        host: SocksHost::Ipv6(Ipv6Addr::from(octets)),
                        port,
                    },
                    &rest[18..],
                ))
            }
            other => Err(Socks5Error::UnsupportedAtyp(other)),
        }
    }
}

/// For incremental stream readers that already consumed `[VER, CMD/REP, RSV, ATYP]`:
/// returns `Ok(Some(fixed_tail_bytes))` for IPv4 (`6`) and IPv6 (`18`), or `Ok(None)` for
/// Domain (where 1 length byte must be read first, followed by `len + 2` bytes).
pub fn fixed_tail_len_for_atyp(atyp: u8) -> Result<Option<usize>, Socks5Error> {
    match atyp {
        ATYP_IPV4 => Ok(Some(6)),
        ATYP_IPV6 => Ok(Some(18)),
        ATYP_DOMAIN => Ok(None),
        other => Err(Socks5Error::UnsupportedAtyp(other)),
    }
}

/// Encodes RFC 1929 username/password authentication request `[0x01, ULEN, UNAME, PLEN, PASSWD]`.
pub fn encode_userpass_request(username: &str, password: &str) -> Result<Vec<u8>, Socks5Error> {
    if username.len() > u8::MAX as usize {
        return Err(Socks5Error::FieldTooLong(username.len()));
    }
    if password.len() > u8::MAX as usize {
        return Err(Socks5Error::FieldTooLong(password.len()));
    }
    let mut out = Vec::with_capacity(3 + username.len() + password.len());
    out.push(USERPASS_VERSION);
    out.push(username.len() as u8);
    out.extend_from_slice(username.as_bytes());
    out.push(password.len() as u8);
    out.extend_from_slice(password.as_bytes());
    Ok(out)
}

/// Encodes an RFC 1928 client command request `[0x05, cmd, 0x00, ATYP, DST.ADDR, DST.PORT]`.
pub fn encode_request(cmd: u8, target: &SocksAddr) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[SOCKS5_VERSION, cmd, 0x00]);
    target.write_to(&mut out)?;
    Ok(out)
}

/// Encodes an RFC 1928 server reply `[0x05, rep, 0x00, ATYP, BND.ADDR, BND.PORT]` for a `SocketAddr`.
pub fn encode_reply_socket_addr(rep: u8, bind_addr: &SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[SOCKS5_VERSION, rep, 0x00]);
    SocksAddr::from_socket_addr(*bind_addr)
        .write_to(&mut out)
        .expect("SocketAddr write_to is infallible");
    out
}

/// Encodes a 10-byte RFC 1928 reply bound to `0.0.0.0:0` (`[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]`).
pub const fn encode_reply_unspecified(rep: u8) -> [u8; 10] {
    [SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]
}

/// Decodes the bound `SocksAddr` from a complete RFC 1928 reply buffer (`[0x05, rep, 0x00, ATYP, ...]`).
pub fn decode_reply_addr(reply: &[u8]) -> Result<(u8, SocksAddr), Socks5Error> {
    if reply.len() < 4 || reply[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Truncated);
    }
    let (addr, _) = SocksAddr::decode_from(&reply[3..])?;
    Ok((reply[1], addr))
}

/// Encodes the RFC 1928 UDP datagram header `[0x00, 0x00, 0x00, ATYP, ADDR, PORT]` for `sa`.
pub fn encode_udp_header_socket_addr(sa: &SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    SocksAddr::from_socket_addr(*sa)
        .write_to(&mut out)
        .expect("SocketAddr write_to is infallible");
    out
}

/// Encodes a full RFC 1928 UDP datagram `[0x00, 0x00, 0x00, ATYP, ADDR, PORT, DATA...]`.
pub fn encode_udp_datagram(target: &SocksAddr, payload: &[u8]) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    target.write_to(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes an unfragmented RFC 1928 UDP datagram into `(target_addr, payload)`.
pub fn decode_udp_datagram(packet: &[u8]) -> Result<(SocksAddr, &[u8]), Socks5Error> {
    if packet.len() < 4 || packet[0] != 0x00 || packet[1] != 0x00 || packet[2] != 0x00 {
        return Err(Socks5Error::InvalidUdpHeader);
    }
    SocksAddr::decode_from(&packet[3..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_addr_and_udp_datagram_roundtrip_all_atyps() {
        let v4 = SocksAddr::parse_target("127.0.0.1:8080").unwrap();
        let pkt = encode_udp_datagram(&v4, b"hi").unwrap();
        let (decoded, pl) = decode_udp_datagram(&pkt).unwrap();
        assert_eq!(decoded, v4);
        assert_eq!(pl, b"hi");

        let dom = SocksAddr::parse_target("example.com:53").unwrap();
        let dom_pkt = encode_udp_datagram(&dom, b"dns").unwrap();
        let (decoded_dom, dom_pl) = decode_udp_datagram(&dom_pkt).unwrap();
        assert_eq!(decoded_dom, dom);
        assert_eq!(dom_pl, b"dns");

        let v6 = SocksAddr::parse_target("[2001:db8::1]:443").unwrap();
        let req = encode_request(CMD_CONNECT, &v6).unwrap();
        assert_eq!(&req[..3], &[SOCKS5_VERSION, CMD_CONNECT, 0x00]);
        let (decoded_v6, rem) = SocksAddr::decode_from(&req[3..]).unwrap();
        assert_eq!(decoded_v6, v6);
        assert!(rem.is_empty());

        let sa: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        assert_eq!(
            encode_udp_header_socket_addr(&sa),
            vec![0, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x28]
        );

        assert!(SocksAddr::parse_target("::1").is_err());
        assert!(SocksAddr::parse_target("2001:db8::8080").is_err());
        assert!(SocksAddr::parse_target("[::1:8080").is_err());
        assert!(SocksAddr::parse_target("a:b:80").is_err());
    }
}
