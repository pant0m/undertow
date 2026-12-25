use encoding_rs::GBK;
use thiserror::Error;
use uuid::Uuid;

pub const FILE_SLICE_SIZE: u64 = 30_720;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("please input either port(1~65535) or ip:port(1~65535)")]
    InvalidListenAddr,
    #[error("not enough arguments")]
    NotEnoughArguments,
    #[error("wrong file command format")]
    InvalidFileCommandFormat,
}

/// Generates a 10-character lowercase hex node UUID (slices chars `11..21` of a v4 UUID hex string).
pub fn generate_node_uuid() -> String {
    let simple = Uuid::new_v4().simple().to_string();
    simple[11..21].to_string()
}

/// Parses `"8080"` or `"127.0.0.1:8080"` into `(normal_addr, wildcard_reuse_addr)`.
pub fn parse_listen_addr(info: &str) -> Result<(String, String), CoreError> {
    let (ip, port_str) = match info.split_once(':') {
        None => ("0.0.0.0", info),
        Some((ip, rest)) => {
            if ip.is_empty() || rest.contains(':') {
                return Err(CoreError::InvalidListenAddr);
            }
            (ip, rest)
        }
    };

    let port: u16 = port_str.parse().map_err(|_| CoreError::InvalidListenAddr)?;
    if port == 0 {
        return Err(CoreError::InvalidListenAddr);
    }

    Ok((format!("{ip}:{port}"), format!("0.0.0.0:{port}")))
}

pub fn is_ipv4_literal(host: &str) -> bool {
    for b in host.bytes() {
        match b {
            b'.' => return true,
            b':' => return false,
            _ => {}
        }
    }
    false
}

pub fn compute_slice_count(file_size: u64) -> u64 {
    if file_size == 0 {
        0
    } else {
        file_size.div_ceil(FILE_SLICE_SIZE)
    }
}

/// Parses two file paths from CLI tokens, supporting double-quoted paths containing spaces.
pub fn parse_file_command_args(tokens: &[&str]) -> Result<(String, String), CoreError> {
    if tokens.len() < 2 {
        return Err(CoreError::NotEnoughArguments);
    }
    if tokens.len() == 2 && !tokens[0].contains('"') && !tokens[1].contains('"') {
        return Ok((tokens[0].to_string(), tokens[1].to_string()));
    }

    let joined = tokens.join(" ");
    let quote_count = joined.chars().filter(|&c| c == '"').count();
    if quote_count == 0 || quote_count % 2 != 0 {
        return Err(CoreError::InvalidFileCommandFormat);
    }

    let parts: Vec<String> = joined
        .split('"')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    if parts.len() == 2 {
        Ok((parts[0].clone(), parts[1].clone()))
    } else {
        Err(CoreError::InvalidFileCommandFormat)
    }
}

pub fn utf8_to_gbk(input: &str) -> Vec<u8> {
    let (cow, _, _) = GBK.encode(input);
    cow.into_owned()
}

pub fn gbk_to_utf8(input: &[u8]) -> String {
    let (cow, _, _) = GBK.decode(input);
    cow.into_owned()
}

/// Stateful GBK -> UTF-8 decoder that preserves incomplete multi-byte sequences across chunks
/// (GBK characters are 1 or 2 bytes and can be split across stdout pipe reads).
pub struct GbkStreamDecoder {
    decoder: encoding_rs::Decoder,
}

impl Default for GbkStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl GbkStreamDecoder {
    pub fn new() -> Self {
        Self {
            decoder: GBK.new_decoder(),
        }
    }

    pub fn decode_chunk(&mut self, mut src: &[u8], last: bool) -> String {
        let mut out = String::new();
        loop {
            let extra = self
                .decoder
                .max_utf8_buffer_length(src.len())
                .unwrap_or_else(|| src.len().saturating_mul(3).saturating_add(16))
                .max(16);
            out.reserve(extra);
            let (result, read, _) = self.decoder.decode_to_string(src, &mut out, last);
            src = &src[read..];
            if result != encoding_rs::CoderResult::OutputFull {
                break;
            }
        }
        out
    }
}

/// Returns `(hostname, username)` using environment variables with clean fallback.
pub fn system_host_and_user() -> (String, String) {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "unknown".to_string());

    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "localhost".to_string())
        });

    (host, user)
}

/// Formats byte counts in human-readable KiB/MiB/GiB units for the CLI traffic dashboard.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_10_lowercase_hex_chars() {
        let id = generate_node_uuid();
        assert_eq!(id.len(), 10);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn listen_addr_validation() {
        assert_eq!(
            parse_listen_addr("9999").unwrap(),
            ("0.0.0.0:9999".into(), "0.0.0.0:9999".into())
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:8080").unwrap(),
            ("127.0.0.1:8080".into(), "0.0.0.0:8080".into())
        );
        assert!(parse_listen_addr("0").is_err());
        assert!(parse_listen_addr("70000").is_err());
        assert!(parse_listen_addr(":8080").is_err());
    }

    #[test]
    fn gbk_roundtrip() {
        let text = "中文路径测试123";
        let gbk = utf8_to_gbk(text);
        assert_ne!(gbk, text.as_bytes());
        assert_eq!(gbk_to_utf8(&gbk), text);
    }

    #[test]
    fn gbk_stream_decoder_handles_byte_by_byte_splits() {
        let text = "中文测试abc中文\n第二行汉字输出完毕";
        let gbk = utf8_to_gbk(text);
        for chunk_size in [1usize, 2, 3, 5, 7] {
            let mut dec = GbkStreamDecoder::new();
            let mut out = String::new();
            for part in gbk.chunks(chunk_size) {
                out.push_str(&dec.decode_chunk(part, false));
            }
            out.push_str(&dec.decode_chunk(&[], true));
            assert_eq!(out, text, "chunk_size={chunk_size} produced {out:?}");
            assert!(!out.contains('\u{fffd}'));
        }
    }

    #[test]
    fn slice_count_and_quoted_paths() {
        assert_eq!(compute_slice_count(0), 0);
        assert_eq!(compute_slice_count(30_720), 1);
        assert_eq!(compute_slice_count(30_721), 2);

        assert_eq!(
            parse_file_command_args(&["/tmp/a.bin", "/tmp/b.bin"]).unwrap(),
            ("/tmp/a.bin".into(), "/tmp/b.bin".into())
        );
        assert_eq!(
            parse_file_command_args(&["\"/Users/test/My", "Docs/a.txt\"", "\"/tmp/b", "c.txt\""])
                .unwrap(),
            ("/Users/test/My Docs/a.txt".into(), "/tmp/b c.txt".into())
        );
    }
}
