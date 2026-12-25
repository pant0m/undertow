use crate::CryptoError;

/// Hard upper bound on decompressed frame payload size (16 MiB) to defeat decompression bombs
/// before any memory allocation occurs.
pub const MAX_DECOMPRESSED_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Payloads below this threshold skip LZ4 compression completely (`TAG_RAW`).
const ADAPTIVE_COMPRESS_THRESHOLD: usize = 128;

const TAG_RAW: u8 = 0x00;
const TAG_LZ4: u8 = 0x01;

/// Adaptive pure-Rust safe LZ4 compression:
/// - Frames `< 128` bytes are emitted uncompressed (`[0x00, src...]`).
/// - Incompressible blocks (where LZ4 output is not strictly smaller than raw input) are also
///   emitted uncompressed (`[0x00, src...]`) so random/pre-compressed file slices incur zero bloat.
/// - Compressible blocks are emitted as `[0x01, u32 LE uncompressed_len, lz4_block...]`.
pub fn compress_adaptive(src: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if src.len() > MAX_DECOMPRESSED_FRAME_LEN {
        return Err(CryptoError::DecompressedTooLarge {
            declared: src.len(),
            max: MAX_DECOMPRESSED_FRAME_LEN,
        });
    }

    if src.len() >= ADAPTIVE_COMPRESS_THRESHOLD {
        let compressed = lz4_flex::block::compress_prepend_size(src);
        if compressed.len() < src.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(TAG_LZ4);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }

    let mut out = Vec::with_capacity(1 + src.len());
    out.push(TAG_RAW);
    out.extend_from_slice(src);
    Ok(out)
}

/// Decompresses an adaptive LZ4/raw frame while strictly enforcing `MAX_DECOMPRESSED_FRAME_LEN`
/// prior to allocating the output buffer.
pub fn decompress_adaptive(src: &[u8]) -> Result<Vec<u8>, CryptoError> {
    decompress_adaptive_with_limit(src, MAX_DECOMPRESSED_FRAME_LEN)
}

pub fn decompress_adaptive_with_limit(
    src: &[u8],
    max_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let (&tag, body) = src
        .split_first()
        .ok_or_else(|| CryptoError::DecompressFailed("empty compression frame".to_string()))?;

    match tag {
        TAG_RAW => {
            if body.len() > max_len {
                return Err(CryptoError::DecompressedTooLarge {
                    declared: body.len(),
                    max: max_len,
                });
            }
            Ok(body.to_vec())
        }
        TAG_LZ4 => {
            if body.len() < 4 {
                return Err(CryptoError::DecompressFailed(
                    "truncated LZ4 size header".to_string(),
                ));
            }
            let declared = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
            if declared > max_len {
                return Err(CryptoError::DecompressedTooLarge {
                    declared,
                    max: max_len,
                });
            }
            lz4_flex::block::decompress_size_prepended(body)
                .map_err(|e| CryptoError::DecompressFailed(e.to_string()))
        }
        other => Err(CryptoError::DecompressFailed(format!(
            "unknown compression tag 0x{other:02x}"
        ))),
    }
}
