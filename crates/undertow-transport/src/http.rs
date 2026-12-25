use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use undertow_crypto::fill_random;

use crate::TransportError;

const PART_ONE_PATHS: [&str; 4] = ["batches", "content", "packets", "streams"];

const PART_TWO_HEADER: &str = concat!(
    " HTTP/1.1\r\n",
    "Host: localhost\r\n",
    "Content-Type: application/octet-stream\r\n",
    "Cache-Control: no-store\r\n",
    "Content-Length: {}\r\n",
    "\r\n"
);

const RAND_CHARSET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const MAX_HTTP_HEADER_SKIP: usize = 64 * 1024;

pub fn wrap_http_frame(raw_frame: &[u8]) -> Bytes {
    let mut rnd = [0u8; 7];
    let _ = fill_random(&mut rnd);
    let idx = (rnd[0] as usize) % PART_ONE_PATHS.len();
    wrap_http_frame_with_index(raw_frame, idx, || {
        let mut s = String::with_capacity(6);
        for &b in &rnd[1..] {
            s.push(RAND_CHARSET[(b as usize) % RAND_CHARSET.len()] as char);
        }
        s
    })
}

fn wrap_http_frame_with_index<F: FnMut() -> String>(
    raw_frame: &[u8],
    template_idx: usize,
    mut rand_str: F,
) -> Bytes {
    let part_two = PART_TWO_HEADER.replacen("{}", &raw_frame.len().to_string(), 1);
    let part_two_len = part_two.len();
    let digit_len = part_two_len.to_string().len();
    let part_one = format!(
        "POST /{}/{}?number={}&length={}",
        PART_ONE_PATHS[template_idx % 4],
        rand_str(),
        digit_len,
        part_two_len
    );

    let mut out = BytesMut::with_capacity(part_one.len() + part_two.len() + raw_frame.len());
    out.extend_from_slice(part_one.as_bytes());
    out.extend_from_slice(part_two.as_bytes());
    out.extend_from_slice(raw_frame);
    out.freeze()
}

pub async fn skip_http_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), TransportError> {
    let mut fixed28 = [0u8; 28];
    reader.read_exact(&mut fixed28).await?;
    if !fixed28.starts_with(b"POST /") || !fixed28.ends_with(b"?number=") {
        return Err(TransportError::HttpFraming(
            "invalid HTTP part-one prefix".into(),
        ));
    }

    let mut num_buf = [0u8; 1];
    reader.read_exact(&mut num_buf).await?;
    let number = (num_buf[0] as char)
        .to_digit(10)
        .filter(|n| *n >= 1 && *n <= 9)
        .ok_or_else(|| TransportError::HttpFraming("invalid digit count field".into()))?
        as usize;

    let mut sep = [0u8; 8];
    reader.read_exact(&mut sep).await?;
    if &sep != b"&length=" {
        return Err(TransportError::HttpFraming(
            "missing &length= separator".into(),
        ));
    }

    let mut len_digits = vec![0u8; number];
    reader.read_exact(&mut len_digits).await?;
    let len_str = std::str::from_utf8(&len_digits)
        .map_err(|_| TransportError::HttpFraming("non-utf8 length digits".into()))?;
    if !len_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::HttpFraming("non-digit length value".into()));
    }
    let length: usize = len_str
        .parse()
        .map_err(|_| TransportError::HttpFraming("length parse overflow".into()))?;
    if length > MAX_HTTP_HEADER_SKIP {
        return Err(TransportError::HttpFraming(format!(
            "HTTP header length {length} too large"
        )));
    }

    let mut header_buf = vec![0u8; length];
    reader.read_exact(&mut header_buf).await?;
    if !header_buf.starts_with(b" HTTP/1.1\r\n") || !header_buf.ends_with(b"\r\n\r\n") {
        return Err(TransportError::HttpFraming(
            "malformed part-two HTTP header".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_frame_layout_offsets_are_consistent() {
        for idx in 0..4 {
            for body_len in [0usize, 50, 5000] {
                let body = vec![0xabu8; body_len];
                let wrapped = wrap_http_frame_with_index(&body, idx, || "a1b2c3".to_string());
                assert_eq!(&wrapped[..6], b"POST /");
                assert!(wrapped[..28].ends_with(b"?number="));
                let number = (wrapped[28] - b'0') as usize;
                assert_eq!(&wrapped[29..37], b"&length=");
                let len_digits = std::str::from_utf8(&wrapped[37..37 + number]).unwrap();
                let part_two_len: usize = len_digits.parse().unwrap();
                let start_body = 37 + number + part_two_len;
                let part_two = std::str::from_utf8(&wrapped[37 + number..start_body]).unwrap();
                assert!(part_two.starts_with(" HTTP/1.1\r\n"));
                assert!(part_two.ends_with(&format!("Content-Length: {body_len}\r\n\r\n")));
                assert_eq!(&wrapped[start_body..], &body[..]);
            }
        }
    }
}
