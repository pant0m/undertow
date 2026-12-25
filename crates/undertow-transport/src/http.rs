use bytes::{Bytes, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::TransportError;

const PART_ONE_PATHS: [&str; 4] = ["message", "uploads", "request", "hellowd"];

const PART_TWO_HEADER: &str = concat!(
    " HTTP/1.1\r\n",
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/89.0.4389.114 Safari/537.36\r\n",
    "Host: www.google.com\r\n",
    "Accept-Language: en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7\r\n",
    "Accept-Encoding: gzip, deflate, br\r\n",
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9\r\n",
    "Content-Length: {}\r\n",
    "\r\n"
);

const RAND_CHARSET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const MAX_HTTP_HEADER_SKIP: usize = 64 * 1024;

pub fn wrap_http_frame(raw_frame: &[u8]) -> Bytes {
    wrap_http_frame_with_index(raw_frame, rand::thread_rng().gen_range(0..4), || {
        let mut s = String::with_capacity(6);
        for _ in 0..6 {
            let idx = rand::thread_rng().gen_range(0..RAND_CHARSET.len());
            s.push(RAND_CHARSET[idx] as char);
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
                assert_eq!(wrapped[28], b'3');
                assert_eq!(&wrapped[29..37], b"&length=");
                let len_digits = std::str::from_utf8(&wrapped[37..40]).unwrap();
                let part_two_len: usize = len_digits.parse().unwrap();
                let part_two = std::str::from_utf8(&wrapped[40..40 + part_two_len]).unwrap();
                assert!(part_two.starts_with(" HTTP/1.1\r\n"));
                assert!(part_two.ends_with(&format!("Content-Length: {body_len}\r\n\r\n")));
                assert_eq!(&wrapped[40 + part_two_len..], &body[..]);
            }
        }
    }

    #[tokio::test]
    async fn skip_http_header_handles_concatenated_frames() {
        let f1 = wrap_http_frame(b"frame-one");
        let f2 = wrap_http_frame(b"frame-two-longer");
        let mut both = Vec::new();
        both.extend_from_slice(&f1);
        both.extend_from_slice(&f2);
        let mut cursor = &both[..];
        skip_http_header(&mut cursor).await.unwrap();
        let mut b1 = vec![0u8; 9];
        tokio::io::AsyncReadExt::read_exact(&mut cursor, &mut b1)
            .await
            .unwrap();
        assert_eq!(&b1, b"frame-one");
        skip_http_header(&mut cursor).await.unwrap();
        let mut b2 = vec![0u8; 16];
        tokio::io::AsyncReadExt::read_exact(&mut cursor, &mut b2)
            .await
            .unwrap();
        assert_eq!(&b2, b"frame-two-longer");
        assert!(cursor.is_empty());
    }
}
