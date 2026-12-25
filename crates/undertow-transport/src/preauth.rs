use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use undertow_crypto::{derive_preauth_token, PREAUTH_TOKEN_LEN};

use crate::TransportError;

pub const PREAUTH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn ct_eq_token(a: &[u8; PREAUTH_TOKEN_LEN], b: &[u8; PREAUTH_TOKEN_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..PREAUTH_TOKEN_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub async fn active_preauth<S>(stream: &mut S, secret: &str) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let expected = derive_preauth_token(secret);
    timeout(PREAUTH_TIMEOUT, async {
        stream.write_all(&expected).await?;
        stream.flush().await?;
        let mut received = [0u8; PREAUTH_TOKEN_LEN];
        stream.read_exact(&mut received).await?;
        if ct_eq_token(&expected, &received) {
            Ok(())
        } else {
            Err(TransportError::InvalidSecret)
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

pub async fn passive_preauth<S>(stream: &mut S, secret: &str) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let expected = derive_preauth_token(secret);
    timeout(PREAUTH_TIMEOUT, async {
        let mut received = [0u8; PREAUTH_TOKEN_LEN];
        stream.read_exact(&mut received).await?;
        if ct_eq_token(&expected, &received) {
            stream.write_all(&expected).await?;
            stream.flush().await?;
            Ok(())
        } else {
            Err(TransportError::InvalidSecret)
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
