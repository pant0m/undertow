use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::TransportError;
use undertow_protocol::{Header, ProtocolError, MAX_PAYLOAD_LEN, MAX_ROUTE_LEN, NODE_ID_LEN};

/// Reads one unsealed wire frame (`Header || EncryptedEnvelope`), returning `Ok(None)` strictly on
/// a clean frame-boundary EOF (`0` bytes read for the first header byte) and `Err` on truncation.
pub(crate) async fn read_unsealed_wire_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(Header, Bytes)>, TransportError> {
    let mut sender_buf = [0u8; NODE_ID_LEN];
    let n = reader.read(&mut sender_buf[..1]).await?;
    if n == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut sender_buf[1..]).await?;
    let sender = String::from_utf8(sender_buf.to_vec()).map_err(ProtocolError::from)?;

    let mut accepter_buf = [0u8; NODE_ID_LEN];
    reader.read_exact(&mut accepter_buf).await?;
    let accepter = String::from_utf8(accepter_buf.to_vec()).map_err(ProtocolError::from)?;

    let message_type = reader.read_u16().await?;
    let route_len = reader.read_u32().await? as usize;
    if route_len > MAX_ROUTE_LEN {
        return Err(ProtocolError::RouteTooLong(route_len).into());
    }

    let mut route_buf = vec![0u8; route_len];
    reader.read_exact(&mut route_buf).await?;
    let route = String::from_utf8(route_buf).map_err(ProtocolError::from)?;

    let data_len = reader.read_u64().await?;
    if data_len > MAX_PAYLOAD_LEN as u64 {
        return Err(ProtocolError::PayloadTooLong(data_len).into());
    }
    let mut data_buf = vec![0u8; data_len as usize];
    reader.read_exact(&mut data_buf).await?;

    Ok(Some((
        Header {
            sender,
            accepter,
            message_type,
            route,
        },
        Bytes::from(data_buf),
    )))
}
