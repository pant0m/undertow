pub mod channel;
pub mod endpoint;
pub mod http;
pub mod listener;
pub mod preauth;
pub mod proxy;
pub mod tls;
pub mod ws;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use undertow_protocol::ProtocolError;

pub use preauth::{active_preauth, passive_preauth};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol framing error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("operation timed out")]
    Timeout,
    #[error("pre-authentication token mismatch")]
    InvalidSecret,
    #[error("frame writer channel closed")]
    ChannelClosed,
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("proxy handshake error: {0}")]
    Proxy(String),
    #[error("WebSocket upgrade negotiation failed: {0}")]
    WebSocketUpgrade(String),
    #[error("HTTP framing error: {0}")]
    HttpFraming(String),
}
