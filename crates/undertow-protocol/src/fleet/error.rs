use thiserror::Error;

#[derive(Debug, Error)]
pub enum FleetError {
    #[error("invalid fleet encoding: {0}")]
    InvalidFormat(&'static str),
    #[error("field length {0} exceeds limit")]
    LengthExceeded(usize),
    #[error("unexpected trailing bytes in fleet encoding")]
    TrailingBytes,
    #[error("invalid node UUID in fleet object")]
    InvalidUuid,
    #[error("invalid Ed25519 public key in fleet object")]
    InvalidPubkey,
    #[error("Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("issuer public key is not in the trusted root set")]
    UntrustedRoot,
    #[error("certificate or token is not yet valid")]
    NotYetValid,
    #[error("certificate or token has expired")]
    Expired,
    #[error("certificate validity window is invalid")]
    InvalidValidityWindow,
    #[error("node is revoked")]
    Revoked,
    #[error("missing required scope: {0}")]
    MissingScope(String),
    #[error("enrollment token has already been used")]
    TokenAlreadyUsed,
    #[error("node key proof signature invalid")]
    InvalidKeyProof,
    #[error("invalid fleet state snapshot: {0}")]
    InvalidState(&'static str),
    #[error("crypto operation failed: {0}")]
    Crypto(String),
}

impl From<undertow_crypto::CryptoError> for FleetError {
    fn from(e: undertow_crypto::CryptoError) -> Self {
        match e {
            undertow_crypto::CryptoError::SignatureInvalid => Self::InvalidSignature,
            other => Self::Crypto(other.to_string()),
        }
    }
}
