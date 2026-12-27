use std::path::Path;
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use undertow_crypto::constant_time_eq;

use crate::{BoxStream, TransportError};

#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Builds a `rustls::ServerConfig` either from real X.509 PEM `--tls-cert`/`--tls-key` files
/// (for CDN/reverse-proxy/enterprise compliance) or from an ephemeral ECDSA P-256 self-signed cert.
pub fn build_server_tls_config(
    subject_alt_name: &str,
    cert_pem_path: Option<&Path>,
    key_pem_path: Option<&Path>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, TransportError> {
    let (certs, key_der) = match (cert_pem_path, key_pem_path) {
        (Some(cp), Some(kp)) => load_pem_cert_and_key(cp, kp)?,
        (None, None) => generate_self_signed_cert_and_key(subject_alt_name)?,
        _ => {
            return Err(TransportError::TlsConfig(
                "both --tls-cert and --tls-key must be specified together".to_string(),
            ))
        }
    };

    let provider = Arc::new(ring_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?;

    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

pub fn build_self_signed_server_config(
    subject_alt_name: &str,
) -> Result<Arc<ServerConfig>, TransportError> {
    build_server_tls_config(subject_alt_name, None, None, &[])
}

fn load_pem_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| {
            TransportError::TlsConfig(format!(
                "failed to read TLS cert {}: {e}",
                cert_path.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            TransportError::TlsConfig(format!("invalid PEM cert in {}: {e}", cert_path.display()))
        })?;
    if certs.is_empty() {
        return Err(TransportError::TlsConfig(format!(
            "no PEM certificates found in {}",
            cert_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        TransportError::TlsConfig(format!(
            "failed to load PEM private key {}: {e}",
            key_path.display()
        ))
    })?;
    Ok((certs, key))
}

fn generate_self_signed_cert_and_key(
    subject_alt_name: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    let trimmed = subject_alt_name
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let san = if trimmed.is_empty() {
        "localhost".to_string()
    } else {
        trimmed.to_string()
    };
    let cert_key = rcgen::generate_simple_self_signed(vec![san])
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
    let cert_der = CertificateDer::from(cert_key.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.key_pair.serialize_der()));
    Ok((vec![cert_der], key_der))
}

/// Computes the lowercase 64-character SHA-256 hex fingerprint of a DER-encoded X.509 certificate.
pub fn cert_der_sha256_hex(cert_der: &[u8]) -> String {
    hex::encode(digest(&SHA256, cert_der).as_ref())
}

/// Builds a client TLS configuration with optional SHA-256 certificate fingerprint pinning
/// (`--tls-pin-sha256 <64-hex>`) and ALPN negotiation.
pub fn build_client_tls_config(
    pin_sha256_hex: Option<&str>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TransportError> {
    let expected_pin = match pin_sha256_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => {
            let clean = h.replace(':', "");
            let raw = hex::decode(&clean).map_err(|_| {
                TransportError::TlsConfig(
                    "invalid --tls-pin-sha256: expected 64 hex characters".to_string(),
                )
            })?;
            if raw.len() != 32 {
                return Err(TransportError::TlsConfig(
                    "invalid --tls-pin-sha256: SHA-256 fingerprint must be 32 bytes (64 hex chars)"
                        .to_string(),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            Some(arr)
        }
        None => None,
    };

    let provider = Arc::new(ring_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedOrSelfSignedVerifier {
            provider: ring_provider(),
            expected_cert_sha256: expected_pin,
        }))
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Builds a standard WebPKI TLS 1.3 client config using OS native root certificates and
/// enforcing server hostname verification (for CDN / reverse-proxy / public domain fronting).
pub fn build_client_tls_config_webpki(
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TransportError> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        roots.add(cert).map_err(|e| {
            TransportError::TlsConfig(format!("failed to add native root cert: {e}"))
        })?;
    }
    if roots.is_empty() {
        return Err(TransportError::TlsConfig(
            "no native WebPKI root certificates available".to_string(),
        ));
    }
    let provider = Arc::new(ring_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Wraps TCP into TLS with strict SNI/hostname (no fallback to localhost on invalid domain).
pub async fn wrap_tls_client_strict<S>(
    stream: S,
    config: Arc<ClientConfig>,
    domain: &str,
) -> Result<BoxStream, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let trimmed = domain.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(TransportError::TlsConfig(
            "WebPKI TLS requires a non-empty domain/SNI".to_string(),
        ));
    }
    let server_name = ServerName::try_from(trimmed.to_string())
        .map_err(|e| TransportError::TlsConfig(format!("invalid TLS domain {trimmed:?}: {e}")))?;
    let connector = TlsConnector::from(config);
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

pub fn build_self_signed_client_config() -> Result<Arc<ClientConfig>, TransportError> {
    build_client_tls_config(None, &[])
}

pub async fn wrap_tls_server<S>(
    stream: S,
    config: Arc<ServerConfig>,
) -> Result<BoxStream, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let acceptor = TlsAcceptor::from(config);
    let tls_stream = acceptor.accept(stream).await?;
    Ok(Box::new(tls_stream))
}

pub async fn wrap_tls_client<S>(
    stream: S,
    config: Arc<ClientConfig>,
    domain: &str,
) -> Result<BoxStream, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let trimmed = domain.trim().trim_start_matches('[').trim_end_matches(']');
    let sni_host = if trimmed.is_empty() {
        "localhost"
    } else {
        trimmed
    };
    let server_name = ServerName::try_from(sni_host.to_string())
        .or_else(|_| ServerName::try_from("localhost".to_string()))
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
    let connector = TlsConnector::from(config);
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

#[derive(Debug)]
struct PinnedOrSelfSignedVerifier {
    provider: rustls::crypto::CryptoProvider,
    expected_cert_sha256: Option<[u8; 32]>,
}

impl ServerCertVerifier for PinnedOrSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Some(pin) = &self.expected_cert_sha256 {
            let actual = digest(&SHA256, end_entity.as_ref());
            if !constant_time_eq(actual.as_ref(), pin) {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
