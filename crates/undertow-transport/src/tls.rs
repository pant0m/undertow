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
        .or_else(|_| verify_legacy_rsa_signature(message, cert, dss.scheme, dss.signature()))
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
        .or_else(|_| verify_legacy_rsa_signature(message, cert, dss.scheme, dss.signature()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    let first_len = buf[1] as usize;
    let (content_offset, content_len) = if first_len & 0x80 == 0 {
        (2usize, first_len)
    } else {
        let n = first_len & 0x7f;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &buf[2..2 + n] {
            len = (len << 8) | (*b as usize);
        }
        (2 + n, len)
    };
    if buf.len() < content_offset + content_len {
        return None;
    }
    Some((
        tag,
        &buf[content_offset..content_offset + content_len],
        &buf[content_offset + content_len..],
    ))
}

fn extract_rsa_key_from_cert(cert_der: &[u8]) -> Option<rsa::PublicKey> {
    let (_, cert_seq, _) = read_tlv(cert_der)?;
    let (tbs_tag, tbs, _) = read_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }

    let mut rest = tbs;
    let mut idx = 0usize;
    let mut spki: Option<&[u8]> = None;
    while !rest.is_empty() {
        let (tag, content, next) = read_tlv(rest)?;
        if tag != 0xa0 {
            if idx == 5 {
                if tag != 0x30 {
                    return None;
                }
                spki = Some(content);
                break;
            }
            idx += 1;
        }
        rest = next;
    }
    let spki = spki?;
    let (alg_tag, _, after_alg) = read_tlv(spki)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bs_tag, bit_string, _) = read_tlv(after_alg)?;
    if bs_tag != 0x03 || bit_string.is_empty() || bit_string[0] != 0 {
        return None;
    }
    let (rsa_tag, rsa_seq, _) = read_tlv(&bit_string[1..])?;
    if rsa_tag != 0x30 {
        return None;
    }
    let (n_tag, n_bytes, rest2) = read_tlv(rsa_seq)?;
    let (e_tag, e_bytes, _) = read_tlv(rest2)?;
    if n_tag != 0x02 || e_tag != 0x02 {
        return None;
    }

    let n = rsa::BoxedUint::from_be_slice_vartime(n_bytes);
    let e = rsa::BoxedUint::from_be_slice_vartime(e_bytes);
    rsa::PublicKey::new_with_size_limits(n, e, 512..=8192).ok()
}

fn verify_rsa_pubkey_signature(
    key: &rsa::PublicKey,
    scheme: SignatureScheme,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), RustlsError> {
    use rsa::sha2::{Sha256, Sha384, Sha512};
    use rsa::signature::Verifier;

    macro_rules! verify_arm {
        ($vk:ty, $st:ty) => {
            match <$st>::try_from(sig_bytes) {
                Ok(sig) => <$vk>::new(key.clone()).verify(message, &sig).is_ok(),
                Err(_) => false,
            }
        };
    }

    let ok = match scheme {
        SignatureScheme::RSA_PSS_SHA256 => {
            verify_arm!(rsa::pss::VerifyingKey<Sha256>, rsa::pss::Signature)
        }
        SignatureScheme::RSA_PSS_SHA384 => {
            verify_arm!(rsa::pss::VerifyingKey<Sha384>, rsa::pss::Signature)
        }
        SignatureScheme::RSA_PSS_SHA512 => {
            verify_arm!(rsa::pss::VerifyingKey<Sha512>, rsa::pss::Signature)
        }
        SignatureScheme::RSA_PKCS1_SHA256 => verify_arm!(
            rsa::pkcs1v15::VerifyingKey<Sha256>,
            rsa::pkcs1v15::Signature
        ),
        SignatureScheme::RSA_PKCS1_SHA384 => verify_arm!(
            rsa::pkcs1v15::VerifyingKey<Sha384>,
            rsa::pkcs1v15::Signature
        ),
        SignatureScheme::RSA_PKCS1_SHA512 => verify_arm!(
            rsa::pkcs1v15::VerifyingKey<Sha512>,
            rsa::pkcs1v15::Signature
        ),
        _ => false,
    };

    if ok {
        Ok(())
    } else {
        Err(RustlsError::General(
            "RSA signature verification failed".to_string(),
        ))
    }
}

fn verify_legacy_rsa_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    sig_bytes: &[u8],
) -> Result<HandshakeSignatureValid, RustlsError> {
    let key = extract_rsa_key_from_cert(cert.as_ref()).ok_or(RustlsError::InvalidCertificate(
        rustls::CertificateError::BadEncoding,
    ))?;
    verify_rsa_pubkey_signature(&key, scheme, message, sig_bytes)?;
    Ok(HandshakeSignatureValid::assertion())
}
