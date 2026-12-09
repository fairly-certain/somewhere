//! The listener's certificate: the host node's MagicDNS certificate pair from the LocalAPI,
//! as `rustls` serves it. `tailscaled` issues the certificate on the first request and
//! renews it before it expires; the listener reads the pair again on its schedule and the
//! resolver hands every handshake the newest. The TLS provider is `rustls`'s default,
//! `aws-lc-rs`, which `reqwest` already brings.

use std::sync::{Arc, RwLock};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// Why a certificate pair could not be used.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CertificateError {
    #[error("the certificate pair holds no private key: {0}")]
    NoKey(String),
    #[error("the certificate pair holds no certificate")]
    NoCertificate,
    #[error("the certificate pair does not read: {0}")]
    Unreadable(String),
    #[error("the private key does not sign: {0}")]
    Key(String),
}

/// A PEM pair, the private key and then the chain, as one key `rustls` signs with.
pub(crate) fn certified(pair: &[u8]) -> Result<CertifiedKey, CertificateError> {
    let key =
        PrivateKeyDer::from_pem_slice(pair).map_err(|e| CertificateError::NoKey(e.to_string()))?;
    let chain = CertificateDer::pem_slice_iter(pair)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CertificateError::Unreadable(e.to_string()))?;
    if chain.is_empty() {
        return Err(CertificateError::NoCertificate);
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    CertifiedKey::from_der(chain, key, &provider).map_err(|e| CertificateError::Key(e.to_string()))
}

/// The certificate every handshake is given: none until the listener read one.
#[derive(Debug, Default)]
pub(crate) struct Certificates {
    current: RwLock<Option<Arc<CertifiedKey>>>,
}

impl Certificates {
    /// The lowercase hex SHA-256 of the served certificate's SubjectPublicKeyInfo DER: the
    /// pin a pairing URI hands a controller (`tls_pin`).
    pub(crate) fn spki_sha256(&self) -> Option<String> {
        use sha2::Digest as _;
        let current = self.current.read().ok()?.clone()?;
        let spki = current.key.public_key()?;
        let digest = sha2::Sha256::digest(spki.as_ref());
        Some(digest.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Replaces the certificate new handshakes are given.
    pub(crate) fn set(&self, key: CertifiedKey) {
        if let Ok(mut current) = self.current.write() {
            *current = Some(Arc::new(key));
        }
    }

    /// The server configuration over this resolver (TLS 1.3-only with hybrid PQC X25519MLKEM768).
    pub(crate) fn server_config(
        self: &Arc<Self>,
    ) -> Result<rustls::ServerConfig, CertificateError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| CertificateError::Key(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().and_then(|c| c.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_provider_prefers_hybrid_pqc_x25519mlkem768() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first_kx = provider
            .kx_groups
            .first()
            .expect("aws-lc-rs must configure key exchange groups");
        assert_eq!(
            first_kx.name(),
            rustls::NamedGroup::X25519MLKEM768,
            "federation TLS 1.3 must prefer hybrid X25519MLKEM768"
        );
    }

    #[test]
    fn federation_server_rejects_tls12_only_client() {
        let certs = Arc::new(Certificates::default());
        let server_cfg = Arc::new(certs.server_config().expect("server config"));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls12_client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .expect("tls12 client config")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let server_name =
            rustls::pki_types::ServerName::try_from("peer.example.ts.net").expect("server name");
        let mut client =
            rustls::ClientConnection::new(tls12_client_cfg, server_name).expect("client conn");
        let mut server = rustls::ServerConnection::new(server_cfg).expect("server conn");

        let mut client_hello = Vec::new();
        client
            .write_tls(&mut client_hello)
            .expect("write client hello");
        server
            .read_tls(&mut client_hello.as_slice())
            .expect("read client hello");
        let err = server
            .process_new_packets()
            .expect_err("TLS 1.3-only federation server must reject TLS 1.2-only ClientHello");
        assert!(
            matches!(
                err,
                rustls::Error::InappropriateHandshakeMessage { .. }
                    | rustls::Error::PeerIncompatible(_)
            ),
            "expected protocol version rejection, got: {err:?}"
        );
    }
}
