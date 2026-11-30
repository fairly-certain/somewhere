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
    /// Replaces the certificate new handshakes are given.
    pub(crate) fn set(&self, key: CertifiedKey) {
        if let Ok(mut current) = self.current.write() {
            *current = Some(Arc::new(key));
        }
    }

    /// The server configuration over this resolver.
    pub(crate) fn server_config(
        self: &Arc<Self>,
    ) -> Result<rustls::ServerConfig, CertificateError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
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
