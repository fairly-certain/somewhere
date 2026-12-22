//! Direct Tailscale / LAN HTTPS and TCP connectors feeding `sw-client-core`'s
//! runtime-free [`StreamConnector`] and UniFFI [`ForeignStreamConnector`] seams.
//!
//! Mobile Swift (iPadOS) and Kotlin (Android) apps can instantiate [`sw_client_core::Core`]
//! over either:
//! 1. `iroh` (`sw-client/1`) via [`crate::IrohClientBridge::open_core`],
//!    [`crate::IrohClientBridge::connector`], [`crate::IrohClientBridge::foreign_connector`], or
//!    [`crate::IrohClientBridge::bind_unix_bridge_blocking`]; OR
//! 2. Direct Tailscale / LAN HTTPS via [`DirectHttpsConnector`] (with `aws-lc-rs` PQ
//!    `X25519MLKEM768` preferred and explicit root certificates or a SHA-256 certificate pin)
//!    or [`DirectTcpConnector`] (for already-encrypted Tailscale or loopback test listeners).

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, StreamOwned};
use sw_client_core::transport::{
    ClientStream, ForeignStream, ForeignStreamConnector, Interrupter, StreamConnector, StreamError,
};
use sw_client_core::{Core, CoreConfig};

use sw_client_core::seat_auth::{ControllerKey, TAILNET_EXPORTER_LABEL};
use sw_client_core::{HostClock, SystemClock};

use crate::config::{RemoteError, pq_crypto_provider};
use crate::tailnet_bind::{RequestBinder, TailnetBinding, leaf_spki_der};

/// Maps an [`io::Error`] into `sw-client-core`'s UniFFI [`StreamError`].
pub(crate) fn io_to_stream_error(err: io::Error) -> StreamError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => StreamError::TimedOut,
        io::ErrorKind::ConnectionRefused => StreamError::Refused {
            detail: err.to_string(),
        },
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => StreamError::Reset {
            detail: err.to_string(),
        },
        _ => StreamError::Other {
            detail: err.to_string(),
        },
    }
}

/// Adapts any Rust [`ClientStream`] into `sw-client-core`'s UniFFI [`ForeignStream`] trait so
/// Swift and Kotlin hosts can wire Rust-backed connectors into [`Core::with_connector`].
pub(crate) struct ForeignStreamAdapter {
    stream: Mutex<Box<dyn ClientStream>>,
    interrupter: Interrupter,
}

impl std::fmt::Debug for ForeignStreamAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForeignStreamAdapter")
            .finish_non_exhaustive()
    }
}

impl ForeignStreamAdapter {
    pub(crate) fn new(stream: Box<dyn ClientStream>) -> Result<Self, StreamError> {
        let interrupter = stream.interrupter().map_err(io_to_stream_error)?;
        Ok(Self {
            stream: Mutex::new(stream),
            interrupter,
        })
    }
}

impl ForeignStream for ForeignStreamAdapter {
    fn read(&self, max_bytes: u32) -> Result<Vec<u8>, StreamError> {
        let cap = usize::try_from(max_bytes)
            .unwrap_or(usize::MAX)
            .min(1 << 20);
        let mut buf = vec![0u8; cap];
        let n = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read(&mut buf)
            .map_err(io_to_stream_error)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn write(&self, bytes: Vec<u8>) -> Result<(), StreamError> {
        let mut guard = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        guard.write_all(&bytes).map_err(io_to_stream_error)?;
        guard.flush().map_err(io_to_stream_error)
    }

    fn set_read_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError> {
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .set_read_timeout(ms.map(Duration::from_millis))
            .map_err(io_to_stream_error)
    }

    fn set_write_timeout_ms(&self, ms: Option<u64>) -> Result<(), StreamError> {
        self.stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .set_write_timeout(ms.map(Duration::from_millis))
            .map_err(io_to_stream_error)
    }

    fn shutdown(&self) {
        self.interrupter.interrupt();
    }
}

/// Configuration for [`DirectHttpsConnector`] dialing a Tailscale or LAN HTTPS `swd` listener.
#[derive(Clone)]
pub struct DirectHttpsConfig {
    /// Target `host:port` (for example `"100.64.1.10:7443"` or `"mac.tailnet.ts.net:7443"`).
    pub addr: String,
    /// TLS SNI server name or IP literal matching the daemon's TLS certificate.
    pub server_name: String,
    /// DER-encoded trust-anchor root certificates (ignored when `pinned_cert_der_sha256` is set).
    pub root_certs_der: Vec<Vec<u8>>,
    /// Optional exact SHA-256 fingerprint of the peer leaf certificate's DER bytes, or of the
    /// leaf's `SubjectPublicKeyInfo` DER (the pairing URI's `tls_pin`), with full TLS 1.2/1.3
    /// handshake signature verification via `aws-lc-rs`.
    pub pinned_cert_der_sha256: Option<[u8; 32]>,
    /// If `true`, offer only `X25519MLKEM768` (default `false`: PQ preferred, classical fallback).
    pub require_pq_only: bool,
}

impl std::fmt::Debug for DirectHttpsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectHttpsConfig")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .field("root_certs_count", &self.root_certs_der.len())
            .field("has_cert_pin", &self.pinned_cert_der_sha256.is_some())
            .field("require_pq_only", &self.require_pq_only)
            .finish()
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let leaf = end_entity.as_ref();
        let spki_matches =
            leaf_spki_der(leaf).is_some_and(|spki| sha256_der(spki) == self.expected_sha256);
        if sha256_der(leaf) == self.expected_sha256 || spki_matches {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn sha256_der(bytes: &[u8]) -> [u8; 32] {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let hash_provider = match suite {
        rustls::SupportedCipherSuite::Tls13(s) => s.common.hash_provider,
        rustls::SupportedCipherSuite::Tls12(s) => s.common.hash_provider,
    };
    let digest = hash_provider.hash(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Synchronous Tailscale / LAN HTTPS [`StreamConnector`] and [`ForeignStreamConnector`] backed
/// by `rustls` (`aws-lc-rs`, hybrid PQ `X25519MLKEM768` preferred).
#[derive(Clone)]
pub struct DirectHttpsConnector {
    addr: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    binding: Option<TailnetBinding>,
    connect_timeout_override: Option<Duration>,
}

impl std::fmt::Debug for DirectHttpsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectHttpsConnector")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl DirectHttpsConnector {
    /// Binds every request on every TLS 1.3 session this connector opens to `key` (Tailnet
    /// dual evidence: `X-Sw-Client-Key-Id`, `X-Sw-Client-Spki`, `X-Sw-Client-Timestamp`,
    /// `X-Sw-Client-Bind-Sig` over the `EXPORTER-sw-tailnet-client-v1` keying material),
    /// timestamped by `clock`. A session that negotiates TLS 1.2 is refused.
    #[must_use]
    pub fn with_tailnet_binding(mut self, key: ControllerKey, clock: Arc<dyn HostClock>) -> Self {
        self.binding = Some(TailnetBinding { key, clock });
        self
    }

    /// Overrides the TCP+TLS dial timeout (e.g. bounded 3s racing for failover or lockdown).
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout_override = Some(timeout);
        self
    }

    /// As [`Self::with_tailnet_binding`] on the system clock.
    #[must_use]
    pub fn with_controller_key(self, key: ControllerKey) -> Self {
        self.with_tailnet_binding(key, Arc::new(SystemClock))
    }

    /// The controller key requests are bound to, if any.
    #[must_use]
    pub fn controller_key(&self) -> Option<&ControllerKey> {
        self.binding.as_ref().map(|b| &b.key)
    }

    /// Builds a validated HTTPS connector. Fails closed unless either `root_certs_der` or
    /// `pinned_cert_der_sha256` is configured.
    pub fn new(config: DirectHttpsConfig) -> Result<Self, RemoteError> {
        if config.addr.trim().is_empty() {
            return Err(RemoteError::Connect(
                "direct HTTPS addr must not be empty".into(),
            ));
        }
        let server_name = ServerName::try_from(config.server_name.clone()).map_err(|e| {
            RemoteError::Connect(format!(
                "invalid TLS server_name {:?}: {e}",
                config.server_name
            ))
        })?;
        let provider = pq_crypto_provider(config.require_pq_only);
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| RemoteError::Connect(format!("TLS protocol config failed: {e}")))?;

        let tls = if let Some(pin) = config.pinned_cert_der_sha256 {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                    expected_sha256: pin,
                    provider,
                }))
                .with_no_client_auth()
        } else if !config.root_certs_der.is_empty() {
            let mut roots = RootCertStore::empty();
            for der in config.root_certs_der {
                roots
                    .add(CertificateDer::from(der))
                    .map_err(|e| RemoteError::Connect(format!("invalid DER root cert: {e}")))?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            return Err(RemoteError::Connect(
                "direct HTTPS requires either root_certs_der or pinned_cert_der_sha256".into(),
            ));
        };

        Ok(Self {
            addr: config.addr,
            server_name,
            tls: Arc::new(tls),
            binding: None,
            connect_timeout_override: None,
        })
    }

    /// Instantiates a runtime-free [`Core`] dialing `swd` through this HTTPS connector.
    pub fn open_core(self: &Arc<Self>, config: CoreConfig) -> Result<Arc<Core>, RemoteError> {
        Core::with_transport(config, None, Arc::clone(self) as Arc<dyn StreamConnector>)
            .map_err(|e| RemoteError::Core(Box::new(e)))
    }
}

/// Active TLS stream over a blocking [`TcpStream`] implementing [`ClientStream`].
pub struct DirectHttpsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
    binder: Option<RequestBinder>,
}

impl std::fmt::Debug for DirectHttpsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectHttpsStream")
            .field("peer_addr", &self.inner.sock.peer_addr().ok())
            .field("tailnet_bound", &self.binder.is_some())
            .finish_non_exhaustive()
    }
}

impl Read for DirectHttpsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for DirectHttpsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.binder {
            None => self.inner.write(buf),
            Some(binder) => {
                let wire = binder.feed(buf)?;
                self.inner.write_all(&wire)?;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl ClientStream for DirectHttpsStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(timeout)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        let clone = self.inner.sock.try_clone()?;
        Ok(Interrupter::new(move || {
            let _ = clone.shutdown(Shutdown::Both);
        }))
    }
}

fn dial_tcp_with_timeout(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last_err = None;
    let resolved: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for {addr:?}"),
        ));
    }
    for sock_addr in resolved {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other(format!("failed to connect to {addr}"))))
}

impl StreamConnector for DirectHttpsConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        let effective_timeout = self
            .connect_timeout_override
            .map_or(timeout, |cap| cap.min(timeout));
        let mut tcp = dial_tcp_with_timeout(&self.addr, effective_timeout)?;
        tcp.set_read_timeout(Some(effective_timeout))?;
        tcp.set_write_timeout(Some(effective_timeout))?;
        let mut conn = ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone())
            .map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        let binder = match &self.binding {
            None => None,
            Some(binding) => {
                if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Tailnet channel binding needs TLS 1.3",
                    ));
                }
                let exporter = conn
                    .export_keying_material([0u8; 32], TAILNET_EXPORTER_LABEL, None)
                    .map_err(io::Error::other)?;
                Some(RequestBinder::new(binding.clone(), exporter))
            }
        };
        Ok(Box::new(DirectHttpsStream {
            inner: StreamOwned::new(conn, tcp),
            binder,
        }))
    }

    fn endpoint(&self) -> String {
        format!("https://{}", self.addr)
    }
}

impl ForeignStreamConnector for DirectHttpsConnector {
    fn connect(&self, timeout_ms: u64) -> Result<Arc<dyn ForeignStream>, StreamError> {
        let stream = StreamConnector::connect(self, Duration::from_millis(timeout_ms))
            .map_err(io_to_stream_error)?;
        Ok(Arc::new(ForeignStreamAdapter::new(stream)?))
    }

    fn endpoint(&self) -> String {
        StreamConnector::endpoint(self)
    }
}

/// Direct TCP [`StreamConnector`] and [`ForeignStreamConnector`] for already-encrypted
/// Tailscale WireGuard sockets or local harness listeners (`serve_remote_tcp`).
#[derive(Debug, Clone)]
pub struct DirectTcpConnector {
    addr: String,
}

impl DirectTcpConnector {
    #[must_use]
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into() }
    }

    /// Instantiates a runtime-free [`Core`] dialing `swd` through this TCP connector.
    pub fn open_core(self: &Arc<Self>, config: CoreConfig) -> Result<Arc<Core>, RemoteError> {
        Core::with_transport(config, None, Arc::clone(self) as Arc<dyn StreamConnector>)
            .map_err(|e| RemoteError::Core(Box::new(e)))
    }
}

impl StreamConnector for DirectTcpConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        let tcp = dial_tcp_with_timeout(&self.addr, timeout)?;
        Ok(Box::new(tcp))
    }

    fn endpoint(&self) -> String {
        format!("tcp://{}", self.addr)
    }
}

impl ForeignStreamConnector for DirectTcpConnector {
    fn connect(&self, timeout_ms: u64) -> Result<Arc<dyn ForeignStream>, StreamError> {
        let stream = StreamConnector::connect(self, Duration::from_millis(timeout_ms))
            .map_err(io_to_stream_error)?;
        Ok(Arc::new(ForeignStreamAdapter::new(stream)?))
    }

    fn endpoint(&self) -> String {
        StreamConnector::endpoint(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_der_matches_nist_vector() {
        let digest = sha256_der(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
