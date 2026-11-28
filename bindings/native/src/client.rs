use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::time::timeout;
use url::Url;

use mtp_common::{CommunicationError, TransportPhase};
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore, pki_types::pem::PemObject};
use wtransport::{ClientConfig as WTransportClientConfig, Endpoint};

use crate::{
    ConnectionHandle, NativeConnection, Policy, Receiver, Sender, TransportProtocol, TransportSet,
};

#[cfg(feature = "insecure-tls")]
mod noop_verifier {
    use rustls::{
        DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    };

    #[derive(Debug)]
    pub(super) struct NoopCertVerifier;

    impl ServerCertVerifier for NoopCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA1,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ED25519,
            ]
        }
    }
}

/// TLS and transport settings for a native client connection.
///
/// Certificate verification uses system roots by default. Disabling verification
/// requires an explicit call to [`Self::with_insecure_certificate_verification`]
/// and the `insecure-tls` compile-time feature.
pub struct ClientConfig {
    server_cert: Option<Vec<u8>>,
    pinned_hash: Option<[u8; 32]>,
    #[cfg(feature = "insecure-tls")]
    insecure_certificate_verification: bool,
    allowed_transports: TransportSet,
    policy: Policy,
}

impl ClientConfig {
    pub fn new(policy: Policy) -> Self {
        Self {
            server_cert: None,
            pinned_hash: None,
            #[cfg(feature = "insecure-tls")]
            insecure_certificate_verification: false,
            allowed_transports: TransportSet::default(),
            policy,
        }
    }

    pub fn with_allowed_transports(mut self, allowed_transports: TransportSet) -> Self {
        self.allowed_transports = allowed_transports;
        self
    }

    pub fn with_server_certificate(mut self, cert_pem: Vec<u8>) -> Self {
        self.server_cert = Some(cert_pem);
        #[cfg(feature = "insecure-tls")]
        {
            self.insecure_certificate_verification = false;
        }
        self.pinned_hash = None;
        self
    }

    /// Pin the connection to a specific SPKI SHA-256 hash.
    ///
    /// The client will only accept server certificates whose DER-encoded Subject
    /// Public Key Info matches the given 32-byte hash. This is the recommended
    /// approach for trusting self-signed certificates without disabling
    /// verification entirely.
    pub fn with_pinned_certificate_hash(mut self, hash: [u8; 32]) -> Self {
        self.pinned_hash = Some(hash);
        self.server_cert = None;
        #[cfg(feature = "insecure-tls")]
        {
            self.insecure_certificate_verification = false;
        }
        self
    }

    /// Disable server certificate verification.
    ///
    /// Requires the `insecure-tls` feature at compile time and the environment
    /// variable `MTP_INSECURE_TLS=1` at runtime. Returns an error if either
    /// condition is not met.
    ///
    /// Intended only for local development with a self-signed host.
    #[cfg(feature = "insecure-tls")]
    pub fn with_insecure_certificate_verification(mut self) -> Self {
        self.server_cert = None;
        self.pinned_hash = None;
        self.insecure_certificate_verification = true;
        self
    }
}

pub async fn connect(
    url: &str,
    server_cert: Option<Vec<u8>>,
    policy: Policy,
) -> Result<(Sender, Receiver), CommunicationError> {
    let config = match server_cert {
        Some(cert_pem) => ClientConfig::new(policy).with_server_certificate(cert_pem),
        None => ClientConfig::new(policy),
    };
    connect_with_config(url, config).await
}

/// Connect using explicit TLS and transport configuration.
pub async fn connect_with_config(
    url: &str,
    config: ClientConfig,
) -> Result<(Sender, Receiver), CommunicationError> {
    let (sender, receiver, ()) =
        connect_with_bootstrap(url, config, |_, _| async { Ok(()) }).await?;
    Ok((sender, receiver))
}

/// Run a repeatable opening exchange before selecting a transport.
/// The callback may run on more than one connection and must finish before sending any request that commits server state.
pub async fn connect_with_bootstrap<T, F, Fut>(
    url: &str,
    config: ClientConfig,
    mut bootstrap: F,
) -> Result<(Sender, Receiver, T), CommunicationError>
where
    F: FnMut(Sender, Receiver) -> Fut + Send,
    Fut: Future<Output = Result<T, CommunicationError>> + Send,
{
    let connect_started = Instant::now();
    mtp_crypto::ensure_crypto_provider();

    let url = Url::parse(url).map_err(|error| {
        CommunicationError::transport(TransportPhase::Connect, error.to_string())
    })?;
    if !matches!(url.scheme(), "https" | "wss")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(CommunicationError::transport(
            TransportPhase::Connect,
            "MTP requires an HTTPS or WSS URL without user information or a fragment",
        ));
    }

    let transports: Vec<_> = [
        TransportProtocol::WebTransport,
        TransportProtocol::WebSocket,
        TransportProtocol::TlsTcp,
    ]
    .into_iter()
    .filter(|protocol| {
        config.allowed_transports.contains(*protocol)
            && match protocol {
                TransportProtocol::WebTransport => url.scheme() == "https",
                TransportProtocol::WebSocket => true,
                TransportProtocol::TlsTcp => {
                    url.scheme() == "https" && url.path() == "/" && url.query().is_none()
                }
            }
    })
    .collect();
    if transports.is_empty() {
        return Err(crate::tcp::connect_error(
            "no allowed transport for this MTP URL",
        ));
    }

    let tls = tls_config(&config)?;
    let policy = Arc::new(config.policy);
    let mut failures = Vec::new();
    let mut last_bootstrap_failure = None;
    for (index, &transport) in transports.iter().enumerate() {
        let has_fallback = index + 1 < transports.len();
        let attempt = connect_transport(&url, tls.clone(), &policy, transport);
        let outcome = if has_fallback {
            timeout(Duration::from_secs(2), attempt).await
        } else if transport == TransportProtocol::WebTransport {
            Ok(attempt.await)
        } else {
            timeout(Duration::from_secs(10), attempt).await
        };
        let (connection, remote_addr) = match outcome
            .unwrap_or_else(|_| Err(CommunicationError::timeout(TransportPhase::Connect)))
        {
            Ok(connection) => connection,
            Err(error) if transports.len() == 1 => return Err(error),
            Err(error) => {
                tracing::debug!(?transport, %error, "MTP transport attempt failed");
                failures.push(format!("{transport:?}: {error}"));
                continue;
            }
        };

        let handle = Arc::new(ConnectionHandle::with_remote_addr(remote_addr));
        let sender = Sender::from_transport(connection.clone(), handle.clone(), policy.clone());
        let receiver = Receiver::from_transport(connection, handle, policy.clone());
        let mut attempt = PendingBootstrap(Some(&sender));
        let deadline = if has_fallback {
            policy.read_timeout.min(Duration::from_secs(5))
        } else {
            policy.read_timeout
        };
        match timeout(deadline, bootstrap(sender.clone(), receiver.clone()))
            .await
            .unwrap_or_else(|_| Err(CommunicationError::timeout(TransportPhase::Handshake)))
        {
            Ok(opened) => {
                attempt.0 = None;
                drop(attempt);
                tracing::debug!(elapsed = ?connect_started.elapsed(), ?transport, "client connect: complete");
                return Ok((sender, receiver, opened));
            }
            Err(error) if !error.is_transport_failure() => return Err(error),
            Err(error) => {
                tracing::debug!(?transport, %error, "MTP bootstrap attempt failed");
                last_bootstrap_failure = Some(error);
            }
        }
    }
    Err(last_bootstrap_failure.unwrap_or_else(|| crate::tcp::connect_error(failures.join(", "))))
}

struct PendingBootstrap<'a>(Option<&'a Sender>);

impl Drop for PendingBootstrap<'_> {
    fn drop(&mut self) {
        if let Some(sender) = self.0 {
            sender.close_immediate();
        }
    }
}

async fn connect_transport(
    url: &Url,
    mut tls: RustlsClientConfig,
    policy: &Policy,
    transport: TransportProtocol,
) -> Result<(NativeConnection, SocketAddr), CommunicationError> {
    match transport {
        TransportProtocol::WebTransport => connect_webtransport(url, tls, policy).await,
        TransportProtocol::WebSocket => {
            tls.alpn_protocols = vec![crate::tcp::HTTP_ALPN.to_vec()];
            crate::websocket::connect(url.clone(), tls, policy).await
        }
        TransportProtocol::TlsTcp => {
            tls.alpn_protocols = vec![crate::tcp::TLS_TCP_ALPN.to_vec()];
            let (stream, remote_addr) = crate::tcp::connect(url, tls).await?;
            if stream.get_ref().1.alpn_protocol() != Some(crate::tcp::TLS_TCP_ALPN) {
                return Err(crate::tcp::connect_error(
                    "peer did not negotiate MTP TLS/TCP",
                ));
            }
            Ok((
                crate::tcp::into_transport(stream, mtp_core::MultiplexedRole::Client, policy),
                remote_addr,
            ))
        }
    }
}

async fn connect_webtransport(
    url: &Url,
    tls: RustlsClientConfig,
    policy: &Policy,
) -> Result<(NativeConnection, SocketAddr), CommunicationError> {
    let Some(url::Host::Domain(domain)) = url.host() else {
        return connect_quic(url.as_str(), tls, policy, None).await;
    };
    let mut addresses = tokio::net::lookup_host((domain, url.port().unwrap_or(443)))
        .await
        .map_err(|error| crate::tcp::connect_error(error.to_string()))?;
    let first = addresses
        .next()
        .ok_or_else(|| crate::tcp::connect_error("host resolved to no addresses"))?;
    let Some(other) = addresses.find(|address| address.is_ipv4() != first.is_ipv4()) else {
        return connect_quic(url.as_str(), tls, policy, Some(first)).await;
    };

    let attempts = [
        Box::pin(connect_quic(url.as_str(), tls.clone(), policy, Some(first))),
        Box::pin(connect_quic(url.as_str(), tls, policy, Some(other))),
    ];
    futures_util::future::select_ok(attempts)
        .await
        .map(|(connection, _)| connection)
}

#[derive(Debug)]
struct ResolvedAddress(SocketAddr);

impl wtransport::config::DnsResolver for ResolvedAddress {
    fn resolve(&self, _host: &str) -> Pin<Box<dyn wtransport::config::DnsLookupFuture>> {
        Box::pin(std::future::ready(Ok(Some(self.0))))
    }
}

async fn connect_quic(
    url: &str,
    tls: RustlsClientConfig,
    policy: &Policy,
    address: Option<SocketAddr>,
) -> Result<(NativeConnection, SocketAddr), CommunicationError> {
    let mut client_config = webtransport_tls(tls, policy)?;
    if let Some(address) = address {
        client_config.set_dns_resolver(ResolvedAddress(address));
    }
    let endpoint = Endpoint::client(client_config).map_err(|error| {
        CommunicationError::transport(TransportPhase::Connect, error.to_string())
    })?;
    let connection = endpoint.connect(url).await.map_err(|error| {
        CommunicationError::transport(TransportPhase::Connect, error.to_string())
    })?;
    let remote_addr = connection.remote_address();
    Ok((NativeConnection::new(connection), remote_addr))
}

fn tls_config(config: &ClientConfig) -> Result<RustlsClientConfig, CommunicationError> {
    #[cfg(feature = "insecure-tls")]
    if config.insecure_certificate_verification {
        let enabled = std::env::var("MTP_INSECURE_TLS").is_ok_and(|value| value == "1");
        if !enabled {
            return Err(CommunicationError::Other(
                "insecure TLS requires MTP_INSECURE_TLS=1 in the environment".into(),
            ));
        }
        return Ok(RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(noop_verifier::NoopCertVerifier))
            .with_no_client_auth());
    }

    if let Some(hash) = config.pinned_hash {
        return crate::pinning::pinned_tls(hash);
    }
    let root_store = match config.server_cert.as_deref() {
        Some(pem) => load_pem_roots(pem)?,
        None => load_system_roots()?,
    };
    Ok(RustlsClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth())
}

fn load_pem_roots(server_cert: &[u8]) -> Result<RootCertStore, CommunicationError> {
    let mut root_store = RootCertStore::empty();

    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(server_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CommunicationError::CertificateParseFailed)?;

    for cert in certs {
        root_store
            .add(cert)
            .map_err(|_| CommunicationError::CertificateParseFailed)?;
    }

    if root_store.is_empty() {
        return Err(CommunicationError::CertificateLoadFailed);
    }
    Ok(root_store)
}

fn load_system_roots() -> Result<RootCertStore, CommunicationError> {
    let mut root_store = RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();

    if !loaded.errors.is_empty() {
        tracing::warn!(errors = ?loaded.errors, "client TLS: some native root certificates could not be loaded");
    }

    let mut usable_roots = 0;
    for cert in loaded.certs {
        match root_store.add(cert) {
            Ok(()) => usable_roots += 1,
            Err(error) => {
                tracing::warn!(%error, "client TLS: native root certificate was rejected");
            }
        }
    }

    if usable_roots == 0 {
        return Err(CommunicationError::CertificateLoadFailed);
    }

    Ok(root_store)
}

pub(crate) fn webtransport_tls(
    mut tls_config: RustlsClientConfig,
    policy: &Policy,
) -> Result<WTransportClientConfig, CommunicationError> {
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    Ok(WTransportClientConfig::builder()
        .with_bind_default()
        .with_custom_tls(tls_config)
        .keep_alive_interval(policy.keep_alive_interval)
        .max_idle_timeout(policy.max_idle_timeout)
        .map_err(|e| CommunicationError::Other(e.to_string()))?
        .build())
}
