use crate::{
    ConnectionHandle, NativeConnection, Policy, Receiver, Sender, TransportProtocol, TransportSet,
};
use mtp_common::CommunicationError;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, timeout_at};
use tracing::debug;
use wtransport::{Endpoint, ServerConfig, endpoint::IncomingSession};

fn generate_self_signed_cert() -> Result<(Vec<u8>, Vec<u8>), CommunicationError> {
    let key_pair = rcgen::KeyPair::generate().map_err(|e| {
        CommunicationError::Other(format!("failed to generate self-signed key pair: {e}"))
    })?;
    let params = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
        .map_err(|e| {
            CommunicationError::Other(format!(
                "failed to build self-signed certificate params: {e}"
            ))
        })?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CommunicationError::Other(format!("failed to self-sign certificate: {e}")))?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    Ok((cert_pem.into_bytes(), key_pem.into_bytes()))
}

enum HostCredentials {
    Pem { cert_pem: Vec<u8>, key_pem: Vec<u8> },
    SelfSigned,
}

/// TLS and transport settings for a native host.
pub struct HostConfig {
    credentials: HostCredentials,
    policy: Policy,
    allowed_transports: TransportSet,
    max_transport_handshakes: usize,
    max_pending_connections: usize,
    incoming_queue_capacity: usize,
}

impl HostConfig {
    pub fn new(cert_pem: Vec<u8>, key_pem: Vec<u8>, policy: Policy) -> Self {
        Self {
            credentials: HostCredentials::Pem { cert_pem, key_pem },
            policy,
            allowed_transports: TransportSet::default(),
            max_transport_handshakes: 64,
            max_pending_connections: 64,
            incoming_queue_capacity: 16,
        }
    }

    /// Generate a self-signed certificate for local development.
    pub fn self_signed(policy: Policy) -> Self {
        Self {
            credentials: HostCredentials::SelfSigned,
            policy,
            allowed_transports: TransportSet::default(),
            max_transport_handshakes: 64,
            max_pending_connections: 64,
            incoming_queue_capacity: 16,
        }
    }

    pub fn with_allowed_transports(mut self, allowed_transports: TransportSet) -> Self {
        self.allowed_transports = allowed_transports;
        self
    }

    /// Limit concurrent transport handshakes. New sessions are dropped when
    /// this budget is exhausted.
    pub fn with_max_transport_handshakes(mut self, limit: usize) -> Self {
        self.max_transport_handshakes = limit;
        self
    }

    /// Limit accepted sessions waiting to be handed to the application.
    /// New sessions are dropped when this budget is exhausted.
    pub fn with_max_pending_connections(mut self, limit: usize) -> Self {
        self.max_pending_connections = limit;
        self
    }

    pub fn with_incoming_queue_capacity(mut self, capacity: usize) -> Self {
        self.incoming_queue_capacity = capacity;
        self
    }
}

pub struct Host {
    incoming: tokio::sync::mpsc::Receiver<PendingConnection>,
    local_addr: std::net::SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

struct PendingConnection {
    sender: Sender,
    receiver: Receiver,
    _permit: OwnedSemaphorePermit,
}

impl Host {
    pub async fn next(&mut self) -> Option<(Sender, Receiver)> {
        self.incoming
            .recv()
            .await
            .map(|connection| (connection.sender, connection.receiver))
    }

    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Stop accepting new connections while retaining ownership of sessions
    /// already admitted to the transport handshake stage.
    pub fn stop_accepting(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Stop admission and reap every owned transport task by `deadline`.
    /// Tasks still running at the deadline are aborted and reaped before this
    /// method returns.
    pub async fn shutdown(&mut self, deadline: TokioInstant) {
        self.stop_accepting();
        self.incoming.close();
        let Some(mut task) = self.task.take() else {
            self.drain_pending_connections();
            return;
        };
        if timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
        self.drain_pending_connections();
    }

    fn drain_pending_connections(&mut self) {
        while self.incoming.try_recv().is_ok() {}
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.stop_accepting();
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

pub async fn host(
    ip: IpAddr,
    port: u16,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    policy: Policy,
) -> Result<Host, CommunicationError> {
    host_with_config(ip, port, HostConfig::new(cert_pem, key_pem, policy)).await
}

/// Start a host using explicit TLS and transport configuration.
pub async fn host_with_config(
    ip: IpAddr,
    port: u16,
    config: HostConfig,
) -> Result<Host, CommunicationError> {
    mtp_crypto::ensure_crypto_provider();

    let (cert_pem, key_pem) = match config.credentials {
        HostCredentials::Pem { cert_pem, key_pem } => (cert_pem, key_pem),
        HostCredentials::SelfSigned => generate_self_signed_cert()?,
    };

    if config.allowed_transports.is_empty() {
        return Err(CommunicationError::Other(
            "host has no allowed MTP transports".into(),
        ));
    }
    let tls = configure_tls(&cert_pem, &key_pem)?;
    let mut local_addr = SocketAddr::new(ip, port);
    let mut endpoint = None;
    let mut tcp = None;
    if config
        .allowed_transports
        .contains(TransportProtocol::WebTransport)
    {
        let quic = Endpoint::server(configure_webtransport(
            local_addr,
            tls.clone(),
            &config.policy,
        )?)
        .map_err(|error| CommunicationError::Other(format!("WebTransport bind failed: {error}")))?;
        local_addr = quic
            .local_addr()
            .map_err(|error| CommunicationError::Other(error.to_string()))?;
        endpoint = Some(quic);
    }
    let allow_websocket = config
        .allowed_transports
        .contains(TransportProtocol::WebSocket);
    let allow_tls_tcp = config
        .allowed_transports
        .contains(TransportProtocol::TlsTcp);
    if allow_websocket || allow_tls_tcp {
        let listener = TcpListener::bind(local_addr)
            .await
            .map_err(|error| CommunicationError::Other(format!("MTP TCP bind failed: {error}")))?;
        local_addr = listener
            .local_addr()
            .map_err(|error| CommunicationError::Other(error.to_string()))?;
        let mut tls = tls;
        if allow_websocket {
            tls.alpn_protocols.push(crate::tcp::HTTP_ALPN.to_vec());
        }
        if allow_tls_tcp {
            tls.alpn_protocols.push(crate::tcp::TLS_TCP_ALPN.to_vec());
        }
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        tcp = Some((listener, acceptor));
    }

    let (incoming_tx, incoming_rx) = mpsc::channel(config.incoming_queue_capacity.max(1));

    let policy = Arc::new(config.policy);
    let handshake_limit = Arc::new(Semaphore::new(config.max_transport_handshakes));
    let pending_connection_limit = Arc::new(Semaphore::new(config.max_pending_connections));
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        let mut handshakes = JoinSet::new();
        loop {
            while handshakes.try_join_next().is_some() {}
            if *stop_rx.borrow() {
                break;
            }
            let incoming = tokio::select! {
                _ = stop_rx.changed() => break,
                incoming = async {
                    match &endpoint {
                        Some(endpoint) => endpoint.accept().await,
                        None => std::future::pending().await,
                    }
                } => Incoming::WebTransport(Box::new(incoming)),
                accepted = async {
                    match &tcp {
                        Some((listener, acceptor)) => listener.accept().await.map(|(stream, addr)| {
                            Incoming::Tcp(stream, addr, acceptor.clone())
                        }),
                        None => std::future::pending().await,
                    }
                } => match accepted {
                    Ok(incoming) => incoming,
                    Err(error) => {
                        debug!(%error, "MTP TCP accept failed");
                        tcp = None;
                        if endpoint.is_none() {
                            break;
                        }
                        continue;
                    }
                },
            };

            let Ok(handshake_permit) = handshake_limit.clone().try_acquire_owned() else {
                debug!("dropping incoming session: transport handshake budget exhausted");
                continue;
            };
            let incoming_tx = incoming_tx.clone();
            let policy = Arc::clone(&policy);
            let pending_connection_limit = Arc::clone(&pending_connection_limit);
            let mut task_stop_rx = stop_rx.clone();
            handshakes.spawn(async move {
                tokio::select! {
                    _ = task_stop_rx.changed() => {}
                    _ = async {
                        let (connection, remote_addr) = match incoming.accept(&policy, allow_websocket).await {
                            Ok(pair) => pair,
                            Err(error) => {
                                debug!(%error, "MTP transport handshake failed");
                                return;
                            }
                        };
                        drop(handshake_permit);
                        handle_connection(
                            connection, remote_addr, incoming_tx, policy, pending_connection_limit,
                        );
                    } => {}
                }
            });
        }
        while handshakes.join_next().await.is_some() {}
    });

    Ok(Host {
        incoming: incoming_rx,
        local_addr,
        stop_tx,
        task: Some(task),
    })
}

enum Incoming {
    WebTransport(Box<IncomingSession>),
    Tcp(TcpStream, SocketAddr, tokio_rustls::TlsAcceptor),
}

impl Incoming {
    async fn accept(
        self,
        policy: &Policy,
        allow_websocket: bool,
    ) -> Result<(NativeConnection, SocketAddr), CommunicationError> {
        match self {
            Self::WebTransport(incoming) => {
                let request = (*incoming)
                    .await
                    .map_err(|error| CommunicationError::Other(error.to_string()))?;
                let connection = request
                    .accept_with_headers([("sec-webtransport-http3-draft02", "1")])
                    .await
                    .map_err(|error| CommunicationError::Other(error.to_string()))?;
                let remote_addr = connection.remote_address();
                Ok((NativeConnection::new(connection), remote_addr))
            }
            Self::Tcp(stream, remote_addr, tls) => {
                let connection = tokio::time::timeout(Duration::from_secs(10), async {
                    use crate::tcp::{HTTP_ALPN, TLS_TCP_ALPN, connect_error};

                    stream
                        .set_nodelay(true)
                        .map_err(|error| connect_error(error.to_string()))?;
                    let stream = tls
                        .accept(stream)
                        .await
                        .map_err(|error| connect_error(error.to_string()))?;
                    match stream.get_ref().1.alpn_protocol() {
                        Some(TLS_TCP_ALPN) => Ok(crate::tcp::into_transport(
                            stream,
                            mtp_core::MultiplexedRole::Server,
                            policy,
                        )),
                        Some(HTTP_ALPN) | None if allow_websocket => {
                            crate::websocket::accept(stream, policy).await
                        }
                        _ => Err(connect_error("no allowed MTP TCP protocol negotiated")),
                    }
                })
                .await
                .map_err(|_| CommunicationError::timeout(mtp_common::TransportPhase::Connect))??;
                Ok((connection, remote_addr))
            }
        }
    }
}

fn handle_connection(
    connection: NativeConnection,
    remote_addr: SocketAddr,
    tx: tokio::sync::mpsc::Sender<PendingConnection>,
    policy: Arc<Policy>,
    pending_connection_limit: Arc<Semaphore>,
) {
    let Ok(permit) = pending_connection_limit.try_acquire_owned() else {
        debug!("dropping accepted connection: pending connection budget exhausted");
        return;
    };
    let setup_started = Instant::now();
    let handle = Arc::new(ConnectionHandle::with_remote_addr(remote_addr));

    let sender = Sender::from_transport(connection.clone(), handle.clone(), policy.clone());
    let receiver = Receiver::from_transport(connection, handle, policy);
    let Ok(reservation) = tx.try_reserve_owned() else {
        debug!("dropping accepted connection: application handoff queue is full");
        return;
    };
    reservation.send(PendingConnection {
        sender,
        receiver,
        _permit: permit,
    });
    {
        tracing::debug!(elapsed = ?setup_started.elapsed(), "host accept loop: hand connection to authentication");
    }
}

fn configure_tls(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<rustls::ServerConfig, CommunicationError> {
    let cert_chain = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CommunicationError::CertificateLoadFailed)?;

    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| CommunicationError::CertificateParseFailed)?;

    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|_| CommunicationError::CertificateLoadFailed)
}

fn configure_webtransport(
    bind_addr: SocketAddr,
    mut tls_config: rustls::ServerConfig,
    policy: &Policy,
) -> Result<ServerConfig, CommunicationError> {
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let server_config = ServerConfig::builder()
        .with_bind_address(bind_addr)
        .with_custom_tls(tls_config)
        .keep_alive_interval(policy.keep_alive_interval)
        .max_idle_timeout(policy.max_idle_timeout)
        .map_err(|e| CommunicationError::Other(e.to_string()))?
        .build();

    Ok(server_config)
}
