use mtp_codec::registry::Registry;
use mtp_common::CommunicationError;
use mtp_core::{
    GenericReceiver, GenericSender, MultiplexedConnection, MultiplexedRecvStream,
    MultiplexedSendStream, TransportConnection, TransportRecvStream, TransportSendStream,
};
use mtp_h3::{
    H3TransportConnection, H3TransportReceiver, H3TransportSender, QuinnConnection,
    QuinnRecvStream, Session,
};
use mtp_host::{AcceptError, HostConfig};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;

pub type WebMtpSender = GenericSender<WebMtpTransport>;
pub type WebMtpReceiver = GenericReceiver<WebMtpTransport>;
pub type WebMTPConnection = mtp_host::MTPConnection<WebMtpSender, WebMtpReceiver, WebMtpRecvStream>;

/// Transport accepted at the combined server's MTP path.
#[derive(Clone)]
pub enum WebMtpTransport {
    WebTransport(H3TransportConnection<QuinnConnection>),
    WebSocket(MultiplexedConnection),
}

#[allow(
    clippy::large_enum_variant,
    reason = "avoid a heap allocation per WebTransport stream"
)]
pub enum WebMtpSendStream {
    WebTransport(H3TransportSender),
    WebSocket(MultiplexedSendStream),
}

pub enum WebMtpRecvStream {
    WebTransport(H3TransportReceiver<QuinnRecvStream>),
    WebSocket(MultiplexedRecvStream),
}

macro_rules! dispatch {
    ($value:expr, $transport:ident => $call:expr) => {
        match $value {
            Self::WebTransport($transport) => $call,
            Self::WebSocket($transport) => $call,
        }
    };
}

#[async_trait::async_trait]
impl TransportConnection for WebMtpTransport {
    type SendStream = WebMtpSendStream;
    type RecvStream = WebMtpRecvStream;

    async fn open_uni(&self) -> Result<Self::SendStream, CommunicationError> {
        match self {
            Self::WebTransport(connection) => connection
                .open_uni()
                .await
                .map(WebMtpSendStream::WebTransport),
            Self::WebSocket(connection) => {
                connection.open_uni().await.map(WebMtpSendStream::WebSocket)
            }
        }
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, CommunicationError> {
        match self {
            Self::WebTransport(connection) => connection
                .accept_uni()
                .await
                .map(WebMtpRecvStream::WebTransport),
            Self::WebSocket(connection) => connection
                .accept_uni()
                .await
                .map(WebMtpRecvStream::WebSocket),
        }
    }

    fn close_reason(&self) -> Option<CommunicationError> {
        dispatch!(self, connection => connection.close_reason())
    }

    fn close(&self, code: u32, reason: &[u8]) {
        dispatch!(self, connection => connection.close(code, reason))
    }
}

#[async_trait::async_trait]
impl TransportSendStream for WebMtpSendStream {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), CommunicationError> {
        dispatch!(self, stream => stream.write_all(buf).await)
    }

    async fn finish(&mut self) -> Result<(), CommunicationError> {
        dispatch!(self, stream => stream.finish().await)
    }

    fn reset(&mut self, code: u32) -> Result<(), CommunicationError> {
        dispatch!(self, stream => stream.reset(code))
    }
}

impl AsyncWrite for WebMtpSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        dispatch!(self.get_mut(), stream => Pin::new(stream).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        dispatch!(self.get_mut(), stream => Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        dispatch!(self.get_mut(), stream => Pin::new(stream).poll_shutdown(cx))
    }
}

#[async_trait::async_trait]
impl TransportRecvStream for WebMtpRecvStream {
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CommunicationError> {
        dispatch!(self, stream => stream.read_exact(buf).await)
    }

    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        dispatch!(self, stream => stream.read_chunk(max).await)
    }

    fn stop(self, code: u32) -> Result<(), CommunicationError> {
        dispatch!(self, stream => stream.stop(code))
    }
}

impl AsyncRead for WebMtpRecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        dispatch!(self.get_mut(), stream => Pin::new(stream).poll_read(cx, buf))
    }
}

struct SessionTask(Option<tokio::task::JoinHandle<()>>);

impl Drop for SessionTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

pub(crate) async fn accept_web_connection(
    session: Arc<Session<QuinnConnection>>,
    path: String,
    quinn: quinn::Connection,
    host_config: Arc<HostConfig>,
    auth_semaphore: &Arc<Semaphore>,
    connection_guard: tokio::sync::OwnedSemaphorePermit,
    session_task: tokio::task::JoinHandle<()>,
) -> Result<WebMTPConnection, AcceptError> {
    let mut session_task = SessionTask(Some(session_task));
    let transport = H3TransportConnection::new(session, quinn);
    let remote_addr = transport.remote_addr();
    #[cfg(feature = "crypto")]
    let connection_id = transport.connection_id();
    let mut connection = accept_transport(
        WebMtpTransport::WebTransport(transport),
        path,
        remote_addr,
        #[cfg(feature = "crypto")]
        connection_id,
        host_config,
        auth_semaphore,
    )
    .await?;
    connection.set_connection_guard(connection_guard);
    if let Some(task) = session_task.0.take() {
        connection.set_session_task(task);
    }
    Ok(connection)
}

pub(crate) async fn accept_transport(
    transport: WebMtpTransport,
    path: String,
    remote_addr: SocketAddr,
    #[cfg(feature = "crypto")] connection_id: u64,
    host_config: Arc<HostConfig>,
    #[allow(unused_variables)] auth_semaphore: &Arc<Semaphore>,
) -> Result<WebMTPConnection, AcceptError> {
    let policy = Arc::new(host_config.policy);
    let send_pongs = host_config.send_pongs;
    #[cfg(feature = "crypto")]
    let deadline = tokio::time::Instant::now() + host_config.auth_timeout;
    let engine = mtp_host::HandshakeEngine::new(Registry::builtin(), host_config.clone());
    let sender = WebMtpSender::new(transport.clone(), policy.clone());
    let receiver = WebMtpReceiver::new(transport, policy.clone());

    #[cfg(feature = "crypto")]
    let result = {
        let _permit = tokio::time::timeout_at(deadline, auth_semaphore.clone().acquire_owned())
            .await
            .map_err(|_| AcceptError::AuthenticationTimedOut)?
            .map_err(|_| {
                AcceptError::AuthenticationFailed("authentication service stopped".into())
            })?;
        let result = engine
            .accept_until_with_context(
                &sender,
                &receiver,
                deadline,
                mtp_host::AuthenticationContext {
                    peer_network_identity: Some(remote_addr.ip()),
                    connection_id,
                },
            )
            .await;
        if let Err(error) = &result {
            tracing::warn!(remote = %remote_addr, connection_id, %error, "MTP handshake failed");
        }
        result?
    };

    #[cfg(not(feature = "crypto"))]
    let result = tokio::time::timeout(policy.read_timeout, engine.accept(&sender, &receiver))
        .await
        .map_err(|_| AcceptError::AuthenticationTimedOut)??;

    let version = result.negotiated_version;
    let codec = result.codec;
    let description = result.description;
    #[cfg(feature = "pipes")]
    let connection = WebMTPConnection::from_transport_parts_with_policy(
        version,
        codec,
        sender,
        receiver,
        path,
        description,
        Some(remote_addr),
        policy.clone(),
    );
    #[cfg(not(feature = "pipes"))]
    let connection = WebMTPConnection::from_transport_parts_with_remote_addr(
        version,
        codec,
        sender,
        receiver,
        path,
        description,
        Some(remote_addr),
    );

    #[cfg(any(feature = "crypto", feature = "sync"))]
    let mut connection = connection;
    #[cfg(feature = "crypto")]
    {
        connection.auth_state = result.auth_state;
        connection.client_id = result.client_id;
        connection.client_public_key = result.client_public_key;
        connection.set_guest_id_lease(result.guest_id_lease);
    }
    if send_pongs {
        connection
            .receiver
            .respond_to_pings(connection.sender.clone())
            .await;
    }
    connection
        .receiver
        .set_max_message_size(policy.max_message_size);
    #[cfg(feature = "sync")]
    connection.start_sync(&host_config);
    Ok(connection)
}
