use bytes::Bytes;
use h3::quic::{Connection, RecvStream};
use h3_datagram::quic_traits::DatagramConnectionExt;
use mtp_common::{CommunicationError, TransportPhase};
use mtp_core::{TransportConnection, TransportRecvStream, TransportSendStream};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::error;

mod quic_adapter;
pub use quic_adapter::{QuinnConnection, QuinnRecvStream};

pub type Session<C = h3_quinn::Connection> = h3_webtransport::server::WebTransportSession<C, Bytes>;
type H3SendStream = h3_webtransport::stream::SendStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// h3-webtransport implementation of MTP's transport connection boundary.
pub struct H3TransportConnection<C = h3_quinn::Connection>
where
    C: Connection<Bytes> + DatagramConnectionExt<Bytes>,
{
    session: Arc<Session<C>>,
    quinn: quinn::Connection,
}

pub struct H3TransportSender {
    stream: H3SendStream,
}

pub struct H3TransportReceiver<R: RecvStream = h3_quinn::RecvStream> {
    stream: h3_webtransport::stream::RecvStream<R, Bytes>,
    quinn: quinn::Connection,
    read_exact_calls: u64,
}

fn connection_error(error: quinn::ConnectionError) -> CommunicationError {
    use quinn::ConnectionError;
    match error {
        ConnectionError::ConnectionClosed(_) | ConnectionError::ApplicationClosed(_) => {
            CommunicationError::ClosedByPeer
        }
        ConnectionError::LocallyClosed => CommunicationError::ClosedLocally,
        ConnectionError::VersionMismatch
        | ConnectionError::TransportError(_)
        | ConnectionError::Reset
        | ConnectionError::TimedOut
        | ConnectionError::CidsExhausted => CommunicationError::ConnectionLost,
    }
}

impl<C: Connection<Bytes> + DatagramConnectionExt<Bytes>> Clone for H3TransportConnection<C> {
    fn clone(&self) -> Self {
        Self {
            session: self.session.clone(),
            quinn: self.quinn.clone(),
        }
    }
}

impl<C: Connection<Bytes> + DatagramConnectionExt<Bytes>> H3TransportConnection<C> {
    pub fn new(session: Arc<Session<C>>, quinn: quinn::Connection) -> Self {
        Self { session, quinn }
    }

    pub fn remote_addr(&self) -> std::net::SocketAddr {
        self.quinn.remote_address()
    }

    #[cfg(feature = "crypto")]
    pub fn connection_id(&self) -> u64 {
        self.quinn.stable_id() as u64
    }
}

#[async_trait::async_trait]
impl TransportSendStream for H3TransportSender {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), CommunicationError> {
        self.stream
            .write_all(buf)
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::WriteFrame,
            })?;
        // Control/authentication frames use a persistent stream. h3 keeps
        // those writes buffered until flushed; without this the peer can wait
        // for the challenge while the server waits for its proof.
        self.stream
            .flush()
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::WriteFrame,
            })
    }

    async fn finish(&mut self) -> Result<(), CommunicationError> {
        self.stream
            .shutdown()
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::FinishStream,
            })
    }

    fn reset(&mut self, code: u32) -> Result<(), CommunicationError> {
        h3::quic::SendStream::reset(&mut self.stream, code as u64);
        Ok(())
    }
}

#[async_trait::async_trait]
impl<R: RecvStream<Buf = Bytes> + Send + Sync + Unpin> TransportRecvStream
    for H3TransportReceiver<R>
{
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CommunicationError> {
        let first_read = self.read_exact_calls == 0;
        self.read_exact_calls += 1;
        self.stream
            .read_exact(buf)
            .await
            .map(|_| {
                if first_read {
                    tracing::debug!(
                        remote = %self.quinn.remote_address(),
                        bytes = buf.len(),
                        header = ?buf,
                        "received first bytes from WebTransport MTP stream"
                    );
                }
            })
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof
                    || self.quinn.close_reason().is_some()
                {
                    /*
                     * Reaching FIN, or losing the enclosing QUIC connection,
                     * is a normal stream-closure path. Do not turn it into a
                     * frame-header failure and close the connection again.
                     */
                    return if let Some(error) = self.quinn.close_reason() {
                        connection_error(error)
                    } else {
                        CommunicationError::ClosedByPeer
                    };
                }
                error!(
                    "[mtp-webserver] receive stream read_exact failed ({} bytes): {error}",
                    buf.len()
                );
                tracing::warn!(
                    remote = %self.quinn.remote_address(),
                    first_read,
                    len = buf.len(),
                    %error,
                    "WebTransport receive stream read_exact failed"
                );
                CommunicationError::transport(TransportPhase::ReadFrame, error.to_string())
            })
    }

    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        let mut buf = vec![0; max];
        match self.stream.read(&mut buf).await {
            Ok(0) => Ok(None),
            Ok(size) => {
                buf.truncate(size);
                Ok(Some(buf))
            }
            Err(error) => {
                if self.quinn.close_reason().is_some() {
                    return Err(connection_error(
                        self.quinn.close_reason().expect("checked above"),
                    ));
                }
                error!(
                    "[mtp-webserver] receive stream read failed (max {} bytes): {error}",
                    max
                );
                tracing::warn!(max, %error, "WebTransport receive stream read failed");
                Err(CommunicationError::transport(
                    TransportPhase::ReadFrame,
                    error.to_string(),
                ))
            }
        }
    }

    fn stop(mut self, code: u32) -> Result<(), CommunicationError> {
        h3::quic::RecvStream::stop_sending(
            &mut self.stream,
            mtp_common::webtransport_http_code(code),
        );
        Ok(())
    }
}

fn write_error(error: std::io::Error) -> std::io::Error {
    let stopped = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<h3::quic::StreamErrorIncoming>())
        .and_then(|inner| match inner {
            h3::quic::StreamErrorIncoming::StreamTerminated { error_code } => {
                mtp_common::webtransport_stop_code(*error_code)
            }
            _ => None,
        });
    stopped.map_or(error, |code| mtp_common::StreamStopped(code).into())
}

impl tokio::io::AsyncWrite for H3TransportSender {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream)
            .poll_write(cx, buf)
            .map_err(write_error)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream)
            .poll_flush(cx)
            .map_err(write_error)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream)
            .poll_shutdown(cx)
            .map_err(write_error)
    }
}

impl<R: RecvStream<Buf = Bytes> + Unpin> tokio::io::AsyncRead for H3TransportReceiver<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

#[async_trait::async_trait]
impl<C> TransportConnection for H3TransportConnection<C>
where
    C: Connection<
            Bytes,
            SendStream = h3_quinn::SendStream<Bytes>,
            BidiStream = h3_quinn::BidiStream<Bytes>,
        > + DatagramConnectionExt<Bytes>
        + Send
        + 'static,
    C::OpenStreams: Send,
    C::RecvStream: RecvStream<Buf = Bytes> + Send + Sync + Unpin + 'static,
{
    type SendStream = H3TransportSender;
    type RecvStream = H3TransportReceiver<C::RecvStream>;

    async fn open_uni(&self) -> Result<Self::SendStream, CommunicationError> {
        self.session
            .open_uni(self.session.session_id())
            .await
            .map(|stream| H3TransportSender { stream })
            .map_err(|error| {
                CommunicationError::transport(TransportPhase::OpenStream, error.to_string())
            })
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, CommunicationError> {
        const MAX_CONSECUTIVE_ERRORS: u32 = 10;
        const INITIAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(20);

        let mut consecutive_errors = 0_u32;
        loop {
            match self.session.accept_uni().await {
                Ok(Some((id, stream))) if id == self.session.session_id() => {
                    let stream_id = h3::quic::RecvStream::recv_id(&stream);
                    tracing::debug!(
                        remote = %self.quinn.remote_address(),
                        session_id = ?self.session.session_id(),
                        stream_id = ?stream_id,
                        "accepted WebTransport MTP receive stream"
                    );
                    return Ok(H3TransportReceiver {
                        stream,
                        quinn: self.quinn.clone(),
                        read_exact_calls: 0,
                    });
                }
                Ok(Some((stream_session_id, _stream))) => {
                    consecutive_errors = 0;
                    tracing::debug!(
                        remote = %self.quinn.remote_address(),
                        session_id = ?self.session.session_id(),
                        stream_session_id = ?stream_session_id,
                        "ignored WebTransport receive stream belonging to another session"
                    );
                    continue;
                }
                Ok(None) => return Err(CommunicationError::ClosedByPeer),
                Err(error) => {
                    // A browser can reset an individual pipe stream while it
                    // is stopping MediaRecorder. h3-webtransport reports that
                    // through accept_uni even though the QUIC connection is
                    // still healthy. Do not turn that stream-local failure
                    // into a connection-wide MTP failure.
                    if self.quinn.close_reason().is_some() {
                        return Err(connection_error(
                            self.quinn.close_reason().expect("checked above"),
                        ));
                    }

                    consecutive_errors += 1;
                    if consecutive_errors > MAX_CONSECUTIVE_ERRORS {
                        tracing::warn!(
                            %error,
                            consecutive_errors,
                            "WebTransport receive-stream accept repeatedly failed"
                        );
                        return Err(CommunicationError::transport(
                            TransportPhase::ReadFrame,
                            error.to_string(),
                        ));
                    }

                    let multiplier = 1_u32 << consecutive_errors.saturating_sub(1).min(5);
                    let retry_delay = INITIAL_RETRY_DELAY * multiplier;
                    tracing::debug!(
                        %error,
                        consecutive_errors,
                        ?retry_delay,
                        "retrying transient WebTransport receive-stream error"
                    );
                    tokio::time::sleep(retry_delay).await;
                }
            }
        }
    }

    fn close_reason(&self) -> Option<CommunicationError> {
        self.quinn.close_reason().map(connection_error)
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.quinn.close(quinn::VarInt::from_u32(code), reason);
    }
}
