use crate::TransportProtocol;
use mtp_common::{CommunicationError, TransportPhase};
use mtp_core::{
    MultiplexedConnection, MultiplexedRecvStream, MultiplexedSendStream, TransportConnection,
    TransportRecvStream, TransportSendStream,
};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub struct NativeConnection {
    transport: NativeTransport,
}

#[derive(Clone)]
enum NativeTransport {
    WebTransport(wtransport::Connection, QuicDiagnostics),
    Multiplexed(MultiplexedConnection, TransportProtocol),
}

type QuicDiagnostics = std::sync::Arc<
    std::sync::Mutex<(
        Option<std::time::Instant>,
        wtransport::quinn::ConnectionStats,
    )>,
>;

pub struct NativeSendStream {
    stream: SendStream,
}

pub struct NativeRecvStream {
    stream: RecvStream,
}

enum SendStream {
    WebTransport(wtransport::SendStream),
    Multiplexed(MultiplexedSendStream),
}

enum RecvStream {
    WebTransport(wtransport::RecvStream),
    Multiplexed(MultiplexedRecvStream),
}

impl NativeConnection {
    pub fn new(connection: wtransport::Connection) -> Self {
        Self {
            transport: NativeTransport::WebTransport(connection, Default::default()),
        }
    }

    pub(crate) fn multiplexed(
        connection: MultiplexedConnection,
        protocol: TransportProtocol,
    ) -> Self {
        Self {
            transport: NativeTransport::Multiplexed(connection, protocol),
        }
    }

    pub fn transport_protocol(&self) -> TransportProtocol {
        match self.transport {
            NativeTransport::WebTransport(..) => TransportProtocol::WebTransport,
            NativeTransport::Multiplexed(_, protocol) => protocol,
        }
    }

    fn sample_usage(&self, force: bool) {
        let NativeTransport::WebTransport(connection, diagnostics) = &self.transport else {
            return;
        };
        let Ok(mut previous) = diagnostics.lock() else {
            return;
        };
        if !force
            && previous
                .0
                .is_some_and(|last| last.elapsed() < std::time::Duration::from_secs(60))
        {
            return;
        }
        let current = connection.quic_connection().stats();
        let old = &previous.1;
        for (name, value) in [
            (
                "transport.rx_bytes",
                current.udp_rx.bytes.saturating_sub(old.udp_rx.bytes),
            ),
            (
                "transport.tx_bytes",
                current.udp_tx.bytes.saturating_sub(old.udp_tx.bytes),
            ),
            (
                "transport.rx_datagrams",
                current
                    .udp_rx
                    .datagrams
                    .saturating_sub(old.udp_rx.datagrams),
            ),
            (
                "transport.tx_datagrams",
                current
                    .udp_tx
                    .datagrams
                    .saturating_sub(old.udp_tx.datagrams),
            ),
            (
                "transport.lost_packets",
                current
                    .path
                    .lost_packets
                    .saturating_sub(old.path.lost_packets),
            ),
            (
                "transport.lost_bytes",
                current.path.lost_bytes.saturating_sub(old.path.lost_bytes),
            ),
            (
                "transport.congestion_events",
                current
                    .path
                    .congestion_events
                    .saturating_sub(old.path.congestion_events),
            ),
        ] {
            mtp_common::diagnostics::record(name, value);
        }
        mtp_common::diagnostics::record("transport.rtt_us", current.path.rtt.as_micros() as u64);
        *previous = (Some(std::time::Instant::now()), current);
    }

    pub fn inner(&self) -> Option<&wtransport::Connection> {
        self.as_webtransport()
    }

    /// Borrow the QUIC connection when WebTransport was selected.
    pub fn as_webtransport(&self) -> Option<&wtransport::Connection> {
        match &self.transport {
            NativeTransport::WebTransport(connection, _) => Some(connection),
            NativeTransport::Multiplexed(..) => None,
        }
    }
}

impl NativeSendStream {
    pub fn into_inner(self) -> Option<wtransport::SendStream> {
        self.try_into_webtransport().ok()
    }

    /// Extract the QUIC stream or return the original transport stream.
    pub fn try_into_webtransport(self) -> Result<wtransport::SendStream, Self> {
        match self.stream {
            SendStream::WebTransport(stream) => Ok(stream),
            SendStream::Multiplexed(_) => Err(self),
        }
    }
}

impl NativeRecvStream {
    pub fn into_inner(self) -> Option<wtransport::RecvStream> {
        self.try_into_webtransport().ok()
    }

    /// Extract the QUIC stream or return the original transport stream.
    pub fn try_into_webtransport(self) -> Result<wtransport::RecvStream, Self> {
        match self.stream {
            RecvStream::WebTransport(stream) => Ok(stream),
            RecvStream::Multiplexed(_) => Err(self),
        }
    }
}

fn connection_error(error: wtransport::error::ConnectionError) -> CommunicationError {
    match error {
        wtransport::error::ConnectionError::ConnectionClosed(_)
        | wtransport::error::ConnectionError::ApplicationClosed(_) => {
            CommunicationError::ClosedByPeer
        }
        wtransport::error::ConnectionError::LocallyClosed
        | wtransport::error::ConnectionError::LocalH3Error(_) => CommunicationError::ClosedLocally,
        wtransport::error::ConnectionError::TimedOut
        | wtransport::error::ConnectionError::QuicProto(_)
        | wtransport::error::ConnectionError::CidsExhausted => CommunicationError::ConnectionLost,
    }
}

fn read_error(error: wtransport::error::StreamReadError) -> CommunicationError {
    match error {
        wtransport::error::StreamReadError::Reset(_) => CommunicationError::ClosedByPeer,
        wtransport::error::StreamReadError::NotConnected
        | wtransport::error::StreamReadError::QuicProto => CommunicationError::ConnectionLost,
    }
}

fn write_error(error: std::io::Error) -> std::io::Error {
    let stopped = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<wtransport::quinn::WriteError>())
        .and_then(|inner| match inner {
            wtransport::quinn::WriteError::Stopped(code) => {
                mtp_common::webtransport_stop_code(code.into_inner())
            }
            _ => None,
        });
    stopped.map_or(error, |code| mtp_common::StreamStopped(code).into())
}

impl AsyncWrite for NativeSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => {
                Pin::new(stream).poll_write(cx, buf).map_err(write_error)
            }
            SendStream::Multiplexed(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => {
                Pin::new(stream).poll_flush(cx).map_err(write_error)
            }
            SendStream::Multiplexed(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => {
                Pin::new(stream).poll_shutdown(cx).map_err(write_error)
            }
            SendStream::Multiplexed(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for NativeRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.stream {
            RecvStream::WebTransport(stream) => Pin::new(stream).poll_read(cx, buf),
            RecvStream::Multiplexed(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

#[async_trait::async_trait]
impl TransportSendStream for NativeSendStream {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), CommunicationError> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => {
                stream
                    .write_all(buf)
                    .await
                    .map_err(|_| CommunicationError::DeliveryUnknownAt {
                        phase: TransportPhase::WriteFrame,
                    })
            }
            SendStream::Multiplexed(stream) => stream.write_all(buf).await,
        }
    }

    async fn finish(&mut self) -> Result<(), CommunicationError> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => {
                stream
                    .finish()
                    .await
                    .map_err(|_| CommunicationError::DeliveryUnknownAt {
                        phase: TransportPhase::FinishStream,
                    })
            }
            SendStream::Multiplexed(stream) => stream.finish().await,
        }
    }

    fn reset(&mut self, code: u32) -> Result<(), CommunicationError> {
        match &mut self.stream {
            SendStream::WebTransport(stream) => stream
                .reset(wtransport::VarInt::from_u32(code))
                .map_err(|_| CommunicationError::ClosedLocally),
            SendStream::Multiplexed(stream) => stream.reset(code),
        }
    }
}

#[async_trait::async_trait]
impl TransportRecvStream for NativeRecvStream {
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), CommunicationError> {
        match &mut self.stream {
            RecvStream::WebTransport(stream) => {
                stream.read_exact(buf).await.map_err(|error| match error {
                    wtransport::error::StreamReadExactError::FinishedEarly(_) => {
                        CommunicationError::ClosedByPeer
                    }
                    wtransport::error::StreamReadExactError::Read(error) => read_error(error),
                })
            }
            RecvStream::Multiplexed(stream) => stream.read_exact(buf).await,
        }
    }

    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        let stream = match &mut self.stream {
            RecvStream::WebTransport(stream) => stream,
            RecvStream::Multiplexed(stream) => return stream.read_chunk(max).await,
        };
        let mut bytes = vec![0; max];
        let Some(read) = stream.read(&mut bytes).await.map_err(read_error)? else {
            return Ok(None);
        };
        bytes.truncate(read);
        Ok(Some(bytes))
    }

    fn stop(self, code: u32) -> Result<(), CommunicationError> {
        match self.stream {
            RecvStream::WebTransport(stream) => stream.stop(
                wtransport::VarInt::try_from_u64(mtp_common::webtransport_http_code(code))
                    .expect("WebTransport codes fit in a QUIC varint"),
            ),
            RecvStream::Multiplexed(stream) => return stream.stop(code),
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl TransportConnection for NativeConnection {
    type SendStream = NativeSendStream;
    type RecvStream = NativeRecvStream;

    async fn open_uni(&self) -> Result<Self::SendStream, CommunicationError> {
        let stream = match &self.transport {
            NativeTransport::WebTransport(connection, _) => {
                let opening = connection.open_uni().await.map_err(|error| {
                    CommunicationError::transport(TransportPhase::OpenStream, error.to_string())
                })?;
                SendStream::WebTransport(opening.await.map_err(|error| {
                    CommunicationError::transport(TransportPhase::OpenStream, error.to_string())
                })?)
            }
            NativeTransport::Multiplexed(connection, _) => {
                SendStream::Multiplexed(connection.open_uni().await?)
            }
        };
        Ok(NativeSendStream { stream })
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, CommunicationError> {
        self.sample_usage(false);
        let stream = match &self.transport {
            NativeTransport::WebTransport(connection, _) => {
                RecvStream::WebTransport(connection.accept_uni().await.map_err(connection_error)?)
            }
            NativeTransport::Multiplexed(connection, _) => {
                RecvStream::Multiplexed(connection.accept_uni().await?)
            }
        };
        Ok(NativeRecvStream { stream })
    }

    fn close_reason(&self) -> Option<CommunicationError> {
        match &self.transport {
            NativeTransport::WebTransport(connection, _) => connection
                .quic_connection()
                .close_reason()
                .map(|error| connection_error(error.into())),
            NativeTransport::Multiplexed(connection, _) => connection.close_reason(),
        }
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.sample_usage(true);
        match &self.transport {
            NativeTransport::WebTransport(connection, _) => {
                connection.close(wtransport::VarInt::from_u32(code), reason)
            }
            NativeTransport::Multiplexed(connection, _) => connection.close(code, reason),
        }
    }
}
