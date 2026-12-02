use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{
    self, ConnectionErrorIncoming, OpenStreams, RecvStream, StreamErrorIncoming, StreamId,
};
use h3_datagram::quic_traits::DatagramConnectionExt;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

const WEBTRANSPORT_UNI: u64 = 0x54;

/// Quinn adapter for the HTTP/3 WebTransport server.
pub struct QuinnConnection {
    h3: h3_quinn::Connection,
    quinn: quinn::Connection,
    accepting_uni: Option<AcceptUni>,
}

type AcceptUni =
    Pin<Box<dyn Future<Output = Result<quinn::RecvStream, quinn::ConnectionError>> + Send + Sync>>;

impl QuinnConnection {
    pub fn new(connection: quinn::Connection) -> Self {
        Self {
            h3: h3_quinn::Connection::new(connection.clone()),
            quinn: connection,
            accepting_uni: None,
        }
    }
}

impl OpenStreams<Bytes> for QuinnConnection {
    type BidiStream = h3_quinn::BidiStream<Bytes>;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.h3.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.h3.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        <h3_quinn::Connection as OpenStreams<Bytes>>::close(&mut self.h3, code, reason);
    }
}

impl quic::Connection<Bytes> for QuinnConnection {
    type RecvStream = QuinnRecvStream;
    type OpenStreams = h3_quinn::OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let accepting = self.accepting_uni.get_or_insert_with(|| {
            let connection = self.quinn.clone();
            Box::pin(async move { connection.accept_uni().await })
        });
        let stream = ready!(accepting.as_mut().poll(cx));
        self.accepting_uni = None;
        Poll::Ready(stream.map(QuinnRecvStream::new).map_err(connection_error))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        self.h3.poll_accept_bidi(cx)
    }

    fn opener(&self) -> Self::OpenStreams {
        <h3_quinn::Connection as quic::Connection<Bytes>>::opener(&self.h3)
    }
}

impl DatagramConnectionExt<Bytes> for QuinnConnection {
    type SendDatagramHandler =
        <h3_quinn::Connection as DatagramConnectionExt<Bytes>>::SendDatagramHandler;
    type RecvDatagramHandler =
        <h3_quinn::Connection as DatagramConnectionExt<Bytes>>::RecvDatagramHandler;

    fn send_datagram_handler(&self) -> Self::SendDatagramHandler {
        DatagramConnectionExt::<Bytes>::send_datagram_handler(&self.h3)
    }

    fn recv_datagram_handler(&self) -> Self::RecvDatagramHandler {
        DatagramConnectionExt::<Bytes>::recv_datagram_handler(&self.h3)
    }
}

fn connection_error(error: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

enum HeaderField {
    StreamType,
    SessionId,
    Payload,
}

pub struct QuinnRecvStream {
    stream: quinn::RecvStream,
    pending: Bytes,
    field: HeaderField,
    header: [u8; 8],
    header_len: usize,
}

impl QuinnRecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            pending: Bytes::new(),
            field: HeaderField::StreamType,
            header: [0; 8],
            header_len: 0,
        }
    }

    fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // Quinn's cancel-safe read only borrows the stream, so STOP_SENDING stays available.
        pin!(self.stream.read_chunk(usize::MAX, true))
            .poll(cx)
            .map(|result| {
                result
                    .map(|chunk| chunk.map(|chunk| chunk.bytes))
                    .map_err(|error| match error {
                        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
                            error_code: code.into(),
                        },
                        quinn::ReadError::ConnectionLost(error) => {
                            StreamErrorIncoming::ConnectionErrorIncoming {
                                connection_error: connection_error(error),
                            }
                        }
                        other => StreamErrorIncoming::Unknown(Box::new(other)),
                    })
            })
    }
}

impl RecvStream for QuinnRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if matches!(self.field, HeaderField::Payload) {
            return if self.pending.is_empty() {
                self.poll_chunk(cx)
            } else {
                Poll::Ready(Ok(Some(std::mem::take(&mut self.pending))))
            };
        }

        // h3 0.0.8 polls for another chunk before parsing each header varint.
        loop {
            if self.pending.is_empty() {
                let Some(data) = ready!(self.poll_chunk(cx))? else {
                    return Poll::Ready(Ok(None));
                };
                self.pending = data;
            }
            let first = if self.header_len == 0 {
                let Some(&first) = self.pending.first() else {
                    continue;
                };
                first
            } else {
                self.header[0]
            };
            let width = 1 << (first >> 6);
            let count = (width - self.header_len).min(self.pending.len());
            let end = self.header_len + count;
            self.header[self.header_len..end].copy_from_slice(&self.pending[..count]);
            self.pending.advance(count);
            self.header_len = end;
            if end < width {
                continue;
            }
            self.header_len = 0;

            if matches!(self.field, HeaderField::StreamType) {
                let mut value = u64::from(self.header[0] & 0x3f);
                for &byte in &self.header[1..width] {
                    value = (value << 8) | u64::from(byte);
                }
                if value == WEBTRANSPORT_UNI {
                    self.field = HeaderField::SessionId;
                    return Poll::Ready(Ok(Some(Bytes::from_static(&[0x40, 0x54]))));
                }
            }
            let is_session = matches!(self.field, HeaderField::SessionId);
            self.field = HeaderField::Payload;
            // The parser also reuses the stream-type width for the session ID.
            let header = if is_session && width == 1 {
                Bytes::copy_from_slice(&[0x40, self.header[0]])
            } else {
                Bytes::copy_from_slice(&self.header[..width])
            };
            return Poll::Ready(Ok(Some(header)));
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        if let Ok(code) = quinn::VarInt::from_u64(error_code) {
            let _ = self.stream.stop(code);
        }
    }

    fn recv_id(&self) -> StreamId {
        u64::from(self.stream.id())
            .try_into()
            .expect("Quinn and h3 use QUIC stream IDs")
    }
}
