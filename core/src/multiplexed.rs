#[cfg(target_arch = "wasm32")]
use crate::tokio;
use crate::{PlatformSend, Policy, TransportConnection, TransportRecvStream, TransportSendStream};
use futures_util::io::{
    AsyncRead as FuturesRead, AsyncWrite as FuturesWrite, AsyncWriteExt as FuturesWriteExt,
};
use mtp_common::{CommunicationError, StreamStopped, TransportPhase};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::time::timeout;

pub use yamux::Mode as MultiplexedRole;

pub const WEBSOCKET_SUBPROTOCOL: &str = "mtp-yamux-v1";
pub const MAX_WEBSOCKET_PAYLOAD: usize = 64 * 1024;
const MAX_STREAMS: usize = 128;
const STOP_CODE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct MultiplexedConnection {
    open: mpsc::Sender<OpenRequest>,
    incoming: Arc<Mutex<mpsc::Receiver<yamux::Stream>>>,
    close: watch::Sender<Option<CommunicationError>>,
}

/// Observe or request closure without retaining the stream channels.
pub struct MultiplexedCloseHandle(watch::Sender<Option<CommunicationError>>);

impl MultiplexedCloseHandle {
    pub async fn wait_closed(&self) {
        let mut closed = self.0.subscribe();
        let _ = closed.wait_for(Option::is_some).await;
    }

    pub fn close(&self) {
        record_close(&self.0, CommunicationError::ClosedLocally);
    }
}

type OpenRequest = oneshot::Sender<yamux::Stream>;

impl MultiplexedConnection {
    pub fn close_handle(&self) -> MultiplexedCloseHandle {
        MultiplexedCloseHandle(self.close.clone())
    }

    pub fn new<S>(io: S, role: MultiplexedRole, policy: &Policy) -> Self
    where
        S: FuturesRead + FuturesWrite + Unpin + PlatformSend + 'static,
    {
        let mut config = yamux::Config::default();
        config
            .set_max_num_streams(MAX_STREAMS)
            .set_max_connection_receive_window(Some(MAX_STREAMS * yamux::DEFAULT_CREDIT as usize));

        let (open, requests) = mpsc::channel(MAX_STREAMS);
        let (incoming_tx, incoming) = mpsc::channel(MAX_STREAMS);
        let (close, _) = watch::channel(None);
        tokio::spawn(run(
            yamux::Connection::new(io, config, role),
            requests,
            incoming_tx,
            close.clone(),
            policy.force_close_delay,
        ));

        Self {
            open,
            incoming: Arc::new(Mutex::new(incoming)),
            close,
        }
    }

    fn closed(&self) -> CommunicationError {
        self.close_reason()
            .unwrap_or(CommunicationError::ConnectionLost)
    }
}

async fn run<S: FuturesRead + FuturesWrite + Unpin>(
    mut connection: yamux::Connection<S>,
    mut requests: mpsc::Receiver<OpenRequest>,
    incoming: mpsc::Sender<yamux::Stream>,
    close: watch::Sender<Option<CommunicationError>>,
    close_timeout: Duration,
) {
    let mut close_rx = close.subscribe();
    let mut pending_open = None;
    let reason = if close_rx.borrow().is_some() {
        CommunicationError::ClosedLocally
    } else {
        tokio::select! {
            biased;
            _ = close_rx.changed() => CommunicationError::ClosedLocally,
            reason = poll_fn(|cx| {
                if pending_open.is_none() {
                    match requests.poll_recv(cx) {
                        Poll::Ready(Some(request)) => pending_open = Some(request),
                        Poll::Ready(None) => return Poll::Ready(CommunicationError::ClosedLocally),
                        Poll::Pending => {}
                    }
                }
                if let Some(request) = pending_open.as_mut() {
                    if request.poll_closed(cx).is_ready() {
                        pending_open = None;
                        cx.waker().wake_by_ref();
                    } else {
                        match connection.poll_new_outbound(cx) {
                            Poll::Ready(Ok(stream)) => {
                                if let Some(request) = pending_open.take() {
                                    // The caller can time out while opening. Dropping the stream releases its slot.
                                    let _ = request.send(stream);
                                }
                                cx.waker().wake_by_ref();
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(mux_error(error)),
                            Poll::Pending => {}
                        }
                    }
                }
                match connection.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(stream))) => {
                        // The pending queue is bounded by Yamux's total stream limit.
                        if incoming.try_send(stream).is_err() {
                            return Poll::Ready(CommunicationError::ClosedLocally);
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Ready(Some(Err(error))) => Poll::Ready(mux_error(error)),
                    Poll::Ready(None) => Poll::Ready(CommunicationError::ClosedByPeer),
                    Poll::Pending => Poll::Pending,
                }
            }) => reason,
        }
    };

    record_close(&close, reason.clone());
    drop(incoming);
    drop(requests);
    drop(pending_open);

    if reason == CommunicationError::ClosedLocally {
        let _ = timeout(close_timeout, poll_fn(|cx| connection.poll_close(cx))).await;
    }
}

fn record_close(close: &watch::Sender<Option<CommunicationError>>, reason: CommunicationError) {
    close.send_if_modified(|current| {
        if current.is_none() {
            *current = Some(reason);
            return true;
        }
        false
    });
}

fn mux_error(error: yamux::ConnectionError) -> CommunicationError {
    match error {
        yamux::ConnectionError::Closed => CommunicationError::ClosedByPeer,
        yamux::ConnectionError::Decode(_) | yamux::ConnectionError::InvalidWindowUpdate => {
            CommunicationError::ProtocolViolation(error.to_string())
        }
        _ => CommunicationError::transport(TransportPhase::ReadFrame, error.to_string()),
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl TransportConnection for MultiplexedConnection {
    type SendStream = MultiplexedSendStream;
    type RecvStream = MultiplexedRecvStream;

    async fn open_uni(&self) -> Result<Self::SendStream, CommunicationError> {
        if let Some(reason) = self.close_reason() {
            return Err(reason);
        }
        let (reply, opened) = oneshot::channel();
        self.open.send(reply).await.map_err(|_| self.closed())?;
        let stream = opened.await.map_err(|_| self.closed())?;
        Ok(MultiplexedSendStream {
            stream: Some(stream),
            finished: false,
            stop_code: [0; 4],
            stop_len: 0,
        })
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, CommunicationError> {
        if let Some(reason) = self.close_reason() {
            return Err(reason);
        }
        let stream = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| self.closed())?;
        Ok(MultiplexedRecvStream { stream, eof: false })
    }

    fn close_reason(&self) -> Option<CommunicationError> {
        self.close.borrow().clone()
    }

    fn close(&self, _code: u32, _reason: &[u8]) {
        record_close(&self.close, CommunicationError::ClosedLocally);
    }
}

#[derive(Debug)]
pub struct MultiplexedSendStream {
    stream: Option<yamux::Stream>,
    finished: bool,
    // Yamux resets carry no code, so a stopping receiver writes its code on the unused reverse half.
    stop_code: [u8; 4],
    stop_len: usize,
}

impl MultiplexedSendStream {
    fn poll_stopped(&mut self, cx: &mut Context<'_>) -> Option<StreamStopped> {
        while self.stop_len < 4 {
            let stream = self.stream.as_mut()?;
            match Pin::new(stream).poll_read(cx, &mut self.stop_code[self.stop_len..]) {
                Poll::Ready(Ok(count)) if count > 0 => self.stop_len += count,
                _ => return None,
            }
        }
        Some(StreamStopped(u32::from_be_bytes(self.stop_code)))
    }
}

impl ::tokio::io::AsyncWrite for MultiplexedSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(stopped) = self.poll_stopped(cx) {
            return Poll::Ready(Err(stopped.into()));
        }
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_write(cx, data),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(stopped) = self.poll_stopped(cx) {
            return Poll::Ready(Err(stopped.into()));
        }
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_flush(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        if let Some(stopped) = self.poll_stopped(cx) {
            return Poll::Ready(Err(stopped.into()));
        }
        let Some(stream) = self.stream.as_mut().filter(|stream| !stream.is_closed()) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        ready!(Pin::new(stream).poll_close(cx))?;
        self.finished = true;
        Poll::Ready(Ok(()))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl TransportSendStream for MultiplexedSendStream {
    async fn write_all(&mut self, data: &[u8]) -> Result<(), CommunicationError> {
        ::tokio::io::AsyncWriteExt::write_all(self, data)
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::WriteFrame,
            })
    }

    async fn finish(&mut self) -> Result<(), CommunicationError> {
        ::tokio::io::AsyncWriteExt::shutdown(self)
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::FinishStream,
            })
    }

    fn reset(&mut self, _code: u32) -> Result<(), CommunicationError> {
        self.stream.take();
        Ok(())
    }
}

#[derive(Debug)]
pub struct MultiplexedRecvStream {
    stream: yamux::Stream,
    eof: bool,
}

impl ::tokio::io::AsyncRead for MultiplexedRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &mut ::tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || data.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let count = ready!(Pin::new(&mut self.stream).poll_read(cx, data.initialize_unfilled()))?;
        if count == 0 {
            // We never close the inbound write half. FIN leaves it open, while a reset closes both halves.
            if self.stream.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            self.eof = true;
        }
        data.advance(count);
        Poll::Ready(Ok(()))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl TransportRecvStream for MultiplexedRecvStream {
    async fn read_exact(&mut self, data: &mut [u8]) -> Result<(), CommunicationError> {
        ::tokio::io::AsyncReadExt::read_exact(self, data)
            .await
            .map(|_| ())
            .map_err(read_error)
    }

    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        let mut data = vec![0; max];
        let count = ::tokio::io::AsyncReadExt::read(self, &mut data)
            .await
            .map_err(read_error)?;
        data.truncate(count);
        Ok((count > 0).then_some(data))
    }

    fn stop(self, code: u32) -> Result<(), CommunicationError> {
        let mut stream = self.stream;
        // Outside a runtime the code cannot be sent; dropping still resets the stream.
        #[cfg(not(target_arch = "wasm32"))]
        if ::tokio::runtime::Handle::try_current().is_err() {
            return Ok(());
        }
        // Send the code and FIN on the reverse half; dropping afterwards resets further inbound data.
        tokio::spawn(async move {
            let _ = timeout(STOP_CODE_TIMEOUT, async {
                FuturesWriteExt::write_all(&mut stream, &code.to_be_bytes()).await?;
                FuturesWriteExt::close(&mut stream).await
            })
            .await;
        });
        Ok(())
    }
}

fn read_error(error: io::Error) -> CommunicationError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
            CommunicationError::ClosedByPeer
        }
        _ => CommunicationError::transport(TransportPhase::ReadFrame, error.to_string()),
    }
}
