//! Browser API adaptation. Framing, stream dispatch and pipe negotiation live in core.
use crate::{
    config::ConnectionConfig,
    error::{from_communication_error, js_error},
    websocket::BrowserWebSocket,
};
use futures_util::{FutureExt, future::LocalBoxFuture};
use mtp_codec::{CommunicationValue, DecodeLimits, EncodeLimits, TypeMap};
use mtp_common::{CommunicationError, TransportPhase};
use mtp_core::{
    GenericReceiver, GenericSender, MultiplexedConnection, MultiplexedRecvStream, MultiplexedRole,
    MultiplexedSendStream, Policy, SendMode, TransportConnection, TransportRecvStream,
    TransportSendStream,
};
use std::{
    cell::RefCell,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;

fn call(object: &JsValue, name: &str, argument: Option<&JsValue>) -> Result<JsValue, JsValue> {
    let function = js_sys::Reflect::get(object, &name.into())?.dyn_into::<js_sys::Function>()?;
    match argument {
        Some(value) => function.call1(object, value),
        None => function.call0(object),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    async fn browser_streams_use_shared_framing_and_resume_timed_out_accepts() {
        let previous = js_sys::Reflect::get(&js_sys::global(), &"WebTransport".into()).unwrap();
        js_sys::eval(
            r#"
            globalThis.WebTransport = class {
                constructor() {
                    this.ready = Promise.resolve();
                    this.incomingUnidirectionalStreams = new ReadableStream({
                        start(controller) { globalThis.mtpIncoming = controller; }
                    });
                }
                close() { globalThis.mtpIncoming.close(); }
            };
        "#,
        )
        .unwrap();
        let transport = WasmTransport::connect("https://localhost", None, 65536)
            .await
            .unwrap();
        promise(Ok(js_sys::eval(
            "new Promise(resolve => setTimeout(resolve, 550))",
        )
        .unwrap()))
        .await
        .unwrap();
        let message = CommunicationValue::new(mtp_codec::CommunicationType::Ping);
        let frame = message.to_bytes().unwrap();
        js_sys::Reflect::set(
            &js_sys::global(),
            &"mtpTestFrame".into(),
            &js_sys::Uint8Array::from(frame.as_slice()),
        )
        .unwrap();
        js_sys::eval(
            r#"
            globalThis.mtpIncoming.enqueue(new ReadableStream({ start(controller) {
                controller.error(Object.assign(new Error("STOP_SENDING"), {
                    source: "stream", streamErrorCode: 0
                }));
            }}));
            globalThis.mtpIncoming.enqueue(new ReadableStream({ start(controller) {
                const frame = globalThis.mtpTestFrame;
                controller.enqueue(frame.slice(0, 2));
                controller.enqueue(frame.slice(2));
                controller.enqueue(frame);
                controller.close();
            }}));
        "#,
        )
        .unwrap();
        assert_eq!(transport.read_one_frame().await.unwrap(), frame);
        assert_eq!(transport.read_one_frame().await.unwrap(), frame);
        transport.close();
        js_sys::Reflect::set(&js_sys::global(), &"WebTransport".into(), &previous).unwrap();
    }
}
async fn promise(value: Result<JsValue, JsValue>) -> Result<JsValue, JsValue> {
    JsFuture::from(value?.dyn_into::<js_sys::Promise>()?).await
}
pub(crate) fn log_stream_error_code(error: &JsValue, context: &str) {
    if js_sys::Reflect::get(error, &"source".into())
        .ok()
        .and_then(|v| v.as_string())
        .as_deref()
        == Some("stream")
    {
        tracing::debug!(context, error = ?error, "browser stream stopped or reset");
    }
}
fn transport_error(error: JsValue, phase: TransportPhase) -> CommunicationError {
    log_stream_error_code(&error, "transport");
    CommunicationError::transport(phase, format!("{error:?}"))
}
fn io_error(error: JsValue) -> std::io::Error {
    log_stream_error_code(&error, "stream I/O");
    let stream_error = js_sys::Reflect::get(&error, &"source".into())
        .ok()
        .and_then(|value| value.as_string())
        .as_deref()
        == Some("stream");
    if stream_error
        && let Some(code) = js_sys::Reflect::get(&error, &"streamErrorCode".into())
            .ok()
            .and_then(|value| value.as_f64())
            .filter(|code| code.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(code))
    {
        return mtp_common::StreamStopped(code as u32).into();
    }
    let kind = if stream_error {
        std::io::ErrorKind::ConnectionReset
    } else {
        std::io::ErrorKind::Other
    };
    std::io::Error::new(kind, format!("{error:?}"))
}
/// WebTransport sends only a `WebTransportError`'s `streamErrorCode`; any other reason sends 0.
fn stream_error(code: u32) -> JsValue {
    let construct = || -> Result<JsValue, JsValue> {
        let class = js_sys::Reflect::get(&js_sys::global(), &"WebTransportError".into())?
            .dyn_into::<js_sys::Function>()?;
        let init = js_sys::Object::new();
        js_sys::Reflect::set(
            &init,
            &"streamErrorCode".into(),
            &JsValue::from_f64(code as f64),
        )?;
        // Chrome takes one init dictionary; the current spec takes a message, then the dictionary.
        for arguments in [
            js_sys::Array::of1(&init),
            js_sys::Array::of2(&"".into(), &init),
        ] {
            if let Ok(error) = js_sys::Reflect::construct(&class, &arguments)
                && js_sys::Reflect::get(&error, &"streamErrorCode".into())?.as_f64()
                    == Some(code as f64)
            {
                return Ok(error);
            }
        }
        Err(JsValue::NULL)
    };
    construct().unwrap_or_else(|_| JsValue::from_f64(code as f64))
}
fn stream_handle(stream: &JsValue, property: &str, method: &str) -> Result<JsValue, JsValue> {
    let value = js_sys::Reflect::get(stream, &property.into())?;
    call(
        if value.is_null() || value.is_undefined() {
            stream
        } else {
            &value
        },
        method,
        None,
    )
}

#[derive(Clone)]
pub(crate) struct WebTransportConnection {
    inner: JsValue,
    incoming: Rc<RefCell<Option<JsValue>>>,
    closed: Rc<RefCell<Option<CommunicationError>>>,
    accept: Rc<tokio::sync::Mutex<Option<JsFuture>>>,
}
pub(crate) struct BrowserSendStream {
    pub(crate) writer: JsValue,
    operation: Option<LocalBoxFuture<'static, std::io::Result<()>>>,
}
pub(crate) struct BrowserRecvStream {
    reader: JsValue,
    operation: Option<LocalBoxFuture<'static, std::io::Result<Option<Vec<u8>>>>>,
    pending: Vec<u8>,
    offset: usize,
    finished: bool,
    custom: bool,
}
impl Drop for BrowserSendStream {
    fn drop(&mut self) {
        let _ = call(&self.writer, "releaseLock", None);
    }
}
impl Drop for BrowserRecvStream {
    fn drop(&mut self) {
        let _ = call(&self.reader, "releaseLock", None);
    }
}

impl tokio::io::AsyncWrite for BrowserSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.operation.is_none() {
            let result = call(
                &self.writer,
                "write",
                Some(&js_sys::Uint8Array::from(bytes).into()),
            );
            self.operation = Some(
                async move { promise(result).await.map(|_| ()).map_err(io_error) }.boxed_local(),
            );
        }
        let result = self.operation.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            self.operation = None;
        }
        result.map(|result| result.map(|_| bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.operation.is_none() {
            let result = call(&self.writer, "close", None);
            self.operation = Some(
                async move { promise(result).await.map(|_| ()).map_err(io_error) }.boxed_local(),
            );
        }
        let result = self.operation.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            self.operation = None;
        }
        result
    }
}
impl tokio::io::AsyncRead for BrowserRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.pending.len() {
                let end = (self.offset + buffer.remaining()).min(self.pending.len());
                buffer.put_slice(&self.pending[self.offset..end]);
                self.offset = end;
                return Poll::Ready(Ok(()));
            }
            if self.finished {
                return Poll::Ready(Ok(()));
            }
            if self.operation.is_none() {
                let result = call(&self.reader, "read", None);
                let custom = self.custom;
                self.operation = Some(
                    async move {
                        let result = promise(result).await.map_err(io_error)?;
                        if custom {
                            if result.is_null() {
                                return Ok(None);
                            }
                            if !result.is_instance_of::<js_sys::Uint8Array>() {
                                return Err(std::io::Error::other(
                                    "pipe reader returned non-byte data",
                                ));
                            }
                            return Ok(Some(js_sys::Uint8Array::new(&result).to_vec()));
                        }
                        if js_sys::Reflect::get(&result, &"done".into())
                            .map_err(io_error)?
                            .as_bool()
                            == Some(true)
                        {
                            return Ok(None);
                        }
                        let value =
                            js_sys::Reflect::get(&result, &"value".into()).map_err(io_error)?;
                        Ok(Some(js_sys::Uint8Array::new(&value).to_vec()))
                    }
                    .boxed_local(),
                );
            }
            let result = std::task::ready!(self.operation.as_mut().unwrap().as_mut().poll(cx));
            self.operation = None;
            match result? {
                Some(bytes) => {
                    self.pending = bytes;
                    self.offset = 0;
                }
                None => self.finished = true,
            }
        }
    }
}
#[async_trait::async_trait(?Send)]
impl TransportSendStream for BrowserSendStream {
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), CommunicationError> {
        tokio::io::AsyncWriteExt::write_all(self, bytes)
            .await
            .map_err(|_| CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::WriteFrame,
            })
    }
    async fn finish(&mut self) -> Result<(), CommunicationError> {
        tokio::io::AsyncWriteExt::shutdown(self).await.map_err(|_| {
            CommunicationError::DeliveryUnknownAt {
                phase: TransportPhase::FinishStream,
            }
        })
    }
    fn reset(&mut self, code: u32) -> Result<(), CommunicationError> {
        let result = call(&self.writer, "abort", Some(&stream_error(code)));
        if let Ok(value) = &result
            && let Some(promise) = value.dyn_ref::<js_sys::Promise>()
        {
            let promise = promise.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = JsFuture::from(promise).await;
            });
        }
        result
            .map(|_| ())
            .map_err(|e| transport_error(e, TransportPhase::WriteFrame))
    }
}
#[async_trait::async_trait(?Send)]
impl TransportRecvStream for BrowserRecvStream {
    async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<(), CommunicationError> {
        tokio::io::AsyncReadExt::read_exact(self, bytes)
            .await
            .map(|_| ())
            .map_err(|e| {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) {
                    CommunicationError::ClosedByPeer
                } else {
                    CommunicationError::transport(TransportPhase::ReadFrame, e.to_string())
                }
            })
    }
    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        let mut bytes = vec![0; max];
        let count = tokio::io::AsyncReadExt::read(self, &mut bytes)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::ConnectionReset {
                    CommunicationError::ClosedByPeer
                } else {
                    CommunicationError::transport(TransportPhase::ReadFrame, e.to_string())
                }
            })?;
        bytes.truncate(count);
        Ok((count != 0).then_some(bytes))
    }
    fn stop(self, code: u32) -> Result<(), CommunicationError> {
        let result = call(&self.reader, "cancel", Some(&stream_error(code)));
        if let Ok(value) = &result
            && let Some(promise) = value.dyn_ref::<js_sys::Promise>()
        {
            let promise = promise.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = JsFuture::from(promise).await;
            });
        }
        result
            .map(|_| ())
            .map_err(|e| transport_error(e, TransportPhase::ReadFrame))
    }
}
#[async_trait::async_trait(?Send)]
impl TransportConnection for WebTransportConnection {
    type SendStream = BrowserSendStream;
    type RecvStream = BrowserRecvStream;
    async fn open_uni(&self) -> Result<BrowserSendStream, CommunicationError> {
        let stream = promise(call(&self.inner, "createUnidirectionalStream", None))
            .await
            .map_err(|e| transport_error(e, TransportPhase::OpenStream))?;
        let writer = stream_handle(&stream, "writable", "getWriter")
            .map_err(|e| transport_error(e, TransportPhase::OpenStream))?;
        Ok(BrowserSendStream {
            writer,
            operation: None,
        })
    }
    async fn accept_uni(&self) -> Result<BrowserRecvStream, CommunicationError> {
        let reader = if let Some(reader) = self.incoming.borrow().clone() {
            reader
        } else {
            let streams =
                js_sys::Reflect::get(&self.inner, &"incomingUnidirectionalStreams".into())
                    .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
            let reader = call(&streams, "getReader", None)
                .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
            *self.incoming.borrow_mut() = Some(reader.clone());
            reader
        };
        let mut accept = self.accept.lock().await;
        if accept.is_none() {
            let value = call(&reader, "read", None)
                .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
            *accept = Some(JsFuture::from(
                value
                    .dyn_into::<js_sys::Promise>()
                    .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?,
            ));
        }
        let result = accept.as_mut().unwrap().await;
        *accept = None;
        drop(accept);
        let result = result.map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
        if js_sys::Reflect::get(&result, &"done".into())
            .ok()
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return Err(CommunicationError::ClosedByPeer);
        }
        let stream = js_sys::Reflect::get(&result, &"value".into())
            .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
        let reader = stream_handle(&stream, "readable", "getReader")
            .map_err(|e| transport_error(e, TransportPhase::ReadFrame))?;
        Ok(BrowserRecvStream {
            reader,
            operation: None,
            pending: Vec::new(),
            offset: 0,
            finished: false,
            custom: false,
        })
    }
    fn close_reason(&self) -> Option<CommunicationError> {
        self.closed.borrow().clone()
    }
    fn close(&self, _: u32, _: &[u8]) {
        *self.closed.borrow_mut() = Some(CommunicationError::ClosedLocally);
        if let Some(reader) = self.incoming.borrow_mut().take() {
            let _ = call(&reader, "releaseLock", None);
        }
        let _ = call(&self.inner, "close", Some(&js_sys::Object::new()));
    }
}

#[derive(Clone)]
pub(crate) enum BrowserConnection {
    WebTransport(WebTransportConnection),
    WebSocket(MultiplexedConnection),
}

pub(crate) enum ConnectionSendStream {
    WebTransport(BrowserSendStream),
    WebSocket(MultiplexedSendStream),
}

pub(crate) enum ConnectionRecvStream {
    WebTransport(BrowserRecvStream),
    WebSocket(MultiplexedRecvStream),
}

#[async_trait::async_trait(?Send)]
impl TransportConnection for BrowserConnection {
    type SendStream = ConnectionSendStream;
    type RecvStream = ConnectionRecvStream;

    async fn open_uni(&self) -> Result<Self::SendStream, CommunicationError> {
        match self {
            Self::WebTransport(connection) => connection
                .open_uni()
                .await
                .map(ConnectionSendStream::WebTransport),
            Self::WebSocket(connection) => connection
                .open_uni()
                .await
                .map(ConnectionSendStream::WebSocket),
        }
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, CommunicationError> {
        match self {
            Self::WebTransport(connection) => connection
                .accept_uni()
                .await
                .map(ConnectionRecvStream::WebTransport),
            Self::WebSocket(connection) => connection
                .accept_uni()
                .await
                .map(ConnectionRecvStream::WebSocket),
        }
    }

    fn close_reason(&self) -> Option<CommunicationError> {
        match self {
            Self::WebTransport(connection) => connection.close_reason(),
            Self::WebSocket(connection) => connection.close_reason(),
        }
    }

    fn close(&self, code: u32, reason: &[u8]) {
        match self {
            Self::WebTransport(connection) => connection.close(code, reason),
            Self::WebSocket(connection) => connection.close(code, reason),
        }
    }
}

impl tokio::io::AsyncWrite for ConnectionSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::WebTransport(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::WebSocket(stream) => Pin::new(stream).poll_write(cx, bytes),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::WebTransport(stream) => Pin::new(stream).poll_flush(cx),
            Self::WebSocket(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::WebTransport(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::WebSocket(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl tokio::io::AsyncRead for ConnectionRecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::WebTransport(stream) => Pin::new(stream).poll_read(cx, buffer),
            Self::WebSocket(stream) => Pin::new(stream).poll_read(cx, buffer),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl TransportSendStream for ConnectionSendStream {
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.write_all(bytes).await,
            Self::WebSocket(stream) => stream.write_all(bytes).await,
        }
    }

    async fn finish(&mut self) -> Result<(), CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.finish().await,
            Self::WebSocket(stream) => stream.finish().await,
        }
    }

    fn reset(&mut self, code: u32) -> Result<(), CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.reset(code),
            Self::WebSocket(stream) => stream.reset(code),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl TransportRecvStream for ConnectionRecvStream {
    async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<(), CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.read_exact(bytes).await,
            Self::WebSocket(stream) => stream.read_exact(bytes).await,
        }
    }

    async fn read_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.read_chunk(max).await,
            Self::WebSocket(stream) => stream.read_chunk(max).await,
        }
    }

    fn stop(self, code: u32) -> Result<(), CommunicationError> {
        match self {
            Self::WebTransport(stream) => stream.stop(code),
            Self::WebSocket(stream) => stream.stop(code),
        }
    }
}

impl BrowserSendStream {
    pub(crate) fn from_pipe(writer: JsValue) -> Self {
        Self {
            writer,
            operation: None,
        }
    }
}
impl BrowserRecvStream {
    pub(crate) fn from_pipe(reader: JsValue, pending: Vec<u8>) -> Self {
        Self {
            reader,
            operation: None,
            pending,
            offset: 0,
            finished: false,
            custom: true,
        }
    }
}

pub(crate) enum BootstrapError {
    Transport(CommunicationError),
    Protocol(JsValue),
}

impl From<CommunicationError> for BootstrapError {
    fn from(error: CommunicationError) -> Self {
        Self::Transport(error)
    }
}

impl From<JsValue> for BootstrapError {
    fn from(error: JsValue) -> Self {
        Self::Protocol(error)
    }
}

impl From<BootstrapError> for JsValue {
    fn from(error: BootstrapError) -> Self {
        match error {
            BootstrapError::Transport(error) => from_communication_error(error),
            BootstrapError::Protocol(error) => error,
        }
    }
}

#[derive(Clone)]
pub struct WasmTransport {
    connection: BrowserConnection,
    inner: JsValue,
    pub(crate) sender: GenericSender<BrowserConnection>,
    pub(crate) receiver: GenericReceiver<BrowserConnection>,
    type_map: Rc<RefCell<TypeMap>>,
    capabilities: Rc<RefCell<Vec<String>>>,
    limits: DecodeLimits,
    max_message_size: u32,
}
impl WasmTransport {
    pub(crate) fn protocol(&self) -> &'static str {
        match &self.connection {
            BrowserConnection::WebTransport(_) => "webtransport",
            BrowserConnection::WebSocket(_) => "websocket",
        }
    }

    pub(crate) fn enable_application_frames(&self) {
        self.receiver
            .set_max_message_size(self.max_message_size as u64);
    }
    pub async fn connect(
        url: &str,
        hashes: Option<Vec<String>>,
        max: u32,
    ) -> Result<Self, JsValue> {
        Self::connect_with_limits(url, hashes, max, None).await
    }
    pub async fn connect_with_limits(
        url: &str,
        hashes: Option<Vec<String>>,
        max: u32,
        limits: Option<DecodeLimits>,
    ) -> Result<Self, JsValue> {
        let mut config = ConnectionConfig::new(url.to_owned());
        config.server_certificate_hashes = hashes;
        config.max_message_size = max;
        let (transport, ()) =
            Self::connect_with_bootstrap(&config, limits, || true, async |_| Ok(())).await?;
        Ok(transport)
    }

    pub(crate) async fn connect_with_bootstrap<T>(
        config: &ConnectionConfig,
        limits: Option<DecodeLimits>,
        current: impl Fn() -> bool,
        mut bootstrap: impl AsyncFnMut(&Self) -> Result<T, BootstrapError>,
    ) -> Result<(Self, T), JsValue> {
        let url = web_sys::Url::new(&config.url)?;
        let protocol = url.protocol();
        if !matches!(protocol.as_str(), "https:" | "wss:")
            || !url.username().is_empty()
            || !url.password().is_empty()
            || !url.hash().is_empty()
        {
            return Err(js_error(
                "MTP requires an HTTPS or WSS URL without user information or a fragment",
            ));
        }
        let allow_web_transport = config.allow_web_transport && protocol == "https:";
        if !allow_web_transport && !config.allow_web_socket {
            return Err(js_error(
                "no allowed MTP transport is available in the browser",
            ));
        }
        // Browser WebSocket cannot enforce a WebTransport certificate pin.
        let allow_web_socket =
            config.allow_web_socket && config.server_certificate_hashes.is_none();

        let max = config.max_message_size;
        let policy = Arc::new(Policy {
            send_mode: SendMode::SingleStreamPerMessage,
            max_message_size: max as u64,
            accept_eager_pipes: config.accept_eager_pipes,
            ..Policy::default()
        });

        let candidates = [
            (BrowserTransport::WebTransport, allow_web_transport),
            (BrowserTransport::WebSocket, allow_web_socket),
        ];
        let mut web_transport_error = None;
        let mut last_bootstrap_failure = None;
        for (candidate, allowed) in candidates {
            if !allowed {
                continue;
            }
            if !current() {
                return Err(js_error("connection attempt superseded"));
            }
            let has_fallback = candidate == BrowserTransport::WebTransport && allow_web_socket;
            let (connection, inner) = match candidate
                .open(config, &url, &policy, has_fallback)
                .await
            {
                Ok(connection) => connection,
                Err(error) if has_fallback => {
                    web_transport_error = Some(error);
                    continue;
                }
                Err(error) => {
                    return Err(last_bootstrap_failure
                            .map(from_communication_error)
                            .or_else(|| {
                                web_transport_error.map(|previous| {
                                    js_error(format!(
                                        "MTP transports failed: WebTransport: {previous:?}. WebSocket: {error:?}"
                                    ))
                                })
                            })
                            .unwrap_or(error));
                }
            };

            let transport = Self::from_connection(connection, inner, policy.clone(), limits, max);
            let mut attempt = PendingBootstrap(Some(&transport));
            let deadline = if has_fallback {
                BOOTSTRAP_FALLBACK_TIMEOUT
            } else {
                policy.read_timeout
            };
            let outcome = tokio_with_wasm::time::timeout(deadline, bootstrap(&transport))
                .await
                .unwrap_or_else(|_| {
                    Err(CommunicationError::timeout(TransportPhase::Handshake).into())
                });
            if !current() {
                return Err(js_error("connection attempt superseded"));
            }
            match outcome {
                Ok(opened) => {
                    attempt.0 = None;
                    drop(attempt);
                    return Ok((transport, opened));
                }
                Err(BootstrapError::Transport(error))
                    if has_fallback && error.is_transport_failure() =>
                {
                    last_bootstrap_failure = Some(error);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(js_error(
            "WebSocket cannot enforce WebTransport certificate hashes",
        ))
    }

    fn from_connection(
        connection: BrowserConnection,
        inner: JsValue,
        policy: Arc<Policy>,
        limits: Option<DecodeLimits>,
        max: u32,
    ) -> Self {
        let sender = GenericSender::new(connection.clone(), policy.clone());
        let receiver = GenericReceiver::new(connection.clone(), policy);
        let transport_limits = DecodeLimits::for_transport_message_size(max as u64);
        let limits = limits
            .map(|l| l.intersection(transport_limits))
            .unwrap_or(transport_limits);
        receiver.set_decode_limits(limits);
        Self {
            connection,
            inner,
            sender,
            receiver,
            type_map: Rc::new(RefCell::new(TypeMap::latest())),
            capabilities: Rc::default(),
            limits,
            max_message_size: max,
        }
    }
    pub fn inner(&self) -> &JsValue {
        &self.inner
    }
    pub fn set_type_map(&self, map: &TypeMap) {
        *self.type_map.borrow_mut() = map.clone();
        self.sender.set_type_map_now(map);
        self.receiver.set_type_map_now(map);
    }
    pub fn type_map(&self) -> TypeMap {
        self.type_map.borrow().clone()
    }
    pub fn set_capabilities(&self, capabilities: &[String]) {
        *self.capabilities.borrow_mut() = capabilities.to_vec();
    }
    pub fn capabilities(&self) -> Vec<String> {
        self.capabilities.borrow().clone()
    }
    pub fn decode_limits(&self) -> DecodeLimits {
        self.limits
    }
    pub fn encode_limits(&self) -> EncodeLimits {
        EncodeLimits::for_transport_message_size(self.max_message_size as u64)
    }
    pub async fn send_frame(&self, frame: &[u8]) -> Result<(), JsValue> {
        let value = CommunicationValue::try_from_bytes_with_type_map_and_limits(
            frame,
            &self.type_map(),
            self.limits,
        )
        .map_err(|_| from_communication_error(CommunicationError::ParseCommunicationValue))?;
        self.sender
            .send(&value)
            .await
            .map_err(from_communication_error)
    }
    pub async fn read_one_frame(&self) -> Result<Vec<u8>, JsValue> {
        self.receiver
            .receive()
            .await
            .map_err(from_communication_error)?
            .to_bytes()
            .map_err(|e| js_error(e.to_string()))
    }
    pub async fn receive_loop<F: FnMut(JsValue)>(
        &self,
        mut on_message: F,
        on_error: js_sys::Function,
    ) {
        self.enable_application_frames();
        loop {
            match self.receiver.receive().await {
                Ok(message) => match message
                    .to_bytes()
                    .map_err(|e| js_error(e.to_string()))
                    .and_then(|frame| {
                        crate::frame::parse_frame_value_with_limits(
                            &frame,
                            &self.type_map(),
                            self.limits,
                        )
                    }) {
                    Ok(value) => on_message(value),
                    Err(error) => {
                        let _ = on_error.call1(&JsValue::NULL, &error);
                    }
                },
                Err(error) => {
                    let _ = on_error.call1(&JsValue::NULL, &from_communication_error(error));
                    break;
                }
            }
        }
    }
    pub fn close(&self) {
        self.connection.close(0, b"mtp-close");
    }
}

const FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const BOOTSTRAP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum BrowserTransport {
    WebTransport,
    WebSocket,
}

impl BrowserTransport {
    async fn open(
        self,
        config: &ConnectionConfig,
        url: &web_sys::Url,
        policy: &Policy,
        has_fallback: bool,
    ) -> Result<(BrowserConnection, JsValue), JsValue> {
        match self {
            Self::WebTransport => {
                let timeout = if has_fallback {
                    FALLBACK_TIMEOUT
                } else {
                    CONNECTION_TIMEOUT
                };
                let connection = open_web_transport(
                    &config.url,
                    config.server_certificate_hashes.as_deref(),
                    timeout,
                )
                .await?;
                let inner = connection.inner.clone();
                Ok((BrowserConnection::WebTransport(connection), inner))
            }
            Self::WebSocket => {
                let socket = tokio_with_wasm::time::timeout(
                    CONNECTION_TIMEOUT,
                    BrowserWebSocket::connect(url.clone()),
                )
                .await
                .unwrap_or_else(|_| Err(js_error("MTP WebSocket connection timed out")))?;
                let inner = socket.inner();
                let connection =
                    MultiplexedConnection::new(socket, MultiplexedRole::Client, policy);
                Ok((BrowserConnection::WebSocket(connection), inner))
            }
        }
    }
}

struct PendingBootstrap<'a>(Option<&'a WasmTransport>);

impl Drop for PendingBootstrap<'_> {
    fn drop(&mut self) {
        if let Some(transport) = self.0 {
            transport.close();
        }
    }
}

async fn open_web_transport(
    url: &str,
    hashes: Option<&[String]>,
    timeout: Duration,
) -> Result<WebTransportConnection, JsValue> {
    let constructor = js_sys::Reflect::get(&js_sys::global(), &"WebTransport".into())?
        .dyn_into::<js_sys::Function>()?;
    let arguments = js_sys::Array::new();
    arguments.push(&url.into());
    if let Some(hashes) = hashes {
        let entries = js_sys::Array::new();
        for hash in hashes {
            let (algorithm, value) = hash.split_once(':').unwrap_or(("sha-256", hash));
            let entry = js_sys::Object::new();
            let bytes = hex::decode(value).map_err(|_| js_error("invalid certificate hash"))?;
            js_sys::Reflect::set(&entry, &"algorithm".into(), &algorithm.into())?;
            js_sys::Reflect::set(
                &entry,
                &"value".into(),
                &js_sys::Uint8Array::from(bytes.as_slice()),
            )?;
            entries.push(&entry);
        }
        let options = js_sys::Object::new();
        js_sys::Reflect::set(&options, &"serverCertificateHashes".into(), &entries)?;
        arguments.push(&options);
    }
    let inner = js_sys::Reflect::construct(&constructor, &arguments)?;
    let ready = tokio_with_wasm::time::timeout(
        timeout,
        promise(js_sys::Reflect::get(&inner, &"ready".into())),
    )
    .await
    .unwrap_or_else(|_| Err(js_error("MTP WebTransport connection timed out")));
    if let Err(error) = ready {
        let _ = call(&inner, "close", None);
        return Err(error);
    }
    Ok(WebTransportConnection {
        inner,
        incoming: Rc::new(RefCell::new(None)),
        closed: Rc::new(RefCell::new(None)),
        accept: Rc::new(tokio::sync::Mutex::new(None)),
    })
}
