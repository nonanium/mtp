use futures_util::{
    FutureExt,
    future::LocalBoxFuture,
    io::{AsyncRead, AsyncWrite},
    task::AtomicWaker,
};
use mtp_core::{MAX_WEBSOCKET_PAYLOAD, WEBSOCKET_SUBPROTOCOL};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use wasm_bindgen::{JsCast, prelude::*};
use web_sys::{BinaryType, Event, MessageEvent, Url, WebSocket};

const RECEIVE_LIMIT: usize = 8 * 1024 * 1024;
const RECEIVE_MESSAGES: usize = 1024;
const SEND_LIMIT: u32 = 512 * 1024;
const WRITE_RECHECK: Duration = Duration::from_millis(10);

#[derive(Default)]
struct ReceiveQueue {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
    offset: usize,
    error: Option<&'static str>,
}

pub(crate) struct BrowserWebSocket {
    socket: WebSocket,
    queue: Rc<RefCell<ReceiveQueue>>,
    wake: Rc<AtomicWaker>,
    write_retry: Option<LocalBoxFuture<'static, ()>>,
    _wake_event: Closure<dyn FnMut(Event)>,
    _message_event: Closure<dyn FnMut(MessageEvent)>,
}

impl BrowserWebSocket {
    pub(crate) async fn connect(url: Url) -> Result<Self, JsValue> {
        url.set_protocol("wss:");
        let socket = WebSocket::new_with_str(&url.href(), WEBSOCKET_SUBPROTOCOL)?;
        socket.set_binary_type(BinaryType::Arraybuffer);

        let queue = Rc::new(RefCell::new(ReceiveQueue::default()));
        let wake = Rc::new(AtomicWaker::new());
        let wake_waiter = wake.clone();
        let wake_event = Closure::new(move |_: Event| wake_waiter.wake());
        socket.set_onopen(Some(wake_event.as_ref().unchecked_ref()));
        socket.set_onclose(Some(wake_event.as_ref().unchecked_ref()));
        socket.set_onerror(Some(wake_event.as_ref().unchecked_ref()));

        let message_queue = queue.clone();
        let message_waker = wake.clone();
        let message_socket = socket.clone();
        let message_event = Closure::new(move |event: MessageEvent| {
            let mut queue = message_queue.borrow_mut();
            if queue.error.is_some() {
                return;
            }
            match event.data().dyn_into::<js_sys::ArrayBuffer>() {
                Ok(message) if message.byte_length() == 0 => return,
                Ok(message)
                    if message.byte_length() as usize <= MAX_WEBSOCKET_PAYLOAD
                        && queue.messages.len() < RECEIVE_MESSAGES
                        && queue.bytes + message.byte_length() as usize <= RECEIVE_LIMIT =>
                {
                    let bytes = js_sys::Uint8Array::new(&message).to_vec();
                    queue.bytes += bytes.len();
                    queue.messages.push_back(bytes);
                }
                _ => {
                    queue.error = Some("invalid or excessive WebSocket data");
                    queue.messages.clear();
                    let _ = message_socket.close();
                }
            }
            drop(queue);
            message_waker.wake();
        });
        socket.set_onmessage(Some(message_event.as_ref().unchecked_ref()));

        let connection = Self {
            socket,
            queue,
            wake,
            write_retry: None,
            _wake_event: wake_event,
            _message_event: message_event,
        };
        poll_fn(|cx| {
            connection.wake.register(cx.waker());
            match connection.socket.ready_state() {
                WebSocket::CONNECTING => Poll::Pending,
                WebSocket::OPEN if connection.socket.protocol() == WEBSOCKET_SUBPROTOCOL => {
                    Poll::Ready(Ok(()))
                }
                _ => Poll::Ready(Err(crate::error::js_error(
                    "MTP WebSocket handshake failed",
                ))),
            }
        })
        .await?;
        Ok(connection)
    }

    pub(crate) fn inner(&self) -> JsValue {
        self.socket.clone().into()
    }
}

impl Drop for BrowserWebSocket {
    fn drop(&mut self) {
        self.socket.set_onopen(None);
        self.socket.set_onclose(None);
        self.socket.set_onerror(None);
        self.socket.set_onmessage(None);
        let _ = self.socket.close();
    }
}

impl AsyncRead for BrowserWebSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.wake.register(cx.waker());
        let mut queue = self.queue.borrow_mut();
        if let Some(error) = queue.error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
        }
        if let Some(message) = queue.messages.front() {
            let count = bytes.len().min(message.len() - queue.offset);
            let end = queue.offset + count;
            bytes[..count].copy_from_slice(&message[queue.offset..end]);
            if end == message.len() {
                queue.bytes -= end;
                queue.messages.pop_front();
                queue.offset = 0;
            } else {
                queue.offset = end;
            }
            return Poll::Ready(Ok(count));
        }
        if bytes.is_empty() || self.socket.ready_state() == WebSocket::CLOSED {
            return Poll::Ready(Ok(0));
        }
        Poll::Pending
    }
}

impl AsyncWrite for BrowserWebSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.socket.ready_state() != WebSocket::OPEN {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            )));
        }
        if self.socket.buffered_amount() >= SEND_LIMIT {
            let retry = self
                .write_retry
                .get_or_insert_with(|| tokio_with_wasm::time::sleep(WRITE_RECHECK).boxed_local());
            if retry.as_mut().poll(cx).is_ready() {
                self.write_retry = None;
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        self.write_retry = None;
        let count = bytes.len().min(MAX_WEBSOCKET_PAYLOAD);
        if count != 0 {
            self.socket
                .send_with_u8_array(&bytes[..count])
                .map_err(socket_error)?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.socket.close().map_err(socket_error))
    }
}

fn socket_error(error: JsValue) -> io::Error {
    io::Error::other(format!("WebSocket error: {error:?}"))
}
