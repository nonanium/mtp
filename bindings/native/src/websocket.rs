use futures_util::io::{AsyncRead, AsyncWrite};
use futures_util::{Sink, Stream};
use mtp_common::CommunicationError;
use mtp_core::{
    MAX_WEBSOCKET_PAYLOAD, MultiplexedConnection, MultiplexedRole, WEBSOCKET_SUBPROTOCOL,
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio_tungstenite::tungstenite::{
    Message,
    client::IntoClientRequest,
    http::{HeaderValue, header::SEC_WEBSOCKET_PROTOCOL},
    protocol::WebSocketConfig,
};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};
use url::Url;

use crate::tcp::connect_error;
use crate::{NativeConnection, Policy, TransportProtocol};

pub(crate) async fn connect(
    mut url: Url,
    tls: rustls::ClientConfig,
    policy: &Policy,
) -> Result<(NativeConnection, SocketAddr), CommunicationError> {
    url.set_scheme("wss")
        .map_err(|()| connect_error("invalid WebSocket URL scheme"))?;
    let (stream, remote_addr) = crate::tcp::connect(&url, tls).await?;

    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|error| connect_error(error.to_string()))?;
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(WEBSOCKET_SUBPROTOCOL),
    );
    let (websocket, response) = client_async_with_config(request, stream, Some(websocket_config()))
        .await
        .map_err(|error| connect_error(error.to_string()))?;
    if response
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .is_none_or(|protocol| protocol != WEBSOCKET_SUBPROTOCOL)
    {
        return Err(connect_error(
            "peer did not negotiate the MTP WebSocket subprotocol",
        ));
    }

    Ok((
        NativeConnection::multiplexed(
            multiplex(websocket, MultiplexedRole::Client, policy),
            TransportProtocol::WebSocket,
        ),
        remote_addr,
    ))
}

#[cfg(feature = "host")]
pub(crate) async fn accept<S>(
    stream: S,
    policy: &Policy,
) -> Result<NativeConnection, CommunicationError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio_tungstenite::accept_hdr_async_with_config;
    use tokio_tungstenite::tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::StatusCode,
    };

    // Tungstenite requires the callback to return a complete HTTP error response.
    #[allow(clippy::result_large_err)]
    let negotiate = |request: &Request, mut response: Response| {
        if !request
            .headers()
            .get_all(SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .any(|value| {
                value.to_str().is_ok_and(|protocols| {
                    protocols
                        .split(',')
                        .any(|protocol| protocol.trim() == WEBSOCKET_SUBPROTOCOL)
                })
            })
        {
            let mut response = ErrorResponse::new(None);
            *response.status_mut() = StatusCode::BAD_REQUEST;
            return Err(response);
        }

        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(WEBSOCKET_SUBPROTOCOL),
        );
        Ok(response)
    };
    let websocket = accept_hdr_async_with_config(stream, negotiate, Some(websocket_config()))
        .await
        .map_err(|error| connect_error(error.to_string()))?;

    Ok(NativeConnection::multiplexed(
        multiplex(websocket, MultiplexedRole::Server, policy),
        TransportProtocol::WebSocket,
    ))
}

fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(MAX_WEBSOCKET_PAYLOAD)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_WEBSOCKET_PAYLOAD + 32)
        .max_message_size(Some(MAX_WEBSOCKET_PAYLOAD))
        .max_frame_size(Some(MAX_WEBSOCKET_PAYLOAD))
}

#[cfg(feature = "host")]
/// Adapt TLS byte I/O after upgrading with the MTP WebSocket subprotocol.
pub async fn accept_upgraded_websocket<S>(stream: S, policy: &Policy) -> MultiplexedConnection
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let websocket = WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        Some(websocket_config()),
    )
    .await;
    multiplex(websocket, MultiplexedRole::Server, policy)
}

fn multiplex<S>(
    websocket: WebSocketStream<S>,
    role: MultiplexedRole,
    policy: &Policy,
) -> MultiplexedConnection
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    MultiplexedConnection::new(
        WebSocketIo {
            websocket,
            data: Default::default(),
        },
        role,
        policy,
    )
}

struct WebSocketIo<S> {
    websocket: WebSocketStream<S>,
    data: tokio_tungstenite::tungstenite::Bytes,
}

impl<S> AsyncRead for WebSocketIo<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if target.is_empty() {
            return Poll::Ready(Ok(0));
        }
        for _ in 0..16 {
            if !self.data.is_empty() {
                let count = target.len().min(self.data.len());
                target[..count].copy_from_slice(&self.data.split_to(count));
                return Poll::Ready(Ok(count));
            }

            match ready!(Pin::new(&mut self.websocket).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.data = data,
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(0)),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Text(_) | Message::Frame(_))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a binary WebSocket message",
                    )));
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S> AsyncWrite for WebSocketIo<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut websocket = Pin::new(&mut self.websocket);
        ready!(websocket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let count = data.len().min(MAX_WEBSOCKET_PAYLOAD);
        websocket
            .start_send(Message::Binary(data[..count].to_vec().into()))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.websocket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.websocket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
