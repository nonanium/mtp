use crate::transport::{WebMtpTransport, accept_transport};
use crate::{HttpResponse, WebMTPConnection, WebServerError};
use http::header::{
    HOST, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderMap, HeaderValue, Request, StatusCode, Version};
use hyper::body::{Body, Incoming};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use mtp_core::MultiplexedCloseHandle;
use mtp_core::WEBSOCKET_SUBPROTOCOL;
use mtp_host::{AcceptError, HostConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

pub(crate) struct WebSocketAdmission {
    pub(crate) path: String,
    pub(crate) host_config: Arc<HostConfig>,
    pub(crate) mtp_sessions: Arc<Semaphore>,
    pub(crate) auth: Arc<Semaphore>,
    pub(crate) incoming: mpsc::Sender<Result<WebMTPConnection, AcceptError>>,
}

pub(crate) struct WebSocketUpgrade {
    upgrade: OnUpgrade,
    connection_permit: OwnedSemaphorePermit,
    queue_permit: mpsc::OwnedPermit<Result<WebMTPConnection, AcceptError>>,
}

impl WebSocketAdmission {
    pub(crate) fn matches(&self, request: &Request<Incoming>) -> bool {
        request.uri().path() == self.path
            && (request.headers().contains_key(SEC_WEBSOCKET_KEY)
                || header_tokens(request.headers(), UPGRADE)
                    .any(|token| token.eq_ignore_ascii_case("websocket")))
    }

    pub(crate) fn upgrade(
        &self,
        mut request: Request<Incoming>,
        upgrades: &mpsc::Sender<WebSocketUpgrade>,
    ) -> Result<HttpResponse, WebServerError> {
        let headers = request.headers();
        if request.version() != Version::HTTP_11
            || request.body().size_hint().exact() != Some(0)
            || headers.get_all(HOST).iter().count() != 1
            || headers.get_all(SEC_WEBSOCKET_KEY).iter().count() != 1
            || headers.get_all(SEC_WEBSOCKET_VERSION).iter().count() != 1
            || !header_tokens(headers, SEC_WEBSOCKET_PROTOCOL)
                .any(|token| token == WEBSOCKET_SUBPROTOCOL)
        {
            return Err(WebServerError::BadRequest(
                "invalid MTP WebSocket upgrade".into(),
            ));
        }
        let response = tungstenite::handshake::server::create_response_with_body(&request, || ())
            .map_err(|error| WebServerError::BadRequest(error.to_string()))?;

        let Ok(connection_permit) = self.mtp_sessions.clone().try_acquire_owned() else {
            return Ok(HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE));
        };
        let Ok(queue_permit) = self.incoming.clone().try_reserve_owned() else {
            return Ok(HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE));
        };
        let upgrade = hyper::upgrade::on(&mut request);
        if upgrades
            .try_send(WebSocketUpgrade {
                upgrade,
                connection_permit,
                queue_permit,
            })
            .is_err()
        {
            return Ok(HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE));
        }

        let (parts, ()) = response.into_parts();
        let mut response = HttpResponse::new(parts.status);
        response.headers = parts.headers;
        response.headers.insert(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(WEBSOCKET_SUBPROTOCOL),
        );
        Ok(response)
    }

    pub(crate) async fn accept(
        &self,
        upgrade: WebSocketUpgrade,
        remote_addr: SocketAddr,
        timeout: Duration,
        mut shutdown: watch::Receiver<()>,
    ) {
        let WebSocketUpgrade {
            upgrade,
            connection_permit,
            queue_permit,
        } = upgrade;
        let stream = tokio::select! {
            _ = shutdown.changed() => return,
            result = tokio::time::timeout(timeout, upgrade) => match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%remote_addr, %error, "MTP WebSocket upgrade did not complete");
                    return;
                }
                Err(_) => return,
            },
        };
        let socket =
            mtp_native::accept_upgraded_websocket(TokioIo::new(stream), &self.host_config.policy)
                .await;
        let lifetime = CloseWebSocket(socket.close_handle());
        let app_lifetime = CloseWebSocket(socket.close_handle());
        #[cfg(feature = "crypto")]
        static NEXT_CONNECTION_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1 << 63);
        let accepted = tokio::select! {
            _ = shutdown.changed() => return,
            result = accept_transport(
                WebMtpTransport::WebSocket(socket),
                self.path.clone(),
                remote_addr,
                #[cfg(feature = "crypto")]
                NEXT_CONNECTION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                self.host_config.clone(),
                &self.auth,
            ) => result,
        };
        let mut connection = match accepted {
            Ok(connection) => connection,
            Err(error) => {
                queue_permit.send(Err(error));
                return;
            }
        };
        connection.set_connection_guard(connection_permit);
        connection.set_session_task(tokio::spawn(async move {
            let app_lifetime = app_lifetime;
            app_lifetime.0.wait_closed().await;
        }));
        queue_permit.send(Ok(connection));

        tokio::select! {
            _ = shutdown.changed() => {}
            _ = lifetime.0.wait_closed() => {}
        }
    }
}

struct CloseWebSocket(MultiplexedCloseHandle);

impl Drop for CloseWebSocket {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn header_tokens(headers: &HeaderMap, name: http::HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(name)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(',').map(str::trim))
}
