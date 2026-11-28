use crate::websocket::{WebSocketAdmission, WebSocketUpgrade};
use crate::{HttpRequest, HttpResponse, Router, WebServerError, WebServerMetrics};
use bytes::Bytes;
use http::{Request, Response, header::CONTENT_LENGTH};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_stream::{StreamExt, wrappers::ReceiverStream};

pub(crate) struct TcpDriverConfig {
    pub router: Router,
    pub max_request_body: usize,
    pub request_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub drain_timeout: Duration,
    pub max_connections: usize,
    pub metrics: Option<Arc<dyn WebServerMetrics>>,
    pub request_semaphore: Option<Arc<Semaphore>>,
    pub websocket: Option<WebSocketAdmission>,
}

pub(crate) async fn run_driver(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    config: TcpDriverConfig,
    mut shutdown_rx: watch::Receiver<()>,
) {
    let permits = Arc::new(Semaphore::new(config.max_connections));
    let config = Arc::new(config);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!(%error, "HTTPS connection task failed");
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, remote_addr)) = accepted else { break };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    tracing::debug!(%remote_addr, "rejecting TCP connection at configured connection limit");
                    continue;
                };
                tasks.spawn(serve_connection(
                    stream,
                    remote_addr,
                    TlsAcceptor::from(tls.clone()),
                    config.clone(),
                    shutdown_rx.clone(),
                    permit,
                ));
            }
        }
    }

    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(config.drain_timeout, drain)
        .await
        .is_err()
    {
        tasks.shutdown().await;
    }
}

async fn serve_connection(
    stream: TcpStream,
    remote_addr: std::net::SocketAddr,
    acceptor: TlsAcceptor,
    config: Arc<TcpDriverConfig>,
    shutdown: watch::Receiver<()>,
    _permit: OwnedSemaphorePermit,
) {
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(config.tls_handshake_timeout, acceptor.accept(stream)).await;
    let tls = match result {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            report_error(
                config.metrics.as_ref(),
                WebServerError::Tls(error.to_string()),
            );
            return;
        }
        Err(_) => {
            report_error(
                config.metrics.as_ref(),
                WebServerError::Tls("TLS handshake timed out".into()),
            );
            return;
        }
    };
    if let Some(metrics) = &config.metrics {
        metrics.connection_accepted();
    }

    let (upgrades, mut pending_upgrade) = mpsc::channel(1);
    let service_config = config.clone();
    let service = service_fn(move |request| {
        serve_request(
            request,
            remote_addr,
            service_config.clone(),
            upgrades.clone(),
        )
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(config.request_timeout);
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(tls), service);
    tokio::pin!(connection);
    tokio::select! {
        result = &mut connection => {
            if let Err(error) = result {
                report_error(
                    config.metrics.as_ref(),
                    WebServerError::Http(format!("TCP HTTP connection failed: {error}")),
                );
            }
        }
        _ = wait_for_shutdown(shutdown.clone()) => {
            connection.as_mut().graceful_shutdown();
            if let Err(error) = connection.await {
                tracing::debug!(%error, "TCP HTTP connection ended during shutdown");
            }
        }
    }

    if let Some(websocket) = &config.websocket
        && let Ok(upgrade) = pending_upgrade.try_recv()
    {
        websocket
            .accept(upgrade, remote_addr, config.request_timeout, shutdown)
            .await;
    }
    if let Some(metrics) = &config.metrics {
        metrics.connection_closed(started.elapsed(), "normal");
    }
}

async fn wait_for_shutdown(mut shutdown_rx: watch::Receiver<()>) {
    let _ = shutdown_rx.changed().await;
}

async fn serve_request(
    request: Request<Incoming>,
    remote_addr: std::net::SocketAddr,
    config: Arc<TcpDriverConfig>,
    upgrades: mpsc::Sender<WebSocketUpgrade>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let request_permit = match config
        .request_semaphore
        .as_ref()
        .map(|semaphore| semaphore.clone().try_acquire_owned())
        .transpose()
    {
        Ok(permit) => permit,
        Err(_) => {
            return Ok(into_hyper_response(HttpResponse::new(
                http::StatusCode::TOO_MANY_REQUESTS,
            )));
        }
    };
    let path = request.uri().path().to_string();
    let response = crate::http::run_request(
        &path,
        config.request_timeout,
        config.metrics.as_ref(),
        async {
            let _request_permit = request_permit;
            if let Some(websocket) = &config.websocket
                && websocket.matches(&request)
            {
                return websocket.upgrade(request, &upgrades);
            }
            let request = read_request(request, remote_addr, config.max_request_body).await?;
            Ok(crate::http::dispatch_request(request, &config.router).await)
        },
    )
    .await;
    Ok(into_hyper_response(response))
}

async fn read_request(
    request: Request<Incoming>,
    remote_addr: std::net::SocketAddr,
    max_body: usize,
) -> Result<HttpRequest, WebServerError> {
    let (parts, mut body) = request.into_parts();
    if parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > max_body)
    {
        return Err(WebServerError::PayloadTooLarge);
    }
    let mut chunks = Vec::new();
    let mut size = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            WebServerError::BadRequest(format!("request body read failed: {error}"))
        })?;
        if let Ok(data) = frame.into_data() {
            size = size.saturating_add(data.len());
            if size > max_body {
                return Err(WebServerError::PayloadTooLarge);
            }
            chunks.push(data);
        }
    }
    let body = if chunks.is_empty() {
        None
    } else {
        let mut combined = bytes::BytesMut::with_capacity(size);
        for chunk in chunks {
            combined.extend_from_slice(&chunk);
        }
        Some(combined.freeze())
    };
    Ok(HttpRequest {
        method: parts.method,
        uri: parts.uri,
        headers: parts.headers,
        body,
        remote_addr,
    })
}

fn into_hyper_response(mut response: HttpResponse) -> Response<BoxBody<Bytes, Infallible>> {
    let mut builder = Response::builder().status(response.status);
    if let Some(headers) = builder.headers_mut() {
        *headers = response.headers;
    }
    let body = if let Some(stream) = response.stream.take() {
        let stream = ReceiverStream::new(stream).map(|chunk| Ok(Frame::data(chunk)));
        BodyExt::boxed(StreamBody::new(stream))
    } else {
        let length: usize = response.body.iter().map(Bytes::len).sum();
        if let Some(headers) = builder.headers_mut()
            && !response.status.is_informational()
            && !headers.contains_key(CONTENT_LENGTH)
        {
            headers.insert(CONTENT_LENGTH, length.into());
        }
        let mut body = bytes::BytesMut::with_capacity(length);
        for chunk in response.body {
            body.extend_from_slice(&chunk);
        }
        Full::new(body.freeze()).boxed()
    };
    builder.body(body).expect("valid HTTP response")
}

fn report_error(metrics: Option<&Arc<dyn WebServerMetrics>>, error: WebServerError) {
    if let Some(metrics) = metrics {
        metrics.error_occurred(&error);
    }
}
