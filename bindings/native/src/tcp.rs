use crate::{NativeConnection, Policy, TransportProtocol};
use mtp_common::{CommunicationError, TransportPhase};
use mtp_core::{MultiplexedConnection, MultiplexedRole, WEBSOCKET_SUBPROTOCOL};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::compat::TokioAsyncReadCompatExt;
use url::Url;

pub(crate) const TLS_TCP_ALPN: &[u8] = WEBSOCKET_SUBPROTOCOL.as_bytes();
pub(crate) const HTTP_ALPN: &[u8] = b"http/1.1";

pub(crate) async fn connect(
    url: &Url,
    tls: rustls::ClientConfig,
) -> Result<(TlsStream<TcpStream>, SocketAddr), CommunicationError> {
    let host = url
        .host()
        .ok_or_else(|| connect_error("missing host"))?
        .to_string();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port().unwrap_or(443);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|error| connect_error(error.to_string()))?;
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|error| connect_error(error.to_string()))?;
    let remote_addr = stream
        .peer_addr()
        .map_err(|error| connect_error(error.to_string()))?;
    stream
        .set_nodelay(true)
        .map_err(|error| connect_error(error.to_string()))?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(server_name, stream)
        .await
        .map_err(|error| connect_error(error.to_string()))?;
    Ok((stream, remote_addr))
}

pub(crate) fn into_transport<S>(
    stream: S,
    role: MultiplexedRole,
    policy: &Policy,
) -> NativeConnection
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    NativeConnection::multiplexed(
        MultiplexedConnection::new(stream.compat(), role, policy),
        TransportProtocol::TlsTcp,
    )
}

pub(crate) fn connect_error(detail: impl Into<String>) -> CommunicationError {
    CommunicationError::transport(TransportPhase::Connect, detail)
}
