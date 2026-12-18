//! Web server for `tests/js/eager-pipes-e2e.mjs`. It accepts eager pipes and prints one JSON event per line.
//!
//! - Eager `echo`: read to the end, then send the bytes back on an eager `echo-reply` pipe.
//! - Eager `flood`: open an eager `flood-reply` pipe and write until the peer stops it.
//! - Anything else: report the request and deny it.

use mtp_core::{Policy, stream_stop_code};
use mtp_webserver::{MTPWebServer, WebMTPConnection, WebServerConfig};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Certificate {
    pem: Vec<u8>,
    key: Vec<u8>,
    der_hex: String,
}

// WebTransport certificate hashes require ECDSA and at most 14 days of validity.
fn certificate() -> Result<Certificate, Box<dyn std::error::Error>> {
    let key_pair = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?;
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    params.not_before = epoch + (now - Duration::from_secs(86_400));
    params.not_after = epoch + (now + Duration::from_secs(10 * 86_400));
    let cert = params.self_signed(&key_pair)?;
    Ok(Certificate {
        pem: cert.pem().into_bytes(),
        key: key_pair.serialize_pem().into_bytes(),
        der_hex: cert
            .der()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    })
}

async fn echo(conn: &WebMTPConnection, data: &[u8]) -> std::io::Result<()> {
    let mut writer = conn
        .open_eager_pipe("echo-reply")
        .await
        .map_err(std::io::Error::other)?;
    writer.write_all(data).await?;
    writer.shutdown().await
}

async fn flood(conn: &WebMTPConnection) -> std::io::Result<()> {
    let mut writer = conn
        .open_eager_pipe("flood-reply")
        .await
        .map_err(std::io::Error::other)?;
    for _ in 0..400 {
        writer.write_all(&[0; 1024]).await?;
        writer.flush().await?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    writer.shutdown().await
}

fn outcome(result: std::io::Result<()>) -> String {
    match result {
        Ok(()) => "null".into(),
        Err(error) => stream_stop_code(&error).map_or_else(|| "-1".into(), |code| code.to_string()),
    }
}

async fn serve(conn: WebMTPConnection) {
    let client = conn.description.clone().unwrap_or_default();
    while let Ok(request) = conn.receive_pipe().await {
        let description = request.description().to_owned();
        let eager = request.is_eager();
        match (eager, description.as_str()) {
            (true, "echo") => {
                let mut data = Vec::new();
                let read = match request.accept().await {
                    Ok(mut reader) => reader.read_to_end(&mut data).await.map(|_| ()),
                    Err(error) => Err(std::io::Error::other(error)),
                };
                if let Err(error) = read {
                    println!(r#"{{"event":"error","client":"{client}","error":"{error}"}}"#);
                    continue;
                }
                let stop_code = outcome(echo(&conn, &data).await);
                println!(
                    r#"{{"event":"echo","client":"{client}","bytes":{},"stopCode":{stop_code}}}"#,
                    data.len()
                );
            }
            (true, "flood") => {
                let _ = request.deny().await;
                let stop_code = outcome(flood(&conn).await);
                println!(r#"{{"event":"flood","client":"{client}","stopCode":{stop_code}}}"#);
            }
            _ => {
                println!(
                    r#"{{"event":"request","client":"{client}","description":"{description}","eager":{eager}}}"#
                );
                let _ = request.deny().await;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Certificate { pem, key, der_hex } = certificate()?;
    let host_config = mtp_host::HostConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, pem, key)
        .with_policy(Policy::default().with_accept_eager_pipes(true));
    let mut server = MTPWebServer::new(host_config, WebServerConfig::new()).await?;
    println!(
        r#"{{"event":"ready","port":{},"certDer":"{der_hex}"}}"#,
        server.local_addr().port()
    );
    loop {
        match server.accept().await {
            Ok(Some(conn)) => {
                tokio::spawn(serve(conn));
            }
            Ok(None) => return Ok(()),
            Err(error) => println!(r#"{{"event":"accept-error","error":"{error}"}}"#),
        }
    }
}
