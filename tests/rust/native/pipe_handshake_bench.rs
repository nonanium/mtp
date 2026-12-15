#![cfg(feature = "pipes")]
//! Compare pipe setup with and without the request/response handshake.
//!
//! Run with `cargo test -p mtp-tests --release --test pipe_handshake_bench -- --ignored --nocapture`.

use mtp_codec::TypeMap;
use mtp_native::{
    ClientConfig, HostConfig, Policy, Receiver, Sender, TransportSet, connect_with_config,
    host_with_config,
};
use mtp_pipes::{PipeDispatcher, PipeRequest, run_dispatcher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

type Request = PipeRequest<Sender, Receiver, mtp_native::NativeRecvStream>;

struct Arrival {
    first_byte: Instant,
    complete: Instant,
    bytes: usize,
}

struct Bench {
    _host: mtp_native::Host,
    sender: Sender,
    creator: Arc<PipeDispatcher<mtp_native::NativeRecvStream>>,
    arrivals: mpsc::Receiver<Arrival>,
}

async fn start(accept_eager_pipes: bool) -> Result<Bench, Box<dyn std::error::Error>> {
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?
        .self_signed(&key_pair)?;
    let cert_pem = cert.pem().into_bytes();
    let policy = Policy::default().with_accept_eager_pipes(accept_eager_pipes);
    let host_config = HostConfig::new(
        cert_pem.clone(),
        key_pair.serialize_pem().into_bytes(),
        policy,
    )
    .with_allowed_transports(TransportSet::WEB_TRANSPORT);
    let mut host = host_with_config(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, host_config).await?;
    let url = format!("https://127.0.0.1:{}", host.local_addr().port());
    let client_config = ClientConfig::new(Policy::default())
        .with_server_certificate(cert_pem)
        .with_allowed_transports(TransportSet::WEB_TRANSPORT);
    let (client_tx, client_rx) = connect_with_config(&url, client_config).await?;
    let (host_tx, host_rx) = host.next().await.ok_or("host did not accept")?;

    let creator = PipeDispatcher::new(Arc::new(Policy::default()), TypeMap::latest());
    let (app_tx, _app_rx) = mpsc::channel(64);
    let (req_tx, _req_rx) = mpsc::channel::<Request>(64);
    tokio::spawn(run_dispatcher(
        client_rx,
        client_tx.clone(),
        app_tx,
        req_tx,
        creator.clone(),
    ));

    let acceptor = PipeDispatcher::new(Arc::new(policy), TypeMap::latest());
    let (app_tx, app_rx) = mpsc::channel(64);
    let (req_tx, mut req_rx) = mpsc::channel::<Request>(64);
    tokio::spawn(run_dispatcher(host_rx, host_tx, app_tx, req_tx, acceptor));
    let (arrival_tx, arrivals) = mpsc::channel(64);
    tokio::spawn(async move {
        let _app_rx = app_rx;
        while let Some(request) = req_rx.recv().await {
            let arrival_tx = arrival_tx.clone();
            tokio::spawn(async move {
                let mut reader = request.accept().await.expect("accept");
                let mut buf = vec![0u8; 64 * 1024];
                let mut bytes = reader.read(&mut buf).await.expect("first read");
                let first_byte = Instant::now();
                loop {
                    let n = reader.read(&mut buf).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    bytes += n;
                }
                let _ = arrival_tx
                    .send(Arrival {
                        first_byte,
                        complete: Instant::now(),
                        bytes,
                    })
                    .await;
            });
        }
    });
    Ok(Bench {
        _host: host,
        sender: client_tx,
        creator,
        arrivals,
    })
}

struct Sample {
    writer_ready: Duration,
    first_byte: Duration,
    complete: Duration,
}

async fn run_once(
    bench: &mut Bench,
    eager: bool,
    payload: &[u8],
) -> Result<Sample, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut writer = if eager {
        bench.creator.open_eager(&bench.sender, "bench").await?
    } else {
        bench
            .creator
            .create(bench.sender.clone(), "bench")
            .await?
            .wait()
            .await?
            .ok_or("pipe denied")?
    };
    let writer_ready = start.elapsed();
    writer.write_all(payload).await?;
    // QUIC finish waits for delayed ACKs, so keep it off the measured path.
    tokio::spawn(writer.finish());
    let arrival = bench.arrivals.recv().await.ok_or("receiver stopped")?;
    assert_eq!(arrival.bytes, payload.len());
    Ok(Sample {
        writer_ready,
        first_byte: arrival.first_byte - start,
        complete: arrival.complete - start,
    })
}

fn summarize(label: &str, mut values: Vec<Duration>) -> String {
    values.sort();
    let us = |d: Duration| d.as_secs_f64() * 1e6;
    let mean = values.iter().map(|d| us(*d)).sum::<f64>() / values.len() as f64;
    let pct = |p: f64| us(values[((values.len() - 1) as f64 * p).round() as usize]);
    format!(
        "\"{label}\":{{\"mean_us\":{mean:.1},\"p50_us\":{:.1},\"p90_us\":{:.1},\"p99_us\":{:.1}}}",
        pct(0.5),
        pct(0.9),
        pct(0.99)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark"]
async fn pipe_handshake_bench() -> Result<(), Box<dyn std::error::Error>> {
    let iterations: usize = std::env::var("PIPE_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(200);
    let sizes: Vec<usize> = std::env::var("PIPE_BENCH_SIZES")
        .ok()
        .map(|value| {
            value
                .split(',')
                .filter_map(|size| size.parse().ok())
                .collect()
        })
        .unwrap_or_else(|| vec![64, 1024 * 1024]);
    for size in sizes {
        let payload = vec![0x5a; size];
        for eager in [false, true] {
            let mut bench = start(eager).await?;
            for _ in 0..10 {
                run_once(&mut bench, eager, &payload).await?;
            }
            let mut samples = Vec::with_capacity(iterations);
            let wall = Instant::now();
            for _ in 0..iterations {
                samples.push(run_once(&mut bench, eager, &payload).await?);
            }
            let wall = wall.elapsed();
            println!(
                "BENCH {{\"mode\":\"{}\",\"bytes\":{size},\"iterations\":{iterations},\"pipes_per_sec\":{:.1},{},{},{}}}",
                if eager { "eager" } else { "handshake" },
                iterations as f64 / wall.as_secs_f64(),
                summarize(
                    "writer_ready",
                    samples.iter().map(|s| s.writer_ready).collect()
                ),
                summarize("first_byte", samples.iter().map(|s| s.first_byte).collect()),
                summarize("complete", samples.iter().map(|s| s.complete).collect()),
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn eager_pipe_without_opt_in_is_stopped() -> Result<(), Box<dyn std::error::Error>> {
    let mut bench = start(false).await?;
    let mut writer = bench.creator.open_eager(&bench.sender, "unwanted").await?;
    let mut failed = false;
    for _ in 0..200 {
        if writer.write_all(&[0u8; 1024]).await.is_err() {
            failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(failed, "writes to a rejected eager pipe must fail");
    assert!(bench.arrivals.try_recv().is_err());
    Ok(())
}
