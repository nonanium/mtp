#![cfg(feature = "pipes")]
//! Eager pipes over every native transport: acceptance, rejection codes, and spoofed frames.

use mtp_codec::TypeMap;
use mtp_native::{
    ClientConfig, HostConfig, Policy, Receiver, Sender, TransportSet, connect_with_config,
    host_with_config,
};
use mtp_pipes::{PipeDispatcher, PipeRequest, run_dispatcher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

type Request = PipeRequest<Sender, Receiver, mtp_native::NativeRecvStream>;

struct Bench {
    handshake_requests: Arc<AtomicUsize>,
    _host: mtp_native::Host,
    sender: Sender,
    creator: Arc<PipeDispatcher<mtp_native::NativeRecvStream>>,
    arrivals: mpsc::Receiver<usize>,
    undecided: mpsc::Receiver<Request>,
}

async fn start(
    policy: Policy,
    transports: TransportSet,
    decide: bool,
) -> Result<Bench, Box<dyn std::error::Error>> {
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?
        .self_signed(&key_pair)?;
    let cert_pem = cert.pem().into_bytes();
    let host_config = HostConfig::new(
        cert_pem.clone(),
        key_pair.serialize_pem().into_bytes(),
        policy,
    )
    .with_allowed_transports(transports);
    let mut host = host_with_config(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, host_config).await?;
    let url = format!("https://127.0.0.1:{}", host.local_addr().port());
    let client_config = ClientConfig::new(Policy::default())
        .with_server_certificate(cert_pem)
        .with_allowed_transports(transports);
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
    let (undecided_tx, undecided) = mpsc::channel(64);
    let handshake_requests = Arc::new(AtomicUsize::new(0));
    let counter = handshake_requests.clone();
    tokio::spawn(async move {
        let _app_rx = app_rx;
        while let Some(request) = req_rx.recv().await {
            if !request.is_eager() {
                counter.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            if !decide {
                let _ = undecided_tx.send(request).await;
                continue;
            }
            let arrival_tx = arrival_tx.clone();
            tokio::spawn(async move {
                let mut reader = request.accept().await.expect("accept");
                let mut data = Vec::new();
                reader.read_to_end(&mut data).await.expect("read");
                let _ = arrival_tx.send(data.len()).await;
            });
        }
    });
    Ok(Bench {
        handshake_requests,
        _host: host,
        sender: client_tx,
        creator,
        arrivals,
        undecided,
    })
}

async fn write_until_stopped(writer: &mut mtp_native::PipeWriter) -> Option<Option<u32>> {
    for _ in 0..400 {
        if let Err(error) = writer.write_all(&[0; 1024]).await {
            return Some(mtp_core::stream_stop_code(&error));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

const TRANSPORTS: [TransportSet; 3] = [
    TransportSet::WEB_TRANSPORT,
    TransportSet::WEB_SOCKET,
    TransportSet::TLS_TCP,
];

async fn arrival(bench: &mut Bench) -> usize {
    tokio::time::timeout(Duration::from_secs(5), bench.arrivals.recv())
        .await
        .expect("eager pipe did not arrive")
        .expect("receiver stopped")
}

#[tokio::test]
async fn eager_pipe_is_delivered_on_every_transport() {
    for transports in TRANSPORTS {
        let mut bench = start(
            Policy::default().with_accept_eager_pipes(true),
            transports,
            true,
        )
        .await
        .unwrap();
        let mut writer = bench
            .creator
            .open_eager(&bench.sender, "data")
            .await
            .unwrap();
        writer.write_all(&[7; 5000]).await.unwrap();
        writer.finish().await.unwrap();
        assert_eq!(arrival(&mut bench).await, 5000, "{transports:?}");
    }
}

#[tokio::test]
async fn rejected_eager_pipe_reports_its_code_on_every_transport() {
    for transports in TRANSPORTS {
        let bench = start(
            Policy::default().with_accept_eager_pipes(false),
            transports,
            true,
        )
        .await
        .unwrap();
        let mut writer = bench
            .creator
            .open_eager(&bench.sender, "unwanted")
            .await
            .unwrap();
        assert_eq!(
            write_until_stopped(&mut writer).await,
            Some(Some(mtp_core::EAGER_PIPE_REJECTED_CODE)),
            "{transports:?}"
        );

        // Rejection stops only the stream; the handshake path still works.
        let handle = bench
            .creator
            .create(bench.sender.clone(), "after")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            bench.handshake_requests.load(Ordering::SeqCst),
            1,
            "{transports:?}"
        );
        drop(handle);
    }
}

#[tokio::test]
async fn accepted_pipe_request_frame_on_message_stream_stays_a_handshake_request() {
    for transports in TRANSPORTS {
        let mut bench = start(
            Policy::default().with_accept_eager_pipes(true),
            transports,
            true,
        )
        .await
        .unwrap();
        let spoofed = mtp_codec::CommunicationValue::new_with_type_map(
            mtp_codec::CommunicationType::PipeRequest,
            &TypeMap::latest(),
        )
        .with_id(1234)
        .add_typed_default(
            mtp_codec::DataType::Description,
            mtp_codec::DataValue::Str("spoofed".into()),
        )
        .add_typed_default(
            mtp_codec::DataType::Accepted,
            mtp_codec::DataValue::BoolTrue,
        );
        bench.sender.send(&spoofed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            bench.handshake_requests.load(Ordering::SeqCst),
            1,
            "{transports:?}"
        );
        assert!(bench.arrivals.try_recv().is_err(), "{transports:?}");

        // The shared message stream is still a message stream, and eager pipes still work.
        let mut writer = bench
            .creator
            .open_eager(&bench.sender, "data")
            .await
            .unwrap();
        writer.write_all(&[1; 10]).await.unwrap();
        writer.finish().await.unwrap();
        assert_eq!(arrival(&mut bench).await, 10, "{transports:?}");
    }
}

#[tokio::test]
async fn undecided_eager_pipe_is_stopped_after_the_decision_timeout() {
    for transports in TRANSPORTS {
        let policy = Policy {
            pipe_decision_timeout: Duration::from_millis(300),
            ..Policy::default().with_accept_eager_pipes(true)
        };
        let mut bench = start(policy, transports, false).await.unwrap();
        let mut writer = bench
            .creator
            .open_eager(&bench.sender, "ignored")
            .await
            .unwrap();
        assert_eq!(
            write_until_stopped(&mut writer).await,
            Some(Some(mtp_core::EAGER_PIPE_REJECTED_CODE)),
            "{transports:?}"
        );
        let request = bench.undecided.recv().await.unwrap();
        assert!(request.is_eager(), "{transports:?}");
        assert_eq!(
            request.accept().await.err(),
            Some(mtp_common::PipeError::HandshakeTimeout),
            "{transports:?}"
        );
    }
}
