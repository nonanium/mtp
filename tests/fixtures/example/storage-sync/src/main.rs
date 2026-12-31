//! Reference application for storage sync on its own SQLite database.
//!
//! Run `cargo run -p storage-sync -- [port] [database]`, start the browser client
//! in `../storage-app`, and edit the data with commands on stdin.

mod schema;
mod store;

use base64::{Engine, engine::general_purpose::STANDARD};
use mtp::codec::DataValue;
use mtp::crypto::{sha256, tls::generate_self_signed_cert};
use mtp::host::HostConfig;
use mtp::sync::{Change, RecordState, SyncServer};
use mtp::type_map::TypeMap;
use mtp::webserver::{MTPWebServer, WebMTPConnection, WebServerConfig};
use std::net::{IpAddr, Ipv4Addr};
use store::{ANYONE, Store};
use tokio::io::{AsyncBufReadExt, BufReader};

const HELP: &str = "\
set <scope> <type> <key> <text>       write a text record, with - as the key of a variable
delete <scope> <type> <key>           delete a record everywhere
prune <scope> <type> <key>            drop the server's copy, clients keep theirs
grant <scope> <client|any> <generation>
revoke <scope> <client|any>
compact <scope>                       forget the change log";

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Change application data and its sync log in one transaction, then notify.
async fn write(
    server: &SyncServer<Store>,
    scope: &str,
    data_type: &str,
    key: &str,
    state: RecordState,
) -> Result<(), Error> {
    let change = Change {
        scope: scope.into(),
        data_type: data_type.into(),
        key: key.into(),
        state,
    };
    let recorder = server.clone();
    let revision = server
        .store()
        .transaction(move |transaction| {
            // Other application tables can change in this same transaction.
            recorder
                .record(transaction, change)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
        })
        .await?;
    server.notify(scope);
    println!("committed {scope} revision {revision}");
    Ok(())
}

fn record_key(value: &str) -> &str {
    if value == "-" { "" } else { value }
}

fn client_id(value: &str) -> Result<u64, Error> {
    match value {
        "any" => Ok(ANYONE),
        value => Ok(value.parse()?),
    }
}

async fn run(server: &SyncServer<Store>, line: &str) -> Result<(), Error> {
    let store = server.store();
    match line.splitn(5, ' ').collect::<Vec<_>>()[..] {
        ["set", scope, data_type, key, text] => {
            let key = record_key(key);
            let value = DataValue::Str(text.into());
            schema::validate(data_type, key, &value, &TypeMap::v3_0())?;
            write(server, scope, data_type, key, RecordState::Upsert(value)).await?;
        }
        ["delete", scope, data_type, key] => {
            write(
                server,
                scope,
                data_type,
                record_key(key),
                RecordState::Deleted,
            )
            .await?;
        }
        ["prune", scope, data_type, key] => {
            write(
                server,
                scope,
                data_type,
                record_key(key),
                RecordState::Pruned,
            )
            .await?;
        }
        ["grant", scope, client, generation] => {
            store
                .grant(scope.into(), client_id(client)?, generation.into())
                .await?;
            server.notify(scope);
            println!("granted {scope}");
        }
        ["revoke", scope, client] => {
            store.revoke(scope.into(), client_id(client)?).await?;
            server.notify(scope);
            println!("revoked {scope}");
        }
        ["compact", scope] => {
            store.compact(scope.into()).await?;
            println!("compacted {scope}");
        }
        _ => println!("{HELP}"),
    }
    Ok(())
}

/// Sync frames are served inside `receive`, so the loop only sees other messages.
async fn serve(connection: WebMTPConnection) {
    println!("connected {}", connection.client_id);
    while let Ok(message) = connection.receive().await {
        println!("received {:?}", message.get_type_name());
    }
    println!("disconnected {}", connection.client_id);
}

fn certificate_hash(pem: &[u8]) -> Result<String, Error> {
    let body: String = std::str::from_utf8(pem)?
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    Ok(sha256(&STANDARD.decode(body)?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Use the dev shell's certificate, whose hash the browser client knows.
fn certificate() -> Result<(Vec<u8>, Vec<u8>), Error> {
    match (std::env::var("MTP_DEV_CERT"), std::env::var("MTP_DEV_KEY")) {
        (Ok(certificate), Ok(key)) => Ok((std::fs::read(certificate)?, std::fs::read(key)?)),
        _ => Ok(generate_self_signed_cert("localhost")?),
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt::init();
    let mut arguments = std::env::args().skip(1);
    let port = arguments.next().map_or(Ok(8081), |port| port.parse())?;
    let database = arguments.next().unwrap_or("storage-sync.db".into());

    let store = Store::open(&database)?;
    store.open_to_everyone("notes").await?;
    let server = SyncServer::new(store);
    let (certificate, key) = certificate()?;
    let hash = certificate_hash(&certificate)?;
    let config = HostConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port, certificate, key)
        .with_sync(server.clone());
    let mut host = MTPWebServer::new(config, WebServerConfig::new()).await?;
    println!(
        "listening on https://{} with certificate hash {hash}",
        host.local_addr()
    );

    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Err(error) = run(&server, &line).await {
                println!("failed: {error}");
            }
        }
    });

    loop {
        match host.accept().await {
            Ok(Some(connection)) => {
                tokio::spawn(serve(connection));
            }
            Ok(None) => return Ok(()),
            Err(error) => println!("rejected a connection: {error}"),
        }
    }
}
