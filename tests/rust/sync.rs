//! Reading the recent part of a scope, and older records page by page.
use mtp_codec::{
    CommunicationType, CommunicationValue, DataType, DataValue, TypeMap, capabilities,
};
use mtp_sync::{
    Access, Acknowledgement, ChangePage, ChangeRequest, LogBounds, OlderPage, OlderRequest, Peer,
    Revision, SnapshotPage, SnapshotRequest, SnapshotState, StoredRecord, SyncServer, SyncService,
    SyncSession, SyncStore,
};
use std::convert::Infallible;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

const LIST: &str = "Content";
const SETTING: &str = "Description";
const HEAD: Revision = 300;

/// A scope with 300 list records, `k000` to `k299`, and one setting.
#[derive(Default)]
struct Store {
    revoked: AtomicBool,
    /// Revoke access while a page is being read.
    revoke_on_read: AtomicBool,
    ascending: AtomicBool,
    acknowledged: Mutex<Vec<Acknowledgement>>,
    snapshots: Mutex<Vec<Vec<String>>>,
}

fn record(data_type: &str, key: String) -> StoredRecord {
    StoredRecord {
        data_type: data_type.into(),
        state: SnapshotState::Present(DataValue::Str(key.clone()), 1),
        key,
    }
}

impl SyncStore for Store {
    type Error = Infallible;

    async fn authorize(&self, _: &Peer, _: &str) -> Result<Option<Access>, Infallible> {
        Ok((!self.revoked.load(Ordering::SeqCst)).then(|| Access {
            generation: "1".into(),
        }))
    }

    async fn bounds(&self, _: &str) -> Result<LogBounds, Infallible> {
        Ok(LogBounds {
            oldest: HEAD + 1,
            head: HEAD,
        })
    }

    async fn changes(&self, request: ChangeRequest) -> Result<ChangePage, Infallible> {
        Ok(ChangePage {
            bounds: self.bounds(&request.scope).await?,
            changes: Vec::new(),
        })
    }

    async fn snapshot(&self, request: SnapshotRequest) -> Result<SnapshotPage, Infallible> {
        let records = request
            .types
            .iter()
            .map(|data_type| record(data_type, String::new()))
            .collect();
        self.snapshots.lock().unwrap().push(request.types);
        Ok(SnapshotPage {
            revision: HEAD,
            records,
            more: false,
        })
    }

    async fn acknowledge(&self, acknowledgement: &Acknowledgement) -> Result<(), Infallible> {
        self.acknowledged
            .lock()
            .unwrap()
            .push(acknowledgement.clone());
        Ok(())
    }

    fn windowed(&self) -> &[&str] {
        &[LIST]
    }

    async fn older(&self, request: OlderRequest) -> Result<OlderPage, Infallible> {
        if self.revoke_on_read.load(Ordering::SeqCst) {
            self.revoked.store(true, Ordering::SeqCst);
        }
        let mut keys: Vec<_> = (0..HEAD)
            .rev()
            .map(|number| format!("k{number:03}"))
            .filter(|key| request.before.as_ref().is_none_or(|before| key < before))
            .collect();
        let more = keys.len() > request.limit;
        keys.truncate(request.limit);
        if self.ascending.load(Ordering::SeqCst) {
            keys.reverse();
        }
        Ok(OlderPage {
            revision: HEAD,
            records: keys.into_iter().map(|key| record(LIST, key)).collect(),
            more,
        })
    }
}

struct Client {
    server: SyncServer<Store>,
    session: SyncSession,
    replies: mpsc::UnboundedReceiver<CommunicationValue>,
    type_map: TypeMap,
}

fn text(value: &str) -> DataValue {
    DataValue::Str(value.into())
}

fn names(values: &[&str]) -> DataValue {
    DataValue::Array(values.iter().copied().map(text).collect())
}

fn number(value: u64) -> DataValue {
    DataValue::UnsignedNumber(value.into())
}

impl Client {
    fn connect() -> Self {
        let server = SyncServer::new(Store::default());
        let type_map = TypeMap::latest();
        let (sender, replies) = mpsc::unbounded_channel();
        let session = server.open(
            Peer {
                client_id: 1,
                authenticated: true,
                description: None,
                remote_addr: None,
            },
            type_map.clone(),
            16 * 1024 * 1024,
            Box::new(move |frame| {
                sender.send(frame).unwrap();
                Box::pin(async { Ok(()) })
            }),
        );
        Self {
            server,
            session,
            replies,
            type_map,
        }
    }

    async fn request(&mut self, name: &str, fields: Vec<DataValue>) -> Vec<DataValue> {
        let mut content = vec![text(name), number(7)];
        content.extend(fields);
        self.session.accept(
            CommunicationValue::new_with_type_map(CommunicationType::StorageSync, &self.type_map)
                .add_typed_default(DataType::Content, DataValue::Array(content))
                .with_id(1),
        );
        let reply = self.replies.recv().await.unwrap();
        reply.get_array(DataType::Content).unwrap().to_vec()
    }

    async fn subscribe(&mut self, types: &[&str], windowed: Option<&[&str]>) -> Vec<DataValue> {
        let mut fields = vec![
            text("room"),
            text("replica"),
            names(types),
            DataValue::Null,
            DataValue::Null,
            number(16 * 1024 * 1024),
        ];
        fields.extend(windowed.map(names));
        self.request("subscribe", fields).await
    }

    async fn older(&mut self, data_type: &str, before: Option<&str>, limit: u64) -> Vec<DataValue> {
        let before = before.map_or(DataValue::Null, text);
        self.request("older", vec![text(data_type), before, number(limit)])
            .await
    }
}

fn keys(reply: &[DataValue]) -> Vec<&str> {
    let DataValue::Array(records) = &reply[4] else {
        panic!("expected records in {reply:?}");
    };
    records
        .iter()
        .map(|record| record.as_array_slice().unwrap()[1].as_str().unwrap())
        .collect()
}

fn unavailable(reply: &[DataValue], code: &str) {
    assert_eq!(reply[0], text("unavailable"), "{reply:?}");
    assert_eq!(reply[2], text(code));
}

#[tokio::test]
async fn pages_go_from_the_newest_record_to_the_oldest() {
    let mut client = Client::connect();
    client.subscribe(&[LIST], Some(&[LIST])).await;

    let newest = client.older(LIST, None, 2).await;
    assert_eq!(
        newest[..4],
        [text("older"), number(7), number(HEAD), DataValue::BoolFalse]
    );
    assert_eq!(keys(&newest), ["k299", "k298"]);

    let next = client.older(LIST, Some("k298"), 2).await;
    assert_eq!(keys(&next), ["k297", "k296"]);

    let last = client.older(LIST, Some("k002"), 10).await;
    assert_eq!(last[3], DataValue::BoolTrue);
    assert_eq!(keys(&last), ["k001", "k000"]);

    // The client's limit never exceeds the server's.
    assert_eq!(keys(&client.older(LIST, None, 10_000).await).len(), 128);
}

#[tokio::test]
async fn snapshots_and_acknowledgements_leave_out_windowed_types() {
    let mut client = Client::connect();
    client.subscribe(&[LIST, SETTING], Some(&[LIST])).await;
    let snapshot = client.request("snapshot", vec![DataValue::Null; 3]).await;
    assert_eq!(keys(&snapshot), [""]);
    client.request("acknowledge", vec![number(HEAD)]).await;

    let store = client.server.store();
    assert_eq!(*store.snapshots.lock().unwrap(), [[SETTING]]);
    assert_eq!(store.acknowledged.lock().unwrap()[0].types, [SETTING]);
}

#[tokio::test]
async fn a_scope_of_only_windowed_types_has_an_empty_snapshot() {
    let mut client = Client::connect();
    client.subscribe(&[LIST], Some(&[LIST])).await;
    let snapshot = client.request("snapshot", vec![DataValue::Null; 3]).await;
    assert_eq!(
        snapshot[2..],
        [number(HEAD), DataValue::BoolTrue, DataValue::Array(vec![])]
    );
    assert!(client.server.store().snapshots.lock().unwrap().is_empty());

    // The client can follow changes from there.
    let changes = client.request("changes", vec![number(HEAD)]).await;
    assert_eq!(changes[0], text("changes"));
}

#[tokio::test]
async fn windows_need_the_consent_of_the_store_and_the_subscription() {
    let mut client = Client::connect();
    assert!(
        client
            .server
            .capabilities()
            .contains(&capabilities::SYNC_WINDOW.to_owned())
    );
    unavailable(
        &client.subscribe(&[SETTING], Some(&[SETTING])).await,
        "invalid_request",
    );
    unavailable(
        &client.subscribe(&[SETTING], Some(&[LIST])).await,
        "invalid_request",
    );

    // Clients that predate windows still get everything in the snapshot.
    client.subscribe(&[LIST], None).await;
    unavailable(&client.older(LIST, None, 1).await, "invalid_request");
    client.request("snapshot", vec![DataValue::Null; 3]).await;
    assert_eq!(*client.server.store().snapshots.lock().unwrap(), [[LIST]]);
}

#[tokio::test]
async fn a_page_is_not_sent_after_access_was_revoked() {
    let mut client = Client::connect();
    client.subscribe(&[LIST], Some(&[LIST])).await;
    client
        .server
        .store()
        .revoke_on_read
        .store(true, Ordering::SeqCst);
    unavailable(&client.older(LIST, None, 1).await, "unauthorized");
    unavailable(&client.older(LIST, None, 1).await, "unknown_subscription");
}

#[tokio::test]
async fn a_page_in_the_wrong_order_is_not_sent() {
    let mut client = Client::connect();
    client.subscribe(&[LIST], Some(&[LIST])).await;
    client
        .server
        .store()
        .ascending
        .store(true, Ordering::SeqCst);
    unavailable(&client.older(LIST, None, 2).await, "retryable");
}
