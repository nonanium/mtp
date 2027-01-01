use mtp_codec::{DataValue, TypeMap};
use std::future::Future;
use std::net::SocketAddr;

/// Position in one scope's log. The first change has revision 1.
pub type Revision = u64;

/// The connected peer a request belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The ID accepted or assigned by the handshake, or 0 without `crypto`.
    pub client_id: u64,
    /// Whether the peer proved ownership of `client_id`.
    pub authenticated: bool,
    pub description: Option<String>,
    pub remote_addr: Option<SocketAddr>,
}

/// Permission to read a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Identifies whose copy of the scope this is. A different value ends the
    /// subscription instead of continuing on data synced for someone else.
    pub generation: String,
}

/// What happened to a record.
#[derive(Clone, Debug, PartialEq)]
pub enum RecordState {
    Upsert(DataValue),
    /// The record is gone everywhere.
    Deleted,
    /// The server dropped its copy after delivery. Clients keep theirs.
    Pruned,
}

/// One change to append to a scope's log.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub scope: String,
    /// `DataType` name, never a numeric ID.
    pub data_type: String,
    pub key: String,
    pub state: RecordState,
}

/// The state of a logged change.
#[derive(Clone, Debug, PartialEq)]
pub enum LoggedState {
    /// A value and the revision at which it was set.
    Upsert(DataValue, Revision),
    /// The revision at which the record was deleted.
    Deleted(Revision),
    /// The revision at which the pruned value was set.
    Pruned(Revision),
}

/// A change read back from the log.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggedChange {
    pub revision: Revision,
    pub data_type: String,
    pub key: String,
    /// Either the state at `revision` or the record's current state.
    pub state: LoggedState,
}

/// Revisions that are still readable from a scope's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogBounds {
    /// Oldest revision still in the log, or `head + 1` when it is empty.
    pub oldest: Revision,
    /// Latest committed revision, or 0 when nothing was ever recorded.
    pub head: Revision,
}

/// A bounded read of the log.
#[derive(Clone, Debug)]
pub struct ChangeRequest {
    pub scope: String,
    pub after: Revision,
    pub limit: usize,
    /// Soft size target. Return fewer changes rather than loading much more.
    pub max_bytes: usize,
    /// Map whose IDs every returned value must use.
    pub type_map: TypeMap,
}

#[derive(Clone, Debug)]
pub struct ChangePage {
    pub bounds: LogBounds,
    /// Every change after the requested revision, without gaps or filtering.
    pub changes: Vec<LoggedChange>,
}

/// A bounded read of current records.
#[derive(Clone, Debug)]
pub struct SnapshotRequest {
    pub scope: String,
    pub types: Vec<String>,
    /// Continue after this `(data_type, key)`.
    pub after: Option<(String, String)>,
    pub limit: usize,
    /// Soft size target. Return fewer records rather than loading much more.
    pub max_bytes: usize,
    /// Map whose IDs every returned value must use.
    pub type_map: TypeMap,
}

/// The state of a record that still exists.
#[derive(Clone, Debug, PartialEq)]
pub enum SnapshotState {
    Present(DataValue, Revision),
    /// The server dropped its copy of the value recorded at this revision.
    /// Omitting the record instead tells clients that it was deleted.
    Pruned(Revision),
}

#[derive(Clone, Debug, PartialEq)]
pub struct StoredRecord {
    pub data_type: String,
    pub key: String,
    pub state: SnapshotState,
}

#[derive(Clone, Debug)]
pub struct SnapshotPage {
    /// Head revision seen by the same read transaction as `records`.
    pub revision: Revision,
    /// Records in ascending `(data_type, key)` byte order.
    pub records: Vec<StoredRecord>,
    /// Whether more records follow the last one.
    pub more: bool,
}

/// A bounded read of one type's records, newest first.
#[derive(Clone, Debug)]
pub struct OlderRequest {
    pub scope: String,
    /// `DataType` name from [`SyncStore::windowed`].
    pub data_type: String,
    /// Return only records with a smaller key, or the newest ones without it.
    pub before: Option<String>,
    pub limit: usize,
    /// Soft size target. Return fewer records rather than loading much more.
    pub max_bytes: usize,
    /// Map whose IDs every returned value must use.
    pub type_map: TypeMap,
}

#[derive(Clone, Debug)]
pub struct OlderPage {
    /// Head revision seen by the same read transaction as `records`.
    pub revision: Revision,
    /// Records in descending key byte order.
    pub records: Vec<StoredRecord>,
    /// Whether records with smaller keys follow the last one.
    pub more: bool,
}

/// A replica's claim that it durably stored its requested types up to `revision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acknowledgement {
    pub scope: String,
    pub peer: Peer,
    pub generation: String,
    /// Identifies one local database, not a connection or a user.
    pub replica: String,
    /// Types the replica stores completely. It leaves out types of which the
    /// client only keeps recent records, because it never stored the others.
    pub types: Vec<String>,
    pub revision: Revision,
}

/// What a client wants to do with a record.
#[derive(Clone, Debug, PartialEq)]
pub enum WriteAction {
    Set(DataValue),
    Delete,
}

/// One write a client queued, possibly while it was offline.
#[derive(Clone, Debug)]
pub struct WriteRequest {
    pub scope: String,
    pub peer: Peer,
    pub generation: String,
    /// Identifies the write across retries and connections.
    pub mutation: String,
    /// `DataType` name from [`SyncStore::writable`].
    pub data_type: String,
    pub key: String,
    pub action: WriteAction,
    /// Reject the write as [`WriteOutcome::Conflict`] when the record changed
    /// after this revision. Without it, the last commit wins.
    pub base: Option<Revision>,
    /// Map whose IDs the value uses.
    pub type_map: TypeMap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The revision that recorded this write, also when it is a retry.
    Applied(Revision),
    /// The record changed after [`WriteRequest::base`].
    Conflict,
    /// A final refusal with a reason for the client application.
    Rejected(String),
}

/// Append a change to the log inside the application's own transaction.
///
/// `Tx` is whatever the application's driver uses, so data and log commit or
/// roll back together. An async driver can return a future as `Output`.
pub trait RecordChange<Tx> {
    type Output;

    /// Assign the scope's next revision and store the change under it.
    ///
    /// Revisions must be contiguous and become visible in order.
    fn record_change(&self, transaction: Tx, change: Change) -> Self::Output;
}

/// Reads and acknowledgements on the application's own tables.
pub trait SyncStore: Send + Sync + 'static {
    type Error: std::fmt::Display + Send;

    /// Decide whether a peer may read a scope. Called around every read.
    fn authorize(
        &self,
        peer: &Peer,
        scope: &str,
    ) -> impl Future<Output = Result<Option<Access>, Self::Error>> + Send;

    fn bounds(&self, scope: &str) -> impl Future<Output = Result<LogBounds, Self::Error>> + Send;

    /// Read bounds and changes in one read transaction.
    fn changes(
        &self,
        request: ChangeRequest,
    ) -> impl Future<Output = Result<ChangePage, Self::Error>> + Send;

    /// Read the head and records in one read transaction.
    fn snapshot(
        &self,
        request: SnapshotRequest,
    ) -> impl Future<Output = Result<SnapshotPage, Self::Error>> + Send;

    /// `DataType` names whose records clients may load newest first instead of
    /// completely. Their keys must sort by age. The default allows none.
    fn windowed(&self) -> &[&str] {
        &[]
    }

    /// Read the head and records before a key in one read transaction.
    /// Required for [`windowed`](Self::windowed) types.
    fn older(
        &self,
        _request: OlderRequest,
    ) -> impl Future<Output = Result<OlderPage, Self::Error>> + Send {
        // An empty page with more records is reported as a broken contract.
        async {
            Ok(OlderPage {
                revision: 0,
                records: Vec::new(),
                more: true,
            })
        }
    }

    /// Store an acknowledgement durably. It may repeat and must never lower a
    /// replica's stored revision.
    fn acknowledge(
        &self,
        acknowledgement: &Acknowledgement,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// `DataType` names that clients may write. The default allows none.
    fn writable(&self) -> &[&str] {
        &[]
    }

    /// Validate, authorize and apply a client write in one transaction.
    ///
    /// Store [`WriteRequest::mutation`] with the revision in that same
    /// transaction. When it is already stored, return the stored revision and
    /// change nothing. An error makes the client retry the same mutation.
    fn write(
        &self,
        _request: WriteRequest,
    ) -> impl Future<Output = Result<WriteOutcome, Self::Error>> + Send {
        async { Ok(WriteOutcome::Rejected("read_only".into())) }
    }

    /// Runs after an acknowledgement was stored, for example to prune data that
    /// every replica has. It may repeat, or be skipped by a crash.
    fn acknowledged(&self, _acknowledgement: &Acknowledgement) -> impl Future<Output = ()> + Send {
        async {}
    }
}
