//! Server-authoritative storage sync for applications that own their database.
//!
//! Applications implement [`RecordChange`] and [`SyncStore`] on their own
//! tables. [`SyncServer`] owns the protocol: paging, ordering, authorization
//! checks, acknowledgements, client writes, and live notifications. This crate depends on no
//! database driver.

mod hooks;
mod server;
mod session;
mod wire;

pub use hooks::{
    Access, Acknowledgement, Change, ChangePage, ChangeRequest, LogBounds, LoggedChange,
    LoggedState, OlderPage, OlderRequest, Peer, RecordChange, RecordState, Revision, SnapshotPage,
    SnapshotRequest, SnapshotState, StoredRecord, SyncStore, WriteAction, WriteOutcome,
    WriteRequest,
};
pub use server::{InvalidChange, SyncLimits, SyncServer};
pub use session::{SyncSender, SyncService, SyncSession};
