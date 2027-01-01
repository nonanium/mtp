use crate::hooks::{Change, Peer, RecordChange, RecordState, SyncStore};
use crate::session::{Session, SyncSender, SyncService, SyncSession, Watcher};
use mtp_codec::{CodecError, DataType, EncodeLimits, TypeMap, capabilities};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Bounds on what one connection can make the server hold or read.
#[derive(Clone, Copy, Debug)]
pub struct SyncLimits {
    pub max_subscriptions: usize,
    pub page_records: usize,
    pub page_bytes: usize,
    /// Largest encoded value `record` and client writes accept.
    pub max_record_bytes: usize,
    /// How often idle subscriptions are authorized again and checked for
    /// changes that were committed without a `notify`.
    pub recheck_interval: Duration,
}

impl Default for SyncLimits {
    fn default() -> Self {
        Self {
            max_subscriptions: 64,
            page_records: 128,
            page_bytes: 512 * 1024,
            max_record_bytes: 1024 * 1024,
            recheck_interval: Duration::from_secs(60),
        }
    }
}

/// A change that clients could not apply. Nothing was recorded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidChange {
    #[error("scope must be 1 to 256 bytes without NUL")]
    Scope,
    #[error("{0} is not a DataType and cannot be synced")]
    LocalType(String),
    #[error("record key must be at most 1024 bytes without NUL")]
    Key,
    #[error("value cannot be encoded: {0}")]
    Value(CodecError),
}

/// Sessions watching one scope, by watcher address and subscription.
type ScopeWatchers = HashMap<(usize, u64), Arc<Watcher>>;

pub(crate) struct Inner<S> {
    pub store: S,
    pub limits: SyncLimits,
    watchers: Mutex<HashMap<String, ScopeWatchers>>,
}

impl<S> Inner<S> {
    pub(crate) fn watch(&self, scope: &str, subscription: u64, watcher: &Arc<Watcher>) {
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(scope.to_owned())
            .or_default()
            .insert((Arc::as_ptr(watcher).addr(), subscription), watcher.clone());
    }

    pub(crate) fn unwatch(&self, scope: &str, subscription: u64, watcher: &Arc<Watcher>) {
        let mut watchers = self.watchers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(scoped) = watchers.get_mut(scope) {
            scoped.remove(&(Arc::as_ptr(watcher).addr(), subscription));
            if scoped.is_empty() {
                watchers.remove(scope);
            }
        }
    }

    pub(crate) fn notify(&self, scope: &str) {
        let watchers = self.watchers.lock().unwrap_or_else(PoisonError::into_inner);
        for ((_, subscription), watcher) in watchers.get(scope).into_iter().flatten() {
            watcher.wake(*subscription);
        }
    }
}

/// Serves an application's [`SyncStore`] to every connected client.
///
/// Clones share one server. Pass one to `HostConfig::with_sync` and keep
/// another to record changes and notify clients.
pub struct SyncServer<S> {
    inner: Arc<Inner<S>>,
}

impl<S> Clone for SyncServer<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S: SyncStore> SyncServer<S> {
    pub fn new(store: S) -> Self {
        Self::with_limits(store, SyncLimits::default())
    }

    pub fn with_limits(store: S, limits: SyncLimits) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                limits,
                watchers: Mutex::default(),
            }),
        }
    }

    pub fn store(&self) -> &S {
        &self.inner.store
    }

    /// Validate a change and pass it to the store with the open transaction.
    ///
    /// Call [`notify`](Self::notify) once that transaction has committed.
    pub fn record<Tx>(&self, transaction: Tx, change: Change) -> Result<S::Output, InvalidChange>
    where
        S: RecordChange<Tx>,
    {
        if change.scope.is_empty() || change.scope.len() > 256 || change.scope.contains('\0') {
            return Err(InvalidChange::Scope);
        }
        if !crate::wire::valid_key(&change.key) {
            return Err(InvalidChange::Key);
        }
        if DataType::from_name(&change.data_type).is_none() {
            return Err(InvalidChange::LocalType(change.data_type));
        }
        if let RecordState::Upsert(value) = &change.state {
            value
                .validate_with_limits(EncodeLimits {
                    max_output_size: self.inner.limits.max_record_bytes,
                    ..EncodeLimits::default()
                })
                .map_err(InvalidChange::Value)?;
        }

        Ok(self.inner.store.record_change(transaction, change))
    }

    /// Wake every subscription of a scope after a commit or an access change.
    ///
    /// Each one is authorized again before it learns about new changes.
    pub fn notify(&self, scope: &str) {
        self.inner.notify(scope);
    }
}

impl<S: SyncStore> SyncService for SyncServer<S> {
    fn capabilities(&self) -> Vec<String> {
        let mut names = vec![capabilities::SYNC.to_owned()];
        if !self.inner.store.writable().is_empty() {
            names.push(capabilities::SYNC_WRITE.to_owned());
        }
        if !self.inner.store.windowed().is_empty() {
            names.push(capabilities::SYNC_WINDOW.to_owned());
        }
        names
    }

    fn open(
        &self,
        peer: Peer,
        type_map: TypeMap,
        max_message_size: u64,
        sender: SyncSender,
    ) -> SyncSession {
        Session::spawn(
            self.inner.clone(),
            peer,
            type_map,
            usize::try_from(max_message_size).unwrap_or(usize::MAX),
            sender,
        )
    }
}
