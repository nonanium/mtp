use crate::hooks::{
    Access, Acknowledgement, ChangeRequest, LogBounds, LoggedState, OlderRequest, Peer, Revision,
    SnapshotRequest, SnapshotState, StoredRecord, SyncStore, WriteAction, WriteOutcome,
    WriteRequest,
};
use crate::server::{Inner, SyncLimits};
use crate::wire::{self, Code, MAX_REVISION, Operation, Reply, Subscribe, Write};
use mtp_codec::{CommunicationValue, DataType, DataValue, DecodeLimits, TypeMap};
use mtp_common::CommunicationError;
use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use tokio::time::{MissedTickBehavior, interval_at, timeout};

const FRAME_QUEUE: usize = 128;
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_OVERHEAD: usize = 4096;

/// Sends one frame to the connected peer.
pub type SyncSender = Box<
    dyn Fn(
            CommunicationValue,
        ) -> Pin<Box<dyn Future<Output = Result<(), CommunicationError>> + Send>>
        + Send
        + Sync,
>;

/// The driver-independent side of a sync server that a host connects peers to.
pub trait SyncService: Send + Sync {
    /// Optional features to offer connecting peers.
    fn capabilities(&self) -> Vec<String> {
        vec![mtp_codec::capabilities::SYNC.into()]
    }

    fn open(
        &self,
        peer: Peer,
        type_map: TypeMap,
        max_message_size: u64,
        sender: SyncSender,
    ) -> SyncSession;
}

/// One connection's sync state. Dropping it ends every subscription.
pub struct SyncSession {
    write_enabled: bool,
    frames: mpsc::Sender<Request>,
    task: tokio::task::AbortHandle,
}

impl SyncSession {
    /// Allow writes only if the connection negotiated the write capability.
    pub fn with_writes(mut self, enabled: bool) -> Self {
        self.write_enabled = enabled;
        self
    }

    /// Queue a received `StorageSync` frame without blocking the receive loop.
    ///
    /// A full queue drops the frame, and the peer retries after its timeout.
    pub fn accept(&self, frame: CommunicationValue) {
        let Some(request) = frame.id() else { return };
        let Some((id, operation)) = wire::parse(&frame) else {
            return;
        };
        let operation = match operation {
            Some(Operation::Write(_)) if !self.write_enabled => None,
            other => other,
        };
        if self.frames.try_send((request, id, operation)).is_err() {
            tracing::debug!("dropping a sync frame: the session queue is full or closed");
        }
    }
}

impl Drop for SyncSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Request = (u32, u64, Option<Operation>);

/// Subscriptions of one connection that need another look.
#[derive(Default)]
pub(crate) struct Watcher {
    dirty: Mutex<BTreeSet<u64>>,
    notify: Notify,
}

impl Watcher {
    pub(crate) fn wake(&self, subscription: u64) {
        self.dirty
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(subscription);
        self.notify.notify_one();
    }

    fn forget(&self, subscription: u64) {
        self.dirty
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&subscription);
    }

    fn take(&self) -> BTreeSet<u64> {
        std::mem::take(&mut *self.dirty.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

struct Subscription {
    scope: String,
    replica: String,
    types: Vec<String>,
    /// The types among them that the client loads page by page.
    windowed: Vec<String>,
    generation: String,
    page_bytes: usize,
    /// Highest revision this client may acknowledge.
    deliverable: Revision,
    /// Set after `changed` was sent, until the client asks for changes.
    announced: bool,
    /// Latest head the client has been told about.
    head: Revision,
}

impl Subscription {
    /// Types that a snapshot covers and an acknowledgement speaks for.
    fn complete_types(&self) -> Vec<String> {
        self.types
            .iter()
            .filter(|name| !self.windowed.contains(name))
            .cloned()
            .collect()
    }
}

/// Why a request was not answered with data.
enum Failure {
    /// The subscription continues.
    Reject(Code),
    /// The subscription is over.
    End(Code),
}

pub(crate) struct Session<S: SyncStore> {
    inner: Arc<Inner<S>>,
    peer: Peer,
    type_map: TypeMap,
    max_message_size: usize,
    sender: SyncSender,
    watcher: Arc<Watcher>,
    subscriptions: HashMap<u64, Subscription>,
}

impl<S: SyncStore> Drop for Session<S> {
    fn drop(&mut self) {
        for (id, subscription) in &self.subscriptions {
            self.inner.unwatch(&subscription.scope, *id, &self.watcher);
        }
    }
}

fn retryable(error: impl std::fmt::Display) -> Failure {
    tracing::error!(%error, "sync store failed");
    Failure::Reject(Code::Retryable)
}

fn corrupt(detail: &str) -> Failure {
    retryable(format_args!("sync store broke its contract: {detail}"))
}

fn check_bounds(bounds: LogBounds) -> Result<LogBounds, Failure> {
    if bounds.head > MAX_REVISION || bounds.oldest == 0 || bounds.oldest > bounds.head + 1 {
        return Err(corrupt("invalid log bounds"));
    }
    Ok(bounds)
}

/// Whether every change after a revision can still be read.
fn continues(bounds: LogBounds, after: Revision) -> bool {
    after <= bounds.head && after + 1 >= bounds.oldest
}

fn check_record_revision(value: Revision, head: Revision) -> Result<(), Failure> {
    if value == 0 || value > head {
        return Err(corrupt("a record has an invalid revision"));
    }
    Ok(())
}

/// Fill a page up to its byte budget. The first record always fits.
struct Page {
    records: Vec<DataValue>,
    budget: usize,
    used: usize,
}

impl Page {
    fn new(budget: usize) -> Self {
        Self {
            records: Vec::new(),
            budget,
            used: 0,
        }
    }

    fn push(&mut self, record: DataValue, size: usize) -> bool {
        if !self.records.is_empty() && self.used + size > self.budget {
            return false;
        }
        self.used += size;
        self.records.push(record);
        true
    }

    /// Add stored records up to the limits. Returns whether some did not fit.
    fn fill(
        &mut self,
        records: Vec<StoredRecord>,
        head: Revision,
        limits: SyncLimits,
        mut check: impl FnMut(&StoredRecord) -> Result<(), Failure>,
    ) -> Result<bool, Failure> {
        for record in records {
            check(&record)?;
            let state = match record.state {
                SnapshotState::Present(value, revision) => LoggedState::Upsert(value, revision),
                SnapshotState::Pruned(revision) => LoggedState::Pruned(revision),
            };
            if let LoggedState::Upsert(_, revision) | LoggedState::Pruned(revision) = &state {
                check_record_revision(*revision, head)?;
            }
            if !wire::valid_key(&record.key) {
                return Err(corrupt("invalid record key"));
            }
            let (value, size) =
                wire::record(record.data_type, record.key, state, limits.max_record_bytes)
                    .map_err(retryable)?;
            if self.records.len() >= limits.page_records.max(1) || !self.push(value, size) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<S: SyncStore> Session<S> {
    pub(crate) fn spawn(
        inner: Arc<Inner<S>>,
        peer: Peer,
        type_map: TypeMap,
        max_message_size: usize,
        sender: SyncSender,
    ) -> SyncSession {
        let (frames, receiver) = mpsc::channel(FRAME_QUEUE);
        let session = Self {
            inner,
            peer,
            type_map,
            max_message_size,
            sender,
            watcher: Arc::default(),
            subscriptions: HashMap::new(),
        };
        SyncSession {
            write_enabled: false,
            frames,
            task: tokio::spawn(session.run(receiver)).abort_handle(),
        }
    }

    async fn run(mut self, mut frames: mpsc::Receiver<Request>) {
        let watcher = self.watcher.clone();
        let period = self
            .inner
            .limits
            .recheck_interval
            .max(Duration::from_millis(1));
        let mut recheck = interval_at(tokio::time::Instant::now() + period, period);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let result = tokio::select! {
                frame = frames.recv() => match frame {
                    Some(frame) => self.receive(frame).await,
                    None => return,
                },
                () = watcher.notify.notified() => {
                    for id in watcher.take() {
                        if let Err(error) = self.refresh(id).await {
                            tracing::debug!(%error, "sync notification failed");
                        }
                    }
                    Ok(())
                }
                _ = recheck.tick() => {
                    for id in self.subscriptions.keys() {
                        watcher.wake(*id);
                    }
                    Ok(())
                }
            };
            if let Err(error) = result {
                tracing::debug!(%error, "sync response failed");
            }
        }
    }

    async fn send(&self, frame: CommunicationValue) -> Result<(), CommunicationError> {
        match timeout(SEND_TIMEOUT, (self.sender)(frame)).await {
            Ok(result) => result,
            Err(_) => Err(CommunicationError::ConnectionLost),
        }
    }

    fn remove(&mut self, id: u64) {
        if let Some(subscription) = self.subscriptions.remove(&id) {
            self.inner.unwatch(&subscription.scope, id, &self.watcher);
            self.watcher.forget(id);
        }
    }

    async fn receive(
        &mut self,
        (request, id, operation): Request,
    ) -> Result<(), CommunicationError> {
        let type_map = self.type_map.clone();
        let reply = || Reply {
            type_map: &type_map,
            request: Some(request),
            subscription: id,
        };

        let mut acknowledged = None;
        let result = match operation {
            None => Err(Failure::Reject(Code::InvalidRequest)),
            Some(Operation::Unsubscribe) => {
                self.remove(id);
                Ok(reply().unsubscribed())
            }
            Some(Operation::Subscribe(subscribe)) => {
                self.subscribe(id, subscribe)
                    .await
                    .map(|(generation, head, stored)| {
                        acknowledged = stored;
                        reply().subscribed(&generation, head)
                    })
            }
            Some(Operation::Snapshot { base, after }) => self
                .snapshot(id, base, after)
                .await
                .map(|(base, complete, records)| reply().snapshot(base, complete, records)),
            Some(Operation::Older {
                data_type,
                before,
                limit,
            }) => self
                .older(id, data_type, before, limit)
                .await
                .map(|(head, complete, records)| reply().older(head, complete, records)),
            Some(Operation::Changes { after }) => self
                .changes(id, after)
                .await
                .map(|(through, head, records)| reply().changes(after, through, head, records)),
            Some(Operation::Acknowledge { revision }) => {
                self.acknowledge(id, revision).await.map(|stored| {
                    acknowledged = Some(stored);
                    reply().acknowledged(revision)
                })
            }
            Some(Operation::Write(write)) => {
                let mutation = write.mutation.clone();
                self.write(id, write)
                    .await
                    .map(|outcome| reply().written(mutation, outcome))
            }
        };

        let response = result.unwrap_or_else(|failure| {
            let code = match failure {
                Failure::Reject(code) => code,
                Failure::End(code) => {
                    self.remove(id);
                    code
                }
            };
            reply().unavailable(code)
        });
        let sent = self.send(response).await;
        if let Some(acknowledgement) = acknowledged {
            self.inner.store.acknowledged(&acknowledgement).await;
        }
        sent
    }

    /// Re-authorize a subscription and announce a head the client has not seen.
    async fn refresh(&mut self, id: u64) -> Result<(), CommunicationError> {
        let Some(subscription) = self.subscriptions.get(&id) else {
            return Ok(());
        };
        let type_map = self.type_map.clone();
        let notice = Reply {
            type_map: &type_map,
            request: None,
            subscription: id,
        };

        match self
            .authorize(&subscription.scope, &subscription.generation)
            .await
        {
            Ok(()) => {}
            Err(Failure::End(code)) => {
                self.remove(id);
                return self.send(notice.ended(code)).await;
            }
            Err(Failure::Reject(_)) => return Ok(()),
        }
        if subscription.announced {
            return Ok(());
        }

        let Ok(bounds) = self.bounds(&subscription.scope).await else {
            return Ok(());
        };
        if bounds.head == subscription.head {
            return Ok(());
        }
        match self
            .authorize(&subscription.scope, &subscription.generation)
            .await
        {
            Ok(()) => {}
            Err(Failure::End(code)) => {
                self.remove(id);
                return self.send(notice.ended(code)).await;
            }
            Err(Failure::Reject(_)) => return Ok(()),
        }
        self.send(notice.changed(bounds.head)).await?;
        if let Some(subscription) = self.subscriptions.get_mut(&id) {
            subscription.announced = true;
            subscription.head = bounds.head;
        }
        Ok(())
    }

    async fn access(&self, scope: &str) -> Result<Access, Failure> {
        self.inner
            .store
            .authorize(&self.peer, scope)
            .await
            .map_err(retryable)?
            .ok_or(Failure::End(Code::Unauthorized))
    }

    async fn authorize(&self, scope: &str, generation: &str) -> Result<(), Failure> {
        if self.access(scope).await?.generation != generation {
            return Err(Failure::End(Code::IdentityChanged));
        }
        Ok(())
    }

    fn subscription(&self, id: u64) -> Result<&Subscription, Failure> {
        self.subscriptions
            .get(&id)
            .ok_or(Failure::Reject(Code::UnknownSubscription))
    }

    async fn bounds(&self, scope: &str) -> Result<LogBounds, Failure> {
        self.inner
            .store
            .bounds(scope)
            .await
            .map_err(retryable)
            .and_then(check_bounds)
    }

    async fn subscribe(
        &mut self,
        id: u64,
        request: Subscribe,
    ) -> Result<(String, Revision, Option<Acknowledgement>), Failure> {
        self.remove(id);
        let limits = self.inner.limits;
        let max_bytes = request.max_bytes.min(self.max_message_size);
        let known_types = request.types.iter().all(|name| {
            DataType::from_name(name)
                .and_then(|data_type| data_type.try_to_id(&self.type_map))
                .is_some()
        });
        let windows = request.windowed.iter().all(|name| {
            request.types.contains(name) && self.inner.store.windowed().contains(&name.as_str())
        });
        if !known_types
            || !windows
            || max_bytes < limits.max_record_bytes.saturating_add(FRAME_OVERHEAD)
        {
            return Err(Failure::Reject(Code::InvalidRequest));
        }
        if self.subscriptions.len() >= limits.max_subscriptions {
            return Err(Failure::Reject(Code::Capacity));
        }

        let access = self.access(&request.scope).await?;
        if access.generation.is_empty()
            || access.generation.len() > 256
            || access.generation.contains('\0')
        {
            return Err(corrupt("invalid generation"));
        }
        if request
            .generation
            .is_some_and(|generation| generation != access.generation)
        {
            return Err(Failure::End(Code::IdentityChanged));
        }

        // Watch before reading the head, so a commit in between still wakes us.
        self.inner.watch(&request.scope, id, &self.watcher);
        self.subscriptions.insert(
            id,
            Subscription {
                scope: request.scope,
                replica: request.replica,
                types: request.types,
                windowed: request.windowed,
                generation: access.generation,
                page_bytes: limits.page_bytes.min(max_bytes - FRAME_OVERHEAD),
                deliverable: 0,
                announced: false,
                head: 0,
            },
        );
        self.open(id, request.revision)
            .await
            .inspect_err(|_| self.remove(id))
    }

    async fn open(
        &mut self,
        id: u64,
        cursor: Option<Revision>,
    ) -> Result<(String, Revision, Option<Acknowledgement>), Failure> {
        let scope = self.subscription(id)?.scope.clone();
        let head = self.bounds(&scope).await?.head;

        // The client committed this cursor, but its acknowledgement may be lost.
        let mut stored = None;
        if let Some(cursor) = cursor.filter(|cursor| (1..=head).contains(cursor)) {
            self.deliver(id, cursor);
            stored = Some(self.acknowledge(id, cursor).await?);
        }

        let generation = self.subscription(id)?.generation.clone();
        self.authorize(&scope, &generation).await?;
        if let Some(subscription) = self.subscriptions.get_mut(&id) {
            subscription.head = head;
        }
        Ok((generation, head, stored))
    }

    fn deliver(&mut self, id: u64, revision: Revision) {
        if let Some(subscription) = self.subscriptions.get_mut(&id) {
            subscription.deliverable = subscription.deliverable.max(revision);
        }
    }

    async fn snapshot(
        &mut self,
        id: u64,
        base: Option<Revision>,
        after: Option<(String, String)>,
    ) -> Result<(Revision, bool, Vec<DataValue>), Failure> {
        let subscription = self.subscription(id)?;
        if base.is_some() != after.is_some()
            || after
                .as_ref()
                .is_some_and(|(data_type, _)| !subscription.types.contains(data_type))
        {
            return Err(Failure::Reject(Code::InvalidRequest));
        }
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;
        if let Some(base) = base
            && !continues(self.bounds(&subscription.scope).await?, base)
        {
            return Err(Failure::Reject(Code::SnapshotRequired));
        }

        let types = subscription.complete_types();
        if types.is_empty() {
            // Nothing to copy, but the client still needs to know where to continue.
            let head = self.bounds(&subscription.scope).await?.head;
            self.authorize(&subscription.scope, &subscription.generation)
                .await?;
            let base = base.unwrap_or(head);
            self.deliver(id, base);
            return Ok((base, true, Vec::new()));
        }

        let page = self
            .inner
            .store
            .snapshot(SnapshotRequest {
                scope: subscription.scope.clone(),
                types: types.clone(),
                after: after.clone(),
                limit: self.inner.limits.page_records,
                max_bytes: subscription.page_bytes,
                type_map: self.type_map.clone(),
            })
            .await
            .map_err(retryable)?;
        if page.revision > MAX_REVISION {
            return Err(corrupt("revision out of range"));
        }
        let base = base.unwrap_or(page.revision);
        if page.revision < base {
            return Err(Failure::Reject(Code::SnapshotRequired));
        }

        let mut last = after;
        let mut filled = Page::new(subscription.page_bytes);
        let cut = filled.fill(page.records, page.revision, self.inner.limits, |record| {
            let position = (record.data_type.clone(), record.key.clone());
            if last.as_ref().is_some_and(|last| *last >= position) {
                return Err(corrupt("snapshot records are out of order"));
            }
            if !types.contains(&position.0) {
                return Err(corrupt("snapshot contains a type that was not requested"));
            }
            last = Some(position);
            Ok(())
        })?;
        let more = page.more || cut;
        if more && filled.records.is_empty() {
            return Err(corrupt("an empty snapshot page claims more records"));
        }

        self.authorize(&subscription.scope, &subscription.generation)
            .await?;
        if !more {
            self.deliver(id, base);
        }
        Ok((base, !more, filled.records))
    }

    /// Read the records of a windowed type before a key, newest first.
    ///
    /// The client applies changes it has not seen yet on top of them.
    async fn older(
        &self,
        id: u64,
        data_type: String,
        before: Option<String>,
        limit: usize,
    ) -> Result<(Revision, bool, Vec<DataValue>), Failure> {
        let subscription = self.subscription(id)?;
        if limit == 0 || !subscription.windowed.contains(&data_type) {
            return Err(Failure::Reject(Code::InvalidRequest));
        }
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;

        let limits = SyncLimits {
            page_records: limit.min(self.inner.limits.page_records.max(1)),
            ..self.inner.limits
        };
        let page = self
            .inner
            .store
            .older(OlderRequest {
                scope: subscription.scope.clone(),
                data_type: data_type.clone(),
                before: before.clone(),
                limit: limits.page_records,
                max_bytes: subscription.page_bytes,
                type_map: self.type_map.clone(),
            })
            .await
            .map_err(retryable)?;
        if page.revision > MAX_REVISION {
            return Err(corrupt("revision out of range"));
        }

        let mut last = before;
        let mut filled = Page::new(subscription.page_bytes);
        let cut = filled.fill(page.records, page.revision, limits, |record| {
            if record.data_type != data_type {
                return Err(corrupt("an older page contains another type"));
            }
            if last.as_ref().is_some_and(|last| *last <= record.key) {
                return Err(corrupt("older records are out of order"));
            }
            last = Some(record.key.clone());
            Ok(())
        })?;
        let more = page.more || cut;
        if more && filled.records.is_empty() {
            return Err(corrupt("an empty older page claims more records"));
        }

        self.authorize(&subscription.scope, &subscription.generation)
            .await?;
        Ok((page.revision, !more, filled.records))
    }

    async fn changes(
        &mut self,
        id: u64,
        after: Revision,
    ) -> Result<(Revision, Revision, Vec<DataValue>), Failure> {
        let subscription = self.subscription(id)?;
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;

        let page = self
            .inner
            .store
            .changes(ChangeRequest {
                scope: subscription.scope.clone(),
                after,
                limit: self.inner.limits.page_records,
                max_bytes: subscription.page_bytes,
                type_map: self.type_map.clone(),
            })
            .await
            .map_err(retryable)?;
        let bounds = check_bounds(page.bounds)?;
        if !continues(bounds, after) {
            return Err(Failure::Reject(Code::SnapshotRequired));
        }

        if after > subscription.deliverable {
            return Err(Failure::Reject(Code::InvalidRequest));
        }
        let mut through = after;
        let mut filled = Page::new(subscription.page_bytes);
        for change in page
            .changes
            .into_iter()
            .take(self.inner.limits.page_records.max(1))
        {
            if change.revision != through + 1 || change.revision > bounds.head {
                return Err(corrupt("change log has a gap"));
            }
            if subscription.types.contains(&change.data_type) {
                if !wire::valid_key(&change.key) {
                    return Err(corrupt("invalid change key"));
                }
                let revision = match &change.state {
                    LoggedState::Upsert(_, revision)
                    | LoggedState::Deleted(revision)
                    | LoggedState::Pruned(revision) => *revision,
                };
                check_record_revision(revision, bounds.head)?;
                let (value, size) = wire::record(
                    change.data_type,
                    change.key,
                    change.state,
                    self.inner.limits.max_record_bytes,
                )
                .map_err(retryable)?;
                if !filled.push(value, size) {
                    break;
                }
            }
            through = change.revision;
        }
        if through == after && after < bounds.head {
            return Err(corrupt("change page is empty before the head"));
        }

        self.authorize(&subscription.scope, &subscription.generation)
            .await?;
        self.deliver(id, through);
        if let Some(subscription) = self.subscriptions.get_mut(&id) {
            subscription.announced = false;
            subscription.head = bounds.head;
        }
        Ok((through, bounds.head, filled.records))
    }

    async fn acknowledge(
        &mut self,
        id: u64,
        revision: Revision,
    ) -> Result<Acknowledgement, Failure> {
        let subscription = self.subscription(id)?;
        if revision == 0 || revision > subscription.deliverable {
            return Err(Failure::Reject(Code::InvalidRequest));
        }
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;

        let acknowledgement = Acknowledgement {
            scope: subscription.scope.clone(),
            peer: self.peer.clone(),
            generation: subscription.generation.clone(),
            replica: subscription.replica.clone(),
            types: subscription.complete_types(),
            revision,
        };
        self.inner
            .store
            .acknowledge(&acknowledgement)
            .await
            .map_err(retryable)?;
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;
        Ok(acknowledgement)
    }

    async fn write(&self, id: u64, write: Write) -> Result<WriteOutcome, Failure> {
        let subscription = self.subscription(id)?;
        self.authorize(&subscription.scope, &subscription.generation)
            .await?;

        let store = &self.inner.store;
        let rejected = |reason: &str| Ok(WriteOutcome::Rejected(reason.into()));
        if !subscription.types.contains(&write.data_type)
            || !store.writable().contains(&write.data_type.as_str())
        {
            return rejected("read_only");
        }
        let action = match write.value {
            None => WriteAction::Delete,
            Some(bytes) if bytes.len() > self.inner.limits.max_record_bytes => {
                return rejected("too_large");
            }
            Some(bytes) => {
                // A small container needs far more memory than its encoded size.
                let limits = DecodeLimits {
                    max_blob_size: bytes.len(),
                    ..DecodeLimits::default()
                };
                match DataValue::try_from_bytes_with_limits(&bytes, limits) {
                    Ok(value) => WriteAction::Set(value),
                    Err(_) => return rejected("invalid_value"),
                }
            }
        };

        let outcome = store
            .write(WriteRequest {
                scope: subscription.scope.clone(),
                peer: self.peer.clone(),
                generation: subscription.generation.clone(),
                mutation: write.mutation,
                data_type: write.data_type,
                key: write.key,
                action,
                base: write.base,
                type_map: self.type_map.clone(),
            })
            .await
            .map_err(retryable)?;
        if let WriteOutcome::Applied(revision) = outcome {
            if revision == 0 || revision > MAX_REVISION {
                return Err(corrupt("invalid write revision"));
            }
            self.inner.notify(&subscription.scope);
        }
        Ok(outcome)
    }
}
