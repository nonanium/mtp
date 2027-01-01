//! The application side of storage sync: its tables, SQL, and access rules.

use crate::schema;
use mtp::codec::DataValue;
use mtp::sync::{
    Access, Acknowledgement, Change, ChangePage, ChangeRequest, LogBounds, LoggedChange,
    LoggedState, OlderPage, OlderRequest, Peer, RecordChange, RecordState, Revision, SnapshotPage,
    SnapshotRequest, SnapshotState, StoredRecord, SyncStore, WriteAction, WriteOutcome,
    WriteRequest,
};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, Rows, Transaction, params, params_from_iter};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Replicas that stay away longer no longer hold back compaction.
const REPLICA_TTL_SECONDS: i64 = 90 * 24 * 60 * 60;

/// The peer column value that grants access to everyone.
pub(crate) const ANYONE: u64 = 0;

/// Clients may write these types. Everything else stays read-only.
const WRITABLE: &[&str] = &["ExampleText", "Note"];

/// Clients may load these types newest first. Their keys start with the creation time.
const WINDOWED: &[&str] = &["Note"];

/// Only the server knows this limit, so clients learn about it from a rejection.
const MAX_NOTES: i64 = 1000;

const SCHEMA: &str = "
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;

    -- A NULL value means that the server pruned its copy after delivery.
    CREATE TABLE IF NOT EXISTS records (
        scope TEXT NOT NULL,
        type TEXT NOT NULL,
        key TEXT NOT NULL,
        value BLOB,
        PRIMARY KEY (scope, type, key)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS heads (
        scope TEXT PRIMARY KEY,
        oldest INTEGER NOT NULL,
        head INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS changes (
        scope TEXT NOT NULL,
        revision INTEGER NOT NULL,
        type TEXT NOT NULL,
        key TEXT NOT NULL,
        PRIMARY KEY (scope, revision)
    ) WITHOUT ROWID;

    -- The last time every record was set or deleted. Unlike the log, it is never
    -- compacted, so outdated writes and missed values stay detectable.
    CREATE TABLE IF NOT EXISTS revisions (
        scope TEXT NOT NULL,
        type TEXT NOT NULL,
        key TEXT NOT NULL,
        revision INTEGER NOT NULL,
        PRIMARY KEY (scope, type, key)
    ) WITHOUT ROWID;

    -- Applied client writes. A client may retry after any time offline, so a
    -- deleted entry could let an old write apply again.
    CREATE TABLE IF NOT EXISTS mutations (
        scope TEXT NOT NULL,
        id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        PRIMARY KEY (scope, id)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS acknowledgements (
        scope TEXT NOT NULL,
        replica TEXT NOT NULL,
        revision INTEGER NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (scope, replica)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS access (
        scope TEXT NOT NULL,
        client_id TEXT NOT NULL,
        generation TEXT NOT NULL,
        PRIMARY KEY (scope, client_id)
    ) WITHOUT ROWID;
";

#[derive(Clone)]
pub(crate) struct Store {
    connection: Arc<Mutex<Connection>>,
}

impl Store {
    pub(crate) fn open(path: &str) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Run blocking SQLite work in one transaction, off the async threads.
    pub(crate) async fn transaction<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T> + Send + 'static,
    ) -> rusqlite::Result<T> {
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = connection.lock().unwrap_or_else(PoisonError::into_inner);
            let transaction = connection.transaction()?;
            let result = work(&transaction)?;
            transaction.commit()?;
            Ok(result)
        })
        .await
        .expect("database task panicked")
    }

    /// Let everyone use a scope of a new database. Later starts keep its access rules.
    pub(crate) async fn open_to_everyone(&self, scope: &'static str) -> rusqlite::Result<()> {
        self.transaction(move |transaction| {
            let version: i64 =
                transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if version > 0 {
                return Ok(());
            }
            transaction.execute_batch("PRAGMA user_version = 1")?;
            transaction.execute(
                "INSERT INTO access (scope, client_id, generation)
                 SELECT ?1, ?2, '1'
                 WHERE NOT EXISTS (SELECT 1 FROM access)
                   AND NOT EXISTS (SELECT 1 FROM heads)",
                params![scope, ANYONE.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    /// Allow a client to read a scope. A new generation cuts off older copies.
    pub(crate) async fn grant(
        &self,
        scope: String,
        client_id: u64,
        generation: String,
    ) -> rusqlite::Result<()> {
        self.transaction(move |transaction| {
            transaction.execute(
                "INSERT OR REPLACE INTO access (scope, client_id, generation) VALUES (?1, ?2, ?3)",
                params![scope, client_id.to_string(), generation],
            )?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn revoke(&self, scope: String, client_id: u64) -> rusqlite::Result<()> {
        self.transaction(move |transaction| {
            transaction.execute(
                "DELETE FROM access WHERE scope = ?1 AND client_id = ?2",
                params![scope, client_id.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    /// Drop the whole log of a scope, so clients that are behind need a snapshot.
    pub(crate) async fn compact(&self, scope: String) -> rusqlite::Result<()> {
        self.transaction(move |transaction| {
            let head = bounds(transaction, &scope)?.head;
            discard_changes(transaction, &scope, head)
        })
        .await
    }
}

fn revision(value: Revision) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn bounds(transaction: &Transaction<'_>, scope: &str) -> rusqlite::Result<LogBounds> {
    let bounds = transaction
        .query_row(
            "SELECT oldest, head FROM heads WHERE scope = ?1",
            [scope],
            |row| {
                Ok(LogBounds {
                    oldest: row.get::<_, i64>(0)?.cast_unsigned(),
                    head: row.get::<_, i64>(1)?.cast_unsigned(),
                })
            },
        )
        .optional()?;
    Ok(bounds.unwrap_or(LogBounds { oldest: 1, head: 0 }))
}

fn access(
    transaction: &Transaction<'_>,
    peer: &Peer,
    scope: &str,
) -> rusqlite::Result<Option<Access>> {
    // An ID that was never proven must not unlock someone else's grant.
    let client_id = if peer.authenticated {
        peer.client_id
    } else {
        ANYONE
    };
    transaction
        .query_row(
            "SELECT generation FROM access WHERE scope = ?1 AND client_id IN (?2, ?3)
             ORDER BY client_id = ?3 LIMIT 1",
            params![scope, client_id.to_string(), ANYONE.to_string()],
            |row| {
                Ok(Access {
                    generation: row.get(0)?,
                })
            },
        )
        .optional()
}

fn discard_changes(
    transaction: &Transaction<'_>,
    scope: &str,
    through: Revision,
) -> rusqlite::Result<()> {
    transaction.execute(
        "DELETE FROM changes WHERE scope = ?1 AND revision <= ?2",
        params![scope, revision(through)],
    )?;
    transaction.execute(
        "UPDATE heads SET oldest = MAX(oldest, ?2) WHERE scope = ?1",
        params![scope, revision(through + 1)],
    )?;
    Ok(())
}

fn other_notes(transaction: &Transaction<'_>, scope: &str, key: &str) -> rusqlite::Result<i64> {
    transaction.query_row(
        "SELECT COUNT(*) FROM records WHERE scope = ?1 AND type = 'Note' AND key <> ?2",
        params![scope, key],
        |row| row.get(0),
    )
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs().cast_signed())
}

// This build has one protocol version, so stored field IDs fit every type map.
fn decode(bytes: &[u8]) -> rusqlite::Result<DataValue> {
    DataValue::try_from_bytes(bytes).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}

/// Read a record from `type, key, value, revision`, and the size of its value.
fn stored_record(row: &Row<'_>) -> rusqlite::Result<(StoredRecord, usize)> {
    let value: Option<Vec<u8>> = row.get(2)?;
    let size = value.as_ref().map_or(0, Vec::len);
    let value_revision = row.get::<_, i64>(3)?.cast_unsigned();
    let record = StoredRecord {
        data_type: row.get(0)?,
        key: row.get(1)?,
        state: match value {
            Some(value) => SnapshotState::Present(decode(&value)?, value_revision),
            None => SnapshotState::Pruned(value_revision),
        },
    };
    Ok((record, size))
}

/// Collect records until a limit is reached. Returns whether more follow.
fn page(
    mut rows: Rows<'_>,
    limit: usize,
    max_bytes: usize,
) -> rusqlite::Result<(Vec<StoredRecord>, bool)> {
    let mut records = Vec::new();
    let mut total = 0;
    while let Some(row) = rows.next()? {
        if records.len() >= limit || total >= max_bytes {
            return Ok((records, true));
        }
        let (record, size) = stored_record(row)?;
        total += size;
        records.push(record);
    }
    Ok((records, false))
}

impl RecordChange<&Transaction<'_>> for Store {
    type Output = rusqlite::Result<Revision>;

    fn record_change(&self, transaction: &Transaction<'_>, change: Change) -> Self::Output {
        let Change {
            scope,
            data_type,
            key,
            state,
        } = change;

        let pruned = matches!(state, RecordState::Pruned);
        match state {
            RecordState::Upsert(value) => {
                let bytes = value
                    .to_bytes()
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                transaction.execute(
                    "INSERT OR REPLACE INTO records (scope, type, key, value)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![scope, data_type, key, bytes],
                )?;
            }
            RecordState::Deleted => {
                transaction.execute(
                    "DELETE FROM records WHERE scope = ?1 AND type = ?2 AND key = ?3",
                    params![scope, data_type, key],
                )?;
            }
            RecordState::Pruned => {
                transaction.execute(
                    "UPDATE records SET value = NULL WHERE scope = ?1 AND type = ?2 AND key = ?3",
                    params![scope, data_type, key],
                )?;
            }
        }

        let head = transaction.query_row(
            "INSERT INTO heads (scope, oldest, head) VALUES (?1, 1, 1)
             ON CONFLICT (scope) DO UPDATE SET head = head + 1
             RETURNING head",
            [&scope],
            |row| row.get::<_, i64>(0),
        )?;
        transaction.execute(
            "INSERT INTO changes (scope, revision, type, key) VALUES (?1, ?2, ?3, ?4)",
            params![scope, head, data_type, key],
        )?;
        // Pruning does not change what the record's value is.
        if !pruned {
            transaction.execute(
                "INSERT OR REPLACE INTO revisions (scope, type, key, revision)
                 VALUES (?1, ?2, ?3, ?4)",
                params![scope, data_type, key, head],
            )?;
        }
        Ok(head.cast_unsigned())
    }
}

impl SyncStore for Store {
    type Error = rusqlite::Error;

    async fn authorize(&self, peer: &Peer, scope: &str) -> rusqlite::Result<Option<Access>> {
        let peer = peer.clone();
        let scope = scope.to_owned();
        self.transaction(move |transaction| access(transaction, &peer, &scope))
            .await
    }

    async fn bounds(&self, scope: &str) -> rusqlite::Result<LogBounds> {
        let scope = scope.to_owned();
        self.transaction(move |transaction| bounds(transaction, &scope))
            .await
    }

    async fn changes(&self, request: ChangeRequest) -> rusqlite::Result<ChangePage> {
        self.transaction(move |transaction| {
            let mut statement = transaction.prepare_cached(
                "SELECT changes.revision, changes.type, changes.key,
                        records.key IS NOT NULL, records.value, revisions.revision
                 FROM changes
                 LEFT JOIN records USING (scope, type, key)
                 LEFT JOIN revisions USING (scope, type, key)
                 WHERE changes.scope = ?1 AND changes.revision > ?2
                 ORDER BY changes.revision LIMIT ?3",
            )?;
            let mut rows = statement.query(params![
                request.scope,
                revision(request.after),
                i64::try_from(request.limit).unwrap_or(i64::MAX)
            ])?;

            let mut changes = Vec::new();
            let mut size = 0;
            while let Some(row) = rows.next()? {
                let exists: bool = row.get(3)?;
                let value: Option<Vec<u8>> = row.get(4)?;
                size += value.as_ref().map_or(0, Vec::len);
                let logged = row.get::<_, i64>(0)?;
                let value_revision = row.get::<_, Option<i64>>(5)?.unwrap_or(logged);
                let value_revision = value_revision.cast_unsigned();
                changes.push(LoggedChange {
                    revision: logged.cast_unsigned(),
                    data_type: row.get(1)?,
                    key: row.get(2)?,
                    state: match (exists, value) {
                        (false, _) => LoggedState::Deleted(value_revision),
                        (true, None) => LoggedState::Pruned(value_revision),
                        (true, Some(value)) => LoggedState::Upsert(decode(&value)?, value_revision),
                    },
                });
                if size >= request.max_bytes {
                    break;
                }
            }

            Ok(ChangePage {
                bounds: bounds(transaction, &request.scope)?,
                changes,
            })
        })
        .await
    }

    async fn snapshot(&self, request: SnapshotRequest) -> rusqlite::Result<SnapshotPage> {
        self.transaction(move |transaction| {
            let types = vec!["?"; request.types.len()].join(", ");
            let (after_type, after_key) = request.after.unwrap_or_default();
            let mut statement = transaction.prepare_cached(&format!(
                "SELECT type, key, value, revision
                 FROM records JOIN revisions USING (scope, type, key)
                 WHERE scope = ? AND (type, key) > (?, ?) AND type IN ({types})
                 ORDER BY type, key"
            ))?;
            let arguments = [request.scope.clone(), after_type, after_key]
                .into_iter()
                .chain(request.types)
                .map(Value::Text);
            let rows = statement.query(params_from_iter(arguments))?;
            let (records, more) = page(rows, request.limit, request.max_bytes)?;

            Ok(SnapshotPage {
                revision: bounds(transaction, &request.scope)?.head,
                records,
                more,
            })
        })
        .await
    }

    fn windowed(&self) -> &[&str] {
        WINDOWED
    }

    async fn older(&self, request: OlderRequest) -> rusqlite::Result<OlderPage> {
        self.transaction(move |transaction| {
            let before = request.before.as_ref().map_or("", |_| "AND key < ?");
            let mut statement = transaction.prepare_cached(&format!(
                "SELECT type, key, value, revision
                 FROM records JOIN revisions USING (scope, type, key)
                 WHERE scope = ? AND type = ? {before}
                 ORDER BY key DESC"
            ))?;
            let arguments = [request.scope.clone(), request.data_type]
                .into_iter()
                .chain(request.before);
            let rows = statement.query(params_from_iter(arguments))?;
            let (records, more) = page(rows, request.limit, request.max_bytes)?;

            Ok(OlderPage {
                revision: bounds(transaction, &request.scope)?.head,
                records,
                more,
            })
        })
        .await
    }

    fn writable(&self) -> &[&str] {
        WRITABLE
    }

    async fn write(&self, request: WriteRequest) -> rusqlite::Result<WriteOutcome> {
        let store = self.clone();
        self.transaction(move |transaction| {
            let WriteRequest {
                scope,
                mutation,
                data_type,
                key,
                ..
            } = request;

            // Access can change between MTP's own check and this transaction.
            if access(transaction, &request.peer, &scope)?
                .is_none_or(|access| access.generation != request.generation)
            {
                return Ok(WriteOutcome::Rejected("unauthorized".into()));
            }
            if !WRITABLE.contains(&data_type.as_str()) {
                return Ok(WriteOutcome::Rejected("read_only".into()));
            }
            let applied = transaction
                .query_row(
                    "SELECT revision FROM mutations WHERE scope = ?1 AND id = ?2",
                    params![scope, mutation],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if let Some(revision) = applied {
                return Ok(WriteOutcome::Applied(revision.cast_unsigned()));
            }

            if let Some(base) = request.base {
                let outdated = transaction
                    .query_row(
                        "SELECT 1 FROM revisions
                         WHERE scope = ?1 AND type = ?2 AND key = ?3 AND revision > ?4",
                        params![scope, data_type, key, revision(base)],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if outdated {
                    return Ok(WriteOutcome::Conflict);
                }
            }
            let state = match request.action {
                WriteAction::Delete => RecordState::Deleted,
                WriteAction::Set(value) => {
                    if let Err(reason) =
                        schema::validate(&data_type, &key, &value, &request.type_map)
                    {
                        return Ok(WriteOutcome::Rejected(reason.into()));
                    }
                    if data_type == "Note" && other_notes(transaction, &scope, &key)? >= MAX_NOTES {
                        return Ok(WriteOutcome::Rejected(format!(
                            "at most {MAX_NOTES} notes are allowed"
                        )));
                    }
                    RecordState::Upsert(value)
                }
            };

            let revision = store.record_change(
                transaction,
                Change {
                    scope: scope.clone(),
                    data_type,
                    key,
                    state,
                },
            )?;
            transaction.execute(
                "INSERT INTO mutations (scope, id, revision) VALUES (?1, ?2, ?3)",
                params![scope, mutation, revision.cast_signed()],
            )?;
            Ok(WriteOutcome::Applied(revision))
        })
        .await
    }

    async fn acknowledge(&self, acknowledgement: &Acknowledgement) -> rusqlite::Result<()> {
        let Acknowledgement {
            scope,
            replica,
            revision: acknowledged,
            ..
        } = acknowledgement.clone();
        self.transaction(move |transaction| {
            transaction.execute(
                "INSERT INTO acknowledgements (scope, replica, revision, seen_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (scope, replica) DO UPDATE SET
                    revision = MAX(revision, excluded.revision), seen_at = excluded.seen_at",
                params![scope, replica, revision(acknowledged), now()],
            )?;
            Ok(())
        })
        .await
    }

    /// Discard changes that every recently seen replica has stored.
    async fn acknowledged(&self, acknowledgement: &Acknowledgement) {
        let scope = acknowledgement.scope.clone();
        let result = self
            .transaction(move |transaction| {
                transaction.execute(
                    "DELETE FROM acknowledgements WHERE scope = ?1 AND seen_at < ?2",
                    params![scope, now() - REPLICA_TTL_SECONDS],
                )?;
                let delivered: Option<i64> = transaction.query_row(
                    "SELECT MIN(revision) FROM acknowledgements WHERE scope = ?1",
                    [&scope],
                    |row| row.get(0),
                )?;
                match delivered {
                    Some(delivered) => {
                        discard_changes(transaction, &scope, delivered.cast_unsigned())
                    }
                    None => Ok(()),
                }
            })
            .await;
        if let Err(error) = result {
            eprintln!("Could not compact {}: {error}", acknowledgement.scope);
        }
    }
}
