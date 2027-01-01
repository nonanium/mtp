# Rust database hooks

A Rust application serves [storage sync](./SYNC.md) from its own database. The
application owns its tables, SQL and migrations. MTP owns the protocol and
depends on no database driver. The
[reference application](../tests/fixtures/example/storage-sync/src/store.rs)
implements every hook on its own SQLite database.

A new application needs its own type map and these hooks. Nothing in MTP itself
has to change.

## Scopes and revisions

A scope is a name the application chooses, such as `account:42` or `room:7`. It
is the unit of access and has one ordered log. Each change has its own revision,
starting at 1 without gaps. Records are addressed by `DataType` name and key;
variables use an empty key. Keep an address in one scope only, because scopes
share the client's storage.

## Hooks

Enable the `sync` feature with `host` or `web-server`, then implement two traits.

`RecordChange<Tx>` appends a change to the log. `Tx` is the application's own
transaction type, so data and log commit together. Assign revisions so that they
become visible in order: concurrent writers of one scope must serialize.

`SyncStore` reads the database:

| Hook | Purpose |
| --- | --- |
| `authorize` | Return `Access` when the peer may read the scope. |
| `bounds` | Oldest revision in the log and the head. |
| `changes` | Changes after a revision, unfiltered and without gaps. |
| `snapshot` | Current records after a position, ordered by type and key. |
| `windowed` | Optional list of `DataType` names that clients may load [newest first](#windows). Empty by default. |
| `older` | Records of one type before a key, in descending key order. Required for `windowed` types. |
| `acknowledge` | Durably store what a replica has. |
| `acknowledged` | Optional callback afterwards, for example to prune or compact. |
| `writable` | Optional list of `DataType` names that clients may write. Empty by default. |
| `write` | Validate, authorize and apply one client write. Required for `writable` types. |

`changes`, `snapshot` and `older` must each use one read transaction. MTP checks ordering,
gaps and sizes, and reports a broken contract as a retryable failure.

```rust
let sync = SyncServer::new(Store::open("app.db")?);
let config = HostConfig::new(ip, port, cert, key).with_sync(sync.clone());

let transaction = connection.transaction()?;
update_other_tables(&transaction)?;
sync.record(&transaction, Change {
    scope: "room:7".into(),
    data_type: "Message".into(),
    key: message_id,
    state: RecordState::Upsert(value),
})??;
transaction.commit()?;
sync.notify("room:7");
```

Call `notify` after the commit, and after an access change. A change committed
without it, such as by another process, is noticed within
`SyncLimits::recheck_interval` (60 seconds).

Sync frames are served inside `MTPConnection::receive`, so keep calling it while
the connection is open. The application never sees them.

## Access

MTP calls `authorize` before each read and again before sending the result.
Returning `None` ends the subscription. A revocation does not recall data the
host already handed to the transport. If acknowledgement can trigger destructive
retention, recheck access and generation inside the application transaction that
releases the data. `Peer::client_id` is only proven when `Peer::authenticated` is
true.

`Access::generation` identifies whose copy this is, for example an account ID
plus a reset counter. A different generation ends the subscription instead of
mixing two identities. Change it as well after restoring a database backup,
because reused revisions cannot be detected.

## Accepting writes

A client's declarations are never trusted. MTP refuses writes to types outside
`writable`, whatever the client declares, and your hook decides about the rest.

`write` decides about every client write. Do all of this in one transaction:

1. Check that the peer may write. MTP checks `authorize` and the generation
   first, but access can change before your transaction starts.
2. Look up `request.mutation` in the scope. If it is stored, return
   `Applied` with the revision stored next to it and change nothing.
3. If `request.base` is set and the record was set or deleted after that
   revision, return `Conflict`. Keep that revision per record, including deleted
   ones, because the log can be compacted.
4. Validate the value. Return `Rejected` with a reason to refuse it for good.
5. Apply the change with `record_change` and store the mutation ID with its
   revision. Return `Applied`.

An `Err` means that the outcome is unknown. The client sends the same mutation
again. MTP notifies the scope's subscribers after `Applied`.

A retry can arrive after any time offline. **Deleting a stored mutation ID lets
that write apply a second time**, so keep them. Look them up by scope and ID, not
by client ID, because a client can register again.

Without `base`, the server decides by commit order: the last write to commit
wins. The [reference application](../tests/fixtures/example/storage-sync/src/store.rs)
shows a complete hook.

## Windows

List a type in `windowed` to let clients keep only its
[newest records](./SYNC.md#load-older-records-on-demand) and load older ones on
demand. Its keys must sort by age. Validate that for client writes, because a key
with a wrong time appears in the wrong place.

`older` returns up to `limit` records with a key smaller than `before`, or the
newest ones without it, from the largest key down. Compare keys by bytes, like
SQLite's default collation. Include `Pruned` markers as in a snapshot. MTP checks
access before and after each page, as for every read.

Clients without a window for the type still get all of it in the snapshot.
`Acknowledgement::types` leaves out windowed types, because such a client never
stored the older records. Do not prune them on its word.

## Deleted and pruned

`Deleted` removes the record from clients. `Pruned` means that the server dropped
its copy after delivery, and clients keep theirs.

`changes` and `snapshot` return `Pruned` with the revision that recorded the
dropped value, not the one that pruned it. A client that never received that
value cannot get it anymore. It keeps its older copy and shows it as `cached`,
never as `synced`. To avoid that, prune only what every replica acknowledged, and
only types in `Acknowledgement::types`.
Pruning is not a change to the value, so it must not outdate a write's `base`.

**A snapshot must return a `Pruned` marker for every pruned record that was not
deleted.** A record missing from a snapshot counts as deleted. Keep the address
and discard only the value.

## Compaction

The log can be shortened at any time by raising `LogBounds::oldest`. Clients that
are further behind get a snapshot. To avoid that, discard only what every active
replica acknowledged, and forget replicas that stay away for too long. A replica
is one local database, not a connection or a user.

Use `Acknowledgement::peer` to decide whether an acknowledgement may release
data. Acknowledgements are client claims, not proof of receipt: a client can
claim a cursor on subscribe. Bind replica eligibility to authenticated peers,
and use `Acknowledgement::types` when deciding which values to prune. If a
change hook projects current state rather than the historical value, an
acknowledgement of an older revision does not prove receipt of its newer value.

## Values

Values use the negotiated type map. When a build supports several protocol
versions and values contain containers, encode them for `request.type_map`.
Encrypted and signed values are forwarded without being opened.

Numbers from TypeScript arrive as `UnsignedNumber` if they are whole and not
negative, as `SignedNumber` if they are negative, and otherwise as `Float`.

## Keep Rust and TypeScript schemas compatible

Type maps name types and fields but do not describe values. TypeScript accepts
any schema library, and Rust must validate on its own because it cannot trust
clients. MTP therefore generates neither side. Share conformance cases instead:
one JSON file that the tests of both sides run.

Each case has the value, the bytes TypeScript encodes for it, and whether it is
valid:

```json
{
  "name": "an empty note",
  "type": "Note",
  "key": "a",
  "value": { "Id": "a", "Content": "", "CreatedAt": 1767225600000 },
  "bytes": "0900030001...",
  "valid": false
}
```

- TypeScript checks that the schema agrees with `valid`, and that
  `encodeMTPDataValue(value)` from `mtp` returns `bytes`. Run it with bindings
  generated from the app's type map.
- Rust decodes `bytes`, and checks that its validation agrees with `valid`.

Cover every limit from both sides. Lengths are an easy mistake: Zod counts code
points since 4.5 and UTF-16 units before, `String.length` counts UTF-16 units,
and Rust's `len` counts bytes.

The example has [cases](../tests/fixtures/example/storage-app/schema-cases.json)
with their [TypeScript](../tests/js/storage-conformance.mjs) and
[Rust](../tests/fixtures/example/storage-sync/src/schema.rs) tests. Field IDs are
part of the bytes, so generate them again after changing an ID in the type map.
