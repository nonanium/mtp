# Storage sync

Storage sync copies server-authoritative records from a Rust application into
[offline storage](./STORAGE.md). It is read-only for clients: `set` and `delete`
on a synced definition stay local.

The application owns its tables, SQL and migrations. MTP owns the protocol and
depends on no database driver. The
[reference application](../tests/fixtures/example/storage-sync/src/store.rs)
implements every hook on its own SQLite database.

## Scopes and revisions

A scope is a name the application chooses, such as `account:42` or `room:7`. It
is the unit of access and has one ordered log. Each change has its own revision,
starting at 1 without gaps. Records are addressed by `DataType` name and key;
variables use an empty key. Keep an address in one scope only, because scopes
share the client's storage.

## Server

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
| `acknowledge` | Durably store what a replica has. |
| `acknowledged` | Optional callback afterwards, for example to prune or compact. |

`changes` and `snapshot` must each use one read transaction. MTP checks ordering,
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

### Access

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

### Deleted and pruned

`Deleted` removes the record from clients. `Pruned` means that the server dropped
its copy after delivery, and clients keep theirs.

**A snapshot must return a `Pruned` marker for every pruned record that was not
deleted.** A record missing from a snapshot counts as deleted. Keep the address
and discard only the value.

### Compaction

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

### Values

Values use the negotiated type map. When a build supports several protocol
versions and values contain containers, encode them for `request.type_map`.
Encrypted and signed values are forwarded without being opened.

## Client

```ts
import { clearSync, sync } from "mtp/sync";

const messages = collection("Message", messageSchema);
const db = new MTPDatabase({ scope: "app:account-42" });
const room = sync(client, db, { scope: "room:7", definitions: [messages] });

room.status.subscribe(() => console.log(room.status.getSnapshot()));
const stop = db.observe(messages).subscribe(render);
```

`sync` follows the client's connection and resumes after each reconnect. It does
not connect by itself. Synced records use the normal reads, observers,
migrations, indexes and encryption at rest.

| Status | Meaning |
| --- | --- |
| `offline` | The client is not connected. |
| `unsupported` | The connected server does not offer sync. |
| `syncing` | A snapshot or missed changes are being stored. |
| `live` | Everything the server announced is stored. |
| `error` | Something failed. It is retried after 1 to 60 seconds. |
| `ended` | Access was refused, the identity changed, or `close()` was called. |

After `unauthorized` or `identity_changed`, stored records remain. Remove them
with `clearSync(db, scope)`. Await `close()` before closing the database.

- Definitions must be `cache` or `durable` and use a name from the type map.
  Names from `local_types` and ephemeral definitions are rejected.
- Every record passes the definition's schema. A rejected record stops progress
  with `error` rather than leaving a gap.
- A top-level encrypted or signed value is stored as serialized bytes, so its
  schema should accept a `Uint8Array`. A signed value nested in a container
  loses its signature when it is decoded.
- Changing the set of definition types starts a new snapshot. So does
  `clearCache()` when one of the definitions is `cache`. It does not erase the
  stored identity or ownership of durable records. Use the same definition set
  in all tabs sharing a database and sync scope. Records of a type that is no
  longer listed stay until `clearSync`.
- Records written locally are overwritten by a synced record with the same
  address, but never deleted by sync.
- A fallback snapshot is applied page by page. Records deleted meanwhile
  disappear when it completes.
- Several tabs can sync the same scope into one database.

Progress is stored by scope and type name. Changing numeric IDs, the protocol
version or the dictionary fingerprint keeps synced data.

## Protocol

Sync requires the `sync/1` [capability](./CONNECTOR.md#capabilities). Peers
without it connect as before and never receive a sync frame.

All frames use the reserved `StorageSync` communication type. Their `Content` is
an array that starts with an operation and a subscription number chosen by the
client. Receivers ignore trailing elements.

| Client request | Fields |
| --- | --- |
| `subscribe` | scope, replica, types, generation or null, revision or null, maximum frame size |
| `snapshot` | base revision or null, last type or null, last key or null |
| `changes` | revision to continue after |
| `acknowledge` | committed revision |
| `unsubscribe` | |

| Server message | Fields |
| --- | --- |
| `subscribed` | generation, head |
| `snapshot` | base revision, whether it is complete, records |
| `changes` | requested revision, last included revision, head, records |
| `acknowledged` | revision |
| `unsubscribed` | |
| `unavailable` | reason |
| `changed` (notification) | head |
| `ended` (notification) | reason |

A record is `[type, key, value]`. The value is the serialized `DataValue` as
bytes, null for a deleted record, or the string `pruned`.

Reasons are `unauthorized`, `identity_changed`, `snapshot_required`,
`invalid_request`, `unknown_subscription`, `retryable` and `capacity`.
`invalid_request` also covers a type that is missing from the negotiated type map
and a client whose `maxMessageSize` cannot hold the largest record.

The client requests one page at a time and orders by revision, so frames may
arrive in any order. A notification only announces a head and is not repeated
until the client has asked for changes. For each page, the client commits records
and cursor in one storage transaction. It acknowledges afterwards. A subscription
with a stored cursor repeats its acknowledgement, which covers a crash in
between.

A snapshot's first page fixes its base revision. Later pages may show newer
records. The client then applies every change after the base, so the result is
consistent without holding a database snapshot open, and an interrupted snapshot
continues where it stopped. To guarantee completion under sustained writes,
keep changes newer than the base until the client can catch up.

`SyncLimits` bounds subscriptions per connection (64), records per page (128),
bytes per page (512 KiB) and bytes per record (1 MiB).
