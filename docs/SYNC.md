# Storage sync

Storage sync copies server-authoritative records from a Rust application into
[offline storage](./STORAGE.md). Clients can only read by default. An application
can allow [client writes](#client-writes) per `DataType`, including while offline.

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
| `writable` | Optional list of `DataType` names that clients may write. Empty by default. |
| `write` | Validate, authorize and apply one client write. Required for `writable` types. |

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

### Accepting writes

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

### Deleted and pruned

`Deleted` removes the record from clients. `Pruned` means that the server dropped
its copy after delivery, and clients keep theirs.

`changes` and `snapshot` return `Pruned` with the revision that recorded the
dropped value, not the one that pruned it. A client that never received that
value cannot get it anymore. It keeps its older copy and shows it as `cached`,
never as `synced`. To avoid that, prune only what every replica acknowledged.
Pruning is not a change to the value, so it must not outdate a write's `base`.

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
with `clearSync(db, scope)`, see [Logout](#logout-and-identity-changes). Await `close()` before closing the database.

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
- `db.set` and `db.delete` on a synced definition stay local. Such records are
  overwritten by a synced record with the same address, but never deleted by sync.
  An edit on top of an unsettled `room.set` or `room.delete` stays when that write
  is applied, rejected or discarded. A later `room.set`, `room.delete`, or
  synced value can replace it.
- A fallback snapshot is applied page by page. Records deleted meanwhile
  disappear when it completes.
- Several tabs can sync the same scope into one database.

Progress is stored by scope and type name. Changing numeric IDs, the protocol
version or the dictionary fingerprint keeps synced data.

## Client writes

```ts
const room = sync(client, db, {
  scope: "room:7",
  definitions: [messages, settings],
  writable: [messages],
});

await room.set(messages, "m1", { text: "Hello" });
await room.delete(messages, "m0", { rejectOutdated: true });

room.writes.subscribe(() => {
  for (const write of room.writes.getSnapshot().value ?? [])
    if (write.state === "rejected") showError(write.error, write.value);
});
```

`set` and `delete` show the change in all normal reads and observers and queue it
in the same storage transaction. They resolve once the write is stored on this
device, also while offline. Definitions outside `writable` throw.

Writes of a scope are sent one at a time in the order they were made, by one tab
at a time. They need the [Web Locks API](https://developer.mozilla.org/docs/Web/API/Web_Locks_API)
and a server that offers `sync-write/1`. Until then they stay queued. A write
keeps its ID for every attempt, so a lost response cannot apply it twice.

`room.recordState(messages, "m1")` observes one record:

| State | Meaning |
| --- | --- |
| `cached` | The copy is or may be outdated, or was only written locally. |
| `pending` | A write to the record has not settled, even if a local edit is shown. |
| `synced` | The copy is current. |
| `rejected` | A write was rejected and waits for your decision. |

`undefined` means that nothing is stored. `room.writes` lists the writes in order:

| State | Meaning |
| --- | --- |
| `pending` | Waiting to be sent or confirmed. |
| `blocked` | It cannot be sent. Later writes of the scope wait behind it. |
| `rejected` | The server refused it. If no later write or local edit is shown, the record returns to the server's value. |

Blocked and rejected writes have an `error` and stay stored, also across
restarts, until you call `room.retry(id)` or `room.discard(id)`. Retrying a
rejected write queues it as a new one at the end. Discarding a write that was
already sent does not undo it: if it reached the server, sync delivers it.

A rejection's `error` is the reason from your hook, `conflict`, or one of
`read_only`, `invalid_value` and `too_large`. A write is blocked when:

- the type map no longer has a name it uses, or a migration fails
- its definition is no longer in `writable`
- `identity_changed`: it was queued for another account
- `type_map_changed`: it is serialized and an ID in the type map changed
- `too_large`: it exceeds the client's `maxMessageSize`

Values are stored by name, so adding types or changing IDs does not affect
them. Blocked writes are checked again on each connection, so a fixed build sends
them without a retry.

- `rejectOutdated` refuses the write if the record changed on the server after
  the state this device had. Several queued writes to one record do not conflict
  with each other. Otherwise the last commit wins.
- `serialized` sends a `Uint8Array` that already is a serialized `DataValue`,
  such as a signed value, byte for byte.

### Custom senders

Use an outbox for messages that MTP must not encode itself, such as sealed
relays. It stores the exact bytes and sends them unchanged on every attempt, so
a signature is never made again.

```ts
import { outbox } from "mtp/sync";

const relays = outbox(client, db, {
  name: "relays",
  async send({ bytes }) {
    const { type } = await client.requestPrepared(bytes);
    if (type === "ErrorInvalidData") return { rejected: type };
    if (type !== "Success") throw new Error(`Unknown outcome: ${type}`);
  },
});
await relays.add(preparedFrame, { metadata: { chat: 7 } });
```

Return `rejected` only if the server definitely did not apply the message. Throw
if the outcome is unknown. The receiver must recognize repeated messages, for
example by the message ID inside the signed content. `requestPrepared` replaces
only the outer request ID.

Messages of one outbox are sent in order, by one tab at a time. Use one name per
independent order. `messages`, `retry` and `discard` work like those for writes.
An additive type map change keeps messages valid. Any other change blocks them
as `type_map_changed`, because the bytes cannot be encoded again. Retry with a
compatible connection, or discard the message. Set `encrypted` to encrypt stored
messages with the database's encryption provider.

### Logout and identity changes

Use one database scope per account. Closing keeps everything stored, so the same
account continues where it stopped. Nothing is deleted without a decision:

```ts
await room.close();
await relays.close();
const unsent = await pendingWrites(db); // every scope and outbox
await db.clearCache(); // cache records only, never pending writes
await clearSync(db, "room:7"); // rejects with PendingWritesError if writes remain
await clearSync(db, "room:7", { discardWrites: true });
await db.close();
```

`clearSync` removes the scope's durable records too, so call it only if they may
be lost. It leaves outboxes alone. Discard their messages one by one.

A write is only sent under the access generation it was made for. Before the
first sync there is no generation yet, so the client ID is compared when
available. The first send binds the write to its access generation. Retry does
not move a queued operation to a different account.

## Protocol

Sync requires the `sync/1` [capability](./CONNECTOR.md#capabilities). Peers
without it connect as before and never receive a sync frame. Hosts with writable
types also offer `sync-write/1`, which allows the `write` request.

All frames use the reserved `StorageSync` communication type. Their `Content` is
an array that starts with an operation and a subscription number chosen by the
client. Receivers ignore trailing elements.

| Client request | Fields |
| --- | --- |
| `subscribe` | scope, replica, types, generation or null, revision or null, maximum frame size |
| `snapshot` | base revision or null, last type or null, last key or null |
| `changes` | revision to continue after |
| `acknowledge` | committed revision |
| `write` | mutation ID, type, key, value as bytes or null to delete, base revision or null |
| `unsubscribe` | |

| Server message | Fields |
| --- | --- |
| `subscribed` | generation, head |
| `snapshot` | base revision, whether it is complete, records |
| `changes` | requested revision, last included revision, head, records |
| `acknowledged` | revision |
| `written` | mutation ID, and the revision that applied it or the reason for rejecting it |
| `unsubscribed` | |
| `unavailable` | reason |
| `changed` (notification) | head |
| `ended` (notification) | reason |

A record is `[type, key, value, revision]`. The value is the serialized
`DataValue` as bytes, null for a deleted record, or the string `pruned`. The revision is
when the value was set or the record was deleted, not when it was pruned or read.
A pruned value without a revision (from an older server) is treated as unknown.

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

A client keeps showing an applied write until its cursor reaches the write's
revision. By then the server's own value has replaced it.

A snapshot's first page fixes its base revision. Later pages may show newer
records. The client then applies every change after the base, so the result is
consistent without holding a database snapshot open, and an interrupted snapshot
continues where it stopped. To guarantee completion under sustained writes,
keep changes newer than the base until the client can catch up.

`SyncLimits` bounds subscriptions per connection (64), records per page (128),
bytes per page (512 KiB) and bytes per record (1 MiB).
