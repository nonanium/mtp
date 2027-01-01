# Storage sync

Storage sync copies server-authoritative records from a Rust application into
[offline storage](./STORAGE.md), and sends client writes back, also after being
offline. The app declares which values sync. It has no networking, caching or
serialization code for them.

- The server implements the [database hooks](./STORAGE-HOOKS.md).
- The [example app](../tests/fixtures/example/storage-app/src/storage.ts) shows both
  sides together with its [server](../tests/fixtures/example/storage-sync/src/store.rs).

## Declare synced values

```ts
import { MTPClient } from "mtp";
import { createStorage } from "mtp/storage";
import { syncWith } from "mtp/sync";

const client = await MTPClient.create({ url: "https://example.com:4433" });

const storage = createStorage({
  identity: "notes:account-42", // keeps accounts on this device apart
  scope: "account:42", // server scope of values that do not name one
  sync: syncWith(client, { autoConnect: true }),
});

const announcement = storage.variable("Announcement", {
  schema: z.string(),
  sync: true,
});
const notes = storage.collection("Note", {
  schema: note,
  key: "Id",
  sync: true,
  write: true,
});

await notes.set({ Id: "n1", Content: "Buy milk", CreatedAt: Date.now() });
```

A synced value is read, observed and written like a [local one](./STORAGE.md).
Removing `sync` keeps the app's code valid, see
[turning sync on or off](./STORAGE-MIGRATIONS.md#turn-sync-on-or-off).

- The type must be in the type map, not in `local_types`. So must the field names
  of its values, because they are sent as wire IDs. Values must be plain objects,
  arrays, strings, numbers, bigints, booleans, null or `Uint8Array`.
- `write: true` is a request. The server decides about every write, and refuses
  types it does not list as writable.
- Declare every value of a scope before using one of them, for example in one
  module. The scope starts with the first read, write or subscription, and the
  server needs all its types by then. A later declaration throws.
- Without `autoConnect`, sync follows the connection your app manages. With it,
  the client connects when the first synced value is used and reconnects after 1
  to 60 seconds, until `storage.close()`. Register a new account before.

## Load older records on demand

Sync copies a whole scope by default. Declare a `window` to keep only the newest
records of a collection on the device and load older ones page by page:

```ts
const messages = storage.collection("Message", {
  schema: message,
  key: "Id", // for example "0001767225600000-5f0c…"
  sync: true,
  window: 100,
});

const older = messages.hasOlder(); // observes true or false
await messages.loadOlder(); // the next 100, or loadOlder(50)
await messages.unloadOlder(); // when the conversation is closed
```

Loaded records are ordinary synced records. They pass the schema, appear in
`observe` and `scan`, and receive later changes and deletions. While sync cannot
guarantee that, they are `cached`.

- **Record keys must sort by age**, because the window is the end of the key
  order. Start them with a zero-padded time or use UUIDv7 or ULID. Keys are
  compared by their UTF-8 bytes. Other queries are not possible.
- The server must [offer windows](./STORAGE-HOOKS.md#windows) for the type.
  Otherwise the scope is `unsupported`.
- New records push the oldest ones out of the window. After `loadOlder`,
  everything from the oldest loaded record on stays, also across restarts, until
  `unloadOlder`.
- `loadOlder` resolves once the records are stored, or when there are none. It
  rejects while offline and if the page cannot be read or fails the schema. Sync
  goes on in that case, so call it again. Calls during a running load join it.
- A record outside the window reads as missing, but its
  [state](#status-and-diagnostics) is `not_loaded`. A deleted record has no state.
- Writes to records that are not loaded work. With `rejectOutdated`, they
  conflict if the server has or had the record.
- After a long absence, the scope loads its windows again if that is less than
  the missed changes. This needs a scope of only windows and variables, without
  older records loaded.
- `window` cannot be combined with `maxRecords`. Without `sync`, it has no effect.

## Status and diagnostics

```ts
const status = storage.status(); // or storage.status("room:7")
status.subscribe(() => console.log(status.getSnapshot()));
```

| Status | Meaning |
| --- | --- |
| `offline` | The client is not connected, or nothing was used yet. |
| `unsupported` | The connected server does not offer sync, or not for a `window`. |
| `syncing` | A snapshot or missed changes are being stored. |
| `live` | Everything the server announced is stored. |
| `error` | Something failed. It is retried after 1 to 60 seconds. |
| `ended` | Access was refused, the identity changed, or storage was closed. |

`notes.state("n1")` observes one record:

| State | Meaning |
| --- | --- |
| `local` | The value is not declared with `sync`. |
| `cached` | The copy is or may be outdated, or was only written locally. |
| `pending` | A write to the record has not settled, even if a local edit is shown. |
| `synced` | The copy is current. |
| `rejected` | A write was rejected and waits for your decision. |
| `not_loaded` | Nothing is stored, but the server may have the record, because it is [outside the window](#load-older-records-on-demand). |

`undefined` means that nothing is stored.

`await storage.diagnostics()` returns a JSON-compatible report for a bug report:
declarations, and for each scope its status, stored and announced revision, last
error, and the number of queued writes. It contains no keys or values. It does
contain error messages, so keep private data out of those your schemas and server
hooks produce. See [errors](./STORAGE.md#errors) for the codes.

## Writes

`set` and `delete` show the change in all reads and observers and queue it in the
same storage transaction. They resolve once the write is stored on this device,
also while offline. Writes of a scope are sent one at a time in the order they
were made, by one tab at a time. A write keeps its ID for every attempt, so a
lost response cannot apply it twice.

`storage.writes()` observes the writes the server has not confirmed:

```ts
const writes = storage.writes();
writes.subscribe(() => {
  for (const write of writes.getSnapshot().value ?? [])
    if (write.state === "rejected") showError(write.error, write.value);
});
```

| State | Meaning |
| --- | --- |
| `pending` | Waiting to be sent or confirmed. |
| `blocked` | It cannot be sent. Later writes of the scope wait behind it. |
| `rejected` | The server refused it. If no later write or local edit is shown, the record returns to the server's value. |

Blocked and rejected writes have an `error` and stay stored, also across
restarts, until you call `storage.retry(id)` or `storage.discard(id)`. Retrying a
rejected write queues it as a new one at the end. Discarding a write that was
already sent does not undo it: if it reached the server, sync delivers it.

A rejection's `error` is the reason from the server's hook, `conflict`, or one of
`read_only`, `invalid_value` and `too_large`. A write is blocked when:

- the type map no longer has a name it uses, or a migration fails
- its value is no longer declared with `sync` and `write`
- `identity_changed`: it was queued for another account
- `type_map_changed`: it is serialized and an ID in the type map changed
- `too_large`: it exceeds the client's `maxMessageSize`

Values are stored by name, so adding types or changing IDs does not affect
them. Blocked writes are checked again on each connection, so a fixed build sends
them without a retry.

By default the last commit on the server wins. Declare `rejectOutdated: true` to
refuse a write if the record changed on the server after the state this device
had. Several queued writes to one record do not conflict with each other.

Writes stay queued until the server offers `sync-write/1`. Scopes with writable
values also need the [Web Locks API](https://developer.mozilla.org/docs/Web/API/Web_Locks_API),
which every browser with WebTransport has. Without it, their first use throws.

## Logout and identity changes

Use one `identity` per account. `await storage.close()` keeps everything stored,
so the same account continues where it stopped. To remove what the server
delivered:

```ts
try {
  await storage.close({ clear: true });
} catch (error) {
  if (!(error instanceof PendingWritesError)) throw error;
  // Storage is still open. Let the user decide about storage.writes().
  await storage.close({ clear: true, discardWrites: true });
}
```

This removes cached data and all records of the declared scopes, including
durable ones, so call it only if they may be lost. Values that never synced stay.
Close other tabs of the account as well, because a sync that still runs there
fetches the records again.

Close [outboxes](#custom-senders) before the storage. Clearing leaves their
messages alone: `pendingWrites(storage.database)` lists them, and `discard`
removes them one by one.

After `unauthorized` or `identity_changed`, stored records remain until you clear
them, and writes throw `sync_ended`. A write is only sent under the access
generation it was made for. Before the first sync there is no generation yet, so
the client ID is compared when available. The first send binds the write to its
access generation. Retry does not move a queued operation to a different account.

## Scopes chosen at runtime

`createStorage` fits values with one fixed scope. For scopes that come and go
while the storage stays open, such as chat rooms in one database, call `sync`
with the [definitions](./STORAGE.md#definitions-and-transactions) yourself:

```ts
import { clearSync, pendingWrites, sync } from "mtp/sync";

const room = sync(client, db, {
  scope: "room:7",
  definitions: [messages, settings],
  writable: [messages],
});

await room.set(messages, "m1", { Content: "Hello" });
await room.delete(messages, "m0", { rejectOutdated: true });
const stop = db.observe(messages).subscribe(render);
```

`room.status`, `room.writes`, `room.recordState(messages, "m1")`, `room.retry`,
`room.discard` and `room.diagnostics()` match the storage methods. So do
`room.loadOlder(messages)`, `room.unloadOlder(messages)` and
`room.hasOlder(messages)` for a definition with a `window`. It does not connect by
itself. Read and observe through the database.

- `db.set` and `db.delete` on a synced definition stay local. Such records are
  overwritten by a synced record with the same address, but never deleted by sync.
  An edit on top of an unsettled `room.set` or `room.delete` stays when that write
  is applied, rejected or discarded. A later `room.set`, `room.delete`, or
  synced value can replace it.
- `serialized: true` sends a `Uint8Array` that already is a serialized
  `DataValue`, such as a signed value, byte for byte.
- `pendingWrites(db)` lists the writes of every scope and outbox. Check it before
  a logout.
- `clearSync(db, "room:7")` removes a scope's records, also durable ones. It
  rejects with `PendingWritesError` if writes remain, unless `discardWrites` is
  set. It leaves outboxes alone. Await `room.close()` before `db.close()`.

## Behavior to know

- Synced values must be `cache` or `durable`.
- Every record passes the schema. A rejected record stops progress with `error`
  rather than leaving a gap.
- A top-level encrypted or signed value is stored as serialized bytes, so its
  schema should accept a `Uint8Array`. A signed value nested in a container
  loses its signature when it is decoded.
- Changing the set of synced types or a `window` starts a new snapshot. So does `clearCache()`
  when one of them is `cache`. It does not erase the stored identity or ownership
  of durable records. Use the same set in all tabs sharing a database and scope.
  Records of a type that is no longer listed stay until the scope is cleared.
- A fallback snapshot is applied page by page. Records deleted meanwhile
  disappear when it completes.
- Several tabs can sync the same scope into one database.
- Progress is stored by scope and type name. Changing numeric IDs, the protocol
  version or the dictionary fingerprint keeps synced data.

## Custom senders

Use an outbox for messages that MTP must not encode itself, such as sealed
relays. It stores the exact bytes and sends them unchanged on every attempt, so
a signature is never made again.

```ts
import { outbox } from "mtp/sync";

const relays = outbox(client, storage.database, {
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

## Protocol

Sync requires the `sync/1` [capability](./CONNECTOR.md#capabilities). Peers
without it connect as before and never receive a sync frame. Hosts with writable
types also offer `sync-write/1`, which allows the `write` request, and hosts with
windowed types `sync-window/1`, which allows `older`.

All frames use the reserved `StorageSync` communication type. Their `Content` is
an array that starts with an operation and a subscription number chosen by the
client. Receivers ignore trailing elements.

| Client request | Fields |
| --- | --- |
| `subscribe` | scope, replica, types, generation or null, revision or null, maximum frame size, and optionally the types with a window |
| `snapshot` | base revision or null, last type or null, last key or null |
| `older` | type, key to continue before or null, maximum number of records |
| `changes` | revision to continue after |
| `acknowledge` | committed revision |
| `write` | mutation ID, type, key, value as bytes or null to delete, base revision or null |
| `unsubscribe` | |

| Server message | Fields |
| --- | --- |
| `subscribed` | generation, head |
| `snapshot` | base revision, whether it is complete, records |
| `older` | head, whether it is complete, records from the largest key down |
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

Snapshots and acknowledgements leave out windowed types. A client fixes the base
with the first snapshot page and then reads each window with `older`. It keeps the
smallest loaded key with the records. A change to a smaller key is dropped unless
the record is stored, and every other change applies. An `older` page can be newer
than the client's cursor. The changes in between repeat what it already contains.

`SyncLimits` bounds subscriptions per connection (64), records per page (128),
bytes per page (512 KiB) and bytes per record (1 MiB).
