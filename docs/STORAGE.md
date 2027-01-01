# Offline storage

`mtp/storage` keeps an app's state on the device: typed, reactive and available
without a connection. One declaration per value decides whether it stays local or
[syncs with a server](./SYNC.md). It works with any framework or none.

Store metadata here, not large files. The SDK manages its own IndexedDB database
(`mtp-sdk` by default); no Rust database is involved.

More guides: [sync](./SYNC.md), [Rust database hooks](./STORAGE-HOOKS.md) and
[migrations](./STORAGE-MIGRATIONS.md). The
[example app](../tests/fixtures/example/storage-app/src/storage.ts) uses all of them.

## Declare values

```ts
import { createStorage } from "mtp/storage";
import { z } from "zod";

const storage = createStorage({ identity: "notes:account-42" });

// type-maps.yaml has local_types: [Theme, Draft]
const theme = storage.variable("Theme", {
  schema: z.enum(["system", "light", "dark"]),
  default: "system",
  write: true,
});
const drafts = storage.collection("Draft", {
  schema: z.object({ id: z.string(), room: z.string(), text: z.string() }),
  key: "id",
  indexes: { room: (draft) => draft.room },
  write: true,
});

await theme.set("dark");
await drafts.set({ id: "d1", room: "work", text: "See you at noon" });

await theme.get(); // "dark"
await drafts.get("d1"); // the draft or undefined
await drafts.scan({ prefix: "d" }); // [{ key, value }] in key order
await drafts.scan({ index: "room", equals: "work" });
await drafts.delete("d1");
await storage.close();
```

The first argument is a `DataTypes` name, or a device-only name from `local_types`
in your [type map](./TYPE-MAP.md#local-storage-types). Map `mtp/type-map` to the
generated declaration for compile-time name checks. The SDK persists names, never
numeric IDs, protocol versions or dictionary fingerprints. A renamed type is a
different storage location. Declare each type once per storage.

| Option | Default | Purpose |
| --- | --- | --- |
| `schema` | Required | Any object with `parseAsync`, such as a Zod schema. |
| `default` | `undefined` | Input that `get` and `observe` parse while nothing is stored. |
| `write` | `false` | Allow this app to write. Without it, `set` and `delete` are missing from the type and reject with `read_only`. |
| `class` | `durable` | See [lifetime](#lifetime-and-isolation). |
| `sync` | `false` | Copy the value from a server, see [sync](./SYNC.md#declare-synced-values). |
| `scope` | The storage's `scope` | Server scope of a synced value. |
| `rejectOutdated` | `false` | See [sync writes](./SYNC.md#writes). |
| `encrypted` | `false` | See [encryption at rest](#encryption-at-rest). |
| `version`, `migrations` | `1` | See [migrations](./STORAGE-MIGRATIONS.md). |
| `key` | None | Collections only. String field with the record key. Without it, call `set(key, value)`. |
| `indexes` | None | Collections only. Functions that return a string to query by. |
| `maxRecords` | None | `cache` collections only. |
| `window` | None | Synced collections only. Keep the newest records and [load older ones on demand](./SYNC.md#load-older-records-on-demand). |

`set` validates and stores structured-cloneable **input**, so even transforming
schemas can parse it on every read. Do not pass extra sensitive fields expecting
a schema to strip them before persistence. `scan` sorts by primary key, or by
projected string then primary key. `prefix`, `equals`, inclusive `from` and
exclusive `to` intersect in UTF-16 code unit order.

## Lifetime and isolation

Use a stable nonempty `identity` unique to the app and account. Close the storage
when switching accounts. Identities prevent accidental mixing, not access by
other code on the same origin. Supply `adapter: new IndexedDBAdapter(name)`
for a separate database or `adapter: new MemoryAdapter()` for a volatile store.
Each store owns its adapter and closes it on `close()`.

- `class: "durable"` (default): never evicted by the SDK. IndexedDB writes
  request strict durability. Quota errors reject rather than discarding data.
- `class: "cache"`: `await storage.database.clearCache()` removes only cache rows of this
  identity.
  A collection's `maxRecords` evicts the records that were stored longest ago
  in the same commit that exceeds it. A local edit over a pending sync write
  counts again when the last write to that record settles.
- `class: "ephemeral"`: private to one store in memory, never written to disk.

Neither removes durable data or a [pending client write](./SYNC.md#writes),
even if its definition is `cache`. An evicted record reads as missing. Sync does
not fetch it again until it changes or a new snapshot starts.

Browsers can still clear an origin. For irreplaceable data, request persistent
storage via `navigator.storage.persist()` where available, check the result
and provide an export or backup path.

## Reactivity

`observe` returns an observable for one value or key range. It reads
nothing until its first subscriber and works with any framework.

```ts
import { derived } from "mtp/storage";

const draft = drafts.observe("d1");
const all = drafts.observe({ prefix: "d" }); // or from, to; omit for all
const label = derived([theme.observe(), all], (t, rows) => `${rows.length} (${t})`);

const stop = label.subscribe(() => console.log(label.getSnapshot()));
```

`getSnapshot()` returns `{ status: "loading" }`, `{ status: "ready", value }` or
`{ status: "error", error }`. Values match `get` and `scan`, including defaults;
a missing record is ready with `undefined`. The reference stays the same until
the decoded value changes, so treat values as read-only. Plain data is compared
by content; other class instances, such as `URL`, compare by identity.
`derived` combines ready values using a synchronous, pure function. Transaction
atomicity applies within one store, not across independent stores.

`subscribe` and `getSnapshot` work unbound, for example with React:

```tsx
function Draft({ id }: { id: string }) {
  const draft = useMemo(() => drafts.observe(id), [id]);
  const snapshot = useSyncExternalStore(draft.subscribe, draft.getSnapshot);
  return <p>{snapshot.value?.text}</p>;
}
```

Create observables outside render or in `useMemo`. One created inline
resubscribes and reloads on every render.

- Snapshots from a transaction update together, then each affected observer is
  notified at most once. Equal values and unrelated writes do not notify.
  Refreshes can coalesce rapid commits, including local ones.
- Writes do not wait for observer reads, so a snapshot can briefly trail an
  awaited `set`. Listeners can call the store.
- All snapshots of durable and cache data in a store come from one revision, so
  another tab's transaction never appears half applied. `IndexedDBAdapter`
  announces revisions and changed addresses, not stored values, over
  `BroadcastChannel`. A missed message is caught up when the store next reads or
  writes such data. Custom adapters without `watch` see outside changes only
  then. If the database is deleted, observers reload.
- Ephemeral changes stay in their store and appear together with the persistent
  changes of the same transaction.
- Schema, migration and decryption errors during decoding affect only their
  observer. Failed observers retry on the next refresh. Refresh errors never
  reject writes, and writes by other tabs only delay a refresh. Migrated values
  appear even if saving them fails. A refresh waits for all its reads, so
  schemas, migrations and `decrypt` must settle: reject when a key is locked
  instead of waiting for it.
- When the last subscriber leaves, the store releases its observer and resets
  its snapshot to `loading`. `close()` freezes existing observers on their last
  snapshot; starting a new observation after close reports an error.

Index queries (`index`, `equals`) cannot be observed. Observe a key range and
filter it with `derived`, or use `scan`.

## Definitions and transactions

`createStorage` builds on `MTPDatabase`, which is available as `storage.database`
and on its own. Use it for transactions, and for
[scopes chosen at runtime](./SYNC.md#scopes-chosen-at-runtime). It takes
definitions, which every declaration has as `definition`:

```ts
import { MTPDatabase, collection, variable } from "mtp/storage";

await storage.database.transaction(async (tx) => {
  const draft = await tx.get(drafts.definition, "d1");
  if (draft) await tx.set(theme.definition, "light");
});

// Without createStorage. Here `scope` is the identity on this device.
const db = new MTPDatabase({ scope: "notes:account-42" });
const count = variable("DraftCount", z.number(), { default: 0 });
await db.set(count, 1);
```

The database does not check `write`, and its writes stay on this device. Write
synced values through their declaration instead.

Use `db.transaction` for consistent reads and read-modify-write sequences.
Await each operation on `tx` before starting the next one. Do not call the
parent store from inside the callback.
Throw to cancel. Reads include staged writes. The SDK checks a scope revision
on reads and atomically at commit. A competing write can cause the **entire
callback to run again** (up to 32 attempts), so keep it free of external side
effects. Independent `set` calls replace values; they do not merge. Validation,
index projection and encryption finish before opening the write transaction.
Tabs release their connections on database upgrades; reload an outdated app
if opening the newer database rejects with `VersionError`.

## Errors

Failures are `StorageError`s with a `code`. Mistakes in calling the API, such as
declaring a type twice, throw a `TypeError` or `RangeError`. Errors of IndexedDB
itself, such as `QuotaExceededError`, and of your own callbacks are passed on
unchanged.

| Code | Meaning |
| --- | --- |
| `invalid_value` | The schema or the wire format does not accept the value. `cause` is the schema's error. |
| `read_only` | The value is not declared with `write`. |
| `conflict` | Other writers kept changing the storage during a transaction. |
| `newer_version` | A newer build of the app stored the record. |
| `missing_migration` | No migration leads to the declared version. |
| `encryption` | The provider is missing, or `encrypted` changed without a new version. |
| `pending_writes` | Clearing would lose unconfirmed writes (`PendingWritesError`). |
| `clearing` | The sync scope is being cleared. |
| `closed` | The storage was closed. |
| `sync_ended` | The server refused access or the identity changed. |
| `connection` | A sync request failed or timed out. |
| `unavailable` | The server could not serve a sync request right now, or does not offer it. |
| `invalid_request` | The server does not accept the scope, a type or the message size. |
| `protocol` | Client and server do not follow the same sync protocol. |

The last four appear in the [sync status](./SYNC.md#status-and-diagnostics),
where they are retried. They do not reject reads or writes, only `loadOlder`.

## Encryption at rest

Set `encrypted: true` on a declaration and supply `encryption` to `createStorage`.
Implement `StorageEncryption.encrypt(input, context)` and `decrypt(ciphertext,
context)` as asynchronous inverses. Return structured-cloneable ciphertext;
manage keys separately and bind `{ scope, type, key, version }` as authenticated
associated data. Missing providers fail closed. Changing a declaration does not
protect existing plaintext until the rows are migrated.

**IndexedDB cannot index encrypted fields.** All addresses, versions, classes
and explicit index projections are visible. Project only deliberate cleartext
or keyed hashes (async projections are supported). Query hashes by equality
using the same function; hashes reveal repetition and do not preserve order.
