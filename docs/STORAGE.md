# Offline storage

`mtp/storage` runs independently of the client. It makes no requests and opens no
pipes. To fill it from a server, add [storage sync](./SYNC.md). Store metadata here, not large files. The SDK manages
its own IndexedDB database (`mtp-sdk` by default); no Rust database is involved.

## Define data once

Use a `DataTypes` name or add a device-only name to `local_types` in your
[type map](./TYPE-MAP.md#local-storage-types). Map `mtp/type-map` to the generated
declaration for compile-time name checks. The SDK persists names, never numeric
IDs, protocol versions or dictionary fingerprints. Keep names stable when you
change wire IDs. A rename is a different storage location.

```ts
import { MTPDatabase, collection, variable } from "mtp/storage";
import { z } from "zod";

// local_types: [Draft, DraftCount]
const drafts = collection(
  "Draft",
  z.object({ room: z.string(), text: z.string() }),
  {
    indexes: { room: (draft) => draft.room },
  },
);
const count = variable("DraftCount", z.number(), { default: 0 });
const db = new MTPDatabase({ scope: "app:account-42" });

await db.transaction(async (tx) => {
  if (!(await tx.get(drafts, "thread:7"))) {
    await tx.set(count, ((await tx.get(count)) ?? 0) + 1);
  }
  await tx.set(drafts, "thread:7", { room: "work", text: "See you at noon" });
});
const byRoom = await db.scan(drafts, { index: "room", equals: "work" });
const threads = await db.scan(drafts, { prefix: "thread:" });
await db.close();
```

Zod is illustrative. Any SDK `MTPSchema` works. Use one definition per name;
variables have no record key, collections take a string key. `set` validates
and stores structured-cloneable **input**, so even transforming schemas can
parse it on every read. Do not pass extra sensitive fields expecting a schema
to strip them before persistence. `get` returns parsed output or `undefined`;
a `default` input is parsed on a miss without creating a row. `delete` takes
the same arguments as `get`. `scan` returns `{ key, value }` rows sorted by
primary key, or by projected string then primary key. `prefix`, `equals`,
inclusive `from` and exclusive `to` intersect in UTF-16 code unit order.

## Lifetime and isolation

Use a stable nonempty scope unique to the app and identity. Close the store
when switching identities. Scopes prevent accidental mixing, not access by
other code on the same origin. Supply `adapter: new IndexedDBAdapter(name)`
for a separate database or `adapter: new MemoryAdapter()` for a volatile store.
Each store owns its adapter and closes it on `close()`.

- `class: "durable"` (default): never evicted by the SDK. IndexedDB writes
  request strict durability. Quota errors reject rather than discarding data.
- `class: "cache"`: `await db.clearCache()` removes only cache rows in this scope.
  A collection's `maxRecords` evicts the records that were stored longest ago
  in the same commit that exceeds it. A local edit over a pending sync write
  counts again when the last write to that record settles.
- `class: "ephemeral"`: private to one store in memory, never written to disk.

Neither removes durable data or a [pending client write](./SYNC.md#client-writes),
even if its definition is `cache`. An evicted record reads as missing. Sync does
not fetch it again until it changes or a new snapshot starts.

Browsers can still clear an origin. For irreplaceable data, request persistent
storage via `navigator.storage.persist()` where available, check the result
and provide an export or backup path.

## Transactions and upgrades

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

A definition's `version` starts at 1. Increment it for input, encryption or
index changes. Each migration receives the previous stored input and returns
the next input, optionally asynchronously. For example, to replace a string
with an object, use `{ version: 2, migrations: { 2: text => ({ text }) } }`.
Reads migrate and reindex atomically; failed migrations leave the old value
intact. Secondary scans on versioned collections check the full collection for
outdated projections first. Older definitions cannot overwrite newer rows.

## Reactivity

`db.observe` returns an observable for one address or key range. It reads
nothing until its first subscriber and works with any framework.

```ts
import { derived } from "mtp/storage";

const total = db.observe(count);
const draft = db.observe(drafts, "thread:7");
const threads = db.observe(drafts, { prefix: "thread:" }); // or from, to; omit for all
const label = derived([total, threads], (n, rows) => `${rows.length} of ${n}`);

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
function Thread({ id }: { id: string }) {
  const draft = useMemo(() => db.observe(drafts, id), [id]);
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

## Encryption at rest

Set `encrypted: true` on a definition and supply `encryption` to `MTPDatabase`.
Implement `StorageEncryption.encrypt(input, context)` and `decrypt(ciphertext,
context)` as asynchronous inverses. Return structured-cloneable ciphertext;
manage keys separately and bind `{ scope, type, key, version }` as authenticated
associated data. Missing providers fail closed. Changing a definition does not
protect existing plaintext until the rows are migrated.

**IndexedDB cannot index encrypted fields.** All addresses, versions, classes
and explicit index projections are visible. Project only deliberate cleartext
or keyed hashes (async projections are supported). Query hashes by equality
using the same function; hashes reveal repetition and do not preserve order.
