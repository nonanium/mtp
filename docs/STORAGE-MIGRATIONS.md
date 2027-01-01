# Storage migrations

## Change a stored value

A declaration's `version` starts at 1. Increment it when the schema's input, the
encryption or an index changes. Each migration receives the previous stored input
and returns the next one, optionally asynchronously:

```ts
const drafts = storage.collection("Draft", {
  schema: z.object({ id: z.string(), text: z.string(), pinned: z.boolean() }),
  key: "id",
  version: 2,
  migrations: {
    2: (draft) => ({ ...(draft as { id: string; text: string }), pinned: false }),
  },
  write: true,
});
```

- Keep every step, because a device can return after a long time.
- Reads migrate and reindex atomically. A failed migration leaves the old value
  intact and rejects that read.
- Index queries on versioned collections check the full collection for outdated
  projections first.
- Older builds cannot read or overwrite newer rows. They fail with
  `newer_version`. The same applies to another tab that was not reloaded.
- To encrypt existing data, set `encrypted: true` and increment `version`. The
  migration can return its input unchanged.
- A new optional field or a wider limit needs no new version, because stored
  values still pass the schema.

## Change a synced value

`migrations` cover copies and unsent writes on the device. They do not convert what
the server sends, so both sides must understand the other during a rollout:

1. Add the new `DataType` names to the type map. Peers with a different
   dictionary for the same protocol version are rejected, so release it like any
   [type map change](./TYPE-MAP.md#forwardbackward-compatibility-between-versions).
2. Release a server that accepts the old and the new shape. Queued writes can
   arrive in the old one after a long time offline.
3. Release clients whose schema accepts both, for example with a new optional
   field.
4. Convert the server's records in one transaction and record each as a change,
   so clients receive them.
5. Remove the old shape once no client sends it anymore.

A record that the client's schema rejects stops the scope with the status `error`
until a fixed build is released. Nothing is skipped or lost. Extend the
[shared cases](./STORAGE-HOOKS.md#keep-rust-and-typescript-schemas-compatible)
with both shapes first.

Changing `sync`, `scope`, a `window` or the set of types in a scope starts a new snapshot.
Before changing `scope`, wait until `storage.writes()` is empty, because queued
writes stay in the old scope and are no longer sent. Records of the old scope
stay until you call `clearSync(storage.database, oldScope)`.

Changing `class`, `write` or `default` needs no migration. A new class applies
to records stored from then on. `ephemeral` values are stored separately, so
changing to or from that class starts empty. Without `write`, writes that are
still queued become `blocked`.

## Turn sync on or off

Reads, observers and writes keep working without changes to the app's code. To
turn it on, the type and all field names must be in the type map, see
[declare synced values](./SYNC.md#declare-synced-values).
Stored data needs a decision:

- **On:** values from before stay readable as `cached`. The server's record
  replaces the one with the same key. Others are not uploaded. To upload them,
  `set` them again.
- **Off:** the copy stays and becomes editable on this device. Writes that were
  not confirmed are no longer sent. They also hold back later writes of the same
  scope, so wait until `storage.writes()` is empty or discard them before
  releasing that build.

A name that moves from `local_types` to `DataTypes` keeps its stored values.

## Rename a type

A name is a storage location, so a renamed type starts empty. Declare the old
name read-only next to the new one, copy the records, and remove the old
declaration later. Changing only the numeric ID of a type keeps its data.

## Change the server's database

The application owns its tables, so use its own migrations. Keep the change log
consistent with them:

- Values in containers hold numeric field IDs. Decode stored values with the type
  map they were written with before changing IDs.
- After restoring a backup or resetting a scope's revisions, change
  `Access::generation`. Clients then end the subscription instead of mixing two
  histories, and need to clear the scope.
- Keep stored mutation IDs. Without them, a retry can apply a write twice.
