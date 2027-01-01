import type { StoredRecord } from "../storage/adapter.js";
import type { MTPDatabase } from "../storage/database.js";
import { PendingWritesError, StorageError } from "../storage/error.js";
import {
  context,
  encode,
  newerVersion,
  type Definition,
} from "../storage/definition.js";
import { equal } from "../storage/equal.js";
import {
  RAW_TRANSACTION,
  type Batch,
} from "../storage/transaction.js";
import {
  hasUnsettledWrites,
  keepPruned,
  notePruned,
  readServerRecord,
  refreshRecords,
  removeServerRecord,
  REVISION_INDEX,
  saveServerRecord,
  serverType,
  settleWrites,
  SYNC_INDEX,
  valueRevision,
  unsettledWrites,
} from "./overlay.js";
import { readQueue, readState, removeWrite } from "./queue.js";
import {
  createWindows,
  isLoaded,
  refill,
  sameSizes,
  trim,
  type SyncWindows,
} from "./window.js";

export const STATE_TYPE = "\0sync";
export const CACHE_TYPE = "\0sync-cache";
// Records removed per storage transaction.
const SWEEP_RECORDS = 128;

/** Progress of one sync scope, committed together with the records it covers. */
export interface SyncState {
  // Identifies this local copy to the server. A new one starts without acknowledgements.
  replica: string;
  generation: string | null;
  // Types that the cursor covers.
  types: string[];
  // Every type that may still have records from this scope.
  owned: string[];
  // Marks the records of the current snapshot and everything after it.
  epoch: string;
  // Committed cursor, or null until the first snapshot is complete.
  revision: number | null;
  // Where to continue an incomplete snapshot. Without a position, only the sweep is left.
  snapshot: { base: number; after: [type: string, key: string] | null } | null;
  // Loaded part of each type that keeps only recent records. Missing without such types.
  windows?: SyncWindows;
  // An interrupted clear must finish before this scope can be subscribed again.
  clearing?: true;
}

export interface SyncRecord {
  type: string;
  key: string;
  change: { value: unknown } | "deleted" | "pruned";
  // Revision of the value, or of the one that was pruned.
  revision: number;
}

/** Another tab or a cleared cache moved the state, so this attempt must start over. */
export class Superseded extends Error {
  constructor() {
    super("Sync state changed elsewhere");
  }
}

export async function readSyncState(
  batch: Batch,
  scope: string,
): Promise<SyncState | undefined> {
  const [row] = await batch.read({ type: STATE_TYPE, key: scope });
  return row?.value as SyncState | undefined;
}

function metadata(
  type: string,
  key: string,
  value: SyncState | string,
): StoredRecord {
  return {
    type,
    key,
    version: 1,
    class: type === CACHE_TYPE ? "cache" : "durable",
    encrypted: false,
    value,
    indexes: {},
  };
}

function hasCache(definitions: ReadonlyMap<string, Definition>): boolean {
  return [...definitions.values()].some((d) => d.class === "cache");
}

async function cacheMatches(
  batch: Batch,
  scope: string,
  replica: string,
): Promise<boolean> {
  const [row] = await batch.read({ type: CACHE_TYPE, key: scope });
  return row?.value === replica;
}

/** Starts a snapshot that replaces everything this scope stored so far. */
export function restart(state: SyncState): SyncState {
  return {
    ...state,
    epoch: crypto.randomUUID(),
    revision: null,
    snapshot: null,
    ...(state.windows ? { windows: refill(state.windows) } : {}),
  };
}

export async function loadState(
  database: MTPDatabase,
  scope: string,
  definitions: ReadonlyMap<string, Definition>,
): Promise<SyncState> {
  const types = [...definitions.keys()].sort();
  for (;;) {
    const state = await database[RAW_TRANSACTION](async (batch) => {
      const stored = await readSyncState(batch, scope);
      if (stored?.clearing) {
        // Clearing only starts once no write is left or all may be discarded.
        await clearStep(batch, scope, stored, true);
        return;
      }
      const cache = hasCache(definitions);
      if (
        stored && equal(stored.types, types) &&
        sameSizes(stored.windows, definitions) &&
        (!cache || await cacheMatches(batch, scope, stored.replica))
      ) return stored;

      const windows = createWindows(definitions);
      const state: SyncState = {
        // A different projection or cleared cache cannot reuse old acknowledgements.
        replica: crypto.randomUUID(),
        generation: stored?.generation ?? null,
        types,
        owned: [...new Set([...(stored?.owned ?? []), ...types])],
        epoch: crypto.randomUUID(),
        revision: null,
        snapshot: null,
        ...(windows ? { windows } : {}),
      };
      batch.stage(metadata(STATE_TYPE, scope, state));
      if (cache) batch.stage(metadata(CACHE_TYPE, scope, state.replica));
      return state;
    });
    if (state) return state;
  }
}

async function assertCurrent(
  batch: Batch,
  scope: string,
  definitions: ReadonlyMap<string, Definition>,
  expected: SyncState,
): Promise<void> {
  if (
    !equal(await readSyncState(batch, scope), expected) ||
    (hasCache(definitions) && !await cacheMatches(batch, scope, expected.replica))
  ) throw new Superseded();
}

/**
 * Atomically moves the state from `expected` to `next` and applies its records.
 * Returns the stored state, in which changes can have moved the start of a window.
 */
export async function commitState(
  database: MTPDatabase,
  scope: string,
  definitions: ReadonlyMap<string, Definition>,
  expected: SyncState,
  next: SyncState,
  check: () => void,
  records: readonly SyncRecord[] = [],
  // Changes can be about records that are not loaded. Pages only have loaded ones.
  source: "page" | "changes" = "page",
): Promise<SyncState> {
  const prefix = `${scope}\0`;
  const marker = prefix + next.epoch;

  return database[RAW_TRANSACTION](async (batch, { scope: owner, encryption }) => {
    check();
    await assertCurrent(batch, scope, definitions, expected);

    const addresses = new Map(
      records.map(({ type, key }) => [JSON.stringify([type, key]), { type, key }]),
    );
    const overlays = await hasUnsettledWrites(batch, scope);
    const existing = new Map(
      await Promise.all(
        [...addresses].map(async ([address, { type, key }]) => {
          const writes = overlays ? await unsettledWrites(batch, type, key) : [];
          const record = await readServerRecord(
            batch,
            type,
            key,
            writes.length > 0,
          );
          return [address, { record, writes }] as [
            string,
            { record: typeof record; writes: typeof writes },
          ];
        }),
      ),
    );

    for (const { type, key, change, revision } of records) {
      const target = existing.get(JSON.stringify([type, key]))!;
      const { record: current, writes } = target;
      const overlaid = writes.length > 0;
      const definition = definitions.get(type);
      if (!definition) throw new StorageError("protocol", `Unexpected synced type: ${type}`);
      if (definition.kind === "variable" && key !== "")
        throw new StorageError("protocol", `Unexpected key for synced variable: ${type}`);
      const address = context(owner, definition, key);
      if (current && current.version > address.version)
        throw newerVersion(type);
      // Without the record this would leave a gap, so it stays not loaded.
      if (
        source === "changes" && !current && !overlaid &&
        !isLoaded(next.windows, type, key)
      )
        continue;
      // A later snapshot page or projected change may already have delivered a newer value.
      if (
        current?.indexes[SYNC_INDEX] === marker &&
        revision > 0 && valueRevision(current) > revision
      )
        continue;
      notePruned(
        batch,
        writes,
        change === "pruned" ? { marker, revision } : undefined,
      );

      if (typeof change === "object") {
        const { record } = await encode(
          definition,
          address,
          change.value,
          encryption,
        );
        record.indexes[SYNC_INDEX] = marker;
        record.indexes[REVISION_INDEX] = String(revision);
        if (overlaid) saveServerRecord(batch, record, true);
        else batch.stage(record);
        target.record = record;
        continue;
      }

      // Records without this scope's marker were written locally.
      if (!current?.indexes[SYNC_INDEX]?.startsWith(prefix)) continue;
      if (change === "deleted") {
        removeServerRecord(batch, type, key, overlaid);
        target.record = undefined;
      } else {
        const record = keepPruned(current, marker, revision);
        saveServerRecord(batch, record, overlaid);
        target.record = record;
      }
    }

    if (overlays) await settleWrites(batch, scope, next);
    let windows = next.windows;
    if (windows && source === "changes")
      for (const type of new Set(records.map(({ type }) => type)))
        windows = await trim(batch, scope, windows, type);
    const stored = windows === next.windows ? next : { ...next, windows };
    check();
    if (expected !== stored) batch.stage(metadata(STATE_TYPE, scope, stored));
    return stored;
  });
}

/** Stages deletions up to the limit and returns whether nothing is left. */
async function sweep(
  batch: Batch,
  types: readonly string[],
  ranges: readonly { from: string; to: string }[],
): Promise<boolean> {
  let left = SWEEP_RECORDS;
  for (const type of types.flatMap((type) => [type, serverType(type)])) {
    for (const range of ranges) {
      const query = { type, index: SYNC_INDEX, ...range };
      const rows = await batch.read(query, left + 1);
      for (const { key } of rows.slice(0, left))
        batch.stage({ type, key, delete: true });
      if (rows.length > left) return false;
      left -= rows.length;
    }
  }
  return true;
}

/** Deletes records that a stored snapshot no longer lists, then commits its cursor. */
export async function finishSnapshot(
  database: MTPDatabase,
  scope: string,
  definitions: ReadonlyMap<string, Definition>,
  state: SyncState,
  check: () => void,
): Promise<SyncState> {
  if (
    state.snapshot?.after !== null ||
    Object.values(state.windows ?? {}).some(({ fill }) => fill)
  )
    return state;

  const prefix = `${scope}\0`;
  const marker = prefix + state.epoch;
  const ranges = [
    { from: prefix, to: marker },
    { from: `${marker}\0`, to: `${scope}\x01` },
  ];
  const next = { ...state, revision: state.snapshot.base, snapshot: null };

  for (let done = false; !done; ) {
    done = await database[RAW_TRANSACTION](async (batch) => {
      check();
      await assertCurrent(batch, scope, definitions, state);
      // Types no longer synced were not listed, so their records may only be pruned.
      const swept = await sweep(batch, state.types, ranges);
      if (swept) {
        await settleWrites(batch, scope, next);
        batch.stage(metadata(STATE_TYPE, scope, next));
      }
      check();
      return swept;
    });
  }
  return next;
}

/** Keeps only the newest records of a type's window again. */
export async function unloadOlder(
  database: MTPDatabase,
  scope: string,
  type: string,
): Promise<void> {
  await database[RAW_TRANSACTION](async (batch) => {
    const state = await readSyncState(batch, scope);
    const window = state?.windows?.[type];
    if (!state || !window?.expanded || state.clearing) return;
    const collapsed = {
      ...state.windows,
      [type]: { ...window, expanded: false },
    };
    const windows =
      // An unfinished snapshot still has to replace what is stored.
      state.revision === null
        ? collapsed
        : await trim(batch, scope, collapsed, type);
    batch.stage(metadata(STATE_TYPE, scope, { ...state, windows }));
  });
}

/** Removes part of a scope and returns whether nothing is left. */
async function clearStep(
  batch: Batch,
  scope: string,
  state: SyncState,
  discardWrites: boolean,
): Promise<boolean> {
  if (!discardWrites) {
    for (const undecided of ["pending", "rejected"] as const)
      if ((await readState(batch, scope, undecided, 1)).length)
        throw new PendingWritesError(scope);
  }

  // Without writes, every remaining record the scope delivered carries its marker.
  const writes = await readQueue(batch, scope, SWEEP_RECORDS);
  for (const row of writes) removeWrite(batch, row);
  await refreshRecords(batch, writes);

  const swept =
    // A limited read cannot be combined with the changes staged above.
    writes.length === 0 &&
    (await sweep(batch, state.owned, [
      { from: `${scope}\0`, to: `${scope}\x01` },
    ]));
  if (swept) {
    batch.stage({ type: STATE_TYPE, key: scope, delete: true });
    batch.stage({ type: CACHE_TYPE, key: scope, delete: true });
  } else if (!state.clearing) {
    // Do not start a new copy or accept writes until all of the old one is gone.
    batch.stage(metadata(STATE_TYPE, scope, {
      ...state,
      revision: null,
      snapshot: null,
      clearing: true,
    }));
  }
  return swept;
}

/**
 * Removes every record a sync scope delivered, along with its progress.
 *
 * Use it after access was revoked or the identity changed. A sync that is still
 * running starts over with a full snapshot. Rejects with `PendingWritesError`
 * while writes are queued or rejected, unless `discardWrites` is set.
 */
export async function clearSync(
  database: MTPDatabase,
  scope: string,
  { discardWrites = false }: { discardWrites?: boolean } = {},
): Promise<void> {
  let replica: string | undefined;
  for (;;) {
    const { cleared, current } = await database[RAW_TRANSACTION](
      async (batch) => {
        const state = await readSyncState(batch, scope);
        if (replica !== undefined && state?.replica !== replica)
          return { cleared: true, current: state?.replica };
        const target = state ?? {
          replica: crypto.randomUUID(),
          generation: null,
          types: [],
          owned: [],
          epoch: crypto.randomUUID(),
          revision: null,
          snapshot: null,
        };
        return {
          cleared: await clearStep(
            batch,
            scope,
            target,
            discardWrites || target.clearing === true,
          ),
          current: target.replica,
        };
      },
    );
    if (cleared) return;
    replica = current;
  }
}
