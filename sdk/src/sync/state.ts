import type { StoredRecord } from "../storage/adapter.js";
import type { MTPDatabase } from "../storage/database.js";
import {
  context,
  encode,
  type Definition,
} from "../storage/definition.js";
import { equal } from "../storage/equal.js";
import {
  RAW_TRANSACTION,
  SYNC_INDEX,
  type Batch,
} from "../storage/transaction.js";

const STATE_TYPE = "\0sync";
const CACHE_TYPE = "\0sync-cache";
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
  // An interrupted clear must finish before this scope can be subscribed again.
  clearing?: true;
}

export interface SyncRecord {
  type: string;
  key: string;
  change: { value: unknown } | "deleted" | "pruned";
}

/** Another tab or a cleared cache moved the state, so this attempt must start over. */
export class Superseded extends Error {
  constructor() {
    super("Sync state changed elsewhere");
  }
}

async function readState(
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
      const stored = await readState(batch, scope);
      if (stored?.clearing) {
        await clearStep(batch, scope, stored);
        return;
      }
      const cache = hasCache(definitions);
      if (
        stored && equal(stored.types, types) &&
        (!cache || await cacheMatches(batch, scope, stored.replica))
      ) return stored;

      const state: SyncState = {
        // A different projection or cleared cache cannot reuse old acknowledgements.
        replica: crypto.randomUUID(),
        generation: stored?.generation ?? null,
        types,
        owned: [...new Set([...(stored?.owned ?? []), ...types])],
        epoch: crypto.randomUUID(),
        revision: null,
        snapshot: null,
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
    !equal(await readState(batch, scope), expected) ||
    (hasCache(definitions) && !await cacheMatches(batch, scope, expected.replica))
  ) throw new Superseded();
}

/** Atomically moves the state from `expected` to `next` and applies its records. */
export async function commitState(
  database: MTPDatabase,
  scope: string,
  definitions: ReadonlyMap<string, Definition>,
  expected: SyncState,
  next: SyncState,
  check: () => void,
  records: readonly SyncRecord[] = [],
): Promise<SyncState> {
  const prefix = `${scope}\0`;
  const marker = prefix + next.epoch;

  await database[RAW_TRANSACTION](async (batch, { scope: owner, encryption }) => {
    check();
    await assertCurrent(batch, scope, definitions, expected);

    const addresses = new Map(
      records.map(({ type, key }) => [JSON.stringify([type, key]), { type, key }]),
    );
    const existing = new Map(
      await Promise.all(
        [...addresses].map(
          async ([address, query]) =>
            [address, (await batch.read(query))[0]] as const,
        ),
      ),
    );

    for (const { type, key, change } of records) {
      const address = JSON.stringify([type, key]);
      const current = existing.get(address);
      const definition = definitions.get(type);
      if (!definition) throw new Error(`Unexpected synced type: ${type}`);
      if (definition.kind === "variable" && key !== "")
        throw new Error(`Unexpected key for synced variable: ${type}`);
      const target = context(owner, definition, key);
      if (current && current.version > target.version)
        throw new Error(`Newer storage version for ${type}`);

      if (typeof change === "object") {
        const { record } = await encode(
          definition,
          target,
          change.value,
          encryption,
        );
        record.indexes[SYNC_INDEX] = marker;
        batch.stage(record);
        existing.set(address, record);
        continue;
      }

      // Records without this scope's marker were written locally.
      if (!current?.indexes[SYNC_INDEX]?.startsWith(prefix)) continue;
      if (change === "deleted") {
        batch.stage({ type, key, delete: true });
        existing.delete(address);
      } else {
        const record = {
          ...current,
          indexes: { ...current.indexes, [SYNC_INDEX]: marker },
        };
        batch.stage(record);
        existing.set(address, record);
      }
    }

    check();
    if (expected !== next) batch.stage(metadata(STATE_TYPE, scope, next));
  });
  return next;
}

/** Stages deletions up to the limit and returns whether nothing is left. */
async function sweep(
  batch: Batch,
  types: readonly string[],
  ranges: readonly { from: string; to: string }[],
): Promise<boolean> {
  let left = SWEEP_RECORDS;
  for (const type of types) {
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
  if (state.snapshot?.after !== null) return state;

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
      if (swept) batch.stage(metadata(STATE_TYPE, scope, next));
      check();
      return swept;
    });
  }
  return next;
}

async function clearStep(
  batch: Batch,
  scope: string,
  state: SyncState,
): Promise<boolean> {
  const swept = await sweep(batch, state.owned, [
    { from: `${scope}\0`, to: `${scope}\x01` },
  ]);
  if (swept) {
    batch.stage({ type: STATE_TYPE, key: scope, delete: true });
    batch.stage({ type: CACHE_TYPE, key: scope, delete: true });
  } else if (!state.clearing) {
    // Do not start a new copy until all of the old one is gone.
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
 * running starts over with a full snapshot.
 */
export async function clearState(
  database: MTPDatabase,
  scope: string,
): Promise<void> {
  let replica: string | undefined;
  for (;;) {
    replica = await database[RAW_TRANSACTION](async (batch) => {
      const state = await readState(batch, scope);
      if (!state || (replica !== undefined && state.replica !== replica)) return;
      if (!await clearStep(batch, scope, state)) return state.replica;
    });
    if (replica === undefined) return;
  }
}
