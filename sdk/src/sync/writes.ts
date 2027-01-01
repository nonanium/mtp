import type { MTPClient } from "../sdk/client.js";
import { encodeMTPDataValue } from "../sdk/codec.js";
import type { MTPDatabase } from "../storage/database.js";
import {
  context,
  decrypt,
  encode,
  isPinnedDeletion,
  migrate,
  newerVersion,
  parse,
  type Definition,
} from "../storage/definition.js";
import { errorMessage, StorageError } from "../storage/error.js";
import type { StorageObservable } from "../storage/observable.js";
import {
  RAW_OBSERVE,
  RAW_TRANSACTION,
  type Batch,
} from "../storage/transaction.js";
import {
  OUTDATED_INDEX,
  readServerRecord,
  refreshRecords,
  settleWrites,
  showWrite,
  SYNC_INDEX,
  unsettledWrites,
  valueRevision,
} from "./overlay.js";
import {
  appendWrite,
  clientIdentity,
  currentWrite,
  extendsDictionary,
  findWrite,
  rememberDictionary,
  removeWrite,
  saveWrite,
  type QueuedRow,
  type StoredWrite,
} from "./queue.js";
import { readSyncState, Superseded, type SyncState } from "./state.js";
import { isLoaded } from "./window.js";

// Room for the names and numbers around a value in its frame.
const FRAME_OVERHEAD = 4096;

export interface WriteOptions {
  /**
   * Reject the write if the record changed on the server after the state this
   * device had when it was queued. By default the last commit wins.
   */
  rejectOutdated?: boolean;
  /**
   * The value is a serialized `DataValue`, such as a signed or encrypted one,
   * and must reach the server byte for byte.
   */
  serialized?: boolean;
}

/** The value is missing for deletions. */
export type WriteInput = { value: unknown } | "delete";

/** Queues a write and shows it locally in one transaction. */
export async function queueWrite(
  client: MTPClient<any>,
  database: MTPDatabase,
  scope: string,
  definition: Definition,
  key: string,
  input: WriteInput,
  { rejectOutdated = false, serialized = false }: WriteOptions,
): Promise<string> {
  const { type } = definition;
  if (new TextEncoder().encode(key).length > 1024 || key.includes("\0"))
    throw new TypeError("Record keys must be at most 1024 bytes without NUL");
  if (input !== "delete") {
    if (serialized) {
      if (!(input.value instanceof Uint8Array))
        throw new TypeError("Serialized values must be a Uint8Array");
    } else {
      try {
        encodeMTPDataValue(input.value as any);
      } catch (cause) {
        throw new StorageError(
          "invalid_value",
          `${type} cannot be sent: ${errorMessage(cause)}`,
          { cause },
        );
      }
    }
  }
  const id = crypto.randomUUID();
  const owner = clientIdentity(client);

  await database[RAW_TRANSACTION](async (batch, { scope: identity, encryption }) => {
    const state = await openState(batch, scope);
    const address = context(identity, definition, key);
    const unsettled = await unsettledWrites(batch, type, key);
    const shown = (await batch.read({ type, key }))[0];
    if (shown && shown.version > address.version)
      throw newerVersion(type);

    const write: StoredWrite = {
      id,
      queue: scope,
      type,
      key,
      record:
        input === "delete"
          ? null
          : (await encode(definition, address, input.value, encryption)).record,
      state: "pending",
      createdAt: Date.now(),
      owner,
      generation: state?.generation ?? null,
      base: rejectOutdated
        ? await knownRevision(batch, state, scope, type, key, unsettled)
        : null,
      ...(serialized ? { dictionary: await rememberDictionary(batch) } : {}),
    };
    await appendWrite(batch, write);
    await showWrite(batch, write, unsettled.length > 0);
  });
  return id;
}

async function openState(
  batch: Batch,
  scope: string,
): Promise<SyncState | undefined> {
  const state = await readSyncState(batch, scope);
  if (state?.clearing)
    throw new StorageError("clearing", `Sync scope ${scope} is being cleared`);
  return state;
}

/** Latest revision whose changes to a record this device has certainly stored. */
async function knownRevision(
  batch: Batch,
  state: SyncState | undefined,
  scope: string,
  type: string,
  key: string,
  unsettled: readonly QueuedRow[],
): Promise<number> {
  const record = await readServerRecord(batch, type, key, unsettled.length > 0);
  const delivered = record?.indexes[SYNC_INDEX]?.startsWith(`${scope}\0`)
    ? record
    : undefined;
  // Changes to a record outside the window are not stored, so it is not known at all.
  const unloaded = !delivered && !isLoaded(state?.windows, type, key);
  // An incomplete snapshot only covers the records it already delivered.
  const cursor = unloaded ? 0 : state?.revision ??
    (delivered?.indexes[SYNC_INDEX] === `${scope}\0${state?.epoch}`
      ? state?.snapshot?.base ?? 0
      : 0);
  const received = delivered ? valueRevision(delivered) : 0;
  const known = delivered && Object.hasOwn(delivered.indexes, OUTDATED_INDEX)
    ? received
    : Math.max(cursor, received);

  // This device also knows its own applied writes before sync returns them.
  return unsettled.reduce((base, { write }) => Math.max(base, write.revision ?? 0), known);
}

/** Tries a blocked write again, or queues a rejected one as a new write. */
export async function retryWrite(
  database: MTPDatabase,
  scope: string,
  id: string,
): Promise<void> {
  const renewed = crypto.randomUUID();
  await database[RAW_TRANSACTION](async (batch) => {
    const row = await findWrite(batch, scope, id);
    if (!row || row.write.state === "accepted") return;
    const state = await openState(batch, scope);
    const { error: _, ...write } = row.write;
    if (write.state === "pending") {
      saveWrite(batch, { ...row, write });
      return;
    }

    const { pruned: _pruned, ...input } = write;
    const { type, key } = input;
    const unsettled = await unsettledWrites(batch, type, key);
    removeWrite(batch, row);
    const next: StoredWrite = {
      ...input,
      // The server may have stored the old ID along with its refusal.
      id: renewed,
      state: "pending",
      base:
        write.base === null
          ? null
          : await knownRevision(batch, state, scope, type, key, unsettled),
    };
    await appendWrite(batch, next);
    await showWrite(batch, next, unsettled.length > 0);
  });
}

/** Drops a write and shows what the record was without it. */
export async function discardWrite(
  database: MTPDatabase,
  scope: string,
  id: string,
): Promise<void> {
  await database[RAW_TRANSACTION](async (batch) => {
    const row = await findWrite(batch, scope, id);
    // The server already has an accepted write, so sync decides what is shown.
    if (!row || row.write.state === "accepted") return;
    removeWrite(batch, row);
    await refreshRecords(batch, [row]);
  });
}

/** Encodes a write for the current type map, or explains why it cannot be sent. */
export async function prepareWrite(
  client: MTPClient<any>,
  database: MTPDatabase,
  definitions: ReadonlyMap<string, Definition>,
  { write }: QueuedRow,
  generation: string | null,
): Promise<{ value: Uint8Array | null } | { blocked: string }> {
  const foreign =
    write.generation === null
      ? write.owner !== null && write.owner !== clientIdentity(client)
      : write.generation !== generation;
  if (foreign) return { blocked: "identity_changed" };

  const definition = definitions.get(write.type);
  if (!definition) return { blocked: `${write.type} is not writable` };
  if (!write.record) return { value: null };
  if (
    write.dictionary !== undefined &&
    !(await extendsDictionary(database, write.dictionary, client.dictionaryIdentity ?? undefined))
  )
    return { blocked: "type_map_changed" };

  const { record } = write;
  // A locked key is temporary, so let this fail and be retried.
  const stored = await database[RAW_TRANSACTION]((_, { scope, encryption }) =>
    decrypt(scope, record, encryption),
  );
  try {
    const serialized = write.dictionary !== undefined;
    if (serialized && !(stored instanceof Uint8Array))
      return { blocked: "invalid_value" };
    const input = await migrate(
      definition,
      record.version,
      serialized ? structuredClone(stored) : stored,
    );
    await parse(definition, structuredClone(input));
    const value = serialized
      ? (stored as Uint8Array)
      : encodeMTPDataValue(input as any, undefined, client.dictionaryIdentity?.version);
    return value.length + FRAME_OVERHEAD > client.maxMessageSize
      ? { blocked: "too_large" }
      : { value };
  } catch (error) {
    return { blocked: errorMessage(error) };
  }
}

/** Fails if the write was discarded or its local copy replaced since it was read. */
export async function confirmWrite(
  database: MTPDatabase,
  row: QueuedRow,
  { replica, generation }: SyncState,
  identity: string | null,
): Promise<void> {
  await database[RAW_TRANSACTION](async (batch) => {
    const state = await readSyncState(batch, row.write.queue);
    const current = await currentWrite(batch, row);
    if (
      state?.replica !== replica ||
      state.generation !== generation ||
      state.clearing ||
      !current ||
      current.write.base !== row.write.base
    )
      throw new Superseded();
    if (current.write.generation === null) {
      if (current.write.owner !== null && current.write.owner !== identity)
        throw new Superseded();
      saveWrite(batch, { ...current, write: { ...current.write, generation } });
    } else if (current.write.generation !== generation) {
      throw new Superseded();
    }
  });
}

/** Stores the server's decision, unless the write was discarded meanwhile. */
export async function finishWrite(
  database: MTPDatabase,
  row: QueuedRow,
  result: number | string,
): Promise<void> {
  await database[RAW_TRANSACTION](async (batch) => {
    const current = await currentWrite(batch, row);
    if (!current) return;
    const { error: _, ...write } = current.write;
    const { queue: scope, type, key } = write;

    if (typeof result === "string") {
      saveWrite(batch, {
        ...current,
        write: { ...write, state: "rejected", error: result },
      });
      await refreshRecords(batch, [current]);
      return;
    }

    saveWrite(batch, {
      ...current,
      write: { ...write, state: "accepted", revision: result },
    });
    // Later writes were made on top of this one, so it does not outdate them.
    for (const later of await unsettledWrites(batch, type, key)) {
      const { base } = later.write;
      if (later.write.state === "pending" && base !== null && base < result)
        saveWrite(batch, { ...later, write: { ...later.write, base: result } });
    }
    const state = await readSyncState(batch, scope);
    if (state) await settleWrites(batch, scope, state);
  });
}

/**
 * - `pending`: a write to the record has not settled.
 * - `rejected`: a write was rejected and still waits for a decision.
 * - `synced`: the stored copy is current.
 * - `cached`: the stored copy is or may be outdated, or was only written locally.
 * - `not_loaded`: nothing is stored, but the server may have the record, because
 *   it is older than what its collection has loaded.
 */
export type RecordState =
  | "cached"
  | "pending"
  | "synced"
  | "rejected"
  | "not_loaded";

/** Observes a stored record's state, assuming that its scope is live. */
export function observeRecord(
  database: MTPDatabase,
  scope: string,
  type: string,
  key: string,
): StorageObservable<"synced" | "cached" | undefined> {
  return database[RAW_OBSERVE]({ type, key }, async (batch) => {
    const [record] = await batch.read({ type, key });
    if (!record || isPinnedDeletion(record)) return undefined;
    return record.indexes[SYNC_INDEX]?.startsWith(`${scope}\0`) &&
      !Object.hasOwn(record.indexes, OUTDATED_INDEX)
      ? "synced"
      : "cached";
  });
}
