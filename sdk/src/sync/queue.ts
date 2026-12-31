import {
  compiled_dictionary_identity,
  compiled_dictionary_types,
} from "mtp/raw";
import type { MTPClient } from "../sdk/client.js";
import type { StorageQuery, StoredRecord } from "../storage/adapter.js";
import type { MTPDatabase } from "../storage/database.js";
import { decrypt, migrate, type Definition } from "../storage/definition.js";
import type { StorageObservable } from "../storage/observable.js";
import {
  RAW_OBSERVE,
  RAW_TRANSACTION,
  type Batch,
  type RawContext,
} from "../storage/transaction.js";

const WRITE_TYPE = "\0write";
const SEQUENCE_TYPE = "\0write-sequence";
const DICTIONARY_TYPE = "\0dictionary";
const STATE_INDEX = "\0state";
const ADDRESS_INDEX = "\0address";
const ID_INDEX = "\0id";
// Sync scopes cannot contain NUL, so outbox queues never collide with them.
const OUTBOX_PREFIX = "\0outbox:";

export interface StoredWrite {
  id: string;
  // Sync scope or outbox that orders this write.
  queue: string;
  type: string;
  key: string;
  // The encoded value, or null to delete the record.
  record: StoredRecord | null;
  // Accepted writes wait until the synced copy includes their revision.
  state: "pending" | "accepted" | "rejected";
  createdAt: number;
  // Authenticated client ID when it was queued, if known.
  owner: string | null;
  // Access generation the write belongs to, or null before the first sync.
  generation: string | null;
  // Reject the write if the record changed after this revision.
  base: number | null;
  // Fingerprint of the type map behind bytes that cannot be encoded again.
  dictionary?: string;
  revision?: number;
  // Why it was rejected, or why a pending write cannot be sent.
  error?: string;
  // The revision of the value the server pruned in this snapshot epoch.
  pruned?: { marker: string; revision: number };
}

/** A write and its position in the queue. */
export interface QueuedRow {
  position: string;
  write: StoredWrite;
}

interface Queued {
  readonly id: string;
  /** `blocked` writes cannot be sent and hold back later ones. */
  readonly state: "pending" | "blocked" | "rejected";
  readonly error?: string;
  /** Unix time in milliseconds. */
  readonly createdAt: number;
}

export interface QueuedWrite extends Queued {
  readonly scope: string;
  readonly type: string;
  readonly key: string;
  readonly action: "set" | "delete";
  /** The stored input. Missing for deletions and values that cannot be opened. */
  readonly value?: unknown;
}

export interface QueuedMessage extends Queued {
  readonly outbox: string;
  /** Missing if it cannot be opened. */
  readonly value?: { bytes: Uint8Array; metadata?: unknown };
}

export function outboxQueue(name: string): string {
  return OUTBOX_PREFIX + name;
}

export function internalRecord(
  type: string,
  key: string,
  value: unknown,
  indexes: Record<string, string> = {},
): StoredRecord {
  return {
    type,
    key,
    version: 1,
    class: "durable",
    encrypted: false,
    value,
    indexes,
  };
}

export function saveWrite(batch: Batch, { position, write }: QueuedRow): void {
  batch.stage(
    internalRecord(WRITE_TYPE, position, write, {
      [STATE_INDEX]: `${write.queue}\0${write.state}`,
      [ADDRESS_INDEX]: JSON.stringify([write.type, write.key]),
      [ID_INDEX]: write.id,
    }),
  );
}

export function removeWrite(batch: Batch, { position }: QueuedRow): void {
  batch.stage({ type: WRITE_TYPE, key: position, delete: true });
}

export async function appendWrite(
  batch: Batch,
  write: StoredWrite,
): Promise<void> {
  const [last] = await batch.read({ type: SEQUENCE_TYPE, key: "" });
  const sequence = ((last?.value as number | undefined) ?? 0) + 1;
  batch.stage(internalRecord(SEQUENCE_TYPE, "", sequence));
  saveWrite(batch, {
    position: `${write.queue}\0${String(sequence).padStart(16, "0")}`,
    write,
  });
}

async function read(
  batch: Batch,
  query: Omit<StorageQuery, "type">,
  limit?: number,
): Promise<QueuedRow[]> {
  const records = await batch.read({ ...query, type: WRITE_TYPE }, limit);
  return records.map(({ key, value }) => ({
    position: key,
    write: value as StoredWrite,
  }));
}

/** Writes of one queue in order. */
export function readQueue(
  batch: Batch,
  queue: string,
  limit?: number,
): Promise<QueuedRow[]> {
  return read(batch, { prefix: `${queue}\0` }, limit);
}

export function readState(
  batch: Batch,
  queue: string,
  state: StoredWrite["state"],
  limit?: number,
): Promise<QueuedRow[]> {
  return read(
    batch,
    { index: STATE_INDEX, equals: `${queue}\0${state}` },
    limit,
  );
}

export function nextWrite(
  database: MTPDatabase,
  queue: string,
): Promise<QueuedRow | undefined> {
  return database[RAW_TRANSACTION](
    async (batch) => (await readState(batch, queue, "pending", 1))[0],
  );
}

/** Every write to one record, oldest first. */
export function readAddress(
  batch: Batch,
  type: string,
  key: string,
): Promise<QueuedRow[]> {
  return read(batch, {
    index: ADDRESS_INDEX,
    equals: JSON.stringify([type, key]),
  });
}

export async function findWrite(
  batch: Batch,
  queue: string,
  id: string,
): Promise<QueuedRow | undefined> {
  const [row] = await read(batch, { index: ID_INDEX, equals: id });
  return row?.write.queue === queue ? row : undefined;
}

/** Returns the row only while it is still the write that was read earlier. */
export async function currentWrite(
  batch: Batch,
  { position, write }: QueuedRow,
): Promise<QueuedRow | undefined> {
  const [row] = await read(batch, { key: position });
  return row?.write.id === write.id && row.write.state === "pending"
    ? row
    : undefined;
}

/** Records why a pending write cannot be sent, or that nothing is known to stop it. */
export async function setError(
  database: MTPDatabase,
  row: QueuedRow,
  error?: string,
): Promise<void> {
  if (row.write.error === error) return;
  await database[RAW_TRANSACTION](async (batch) => {
    const current = await currentWrite(batch, row);
    if (!current) return;
    const { error: _, ...write } = current.write;
    saveWrite(batch, {
      ...current,
      write: error === undefined ? write : { ...write, error },
    });
  });
}

/** Changes whenever another write becomes the next one to send. */
export function observeHead(
  database: MTPDatabase,
  queue: string,
): StorageObservable<unknown> {
  return database[RAW_OBSERVE](
    { type: WRITE_TYPE, prefix: `${queue}\0` },
    async (batch) => {
      const [head] = await readState(batch, queue, "pending", 1);
      return head && [head.write.id, head.write.error, head.write.owner];
    },
  );
}

export function observeAddress(
  database: MTPDatabase,
  type: string,
  key: string,
): StorageObservable<StoredWrite[]> {
  return database[RAW_OBSERVE]({ type: WRITE_TYPE }, async (batch) =>
    (await readAddress(batch, type, key)).map(({ write }) => write),
  );
}

async function describe(
  { write }: QueuedRow,
  { scope, encryption }: RawContext,
  definitions?: ReadonlyMap<string, Definition>,
): Promise<QueuedWrite | QueuedMessage> {
  const { id, createdAt, error, record, queue, type, key } = write;
  let value: unknown;
  if (record) {
    try {
      value = await decrypt(scope, record, encryption);
      const definition = definitions?.get(type);
      if (definition) value = await migrate(definition, record.version, value);
    } catch {
      // The write is still reported, so it can be retried or discarded.
      value = undefined;
    }
  }

  const queued = {
    id,
    createdAt,
    state:
      write.state === "rejected"
        ? "rejected"
        : error === undefined
          ? "pending"
          : "blocked",
    ...(error === undefined ? {} : { error }),
    ...(value === undefined ? {} : { value }),
  } as const;
  return queue.startsWith(OUTBOX_PREFIX)
    ? ({
        ...queued,
        outbox: queue.slice(OUTBOX_PREFIX.length),
      } as QueuedMessage)
    : { ...queued, scope: queue, type, key, action: record ? "set" : "delete" };
}

function describeAll(
  rows: QueuedRow[],
  context: RawContext,
  definitions?: ReadonlyMap<string, Definition>,
): Promise<(QueuedWrite | QueuedMessage)[]> {
  return Promise.all(
    rows
      // The server already has accepted writes, so nothing is left to decide.
      .filter(({ write }) => write.state !== "accepted")
      .map((row) => describe(row, context, definitions)),
  );
}

export function observeQueue(
  database: MTPDatabase,
  queue: string,
  definitions?: ReadonlyMap<string, Definition>,
): StorageObservable<(QueuedWrite | QueuedMessage)[]> {
  return database[RAW_OBSERVE](
    { type: WRITE_TYPE, prefix: `${queue}\0` },
    async (batch, context) =>
      describeAll(await readQueue(batch, queue), context, definitions),
  );
}

/** Observes the writes of every sync scope in the database, in order per scope. */
export function observeWrites(
  database: MTPDatabase,
  definitions: ReadonlyMap<string, Definition>,
): StorageObservable<QueuedWrite[]> {
  return database[RAW_OBSERVE]({ type: WRITE_TYPE }, async (batch, context) => {
    const rows = (await read(batch, {})).filter(
      ({ write }) => !write.queue.startsWith(OUTBOX_PREFIX),
    );
    return (await describeAll(rows, context, definitions)) as QueuedWrite[];
  });
}

/**
 * Lists every queued, blocked and rejected write in the database, including
 * those of scopes and outboxes that are not open. Check it before a logout.
 */
export function pendingWrites(
  database: MTPDatabase,
): Promise<(QueuedWrite | QueuedMessage)[]> {
  return database[RAW_TRANSACTION](async (batch, context) =>
    describeAll(await read(batch, {}), context),
  );
}

/** The client ID this client authenticates with, if it has one. */
export function clientIdentity(client: MTPClient<any>): string | null {
  const id = client.nativeIdentity?.clientId ?? client.credentials?.clientId;
  return id == null ? null : String(id);
}

/** Stores the compiled type map, so a later build can compare its own. */
export async function rememberDictionary(batch: Batch): Promise<string> {
  const { fingerprint } = compiled_dictionary_identity();
  const query = { type: DICTIONARY_TYPE, key: fingerprint };
  if (!(await batch.read(query)).length)
    batch.stage(
      internalRecord(DICTIONARY_TYPE, fingerprint, compiled_dictionary_types()),
    );
  return fingerprint;
}

/** Whether every name in an older type map still has the same wire ID. */
export async function extendsDictionary(
  database: MTPDatabase,
  fingerprint: string,
  target = compiled_dictionary_identity(),
): Promise<boolean> {
  if (fingerprint === target.fingerprint) return true;
  const [stored] = await database[RAW_TRANSACTION]((batch) =>
    batch.read({ type: DICTIONARY_TYPE, key: fingerprint }),
  );
  if (!stored) return false;

  const previous = stored.value as ReturnType<typeof compiled_dictionary_types>;
  const current = compiled_dictionary_types(target.version);
  return (["communication", "data"] as const).every((section) =>
    Object.entries(previous[section]).every(
      ([name, id]) => current[section][name] === id,
    ),
  );
}

/** Lets one tab at a time send from a queue. */
export class QueueLock {
  readonly #name: Promise<string>;
  readonly #onFree: () => void;
  readonly #closed = new AbortController();
  #waiting = false;

  constructor(database: MTPDatabase, queue: string, onFree: () => void) {
    if (!globalThis.navigator?.locks)
      throw new Error("Queued writes require the Web Locks API");
    this.#name = database[RAW_TRANSACTION](
      async (_, { scope }) => `mtp-writes:${JSON.stringify([scope, queue])}`,
    );
    this.#name.catch(() => {});
    this.#onFree = onFree;
  }

  /** Runs the work, or returns undefined and reports once another tab is done. */
  async run<T>(work: () => Promise<T>): Promise<T | undefined> {
    const name = await this.#name;
    return navigator.locks.request(name, { ifAvailable: true }, async (lock) => {
      if (this.#closed.signal.aborted) return undefined;
      if (lock) return work();
      this.#wait(name);
      return undefined;
    });
  }

  close(): void {
    this.#closed.abort();
  }

  #wait(name: string): void {
    if (this.#waiting) return;
    this.#waiting = true;
    navigator.locks
      .request(name, { signal: this.#closed.signal }, () => {})
      .then(
        () => {
          this.#waiting = false;
          this.#onFree();
        },
        () => {},
      );
  }
}
