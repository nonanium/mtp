import {
  ConnectionState,
  type MTPClient,
  type MTPDataValueInput,
} from "../sdk/client.js";
import { encodeMTPDataValue } from "../sdk/codec.js";
import type { MTPDatabase } from "../storage/database.js";
import type { MTPSchemaInput } from "../schema.js";
import type { Definition } from "../storage/definition.js";
import { derived } from "../storage/derived.js";
import { errorMessage, StorageError } from "../storage/error.js";
import {
  isolate,
  type StorageObservable,
  type StorageSnapshot,
} from "../storage/observable.js";
import { RAW_TRANSACTION, type Key } from "../storage/transaction.js";
import {
  clientIdentity,
  nextWrite,
  observeAddress,
  observeHead,
  observeQueue,
  QueueLock,
  setError,
  type QueuedWrite,
} from "./queue.js";
import {
  commitState,
  finishSnapshot,
  loadState,
  restart,
  Superseded,
  type SyncRecord,
  type SyncState,
} from "./state.js";
import {
  confirmWrite,
  discardWrite,
  finishWrite,
  observeRecord,
  prepareWrite,
  queueWrite,
  retryWrite,
  type RecordState,
  type WriteInput,
  type WriteOptions,
} from "./writes.js";

const CAPABILITY = "sync/1";
const WRITE_CAPABILITY = "sync-write/1";
// Writes sent before the server's own changes get a turn.
const WRITE_BURST = 32;
const FRAME_TYPE = "StorageSync";
const MIN_RETRY_MS = 1_000;
const MAX_RETRY_MS = 60_000;
// Notices a connection or notification that was lost without a disconnect.
const POLL_MS = 60_000;

// First byte of a serialized Encrypted or Signed value.
const PROTECTED_KINDS = [0x0a, 0x0b];

const REPLIES = {
  subscribe: "subscribed",
  snapshot: "snapshot",
  changes: "changes",
  acknowledge: "acknowledged",
  write: "written",
} as const;

const LIVE = { status: "ready", value: true } as const;
const NOT_LIVE = { status: "ready", value: false } as const;

type SyncRequest = (
  operation: keyof typeof REPLIES,
  fields: MTPDataValueInput[],
  // Runs right before sending, and cancels the request by throwing.
  before?: () => Promise<unknown>,
) => Promise<unknown[]>;

export type SyncStatus =
  | { readonly state: "offline" }
  /** The connected server does not offer sync. */
  | { readonly state: "unsupported" }
  | { readonly state: "syncing" }
  /** Every change the server announced is stored. */
  | { readonly state: "live" }
  /** Something failed and will be retried. */
  | { readonly state: "error"; readonly error: unknown }
  /** Sync stopped for good. Stored records stay until `clearSync`. */
  | {
      readonly state: "ended";
      readonly reason: "unauthorized" | "identity_changed" | "closed";
    };

export interface SyncOptions {
  /** Server scope to copy, up to 256 UTF-8 bytes. */
  scope: string;
  /** Cache or durable definitions whose types exist in the type map. */
  definitions: readonly Definition[];
  /** The definitions among them that this client may write. None by default. */
  writable?: readonly Definition[];
}

/** A copyable description of a sync scope, without keys or values. */
export interface SyncDiagnostics {
  readonly scope: string;
  readonly state: SyncStatus["state"];
  /** Why sync ended. */
  readonly reason?: string;
  /** Types this client asks the server for. */
  readonly types: readonly string[];
  /** Types the client tries to write. The server decides on its own. */
  readonly writable: readonly string[];
  /** Whether the connected server accepts writes for any type. */
  readonly serverWritable: boolean;
  /** Last stored revision, or null before this sync connected or its snapshot is complete. */
  readonly revision: number | null;
  /** Latest revision the server announced on this connection. */
  readonly head: number;
  /** Unix time in milliseconds when everything was last stored. */
  readonly liveAt?: number;
  /** The latest failure, also after sync recovered from it. */
  readonly lastError?: {
    readonly code?: string;
    readonly message: string;
    readonly at: number;
  };
}

export interface StorageSync {
  /**
   * Shows a value locally and queues it for the server, also while offline.
   *
   * Resolves with the write's ID once it is stored on this device. Observe
   * `writes` for the server's decision.
   */
  set<D extends Definition>(
    definition: D,
    ...args: [
      ...Key<D>,
      value: MTPSchemaInput<D["schema"]>,
      options?: WriteOptions,
    ]
  ): Promise<string>;
  /** Like `set`, but deletes the record. */
  delete<D extends Definition>(
    definition: D,
    ...args: [...Key<D>, options?: Pick<WriteOptions, "rejectOutdated">]
  ): Promise<string>;
  /** Writes that are queued, blocked or rejected, in order. */
  readonly writes: StorageObservable<QueuedWrite[]>;
  /** Observes how one record relates to the server. Undefined if nothing is stored. */
  recordState<D extends Definition>(
    definition: D,
    ...key: Key<D>
  ): StorageObservable<RecordState | undefined>;
  /** Tries a blocked write again, or queues a rejected one as a new write. */
  retry(id: string): Promise<void>;
  /** Drops a queued, blocked or rejected write and its local value. */
  discard(id: string): Promise<void>;
  readonly status: {
    // Listeners receive no arguments; read getSnapshot() when called.
    readonly subscribe: (listener: () => void) => () => void;
    readonly getSnapshot: () => SyncStatus;
  };
  diagnostics(): SyncDiagnostics;
  /** Stop syncing. Resolves once no more records will be written. Queued writes stay stored. */
  close(): Promise<void>;
}

class Ended extends Error {
  constructor(readonly reason: "unauthorized" | "identity_changed") {
    super(`Sync ended: ${reason}`);
  }
}

class SnapshotRequired extends Error {}

class Disconnected extends Error {}

function revision(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new StorageError("protocol", "Sync server sent an invalid revision");
  return value;
}

function parseRecords(client: MTPClient<any>, value: unknown): SyncRecord[] {
  if (!Array.isArray(value)) throw new StorageError("protocol", "Sync server sent invalid records");
  return value.map((entry) => {
    const [type, key, state, at = 0] = Array.isArray(entry) ? entry : [];
    if (typeof type !== "string" || typeof key !== "string")
      throw new StorageError("protocol", "Sync server sent an invalid record");
    const address = { type, key, revision: revision(at) };
    if (state === null) return { ...address, change: "deleted" };
    if (state === "pruned") return { ...address, change: "pruned" };
    if (!(state instanceof Uint8Array))
      throw new StorageError("protocol", "Sync server sent an invalid record");
    return {
      ...address,
      change: {
        // Protected values stay serialized, because only the application can open them.
        value: PROTECTED_KINDS.includes(state[0])
          ? state
          : client.decodeDataValue(state),
      },
    };
  });
}

/** Throws if a definition can never sync in this scope. */
export function assertSyncable(
  scope: string,
  { type, class: storageClass }: Definition,
): void {
  const size = typeof scope === "string" ? new TextEncoder().encode(scope).length : 0;
  if (size < 1 || size > 256 || scope.includes("\0"))
    throw new TypeError("Sync scope must be 1 to 256 bytes without NUL");
  if (storageClass === "ephemeral")
    throw new TypeError(`${type} is ephemeral and cannot be synced`);
  try {
    encodeMTPDataValue({ [type]: null });
  } catch (cause) {
    throw new TypeError(`${type} is local-only and cannot be synced`, { cause });
  }
}

function validate({ scope, definitions, writable = [] }: SyncOptions): {
  definitions: Map<string, Definition>;
  writable: Map<string, Definition>;
} {
  if (!definitions.length) throw new TypeError("Sync requires a definition");

  const result = new Map<string, Definition>();
  for (const definition of definitions) {
    if (result.has(definition.type))
      throw new TypeError(`${definition.type} is listed twice`);
    assertSyncable(scope, definition);
    result.set(definition.type, definition);
  }
  for (const definition of writable) {
    if (result.get(definition.type) !== definition)
      throw new TypeError(`${definition.type} is writable but not synced`);
  }
  return {
    definitions: result,
    writable: new Map(writable.map((definition) => [definition.type, definition])),
  };
}

class SyncRunner {
  readonly #client: MTPClient<any>;
  readonly #database: MTPDatabase;
  readonly #scope: string;
  readonly #definitions: Map<string, Definition>;
  readonly #writable: Map<string, Definition>;
  readonly #lock?: QueueLock;
  // Set when a write may be ready to send.
  #queued = true;
  // Random, because several views can share one native connection.
  readonly #subscription =
    crypto.getRandomValues(new Uint32Array(1))[0] * 2 ** 20 +
    (crypto.getRandomValues(new Uint32Array(1))[0] >>> 12);
  readonly #listeners = new Set<{ listener: () => void }>();
  readonly #finished: Promise<void>;
  #pending?: (error: Error) => void;
  #status: SyncStatus = { state: "offline" };
  #wake = () => {};
  #closed = false;
  // Counts connection changes, so work from an older connection can notice.
  #connection = 0;
  #head = 0;
  #revision: number | null = null;
  #liveAt?: number;
  #lastError?: SyncDiagnostics["lastError"];
  #ended?: Ended;

  constructor(
    client: MTPClient<any>,
    database: MTPDatabase,
    scope: string,
    {
      definitions,
      writable,
    }: { definitions: Map<string, Definition>; writable: Map<string, Definition> },
  ) {
    this.#client = client;
    this.#database = database;
    this.#scope = scope;
    this.#definitions = definitions;
    this.#writable = writable;
    this.writes = observeQueue(database, scope, definitions) as StorageObservable<
      QueuedWrite[]
    >;
    if (writable.size)
      this.#lock = new QueueLock(database, scope, this.#onQueued);
    this.#finished = this.#run();
  }

  readonly status: StorageSync["status"] = {
    subscribe: (listener) => {
      const entry = { listener };
      this.#listeners.add(entry);
      return () => {
        this.#listeners.delete(entry);
      };
    },
    getSnapshot: () => this.#status,
  };

  readonly writes: StorageObservable<QueuedWrite[]>;

  readonly #onQueued = () => {
    this.#queued = true;
    this.#wake();
  };

  readonly #live: StorageObservable<boolean> = {
    subscribe: (listener) => this.status.subscribe(listener),
    getSnapshot: (): StorageSnapshot<boolean> =>
      this.#status.state === "live" ? LIVE : NOT_LIVE,
  };

  set<D extends Definition>(definition: D, ...args: any[]): Promise<string> {
    const [key, value, options] =
      definition.kind === "variable" ? ["", ...args] : args;
    return this.#write(definition, key, { value }, options);
  }

  delete<D extends Definition>(definition: D, ...args: any[]): Promise<string> {
    const [key, options] = definition.kind === "variable" ? ["", ...args] : args;
    return this.#write(definition, key, "delete", options);
  }

  async #write(
    definition: Definition,
    key: unknown,
    input: WriteInput,
    options: WriteOptions = {},
  ): Promise<string> {
    if (this.#closed || this.#status.state === "ended")
      throw new StorageError(
        this.#closed ? "closed" : "sync_ended",
        "Sync has ended",
      );
    if (this.#writable.get(definition.type) !== definition)
      throw new StorageError("read_only", `${definition.type} is read-only`);
    if (typeof key !== "string") throw new TypeError("Invalid record key");
    return queueWrite(
      this.#client,
      this.#database,
      this.#scope,
      definition,
      key,
      structuredClone(input),
      { ...options },
    );
  }

  recordState<D extends Definition>(
    { type, kind }: D,
    ...keys: string[]
  ): StorageObservable<RecordState | undefined> {
    const key = kind === "variable" ? "" : keys[0];
    return derived(
      [
        observeRecord(this.#database, this.#scope, type, key),
        observeAddress(this.#database, type, key),
        this.#live,
      ],
      (stored, writes, live) => {
        if (writes.some(({ state }) => state !== "rejected")) return "pending";
        if (writes.length) return "rejected";
        return stored === "synced" && !live ? "cached" : stored;
      },
    );
  }

  retry(id: string): Promise<void> {
    return retryWrite(this.#database, this.#scope, id);
  }

  discard(id: string): Promise<void> {
    return discardWrite(this.#database, this.#scope, id);
  }

  async close(): Promise<void> {
    this.#closed = true;
    this.#lock?.close();
    this.#pending?.(new Disconnected());
    this.#wake();
    await this.#finished;
    // Storage runs transactions in order, so this waits for writes being queued.
    await this.#database[RAW_TRANSACTION](async () => {}).catch(() => {});
  }

  diagnostics(): SyncDiagnostics {
    const status = this.#status;
    return {
      scope: this.#scope,
      state: status.state,
      ...(status.state === "ended" ? { reason: status.reason } : {}),
      types: [...this.#definitions.keys()],
      writable: [...this.#writable.keys()],
      serverWritable: this.#client.capabilities.includes(WRITE_CAPABILITY),
      revision: this.#revision,
      head: this.#head,
      ...(this.#liveAt === undefined ? {} : { liveAt: this.#liveAt }),
      ...(this.#lastError ? { lastError: this.#lastError } : {}),
    };
  }

  #report(status: SyncStatus): void {
    if (status.state === "live") this.#liveAt = Date.now();
    if (status.state === "error")
      this.#lastError = {
        ...(status.error instanceof StorageError
          ? { code: status.error.code }
          : {}),
        message: errorMessage(status.error),
        at: Date.now(),
      };
    if (status.state === this.#status.state && status.state !== "error") return;
    this.#status = status;
    for (const { listener } of [...this.#listeners]) isolate(listener);
  }

  /** Waits for a notification, a connection change, close, or the timeout. */
  #sleep(timeout?: number): Promise<void> {
    return new Promise((resolve) => {
      const timer =
        timeout === undefined ? undefined : setTimeout(resolve, timeout);
      this.#wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  }

  async #run(): Promise<void> {
    const unwatch = this.#client.onConnectionChange(() => {
      this.#connection++;
      this.#pending?.(new Disconnected());
      this.#wake();
    });
    const unobserve = this.#lock
      ? observeHead(this.#database, this.#scope).subscribe(this.#onQueued)
      : () => {};
    let retry = MIN_RETRY_MS;

    try {
      while (!this.#closed) {
        const connection = this.#connection;
        if (this.#client.state !== ConnectionState.Connected) {
          const ready = this.#sleep();
          this.#report({ state: "offline" });
          retry = MIN_RETRY_MS;
          await ready;
          continue;
        }
        if (!this.#client.capabilities.includes(CAPABILITY)) {
          const ready = this.#sleep();
          this.#report({ state: "unsupported" });
          await ready;
          continue;
        }

        try {
          await this.#follow(connection, () => {
            retry = MIN_RETRY_MS;
          });
        } catch (error) {
          if (error instanceof Ended) {
            this.#report({ state: "ended", reason: error.reason });
            return;
          }
          if (error instanceof Superseded || error instanceof Disconnected)
            continue;
          if (this.#closed || connection !== this.#connection) continue;
          const ready = this.#sleep(retry);
          this.#report({ state: "error", error });
          await ready;
          retry = Math.min(retry * 2, MAX_RETRY_MS);
        }
      }
      this.#report({ state: "ended", reason: "closed" });
    } finally {
      unwatch();
      unobserve();
      this.#lock?.close();
    }
  }

  /** Sends the next queued write and returns whether another one may follow. */
  async #sendWrite(state: SyncState, send: SyncRequest): Promise<boolean> {
    return (
      (await this.#lock!.run(async () => {
        const row = await nextWrite(this.#database, this.#scope);
        if (!row) return false;
        const prepared = await prepareWrite(
          this.#client,
          this.#database,
          this.#writable,
          row,
          state.generation,
        );
        if ("blocked" in prepared) {
          await setError(this.#database, row, prepared.blocked);
          return false;
        }
        await setError(this.#database, row);

        const { id, type, key, base } = row.write;
        const [written, result] = await send(
          "write",
          [id, type, key, prepared.value, base],
          () => confirmWrite(this.#database, row, state, clientIdentity(this.#client)),
        );
        if (written !== id) throw new StorageError("protocol", "Sync server answered a different write");
        await finishWrite(
          this.#database,
          row,
          typeof result === "string" ? result : revision(result),
        );
        // Fetch the change, so that the server's value replaces the local one.
        if (typeof result === "number") this.#head = Math.max(this.#head, result);
        return true;
      })) ?? false
    );
  }

  /** Subscribes on the current connection and stores changes until something interrupts it. */
  async #follow(connection: number, onLive: () => void): Promise<void> {
    let notificationError: { cause: unknown } | undefined;
    const check = () => {
      if (this.#closed || connection !== this.#connection)
        throw new Disconnected();
      if (this.#ended) throw this.#ended;
      if (notificationError)
        throw new StorageError(
          "protocol",
          "Sync notification failed",
          notificationError,
        );
    };
    const send: SyncRequest = async (operation, fields, before) => {
      check();
      // Keep the queue lock until the underlying write request actually settles.
      const cancelled = operation === "write" ? undefined :
        new Promise<never>((_, reject) => { this.#pending = reject; });
      let sent = false;
      const response = this.#client
        .requestRaw(
          FRAME_TYPE,
          { Content: [operation, this.#subscription, ...fields] },
          {
            responseType: FRAME_TYPE,
            beforeSend: async () => {
              await before?.();
              check();
              sent = true;
            },
          },
        )
        .catch((cause) => {
          if (!sent) throw cause;
          throw new StorageError(
            "connection",
            `Sync request failed: ${errorMessage(cause)}`,
            { cause },
          );
        });
      const { data } = await (cancelled ? Promise.race([response, cancelled]) : response)
        .finally(() => { this.#pending = undefined; });
      check();
      const content = (data as { Content?: unknown } | null)?.Content;
      if (!Array.isArray(content) || content[1] !== this.#subscription)
        throw new StorageError("protocol", "Sync server sent an invalid response");

      const [reply, , ...result] = content;
      if (reply === REPLIES[operation]) return result;
      if (reply !== "unavailable")
        throw new StorageError("protocol", "Sync server sent an unexpected response");
      const [code] = result;
      if (code === "unauthorized" || code === "identity_changed")
        throw new Ended(code);
      if (code === "snapshot_required") throw new SnapshotRequired();
      throw new StorageError(
        code === "invalid_request" ? "invalid_request" : "unavailable",
        `Sync request failed: ${String(code)}`,
      );
    };
    const commit = async (
      expected: SyncState,
      next: SyncState,
      records?: SyncRecord[],
    ) => {
      const state = await commitState(
        this.#database,
        this.#scope,
        this.#definitions,
        expected,
        next,
        check,
        records,
      );
      this.#revision = state.revision;
      return state;
    };

    this.#head = 0;
    // Disconnecting drops client subscriptions, so each connection needs its own.
    const unsubscribe = this.#client.subscribeRaw(
      FRAME_TYPE,
      ({ data }) => {
        const content = (data as { Content?: unknown } | null)?.Content;
        if (!Array.isArray(content) || content[1] !== this.#subscription) return;
        const [notice, , value] = content;
        if (notice === "changed") {
          this.#head = Math.max(this.#head, revision(value));
          this.#wake();
        } else if (
          notice === "ended" &&
          (value === "unauthorized" || value === "identity_changed")
        ) {
          this.#ended = new Ended(value);
          this.#pending?.(new Disconnected());
          this.#wake();
        }
      },
      {
        onError: (cause) => {
          notificationError = { cause };
          this.#pending?.(new Disconnected());
          this.#wake();
        },
      },
    );

    try {
      let state = await loadState(
        this.#database,
        this.#scope,
        this.#definitions,
      );
      check();
      if (this.#status.state !== "live") this.#report({ state: "syncing" });
      const finish = async () => {
        state = await finishSnapshot(
          this.#database,
          this.#scope,
          this.#definitions,
          state,
          check,
        );
        this.#revision = state.revision;
      };
      await finish();

      const [generation, head] = await send("subscribe", [
        this.#scope,
        state.replica,
        state.types,
        state.generation,
        state.revision,
        this.#client.maxMessageSize,
      ], () => commit(state, state));
      if (typeof generation !== "string" || !generation)
        throw new StorageError("protocol", "Sync server sent an invalid generation");
      if (state.generation !== null && state.generation !== generation)
        throw new Ended("identity_changed");
      this.#head = Math.max(this.#head, revision(head));
      if (state.generation === null)
        state = await commit(state, { ...state, generation });

      // The server repeats the acknowledgement of a cursor it is subscribed with.
      let acknowledged = state.revision ?? 0;
      let poll = state.revision !== null && state.revision > this.#head;
      const writes =
        this.#lock && this.#client.capabilities.includes(WRITE_CAPABILITY);
      this.#queued = true;
      for (;;) {
        check();
        try {
          if (state.revision !== null && state.revision > acknowledged) {
            const [stored] = await send(
              "acknowledge",
              [state.revision],
              () => commit(state, state),
            );
            if (stored !== state.revision)
              throw new StorageError("protocol", "Sync server acknowledged a different revision");
            acknowledged = state.revision;
          }
          for (let sent = 0; writes && this.#queued && sent < WRITE_BURST; sent++) {
            this.#queued = false;
            if (await this.#sendWrite(state, send)) this.#queued = true;
          }
          if (state.revision === null) {
            this.#report({ state: "syncing" });
            state = await this.#snapshot(state, send, commit);
            await finish();
            continue;
          }
          if (poll || state.revision < this.#head) {
            const [after, through, latest, records] = await send("changes", [state.revision]);
            const throughRevision = revision(through);
            const latestRevision = revision(latest);
            if (
              after !== state.revision || throughRevision < after ||
              throughRevision > latestRevision || (throughRevision === after && after < latestRevision)
            )
              throw new StorageError("protocol", "Sync server sent changes out of order");
            this.#head = Math.max(this.#head, latestRevision);
            if (throughRevision > after)
              state = await commit(
                state,
                { ...state, revision: throughRevision },
                parseRecords(this.#client, records),
              );
            poll = false;
            continue;
          }
          if (writes && this.#queued) continue;
        } catch (error) {
          if (!(error instanceof SnapshotRequired)) throw error;
          await commit(state, restart(state));
          // Subscribe again, because the log may also have been replaced.
          throw new Superseded();
        }

        // Handling a blocked write waits without sending, so look again.
        check();
        const ready = this.#sleep(POLL_MS);
        this.#report({ state: "live" });
        onLive();
        await ready;
        check();
        await commit(state, state);
        poll = state.revision >= this.#head;
        if (writes && poll) this.#queued = true;
      }
    } catch (error) {
      check();
      throw error;
    } finally {
      unsubscribe();
      if (this.#closed && connection === this.#connection)
        void this.#client
          .requestRaw(
            FRAME_TYPE,
            { Content: ["unsubscribe", this.#subscription] },
            { responseType: FRAME_TYPE },
          )
          .catch(() => {});
    }
  }

  async #snapshot(
    state: SyncState,
    request: SyncRequest,
    commit: (
      expected: SyncState,
      next: SyncState,
      records: SyncRecord[],
    ) => Promise<SyncState>,
  ): Promise<SyncState> {
    const progress = state.snapshot;
    const [base, complete, values] = await request("snapshot", [
      progress?.base ?? null,
      ...(progress?.after ?? [null, null]),
    ]);
    const records = parseRecords(this.#client, values);
    const last = records.at(-1);
    if (progress && base !== progress.base)
      throw new StorageError("protocol", "Sync server changed the snapshot");
    if (typeof complete !== "boolean")
      throw new StorageError("protocol", "Sync server sent invalid snapshot progress");
    if (!complete && !last)
      throw new StorageError("protocol", "Sync server sent an empty snapshot page");

    return commit(
      state,
      {
        ...state,
        snapshot: {
          base: revision(base),
          after: complete ? null : [last!.type, last!.key],
        },
      },
      records,
    );
  }
}

/**
 * Keeps a server scope copied into local storage while the client is connected.
 *
 * Records become visible through the definitions' normal reads and observers.
 */
export function sync(
  client: MTPClient<any>,
  database: MTPDatabase,
  options: SyncOptions,
): StorageSync {
  return new SyncRunner(client, database, options.scope, validate(options));
}
