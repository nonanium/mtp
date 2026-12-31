import {
  ConnectionState,
  type MTPClient,
  type MTPDataValueInput,
} from "../sdk/client.js";
import { encodeMTPDataValue } from "../sdk/codec.js";
import type { MTPDatabase } from "../storage/database.js";
import type { Definition } from "../storage/definition.js";
import { isolate } from "../storage/observable.js";
import {
  clearState,
  commitState,
  finishSnapshot,
  loadState,
  restart,
  Superseded,
  type SyncRecord,
  type SyncState,
} from "./state.js";

const CAPABILITY = "sync/1";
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
} as const;

type SyncRequest = (
  operation: keyof typeof REPLIES,
  fields: MTPDataValueInput[],
  cursor?: SyncState,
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
}

export interface StorageSync {
  readonly status: {
    // Listeners receive no arguments; read getSnapshot() when called.
    readonly subscribe: (listener: () => void) => () => void;
    readonly getSnapshot: () => SyncStatus;
  };
  /** Stop syncing. Resolves once no more records will be written. */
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
    throw new Error("Sync server sent an invalid revision");
  return value;
}

function parseRecords(client: MTPClient<any>, value: unknown): SyncRecord[] {
  if (!Array.isArray(value)) throw new Error("Sync server sent invalid records");
  return value.map((entry) => {
    const [type, key, state] = Array.isArray(entry) ? entry : [];
    if (typeof type !== "string" || typeof key !== "string")
      throw new Error("Sync server sent an invalid record");
    if (state === null) return { type, key, change: "deleted" };
    if (state === "pruned") return { type, key, change: "pruned" };
    if (!(state instanceof Uint8Array))
      throw new Error("Sync server sent an invalid record");
    return {
      type,
      key,
      change: {
        // Protected values stay serialized, because only the application can open them.
        value: PROTECTED_KINDS.includes(state[0])
          ? state
          : client.decodeDataValue(state),
      },
    };
  });
}

function validate({ scope, definitions }: SyncOptions): Map<string, Definition> {
  const size = typeof scope === "string" ? new TextEncoder().encode(scope).length : 0;
  if (size < 1 || size > 256 || scope.includes("\0"))
    throw new TypeError("Sync scope must be 1 to 256 bytes without NUL");
  if (!definitions.length) throw new TypeError("Sync requires a definition");

  const result = new Map<string, Definition>();
  for (const definition of definitions) {
    const { type } = definition;
    if (result.has(type)) throw new TypeError(`${type} is listed twice`);
    if (definition.class === "ephemeral")
      throw new TypeError(`${type} is ephemeral and cannot be synced`);
    try {
      encodeMTPDataValue({ [type]: null });
    } catch (cause) {
      throw new TypeError(`${type} is local-only and cannot be synced`, { cause });
    }
    result.set(type, definition);
  }
  return result;
}

class SyncRunner {
  readonly #client: MTPClient<any>;
  readonly #database: MTPDatabase;
  readonly #scope: string;
  readonly #definitions: Map<string, Definition>;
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
  #ended?: Ended;

  constructor(
    client: MTPClient<any>,
    database: MTPDatabase,
    scope: string,
    definitions: Map<string, Definition>,
  ) {
    this.#client = client;
    this.#database = database;
    this.#scope = scope;
    this.#definitions = definitions;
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

  async close(): Promise<void> {
    this.#closed = true;
    this.#pending?.(new Disconnected());
    this.#wake();
    await this.#finished;
  }

  #report(status: SyncStatus): void {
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
    }
  }

  /** Subscribes on the current connection and stores changes until something interrupts it. */
  async #follow(connection: number, onLive: () => void): Promise<void> {
    let notificationError: { cause: unknown } | undefined;
    const check = () => {
      if (this.#closed || connection !== this.#connection)
        throw new Disconnected();
      if (this.#ended) throw this.#ended;
      if (notificationError)
        throw new Error("Sync notification failed", notificationError);
    };
    const send: SyncRequest = async (operation, fields, cursor) => {
      check();
      const cancelled = new Promise<never>((_, reject) => {
        this.#pending = reject;
      });
      const response = this.#client.requestRaw(
        FRAME_TYPE,
        { Content: [operation, this.#subscription, ...fields] },
        {
          responseType: FRAME_TYPE,
          beforeSend: cursor ? async () => {
            await commit(cursor, cursor);
            check();
          } : check,
        },
      );
      const { data } = await Promise.race([response, cancelled]).finally(() => {
        this.#pending = undefined;
      });
      check();
      const content = (data as { Content?: unknown } | null)?.Content;
      if (!Array.isArray(content) || content[1] !== this.#subscription)
        throw new Error("Sync server sent an invalid response");

      const [reply, , ...result] = content;
      if (reply === REPLIES[operation]) return result;
      if (reply !== "unavailable")
        throw new Error("Sync server sent an unexpected response");
      const [code] = result;
      if (code === "unauthorized" || code === "identity_changed")
        throw new Ended(code);
      if (code === "snapshot_required") throw new SnapshotRequired();
      throw new Error(`Sync request failed: ${String(code)}`);
    };
    const commit = (
      expected: SyncState,
      next: SyncState,
      records?: SyncRecord[],
    ) =>
      commitState(
        this.#database,
        this.#scope,
        this.#definitions,
        expected,
        next,
        check,
        records,
      );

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
      };
      await finish();

      const [generation, head] = await send("subscribe", [
        this.#scope,
        state.replica,
        state.types,
        state.generation,
        state.revision,
        this.#client.maxMessageSize,
      ], state);
      if (typeof generation !== "string" || !generation)
        throw new Error("Sync server sent an invalid generation");
      if (state.generation !== null && state.generation !== generation)
        throw new Ended("identity_changed");
      this.#head = Math.max(this.#head, revision(head));
      if (state.generation === null)
        state = await commit(state, { ...state, generation });

      // The server repeats the acknowledgement of a cursor it is subscribed with.
      let acknowledged = state.revision ?? 0;
      let poll = state.revision !== null && state.revision > this.#head;
      for (;;) {
        check();
        try {
          if (state.revision !== null && state.revision > acknowledged) {
            const [stored] = await send("acknowledge", [state.revision], state);
            if (stored !== state.revision)
              throw new Error("Sync server acknowledged a different revision");
            acknowledged = state.revision;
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
              throw new Error("Sync server sent changes out of order");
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
        } catch (error) {
          if (!(error instanceof SnapshotRequired)) throw error;
          await commit(state, restart(state));
          // Subscribe again, because the log may also have been replaced.
          throw new Superseded();
        }

        const ready = this.#sleep(POLL_MS);
        this.#report({ state: "live" });
        onLive();
        await ready;
        check();
        await commit(state, state);
        poll = state.revision >= this.#head;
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
      throw new Error("Sync server changed the snapshot");
    if (typeof complete !== "boolean")
      throw new Error("Sync server sent invalid snapshot progress");
    if (!complete && !last)
      throw new Error("Sync server sent an empty snapshot page");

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
  const definitions = validate(options);
  return new SyncRunner(client, database, options.scope, definitions);
}

/**
 * Removes every record a sync scope delivered, along with its progress.
 *
 * Use it after access was revoked or the identity changed. A sync that is still
 * running starts over with a full snapshot.
 */
export const clearSync: (
  database: MTPDatabase,
  scope: string,
) => Promise<void> = clearState;
