import { ConnectionState, type MTPClient } from "../sdk/client.js";
import type { MTPDatabase } from "../storage/database.js";
import { decrypt, encode, type Definition } from "../storage/definition.js";
import { StorageError } from "../storage/error.js";
import { isolate, type StorageObservable } from "../storage/observable.js";
import { RAW_TRANSACTION } from "../storage/transaction.js";
import {
  appendWrite,
  clientIdentity,
  currentWrite,
  extendsDictionary,
  findWrite,
  nextWrite,
  observeHead,
  observeQueue,
  outboxQueue,
  QueueLock,
  rememberDictionary,
  removeWrite,
  saveWrite,
  setError,
  type QueuedMessage,
  type StoredWrite,
} from "./queue.js";

const MESSAGE_TYPE = "\0message";
const MIN_RETRY_MS = 1_000;
const MAX_RETRY_MS = 60_000;

export interface OutboxMessage {
  readonly id: string;
  /** Exactly the bytes that were added. */
  readonly bytes: Uint8Array;
  readonly metadata?: unknown;
}

export interface OutboxOptions {
  /** Identifies the queue in this database. Messages of one outbox are sent in order. */
  name: string;
  /**
   * Sends the bytes unchanged and resolves once the server has them.
   *
   * Return `rejected` with a reason only if the server definitely did not apply
   * the message. Throw if the outcome is unknown, and the same bytes are sent
   * again later. The signal aborts when the connection is lost or on `close`.
   */
  send(
    message: OutboxMessage,
    signal: AbortSignal,
  ): Promise<void | { rejected: string }>;
  /** Encrypt stored messages with the database's encryption provider. */
  encrypted?: boolean;
  /** Reports failed attempts, which are retried after 1 to 60 seconds. */
  onError?(error: unknown): void;
}

export interface Outbox {
  /** Stores a message, which is sent as soon as the client is connected. */
  add(bytes: Uint8Array, options?: { metadata?: unknown }): Promise<string>;
  /** Messages that are queued, blocked or rejected, in order. */
  readonly messages: StorageObservable<QueuedMessage[]>;
  /** Sends a blocked or rejected message again with the same bytes. */
  retry(id: string): Promise<void>;
  discard(id: string): Promise<void>;
  /** Stops sending. Waits for a running `send`, so another tab cannot overlap it. */
  close(): Promise<void>;
}

class OutboxRunner implements Outbox {
  readonly #client: MTPClient<any>;
  readonly #database: MTPDatabase;
  readonly #options: OutboxOptions;
  readonly #queue: string;
  readonly #definition: Definition;
  readonly #lock: QueueLock;
  readonly #finished: Promise<void>;
  #attempt = new AbortController();
  #wake = () => {};
  #queued = true;
  #closed = false;

  readonly messages: StorageObservable<QueuedMessage[]>;

  constructor(
    client: MTPClient<any>,
    database: MTPDatabase,
    options: OutboxOptions,
  ) {
    if (typeof options.name !== "string" || !options.name || options.name.includes("\0"))
      throw new TypeError("An outbox requires a name without NUL");
    this.#client = client;
    this.#database = database;
    this.#options = options;
    this.#queue = outboxQueue(options.name);
    this.#definition = {
      type: MESSAGE_TYPE as Definition["type"],
      kind: "collection",
      schema: { parseAsync: async (value: unknown) => value } as Definition["schema"],
      encrypted: options.encrypted,
    };
    this.messages = observeQueue(database, this.#queue) as StorageObservable<
      QueuedMessage[]
    >;
    this.#lock = new QueueLock(database, this.#queue, this.#onQueued);
    this.#finished = this.#run();
  }

  readonly #onQueued = () => {
    this.#queued = true;
    this.#wake();
  };

  async add(
    bytes: Uint8Array,
    { metadata }: { metadata?: unknown } = {},
  ): Promise<string> {
    if (this.#closed) throw new StorageError("closed", "Outbox is closed");
    if (!(bytes instanceof Uint8Array))
      throw new TypeError("An outbox message must be a Uint8Array");
    const id = crypto.randomUUID();
    const owner = clientIdentity(this.#client);
    const input = structuredClone({
      bytes: new Uint8Array(bytes),
      ...(metadata === undefined ? {} : { metadata }),
    });

    await this.#database[RAW_TRANSACTION](async (batch, { scope, encryption }) => {
      const { record } = await encode(
        this.#definition,
        { scope, type: MESSAGE_TYPE, key: id, version: 1 },
        input,
        encryption,
      );
      await appendWrite(batch, {
        id,
        queue: this.#queue,
        type: MESSAGE_TYPE,
        key: id,
        record,
        state: "pending",
        createdAt: Date.now(),
        owner,
        generation: null,
        base: null,
        dictionary: await rememberDictionary(batch),
      });
    });
    return id;
  }

  async retry(id: string): Promise<void> {
    await this.#database[RAW_TRANSACTION](async (batch) => {
      const row = await findWrite(batch, this.#queue, id);
      if (!row) return;
      const { error: _, ...write } = row.write;
      const next: StoredWrite = { ...write, state: "pending" };
      if (write.state === "pending") {
        saveWrite(batch, { ...row, write: next });
        return;
      }
      removeWrite(batch, row);
      await appendWrite(batch, next);
    });
  }

  async discard(id: string): Promise<void> {
    await this.#database[RAW_TRANSACTION](async (batch) => {
      const row = await findWrite(batch, this.#queue, id);
      if (row) removeWrite(batch, row);
    });
  }

  async close(): Promise<void> {
    this.#closed = true;
    this.#lock.close();
    this.#attempt.abort();
    this.#wake();
    await this.#finished;
    // Storage runs transactions in order, so this waits for messages being added.
    await this.#database[RAW_TRANSACTION](async () => {}).catch(() => {});
  }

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
      this.#attempt.abort();
      this.#attempt = new AbortController();
      this.#onQueued();
    });
    const unobserve = observeHead(this.#database, this.#queue).subscribe(
      this.#onQueued,
    );
    let retry = MIN_RETRY_MS;

    try {
      while (!this.#closed) {
        if (this.#client.state !== ConnectionState.Connected) {
          await this.#sleep();
          retry = MIN_RETRY_MS;
          continue;
        }
        if (!this.#queued) await this.#sleep(MAX_RETRY_MS);
        if (this.#closed || this.#client.state !== ConnectionState.Connected)
          continue;

        this.#queued = false;
        const { signal } = this.#attempt;
        try {
          if (await this.#lock.run(() => this.#sendNext(signal))) {
            this.#queued = true;
            retry = MIN_RETRY_MS;
          }
        } catch (error) {
          this.#queued = true;
          if (this.#closed || signal.aborted) continue;
          const ready = this.#sleep(retry);
          isolate(() => this.#options.onError?.(error));
          await ready;
          retry = Math.min(retry * 2, MAX_RETRY_MS);
        }
      }
    } finally {
      unwatch();
      unobserve();
    }
  }

  /** Sends the next message and returns whether another one may follow. */
  async #sendNext(signal: AbortSignal): Promise<boolean> {
    const row = await nextWrite(this.#database, this.#queue);
    if (!row) return false;
    const { id, owner, record, dictionary } = row.write;
    const identity = clientIdentity(this.#client);

    // The bytes cannot be rebuilt for another identity or type map.
    let blocked: string | undefined;
    if (owner !== null && owner !== identity)
      blocked = "identity_changed";
    else if (!(await extendsDictionary(this.#database, dictionary!, this.#client.dictionaryIdentity ?? undefined)))
      blocked = "type_map_changed";
    await setError(this.#database, row, blocked);
    if (blocked !== undefined) return false;

    const message = (await this.#database[RAW_TRANSACTION](
      (_, { scope, encryption }) => decrypt(scope, record!, encryption),
    )) as Omit<OutboxMessage, "id">;
    const current = await this.#database[RAW_TRANSACTION](async (batch) => {
      const current = await currentWrite(batch, row);
      if (!current) return false;
      if (owner === null && identity !== null)
        saveWrite(batch, { ...current, write: { ...current.write, owner: identity } });
      return true;
    });
    if (!current || identity !== clientIdentity(this.#client)) return true;
    signal.throwIfAborted();
    const result = await this.#options.send({ ...message, id }, signal);

    await this.#database[RAW_TRANSACTION](async (batch) => {
      const current = await currentWrite(batch, row);
      if (!current) return;
      if (result)
        saveWrite(batch, {
          ...current,
          write: { ...current.write, state: "rejected", error: result.rejected },
        });
      else removeWrite(batch, current);
    });
    return true;
  }
}

/**
 * Persists prepared messages and sends them in order whenever the client is
 * connected. Retries use the stored bytes, so signatures stay valid.
 */
export function outbox(
  client: MTPClient<any>,
  database: MTPDatabase,
  options: OutboxOptions,
): Outbox {
  return new OutboxRunner(client, database, options);
}
