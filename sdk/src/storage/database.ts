import type { MTPSchemaOutput } from "../schema.js";
import type {
  StorageAdapter,
  StorageCommit,
  StorageQuery,
  StorageRange,
} from "./adapter.js";
import {
  CACHE_INDEX,
  type Definition,
  type StorageEncryption,
} from "./definition.js";
import { IndexedDBAdapter } from "./indexeddb.js";
import { MemoryAdapter } from "./memory.js";
import type { StorageObservable } from "./observable.js";
import { ObserverRegistry } from "./observer-registry.js";
import {
  Batch,
  operations,
  RAW_OBSERVE,
  RAW_TRANSACTION,
  retryConflicts,
  type RawContext,
  type StorageTransaction,
} from "./transaction.js";

export class MTPDatabase implements StorageTransaction {
  readonly #scope: string;
  readonly #adapter: StorageAdapter;
  readonly #ephemeral = new MemoryAdapter();
  readonly #encryption?: StorageEncryption;
  readonly #observers: ObserverRegistry;
  #queue = Promise.resolve();
  #committing?: Promise<void>;
  #closed = false;

  constructor(options: {
    scope: string;
    adapter?: StorageAdapter;
    encryption?: StorageEncryption;
  }) {
    if (typeof options.scope !== "string" || !options.scope)
      throw new TypeError("Storage requires an identity scope");
    this.#scope = options.scope;
    this.#adapter = options.adapter ?? new IndexedDBAdapter();
    this.#encryption = options.encryption;
    this.#observers = new ObserverRegistry({
      begin: () => this.#begin(),
      committing: () => this.#committing,
      migrate: (persistent, ephemeral, current) =>
        this.#enqueue(async () => {
          // Refreshes read outside the write queue; validate memory before writing to disk.
          await ephemeral.check();
          if (!current()) return false;
          await this.#commit(persistent, ephemeral);
          return true;
        }),
      watch: (listener) => this.#adapter.watch?.(this.#scope, listener),
    });
  }

  readonly get: StorageTransaction["get"] = (d, ...keys) =>
    this.transaction((tx) => tx.get(d, ...keys));
  readonly set: StorageTransaction["set"] = async (d, ...args) => {
    const snapshot = structuredClone(args);
    return this.transaction((tx) => tx.set(d, ...snapshot));
  };
  readonly delete: StorageTransaction["delete"] = (d, ...keys) =>
    this.transaction((tx) => tx.delete(d, ...keys));
  readonly scan: StorageTransaction["scan"] = (d, query) =>
    this.transaction((tx) => tx.scan(d, query));

  observe<D extends Definition & { kind: "variable" }>(
    definition: D,
  ): StorageObservable<MTPSchemaOutput<D["schema"]> | undefined>;
  observe<D extends Definition & { kind: "collection" }>(
    definition: D,
    key: string,
  ): StorageObservable<MTPSchemaOutput<D["schema"]> | undefined>;
  observe<D extends Definition & { kind: "collection" }>(
    definition: D,
    range?: StorageRange & { index?: never; equals?: never },
  ): StorageObservable<{ key: string; value: MTPSchemaOutput<D["schema"]> }[]>;
  observe(
    definition:
      | (Definition & { kind: "variable" })
      | (Definition & { kind: "collection" }),
    selector: string | (StorageRange & { index?: never; equals?: never }) = {},
  ): StorageObservable<unknown> {
    const { type } = definition;
    const persistent = definition.class !== "ephemeral";

    if (definition.kind === "variable") {
      return this.#observers.observe(persistent, { type, key: "" }, (tx) =>
        tx.get(definition),
      );
    }

    if (typeof selector === "string") {
      return this.#observers.observe(
        persistent,
        { type, key: selector },
        (tx) => tx.get(definition, selector),
      );
    }

    if (selector.index !== undefined || selector.equals !== undefined)
      throw new TypeError("Observing an index query is not supported");
    const query = { ...selector, type };
    return this.#observers.observe(persistent, query, (tx) =>
      tx.scan(definition, query),
    );
  }

  #begin() {
    const persistent = new Batch(this.#adapter, this.#scope);
    const ephemeral = new Batch(this.#ephemeral, this.#scope);
    return {
      persistent,
      ephemeral,
      tx: operations(this.#scope, persistent, ephemeral, this.#encryption),
    };
  }

  async #enqueue<T>(work: () => Promise<T>): Promise<T> {
    if (this.#closed) throw new Error("Storage is closed");
    const result = this.#queue.then(work);
    this.#queue = result.then(
      () => {},
      () => {},
    );
    return result;
  }

  async #commit(persistent: Batch, ephemeral: Batch): Promise<void> {
    const apply = async () => {
      const disk = await persistent.commit();
      const local = await ephemeral.commit();
      this.#observers.committed(persistent.revision, disk, local);
    };

    const commit = apply();
    if (!persistent.changes.size && !ephemeral.changes.size) return commit;
    await this.#trackCommit(commit);
  }

  async #trackCommit(commit: Promise<void>): Promise<void> {
    this.#committing = commit;
    try {
      await commit;
    } finally {
      this.#committing = undefined;
    }
  }

  transaction<T>(work: (tx: StorageTransaction) => Promise<T>): Promise<T> {
    // Serializing locally keeps ephemeral changes invisible until the persistent commit succeeds.
    return this.#transact(({ tx }) => work(tx));
  }

  /** @internal */
  [RAW_TRANSACTION]<T>(
    work: (batch: Batch, context: RawContext) => Promise<T>,
  ): Promise<T> {
    return this.#transact(({ persistent }) => work(persistent, {
      scope: this.#scope,
      encryption: this.#encryption,
    }));
  }

  /** @internal The query only selects which changes trigger another read. */
  [RAW_OBSERVE]<T>(
    query: StorageQuery,
    read: (batch: Batch, context: RawContext) => Promise<T>,
  ): StorageObservable<T> {
    return this.#observers.observe(true, query, (_, batch) =>
      read(batch, { scope: this.#scope, encryption: this.#encryption }),
    );
  }

  #transact<T>(work: (batch: { persistent: Batch; tx: StorageTransaction }) => Promise<T>): Promise<T> {
    return this.#enqueue(() =>
      retryConflicts(async () => {
        const batch = this.#begin();
        const result = await work(batch);
        await this.#commit(batch.persistent, batch.ephemeral);
        // The write is committed, so a failed eviction only waits for the next one.
        await this.#evict(batch.persistent.limits).catch(() => {});
        return result;
      }),
    );
  }

  async #evict(limits: ReadonlyMap<string, number>): Promise<void> {
    for (const [type, keep] of limits)
      await this.#removeCache((adapter) =>
        adapter.evictCache!(this.#scope, type, CACHE_INDEX, keep),
      );
  }

  #removeCache(
    remove: (adapter: StorageAdapter) => Promise<StorageCommit | null | void>,
  ): Promise<void> {
    const apply = async () => {
      const commit = await remove(this.#adapter);
      if (commit !== null) this.#observers.report(commit || undefined);
    };
    return this.#trackCommit(apply());
  }

  clearCache() {
    return this.#enqueue(() =>
      this.#removeCache((adapter) => adapter.clearCache(this.#scope)),
    );
  }

  async close() {
    this.#closed = true;
    this.#observers.close();
    await this.#queue;
    this.#adapter.close();
    this.#ephemeral.close();
  }
}
