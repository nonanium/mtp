import type { StorageAdapter } from "./adapter.js";
import type { StorageEncryption } from "./definition.js";
import { IndexedDBAdapter } from "./indexeddb.js";
import { MemoryAdapter } from "./memory.js";
import {
  Batch,
  Conflict,
  operations,
  type StorageTransaction,
} from "./transaction.js";

export {
  variable,
  collection,
  type StorageContext,
  type StorageEncryption,
} from "./definition.js";
export type { StorageTransaction } from "./transaction.js";
export type * from "./adapter.js";
export type { MTPSchema } from "../schema.js";
export { IndexedDBAdapter, MemoryAdapter };

export class MTPDatabase implements StorageTransaction {
  readonly #scope: string;
  readonly #adapter: StorageAdapter;
  readonly #ephemeral = new MemoryAdapter();
  readonly #encryption?: StorageEncryption;
  #queue = Promise.resolve();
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

  async #enqueue<T>(work: () => Promise<T>): Promise<T> {
    if (this.#closed) throw new Error("Storage is closed");
    const previous = this.#queue;
    let release!: () => void;
    this.#queue = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await work();
    } finally {
      release();
    }
  }

  transaction<T>(work: (tx: StorageTransaction) => Promise<T>): Promise<T> {
    // Serializing locally keeps ephemeral changes invisible until the persistent commit succeeds.
    return this.#enqueue(async () => {
      for (let attempt = 0; ; attempt++) {
        const persistent = new Batch(this.#adapter, this.#scope);
        const ephemeral = new Batch(this.#ephemeral, this.#scope);
        try {
          const result = await work(
            operations(this.#scope, persistent, ephemeral, this.#encryption),
          );
          await persistent.commit();
          await ephemeral.commit();
          return result;
        } catch (error) {
          if (!(error instanceof Conflict) || attempt >= 31) throw error;
        }
      }
    });
  }

  clearCache() {
    return this.#enqueue(() => this.#adapter.clearCache(this.#scope));
  }

  async close() {
    this.#closed = true;
    await this.#queue;
    this.#adapter.close();
    this.#ephemeral.close();
  }
}
