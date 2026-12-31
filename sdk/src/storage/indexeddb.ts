import type {
  StorageAdapter,
  StorageChange,
  StorageCommit,
  StorageQuery,
  StoredRecord,
} from "./adapter.js";
import { StorageError } from "./error.js";
import { matches, rangeBounds } from "./range.js";

const RECORDS = "records";
const REVISIONS = "revisions";
const BY_CLASS = "class";
const BY_INDEX = "index";

interface Row {
  scope: string;
  record: StoredRecord;
  // One [scope, type, index, value, key] entry per secondary index, so new indexes need no upgrade.
  entries: string[][];
}

type RecordKey = [scope: string, type: string, key: string];

function result<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export class IndexedDBAdapter implements StorageAdapter {
  readonly #name: string;
  // Listeners by the function that removes them.
  readonly #watchers = new Map<() => void, (commit?: StorageCommit) => void>();
  #database: Promise<IDBDatabase> | undefined;
  #channel: BroadcastChannel | undefined;
  #closed = false;

  constructor(name = "mtp-sdk") {
    this.#name = name;
  }

  async read(
    scope: string,
    query: StorageQuery,
    limit?: number,
  ): Promise<{ revision: number; records: StoredRecord[] }> {
    // Opening is asynchronous, so later caller mutations must not affect the query.
    query = { ...query };
    const { revision, found } = await this.#select(scope, query, (source, range) =>
      result<Row[]>(source.getAll(range, limit)),
    );
    const records = (found ?? []).map(({ record }) => record);
    return {
      revision,
      records:
        query.key === undefined
          ? records
          : records.filter((record) => matches(record, query)),
    };
  }

  async count(
    scope: string,
    query: StorageQuery,
  ): Promise<{ revision: number; count: number }> {
    // A single key can still be excluded by the other filters.
    if (query.key !== undefined) {
      const { revision, records } = await this.read(scope, query);
      return { revision, count: records.length };
    }
    const { revision, found } = await this.#select(
      scope,
      { ...query },
      (source, range) => result(source.count(range)),
    );
    return { revision, count: found ?? 0 };
  }

  /** Runs a request on the query's range, unless nothing can match. */
  #select<T>(
    scope: string,
    query: StorageQuery,
    request: (source: IDBObjectStore | IDBIndex, range: IDBKeyRange) => Promise<T>,
  ): Promise<{ revision: number; found?: T }> {
    return this.#transaction("readonly", async (transaction) => {
      const store = transaction.objectStore(RECORDS);
      const revision = result<number | undefined>(
        transaction.objectStore(REVISIONS).get(scope),
      );
      let found: Promise<T> | undefined;

      if (query.key !== undefined) {
        found = request(store, IDBKeyRange.only([scope, query.type, query.key]));
      } else {
        const bounds = rangeBounds(query);

        if (bounds) {
          const path = [scope, query.type];
          if (query.index !== undefined) path.push(query.index);

          // Arrays sort after strings, so [] is an upper bound for every string.
          const range = IDBKeyRange.bound(
            [...path, bounds.lower],
            [...path, bounds.upper ?? []],
            false,
            true,
          );
          found = request(
            query.index === undefined ? store : store.index(BY_INDEX),
            range,
          );
        }
      }

      const [current, value] = await Promise.all([revision, found]);
      return { revision: current ?? 0, found: value };
    });
  }

  async commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean> {
    const batch = structuredClone(changes);

    const committed = await this.#transaction(
      batch.length === 0 ? "readonly" : "readwrite",
      async (transaction) => {
        const revisions = transaction.objectStore(REVISIONS);
        const current =
          (await result<number | undefined>(revisions.get(scope))) ?? 0;
        if (current !== revision) return false;
        if (batch.length === 0) return true;

        const store = transaction.objectStore(RECORDS);
        for (const change of batch) {
          if ("delete" in change) {
            store.delete([scope, change.type, change.key]);
          } else {
            store.put({
              scope,
              record: change,
              entries: Object.entries(change.indexes).map(([index, value]) => [
                scope,
                change.type,
                index,
                value,
                change.key,
              ]),
            } satisfies Row);
          }
        }
        revisions.put(current + 1, scope);
        return true;
      },
      // Flush durable writes to disk before reporting success.
      batch.some((change) => change.class !== "cache")
        ? "strict"
        : "default",
    );

    if (committed && batch.length > 0) {
      this.#post(scope, {
        revision: revision + 1,
        changes: batch.map(({ type, key }) => ({ type, key })),
      });
    }
    return committed;
  }

  async clearCache(scope: string): Promise<StorageCommit | null> {
    const commit = await this.#transaction("readwrite", async (transaction) => {
      const store = transaction.objectStore(RECORDS);
      const keys = (await result(
        store.index(BY_CLASS).getAllKeys([scope, "cache"]),
      )) as RecordKey[];
      if (keys.length === 0) return null;

      for (const key of keys) store.delete(key);

      // Commits based on cleared records must fail their revision check.
      const revisions = transaction.objectStore(REVISIONS);
      const current =
        (await result<number | undefined>(revisions.get(scope))) ?? 0;
      revisions.put(current + 1, scope);
      return {
        revision: current + 1,
        changes: keys.map(([, type, key]) => ({ type, key })),
      };
    });

    if (commit) this.#post(scope, commit);
    return commit;
  }

  watch(scope: string, listener: (commit?: StorageCommit) => void): () => void {
    if (this.#closed) return () => {};

    const onMessage = ({
      data,
    }: MessageEvent<{ scope: string } & StorageCommit>) => {
      if (
        data?.scope === scope &&
        Number.isSafeInteger(data.revision) &&
        data.revision > 0 &&
        Array.isArray(data.changes) &&
        data.changes.every(
          (change) =>
            typeof change?.type === "string" && typeof change.key === "string",
        )
      )
        listener({ revision: data.revision, changes: data.changes });
    };
    // Pages in the back/forward cache can miss messages.
    const onPageShow = (event: PageTransitionEvent) => {
      if (event.persisted) listener();
    };

    let channel: BroadcastChannel | undefined;
    try {
      channel = this.#connect();
    } catch {
      // Some environments expose the API but disallow opening a channel.
    }
    channel?.addEventListener("message", onMessage);
    globalThis.addEventListener?.("pageshow", onPageShow);

    const unwatch = () => {
      channel?.removeEventListener("message", onMessage);
      globalThis.removeEventListener?.("pageshow", onPageShow);
      this.#watchers.delete(unwatch);
      if (!this.#watchers.size) this.#disconnect();
    };
    this.#watchers.set(unwatch, listener);
    return unwatch;
  }

  close(): void {
    this.#closed = true;
    for (const unwatch of this.#watchers.keys()) unwatch();
    this.#disconnect();
    // Operations already waiting for the database start their transactions before this closes it.
    this.#database?.then(
      (database) => database.close(),
      () => {},
    );
  }

  #connect(): BroadcastChannel | undefined {
    if (typeof BroadcastChannel === "undefined") return;
    return (this.#channel ??= new BroadcastChannel(
      `mtp-storage:${this.#name}`,
    ));
  }

  #disconnect(): void {
    this.#channel?.close();
    this.#channel = undefined;
  }

  /** Reports that the database may be gone, which restarts its revisions. */
  #reset(): void {
    for (const listener of [...this.#watchers.values()]) listener();
  }

  #post(scope: string, commit: StorageCommit): void {
    try {
      this.#connect()?.postMessage({ scope, ...commit });
    } catch {
      // The data is already committed, so a failed post must not reject the operation.
    }
    if (!this.#watchers.size) this.#disconnect();
  }

  #open(): Promise<IDBDatabase> {
    if (this.#closed) throw new StorageError("closed", "Storage adapter is closed");
    if (this.#database) return this.#database;

    const opening = new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(this.#name, 1);

      request.onupgradeneeded = () => {
        const records = request.result.createObjectStore(RECORDS, {
          keyPath: ["scope", "record.type", "record.key"],
        });
        records.createIndex(BY_CLASS, ["scope", "record.class"]);
        records.createIndex(BY_INDEX, "entries", { multiEntry: true });
        request.result.createObjectStore(REVISIONS);
      };
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const database = request.result;

        // Release the connection so another tab can upgrade or delete the database.
        database.onversionchange = ({ newVersion }) => {
          database.close();
          this.#database = undefined;
          if (newVersion === null) this.#reset();
        };
        // The browser closes the connection when the user clears site data.
        database.onclose = () => {
          this.#database = undefined;
          this.#reset();
        };
        resolve(database);
      };
    });

    this.#database = opening;
    // Let the next operation retry a failed open.
    opening.catch(() => {
      this.#database = undefined;
    });
    return opening;
  }

  async #transaction<T>(
    mode: IDBTransactionMode,
    work: (transaction: IDBTransaction) => Promise<T>,
    durability: IDBTransactionDurability = "default",
  ): Promise<T> {
    const database = await this.#open();
    const transaction = database.transaction([RECORDS, REVISIONS], mode, {
      durability,
    });

    const completed = new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve();
      transaction.onabort = () =>
        reject(
          transaction.error ??
            new DOMException("Storage transaction aborted", "AbortError"),
        );
    });
    // Failed work reports its own error, so the matching abort must not go unhandled.
    completed.catch(() => {});

    let value: T;
    try {
      value = await work(transaction);
    } catch (error) {
      try {
        transaction.abort();
      } catch {
        // A failed request may have already aborted the transaction.
      }
      throw error;
    }

    await completed;
    return value;
  }
}
