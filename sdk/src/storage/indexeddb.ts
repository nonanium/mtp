import type {
  StorageAdapter,
  StorageChange,
  StorageQuery,
  StoredRecord,
} from "./adapter.js";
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

function result<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export class IndexedDBAdapter implements StorageAdapter {
  readonly #name: string;
  #database: Promise<IDBDatabase> | undefined;
  #closed = false;

  constructor(name = "mtp-sdk") {
    this.#name = name;
  }

  async read(
    scope: string,
    query: StorageQuery,
  ): Promise<{ revision: number; records: StoredRecord[] }> {
    // Opening is asynchronous, so later caller mutations must not affect the query.
    query = { ...query };

    return this.#transaction("readonly", async (transaction) => {
      const store = transaction.objectStore(RECORDS);
      const revision = result<number | undefined>(
        transaction.objectStore(REVISIONS).get(scope),
      );
      let rows: Promise<Row[]> | undefined;

      if (query.key !== undefined) {
        rows = result<Row[]>(store.getAll([scope, query.type, query.key])).then(
          (found) => found.filter(({ record }) => matches(record, query)),
        );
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
          rows = result<Row[]>(
            (query.index === undefined ? store : store.index(BY_INDEX)).getAll(
              range,
            ),
          );
        }
      }

      const [current, found] = await Promise.all([revision, rows]);
      return {
        revision: current ?? 0,
        records: (found ?? []).map(({ record }) => record),
      };
    });
  }

  async commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean> {
    const batch = structuredClone(changes);

    return this.#transaction(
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
      batch.some((change) => "delete" in change || change.class === "durable")
        ? "strict"
        : "default",
    );
  }

  async clearCache(scope: string): Promise<void> {
    await this.#transaction("readwrite", async (transaction) => {
      const store = transaction.objectStore(RECORDS);
      const keys = await result(
        store.index(BY_CLASS).getAllKeys([scope, "cache"]),
      );
      if (keys.length === 0) return;

      for (const key of keys) store.delete(key);

      // Commits based on cleared records must fail their revision check.
      const revisions = transaction.objectStore(REVISIONS);
      const current =
        (await result<number | undefined>(revisions.get(scope))) ?? 0;
      revisions.put(current + 1, scope);
    });
  }

  close(): void {
    this.#closed = true;
    // Operations already waiting for the database start their transactions before this closes it.
    this.#database?.then(
      (database) => database.close(),
      () => {},
    );
  }

  #open(): Promise<IDBDatabase> {
    if (this.#closed) throw new Error("Storage adapter is closed");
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
        database.onversionchange = () => {
          database.close();
          this.#database = undefined;
        };
        database.onclose = () => {
          this.#database = undefined;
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
