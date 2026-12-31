import type {
  StorageAdapter,
  StorageChange,
  StorageCommit,
  StorageQuery,
  StoredRecord,
} from "./adapter.js";
import { compareStrings, matches, rangeBounds } from "./range.js";

interface Entry {
  value: string;
  key: string;
}

interface Table {
  records: Map<string, StoredRecord>;
  // Entries sorted by value, then key. The undefined index holds the primary keys.
  indexes: Map<string | undefined, Entry[]>;
}

interface Scope {
  revision: number;
  tables: Map<string, Table>;
}

function lowerBound(
  entries: readonly Entry[],
  value: string,
  key = "",
): number {
  let low = 0;
  let high = entries.length;

  while (low < high) {
    const middle = (low + high) >>> 1;
    const entry = entries[middle];
    if (
      (compareStrings(entry.value, value) || compareStrings(entry.key, key)) < 0
    ) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }

  return low;
}

function indexEntries(record: StoredRecord): [string | undefined, string][] {
  return [[undefined, record.key], ...Object.entries(record.indexes)];
}

function remove(table: Table, key: string): void {
  const record = table.records.get(key);
  if (!record) return;

  table.records.delete(key);
  for (const [index, value] of indexEntries(record)) {
    const entries = table.indexes.get(index)!;
    entries.splice(lowerBound(entries, value, key), 1);
    if (entries.length === 0) table.indexes.delete(index);
  }
}

function insert(table: Table, record: StoredRecord): void {
  table.records.set(record.key, record);

  for (const [index, value] of indexEntries(record)) {
    let entries = table.indexes.get(index);
    if (!entries) table.indexes.set(index, (entries = []));
    entries.splice(lowerBound(entries, value, record.key), 0, {
      value,
      key: record.key,
    });
  }
}

export class MemoryAdapter implements StorageAdapter {
  readonly #scopes = new Map<string, Scope>();
  #closed = false;

  async read(
    scope: string,
    query: StorageQuery,
    limit?: number,
  ): Promise<{ revision: number; records: StoredRecord[] }> {
    this.#assertOpen();
    const state = this.#scopes.get(scope);
    const table = state?.tables.get(query.type);
    let records: StoredRecord[] = [];

    if (table && query.key !== undefined) {
      const record = table.records.get(query.key);
      if (record && matches(record, query)) records = [record];
    } else if (table) {
      const bounds = rangeBounds(query);
      const entries = table.indexes.get(query.index);

      if (bounds && entries) {
        const start = lowerBound(entries, bounds.lower);
        const end = bounds.upper === undefined
          ? entries.length
          : lowerBound(entries, bounds.upper);
        records = entries
          .slice(start, limit === undefined ? end : Math.min(end, start + limit))
          .map(({ key }) => table.records.get(key)!);
      }
    }

    return {
      revision: state?.revision ?? 0,
      // Clone separately so returned records never share nested values.
      records: records.map((record) => structuredClone(record)),
    };
  }

  async commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean> {
    this.#assertOpen();
    const state = this.#scopes.get(scope) ?? {
      revision: 0,
      tables: new Map<string, Table>(),
    };
    if (state.revision !== revision) return false;
    if (changes.length === 0) return true;

    // Clone the whole batch first so an uncloneable value leaves the scope untouched.
    for (const change of structuredClone(changes)) {
      let table = state.tables.get(change.type);
      if (!table) {
        state.tables.set(
          change.type,
          (table = { records: new Map(), indexes: new Map() }),
        );
      }

      remove(table, change.key);
      if (!("delete" in change)) insert(table, change);
      if (table.records.size === 0) state.tables.delete(change.type);
    }

    state.revision++;
    this.#scopes.set(scope, state);
    return true;
  }

  async clearCache(scope: string): Promise<StorageCommit | null> {
    this.#assertOpen();
    const state = this.#scopes.get(scope);
    if (!state) return null;
    const changes: StorageCommit["changes"][number][] = [];

    for (const [type, table] of state.tables) {
      const size = table.records.size;
      for (const [key, record] of table.records) {
        if (record.class === "cache") {
          table.records.delete(key);
          changes.push({ type, key });
        }
      }
      if (table.records.size === size) continue;

      if (table.records.size === 0) {
        state.tables.delete(type);
        continue;
      }
      for (const [index, entries] of table.indexes) {
        const kept = entries.filter(({ key }) => table.records.has(key));
        if (kept.length > 0) table.indexes.set(index, kept);
        else table.indexes.delete(index);
      }
    }

    // Commits based on cleared records must fail their revision check.
    return changes.length ? { revision: ++state.revision, changes } : null;
  }

  async evictCache(
    scope: string,
    type: string,
    index: string,
    keep: number,
  ): Promise<StorageCommit | null> {
    this.#assertOpen();
    const state = this.#scopes.get(scope);
    const table = state?.tables.get(type);
    const cached = (table?.indexes.get(index) ?? []).filter(
      ({ key }) => table!.records.get(key)!.class === "cache",
    );
    const excess = cached.slice(0, Math.max(0, cached.length - keep));
    if (!state || !table || !excess.length) return null;

    for (const { key } of excess) remove(table, key);
    if (table.records.size === 0) state.tables.delete(type);
    return {
      revision: ++state.revision,
      changes: excess.map(({ key }) => ({ type, key })),
    };
  }

  close(): void {
    this.#closed = true;
    this.#scopes.clear();
  }

  #assertOpen(): void {
    if (this.#closed) throw new Error("Storage adapter is closed");
  }
}
