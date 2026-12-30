export interface StoredRecord {
  type: string;
  key: string;
  version: number;
  class: "cache" | "durable";
  encrypted: boolean;
  value: unknown;
  indexes: Record<string, string>;
}

export interface StorageRange {
  prefix?: string;
  from?: string;
  to?: string;
}

export interface StorageQuery extends StorageRange {
  type: string;
  key?: string;
  index?: string;
  equals?: string;
}

export type StorageChange =
  StoredRecord | { type: string; key: string; delete: true };

export interface StorageAdapter {
  // Return one snapshot, ordered by index value then primary key (UTF-16 code units).
  // Intersect all filters on the selected index or primary key; from is inclusive, to exclusive.
  read(
    scope: string,
    query: StorageQuery,
  ): Promise<{ revision: number; records: StoredRecord[] }>;
  // Atomically check the scope revision and apply the batch. Empty batches only check.
  commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean>;
  // Remove only cache records in this scope and advance its revision if anything changed.
  clearCache(scope: string): Promise<void>;
  close(): void;
}
