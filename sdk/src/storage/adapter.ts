export interface StoredRecord {
  type: string;
  key: string;
  version: number;
  class: "cache" | "durable";
  /** Cache limit to enforce when this value is stored or restored from a write overlay. */
  cacheLimit?: number;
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
  | StoredRecord
  // The class is only known for evicted cache records.
  | { type: string; key: string; delete: true; class?: "cache" };

export interface StorageCommit {
  // The scope revision this commit produced.
  revision: number;
  changes: readonly { type: string; key: string }[];
}

export interface StorageAdapter {
  // Return one snapshot, ordered by index value then primary key (UTF-16 code units).
  // Intersect all filters on the selected index or primary key; from is inclusive, to exclusive.
  // A positive integer limit asks for only the first records; ignoring it is allowed.
  read(
    scope: string,
    query: StorageQuery,
    limit?: number,
  ): Promise<{ revision: number; records: StoredRecord[] }>;
  // Count what an unlimited read would return. Omit it to have cache limits read those records instead.
  count?(
    scope: string,
    query: StorageQuery,
  ): Promise<{ revision: number; count: number }>;
  // Atomically check the scope revision and apply the batch. Empty batches only check.
  // Applying a nonempty batch advances the revision by exactly one.
  commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean>;
  // Clear only cache in this scope and advance its revision if changed; return null for no changes or omit unavailable metadata.
  clearCache(scope: string): Promise<StorageCommit | null | void>;
  // Report commits made outside this adapter instance, such as in other tabs.
  // Omit the commit when its changes are unknown. Returns a function that stops reporting.
  watch?(scope: string, listener: (commit?: StorageCommit) => void): () => void;
  close(): void;
}
