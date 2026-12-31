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
  // Atomically check the scope revision and apply the batch. Empty batches only check.
  // Applying a nonempty batch advances the revision by exactly one.
  commit(
    scope: string,
    revision: number,
    changes: readonly StorageChange[],
  ): Promise<boolean>;
  // Clear only cache in this scope and advance its revision if changed; return null for no changes or omit unavailable metadata.
  clearCache(scope: string): Promise<StorageCommit | null | void>;
  // Keep only the last `keep` cache records that have the index, in index order. Like clearCache, never remove
  // other classes and report what changed. Omit it if definitions never set maxRecords.
  evictCache?(
    scope: string,
    type: string,
    index: string,
    keep: number,
  ): Promise<StorageCommit | null>;
  // Report commits made outside this adapter instance, such as in other tabs.
  // Omit the commit when its changes are unknown. Returns a function that stops reporting.
  watch?(scope: string, listener: (commit?: StorageCommit) => void): () => void;
  close(): void;
}
