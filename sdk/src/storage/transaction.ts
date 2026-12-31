import type { MTPSchemaInput, MTPSchemaOutput } from "../schema.js";
import type {
  StorageAdapter,
  StorageChange,
  StorageCommit,
  StorageQuery,
  StoredRecord,
} from "./adapter.js";
import {
  context,
  decode,
  encode,
  type Definition,
  type StorageContext,
  type StorageEncryption,
} from "./definition.js";
import { compareRecords, matches } from "./range.js";

export type Key<D extends Definition> = D["kind"] extends "collection"
  ? [key: string]
  : D["kind"] extends "variable"
    ? []
    : never;
type Scan = Omit<StorageQuery, "type" | "key">;

export interface StorageTransaction {
  get<D extends Definition>(
    definition: D,
    ...key: Key<D>
  ): Promise<MTPSchemaOutput<D["schema"]> | undefined>;
  set<D extends Definition>(
    definition: D,
    ...args: [...Key<D>, value: MTPSchemaInput<D["schema"]>]
  ): Promise<void>;
  delete<D extends Definition>(definition: D, ...key: Key<D>): Promise<void>;
  scan<D extends Definition & { kind: "collection" }>(
    definition: D,
    query?: Scan,
  ): Promise<{ key: string; value: MTPSchemaOutput<D["schema"]> }[]>;
}

export class Conflict extends Error {
  constructor() {
    super("Storage changed during the transaction");
  }
}

/** Runs the whole attempt again when another writer got in between. */
export async function retryConflicts<T>(attempt: () => Promise<T>): Promise<T> {
  for (let retries = 0; ; retries++) {
    try {
      return await attempt();
    } catch (error) {
      if (!(error instanceof Conflict) || retries >= 31) throw error;
    }
  }
}

export class Batch {
  revision?: number;
  readonly changes = new Map<string, StorageChange>();
  // Cache limits of the types written, to enforce after the commit.
  readonly limits = new Map<string, number>();

  constructor(
    private readonly adapter: StorageAdapter,
    private readonly scope: string,
  ) {}

  stage(change: StorageChange) {
    this.changes.set(JSON.stringify([change.type, change.key]), change);
  }

  /** Stages a record under its definition's cache limit. */
  put({ type, maxRecords }: Definition, record: StoredRecord) {
    if (maxRecords !== undefined) {
      if (!this.adapter.evictCache)
        throw new Error("The storage adapter does not support cache limits");
      this.limits.set(type, maxRecords);
    }
    this.stage(record);
  }

  // A limit applies before staged changes, so do not combine it with changes to the same rows.
  async read(query: StorageQuery, limit?: number) {
    const { revision, records } = await this.adapter.read(
      this.scope,
      query,
      limit,
    );
    this.revision ??= revision;
    if (this.revision !== revision) throw new Conflict();
    if (!this.changes.size) return records;

    const result = new Map(records.map((record) => [record.key, record]));
    for (const change of this.changes.values()) {
      if (change.type !== query.type) continue;
      if (!("delete" in change) && matches(change, query))
        result.set(change.key, change);
      else result.delete(change.key);
    }
    return [...result.values()].sort((a, b) => compareRecords(a, b, query));
  }

  async check(): Promise<void> {
    await this.#apply([]);
  }

  async #apply(changes: StorageChange[]): Promise<void> {
    if (
      this.revision !== undefined &&
      !(await this.adapter.commit(this.scope, this.revision, changes))
    )
      throw new Conflict();
  }

  // Returns nothing when there were no changes to apply.
  async commit(): Promise<StorageCommit | undefined> {
    if (this.revision === undefined) return;
    const changes = [...this.changes.values()];
    await this.#apply(changes);
    if (changes.length) return { revision: this.revision + 1, changes };
  }
}

/** Index that marks synced records with their sync scope and snapshot. */
export const SYNC_INDEX = "\0sync";

/** Opens a transaction on raw persistent records for `mtp/sync`. */
export const RAW_TRANSACTION = Symbol("raw transaction");
/** Observes raw persistent records for `mtp/sync`. */
export const RAW_OBSERVE = Symbol("raw observe");

export interface RawContext {
  scope: string;
  encryption?: StorageEncryption;
}

export function operations(
  scope: string,
  persistent: Batch,
  ephemeral: Batch,
  encryption?: StorageEncryption,
): StorageTransaction {
  const batch = (d: Definition) =>
    d.class === "ephemeral" ? ephemeral : persistent;

  function load(d: Definition, record: StoredRecord) {
    return decode(d, context(scope, d, record.key), record, encryption);
  }

  async function writable(
    target: Batch,
    { type, key, version }: StorageContext,
    encrypted: boolean,
  ) {
    const [existing] = await target.read({ type, key });
    if (existing && existing.version > version)
      throw new Error(`Newer storage version for ${type}`);
    if (existing?.version === version && existing.encrypted !== encrypted)
      throw new Error(`Encryption mismatch for ${type}`);
  }

  return {
    async get(d, ...keys) {
      const key = d.kind === "variable" ? "" : keys[0]!;
      context(scope, d, key);
      const [record] = await batch(d).read({ type: d.type, key });
      if (record) {
        const decoded = await load(d, record);
        if ("record" in decoded) batch(d).stage(decoded.record);
        return decoded.output;
      }
      if (Object.hasOwn(d, "default"))
        return d.schema.parseAsync(structuredClone(d.default));
    },
    async set(d, ...args) {
      const key = d.kind === "variable" ? "" : (args[0] as string);
      const address = context(scope, d, key);
      const target = batch(d);
      const { record } = await encode(d, address, args.at(-1), encryption);
      await writable(target, address, record.encrypted);
      target.put(d, record);
    },
    async delete(d, ...keys) {
      const key = d.kind === "variable" ? "" : keys[0]!;
      const address = context(scope, d, key);
      const target = batch(d);
      await writable(target, address, d.encrypted ?? false);
      target.stage({ type: address.type, key, delete: true });
    },
    async scan(d, options = {}) {
      const { type, version } = context(scope, d, "");
      const query = { ...options, type };
      const target = batch(d);
      const migrated = new Map<
        string,
        { record: StoredRecord; output: unknown }
      >();
      if (
        query.index !== undefined &&
        !Object.hasOwn(d.indexes ?? {}, query.index)
      )
        throw new Error(`Unknown index: ${query.index}`);

      // Old projections cannot tell us which rows match the new index.
      const reindex = query.index !== undefined && version > 1;
      let rows = await target.read(reindex ? { type } : query);
      if (reindex) {
        for (const record of rows) {
          if (record.version === version) continue;
          const decoded = await load(d, record);
          if ("record" in decoded) migrated.set(record.key, decoded);
        }
        rows = rows
          .map((record) => migrated.get(record.key)?.record ?? record)
          .filter((record) => matches(record, query))
          .sort((a, b) => compareRecords(a, b, query));
      }
      const decoded = await Promise.all(
        rows.map((record) => migrated.get(record.key) ?? load(d, record)),
      );
      // A caller can catch a scan error inside a transaction, so stage only after the whole scan succeeds.
      for (const { record } of migrated.values()) target.stage(record);
      return decoded.map((value, i) => {
        if ("record" in value && !migrated.has(value.record.key)) {
          target.stage(value.record);
        }
        return { key: rows[i].key, value: value.output };
      });
    },
  };
}
