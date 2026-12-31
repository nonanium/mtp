import type { MTPSchemaInput, MTPSchemaOutput } from "../schema.js";
import type {
  StorageAdapter,
  StorageChange,
  StorageCommit,
  StorageQuery,
  StoredRecord,
} from "./adapter.js";
import {
  CACHE_INDEX,
  context,
  decode,
  encode,
  encryptionMismatch,
  isPinnedDeletion,
  newerVersion,
  parse,
  PENDING_INDEX,
  pinEdit,
  pinnedDeletion,
  type Definition,
  type StorageContext,
  type StorageEncryption,
} from "./definition.js";
import { StorageError } from "./error.js";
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

export class Conflict extends StorageError {
  constructor() {
    super("conflict", "Storage changed during the transaction");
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
  // Cache limits of the types written, to enforce in the same commit.
  readonly #limits = new Map<string, number>();

  constructor(
    private readonly adapter: StorageAdapter,
    private readonly scope: string,
  ) {}

  stage(change: StorageChange) {
    if (
      !("delete" in change) && change.class === "cache" &&
      change.cacheLimit !== undefined
    ) this.#limits.set(change.type, change.cacheLimit);
    this.changes.set(JSON.stringify([change.type, change.key]), change);
  }

  // Limited reads fetch that many stored rows before overlaying the staged changes.
  async read(query: StorageQuery, limit?: number) {
    const { revision, records } = await this.adapter.read(
      this.scope,
      query,
      limit,
    );
    this.#expect(revision);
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

  #expect(revision: number): void {
    this.revision ??= revision;
    if (this.revision !== revision) throw new Conflict();
  }

  /** Stages the removal of the oldest cache records beyond each limit. */
  async #evict(): Promise<void> {
    for (const [type, keep] of this.#limits) {
      const query = { type, index: CACHE_INDEX };
      if (!this.adapter.count) {
        const cache = (await this.read(query)).filter((row) => row.class === "cache");
        for (const { key } of cache.slice(0, Math.max(0, cache.length - keep)))
          this.stage({ type, key, delete: true, class: "cache" });
        continue;
      }

      const staged = [...this.changes.values()].filter(
        (change) => change.type === type,
      );
      const { revision, count } = await this.adapter.count(this.scope, query);
      this.#expect(revision);

      const added = staged.filter((change) => matches(change, query)).length;
      if (count + added <= keep) continue;

      // Staged changes can replace records that were already counted.
      const replaced = await Promise.all(
        staged.map(async ({ key }) => {
          const stored = await this.adapter.read(this.scope, { ...query, key });
          this.#expect(stored.revision);
          return stored.records.length;
        }),
      );
      const excess =
        count + added - replaced.reduce((sum, n) => sum + n, 0) - keep;
      if (excess <= 0) continue;

      const oldest = await this.read(query, excess + staged.length);
      const cache = oldest.filter((row) => row.class === "cache");
      for (const { key } of cache.slice(0, excess))
        this.stage({ type, key, delete: true, class: "cache" });
    }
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
    await this.#evict();
    const changes = [...this.changes.values()];
    await this.#apply(changes);
    if (changes.length) return { revision: this.revision + 1, changes };
  }
}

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
  ): Promise<StoredRecord | undefined> {
    const [existing] = await target.read({ type, key });
    if (existing && existing.version > version)
      throw newerVersion(type);
    if (
      existing?.version === version && !isPinnedDeletion(existing) &&
      existing.encrypted !== encrypted
    ) throw encryptionMismatch(type);
    return existing;
  }

  return {
    async get(d, ...keys) {
      const key = d.kind === "variable" ? "" : keys[0]!;
      context(scope, d, key);
      const [record] = await batch(d).read({ type: d.type, key });
      if (record && !isPinnedDeletion(record)) {
        const decoded = await load(d, record);
        if ("record" in decoded) batch(d).stage(decoded.record);
        return decoded.output;
      }
      if (Object.hasOwn(d, "default"))
        return parse(d, structuredClone(d.default));
    },
    async set(d, ...args) {
      const key = d.kind === "variable" ? "" : (args[0] as string);
      const address = context(scope, d, key);
      const target = batch(d);
      const { record } = await encode(d, address, args.at(-1), encryption);
      const existing = await writable(target, address, record.encrypted);
      const pending =
        existing !== undefined &&
        Object.hasOwn(existing.indexes, PENDING_INDEX);
      target.stage(pending ? pinEdit(record) : record);
    },
    async delete(d, ...keys) {
      const key = d.kind === "variable" ? "" : keys[0]!;
      const address = context(scope, d, key);
      const target = batch(d);
      const existing = await writable(target, address, d.encrypted ?? false);
      target.stage(
        existing && Object.hasOwn(existing.indexes, PENDING_INDEX)
          ? pinnedDeletion(address.type, key, true)
          : { type: address.type, key, delete: true },
      );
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
        throw new TypeError(`Unknown index: ${query.index}`);

      // Old projections cannot tell us which rows match the new index.
      const reindex = query.index !== undefined && version > 1;
      let rows = (await target.read(reindex ? { type } : query))
        .filter((record) => !isPinnedDeletion(record));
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
