import type { MTPStorageType } from "mtp/type-map";
import type { MTPSchema, MTPSchemaInput, MTPSchemaOutput } from "../schema.js";
import type { QueuedMessage, QueuedWrite } from "../sync/queue.js";
import type {
  StorageSync,
  SyncDiagnostics,
  SyncOptions,
  SyncStatus,
} from "../sync/sync.js";
import type { RecordState } from "../sync/writes.js";
import type { StorageAdapter, StorageRange } from "./adapter.js";
import { MTPDatabase } from "./database.js";
import {
  collection,
  variable,
  type Definition,
  type StorageEncryption,
} from "./definition.js";
import { PendingWritesError, StorageError } from "./error.js";
import {
  constant,
  LOADING,
  type StorageObservable,
} from "./observable.js";

/** Connects storage to `mtp/sync`. Create one with `syncWith`. */
export interface StorageSyncEngine {
  /** Throws if a definition can never sync in this scope. */
  check(scope: string, definition: Definition): void;
  open(database: MTPDatabase, options: SyncOptions): StorageSync;
  writes(
    database: MTPDatabase,
    definitions: ReadonlyMap<string, Definition>,
  ): StorageObservable<QueuedWrite[]>;
  pending(database: MTPDatabase): Promise<(QueuedWrite | QueuedMessage)[]>;
  retry(database: MTPDatabase, scope: string, id: string): Promise<void>;
  discard(database: MTPDatabase, scope: string, id: string): Promise<void>;
  clear(
    database: MTPDatabase,
    scope: string,
    options: { discardWrites?: boolean },
  ): Promise<void>;
}

export interface StorageOptions {
  /** Keeps the data of apps and accounts on this device apart. */
  identity: string;
  /** Server scope of synced declarations that do not name one. */
  scope?: string;
  /** Required for synced declarations, see `syncWith` in `mtp/sync`. */
  sync?: StorageSyncEngine;
  encryption?: StorageEncryption;
  /** Defaults to IndexedDB. */
  adapter?: StorageAdapter;
}

interface DeclarationOptions<S extends MTPSchema, Default, Write> {
  schema: S;
  /** Returned while nothing is stored. */
  default?: Default;
  /** `durable` by default. */
  class?: "ephemeral" | "cache" | "durable";
  /** Copy the value from the server. Off by default. */
  sync?: boolean;
  /** Server scope of a synced value. */
  scope?: string;
  /**
   * Allow this app to write the value. Off by default. The server decides
   * about every write to a synced value, whatever is declared here.
   */
  write?: Write;
  /** Reject a synced write if the record changed on the server in the meantime. */
  rejectOutdated?: boolean;
  /** Encrypt the value on this device. */
  encrypted?: boolean;
  version?: number;
  migrations?: Record<number, (input: unknown) => unknown>;
}

/** Fields of a schema's input that hold strings. */
type KeyField<S extends MTPSchema> = {
  [K in keyof MTPSchemaInput<S>]-?: MTPSchemaInput<S>[K] extends string
    ? K
    : never;
}[keyof MTPSchemaInput<S>] &
  string;

interface CollectionOptions<S extends MTPSchema, Default, Write, KeyName>
  extends DeclarationOptions<S, Default, Write> {
  /** Field that holds the record key. Without it, `set` takes the key first. */
  key?: KeyName;
  indexes?: Record<
    string,
    (value: MTPSchemaOutput<S>) => string | Promise<string>
  >;
  /** Evict the oldest records beyond this number. Only for `cache`. */
  maxRecords?: number;
  /**
   * Sync only this many of the newest records, and older ones with `loadOlder`.
   * Record keys must sort by age. Has no effect without `sync`.
   */
  window?: number;
}

type Value<S extends MTPSchema, Default> =
  | MTPSchemaOutput<S>
  | ([Default] extends [undefined] ? undefined : never);

/**
 * `local` values are not synced. Undefined means that nothing is stored, and for
 * synced values also that no record is known to exist.
 */
export type ValueState = RecordState | "local" | undefined;

export interface ReadonlyVariable<S extends MTPSchema, Default = undefined> {
  readonly definition: Definition<S>;
  get(): Promise<Value<S, Default>>;
  observe(): StorageObservable<Value<S, Default>>;
  /** Observes how the value relates to the server. */
  state(): StorageObservable<ValueState>;
}

export interface WritableVariable<S extends MTPSchema, Default = undefined>
  extends ReadonlyVariable<S, Default> {
  /** Resolves once the value is stored on this device. */
  set(value: MTPSchemaInput<S>): Promise<void>;
  /** Returns the value to its default. */
  delete(): Promise<void>;
}

export interface StorageRow<S extends MTPSchema> {
  key: string;
  value: MTPSchemaOutput<S>;
}

export interface ReadonlyCollection<S extends MTPSchema, Default = undefined> {
  readonly definition: Definition<S>;
  get(key: string): Promise<Value<S, Default>>;
  /** Reads records in key order, or in the order of an index. */
  scan(
    query?: StorageRange & { index?: string; equals?: string },
  ): Promise<StorageRow<S>[]>;
  observe(key: string): StorageObservable<Value<S, Default>>;
  observe(
    range?: StorageRange & { index?: never; equals?: never },
  ): StorageObservable<StorageRow<S>[]>;
  /** Observes how one record relates to the server. */
  state(key: string): StorageObservable<ValueState>;
  /**
   * Loads the next older records of a collection with a `window`, as many as the
   * window holds by default. Resolves once they are stored, or when there are
   * none. Rejects while offline. Calls during a running load join it.
   */
  loadOlder(count?: number): Promise<void>;
  /** Keeps only the newest records of the `window` again. */
  unloadOlder(): Promise<void>;
  /** Observes whether the server may have older records that are not loaded. */
  hasOlder(): StorageObservable<boolean>;
}

export interface WritableCollection<
  S extends MTPSchema,
  Default = undefined,
  KeyName = undefined,
> extends ReadonlyCollection<S, Default> {
  /** Resolves once the record is stored on this device. */
  set(
    ...args: [KeyName] extends [string]
      ? [value: MTPSchemaInput<S>]
      : [key: string, value: MTPSchemaInput<S>]
  ): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface StorageDiagnostics {
  readonly declarations: readonly {
    readonly type: string;
    readonly kind: "variable" | "collection";
    readonly class: "ephemeral" | "cache" | "durable";
    readonly version: number;
    readonly encrypted: boolean;
    readonly write: boolean;
    /** Server scope, or null if the value stays on this device. */
    readonly scope: string | null;
  }[];
  readonly scopes: readonly {
    readonly scope: string;
    /** Missing until one of the scope's values is used. */
    readonly sync?: SyncDiagnostics;
    readonly writes: {
      readonly pending: number;
      readonly blocked: number;
      readonly rejected: number;
      /** Unix time in milliseconds of the oldest one. */
      readonly oldestAt?: number;
      /** Distinct reasons of blocked and rejected writes. */
      readonly errors: readonly string[];
    };
  }[];
}

const LOCAL = constant<ValueState>("local");
const NO_WRITES = constant<QueuedWrite[]>([]);
const ALL_LOADED = constant(false);
const OFFLINE: SyncStatus = { state: "offline" };
const CLOSED = {
  status: "error",
  error: new StorageError("closed", "Storage is closed"),
} as const;

interface Scope {
  definitions: Definition[];
  writable: Definition[];
  // Set on first use. The server needs to know every type of a scope by then.
  sync?: StorageSync;
}

interface Declared {
  definition: Definition;
  write: boolean;
  rejectOutdated: boolean;
  scope: string | null;
}

/** The operations of a database or sync for both kinds of definitions. */
interface Untyped {
  get(definition: Definition, ...key: string[]): Promise<unknown>;
  scan(definition: Definition, query?: object): Promise<unknown>;
  set(definition: Definition, ...args: unknown[]): Promise<unknown>;
  delete(definition: Definition, ...args: unknown[]): Promise<unknown>;
  observe(
    definition: Definition,
    selector?: string | StorageRange,
  ): StorageObservable<unknown>;
  recordState(
    definition: Definition,
    ...key: string[]
  ): StorageObservable<ValueState>;
  loadOlder(definition: Definition, count?: number): Promise<void>;
  unloadOlder(definition: Definition): Promise<void>;
  hasOlder(definition: Definition): StorageObservable<boolean>;
}

/** Leaves out what is not set, because an explicit undefined is a default too. */
function definitionOptions<S extends MTPSchema>(
  options: DeclarationOptions<S, any, unknown>,
) {
  const { class: storageClass, default: initial, encrypted, version, migrations } =
    options;
  return {
    ...(storageClass === undefined ? {} : { class: storageClass }),
    ...(initial === undefined ? {} : { default: initial }),
    ...(encrypted === undefined ? {} : { encrypted }),
    ...(version === undefined ? {} : { version }),
    ...(migrations === undefined ? {} : { migrations }),
  };
}

function recordKey(type: string, field: string, value: unknown): string {
  const key = (value as Record<string, unknown> | null)?.[field];
  if (typeof key !== "string")
    throw new StorageError(
      "invalid_value",
      `Invalid value for ${type}: ${field} must be a string`,
    );
  return key;
}

/** One place for an app's state, on this device and synced. */
export class MTPStorage {
  /** For transactions on local values, `sync` and `outbox`. */
  readonly database: MTPDatabase;
  readonly #options: StorageOptions;
  readonly #declared = new Map<string, Declared>();
  readonly #definitions = new Map<string, Definition>();
  readonly #scopes = new Map<string, Scope>();
  #closing?: Promise<void>;
  #cleared = false;

  constructor(options: StorageOptions) {
    const { identity, adapter, encryption } = options;
    if (typeof identity !== "string" || !identity)
      throw new TypeError("Storage requires an identity");
    this.#options = { ...options };
    this.database = new MTPDatabase({ scope: identity, adapter, encryption });
  }

  /** Declares a single value. */
  variable<
    S extends MTPSchema,
    Default extends MTPSchemaInput<NoInfer<S>> | undefined = undefined,
    const Write extends boolean = false,
  >(
    type: MTPStorageType,
    options: DeclarationOptions<S, Default, Write>,
  ): [Write] extends [true]
    ? WritableVariable<S, Default>
    : ReadonlyVariable<S, Default> {
    const declared = this.#declare(
      variable(type, options.schema, definitionOptions(options)),
      options,
    );
    return this.#handle(declared) as any;
  }

  /** Declares records that share a schema. */
  collection<
    S extends MTPSchema,
    Default extends MTPSchemaInput<NoInfer<S>> | undefined = undefined,
    const Write extends boolean = false,
    const KeyName extends KeyField<NoInfer<S>> | undefined = undefined,
  >(
    type: MTPStorageType,
    options: CollectionOptions<S, Default, Write, KeyName>,
  ): [Write] extends [true]
    ? WritableCollection<S, Default, KeyName>
    : ReadonlyCollection<S, Default> {
    const { indexes, maxRecords, window } = options;
    const declared = this.#declare(
      collection(type, options.schema, {
        ...definitionOptions(options),
        ...(indexes ? { indexes } : {}),
        ...(maxRecords === undefined ? {} : { maxRecords }),
        ...(window === undefined ? {} : { window }),
      }) as Definition,
      options,
    );
    return this.#handle(declared, options.key) as any;
  }

  /**
   * Observes the sync status of a scope. Subscribing starts its sync. A scope
   * without declarations stays `offline`.
   */
  status(scope = this.#options.scope): {
    readonly subscribe: (listener: () => void) => () => void;
    readonly getSnapshot: () => SyncStatus;
  } {
    return {
      subscribe: (listener) =>
        scope !== undefined && this.#scopes.has(scope) && !this.#closing
          ? this.#start(scope).status.subscribe(listener)
          : () => {},
      getSnapshot: () =>
        this.#scopes.get(scope!)?.sync?.status.getSnapshot() ?? OFFLINE,
    };
  }

  /** Observes writes the server has not confirmed, in order per scope. */
  writes(): StorageObservable<QueuedWrite[]> {
    return (
      this.#options.sync?.writes(this.database, this.#definitions) ?? NO_WRITES
    );
  }

  /** Tries a blocked write again, or queues a rejected one as a new write. */
  async retry(id: string): Promise<void> {
    const scope = await this.#scopeOf(id);
    if (scope !== undefined)
      await this.#options.sync!.retry(this.database, scope, id);
  }

  /** Drops a queued, blocked or rejected write and its local value. */
  async discard(id: string): Promise<void> {
    const scope = await this.#scopeOf(id);
    if (scope !== undefined)
      await this.#options.sync!.discard(this.database, scope, id);
  }

  /**
   * Describes declarations and sync for a bug report. It contains no keys or
   * values, but error messages, including those of your schemas and server.
   */
  async diagnostics(): Promise<StorageDiagnostics> {
    const writes = await this.#pending();
    return {
      declarations: [...this.#declared.values()].map(
        ({ definition, write, scope }) => ({
          type: definition.type,
          kind: definition.kind,
          class: definition.class ?? "durable",
          version: definition.version ?? 1,
          encrypted: definition.encrypted ?? false,
          write,
          scope,
        }),
      ),
      scopes: [...this.#scopes].map(([scope, { sync }]) => {
        const own = writes.filter(
          (write) => write.scope === scope,
        );
        const count = (state: QueuedWrite["state"]) =>
          own.filter((write) => write.state === state).length;
        const errors = own.flatMap(({ error }) => error ?? []);
        return {
          scope,
          ...(sync ? { sync: sync.diagnostics() } : {}),
          writes: {
            pending: count("pending"),
            blocked: count("blocked"),
            rejected: count("rejected"),
            ...(own.length
              ? { oldestAt: Math.min(...own.map(({ createdAt }) => createdAt)) }
              : {}),
            errors: [...new Set(errors)],
          },
        };
      }),
    };
  }

  /**
   * Stops sync and closes the database. Everything stays stored by default.
   *
   * With `clear`, removes cached data and everything the declared scopes
   * delivered, for example on logout. Values that only exist on this device
   * stay. Rejects with `PendingWritesError` and stays open if that would lose
   * writes, unless `discardWrites` is set.
   */
  async close({
    clear = false,
    discardWrites = false,
  }: { clear?: boolean; discardWrites?: boolean } = {}): Promise<void> {
    if (clear && !discardWrites && !this.#closing) {
      const write = (await this.#pending()).find(({ scope }) =>
        this.#scopes.has(scope),
      );
      if (write) throw new PendingWritesError(write.scope);
    }
    this.#closing ??= this.#close(clear, discardWrites);
    await this.#closing;
    if (clear && !this.#cleared)
      throw new StorageError("closed", "Storage was already closed without clearing it");
  }

  async #close(clear: boolean, discardWrites: boolean): Promise<void> {
    await Promise.all(
      [...this.#scopes.values()].map(({ sync }) => sync?.close()),
    );
    try {
      if (!clear) return;
      for (const scope of this.#scopes.keys())
        await this.#options.sync!.clear(this.database, scope, { discardWrites });
      await this.database.clearCache();
      this.#cleared = true;
    } catch (error) {
      if (error instanceof PendingWritesError) {
        // A write was queued after the check, maybe by another tab. Stay open for a decision.
        for (const target of this.#scopes.values()) target.sync = undefined;
        this.#closing = undefined;
      }
      throw error;
    } finally {
      if (this.#closing) await this.database.close();
    }
  }

  async #pending(): Promise<QueuedWrite[]> {
    const queued = await this.#options.sync?.pending(this.database);
    return (queued ?? []).filter((write) => "scope" in write);
  }

  async #scopeOf(id: string): Promise<string | undefined> {
    return (await this.#pending()).find((write) => write.id === id)?.scope;
  }

  #declare(
    definition: Definition,
    options: DeclarationOptions<any, unknown, unknown>,
  ): Declared {
    const { type } = definition;
    if (this.#declared.has(type))
      throw new TypeError(`${type} is already declared`);

    const declared: Declared = {
      definition,
      write: options.write === true,
      rejectOutdated: options.rejectOutdated ?? false,
      scope: null,
    };
    if (options.sync) {
      const engine = this.#options.sync;
      const scope = options.scope ?? this.#options.scope;
      if (!engine)
        throw new TypeError(`${type} needs createStorage({ sync }) to sync`);
      if (scope === undefined)
        throw new TypeError(`${type} needs a scope to sync`);
      engine.check(scope, definition);

      const target = this.#scopes.get(scope) ?? { definitions: [], writable: [] };
      if (target.sync)
        throw new TypeError(
          `Declare ${type} before using other values of scope ${scope}`,
        );
      target.definitions.push(definition);
      if (declared.write) target.writable.push(definition);
      this.#scopes.set(scope, target);
      declared.scope = scope;
    }
    this.#declared.set(type, declared);
    this.#definitions.set(type, definition);
    return declared;
  }

  /** Returns the running sync of a declared scope. */
  #start(scope: string): StorageSync {
    if (this.#closing) throw new StorageError("closed", "Storage is closed");
    const target = this.#scopes.get(scope)!;
    return (target.sync ??= this.#options.sync!.open(this.database, {
      scope,
      definitions: target.definitions,
      writable: target.writable,
    }));
  }

  #handle(
    { definition, write, rejectOutdated, scope }: Declared,
    field?: string,
  ) {
    const database = this.database as unknown as Untyped;
    const start = () => this.#start(scope!) as unknown as Untyped;
    const assertWritable = () => {
      if (!write)
        throw new StorageError("read_only", `${definition.type} is read-only`);
    };
    /** Observes sync once someone subscribes, because that starts it. */
    const observeSync = <T>(
      open: (sync: Untyped) => StorageObservable<T>,
    ): StorageObservable<T> => {
      let source: StorageObservable<T> | undefined;
      return {
        subscribe: (listener) => {
          if (!source && this.#closing) return () => {};
          source ??= open(start());
          return source.subscribe(listener);
        },
        getSnapshot: () => source?.getSnapshot() ?? (this.#closing ? CLOSED : LOADING),
      };
    };

    return {
      definition,
      get: async (...key: string[]) => {
        if (scope !== null) start();
        return database.get(definition, ...key);
      },
      scan: async (query?: object) => {
        if (scope !== null) start();
        return database.scan(definition, query);
      },
      observe: (selector?: string | StorageRange) => {
        const values = database.observe(definition, selector);
        if (scope === null) return values;
        return {
          ...values,
          subscribe: (listener: () => void) => {
            // A closed database reports the error to the observer.
            if (!this.#closing) start();
            return values.subscribe(listener);
          },
        };
      },
      state: (...key: string[]): StorageObservable<ValueState> =>
        scope === null
          ? LOCAL
          : observeSync((sync) => sync.recordState(definition, ...key)),
      loadOlder: async (count?: number) => {
        if (scope !== null) await start().loadOlder(definition, count);
      },
      unloadOlder: async () => {
        if (scope !== null) await start().unloadOlder(definition);
      },
      hasOlder: () =>
        scope === null
          ? ALL_LOADED
          : observeSync((sync) => sync.hasOlder(definition)),
      set: async (...args: unknown[]) => {
        assertWritable();
        const address =
          field === undefined
            ? args
            : [recordKey(definition.type, field, args[0]), args[0]];
        if (scope === null) await database.set(definition, ...address);
        else await start().set(definition, ...address, { rejectOutdated });
      },
      delete: async (...key: string[]) => {
        assertWritable();
        if (scope === null) await database.delete(definition, ...key);
        else await start().delete(definition, ...key, { rejectOutdated });
      },
    };
  }
}

/** Opens storage for one app and account. Declare every value on the result. */
export function createStorage(options: StorageOptions): MTPStorage {
  return new MTPStorage(options);
}
