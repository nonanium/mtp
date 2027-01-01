import type {
  MTPSchema,
  MTPSchemaInput,
  MTPSchemaOutput,
} from "../schema.js";
import type { MTPStorageType } from "mtp/type-map";
import type { StoredRecord } from "./adapter.js";
import { errorMessage, StorageError } from "./error.js";

export interface StorageContext {
  scope: string;
  type: string;
  key: string;
  version: number;
}

export interface StorageEncryption {
  encrypt(value: unknown, context: StorageContext): Promise<unknown>;
  decrypt(value: unknown, context: StorageContext): Promise<unknown>;
}

type Options<S extends MTPSchema> = {
  class?: "ephemeral" | "cache" | "durable";
  encrypted?: boolean;
  version?: number;
  migrations?: Record<number, (input: unknown) => unknown>;
  default?: MTPSchemaInput<S>;
};

type Indexes<S extends MTPSchema> = Record<
  string,
  (value: MTPSchemaOutput<S>) => string | Promise<string>
>;

export type Definition<S extends MTPSchema = MTPSchema<any, any>> =
  Options<S> & {
    type: MTPStorageType;
    schema: S;
    kind: "variable" | "collection";
    indexes?: Indexes<S>;
    // Oldest records beyond this number are evicted. Cache collections only.
    maxRecords?: number;
    // Newest records by key that sync keeps on the device. Collections only.
    window?: number;
  };

/** Orders the cache records of a type by when they were stored. */
export const CACHE_INDEX = "\0cache";
/** Marks records that show a client write the server has not settled yet. */
export const PENDING_INDEX = "\0pending";
/** Marks a local edit made on top of a pending write, with its cache position if it has one. */
const EDIT_INDEX = "\0edit";
const DELETED_INDEX = "\0deleted";

/** Keeps optimistic and local deletes distinct from a missing row. */
export function pinnedDeletion(
  type: string,
  key: string,
  edited = false,
): StoredRecord {
  return {
    type,
    key,
    version: 1,
    class: "durable",
    encrypted: false,
    value: null,
    indexes: {
      [PENDING_INDEX]: "",
      [DELETED_INDEX]: "",
      ...(edited ? { [EDIT_INDEX]: "" } : {}),
    },
  };
}

export function isPinnedDeletion({ indexes }: StoredRecord): boolean {
  return Object.hasOwn(indexes, DELETED_INDEX);
}

/** Protects a record from eviction for as long as it shows a pending write. */
export function pin(record: StoredRecord): StoredRecord {
  const { [CACHE_INDEX]: _, ...indexes } = record.indexes;
  return {
    ...record,
    class: "durable",
    indexes: { ...indexes, [PENDING_INDEX]: "" },
  };
}

/** Pins a local edit, so that it outlives the pending write it replaced on screen. */
export function pinEdit(record: StoredRecord): StoredRecord {
  const pinned = pin(record);
  pinned.indexes[EDIT_INDEX] = record.indexes[CACHE_INDEX] ?? "";
  return pinned;
}

/** Returns a local edit to its own storage class. */
export function unpin(record: StoredRecord): StoredRecord {
  const {
    [PENDING_INDEX]: _,
    [EDIT_INDEX]: position,
    ...indexes
  } = record.indexes;
  return position
    ? {
        ...record,
        class: "cache",
        indexes: { ...indexes, [CACHE_INDEX]: position },
      }
    : { ...record, indexes };
}

/** Whether a record shows a pending write rather than a local edit. */
export function showsWrite({ indexes }: StoredRecord): boolean {
  return (
    Object.hasOwn(indexes, PENDING_INDEX) && !Object.hasOwn(indexes, EDIT_INDEX)
  );
}

export function variable<T extends MTPStorageType, S extends MTPSchema>(
  type: T,
  schema: S,
  options: Options<NoInfer<S>> = {},
) {
  return { ...options, type, schema, kind: "variable" } as const;
}

export function collection<T extends MTPStorageType, S extends MTPSchema>(
  type: T,
  schema: S,
  options: Options<NoInfer<S>> & {
    indexes?: Indexes<NoInfer<S>>;
    maxRecords?: number;
    window?: number;
  } = {},
) {
  const { maxRecords, window } = options;
  if (window !== undefined) {
    // Evicted records could not be told apart from deleted ones.
    if (maxRecords !== undefined)
      throw new TypeError("A collection with a window cannot limit its records");
    if (!Number.isSafeInteger(window) || window < 1)
      throw new RangeError("Invalid window");
  }
  if (maxRecords !== undefined) {
    if (options.class !== "cache")
      throw new TypeError("Only cache collections can limit their records");
    if (!Number.isSafeInteger(maxRecords) || maxRecords < 1)
      throw new RangeError("Invalid cache limit");
  }
  return { ...options, type, schema, kind: "collection" } as const;
}

export function context(
  scope: string,
  definition: Definition,
  key: string,
): StorageContext {
  const { type, version = 1 } = definition;
  if (!Number.isSafeInteger(version) || version < 1)
    throw new RangeError("Invalid storage version");
  if (typeof key !== "string" || typeof type !== "string" || !type)
    throw new TypeError("Invalid storage address");
  return { scope, type, key, version };
}

export function newerVersion(type: string): StorageError {
  return new StorageError("newer_version", `Newer storage version for ${type}`);
}

export function encryptionMismatch(type: string): StorageError {
  return new StorageError("encryption", `Encryption mismatch for ${type}`);
}

/** Parses an input that the caller no longer uses. */
export async function parse<S extends MTPSchema>(
  { type, schema }: { type: string; schema: S },
  input: unknown,
): Promise<MTPSchemaOutput<S>> {
  try {
    return (await schema.parseAsync(input)) as MTPSchemaOutput<S>;
  } catch (cause) {
    throw new StorageError(
      "invalid_value",
      `Invalid value for ${type}: ${errorMessage(cause)}`,
      { cause },
    );
  }
}

export async function encode(
  definition: Definition,
  address: StorageContext,
  input: unknown,
  encryption?: StorageEncryption,
) {
  const { type, key, version } = address;
  const value = structuredClone(input);
  const output = await parse(definition, structuredClone(value));
  const indexes: Record<string, string> = Object.create(null);
  for (const [name, project] of Object.entries(definition.indexes ?? {})) {
    if (name.startsWith("\0")) throw new TypeError(`Reserved index: ${name}`);
    const index = await project(output);
    if (typeof index !== "string")
      throw new TypeError(`Invalid index: ${name}`);
    indexes[name] = index;
  }
  if (definition.class === "cache")
    indexes[CACHE_INDEX] = String(Date.now()).padStart(16, "0");
  const encrypted = definition.encrypted ?? false;
  if (encrypted && !encryption)
    throw new StorageError(
      "encryption",
      `Missing encryption provider for ${type}`,
    );
  const record: StoredRecord = {
    type,
    key,
    version,
    encrypted,
    indexes,
    class: definition.class === "cache" ? "cache" : "durable",
    ...(definition.maxRecords === undefined ? {} : { cacheLimit: definition.maxRecords }),
    value: encrypted
      ? structuredClone(await encryption!.encrypt(value, address))
      : value,
  };
  return { record, output };
}

/** Returns the stored input without migrating it. */
export async function decrypt(
  scope: string,
  { type, key, version, encrypted, value }: StoredRecord,
  encryption?: StorageEncryption,
): Promise<unknown> {
  if (encrypted && !encryption)
    throw new StorageError(
      "encryption",
      `Missing encryption provider for ${type}`,
    );
  const input = structuredClone(value);
  return encrypted
    ? encryption!.decrypt(input, { scope, type, key, version })
    : input;
}

/** Brings the input of an older record to the definition's version. */
export async function migrate(
  { type, version = 1, migrations }: Definition,
  from: number,
  input: unknown,
): Promise<unknown> {
  if (from > version) throw newerVersion(type);
  for (let next = from + 1; next <= version; next++) {
    const step = migrations?.[next];
    if (!step)
      throw new StorageError(
        "missing_migration",
        `Missing migration for ${type} to version ${next}`,
      );
    input = await step(input);
  }
  return input;
}

export async function decode(
  definition: Definition,
  address: StorageContext,
  record: StoredRecord,
  encryption?: StorageEncryption,
) {
  const { scope, type, version } = address;
  if (record.version > version)
    throw newerVersion(type);
  const input = await decrypt(scope, record, encryption);
  if (record.version === version) {
    if (record.encrypted !== (definition.encrypted ?? false))
      throw encryptionMismatch(type);
    return { output: await parse(definition, input) };
  }
  const migrated = await encode(
    definition,
    address,
    await migrate(definition, record.version, input),
    encryption,
  );
  for (const [index, value] of Object.entries(record.indexes)) {
    // Reserved entries belong to the SDK, not to the old projections.
    if (index.startsWith("\0") && index !== CACHE_INDEX)
      migrated.record.indexes[index] = value;
  }
  if (Object.hasOwn(record.indexes, PENDING_INDEX))
    migrated.record = pin(migrated.record);
  return migrated;
}
