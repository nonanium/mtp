import type {
  MTPSchema,
  MTPSchemaInput,
  MTPSchemaOutput,
} from "../schema.js";
import type { MTPStorageType } from "mtp/type-map";
import type { StoredRecord } from "./adapter.js";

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
  };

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
  options: Options<NoInfer<S>> & { indexes?: Indexes<NoInfer<S>> } = {},
) {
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

export async function encode(
  definition: Definition,
  address: StorageContext,
  input: unknown,
  encryption?: StorageEncryption,
) {
  const { type, key, version } = address;
  const value = structuredClone(input);
  const output = await definition.schema.parseAsync(structuredClone(value));
  const indexes: Record<string, string> = Object.create(null);
  for (const [name, project] of Object.entries(definition.indexes ?? {})) {
    if (name.startsWith("\0")) throw new TypeError(`Reserved index: ${name}`);
    const index = await project(output);
    if (typeof index !== "string")
      throw new TypeError(`Invalid index: ${name}`);
    indexes[name] = index;
  }
  const encrypted = definition.encrypted ?? false;
  if (encrypted && !encryption)
    throw new Error(`Missing encryption provider for ${type}`);
  const record: StoredRecord = {
    type,
    key,
    version,
    encrypted,
    indexes,
    class: definition.class === "cache" ? "cache" : "durable",
    value: encrypted
      ? structuredClone(await encryption!.encrypt(value, address))
      : value,
  };
  return { record, output };
}

export async function decode(
  definition: Definition,
  address: StorageContext,
  record: StoredRecord,
  encryption?: StorageEncryption,
) {
  const { type, version } = address;
  if (record.version > version)
    throw new Error(`Newer storage version for ${type}`);
  if (record.encrypted && !encryption)
    throw new Error(`Missing encryption provider for ${type}`);
  let input = structuredClone(record.value);
  if (record.encrypted)
    input = await encryption!.decrypt(input, {
      ...address,
      version: record.version,
    });
  if (record.version === version) {
    if (record.encrypted !== (definition.encrypted ?? false))
      throw new Error(`Encryption mismatch for ${type}`);
    return { output: await definition.schema.parseAsync(input) };
  }
  for (let next = record.version + 1; next <= version; next++) {
    const migrate = definition.migrations?.[next];
    if (!migrate)
      throw new Error(`Missing migration for ${type} to version ${next}`);
    input = await migrate(input);
  }
  const migrated = await encode(definition, address, input, encryption);
  for (const [index, value] of Object.entries(record.indexes)) {
    // Reserved entries belong to the SDK, not to the old projections.
    if (index.startsWith("\0")) migrated.record.indexes[index] = value;
  }
  return migrated;
}
