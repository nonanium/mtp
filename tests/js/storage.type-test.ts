import type { MTPSchema } from "../../sdk/src/sdk/schema.js";
import {
  collection,
  createStorage,
  derived,
  type MTPDatabase,
  type StorageObservable,
  type StorageSnapshot,
  variable,
} from "../../sdk/src/storage/index.js";

declare const db: MTPDatabase;
declare const integer: MTPSchema<number>;
declare const note: MTPSchema<string, { tag: string }>;

const count = variable("Count", integer, { default: 0 });
const notes = collection("Note", note, {
  indexes: { tag: (value) => value.tag },
});

void db.set(count, 1);
void db.set(notes, "k", "red");
void db.transaction(async (tx) => {
  const value: number | undefined = await tx.get(count);
  const item: { tag: string } | undefined = await tx.get(notes, "k");
  const rows = await tx.scan(notes, { index: "tag", equals: "red" });
  const key: string = rows[0].key;
  const tag: string = rows[0].value.tag;
  await tx.set(notes, key, tag);
  // @ts-expect-error transactions accept the schema input, not its parsed output
  await tx.set(notes, key, rows[0].value);
  return { value, item };
});

const total: StorageObservable<number | undefined> = db.observe(count);
const single: StorageObservable<{ tag: string } | undefined> = db.observe(
  notes,
  "k",
);
const list: StorageObservable<{ key: string; value: { tag: string } }[]> =
  db.observe(notes);
db.observe(notes, { prefix: "k", from: "k1", to: "k9" }) satisfies typeof list;
const summary: StorageSnapshot<string> = derived(
  [total, single, list],
  (n, item, rows) => `${n?.toFixed()} ${item?.tag} ${rows[0].value.tag}`,
).getSnapshot();
if (summary.status === "ready") summary.value satisfies string;
// @ts-expect-error a value is only guaranteed once the snapshot is ready
summary.value satisfies string;

// @ts-expect-error variables have no key to observe
db.observe(count, "k");
// @ts-expect-error record keys are strings
db.observe(notes, 1);
// @ts-expect-error index queries cannot be observed
db.observe(notes, { index: "tag", equals: "red" });
const indexed = { prefix: "r", index: "tag" };
// @ts-expect-error index queries cannot be observed, even through a variable
db.observe(notes, indexed);
// @ts-expect-error observed values are the parsed output
db.observe(notes, "k") satisfies StorageObservable<string | undefined>;

// @ts-expect-error defaults must match the schema input
variable("Count", integer, { default: "0" });
// @ts-expect-error variables have no key
void db.get(count, "k");
// @ts-expect-error variable writes must match the schema input
void db.set(count, "1");
// @ts-expect-error collection reads require a key
void db.get(notes);
// @ts-expect-error collection writes require both a key and a value
void db.set(notes, "red");
// @ts-expect-error collection keys are strings
void db.delete(notes, 1);
// @ts-expect-error only collections support range scans
void db.scan(count);

const storage = createStorage({ identity: "app" });
const theme = storage.variable("Theme", { schema: integer, default: 0, write: true });
const title = storage.variable("Title", { schema: integer, sync: true });
declare const message: MTPSchema<{ id: string; size: number }>;
const messages = storage.collection("Messages", {
  schema: message,
  key: "id",
  write: true,
  sync: true,
  window: 50,
});
const tags = storage.collection("Tags", { schema: note, write: true });

theme.get() satisfies Promise<number>;
title.get() satisfies Promise<number | undefined>;
// @ts-expect-error without a default nothing may be stored
title.get() satisfies Promise<number>;
void theme.set(1);
void messages.set({ id: "a", size: 1 });
void tags.set("k", "red");
messages.observe({ prefix: "a" }) satisfies StorageObservable<
  { key: string; value: { id: string; size: number } }[]
>;
messages.loadOlder(20) satisfies Promise<void>;
messages.hasOlder() satisfies StorageObservable<boolean>;
// @ts-expect-error a variable has no older records
void theme.loadOlder();
// @ts-expect-error declarations are read-only by default
void title.set(1);
// @ts-expect-error the key comes from the value
void messages.set("a", { id: "a", size: 1 });
// @ts-expect-error a collection without a key field needs a key
void tags.set("red");
// @ts-expect-error keys must be string fields
storage.collection("Sizes", { schema: message, key: "size" });
// @ts-expect-error defaults must match the schema input
storage.variable("Bad", { schema: integer, default: "0" });
