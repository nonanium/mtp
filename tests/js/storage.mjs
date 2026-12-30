import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import {
  collection,
  IndexedDBAdapter,
  MemoryAdapter,
  MTPDatabase,
  variable,
} from "../../sdk/dist/storage/index.js";

createRequire(new URL("../../sdk/package.json", import.meta.url))(
  "fake-indexeddb/auto",
);

const integer = {
  async parseAsync(value) {
    if (!Number.isInteger(value)) throw new TypeError("expected integer");
    return value;
  },
};
const count = variable("Count", integer, { default: 0 });
const notes = collection(
  "Note",
  {
    async parseAsync(value) {
      if (typeof value.tag !== "string") throw new TypeError("expected tag");
      return value;
    },
  },
  { indexes: { tag: (value) => value.tag } },
);

function open(t, { adapter = new IndexedDBAdapter(t.name), ...options } = {}) {
  const db = new MTPDatabase({ scope: "one", adapter, ...options });
  t.after(() => db.close());
  return db;
}

for (const Adapter of [MemoryAdapter, IndexedDBAdapter]) {
  test(`${Adapter.name} scans bounded ranges and tracks index changes in a transaction`, async (t) => {
    const db = open(t, { adapter: new Adapter(t.name) });
    const red = { tag: "red" };
    const blue = { tag: "blue" };
    const byRed = { index: "tag", equals: "red" };
    await db.set(notes, "b", red);
    await db.set(notes, "a2", red);
    await db.set(notes, "a1", blue);

    assert.deepEqual(await db.scan(notes, { prefix: "a", from: "a2" }), [
      { key: "a2", value: red },
    ]);
    assert.deepEqual(
      await db.scan(notes, { index: "tag", from: "blue", to: "red" }),
      [{ key: "a1", value: blue }],
    );
    assert.deepEqual(await db.scan(notes, byRed), [
      { key: "a2", value: red },
      { key: "b", value: red },
    ]);

    await db.transaction(async (tx) => {
      await tx.delete(notes, "b");
      await tx.set(notes, "a2", blue);
      await tx.set(notes, "a1", red);
      assert.deepEqual(await tx.scan(notes, byRed), [
        { key: "a1", value: red },
      ]);
    });
    assert.deepEqual(await db.scan(notes, byRed), [{ key: "a1", value: red }]);
    assert.deepEqual(await db.scan(notes, { index: "tag", prefix: "bl" }), [
      { key: "a2", value: blue },
    ]);
  });
}

test("clearCache only clears its scope and ephemeral values never survive reopen", async (t) => {
  const cache = variable("Cache", integer, { class: "cache", default: 0 });
  const transient = variable("Transient", integer, {
    class: "ephemeral",
    default: 0,
  });
  const db = open(t);
  const other = open(t, { scope: "two" });
  await db.set(count, 1);
  await db.set(cache, 2);
  await db.set(transient, 3);
  assert.equal(await other.get(count), 0);
  await other.set(cache, 4);
  await db.clearCache();
  assert.equal(await db.get(cache), 0);
  assert.equal(await db.get(transient), 3);
  await db.close();

  const reopened = open(t);
  assert.equal(await reopened.get(count), 1);
  assert.equal(await reopened.get(cache), 0);
  assert.equal(await reopened.get(transient), 0);
  assert.equal(await other.get(cache), 4);
  await reopened.delete(count);
  assert.equal(await reopened.get(count), 0);
});

test("failed migration leaves the raw input intact; successful steps persist once", async (t) => {
  const original = variable("Total", {
    async parseAsync(value) {
      assert.equal(typeof value, "string");
      return Number(value);
    },
  });
  const db = open(t);
  await db.set(original, "007");
  assert.equal(await db.get(original), 7);
  await db.close();

  const next = open(t);
  const invalid = variable("Total", integer, {
    version: 2,
    migrations: { 2: () => "bad" },
  });
  await assert.rejects(next.get(invalid), /expected integer/);
  await next.close();

  let runs = 0;
  const current = variable("Total", integer, {
    version: 3,
    migrations: {
      2: (input) => {
        runs++;
        assert.equal(input, "007");
        return Number(input);
      },
      3: (input) => input + 1,
    },
  });
  const migrated = open(t);
  assert.equal(await migrated.get(current), 8);
  await migrated.close();
  assert.equal(await open(t).get(current), 8);
  assert.equal(runs, 1);
});

test("an indexed scan finds rows whose migrated tag now matches", async (t) => {
  const db = open(t);
  await db.set(notes, "k", { tag: "old" });
  const updated = collection("Note", notes.schema, {
    version: 2,
    migrations: { 2: (input) => ({ tag: `new-${input.tag}` }) },
    indexes: { tag: (value) => value.tag },
  });
  assert.deepEqual(
    await db.scan(updated, { index: "tag", equals: "new-old" }),
    [{ key: "k", value: { tag: "new-old" } }],
  );
  assert.deepEqual(await db.scan(updated, { index: "tag", equals: "old" }), []);
});

test("validation and encryption run outside write transactions, with only ciphertext stored", async (t) => {
  const writes = [];
  const transaction = IDBDatabase.prototype.transaction;
  t.mock.method(IDBDatabase.prototype, "transaction", function (...args) {
    const tx = transaction.apply(this, args);
    if (tx.mode === "readwrite") writes.push(tx);
    return tx;
  });

  const secret = collection(
    "Secret",
    {
      async parseAsync(input) {
        await setImmediate();
        return integer.parseAsync(input);
      },
    },
    { encrypted: true },
  );
  const context = { scope: "one", type: "Secret", key: "k", version: 1 };
  const adapter = new IndexedDBAdapter(t.name);
  const db = open(t, {
    adapter,
    encryption: {
      async encrypt(input, address) {
        await setImmediate();
        assert.equal(input, 7);
        assert.deepEqual(address, context);
        assert.equal(writes.length, 0);
        return "opaque";
      },
      async decrypt(input, address) {
        await setImmediate();
        assert.equal(input, "opaque");
        assert.deepEqual(address, context);
        return 7;
      },
    },
  });

  await assert.rejects(
    db.transaction(async (tx) => {
      await tx.set(count, 1);
      await tx.set(secret, "k", "invalid");
    }),
    /expected integer/,
  );
  assert.equal(writes.length, 0);
  assert.equal(await db.get(count), 0);

  await db.set(secret, "k", 7);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].durability, "strict");
  const { records } = await adapter.read("one", { type: "Secret", key: "k" });
  assert.equal(records[0].value, "opaque");
  assert.equal(await db.get(secret, "k"), 7);
  await assert.rejects(open(t).get(secret, "k"), /encryption/i);
});

test("an IndexedDB abort after the first successful put rolls back the entire batch", async (t) => {
  const db = open(t);
  const draft = variable("Draft", integer, { class: "ephemeral", default: 0 });
  await db.set(count, 5);
  const put = IDBObjectStore.prototype.put;
  t.mock.method(
    IDBObjectStore.prototype,
    "put",
    function (...args) {
      const request = put.apply(this, args);
      request.onsuccess = () => this.transaction.abort();
      return request;
    },
    { times: 1 },
  );

  await assert.rejects(
    db.transaction(async (tx) => {
      await tx.set(draft, 1);
      await tx.set(count, 6);
      await tx.set(notes, "k", { tag: "red" });
    }),
    { name: "AbortError" },
  );
  assert.equal(await db.get(draft), 0);
  await db.close();

  const reopened = open(t);
  assert.equal(await reopened.get(count), 5);
  assert.deepEqual(await reopened.scan(notes), []);
});

test("concurrent increments from independent tabs do not lose updates", async (t) => {
  const first = open(t);
  const second = open(t);
  const increment = (db) =>
    db.transaction(async (tx) => {
      const before = await tx.get(count);
      await setImmediate();
      await tx.set(count, before + 1);
    });
  await Promise.all([increment(first), increment(second)]);
  assert.equal(await first.get(count), 2);
  assert.equal(await second.get(count), 2);
});

test("an idle connection releases IndexedDB for an upgrade in another tab", async (t) => {
  const db = open(t);
  await db.set(count, 1);
  await new Promise((resolve, reject) => {
    const request = indexedDB.open(t.name, 2);
    request.onblocked = () => reject(new Error("upgrade blocked"));
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      request.result.close();
      resolve();
    };
  });
});
