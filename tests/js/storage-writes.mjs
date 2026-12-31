// Eviction and logout must never lose durable data or unsent writes without a decision by the application.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { initSync } from "../../sdk/dist/raw/index.js";
import { ConnectionState } from "../../sdk/dist/sdk/index.js";
import {
  collection,
  IndexedDBAdapter,
  MemoryAdapter,
  MTPDatabase,
} from "../../sdk/dist/storage/index.js";
import {
  clearSync,
  outbox,
  pendingWrites,
  PendingWritesError,
  sync,
} from "../../sdk/dist/sync/index.js";

createRequire(new URL("../../sdk/package.json", import.meta.url))(
  "fake-indexeddb/auto",
);
initSync({
  module: readFileSync(
    new URL("../../sdk/bindings/wasm/pkg/mtp_wasm_bg.wasm", import.meta.url),
  ),
});

const text = {
  async parseAsync(value) {
    if (typeof value !== "string") throw new TypeError("expected text");
    return value;
  },
};
const records = collection("ExampleType", text);
const cachedRecords = collection("ExampleType", text, {
  class: "cache",
  maxRecords: 2,
});
const drafts = collection("Draft", text);

function open(t, { scope = "one", adapter = new IndexedDBAdapter(t.name) } = {}) {
  const db = new MTPDatabase({ scope, adapter });
  t.after(() => db.close());
  return db;
}

/** A client whose server owns one record and accepts every write it receives. */
function connect({ clientId = 1n, connected = true } = {}) {
  const writes = [];
  const listeners = new Set();
  let head = 1;
  return {
    writes,
    state: connected ? ConnectionState.Connected : ConnectionState.Disconnected,
    capabilities: ["sync/1", "sync-write/1"],
    maxMessageSize: 2 ** 20,
    credentials: { clientId },
    onConnectionChange(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    subscribeRaw: () => () => {},
    // Every value this server sends stands for the same text.
    decodeDataValue: () => "server",
    async requestRaw(_, { Content }, { beforeSend } = {}) {
      await beforeSend?.();
      const [operation, subscription, ...fields] = Content;
      const reply = (name, ...result) => ({
        data: { Content: [name, subscription, ...result] },
      });
      switch (operation) {
        case "subscribe":
          return reply("subscribed", `account-${clientId}`, head);
        case "snapshot":
          return reply("snapshot", head, true, [["ExampleType", "synced", new Uint8Array(1)]]);
        case "changes":
          return reply("changes", fields[0], head, head, []);
        case "acknowledge":
          return reply("acknowledged", fields[0]);
        case "write":
          writes.push(fields);
          return reply("written", fields[0], ++head);
        default:
          return reply("unsubscribed");
      }
    },
  };
}

async function until(condition) {
  for (let tries = 0; tries < 500; tries++) {
    if (await condition()) return;
    await delay(5);
  }
  assert.fail("condition was not met");
}

function start(t, client, db, definition = records) {
  const room = sync(client, db, {
    scope: "room",
    definitions: [definition],
    writable: [definition],
  });
  t.after(() => room.close());
  return room;
}

for (const Adapter of [MemoryAdapter, IndexedDBAdapter]) {
  test(`${Adapter.name} evicts only the oldest cache records of the limited type`, async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000 });
    const db = open(t, { adapter: new Adapter(t.name) });
    const other = collection("Other", text, { class: "cache" });
    const durable = collection("ExampleType", text);
    await db.set(durable, "durable", "keep");
    await db.set(drafts, "draft", "keep");
    await db.set(other, "unlimited", "keep");

    for (const key of ["c", "b", "a"]) {
      await db.set(cachedRecords, key, key);
      t.mock.timers.tick(1);
    }

    assert.deepEqual(
      (await db.scan(cachedRecords)).map(({ key }) => key),
      ["a", "b", "durable"],
    );
    assert.equal(await db.get(drafts, "draft"), "keep");
    assert.equal(await db.get(other, "unlimited"), "keep");
  });
}

test("eviction and clearCache keep pending writes to cache records", async (t) => {
  const db = open(t);
  const room = start(t, connect({ connected: false }), db, cachedRecords);
  await room.set(cachedRecords, "pending", "unsent");
  for (const key of ["a", "b", "c"]) await db.set(cachedRecords, key, key);
  assert.equal(await db.get(cachedRecords, "pending"), "unsent");

  await db.clearCache();
  assert.deepEqual(await db.scan(cachedRecords), [
    { key: "pending", value: "unsent" },
  ]);
  assert.deepEqual(
    (await pendingWrites(db)).map(({ value }) => value),
    ["unsent"],
  );
});

test("a logout keeps durable data and pending writes for the same account", async (t) => {
  const db = open(t);
  const online = start(t, connect(), db);
  await until(() => online.status.getSnapshot().state === "live");
  await online.close();

  const room = start(t, connect({ connected: false }), db);
  await db.set(drafts, "draft", "local");
  await room.set(records, "synced", "unsent");
  await room.close();
  await db.clearCache();
  await assert.rejects(clearSync(db, "room"), PendingWritesError);
  await db.close();

  const stranger = open(t, { scope: "two" });
  assert.deepEqual(await stranger.scan(records), []);
  assert.deepEqual(await stranger.scan(drafts), []);
  assert.deepEqual(await pendingWrites(stranger), []);

  const reopened = open(t);
  assert.equal(await reopened.get(drafts, "draft"), "local");
  assert.equal(await reopened.get(records, "synced"), "unsent");
  const [write] = await pendingWrites(reopened);
  assert.equal(write.value, "unsent");

  await start(t, connect({ connected: false }), reopened).discard(write.id);
  assert.equal(await reopened.get(records, "synced"), "server");
});

test("another account never sends or drops writes left in the database", async (t) => {
  const db = open(t);
  const offline = start(t, connect({ connected: false }), db);
  const id = await offline.set(records, "early", "before the first sync");
  await offline.close();

  // The write predates any sync, so only the client ID tells the accounts apart.
  const stranger = connect({ clientId: 2n });
  const room = start(t, stranger, db);
  t.after(room.writes.subscribe(() => {}));
  await until(() => room.writes.getSnapshot().value?.[0]?.state === "blocked");
  assert.equal(room.writes.getSnapshot().value[0].error, "identity_changed");
  await room.retry(id);
  await until(async () => (await pendingWrites(db))[0]?.error === "identity_changed");
  assert.deepEqual(stranger.writes, []);
  await room.close();

  // Access for a different generation ends sync before anything is sent.
  const owner = connect();
  const ended = start(t, owner, db);
  await until(() => ended.status.getSnapshot().state === "ended");
  assert.equal(ended.status.getSnapshot().reason, "identity_changed");
  assert.deepEqual(owner.writes, []);
  assert.equal(await db.get(records, "early"), "before the first sync");
});

test("clearSync with discardWrites removes only the scope it was asked to clear", async (t) => {
  const db = open(t);
  const online = start(t, connect(), db);
  await until(() => online.status.getSnapshot().state === "live");
  await online.close();

  const offline = connect({ connected: false });
  const room = start(t, offline, db);
  await room.set(records, "synced", "first");
  await room.set(records, "synced", "second");
  await room.set(records, "new", "unsent");
  await room.close();
  await db.set(drafts, "draft", "local");
  const relay = outbox(offline, db, { name: "relay", send: async () => {} });
  t.after(() => relay.close());
  await relay.add(new Uint8Array([1, 2, 3]));

  await clearSync(db, "room", { discardWrites: true });
  assert.deepEqual(await db.scan(records), []);
  assert.equal(await db.get(drafts, "draft"), "local");
  const [message, ...rest] = await pendingWrites(db);
  assert.deepEqual(rest, []);
  assert.deepEqual([...message.value.bytes], [1, 2, 3]);
});
