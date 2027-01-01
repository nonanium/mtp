// A collection with a window holds its newest records, and never confuses a record that is not loaded with a deleted one.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { initSync } from "../../sdk/dist/raw/index.js";
import { ConnectionState } from "../../sdk/dist/sdk/index.js";
import { createStorage, IndexedDBAdapter } from "../../sdk/dist/storage/index.js";
import { syncWith } from "../../sdk/dist/sync/index.js";

createRequire(new URL("../../sdk/package.json", import.meta.url))(
  "fake-indexeddb/auto",
);
initSync({
  module: readFileSync(
    new URL("../../sdk/bindings/wasm/pkg/mtp_wasm_bg.wasm", import.meta.url),
  ),
});

const TYPE = "ExampleType";
const text = {
  async parseAsync(value) {
    if (typeof value !== "string" || value === "bad") throw new TypeError("expected text");
    return value;
  },
};
const key = (number) => `m${String(number).padStart(4, "0")}`;
const range = (from, to) =>
  Array.from({ length: to - from + 1 }, (_, at) => key(from + at));
const ascii = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

/** A server with one ordered log, shared by the clients that connect to it. */
function serve(count = 0) {
  const records = new Map();
  const log = [];
  const clients = new Set();
  const server = {
    requests: [],
    acknowledged: [],
    oldest: 1,
    fail: undefined,
    beforeOlder: undefined,
    get head() {
      return log.length;
    },
    change(name, value) {
      log.push({ key: name, value, revision: log.length + 1 });
      if (value === null) records.delete(name);
      else records.set(name, { value, revision: log.length });
      for (const client of clients) client.notify();
    },
    client({ capabilities = ["sync/1", "sync-write/1", "sync-window/1"] } = {}) {
      const listeners = new Set();
      let notices;
      let subscription;
      let windowed = [];
      const client = {
        state: ConnectionState.Connected,
        capabilities,
        maxMessageSize: 2 ** 20,
        credentials: { clientId: 1n },
        onConnectionChange(listener) {
          listeners.add(listener);
          return () => listeners.delete(listener);
        },
        setConnected(connected) {
          client.state = connected
            ? ConnectionState.Connected
            : ConnectionState.Disconnected;
          for (const listener of listeners) listener();
        },
        notify() {
          if (client.state === ConnectionState.Connected)
            notices?.({ data: { Content: ["changed", subscription, server.head] } });
        },
        subscribeRaw(_, listener) {
          notices = listener;
          return () => {};
        },
        decodeDataValue: (bytes) => Buffer.from(bytes).toString(),
        async requestRaw(_, { Content }, { beforeSend } = {}) {
          await beforeSend?.();
          const [operation, id, ...fields] = Content;
          server.requests.push([operation, ...fields]);
          const reply = (name, ...result) => ({ data: { Content: [name, id, ...result] } });
          const encode = ([name, { value, revision }]) => [
            TYPE,
            name,
            value === null ? null : new Uint8Array(Buffer.from(value)),
            revision,
          ];
          if (server.fail?.operation === operation)
            return reply("unavailable", server.fail.code);
          switch (operation) {
            case "subscribe":
              subscription = id;
              windowed = fields[6] ?? [];
              return reply("subscribed", "account", server.head);
            case "snapshot":
              return reply(
                "snapshot",
                fields[0] ?? server.head,
                true,
                windowed.includes(TYPE)
                  ? []
                  : [...records].sort(([a], [b]) => ascii(a, b)).map(encode),
              );
            case "older": {
              await server.beforeOlder?.(fields);
              const [, before, limit] = fields;
              const rows = [...records]
                .filter(([name]) => before === null || ascii(name, before) < 0)
                .sort(([a], [b]) => ascii(b, a));
              const page = rows.slice(0, Math.min(limit, 128));
              return reply("older", server.head, page.length === rows.length, page.map(encode));
            }
            case "changes": {
              const [after] = fields;
              if (after + 1 < server.oldest) return reply("unavailable", "snapshot_required");
              const page = log.slice(after, after + 128);
              return reply(
                "changes",
                after,
                after + page.length,
                server.head,
                page.map((change) => encode([change.key, change])),
              );
            }
            case "acknowledge":
              server.acknowledged.push(fields[0]);
              return reply("acknowledged", fields[0]);
            case "write": {
              const [mutation, , name, value, base] = fields;
              const last = log.findLast((change) => change.key === name);
              if (base !== null && last && last.revision > base)
                return reply("written", mutation, "conflict");
              // Every accepted write is stored as the same text.
              server.change(name, value && "written");
              return reply("written", mutation, server.head);
            }
            default:
              return reply("unsubscribed");
          }
        },
      };
      clients.add(client);
      return client;
    },
  };
  for (let number = 1; number <= count; number++) server.change(key(number), "text");
  return server;
}

async function until(condition) {
  for (let tries = 0; tries < 500; tries++) {
    if (await condition()) return;
    await delay(5);
  }
  assert.fail("condition was not met");
}

function open(t, client, { window = 10, ...options } = {}) {
  const storage = createStorage({
    identity: "app",
    scope: "room",
    adapter: new IndexedDBAdapter(t.name),
    sync: syncWith(client),
  });
  const messages = storage.collection(TYPE, {
    schema: text,
    sync: true,
    write: true,
    window,
    ...options,
  });
  t.after(() => storage.close());
  return {
    storage,
    messages,
    keys: async () => (await storage.database.scan(messages.definition)).map((row) => row.key),
    async live() {
      t.after(storage.status().subscribe(() => {}));
      await until(() => storage.status().getSnapshot().state === "live");
    },
    /** Resolves with the first value of an observable that is ready. */
    async read(observable) {
      const stop = observable.subscribe(() => {});
      await until(() => observable.getSnapshot().status === "ready");
      const { value } = observable.getSnapshot();
      stop();
      return value;
    },
  };
}

const older = (server) => server.requests.filter(([name]) => name === "older");

test("a long history opens with its newest records and loads older ones on demand", async (t) => {
  const server = serve(1000);
  const { messages, keys, live, read } = open(t, server.client());
  await live();
  assert.deepEqual(await keys(), range(991, 1000));
  assert.equal(await read(messages.hasOlder()), true);
  assert.deepEqual(older(server), [["older", TYPE, null, 10]]);

  const seen = messages.observe();
  t.after(seen.subscribe(() => {}));
  await messages.loadOlder();
  await until(() => seen.getSnapshot().value?.length === 20);
  assert.deepEqual(seen.getSnapshot().value.map((row) => row.key), range(981, 1000));

  // Larger than one page of the server, and joined by a second call.
  await Promise.all([messages.loadOlder(300), messages.loadOlder(300)]);
  assert.deepEqual(await keys(), range(681, 1000));

  await messages.loadOlder(5000);
  assert.deepEqual(await keys(), range(1, 1000));
  assert.equal(await read(messages.hasOlder()), false);
  const before = older(server).length;
  await messages.loadOlder();
  assert.equal(older(server).length, before);

  await messages.unloadOlder();
  assert.deepEqual(await keys(), range(991, 1000));
  assert.equal(await read(messages.hasOlder()), true);
  // Sync must notice that the history is no longer complete.
  await messages.loadOlder();
  assert.deepEqual(await keys(), range(981, 1000));
});

test("records outside the window are not loaded, and deleted ones are gone", async (t) => {
  const server = serve(30);
  const { messages, keys, live, read } = open(t, server.client());
  assert.equal(await read(messages.state(key(30))), "not_loaded");
  await live();
  assert.equal(await read(messages.state(key(30))), "synced");
  assert.equal(await read(messages.state(key(5))), "not_loaded");

  server.change(key(25), null);
  await until(async () => (await keys()).length === 9);
  assert.equal(await read(messages.state(key(25))), undefined);

  // Changes to records that are not loaded neither appear nor leave a gap.
  server.change(key(5), "edited");
  server.change(key(6), null);
  server.change(key(31), "new");
  await until(async () => (await keys()).includes(key(31)));
  assert.deepEqual(await keys(), [...range(21, 24), ...range(26, 31)]);
  assert.equal(await read(messages.state(key(5))), "not_loaded");
  assert.equal(await read(messages.state(key(6))), "not_loaded");

  await messages.loadOlder(16);
  assert.equal(await messages.get(key(5)), "edited");
  assert.equal(await read(messages.state(key(5))), "synced");
  assert.equal(await read(messages.state(key(6))), undefined);
});

test("new records push old ones out of the window unless older ones were loaded", async (t) => {
  const server = serve(20);
  const { messages, keys, live, read } = open(t, server.client());
  await live();
  server.change(key(21), "new");
  await until(async () => (await keys()).includes(key(21)));
  assert.deepEqual(await keys(), range(12, 21));
  assert.equal(await read(messages.state(key(11))), "not_loaded");

  await messages.loadOlder(2);
  server.change(key(22), "new");
  await until(async () => (await keys()).includes(key(22)));
  assert.deepEqual(await keys(), range(10, 22));
});

test("loaded pages receive changes and are cached while offline", async (t) => {
  const server = serve(40);
  const client = server.client();
  const { messages, keys, live, read, storage } = open(t, client);
  await live();
  await messages.loadOlder();
  server.change(key(22), "edited");
  server.change(key(23), null);
  await until(async () => (await messages.get(key(22))) === "edited");
  assert.equal((await keys()).includes(key(23)), false);

  client.setConnected(false);
  await until(() => storage.status().getSnapshot().state === "offline");
  assert.equal(await read(messages.state(key(22))), "cached");
  await assert.rejects(messages.loadOlder(), { code: "connection" });

  // The log no longer has the changes made meanwhile, so the same range is loaded again.
  server.change(key(24), null);
  server.change(key(25), "later");
  server.oldest = server.head + 1;
  client.setConnected(true);
  await until(async () => (await messages.get(key(25))) === "later");
  await live();
  assert.equal(await messages.get(key(24)), undefined);
  assert.equal(await read(messages.state(key(24))), undefined);
  assert.equal(await read(messages.state(key(22))), "synced");
  assert.equal((await keys()).includes(key(21)), true);
});

test("a change during a page load is not lost", async (t) => {
  const server = serve(30);
  const { messages, live } = open(t, server.client());
  await live();
  server.beforeOlder = () => {
    server.beforeOlder = undefined;
    // In the page already, and repeated by the changes that follow it.
    server.change(key(15), "edited");
    server.change(key(16), null);
  };
  await messages.loadOlder();
  server.change(key(17), null);
  await until(async () => (await messages.get(key(17))) === undefined);
  assert.equal(await messages.get(key(15)), "edited");
  assert.equal(await messages.get(key(16)), undefined);
});

test("an interrupted load of the window continues, and older pages survive a restart", async (t) => {
  const server = serve(500);
  const client = server.client();
  const first = open(t, client, { window: 300 });
  server.beforeOlder = ([, before]) => {
    if (before === null) return;
    server.beforeOlder = undefined;
    client.setConnected(false);
  };
  t.after(first.storage.status().subscribe(() => {}));
  await until(async () => client.state === ConnectionState.Disconnected);
  assert.deepEqual(await first.keys(), range(373, 500));
  client.setConnected(true);
  await first.live();
  assert.deepEqual(await first.keys(), range(201, 500));
  assert.equal(older(server).filter(([, , before]) => before === null).length, 1);
  await first.messages.loadOlder(10);
  await first.storage.close();

  const loads = older(server).length;
  const second = open(t, server.client(), { window: 300 });
  await second.live();
  assert.deepEqual(await second.keys(), range(191, 500));
  assert.equal(older(server).length, loads);
});

test("after a long absence only the recent records are loaded", async (t) => {
  const server = serve(20);
  const first = open(t, server.client());
  await first.live();
  await first.storage.close();
  for (let number = 21; number <= 1000; number++) server.change(key(number), "text");

  server.requests.length = 0;
  const second = open(t, server.client());
  await second.live();
  assert.deepEqual(await second.keys(), range(991, 1000));
  assert.equal(server.requests.some(([name]) => name === "changes"), false);
});

test("writes outside the window reach the server and stay visible", async (t) => {
  const server = serve(30);
  const { messages, storage, live, read } = open(t, server.client(), {
    window: 30,
  });
  await live();
  server.change(key(31), "new");
  await until(async () => (await read(messages.state(key(1)))) === "not_loaded");
  server.change(key(20), null);
  await until(async () => (await messages.get(key(20))) === undefined);

  await messages.set(key(1), "edited");
  const writes = storage.writes();
  t.after(writes.subscribe(() => {}));
  await until(async () => (await read(messages.state(key(1)))) === "synced");
  assert.equal(await messages.get(key(1)), "written");
  // A kept record outside the window still receives changes.
  server.change(key(1), null);
  await until(async () => (await messages.get(key(1))) === undefined);
  assert.equal(await read(messages.state(key(1))), "not_loaded");
});

test("rejectOutdated refuses to overwrite a record that is not loaded", async (t) => {
  const server = serve(30);
  const { messages, storage, live } = open(t, server.client(), { rejectOutdated: true });
  await live();
  const writes = storage.writes();
  t.after(writes.subscribe(() => {}));
  await messages.set(key(1), "blind");
  await until(() => writes.getSnapshot().value?.[0]?.state === "rejected");
  assert.equal(writes.getSnapshot().value[0].error, "conflict");
});

test("a failed page rejects only its own request", async (t) => {
  const server = serve(30);
  server.change(key(15), "bad");
  const { messages, storage, keys, live } = open(t, server.client());
  await live();
  server.fail = { operation: "older", code: "retryable" };
  await assert.rejects(messages.loadOlder(), { code: "unavailable" });
  server.fail = undefined;
  await assert.rejects(messages.loadOlder(), { code: "invalid_value" });
  assert.equal(storage.status().getSnapshot().state, "live");
  assert.deepEqual(await keys(), range(21, 30));

  server.fail = { operation: "older", code: "unauthorized" };
  await assert.rejects(messages.loadOlder(), { code: "sync_ended" });
  assert.equal(storage.status().getSnapshot().state, "ended");
});

test("keys follow the server's byte order", async (t) => {
  const server = serve();
  for (const name of ["\u{10000}", "\uffee", "b", "a"]) server.change(name, "text");
  const { messages, keys, live } = open(t, server.client(), { window: 1 });
  await live();
  assert.deepEqual(await keys(), ["\u{10000}"]);
  await messages.loadOlder();
  assert.deepEqual((await keys()).sort(ascii), ["\uffee", "\u{10000}"]);
  await messages.unloadOlder();
  assert.deepEqual(await keys(), ["\u{10000}"]);
});

test("clearing the cache loads the window again", async (t) => {
  const server = serve(30);
  const first = open(t, server.client(), { class: "cache" });
  await first.live();
  await first.storage.database.clearCache();
  assert.equal(await first.read(first.messages.state(key(30))), "not_loaded");
  await first.storage.close();

  const second = open(t, server.client(), { class: "cache" });
  await second.live();
  assert.deepEqual(await second.keys(), range(21, 30));
});

test("a server without windows is not asked for the whole history", async (t) => {
  const server = serve(30);
  const { storage, messages } = open(t, server.client({ capabilities: ["sync/1"] }));
  t.after(storage.status().subscribe(() => {}));
  await until(() => storage.status().getSnapshot().state === "unsupported");
  await assert.rejects(messages.loadOlder(), { code: "unavailable" });
  assert.deepEqual(server.requests, []);
});

test("without sync a window changes nothing", async (t) => {
  const storage = createStorage({ identity: "app", adapter: new IndexedDBAdapter(t.name) });
  t.after(() => storage.close());
  const local = storage.collection("Draft", { schema: text, write: true, window: 1 });
  await local.set("a", "a");
  await local.set("b", "b");
  await local.loadOlder();
  await local.unloadOlder();
  assert.equal((await local.scan()).length, 2);
  assert.equal(local.hasOlder().getSnapshot().value, false);
  assert.throws(
    () => storage.collection("Other", { schema: text, class: "cache", maxRecords: 1, window: 1 }),
    TypeError,
  );
});
