// Browser end-to-end test for eager pipes: headless Chrome runs the built SDK against a Rust web server.
// Requires `pnpm --dir sdk build`, cargo, and Chrome or Chromium (override with MTP_E2E_CHROME).
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const sdkRoot = path.join(root, "sdk");
// `pnpm --dir sdk build:wasm` always compiles these maps, so the server must match them.
const typeMaps = path.join(root, "tests/fixtures/e2e-type-maps.yaml");
const REJECTED = 0x45;

const page = `<!doctype html>
<script type="importmap">{"imports":{"mtp/raw":"/dist/raw/index.js"}}</script>
<script type="module">
import { MTPClient, MTPCommunicationError, EAGER_PIPE_REJECTED_CODE } from "/dist/sdk/index.js";

async function readAll(reader) {
  const chunks = [];
  for (let chunk; (chunk = await reader.read()) != null;) chunks.push(chunk);
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
  return out;
}

async function writeUntilStopped(writer) {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    try {
      await writer.write(new Uint8Array(1024));
    } catch (error) {
      return { code: error.code, stopCode: error.stopCode, typed: error instanceof MTPCommunicationError };
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  return { code: "not-stopped" };
}

async function client(options, name, acceptEagerPipes) {
  const client = await MTPClient.create({
    url: options.url,
    allowedTransports: [options.transport],
    serverCertificateHashes: options.transport === "webtransport" ? [options.hash] : undefined,
    acceptEagerPipes,
    descriptor: name,
    pings: false,
    storage: null,
  });
  await client.connectUnauthenticated();
  return client;
}

window.runScenario = async (options) => {
  const { transport } = options;
  const result = { rejectedCode: EAGER_PIPE_REJECTED_CODE };

  const accepting = await client(options, transport + "-accept", true);
  result.transport = accepting.transportProtocol;
  const echoReply = new Promise((resolve, reject) => {
    accepting.setOnPipeRequest(async (request) => {
      try {
        if (!request.eager || request.description !== "echo-reply") throw new Error("unexpected request " + JSON.stringify(request));
        resolve(await readAll(await accepting.acceptPipe(request.pipeId)));
      } catch (error) { reject(error); }
    });
  });
  const payload = new Uint8Array(200 * 1024).map((_, i) => (i * 31) & 0xff);
  const echo = await accepting.openEagerPipe("echo");
  for (let offset = 0; offset < payload.length; offset += 16 * 1024) {
    await echo.write(payload.subarray(offset, offset + 16 * 1024));
  }
  await echo.close();
  const reply = await echoReply;
  result.echoMatches = reply.length === payload.length && reply.every((byte, i) => byte === payload[i]);
  result.denied = await writeUntilStopped(await accepting.openEagerPipe("deny"));
  const handshake = await accepting.createPipe("handshake");
  result.handshakeWriter = await handshake.wait();
  accepting.disconnect();

  const rejecting = await client(options, transport + "-reject", false);
  let unexpectedRequest = null;
  rejecting.setOnPipeRequest((request) => { unexpectedRequest = request; });
  result.flood = await writeUntilStopped(await rejecting.openEagerPipe("flood"));
  await new Promise((resolve) => setTimeout(resolve, 500));
  result.rejectingSawRequest = unexpectedRequest;
  rejecting.disconnect();

  // Accepting eager pipes without a request handler must not leave them buffered.
  const unhandled = await client(options, transport + "-nohandler", true);
  result.unhandledFlood = await writeUntilStopped(await unhandled.openEagerPipe("flood"));
  await new Promise((resolve) => setTimeout(resolve, 500));
  unhandled.disconnect();
  return result;
};
window.ready = true;
</script>`;

const mime = { ".js": "text/javascript", ".wasm": "application/wasm", ".json": "application/json" };

function serveSdk() {
  const server = createServer(async (request, response) => {
    const url = new URL(request.url, "http://localhost");
    if (url.pathname === "/") {
      response.writeHead(200, { "content-type": "text/html" }).end(page);
      return;
    }
    const file = path.join(sdkRoot, path.normalize(url.pathname));
    if (!file.startsWith(sdkRoot + path.sep)) {
      response.writeHead(403).end();
      return;
    }
    try {
      const body = await readFile(file);
      response.writeHead(200, { "content-type": mime[path.extname(file)] ?? "application/octet-stream" }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function buildServer() {
  const build = spawnSync(
    "cargo",
    ["build", "-p", "mtp-tests", "--example", "eager_pipe_server", "--message-format=json-render-diagnostics"],
    { cwd: root, env: { ...process.env, MTP_TYPE_MAPS: typeMaps }, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 64 * 1024 * 1024 },
  );
  assert.equal(build.status, 0, "cargo build of eager_pipe_server failed");
  const artifact = build.stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line))
    .find((message) => message.reason === "compiler-artifact" && message.target?.name === "eager_pipe_server");
  return artifact.executable;
}

function startServer(executable) {
  const child = spawn(executable, [], { stdio: ["ignore", "pipe", "inherit"] });
  const events = [];
  const waiters = [];
  createInterface({ input: child.stdout }).on("line", (line) => {
    const event = JSON.parse(line);
    events.push(event);
    for (const waiter of waiters.splice(0)) waiter();
  });
  const next = async (predicate, timeoutMs = 10_000) => {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = events.find(predicate);
      if (found) return found;
      if (Date.now() > deadline) throw new Error("timed out waiting for a server event; saw " + JSON.stringify(events));
      await new Promise((resolve) => { waiters.push(resolve); setTimeout(resolve, 100); });
    }
  };
  return { child, events, next };
}

function findChrome() {
  for (const candidate of [process.env.MTP_E2E_CHROME, "google-chrome", "chromium", "chromium-browser"]) {
    if (candidate && spawnSync(candidate, ["--version"], { stdio: "ignore" }).status === 0) return candidate;
  }
  throw new Error("Chrome or Chromium is required; set MTP_E2E_CHROME");
}

async function launchChrome(profile) {
  const chrome = spawn(findChrome(), [
    "--headless=new", "--no-first-run", "--no-default-browser-check", "--no-sandbox",
    // WebTransport pins the certificate hash; the browser WebSocket path cannot, so accept the test certificate.
    "--ignore-certificate-errors",
    `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const endpoint = await new Promise((resolve, reject) => {
    createInterface({ input: chrome.stderr }).on("line", (line) => {
      const match = line.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) resolve(match[1]);
    });
    chrome.once("exit", (code) => reject(new Error(`Chrome exited with ${code}`)));
  });
  return { chrome, endpoint };
}

class Cdp {
  static async connect(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
    return new Cdp(socket);
  }

  constructor(socket) {
    this.socket = socket;
    this.id = 0;
    this.pending = new Map();
    socket.onmessage = ({ data }) => {
      const message = JSON.parse(data);
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      if (message.error) pending.reject(new Error(message.error.message));
      else pending.resolve(message.result);
    };
  }

  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
}

describe("eager pipes in the browser SDK", { timeout: 300_000 }, () => {
  let server;
  let http;
  let browser;
  let cdp;
  let sessionId;
  let profile;
  let hash;

  before(async () => {
    server = startServer(buildServer());
    const ready = await server.next((event) => event.event === "ready", 60_000);
    hash = createHash("sha256").update(Buffer.from(ready.certDer, "hex")).digest("hex");
    server.port = ready.port;
    http = await serveSdk();
    profile = await mkdtemp(path.join(tmpdir(), "mtp-e2e-chrome-"));
    browser = await launchChrome(profile);
    cdp = await Cdp.connect(browser.endpoint);
    const { targetId } = await cdp.send("Target.createTarget", { url: `http://127.0.0.1:${http.address().port}/` });
    ({ sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true }));
    const deadline = Date.now() + 30_000;
    for (;;) {
      const { result } = await cdp.send("Runtime.evaluate", { expression: "window.ready === true", returnByValue: true }, sessionId);
      if (result.value) break;
      if (Date.now() > deadline) throw new Error("test page did not load");
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });

  after(async () => {
    cdp?.socket.close();
    if (browser && browser.chrome.exitCode == null) {
      const exited = new Promise((resolve) => browser.chrome.once("exit", resolve));
      browser.chrome.kill();
      await exited;
    }
    server?.child.kill();
    http?.close();
    if (profile) await rm(profile, { recursive: true, force: true, maxRetries: 5 });
  });

  for (const transport of ["webtransport", "websocket"]) {
    it(`opens, accepts, and rejects eager pipes over ${transport}`, async () => {
      const options = { url: `https://127.0.0.1:${server.port}`, hash, transport };
      const evaluation = await cdp.send("Runtime.evaluate", {
        expression: `window.runScenario(${JSON.stringify(options)})`,
        awaitPromise: true,
        returnByValue: true,
      }, sessionId);
      assert.equal(
        evaluation.exceptionDetails,
        undefined,
        `${evaluation.exceptionDetails?.exception?.description ?? evaluation.exceptionDetails?.exception?.value}\nserver events: ${JSON.stringify(server.events)}`,
      );
      const result = evaluation.result.value;

      assert.equal(result.transport, transport);
      assert.equal(result.rejectedCode, REJECTED);
      assert.equal(result.echoMatches, true, "the eager echo reply must match the payload");
      assert.deepEqual(result.denied, { code: "peer-closed", stopCode: REJECTED, typed: true });
      assert.equal(result.handshakeWriter, null, "handshake pipes still use the request/response path");
      assert.deepEqual(result.flood, { code: "peer-closed", stopCode: REJECTED, typed: true });
      assert.equal(result.rejectingSawRequest, null);
      assert.deepEqual(result.unhandledFlood, { code: "peer-closed", stopCode: REJECTED, typed: true });

      const accept = `${transport}-accept`;
      assert.deepEqual(await server.next((e) => e.event === "echo" && e.client === accept), {
        event: "echo", client: accept, bytes: 200 * 1024, stopCode: null,
      });
      await server.next((e) => e.event === "request" && e.client === accept && e.description === "deny" && e.eager);
      await server.next((e) => e.event === "request" && e.client === accept && e.description === "handshake" && !e.eager);
      for (const client of [`${transport}-reject`, `${transport}-nohandler`]) {
        assert.deepEqual(await server.next((e) => e.event === "flood" && e.client === client), {
          event: "flood", client, stopCode: REJECTED,
        });
      }
    });
  }
});
