import { ConnectionState, type MTPClient } from "../sdk/client.js";
import type { StorageSyncEngine } from "../storage/storage.js";
import { observeWrites, pendingWrites } from "./queue.js";
import { clearSync } from "./state.js";
import { assertSyncable, sync } from "./sync.js";
import { discardWrite, retryWrite } from "./writes.js";

const MIN_RETRY_MS = 1_000;
const MAX_RETRY_MS = 60_000;

/** Connects a client whenever it is disconnected, until it is released. */
function keepConnected(client: MTPClient<any>): () => void {
  let released = false;
  let changed = () => {};
  let resume = () => {};
  const unwatch = client.onConnectionChange(() => changed());
  // Browsers notice a restored network before the next retry is due.
  const online = () => resume();
  globalThis.addEventListener?.("online", online);

  const run = async () => {
    let retry = MIN_RETRY_MS;
    while (!released) {
      if (client.state === ConnectionState.Disconnected) {
        const started = Date.now();
        try {
          await client.connect();
        } catch {
          // The client's logger reports it, and sync stays offline until a retry succeeds.
        }
        while (!released && client.state !== ConnectionState.Disconnected)
          await new Promise<void>((resolve) => (changed = resolve));
        if (released) return;

        // A connection that never lasts must not be retried without a pause.
        if (Date.now() - started > MAX_RETRY_MS) retry = MIN_RETRY_MS;
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, retry);
          resume = () => {
            clearTimeout(timer);
            resolve();
          };
        });
        retry = Math.min(retry * 2, MAX_RETRY_MS);
      } else {
        await new Promise<void>((resolve) => (changed = resolve));
      }
    }
  };
  void run();

  return () => {
    released = true;
    unwatch();
    globalThis.removeEventListener?.("online", online);
    changed();
    resume();
  };
}

export interface SyncWithOptions {
  /**
   * Connect the client while a synced value is in use, and reconnect it after
   * failures. Leave it off if the application manages the connection.
   */
  autoConnect?: boolean;
}

/** Lets `createStorage` sync declarations over a client. */
export function syncWith(
  client: MTPClient<any>,
  { autoConnect = false }: SyncWithOptions = {},
): StorageSyncEngine {
  let users = 0;
  let release = () => {};

  return {
    check: assertSyncable,
    open(database, options) {
      const scope = sync(client, database, options);
      if (autoConnect && users++ === 0) release = keepConnected(client);
      const close = scope.close.bind(scope);
      let closed: Promise<void> | undefined;
      scope.close = () => {
        if (closed) return closed;
        if (autoConnect && --users === 0) release();
        return (closed = close());
      };
      return scope;
    },
    writes: observeWrites,
    pending: pendingWrites,
    retry: retryWrite,
    discard: discardWrite,
    clear: clearSync,
  };
}
