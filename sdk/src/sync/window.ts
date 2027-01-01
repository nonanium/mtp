import type { MTPDatabase } from "../storage/database.js";
import type { Definition } from "../storage/definition.js";
import { derived } from "../storage/derived.js";
import type { StorageObservable } from "../storage/observable.js";
import { RAW_OBSERVE, type Batch } from "../storage/transaction.js";
import { SYNC_INDEX } from "./overlay.js";
import { CACHE_TYPE, STATE_TYPE, type SyncState } from "./state.js";

/** Which records of a collection this device has, as a range that ends at the newest one. */
export interface SyncWindow {
  // Number of records to keep while not expanded.
  size: number;
  // Oldest loaded key, or null once there is nothing older. While filling, where it was before.
  from: string | null;
  // Set once the app loaded older records, until it unloads them.
  expanded: boolean;
  // Progress of loading the newest records of a snapshot.
  fill: { count: number; before: string | null } | null;
}

export type SyncWindows = Record<string, SyncWindow>;

const EMPTY_FILL = { count: 0, before: null };

/** Returns nothing without windows, which keeps the state of such scopes as it was. */
export function createWindows(
  definitions: ReadonlyMap<string, Definition>,
): SyncWindows | undefined {
  const windows = [...definitions.values()].flatMap(({ type, window }) =>
    window === undefined
      ? []
      : [[type, { size: window, from: null, expanded: false, fill: EMPTY_FILL }]],
  );
  return windows.length ? Object.fromEntries(windows) : undefined;
}

/** Loads every window again, as far back as it reached before. */
export function refill(windows: SyncWindows): SyncWindows {
  return Object.fromEntries(
    Object.entries(windows).map(([type, window]) => [
      type,
      { ...window, fill: EMPTY_FILL },
    ]),
  );
}

export function sameSizes(
  stored: SyncWindows = {},
  definitions: ReadonlyMap<string, Definition>,
): boolean {
  return [...definitions.values()].every(
    ({ type, window }) => stored[type]?.size === window,
  );
}

// Moves surrogates after the rest of the basic plane.
function rank(unit: number): number {
  if (unit < 0xd800) return unit;
  return unit < 0xe000 ? unit + 0x2000 : unit - 0x800;
}

/** Orders keys by UTF-8 bytes like the server, not by UTF-16 code units. */
export function compareKeys(a: string, b: string): number {
  const length = Math.min(a.length, b.length);
  for (let at = 0; at < length; at++) {
    const difference = rank(a.charCodeAt(at)) - rank(b.charCodeAt(at));
    if (difference) return difference;
  }
  return a.length - b.length;
}

/** Whether a record that is not stored is known not to exist. */
export function isLoaded(
  windows: SyncWindows | undefined,
  type: string,
  key: string,
): boolean {
  const from = windows?.[type]?.from;
  return from == null || compareKeys(key, from) >= 0;
}

/** Stages the removal of the oldest records beyond the window, and moves its start. */
export async function trim(
  batch: Batch,
  scope: string,
  windows: SyncWindows,
  type: string,
): Promise<SyncWindows> {
  const window = windows[type];
  if (!window || window.expanded || window.fill) return windows;

  // Records that were written locally or show a write have no marker and stay.
  const keys = (
    await batch.read({ type, index: SYNC_INDEX, prefix: `${scope}\0` })
  )
    .map(({ key }) => key)
    .sort(compareKeys);
  const excess = keys.length - window.size;
  if (excess <= 0) return windows;

  for (const key of keys.slice(0, excess)) batch.stage({ type, key, delete: true });
  const from = keys[excess];
  // A record that was written outside the window can be older than its start.
  if (window.from !== null && compareKeys(from, window.from) < 0) return windows;
  return { ...windows, [type]: { ...window, from } };
}

/** Observes what a type's window covers, or null while that is not known. */
export function observeWindow(
  database: MTPDatabase,
  scope: string,
  { type, class: storageClass }: Definition,
): StorageObservable<{ from: string | null } | null> {
  const state = database[RAW_OBSERVE](
    { type: STATE_TYPE, key: scope },
    async (batch) => {
      const [row] = await batch.read({ type: STATE_TYPE, key: scope });
      const state = row?.value as SyncState | undefined;
      const window = state?.windows?.[type];
      return state && window && state.revision !== null
        ? { replica: state.replica, from: window.from }
        : null;
    },
  );
  // Clearing the cache removes records without changing the state.
  const cache = database[RAW_OBSERVE](
    { type: CACHE_TYPE, key: scope },
    async (batch) =>
      (await batch.read({ type: CACHE_TYPE, key: scope }))[0]?.value,
  );
  return derived([state, cache], (window, replica) =>
    window && (storageClass !== "cache" || window.replica === replica)
      ? { from: window.from }
      : null,
  );
}
