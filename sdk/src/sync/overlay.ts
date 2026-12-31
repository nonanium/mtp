import type { StoredRecord } from "../storage/adapter.js";
import {
  isPinnedDeletion,
  pin,
  pinnedDeletion,
  showsWrite,
  unpin,
} from "../storage/definition.js";
import { equal } from "../storage/equal.js";
import type { Batch } from "../storage/transaction.js";
import {
  internalRecord,
  readAddress,
  readState,
  removeWrite,
  saveWrite,
  type QueuedRow,
  type StoredWrite,
} from "./queue.js";
import type { SyncState } from "./state.js";

export const SYNC_INDEX = "\0sync";
export const REVISION_INDEX = "\0revision";
export const OUTDATED_INDEX = "\0outdated";

/**
 * While a record has unsettled writes, its normal row shows the latest one.
 * The server's copy moves here, where sync keeps it current for a rollback.
 */
export function serverType(type: string): string {
  return `\0server:${type}`;
}

function wrap(record: StoredRecord): StoredRecord {
  const marker = record.indexes[SYNC_INDEX];
  return {
    ...internalRecord(
      serverType(record.type),
      record.key,
      record,
      marker === undefined ? {} : { [SYNC_INDEX]: marker },
    ),
    class: record.class,
  };
}

export async function unsettledWrites(
  batch: Batch,
  type: string,
  key: string,
): Promise<QueuedRow[]> {
  const rows = await readAddress(batch, type, key);
  return rows.filter(({ write }) => write.state !== "rejected");
}

/** Whether any record of the scope may currently show a write. */
export async function hasUnsettledWrites(
  batch: Batch,
  scope: string,
): Promise<boolean> {
  const found = await Promise.all([
    readState(batch, scope, "pending", 1),
    readState(batch, scope, "accepted", 1),
  ]);
  return found.some((rows) => rows.length > 0);
}

export async function readServerRecord(
  batch: Batch,
  type: string,
  key: string,
  overlaid: boolean,
): Promise<StoredRecord | undefined> {
  const [row] = await batch.read({
    type: overlaid ? serverType(type) : type,
    key,
  });
  return overlaid ? (row?.value as StoredRecord | undefined) : row;
}

export function saveServerRecord(
  batch: Batch,
  record: StoredRecord,
  overlaid: boolean,
): void {
  batch.stage(overlaid ? wrap(record) : record);
}

export function removeServerRecord(
  batch: Batch,
  type: string,
  key: string,
  overlaid: boolean,
): void {
  batch.stage({ type: overlaid ? serverType(type) : type, key, delete: true });
}

/** Shows a new write on top of everything else stored for its record. */
export async function showWrite(
  batch: Batch,
  { type, key, record }: StoredWrite,
  wasOverlaid: boolean,
): Promise<void> {
  if (!wasOverlaid) {
    const server = await readServerRecord(batch, type, key, false);
    if (server) saveServerRecord(batch, server, true);
  }
  batch.stage(record ? pin(record) : pinnedDeletion(type, key));
}

/**
 * Shows the latest unsettled write of a record, or the server's copy without one.
 * A local edit made after `shown` stays, because only this device has it.
 */
async function refreshRecord(
  batch: Batch,
  shown: StoredWrite,
  latest: StoredWrite | undefined,
): Promise<void> {
  const { type, key } = shown;
  const [current] = await batch.read({ type, key });
  // Older stores represented both sorts of deletes as absent rows.
  const edited = current ? !showsWrite(current) : shown.record !== null;

  if (latest) {
    if (!edited)
      batch.stage(latest.record ? pin(latest.record) : pinnedDeletion(type, key));
    return;
  }

  let record: StoredRecord | undefined;
  if (!edited) record = await readServerRecord(batch, type, key, true);
  else if (current && !isPinnedDeletion(current)) record = unpin(current);
  removeServerRecord(batch, type, key, true);
  batch.stage(record ?? { type, key, delete: true });
}

/**
 * Updates every record that showed one of these writes. Call it once per batch
 * of changes, with the rows as they were before.
 */
export async function refreshRecords(
  batch: Batch,
  rows: readonly QueuedRow[],
): Promise<void> {
  const changed = new Map<string, QueuedRow>();
  for (const row of rows) {
    // Rejected writes were already replaced by the server's copy.
    if (row.write.state === "rejected") continue;
    const address = JSON.stringify([row.write.type, row.write.key]);
    const last = changed.get(address);
    if (!last || last.position < row.position) changed.set(address, row);
  }
  for (const row of changed.values()) {
    const { type, key } = row.write;
    const latest = (await unsettledWrites(batch, type, key)).at(-1);
    const shown = latest && latest.position > row.position ? latest : row;
    await refreshRecord(batch, shown.write, latest?.write);
  }
}

/** Revision of the value in a synced record. */
export function valueRevision({ indexes }: StoredRecord): number {
  return Number(indexes[REVISION_INDEX] ?? 0);
}

/** Keeps a value that the server pruned, and marks it if a newer one was missed. */
export function keepPruned(
  record: StoredRecord,
  marker: string,
  pruned: number,
): StoredRecord {
  const { [OUTDATED_INDEX]: _, ...indexes } = record.indexes;
  indexes[SYNC_INDEX] = marker;
  if (!pruned || valueRevision(record) < pruned) indexes[OUTDATED_INDEX] = "";
  return { ...record, indexes };
}

/** Drops accepted writes once the synced copy includes them. */
export async function settleWrites(
  batch: Batch,
  scope: string,
  { revision, epoch }: Pick<SyncState, "revision" | "epoch">,
): Promise<void> {
  if (revision === null) return;
  const settled = (await readState(batch, scope, "accepted")).filter(
    ({ write }) => write.revision! <= revision,
  );
  const marker = `${scope}\0${epoch}`;
  for (const row of settled) {
    const { type, key, record, pruned, revision: written } = row.write;
    if (pruned?.marker === marker) {
      // The server cannot send this write back, so it replaces any older copy.
      const server = await readServerRecord(batch, type, key, true);
      if (!server || valueRevision(server) < written!) {
        if (record) {
          const indexes = { ...record.indexes, [REVISION_INDEX]: String(written) };
          saveServerRecord(
            batch,
            keepPruned({ ...record, indexes }, marker, pruned.revision),
            true,
          );
        } else removeServerRecord(batch, type, key, true);
      }
    }
    removeWrite(batch, row);
  }
  await refreshRecords(batch, settled);
}

/** Remembers whether the server's latest change dropped a value it had delivered. */
export function notePruned(
  batch: Batch,
  rows: QueuedRow[],
  pruned: StoredWrite["pruned"],
): void {
  for (const row of rows) {
    if (equal(row.write.pruned, pruned)) continue;
    const { pruned: _, ...write } = row.write;
    row.write = pruned ? { ...write, pruned } : write;
    saveWrite(batch, row);
  }
}
