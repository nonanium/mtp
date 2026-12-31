import type { StoredRecord } from "../storage/adapter.js";
import { pin } from "../storage/definition.js";
import { SYNC_INDEX, type Batch } from "../storage/transaction.js";
import {
  internalRecord,
  readAddress,
  readState,
  removeWrite,
  saveWrite,
  type QueuedRow,
} from "./queue.js";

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

/** Shows a new write, after its row was added to the queue. */
export async function showWrite(
  batch: Batch,
  type: string,
  key: string,
  wasOverlaid: boolean,
): Promise<void> {
  if (!wasOverlaid) {
    const server = await readServerRecord(batch, type, key, false);
    if (server) saveServerRecord(batch, server, true);
  }
  await refreshRecord(batch, type, key);
}

/** Shows the latest unsettled write of a record, or the server's copy without one. */
async function refreshRecord(
  batch: Batch,
  type: string,
  key: string,
): Promise<void> {
  const latest = (await unsettledWrites(batch, type, key)).at(-1);
  let record: StoredRecord | null | undefined;
  if (latest) {
    record = latest.write.record && pin(latest.write.record);
  } else {
    record = await readServerRecord(batch, type, key, true);
    removeServerRecord(batch, type, key, true);
  }
  batch.stage(record ?? { type, key, delete: true });
}

/** Updates every record that showed one of these writes. Call it once per batch of changes. */
export async function refreshRecords(
  batch: Batch,
  rows: readonly QueuedRow[],
): Promise<void> {
  const addresses = new Map(
    rows
      // Rejected writes were already replaced by the server's copy.
      .filter(({ write }) => write.state !== "rejected")
      .map(({ write: { type, key } }) => [
        JSON.stringify([type, key]),
        { type, key },
      ]),
  );
  for (const { type, key } of addresses.values())
    await refreshRecord(batch, type, key);
}

/** Drops accepted writes once the synced copy includes them. */
export async function settleWrites(
  batch: Batch,
  scope: string,
  revision: number | null,
  epoch: string,
): Promise<void> {
  if (revision === null) return;
  const settled = (await readState(batch, scope, "accepted")).filter(
    ({ write }) => write.revision! <= revision,
  );
  for (const row of settled) {
    const { record, pruned } = row.write;
    // The server dropped this write's value, so any older server copy is outdated.
    if (record && pruned === `${scope}\0${epoch}`)
      saveServerRecord(
        batch,
        { ...record, indexes: { ...record.indexes, [SYNC_INDEX]: pruned } },
        true,
      );
    removeWrite(batch, row);
  }
  await refreshRecords(batch, settled);
}

/** Remembers whether the server's latest change dropped a value it had delivered. */
export function notePruned(
  batch: Batch,
  rows: QueuedRow[],
  marker: string | undefined,
): void {
  for (const row of rows) {
    if (row.write.pruned === marker) continue;
    const { pruned: _, ...write } = row.write;
    row.write = marker === undefined ? write : { ...write, pruned: marker };
    saveWrite(batch, row);
  }
}
