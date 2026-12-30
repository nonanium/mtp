import type { StorageQuery, StoredRecord } from "./adapter.js";

function sortValue(
  record: Pick<StoredRecord, "key"> & Partial<Pick<StoredRecord, "indexes">>,
  { index }: StorageQuery,
): string | undefined {
  if (index === undefined) return record.key;
  return record.indexes && Object.hasOwn(record.indexes, index)
    ? record.indexes[index]
    : undefined;
}

/** Orders strings by UTF-16 code unit, like IndexedDB keys. */
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Whether the record belongs in the query's result. Range fields apply to the index value, or the key without an index. */
export function matches(
  record: Pick<StoredRecord, "type" | "key"> &
    Partial<Pick<StoredRecord, "indexes">>,
  query: StorageQuery,
): boolean {
  const value = sortValue(record, query);

  return (
    value !== undefined &&
    record.type === query.type &&
    (query.key === undefined || record.key === query.key) &&
    (query.equals === undefined || value === query.equals) &&
    (query.prefix === undefined || value.startsWith(query.prefix)) &&
    (query.from === undefined || value >= query.from) &&
    (query.to === undefined || value < query.to)
  );
}

/** Orders matching records by index value, then primary key. */
export function compareRecords(
  a: StoredRecord,
  b: StoredRecord,
  query: StorageQuery,
): number {
  return (
    compareStrings(sortValue(a, query) ?? "", sortValue(b, query) ?? "") ||
    compareStrings(a.key, b.key)
  );
}

/** Intersects the range fields into [lower, upper), or returns undefined when nothing can match. */
export function rangeBounds(
  query: StorageQuery,
): { lower: string; upper?: string } | undefined {
  let lower = query.from ?? "";
  let upper = query.to;

  const intersect = (from: string, to: string | undefined) => {
    if (from > lower) lower = from;
    if (to !== undefined && (upper === undefined || to < upper)) upper = to;
  };

  // Appending NUL gives the next possible string.
  if (query.equals !== undefined) intersect(query.equals, `${query.equals}\0`);

  if (query.prefix !== undefined) {
    // A trailing U+FFFF cannot be incremented, so carry into the preceding code unit.
    let end = query.prefix.length;
    while (end > 0 && query.prefix.charCodeAt(end - 1) === 0xffff) end--;

    intersect(
      query.prefix,
      end === 0
        ? undefined
        : query.prefix.slice(0, end - 1) +
            String.fromCharCode(query.prefix.charCodeAt(end - 1) + 1),
    );
  }

  return upper !== undefined && lower >= upper ? undefined : { lower, upper };
}
