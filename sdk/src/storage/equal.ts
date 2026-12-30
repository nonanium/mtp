// Only these can be compared by content. Other classes may hide state, so they always differ.
const COMPARABLE = new Set<unknown>([
  null,
  Object.prototype,
  Array.prototype,
  Map.prototype,
  Set.prototype,
  Date.prototype,
  RegExp.prototype,
  ArrayBuffer.prototype,
]);

function equalBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
  if (a === b) return true;
  if (a.byteLength !== b.byteLength) return false;

  const other = new Uint8Array(b);
  return new Uint8Array(a).every((byte, i) => byte === other[i]);
}

function compare(
  a: unknown,
  b: unknown,
  forward: Map<object, object>,
  reverse: Map<object, object>,
): boolean {
  if (typeof a !== "object" || typeof b !== "object" || !a || !b)
    return Object.is(a, b);

  // Preserve shared references as well as the contents of each object.
  if (forward.has(a) || reverse.has(b)) return forward.get(a) === b;
  forward.set(a, b);
  reverse.set(b, a);

  const prototype = Object.getPrototypeOf(a);
  if (prototype !== Object.getPrototypeOf(b)) return false;

  if (ArrayBuffer.isView(a) && ArrayBuffer.isView(b))
    return (
      a.byteOffset === b.byteOffset &&
      a.byteLength === b.byteLength &&
      compare(a.buffer, b.buffer, forward, reverse)
    );
  if (!COMPARABLE.has(prototype)) return Object.is(a, b);

  if (a instanceof ArrayBuffer && b instanceof ArrayBuffer)
    return equalBytes(a, b);
  if (a instanceof Date && b instanceof Date)
    return Object.is(a.getTime(), b.getTime());
  if (a instanceof RegExp && b instanceof RegExp)
    return String(a) === String(b) && a.lastIndex === b.lastIndex;

  if (
    (a instanceof Map && b instanceof Map) ||
    (a instanceof Set && b instanceof Set)
  )
    return a.size === b.size && compare([...a], [...b], forward, reverse);

  const keys = Reflect.ownKeys(a);
  return (
    keys.length === Reflect.ownKeys(b).length &&
    keys.every(
      (key) =>
        Object.hasOwn(b, key) &&
        compare(Reflect.get(a, key), Reflect.get(b, key), forward, reverse),
    )
  );
}

/** Compares schema outputs by content. Maps and sets must also match in insertion order. */
export function equal(a: unknown, b: unknown): boolean {
  return Object.is(a, b) || compare(a, b, new Map(), new Map());
}
