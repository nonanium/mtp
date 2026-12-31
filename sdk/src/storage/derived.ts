import { equal } from "./equal.js";
import {
  isolate,
  LOADING,
  Subscribers,
  type StorageObservable,
  type StorageSnapshot,
} from "./observable.js";

type Values<Inputs extends readonly StorageObservable<unknown>[]> = {
  -readonly [I in keyof Inputs]: Inputs[I] extends StorageObservable<infer T>
    ? T
    : never;
};

// Holds the inputs of a snapshot for as long as someone holds the snapshot itself.
const sources = new WeakMap<
  StorageSnapshot<unknown>,
  StorageSnapshot<unknown>[]
>();

/** Combines the ready values of its inputs. Compute must be synchronous and free of side effects. */
export function derived<
  const Inputs extends readonly StorageObservable<unknown>[],
  Result,
>(
  inputs: Inputs,
  compute: (...values: Values<Inputs>) => Result,
): StorageObservable<Result> {
  // Weak, so that reading without subscribing keeps no data alive.
  let cached: WeakRef<StorageSnapshot<Result>> | undefined;

  function evaluate(
    current: StorageSnapshot<unknown>[],
    previous: StorageSnapshot<Result> | undefined,
  ): StorageSnapshot<Result> {
    let error: unknown;
    const failed = current.find((source) => source.status === "error");

    if (failed) {
      error = failed.error;
    } else if (current.some((source) => source.status === "loading")) {
      return LOADING;
    } else {
      try {
        const value = compute(
          ...(current.map((source) => source.value) as Values<Inputs>),
        );
        return previous?.status === "ready" && equal(previous.value, value)
          ? previous
          : { status: "ready", value };
      } catch (thrown) {
        error = thrown;
      }
    }

    return previous?.status === "error" && Object.is(previous.error, error)
      ? previous
      : { status: "error", error };
  }

  function getSnapshot(): StorageSnapshot<Result> {
    const current = inputs.map((input) => input.getSnapshot());

    const previous = cached?.deref();
    const used = previous && sources.get(previous);
    if (used && current.every((source, i) => source === used[i]))
      return previous;

    const snapshot = evaluate(current, previous);
    // LOADING is shared by every observable, so it cannot carry inputs.
    if (snapshot === LOADING) {
      cached = undefined;
    } else {
      sources.set(snapshot, current);
      cached = new WeakRef(snapshot);
    }
    return snapshot;
  }

  let releases: (() => void)[] = [];
  let notified: StorageSnapshot<Result> | undefined;

  function update(): void {
    // Not subscribed to every input yet, or already stopped.
    if (!notified) return;

    // Another derived value may have pulled this change already, so compare with the last notification.
    const next = getSnapshot();
    if (next === notified) return;
    notified = next;
    subscribers.notify();
  }

  const subscribers = new Subscribers(
    () => {
      const initial = getSnapshot();
      for (const input of inputs) releases.push(input.subscribe(update));
      notified = initial;
      // Report changes made while subscribing once the caller has its unsubscribe function.
      queueMicrotask(update);
    },
    () => {
      notified = undefined;
      for (const release of releases) isolate(release);
      releases = [];
    },
  );

  return {
    subscribe: (listener) => subscribers.add(listener),
    getSnapshot,
  };
}
