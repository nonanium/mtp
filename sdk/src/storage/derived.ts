import { equal } from "./equal.js";
import {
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

/** Combines the ready values of its inputs. Compute must be synchronous and free of side effects. */
export function derived<
  const Inputs extends readonly StorageObservable<unknown>[],
  Result,
>(
  inputs: Inputs,
  compute: (...values: Values<Inputs>) => Result,
): StorageObservable<Result> {
  let sources: StorageSnapshot<unknown>[] | undefined;
  let snapshot: StorageSnapshot<Result> = LOADING;

  function evaluate(
    current: StorageSnapshot<unknown>[],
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
        return snapshot.status === "ready" && equal(snapshot.value, value)
          ? snapshot
          : { status: "ready", value };
      } catch (thrown) {
        error = thrown;
      }
    }

    return snapshot.status === "error" && Object.is(snapshot.error, error)
      ? snapshot
      : { status: "error", error };
  }

  function getSnapshot(): StorageSnapshot<Result> {
    const current = inputs.map((input) => input.getSnapshot());

    if (!sources || current.some((source, i) => source !== sources![i])) {
      snapshot = evaluate(current);
      sources = current;
    }
    return snapshot;
  }

  let releases: (() => void)[] | undefined;
  let notified: StorageSnapshot<Result> | undefined;

  function update(): void {
    // Not subscribed to every input yet, or already stopped.
    if (!releases) return;

    // Another derived value may have pulled this change already, so compare with the last notification.
    const next = getSnapshot();
    if (next === notified) return;
    notified = next;
    subscribers.notify();
  }

  const subscribers = new Subscribers(
    () => {
      notified = getSnapshot();
      releases = inputs.map((input) => input.subscribe(update));
      // Report changes made while subscribing once the caller has its unsubscribe function.
      queueMicrotask(update);
    },
    () => {
      for (const release of releases!) release();
      releases = undefined;
      notified = undefined;
      sources = undefined;
      snapshot = LOADING;
    },
  );

  return {
    subscribe: (listener) => subscribers.add(listener),
    getSnapshot,
  };
}
