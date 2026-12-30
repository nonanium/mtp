export type StorageSnapshot<T> =
  | { readonly status: "loading"; readonly value?: undefined }
  | { readonly status: "ready"; readonly value: T }
  | {
      readonly status: "error";
      readonly error: unknown;
      readonly value?: undefined;
    };

export interface StorageObservable<T> {
  // Listeners receive no arguments; read getSnapshot() when called.
  readonly subscribe: (listener: () => void) => () => void;
  // Returns a stable reference until the snapshot changes.
  readonly getSnapshot: () => StorageSnapshot<T>;
}

export const LOADING = { status: "loading" } as const;

/** Tracks listeners, calling start for the first one and stop after the last one leaves. */
export class Subscribers {
  readonly #active = new Set<{ listener: () => void }>();
  readonly #start: () => void;
  readonly #stop: () => void;
  #started = false;

  constructor(start: () => void, stop: () => void) {
    this.#start = start;
    this.#stop = stop;
  }

  add(listener: () => void): () => void {
    const entry = { listener };
    this.#active.add(entry);
    if (!this.#started) {
      this.#started = true;
      this.#start();
    }

    return () => {
      if (!this.#active.delete(entry) || this.#active.size > 0) return;

      // Frameworks can replace the last listener synchronously, which should not reload the value.
      queueMicrotask(() => {
        if (!this.#started || this.#active.size > 0) return;
        this.#started = false;
        this.#stop();
      });
    };
  }

  notify(): void {
    for (const entry of [...this.#active]) {
      if (!this.#active.has(entry)) continue;
      try {
        entry.listener();
      } catch (error) {
        // Report the error without skipping the remaining listeners.
        queueMicrotask(() => {
          throw error;
        });
      }
    }
  }
}
