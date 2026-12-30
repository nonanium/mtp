import type { StorageCommit, StorageQuery } from "./adapter.js";
import { equal } from "./equal.js";
import {
  LOADING,
  Subscribers,
  type StorageObservable,
  type StorageSnapshot,
} from "./observable.js";
import { matches } from "./range.js";
import {
  Conflict,
  retryConflicts,
  type Batch,
  type StorageTransaction,
} from "./transaction.js";

// Lives from the first subscriber to the last, so a refresh cannot mistake a new subscription for an old one.
interface Observer {
  readonly persistent: boolean;
  readonly query: StorageQuery;
  readonly read: (tx: StorageTransaction) => Promise<unknown>;
  readonly notify: () => void;
  snapshot: StorageSnapshot<unknown>;
}

function failure(
  { snapshot }: Observer,
  error: unknown,
): StorageSnapshot<unknown> {
  // Retries usually throw a new error object for the same problem.
  const repeated =
    snapshot.status === "error" &&
    (Object.is(snapshot.error, error) ||
      (snapshot.error instanceof Error &&
        error instanceof Error &&
        snapshot.error.name === error.name &&
        snapshot.error.message === error.message));
  return repeated ? snapshot : { status: "error", error };
}

/** Keeps the snapshots of all subscribed observers on one storage revision. */
export class ObserverRegistry {
  readonly #active = new Set<Observer>();
  // Observers to read in the next refresh. All other persistent ones are current as of #seen.
  readonly #stale = new Set<Observer>();
  #seen = -1;
  #generation = 0;
  #requested = false;
  #running = false;
  #closed = false;
  #unwatch: (() => void) | undefined;

  constructor(
    private readonly database: {
      begin: () => {
        persistent: Batch;
        ephemeral: Batch;
        tx: StorageTransaction;
      };
      committing: () => Promise<void> | undefined;
      migrate: (persistent: Batch, ephemeral: Batch) => Promise<void>;
      watch: (
        listener: (commit?: StorageCommit) => void,
      ) => (() => void) | undefined;
    },
  ) {}

  observe<T>(
    persistent: boolean,
    query: StorageQuery,
    read: (tx: StorageTransaction) => Promise<T>,
  ): StorageObservable<T> {
    let observer: Observer | undefined;
    const subscribers = new Subscribers(
      () => {
        observer = {
          persistent,
          query,
          read,
          notify: () => subscribers.notify(),
          snapshot: LOADING,
        };
        this.#attach(observer);
      },
      () => {
        this.#detach(observer!);
        observer = undefined;
      },
    );

    return {
      subscribe: (listener) => subscribers.add(listener),
      getSnapshot: () => (observer?.snapshot ?? LOADING) as StorageSnapshot<T>,
    };
  }

  committed(persistent?: StorageCommit, ephemeral?: StorageCommit): void {
    if (this.#closed || (!persistent && !ephemeral)) return;
    if (persistent && persistent.revision > this.#seen)
      this.#advance(persistent);
    if (ephemeral) this.#mark(false, ephemeral.changes);
    this.#invalidate();
  }

  /** Handles a commit made elsewhere. Without one, anything persistent may have changed. */
  readonly report = (commit?: StorageCommit): void => {
    if (this.#closed) return;
    if (!commit) {
      this.#seen = -1;
      this.#mark(true);
    } else if (commit.revision > this.#seen) this.#advance(commit);
    else return;

    this.#invalidate();
  };

  async #refresh(): Promise<void> {
    try {
      while (this.#requested && !this.#closed) {
        try {
          await retryConflicts(async () => {
            this.#requested = false;
            if (!this.#closed && this.#stale.size) await this.#read();
          });
        } catch (error) {
          this.#publish(
            [...this.#stale].map((observer) => [
              observer,
              failure(observer, error),
            ]),
          );
        }
      }
    } finally {
      this.#running = false;
    }
  }

  #publish(results: Iterable<[Observer, StorageSnapshot<unknown>]>): void {
    const changed: Observer[] = [];
    for (const [observer, snapshot] of results) {
      if (!this.#active.has(observer)) continue;
      // Retry errors on the next invalidation, not in a tight loop.
      if (snapshot.status === "error") this.#stale.add(observer);
      if (snapshot === observer.snapshot) continue;
      observer.snapshot = snapshot;
      changed.push(observer);
    }

    for (const observer of changed) {
      if (this.#active.has(observer)) observer.notify();
    }
  }

  close(): void {
    this.#closed = true;
    this.#active.clear();
    this.#stale.clear();
    this.#unwatch?.();
    this.#unwatch = undefined;
  }

  #attach(observer: Observer): void {
    if (this.#closed) {
      observer.snapshot = failure(observer, new Error("Storage is closed"));
      return;
    }

    this.#active.add(observer);
    this.#stale.add(observer);
    // Watch before the first read so no commit falls in between.
    if (this.#active.size === 1)
      this.#unwatch = this.database.watch(this.report);
    this.#invalidate();
  }

  #detach(observer: Observer): void {
    this.#active.delete(observer);
    this.#stale.delete(observer);
    if (this.#active.size > 0) return;

    this.#unwatch?.();
    this.#unwatch = undefined;
  }

  #invalidate(): void {
    this.#generation++;
    if (!this.#stale.size) return;
    this.#requested = true;
    if (this.#running) return;
    this.#running = true;
    queueMicrotask(() => void this.#refresh());
  }

  #mark(persistent: boolean, changes?: StorageCommit["changes"]): void {
    for (const observer of this.#active) {
      if (
        observer.persistent === persistent &&
        (!changes || changes.some((change) => matches(change, observer.query)))
      )
        this.#stale.add(observer);
    }
  }

  #advance({ revision, changes }: StorageCommit): void {
    // After a gap, the missed commits may have changed anything.
    this.#mark(true, revision === this.#seen + 1 ? changes : undefined);
    this.#seen = revision;
  }

  async #read(): Promise<void> {
    // A persistent commit can be visible before its local ephemeral batch is applied.
    for (let commit; (commit = this.database.committing());)
      await commit.catch(() => {});
    if (this.#closed) return;

    const generation = this.#generation;
    const seen = this.#seen;
    const results = new Map<Observer, StorageSnapshot<unknown>>();
    const { persistent, ephemeral, tx } = this.database.begin();
    let conflicted = false;

    const load = async (observer: Observer) => {
      results.set(observer, observer.snapshot);
      try {
        const value = await observer.read(tx);
        const { snapshot } = observer;
        results.set(
          observer,
          snapshot.status === "ready" && equal(snapshot.value, value)
            ? snapshot
            : { status: "ready", value },
        );
      } catch (error) {
        if (error instanceof Conflict) conflicted = true;
        else results.set(observer, failure(observer, error));
      }
    };

    try {
      const pending = [...this.#stale];
      this.#stale.clear();
      await Promise.all(pending.map(load));
      if (this.#closed) return;

      if (conflicted) throw new Conflict();

      // Reads at the starting revision stay consistent, and newer commits only leave observers stale.
      const { revision = seen } = persistent;
      if (revision !== seen) {
        // A missed report or a recreated database can invalidate the other persistent snapshots.
        if (generation === this.#generation)
          await Promise.all(
            [...this.#active]
              .filter(
                (observer) => observer.persistent && !results.has(observer),
              )
              .map(load),
          );
        if (this.#closed) return;
        if (
          conflicted ||
          generation !== this.#generation ||
          this.database.committing()
        )
          throw new Conflict();
        this.#seen = revision;
      }

      if (persistent.changes.size || ephemeral.changes.size) {
        if (![...results.keys()].some((observer) => this.#active.has(observer)))
          return;
        // Losing to another writer only delays persisting, because the migrated values are still consistent.
        const persisted = await this.database
          .migrate(persistent, ephemeral)
          .then(
            () => true,
            (error) => {
              if (error instanceof Conflict) return false;
              throw error;
            },
          );
        // Persisted migrations are a new revision; reload before notifying.
        if (persisted) throw new Conflict();
      }

      this.#publish(results);
    } catch (error) {
      for (const observer of results.keys()) {
        if (this.#active.has(observer)) this.#stale.add(observer);
      }
      throw error;
    }
  }
}
