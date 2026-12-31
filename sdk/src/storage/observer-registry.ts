import type { StorageCommit, StorageQuery } from "./adapter.js";
import { equal } from "./equal.js";
import { StorageError } from "./error.js";
import {
  isolate,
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
  readonly read: (tx: StorageTransaction, batch: Batch) => Promise<unknown>;
  readonly notify: () => void;
  snapshot: StorageSnapshot<unknown>;
  // The revision that last made it stale, if known.
  invalidatedAt?: number;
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
  // Results of the running read. Observers that leave are dropped, so a slow read keeps none of their data.
  readonly #results = new Map<Observer, StorageSnapshot<unknown>>();
  #seen = -1;
  // Counts reports of unknown changes. They can mean a recreated database, where revisions repeat.
  #reset = 0;
  // Counts commits with ephemeral changes, which have no revision to compare across refreshes.
  #ephemeralCommits = 0;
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
      migrate: (
        persistent: Batch,
        ephemeral: Batch,
        current: () => boolean,
      ) => Promise<boolean>;
      watch: (
        listener: (commit?: StorageCommit) => void,
      ) => (() => void) | undefined;
    },
  ) {}

  observe<T>(
    persistent: boolean,
    query: StorageQuery,
    read: (tx: StorageTransaction, batch: Batch) => Promise<T>,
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

  /** Handles a local transaction. The revision is the persistent one it read, if any. */
  committed(
    revision: number | undefined,
    persistent?: StorageCommit,
    ephemeral?: StorageCommit,
  ): void {
    if (this.#closed) return;

    if (persistent) {
      if (persistent.revision > this.#seen) this.#advance(persistent);
    } else if (revision !== undefined && revision > this.#seen) {
      // The caller now knows of a commit that has not been reported yet, and may base ephemeral changes on it.
      this.#mark(true, undefined, revision);
      this.#seen = revision;
    }
    if (ephemeral) {
      this.#ephemeralCommits++;
      this.#mark(false, ephemeral.changes);
    }

    this.#invalidate();
  }

  /** Handles a commit made elsewhere. Without one, anything persistent may have changed. */
  readonly report = (commit?: StorageCommit): void => {
    if (this.#closed) return;
    if (!commit) {
      this.#reset++;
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
          if (error instanceof Conflict) {
            // Other writers only delay a refresh. Let them and their reports through, then go on.
            this.#requested = true;
            await new Promise((resolve) => setTimeout(resolve));
            continue;
          }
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
    this.#results.clear();
    this.#release();
  }

  #release(): void {
    const unwatch = this.#unwatch;
    this.#unwatch = undefined;
    if (unwatch) isolate(unwatch);
  }

  #attach(observer: Observer): void {
    if (this.#closed) {
      observer.snapshot = failure(observer, new StorageError("closed", "Storage is closed"));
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
    this.#results.delete(observer);
    observer.snapshot = LOADING;
    if (this.#active.size === 0) this.#release();
  }

  #invalidate(): void {
    if (!this.#stale.size) return;
    this.#requested = true;
    if (this.#running) return;
    this.#running = true;
    queueMicrotask(() => void this.#refresh());
  }

  #mark(
    persistent: boolean,
    changes?: StorageCommit["changes"],
    revision?: number,
  ): void {
    for (const observer of this.#active) {
      if (
        observer.persistent === persistent &&
        (!changes || changes.some((change) => matches(change, observer.query)))
      ) {
        observer.invalidatedAt = revision;
        this.#stale.add(observer);
      }
    }
  }

  #advance({ revision, changes }: StorageCommit): void {
    // After a gap, the missed commits may have changed anything.
    this.#mark(
      true,
      revision === this.#seen + 1 ? changes : undefined,
      revision,
    );
    this.#seen = revision;
  }

  async #read(): Promise<void> {
    // A persistent commit can be visible before its local ephemeral batch is applied.
    for (let commit; (commit = this.database.committing());)
      await commit.catch(() => {});
    if (this.#closed) return;

    const reset = this.#reset;
    const seen = this.#seen;
    const ephemeralCommits = this.#ephemeralCommits;
    const results = this.#results;
    const { persistent, ephemeral, tx } = this.database.begin();
    let conflicted = false;

    const load = async (observer: Observer) => {
      results.set(observer, observer.snapshot);
      try {
        const value = await observer.read(tx, persistent);
        if (!this.#active.has(observer)) return;
        const { snapshot } = observer;
        results.set(
          observer,
          snapshot.status === "ready" && equal(snapshot.value, value)
            ? snapshot
            : { status: "ready", value },
        );
      } catch (error) {
        if (error instanceof Conflict) conflicted = true;
        else if (this.#active.has(observer))
          results.set(observer, failure(observer, error));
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
        // Every visible persistent value must be from this revision: read now, or unaffected by all commits up to it.
        const outdated = [...this.#active].some(
          (observer) =>
            observer.persistent &&
            observer.snapshot.status === "ready" &&
            !results.has(observer) &&
            (revision < seen ||
              revision > this.#seen ||
              this.#stale.has(observer)),
        );
        // The revision may also include a local transaction whose ephemeral changes were not read.
        if (
          outdated ||
          ephemeralCommits !== this.#ephemeralCommits ||
          this.database.committing()
        ) {
          // Read everything together next time.
          this.#mark(true);
          throw new Conflict();
        }
        if (reset === this.#reset && (revision < seen || revision > this.#seen))
          this.#seen = revision;
      }

      if (persistent.changes.size || ephemeral.changes.size) {
        if (!results.size) return;
        // Failing to persist, such as when the disk is full, leaves the migrated values just as consistent.
        const persisted = await this.database
          .migrate(
            persistent,
            ephemeral,
            () => reset === this.#reset && results.size > 0,
          )
          .catch(() => false);
        // Persisted migrations are a new revision; reload before notifying.
        if (persisted) throw new Conflict();
      }

      // Reports for the revision already read do not need a second decode.
      if (persistent.revision !== undefined && reset === this.#reset) {
        for (const [observer, snapshot] of results) {
          if (
            snapshot.status === "ready" &&
            observer.persistent &&
            observer.invalidatedAt !== undefined &&
            observer.invalidatedAt <= persistent.revision
          )
            this.#stale.delete(observer);
        }
      }
      this.#publish(results);
    } catch (error) {
      for (const observer of results.keys()) {
        if (this.#active.has(observer)) this.#stale.add(observer);
      }
      throw error;
    } finally {
      results.clear();
    }
  }
}
