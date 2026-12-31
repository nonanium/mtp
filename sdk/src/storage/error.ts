export type StorageErrorCode =
  /** The storage, outbox or adapter was closed. */
  | "closed"
  /** Other writers kept changing the storage during a transaction. */
  | "conflict"
  /** The schema or the wire format does not accept the value. */
  | "invalid_value"
  /** The declaration does not allow writes. */
  | "read_only"
  /** A newer build of the app stored the record. */
  | "newer_version"
  /** No migration leads to the declared version. */
  | "missing_migration"
  /** The provider is missing, or `encrypted` changed without a new version. */
  | "encryption"
  /** Unconfirmed writes would be lost. */
  | "pending_writes"
  /** The scope is being cleared. */
  | "clearing"
  /** Access was refused or the identity changed, so sync has ended. */
  | "sync_ended"
  /** Client and server do not follow the same sync protocol. */
  | "protocol"
  /** The server could not serve the request right now. */
  | "unavailable"
  /** The server does not accept the scope, a type or the message size. */
  | "invalid_request"
  /** Connecting or exchanging messages failed. */
  | "connection";

/** Every failure of storage and sync that is not a mistake in calling the API. */
export class StorageError extends Error {
  constructor(
    readonly code: StorageErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "StorageError";
  }
}

/** Clearing would lose writes that the server has not confirmed. */
export class PendingWritesError extends StorageError {
  constructor(readonly scope: string) {
    super("pending_writes", `Sync scope ${scope} has writes the server has not confirmed`);
    this.name = "PendingWritesError";
  }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
