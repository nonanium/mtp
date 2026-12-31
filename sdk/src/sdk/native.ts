import type * as Raw from "../raw/index.js";
import { communicationError } from "./communication-error.js";
import { protectedOpeningError } from "./protection.js";
import { relayOpeningError } from "./relay.js";
import { compiled_dictionary_identity } from "mtp/raw";

type Internals = {
  invoke<T>(command: string, args?: Record<string, unknown>): Promise<T>;
  transformCallback(callback: (event: { payload: unknown }) => void, once?: boolean): number;
  unregisterCallback(id: number): void;
  metadata?: { currentWebview: { label: string } };
};

export function tauriRuntime(): Internals | undefined {
  const runtime = globalThis as typeof globalThis & { __TAURI_INTERNALS__?: Internals };
  return runtime.__TAURI_INTERNALS__;
}

type NativeDictionary = {
  version: string;
  fingerprint: string;
  transportProtocol?: string;
  capabilities?: string[];
  clientId?: string;
};

export class NativeTransport {
  clientId: bigint | null = null;
  publicKeys = new Uint8Array();
  state = 0;
  ping_ms: number | null = null;
  transport_protocol: string | null = null;
  dictionary_version: string | null = null;
  dictionary_fingerprint: string | null = null;
  capabilities: string[] = [];
  readonly subscriptions = new Map<number, { type: string; handler: (frame: Raw.ParsedFrame) => void }>();
  #nextSubscription = 0;
  #callback?: number;
  #eventId?: number;
  #listening = false;
  #listenPromise?: Promise<void>;
  #generation = 0;
  // Counts session changes, so a slow lookup cannot restore an older one.
  #session = 0;
  #refresh?: Promise<void>;
  #attached = false;
  #pipeHandler: ((request: unknown) => void) | null = null;
  #attachmentId = globalThis.crypto.randomUUID();

  constructor(
    readonly runtime: Internals,
    readonly name: string,
    readonly parse: (bytes: Uint8Array) => Raw.ParsedFrame,
    readonly onFrame: (frame: Raw.ParsedFrame) => void,
    readonly report: (error: unknown) => void,
    readonly onConnectionChange: () => void = () => {},
  ) {}

  async call<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
    try {
      return await this.runtime.invoke<T>(`plugin:mtp|mtp_${command}`, { name: this.name, ...args });
    } catch (error) {
      if (command.includes("relay") && command !== "release_relay") throw relayOpeningError(error);
      if (command.includes("protected") || command === "protected_claimed_signer") throw protectedOpeningError(error);
      throw communicationError(error);
    }
  }

  async initialize(options: Record<string, unknown>): Promise<void> {
    const identity = await this.call<{ clientId: string | null; publicKeys: number[] }>("initialize", { options });
    this.clientId = identity.clientId == null ? null : BigInt(identity.clientId);
    this.publicKeys = Uint8Array.from(identity.publicKeys);
    await this.listen();
  }

  private async listen(): Promise<void> {
    if (this.#listenPromise) return this.#listenPromise;
    const promise = this.startListening();
    this.#listenPromise = promise;
    try { await promise; } finally { if (this.#listenPromise === promise) this.#listenPromise = undefined; }
  }

  private async startListening(): Promise<void> {
    if (this.#listening) return;
    const generation = this.#generation;
    const callback = this.runtime.transformCallback((event) => {
      if (generation !== this.#generation || !this.#attached) return;
      const [name, value] = event.payload as [string, number[] | { connected: boolean } | { pipeId: number; description: string }];
      if (name !== this.name) return;
      try {
        if ("connected" in value) {
          this.#refresh = this.#sessionChanged(value.connected);
          void this.#refresh.catch(this.report);
          return;
        }
        if (!Array.isArray(value)) { this.#pipeHandler?.(value); return; }
        const frame = this.parse(Uint8Array.from(value));
        this.onFrame(frame);
        for (const subscription of this.subscriptions.values()) {
          if (subscription.type === frame.type) subscription.handler(frame);
        }
      } catch (error) { this.report(error); }
    });
    this.#callback = callback;
    try {
      const label = this.runtime.metadata?.currentWebview.label;
      const eventId = await this.runtime.invoke<number>("plugin:event|listen", {
        event: "mtp://event",
        // Tauri's Any listeners match even label-targeted emits in other webviews.
        target: label === undefined ? { kind: "Any" } : { kind: "Webview", label },
        handler: callback,
      });
      if (generation !== this.#generation) {
        await this.runtime.invoke("plugin:event|unlisten", { event: "mtp://event", eventId });
        return;
      }
      this.#eventId = eventId;
      this.#listening = true;
    } catch (error) {
      this.runtime.unregisterCallback(callback);
      throw error;
    }
  }

  async connect(mode: "connect" | "unauthenticated" | "auth" | "register"): Promise<bigint> {
    const generation = this.#generation;
    const attachmentId = this.#attachmentId;
    this.#session++;
    this.#refresh = undefined;
    const wasConnected = this.state === 2;
    this.#resetConnection();
    if (wasConnected) this.onConnectionChange();
    await this.listen();
    const connected = await this.call<boolean>("status");
    const result = connected && mode === "connect" && this.clientId != null
      ? { clientId: this.clientId.toString(), state: 2 }
      : await this.call<{ clientId: string; state: number }>("connect", { mode });
    const session = this.#session;
    const dictionary = await this.#dictionary();
    if (generation !== this.#generation) throw new Error("native view was disposed during connection");
    const clientId = BigInt(result.clientId);
    const attached = this.#attached;
    this.#attached = true;
    let attachment;
    try {
      attachment = await this.call<{ dictionary: NativeDictionary | null } | null>("attach", { attachmentId });
    } catch (error) {
      if (!attached && generation === this.#generation) {
        this.#attached = false;
        this.#session++;
        this.#resetConnection();
      }
      throw error;
    }
    if (generation !== this.#generation) {
      await this.call("detach", { attachmentId });
      throw new Error("native view was disposed during attachment");
    }
    if (session === this.#session) {
      if (attachment?.dictionary === null) throw new Error("native connection changed during attachment");
      this.#session++;
      this.#adopt(attachment ? this.#verifyDictionary(attachment.dictionary) : dictionary, result.state, clientId);
      this.onConnectionChange();
    } else {
      await this.#refresh;
      if (generation !== this.#generation) throw new Error("native view was disposed during connection");
      if (this.state !== 2) throw new Error("native connection changed during attachment");
    }
    return this.clientId ?? clientId;
  }

  async #dictionary(): Promise<NativeDictionary> {
    return this.#verifyDictionary(await this.call<NativeDictionary>("dictionary_identity"));
  }

  #verifyDictionary(dictionary: NativeDictionary): NativeDictionary {
    const compiled = compiled_dictionary_identity();
    if (!dictionary || dictionary.version !== compiled.version || dictionary.fingerprint !== compiled.fingerprint)
      throw new Error("Native connection dictionary does not match the WASM codec");
    return dictionary;
  }

  #resetConnection(): void {
    this.state = 0;
    this.transport_protocol = null;
    this.dictionary_version = null;
    this.dictionary_fingerprint = null;
    this.capabilities = [];
  }

  #adopt(dictionary: NativeDictionary, state: number, fallbackId = this.clientId): void {
    this.clientId = dictionary.clientId === undefined ? fallbackId : BigInt(dictionary.clientId);
    this.state = state;
    this.transport_protocol = dictionary.transportProtocol ?? null;
    this.dictionary_version = dictionary.version;
    this.dictionary_fingerprint = dictionary.fingerprint;
    this.capabilities = dictionary.capabilities ?? [];
  }

  /** Follows a shared connection that another view or the background service replaced. */
  async #sessionChanged(connected: boolean): Promise<void> {
    const session = ++this.#session;
    if (!connected) {
      this.#resetConnection();
      this.onConnectionChange();
      return;
    }
    // Attaching also announces the current session, so stay connected during the lookup.
    let dictionary;
    try {
      dictionary = await this.#dictionary();
    } catch (error) {
      if (session !== this.#session) return;
      this.#resetConnection();
      this.onConnectionChange();
      throw error;
    }
    if (session !== this.#session) return;
    this.#adopt(dictionary, 2);
    this.onConnectionChange();
  }

  send(bytes: Uint8Array): Promise<void> { return this.call("send", { bytes: Array.from(bytes) }); }
  async request(bytes: Uint8Array, responseType: string | null, deadlineMs: number): Promise<Raw.ParsedFrame> {
    const response = await this.call<number[]>("request", { bytes: Array.from(bytes), responseType, deadlineMs });
    return this.parse(Uint8Array.from(response));
  }
  subscribe(type: string, handler: (frame: Raw.ParsedFrame) => void): number {
    const id = ++this.#nextSubscription;
    this.subscriptions.set(id, { type, handler });
    return id;
  }
  unsubscribe(id: number): void { this.subscriptions.delete(id); }
  set_on_pipe_request(handler: ((request: unknown) => void) | null): void { this.#pipeHandler = handler; }
  stop_protocol_pings(): void {}
  disconnect(): void {
    this.#generation += 1;
    this.#session += 1;
    const attachmentId = this.#attachmentId;
    this.#attachmentId = globalThis.crypto.randomUUID();
    this.#attached = false;
    this.#refresh = undefined;
    this.#resetConnection();
    void this.call("detach", { attachmentId }).catch(this.report);
    if (this.#eventId != null) {
      void this.runtime.invoke("plugin:event|unlisten", { event: "mtp://event", eventId: this.#eventId }).catch(this.report);
    }
    if (this.#callback != null) this.runtime.unregisterCallback(this.#callback);
    this.#callback = undefined;
    this.#eventId = undefined;
    this.#listening = false;
  }
}

/** IPC values are explicit. DataValue payloads cross as encoded bytes, never JSON numbers. */
export function nativeOptions(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) return Array.from(value);
  if (Array.isArray(value)) return value.map(nativeOptions);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).filter(([, item]) => typeof item !== "function" && item !== undefined).map(([key, item]) => [key, nativeOptions(item)]));
  }
  return value;
}
