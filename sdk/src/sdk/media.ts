import * as bindings from "mtp/raw";
import type { MTPMediaEvent, MTPMediaFrame, MTPMediaTrack } from "mtp/raw";
import type {
  MTPAcceptEncryptedPipeOptions,
  MTPClient,
  MTPCreateEncryptedPipeOptions,
  MTPPipeRequest,
} from "./client.js";
import type { MTPEncryptedPipeReader, MTPEncryptedPipeWriter } from "./encrypted-pipe.js";

export type { MTPMediaEvent, MTPMediaFrame, MTPMediaTrack } from "mtp/raw";

export const mediaPipePurpose = () => bindings.mtp_media_pipe_purpose();

function requireFreshMediaPipe(pipe: {
  readonly purpose?: number;
  readonly context?: { readonly purpose: number };
  readonly sequenceNumber: bigint;
}): void {
  if ((pipe.context?.purpose ?? pipe.purpose) !== mediaPipePurpose() || pipe.sequenceNumber !== 0n) {
    throw new Error("media requires a fresh encrypted pipe with the media purpose");
  }
}

function encodeTrack(track: MTPMediaTrack): { video: boolean; record: Uint8Array } {
  if (track.kind !== "audio" && track.kind !== "video") {
    throw new TypeError("invalid media track kind");
  }
  const video = track.kind === "video";
  const record = bindings.mtp_encode_media_track(
    video,
    track.codec,
    track.decoderConfig ?? new Uint8Array(),
  );
  return { video, record };
}

export class MTPMediaDeafen {
  deafened = false;
}

/** Send one track of encoded media. Await each write to apply pipe backpressure. */
export class MTPMediaTrackWriter {
  #busy = false;
  #state: "active" | "closing" | "closed" = "active";
  #muted = false;

  private constructor(
    private readonly pipe: MTPEncryptedPipeWriter,
    private readonly video: boolean,
  ) {}

  static async create(
    client: Pick<MTPClient, "createEncryptedPipe">,
    options: Omit<MTPCreateEncryptedPipeOptions, "purpose">,
    track: MTPMediaTrack,
  ): Promise<MTPMediaTrackWriter | null> {
    const descriptor = encodeTrack(track);
    const pipe = await client.createEncryptedPipe({ ...options, purpose: mediaPipePurpose() });
    return pipe && this.#begin(pipe, descriptor);
  }

  /** Write the track descriptor on a newly established encrypted pipe. */
  static async open(pipe: MTPEncryptedPipeWriter, track: MTPMediaTrack): Promise<MTPMediaTrackWriter> {
    return this.#begin(pipe, encodeTrack(track));
  }

  static async #begin(
    pipe: MTPEncryptedPipeWriter,
    descriptor: { video: boolean; record: Uint8Array },
  ): Promise<MTPMediaTrackWriter> {
    requireFreshMediaPipe(pipe);
    const writer = new MTPMediaTrackWriter(pipe, descriptor.video);
    await writer.#write(descriptor.record);
    return writer;
  }

  /** Send a timestamped encoded frame in decode order, or drop it while muted. */
  sendFrame(frame: MTPMediaFrame): Promise<boolean> {
    return this.#run(async () => {
      if (this.#muted) return false;
      if (
        typeof frame.timestampUs !== "bigint" ||
        frame.timestampUs < 0n ||
        frame.timestampUs > 0xffff_ffff_ffff_ffffn
      ) {
        throw new RangeError("media timestamp must be an unsigned 64-bit integer");
      }
      const record = bindings.mtp_encode_media_frame(
        this.video,
        frame.timestampUs,
        frame.keyframe,
        frame.data,
      );
      await this.#write(record);
      return true;
    });
  }

  setMuted(muted: boolean): Promise<void> {
    return this.#run(async () => {
      if (muted === this.#muted) return;
      await this.#write(bindings.mtp_encode_media_mute(muted));
      this.#muted = muted;
    });
  }

  close(): Promise<void> {
    return this.#run(async () => {
      this.#state = "closing";
      try {
        await this.pipe.close();
        if (this.#state !== "closing") throw new Error("media writer is closed");
      } finally {
        this.#state = "closed";
      }
    });
  }

  abort(): void {
    if (this.#state === "closed") return;
    this.#state = "closed";
    this.pipe.abort();
  }

  async #run<T>(operation: () => Promise<T>): Promise<T> {
    if (this.#state !== "active" || this.#busy) throw new Error("media writer is closed or busy");
    this.#busy = true;
    try {
      return await operation();
    } finally {
      this.#busy = false;
    }
  }

  async #write(record: Uint8Array): Promise<void> {
    try {
      await this.pipe.writeRecord(record);
      if (this.#state !== "active") throw new Error("media writer is closed");
    } catch (error) {
      try {
        this.abort();
      } catch (abortError) {
        throw new AggregateError([error, abortError], "media write and abort failed", { cause: error });
      }
      throw new Error("could not write media record", { cause: error });
    }
  }
}

/** Read one authenticated media track. Read audio and video in separate receive loops. */
export class MTPMediaTrackReader {
  #busy = false;
  #state: "active" | "ended" | "closed" = "active";
  #muted = false;
  readonly #video: boolean;
  readonly #limit: number;

  private constructor(
    private readonly pipe: MTPEncryptedPipeReader,
    readonly track: MTPMediaTrack,
    readonly deafen: MTPMediaDeafen,
  ) {
    this.#video = track.kind === "video";
    this.#limit = bindings.mtp_media_record_limit(this.#video);
  }

  static async accept(
    client: Pick<MTPClient, "acceptEncryptedPipe">,
    request: MTPPipeRequest,
    options: Omit<MTPAcceptEncryptedPipeOptions, "purpose">,
    deafen?: MTPMediaDeafen,
  ): Promise<MTPMediaTrackReader> {
    const pipe = await client.acceptEncryptedPipe(request, { ...options, purpose: mediaPipePurpose() });
    return this.open(pipe, deafen);
  }

  /** Authenticate and read the initial track descriptor before configuring the decoder. */
  static async open(
    pipe: MTPEncryptedPipeReader,
    deafen = new MTPMediaDeafen(),
  ): Promise<MTPMediaTrackReader> {
    requireFreshMediaPipe(pipe);
    try {
      const record = await pipe.readRecord(bindings.mtp_media_record_limit());
      if (record == null) throw new Error("media pipe closed before the track descriptor");
      return new MTPMediaTrackReader(pipe, bindings.mtp_decode_media_track(record), deafen);
    } catch (error) {
      pipe.dispose();
      throw new Error("could not open media track", { cause: error });
    }
  }

  /** Release the local track and interrupt any pending read. */
  dispose(): void {
    if (this.#state !== "active") return;
    this.#state = "closed";
    this.pipe.dispose();
  }

  /** Discard incoming audio while deafened. Flush any previously buffered audio in the player. */
  async nextEvent(): Promise<MTPMediaEvent | null> {
    if (this.#state === "closed" || this.#busy) throw new Error("media reader is closed or busy");
    if (this.#state === "ended") return null;
    this.#busy = true;
    try {
      for (;;) {
        const record = await this.pipe.readRecord(this.#limit);
        if (this.#state !== "active") throw new Error("media reader is closed");
        if (record == null) {
          this.#state = "ended";
          return null;
        }
        const event = bindings.mtp_decode_media_event(this.#video, record);
        if (event.type === "muted") {
          this.#muted = event.muted;
          return event;
        }
        if (this.#muted) throw new Error("received a frame on a muted media track");
        if (this.#video || !this.deafen.deafened) return event;
      }
    } catch (error) {
      this.#state = "closed";
      throw new Error("could not read media event", { cause: error });
    } finally {
      this.#busy = false;
      if (this.#state !== "active") this.pipe.dispose();
    }
  }
}
