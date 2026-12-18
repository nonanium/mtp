# MTP Pipes

Pipes are unidirectional streams within an MTP connection. The stream is
byte-oriented, but raw pipe bytes are not confidential or authenticated by
MTP. The creator sends a `PipeRequest` communication value, the peer accepts
or rejects it, and an application that carries sensitive data must place the
encrypted record layer described below on top of the accepted stream.

The request's `Description` and `PipeRequest` type remain clear transport
metadata. Do not put identities, call details, file names, or other sensitive
protocol information in them.

The creator owns the writer. The accepting peer owns the reader. A writer finishes with a stream FIN or aborts with a stream reset. A reader returns EOF after FIN and reports a connection or stream error when the peer closes unexpectedly.

Rust pipe negotiation, deadlines and cancellation live in `mtp_pipes`, exposed
by the umbrella crate as `mtp::pipes`. Encrypted records and session handshakes
use the same direct paths. Enable `mtp-pipes/encrypted` or umbrella `pipes` and
`crypto` for authenticated records. Use
`PipeId` with `open_pipe_id`, `expect_pipe_id`, `cancel_expected_pipe_id`,
`PipeReader::from_parts_id`, and `PipeSessionParameters::new_id`. Read typed
IDs with `pipe_id_value`. The old integer-ID wrappers and moved-module
compatibility exports have been removed in 0.4.0.

## Opening a Pipe

The creator calls `create_pipe` or the corresponding SDK `createPipe` method with a description. MTP assigns a pipe ID and sends a `PipeRequest` frame. The creator receives a handle, not an active writer, because the peer must decide whether to accept the request.

The request description is application metadata. It does not grant access to the stream, authenticate the creator, or negotiate an application protocol.
Use the authenticated MTP connection and the host's admission policy when a pipe carries sensitive data.

The browser SDK's `createEncryptedPipe` and `acceptEncryptedPipe` convenience
methods derive the local identity, actual pipe ID, random session ID, and
default application purpose from MTP state. Use the lower-level session
functions only when integrating a custom pipe transport. The low-level API
checks that a supplied pipe ID matches the actual pipe; it does not infer a
caller-provided sender or recipient identity.

The convenience methods intentionally require registered client credentials
because their endpoint identity is the transport client's registered MTP
identity. An application that needs a cryptographic identity independent from
transport registration must use the lower-level session functions and provide
the endpoint IDs and key material explicitly.

## Eager pipes without the handshake

The receiving side opts in with `Policy::with_accept_eager_pipes(true)`. The
sender then calls `open_eager_pipe` on the client or host connection, or
`PipeDispatcher::open_eager`, and receives a writer at once. It skips
`PipeRequest`/`PipeResponse`, so the first bytes leave with the stream-opening
frame instead of after a round trip.

An eager stream starts with the four bytes of `EAGER_PIPE_PREAMBLE`
(`0xFFFFFFFE`) in place of a frame length, followed by the `PipeRequest` frame
and the pipe bytes. Frame encoders reject lengths at or above the preamble, so
no frame, raw or typed, can make a message stream look like an eager pipe. A
`PipeRequest` frame on a stream without the preamble stays an ordinary
handshake request. A preamble followed by any other frame closes the
connection as a protocol violation.

The receiving dispatcher delivers a `PipeRequest` that already holds the
reader: `is_eager` returns `true`, `accept` returns the reader without sending
a response, and `deny` stops the stream with `EAGER_PIPE_REJECTED_CODE`. A
receiver without this policy stops the stream with the same code. Neither
closes the connection.

Later writes fail with an I/O error; `mtp_core::stream_stop_code` reads the
code from it on WebTransport, secure WebSocket, and TLS/TCP. Yamux resets carry
no code, so on WebSocket and TLS/TCP the receiver writes the code on the
stream's unused reverse half before closing it. Chrome sends WebTransport stop
and reset codes only up to `0xff`, so application codes meant to reach a native
peer from a browser must stay in that range; `EAGER_PIPE_REJECTED_CODE` is
`0x45`. Both peers must agree on eager pipes out of band, for example through
their configuration or an earlier application message.

Eager pipes send data before the receiver decides, so the receiver may buffer
bytes for a pipe it later denies. Those bytes stay in the transport's
flow-controlled receive buffer in memory and are never stored. Denying the
request drops them. A request that is neither accepted nor denied within
`Policy::pipe_decision_timeout` is stopped with `EAGER_PIPE_REJECTED_CODE`, and
a later `accept` returns `HandshakeTimeout`. Keep the policy off for peers
whose pipes must be admitted before any data arrives. The browser SDK exposes
eager pipes through `openEagerPipe` and the `acceptEagerPipes` client option;
the Tauri native bridge does not support them yet.

## Endpoint Encryption

`initiate_pipe_session`/`accept_pipe_session` in the native transport, or
`initiateMTPPipeSession`/`acceptMTPPipeSession` in the browser SDK, perform the
pipe-establishment step. The initiator sends an
`Encrypted(Signed(Array<...>))` offer containing a fresh 32-byte initial chain key,
session ID, pipe ID, direction, purpose, and both endpoint IDs. The recipient
decrypts it with its keyring, resolves the expected sender bundle, verifies
the signature, and checks every expected field before returning the record
reader. The offer is bounded and separately framed from application records.

The helpers then return `EncryptedPipeWriter`/`EncryptedPipeReader` (or their
browser equivalents) over the selected transport. The
context contains the unique pipe/session identity, endpoint identities,
direction, and application protocol purpose. Do not derive the initial chain
key from the clear description or pipe ID alone.

The receiver's signature verification policy is explicit and independent from
its decryption keyring. Configure `signaturePolicy` on the browser accept
helper, or use the client's `defaultSignatureVerificationPolicy`. The
initiator and responder signing `signatureSuite` remain separate from this
receive policy. Both sides default to Ed25519; choose `signatureSuite: "dual"`
and a matching `signaturePolicy: "dual"` explicitly when hybrid signatures
are required.

Each record is encoded as:

```text
[4-byte big-endian ciphertext length]
[1-byte record type: DATA=0, FINAL=1]
[XChaCha20-Poly1305 nonce || ciphertext || tag]
```

The AEAD associated data is `MTP-PIPE-E2EE-1 || purpose || direction ||
transcript-hash || sequence || record length || record type`. The transcript
hash binds the session ID, pipe ID, sender, recipient, purpose, and direction.
The sequence starts at zero and advances only after successful authentication.
A missing, duplicated, reordered, or modified record causes authentication to
fail. Each record derives a one-use message key and the next chain key with
HKDF using the authenticated context and sequence number; the bootstrap key is
never used directly as an AEAD key. The record layer caps one encoded record at
16 MiB.

`FINAL` is an authenticated empty record. A reader returns clean EOF only
after validating it; transport EOF before `FINAL` is truncation.
Authentication, framing, sequence, and I/O failures permanently poison the
encrypted reader or writer and erase its current chain key. This is a one-way
chain, not a Diffie-Hellman ratchet, so the ordinary offer does not provide
forward secrecy.

The wrapper exposes `writeRecord`/`readRecord`. Callers that already have an
independently authenticated session may still construct it directly with a
key and context; otherwise use the establishment helpers.

For more than two members, native `initiate_group_pipe_session` and the browser
`initiateMTPPipeSession` recipient-array form encrypt one fresh session key to
each current member. Membership changes are rekeys: create a new session ID
and offer with the new recipient set, and stop using the old record chain. A
removed member must never receive a later session key; an added member must
not receive historical records.

When a live call needs forward secrecy, use the duplex handshake
`initiate_forward_secure_pipe_session`/`accept_forward_secure_pipe_session` or
the browser `initiateMTPForwardSecurePipeSession`/
`acceptMTPForwardSecurePipeSession`. The responder contributes a fresh
ephemeral hybrid-KEM key, while long-term signing keys authenticate the
exchange. These helpers require a bidirectional stream and bind the handshake
transcript into the record context.

## Accepting or Rejecting a Pipe

The receiving side reads pipe requests through `receive_pipe`, the host dispatcher, or the browser pipe callback. It calls `accept` to obtain a reader or `deny` to reject the request. A rejected request completes the creator's handle with `None`/`null` and no raw byte stream becomes available. The creator may call `cancel` before opening the byte stream; this sends a `PipeAbort` control frame so the peer stops waiting for the stream.

With native pipes enabled, do not read the underlying `receiver` directly.
Normal messages and pipe requests share the transport and must pass through the connection facade so a dispatcher does not deliver one event to the wrong consumer.

## Closing a Pipe

The creator closes a successful encrypted pipe with `EncryptedPipeWriter::finish`
or the browser writer's `close`. This authenticates `FINAL` and then finishes
the transport stream. Use `abort` when the peer should discard the stream immediately. This
resets the stream and the reader receives an error instead of a clean EOF.
Dropping the connection closes all active pipes. Raw pipe FIN is not an
authenticated application completion signal.

The accepting side closes its reader by consuming it or dropping it. A reader does not send an application-level acknowledgement for EOF. If the application needs completion metadata, send an ordinary MTP message before finishing the pipe. `PipeAbort` applies only before the stream is opened; aborting an open stream uses its transport reset.

## Pipe Errors

| Error | Meaning |
| --- | --- |
| `Rejected` | The peer denied the request. |
| `Cancelled` | The peer withdrew the request before opening its stream. |
| `HandshakeTimeout` | The peer did not complete the pipe handshake in time. On an eager pipe, only the receiver's `accept` returns it, after the decision timeout. |
| `StreamClosed` | The pipe stream ended unexpectedly. |
| `IoError` | The underlying byte stream returned an I/O error. |
| `ConnectionClosed` | The MTP connection closed while the pipe was active. |

Native applications use the pipe APIs on `MTPConnection`; browser applications use the SDK methods in [WASM Client](WASM-CLIENT.md#pipes). With native pipes enabled, normal messages and pipe requests must be read through the connection facade so the dispatcher can route each event to the correct queue.

## Native file transfer

`mtp::pipes::file` requires the umbrella crate's `pipes` and `crypto` features.
Open one pipe in each direction and establish both encrypted sessions with
the same fresh session ID and `FILE_PIPE_PURPOSE`. Use `FILE_DATA_DIRECTION`
for records from the sender and `FILE_CONTROL_DIRECTION` for replies from the
receiver. Authenticate both directions against the intended peers' keys.

The sender opens a seekable file and leaves it unchanged during the transfer.

```rust
use mtp::pipes::file::send_file;

let mut source = tokio::fs::File::open(source_path).await?;
let summary = send_file(&mut source, data_writer, control_reader).await?;
```

The receiver chooses an exclusively owned staging path, the final path and a
maximum file size. The receiver can reuse the same staging file after an
interrupted transfer by establishing a fresh encrypted session.

```rust
use mtp::pipes::file::receive_file;

let mut staging = tokio::fs::OpenOptions::new()
    .create(true)
    .truncate(false)
    .read(true)
    .write(true)
    .open(staging_path)
    .await?;
let summary = receive_file(&mut staging, max_file_bytes, data_reader, control_writer).await?;
drop(staging);
tokio::fs::rename(staging_path, destination_path).await?;
```

The encrypted file header carries the file size. The sender then sends the
SHA-256 hash of each 1 MiB segment in order, with a shorter final segment
when needed. The receiver keeps matching bytes and requests replacements for
missing or mismatched bytes. It validates each replacement before writing it
and verifies it again on readback. It requests up to three replacements per
segment. An encrypted record authentication failure ends the session.

The receiver compares the complete SHA-256 digest, verifies the encrypted
final record, truncates and syncs the staging file, then sends its encrypted
verification acknowledgement and final record. Both endpoints return the verified
size and digest. A relay sees encrypted records and can observe their sizes
and timing.

`send_file` uses the v1 wire format. Call `send_file_pipelined` after
establishing that the receiver supports v2. `receive_file` accepts both
versions from the encrypted file header.

In v2, the sender sends the hashes for up to eight consecutive segments
together. The receiver requests missing segments with a one-byte bitmap.
Bit zero identifies the first segment in the window. The sender sends the
requested segments in order, and the receiver retries only the segments
that failed validation. A zero bitmap acknowledges the verified window.
After the third repair round, a nonzero bitmap ends the transfer.
Each endpoint buffers at most 8 MiB of file data per transfer, plus the
buffers used to read and write one encrypted record. Staging files work
across both versions.

## Voice and video tracks

Open one encrypted pipe per outgoing audio or video track. Each track carries
its codec identifier, optional decoder configuration, and encoded frames with
presentation timestamps in microseconds. Send frames in codec decode order.
The Rust and TypeScript APIs use the same on-wire format.

In Rust, establish the pipe with `mtp::pipes::media::MEDIA_PIPE_PURPOSE`. Use
`MediaTrackWriter::open` to send the descriptor, `send_frame` to stream
frames, and `finish` to close the track with an authenticated final record.
`MediaTrackReader::open` receives the descriptor before `next_event`
delivers frames and mute changes. Assign the same `MediaDeafen` to the call's
audio readers with `with_deafen` to control incoming audio together.
Clone a track's `cancellation()` handle and call `cancel()` to interrupt
pending I/O. A cancelled track requires a fresh pipe.

Browser and Tauri SDK clients can open and accept tracks directly.

```ts
import { MTPMediaDeafen, MTPMediaTrackReader, MTPMediaTrackWriter } from "mtp";

const audio = await MTPMediaTrackWriter.create(client, {
  recipientId,
  recipientPublicKey,
}, { kind: "audio", codec: "opus" });
await audio?.sendFrame({ timestampUs, keyframe: false, data: encodedAudio });
await audio?.setMuted(true);

const deafen = new MTPMediaDeafen();
const incoming = await MTPMediaTrackReader.accept(client, request, {
  senderId,
  senderPublicKey,
}, deafen);
const event = await incoming.nextEvent();
deafen.deafened = true;
```

Mute stops new frames on the outgoing track and sends an ordered state change
to the receiver. Send a keyframe when opening or unmuting a video track. Deafen
discards authenticated incoming audio while video continues. Flush audio
already queued for playback when deafening.

The application owns capture, encoding, decoding, and playback. Pipes deliver
frames in order and apply backpressure. Await each send and use separate
receive loops for audio and video. In the SDK, call `close` for an
authenticated end of track. Call `abort` on the writer or `dispose` on the
reader to interrupt a pending record operation and release the pipe.

## Relaying encrypted pipes

A relay runs an MTP connection to each endpoint. Its routing policy selects
the destination and authorizes the request before opening an outgoing pipe.
Pass the incoming request and outgoing handle to `mtp::pipes::relay::relay_pipe`.
The relay waits for the destination to accept, then accepts the incoming pipe
and forwards bytes with backpressure. For bidirectional transfers, run one
forwarding operation in each direction.

The endpoints agree on a fresh random 32-byte session ID via authenticated
signaling and resolve each other's trusted public keys. Construct the same
`RelayPipeSession` on each endpoint with that ID, the initiator and responder
IDs, and the application purpose. The initiator passes `forward()` to
`initiate_pipe_session` and the responder passes it to `accept_pipe_session`.
Use `reverse()` in the opposite direction. These parameters bind records to an
end-to-end logical pipe ID. Transport-level pipe IDs are assigned on each hop.

In the SDK, open the hop pipes with `createPipe` and `acceptPipe`, then call
`initiateMTPRelayedPipeSession` and `acceptMTPRelayedPipeSession` with the
agreed IDs and purpose. Use direction `0` from the initiator to the responder
and `1` for the reverse. For media, pass the resulting encrypted pipes to
`MTPMediaTrackWriter.open` or `MTPMediaTrackReader.open`.

Use generic descriptions or opaque routing tokens on the hop requests. The
relay can observe those descriptions, the connections, record lengths, and
timing. Only the endpoints hold the keys for the offers and records. A relay
can interrupt delivery. The receiving endpoint checks record authentication
and requires the authenticated final record to detect a truncated transfer.
