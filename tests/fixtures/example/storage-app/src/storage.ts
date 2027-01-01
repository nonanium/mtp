import { MTPClient } from "mtp";
import { createStorage } from "mtp/storage";
import { syncWith } from "mtp/sync";
import * as schema from "./schema.js";

const certificateHash = import.meta.env.MTP_DEV_CERT_HASH;

const client = await MTPClient.create({
  url: import.meta.env.VITE_SERVER_URL ?? "https://127.0.0.1:8081",
  ...(certificateHash ? { serverCertificateHashes: [certificateHash] } : {}),
});

export const storage = createStorage({
  identity: "notes",
  scope: "notes",
  sync: syncWith(client, { autoConnect: true }),
});

/** Stays on this device. */
export const theme = storage.variable("Theme", {
  schema: schema.theme,
  default: "system",
  write: true,
});

/** Only the server changes it. */
export const announcement = storage.variable("Announcement", {
  schema: schema.announcement,
  sync: true,
});

/** Keeps the newest notes on this device. `main.ts` loads older ones on demand. */
export const notes = storage.collection("Note", {
  schema: schema.note,
  key: "Id",
  window: 20,
  sync: true,
  write: true,
});
