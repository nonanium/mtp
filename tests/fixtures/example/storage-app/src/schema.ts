import { z } from "zod";

// `storage-sync/src/schema.rs` declares the same shapes, and both sides run
// `schema-cases.json`. Field names are DataTypes, because the values are synced.
export const note = z.strictObject({
  Id: z.string().min(1),
  Content: z.string().min(1).max(280),
  CreatedAt: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
});

export const announcement = z.string().min(1);

export const theme = z.enum(["system", "light", "dark"]);
