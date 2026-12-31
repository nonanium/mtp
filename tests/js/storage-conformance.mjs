// The Rust side of these cases is in tests/fixtures/example/storage-sync/src/schema.rs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as schema from "../fixtures/example/storage-app/src/schema.ts";
import { initSync } from "../../sdk/dist/raw/index.js";
import { encodeMTPDataValue } from "../../sdk/dist/sdk/index.js";

initSync({
  module: readFileSync(
    new URL("../../sdk/bindings/wasm/pkg/mtp_wasm_bg.wasm", import.meta.url),
  ),
});

const schemas = { Note: schema.note, Announcement: schema.announcement };
const cases = JSON.parse(
  readFileSync(
    new URL("../fixtures/example/storage-app/schema-cases.json", import.meta.url),
    "utf8",
  ),
);

for (const { name, type, value, bytes, valid } of cases) {
  test(`TypeScript and Rust agree on ${name}`, () => {
    assert.equal(schemas[type].safeParse(value).success, valid);
    // Field IDs are part of these bytes, so the cases only use reserved DataTypes.
    assert.equal(Buffer.from(encodeMTPDataValue(value)).toString("hex"), bytes);
  });
}
