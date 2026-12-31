import { defineConfig } from "vite";
import { mtp } from "mtp/vite";

export default defineConfig({
  plugins: [mtp({ typeMaps: "../type-maps.yaml" })],
  // The dev shell sets the certificate hash, so the browser accepts the local server.
  envPrefix: ["VITE_", "MTP_DEV_CERT_HASH"],
  build: { target: "esnext" },
});
