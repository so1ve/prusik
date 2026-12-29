import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      config: true,
      miniflare: {
        bindings: {
          KNOT_HOSTNAME: "knot.test.local",
          KNOT_SERVICE_URL: "https://knot.test.local",
          KNOT_ADMINS: "did:plc:admin000000000000000000000",
          KNOT_PLC_URL: "local",
          KNOT_OBJECT_FORMAT: "sha256",
          KNOT_OPEN_ADMISSION: "true",
          KNOT_CRAWLERS: "",
          KNOT_CONTACT_EMAIL: "admin@knot.test.local",
          KNOT_SIGNING_KEY_HEX:
            "1111111111111111111111111111111111111111111111111111111111111111",
        },
      },
    }),
  ],
});
