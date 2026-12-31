import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const webBuildDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../web/build");
const hasWebBuild = fs.existsSync(path.join(webBuildDir, "index.html"));

export default defineConfig({
  plugins: [
    cloudflareTest({
      config: true,
      miniflare: {
        ...(hasWebBuild
          ? {
              assets: {
                directory: webBuildDir,
                binding: "ASSETS",
                run_worker_first: ["/*", "!/_app/*", "!/_icons/*"],
                assetConfig: {
                  html_handling: "none",
                  not_found_handling: "none",
                },
              },
            }
          : {}),
        bindings: {
          PRUSIK_HOSTNAME: "knot.test.local",
          PRUSIK_SERVICE_URL: "https://knot.test.local",
          PRUSIK_ADMINS: "did:plc:admin000000000000000000000",
          PRUSIK_PLC_URL: "local",
          PRUSIK_OBJECT_FORMAT: "sha256",
          PRUSIK_OPEN_ADMISSION: "true",
          PRUSIK_CRAWLERS: "",
          PRUSIK_CONTACT_EMAIL: "admin@knot.test.local",
          PRUSIK_SIGNING_KEY_HEX:
            "1111111111111111111111111111111111111111111111111111111111111111",
        },
      },
    }),
  ],
});
