import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";

const webBuildDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../web/build");

export default defineConfig({
  publicDir: fs.existsSync(path.join(webBuildDir, "index.html")) ? webBuildDir : false,
  plugins: [cloudflare()],
});
