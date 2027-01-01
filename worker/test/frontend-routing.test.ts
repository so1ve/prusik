import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { acceptsHtml } from "../src/index.js";
import { classifyHttpRoute } from "../src/runtime/wasm.js";

describe("Frontend SPA vs Knot backend routing", () => {
  it("exposes classifyHttpRoute via prusik-wasm and distinguishes browser Accept headers", () => {
    expect(classifyHttpRoute("GET", "/xrpc/org.tangled.knot.describeKnot").kind).toBe("backend");
    expect(classifyHttpRoute("GET", "/xrpc/com.atproto.sync.subscribeRepos").kind).toBe("subscribe_repos");
    expect(classifyHttpRoute("GET", "/so1ve.dev/prusik/blob/README.md").kind).toBe("frontend");

    for (const [accept, expected] of [
      ["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", true],
      ["*/*", false],
      ["text/plain", false],
      ["text/html;q=0", false],
      [null, false],
    ] as const) {
      const req = new Request(
        "https://knot.test.local/",
        accept !== null ? { headers: { Accept: accept } } : undefined,
      );
      expect(acceptsHtml(req), String(accept)).toBe(expected);
    }
  });

  it("preserves ASCII plain-text banner for curl GET / and serves HTML SPA for browser navigation", async () => {
    const curlResp = await SELF.fetch("https://knot.test.local/", { headers: { Accept: "*/*" } });
    expect(curlResp.status).toBe(200);
    expect(curlResp.headers.get("content-type")).toContain("text/plain");
    expect(await curlResp.text()).toContain("Tangled 1.0 Knot");

    const browserHome = await SELF.fetch("https://knot.test.local/", {
      headers: { Accept: "text/html,application/xhtml+xml" },
    });
    expect(browserHome.status).toBe(200);
    expect(browserHome.headers.get("content-type")).toContain("text/html");
    expect(browserHome.headers.get("vary")).toContain("Accept");
    expect(await browserHome.text()).toContain("<!doctype html>");

    const browserDeep = await SELF.fetch("https://knot.test.local/so1ve.dev/prusik/blob/README.md", {
      headers: { Accept: "text/html" },
    });
    expect(browserDeep.status).toBe(200);
    expect(browserDeep.headers.get("content-type")).toContain("text/html");

    const nonHtmlDeep = await SELF.fetch("https://knot.test.local/so1ve.dev/prusik", {
      headers: { Accept: "*/*" },
    });
    expect(nonHtmlDeep.headers.get("content-type")).not.toContain("text/html");

    for (const backendPath of [
      "/xrpc/org.tangled.knot.describeKnot",
      "/.well-known/did.json",
      "/so1ve.dev/prusik/info/refs?service=git-upload-pack",
    ]) {
      const resp = await SELF.fetch(`https://knot.test.local${backendPath}`, {
        headers: { Accept: "text/html" },
      });
      expect(resp.headers.get("content-type"), backendPath).not.toContain("text/html");
    }
  });
});
