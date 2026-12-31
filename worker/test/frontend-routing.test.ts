import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { acceptsHtml } from "../src/index.js";
import { classifyHttpRoute } from "../src/runtime/wasm.js";

describe("Frontend SPA vs Knot backend routing", () => {
  it("classifies Git Smart HTTP, Git LFS, XRPC, discovery, and invite routes strictly as backend routes via prusik-wasm", () => {
    for (const path of [
      "/xrpc/org.tangled.knot.describeKnot",
      "/xrpc/com.atproto.sync.listRepos",
      "/.well-known/did.json",
      "/_internal/ssh/repo-access",
      "/invite/abc123",
      "/so1ve.dev/prusik/info/refs",
      "/did:plc:abc123/info/refs",
      "/so1ve.dev/prusik/git-upload-pack",
      "/so1ve.dev/prusik/git-receive-pack",
      "/so1ve.dev/prusik/git-upload-archive",
      "/so1ve.dev/prusik/info/lfs/objects/batch",
      "/so1ve.dev/prusik/info/lfs/objects/verify",
      "/so1ve.dev/prusik/info/lfs/objects/deadbeef",
      "/did:plc:abc123/info/lfs/objects/batch",
    ]) {
      expect(classifyHttpRoute("GET", path).kind, `expected backend route: ${path}`).toBe(
        "backend",
      );
    }

    expect(classifyHttpRoute("GET", "/xrpc/com.atproto.sync.subscribeRepos").kind).toBe(
      "subscribe_repos",
    );
    expect(classifyHttpRoute("POST", "/xrpc/com.atproto.sync.subscribeRepos").kind).toBe(
      "backend",
    );

    for (const path of [
      "/",
      "/so1ve.dev",
      "/so1ve.dev/prusik",
      "/so1ve.dev/prusik/commits",
      "/so1ve.dev/prusik/issues",
      "/so1ve.dev/prusik/pulls",
      "/so1ve.dev/prusik/blob/README.md",
      "/so1ve.dev/prusik/blob/info/refs",
      "/so1ve.dev/prusik/tree/crates/prusik-git",
      "/_app/immutable/entry/start.js",
    ]) {
      expect(classifyHttpRoute("GET", path).kind, `expected frontend route: ${path}`).toBe(
        "frontend",
      );
    }
  });

  it("distinguishes browser Accept headers from curl and API clients", () => {
    expect(
      acceptsHtml(
        new Request("https://knot.test.local/", {
          headers: { Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" },
        }),
      ),
    ).toBe(true);
    expect(
      acceptsHtml(new Request("https://knot.test.local/", { headers: { Accept: "*/*" } })),
    ).toBe(false);
    expect(
      acceptsHtml(new Request("https://knot.test.local/", { headers: { Accept: "text/plain" } })),
    ).toBe(false);
    expect(
      acceptsHtml(
        new Request("https://knot.test.local/", { headers: { Accept: "text/html;q=0" } }),
      ),
    ).toBe(false);
    expect(acceptsHtml(new Request("https://knot.test.local/"))).toBe(false);
  });

  it("preserves ASCII plain-text banner for curl GET / and serves HTML SPA for browser navigation", async () => {
    const curlResp = await SELF.fetch("https://knot.test.local/", {
      headers: { Accept: "*/*" },
    });
    expect(curlResp.status).toBe(200);
    expect(curlResp.headers.get("content-type")).toContain("text/plain");
    const banner = await curlResp.text();
    expect(banner).toContain("prusik");
    expect(banner).toContain("Tangled 1.0 Knot");

    // Browser HTML request for / and deep SPA route both return the SPA shell (when ASSETS is built)
    const browserHome = await SELF.fetch("https://knot.test.local/", {
      headers: { Accept: "text/html,application/xhtml+xml" },
    });
    expect(browserHome.status).toBe(200);
    expect(browserHome.headers.get("content-type")).toContain("text/html");
    expect(browserHome.headers.get("vary")).toContain("Accept");
    const homeHtml = await browserHome.text();
    expect(homeHtml).toContain("<!doctype html>");

    const browserDeep = await SELF.fetch(
      "https://knot.test.local/so1ve.dev/prusik/blob/README.md",
      {
        headers: { Accept: "text/html" },
      },
    );
    expect(browserDeep.status).toBe(200);
    expect(browserDeep.headers.get("content-type")).toContain("text/html");

    // Non-HTML request to a non-asset client path does NOT get HTML fallback
    const nonHtmlDeep = await SELF.fetch("https://knot.test.local/so1ve.dev/prusik", {
      headers: { Accept: "*/*" },
    });
    expect(nonHtmlDeep.headers.get("content-type")).not.toContain("text/html");

    // Backend XRPC and Git routes NEVER return HTML even with Accept: text/html
    const xrpcResp = await SELF.fetch(
      "https://knot.test.local/xrpc/org.tangled.knot.describeKnot",
      {
        headers: { Accept: "text/html" },
      },
    );
    expect(xrpcResp.status).toBe(200);
    expect(xrpcResp.headers.get("content-type")).toContain("application/json");

    const didResp = await SELF.fetch("https://knot.test.local/.well-known/did.json", {
      headers: { Accept: "text/html" },
    });
    expect(didResp.status).toBe(200);
    expect(didResp.headers.get("content-type")).toContain("application/json");

    const gitRefsResp = await SELF.fetch(
      "https://knot.test.local/so1ve.dev/prusik/info/refs?service=git-upload-pack",
      { headers: { Accept: "text/html" } },
    );
    expect(gitRefsResp.headers.get("content-type")).not.toContain("text/html");
  });
});
