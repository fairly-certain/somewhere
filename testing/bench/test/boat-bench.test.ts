import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildGenericBenchServerScript, fetchWithEdgeCookie } from "../src/boat-bench.ts";

async function getFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate ephemeral port"));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForServer(url: string, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Server still starting.
    }
    await Bun.sleep(50);
  }
  throw new Error(`timed out waiting for ${url}`);
}

describe("boat-bench generic HTTP workload server", () => {
  test("strips query strings so Boat Edge ?_token=... URLs match /id and /m/* routes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "boat-bench-http-"));
    const port = await getFreePort();
    const sandboxId = "sb-boat-edge-42";
    const scriptPath = join(dir, "bench-http.mjs");
    writeFileSync(scriptPath, buildGenericBenchServerScript(sandboxId, port, "127.0.0.1"), "utf8");

    const proc = Bun.spawn([process.execPath, scriptPath], {
      stdout: "pipe",
      stderr: "pipe",
    });

    try {
      const base = `http://127.0.0.1:${port}`;
      await waitForServer(`${base}/id`);

      const idWithToken = await fetch(`${base}/id?_token=boat-edge-secret`);
      expect(idWithToken.status).toBe(200);
      expect(idWithToken.headers.get("content-type")).toBe("text/plain");
      expect((await idWithToken.text()).trim()).toBe(sandboxId);

      const bigModule = await fetch(`${base}/m/0.js?_token=boat-edge-secret`);
      expect(bigModule.status).toBe(200);
      expect(bigModule.headers.get("content-type")).toBe("application/javascript");
      const bigBody = await bigModule.text();
      expect(bigBody.startsWith('export const pad = "')).toBe(true);
      expect(bigBody.length).toBeGreaterThan(250_000);

      const smallModule = await fetch(`${base}/m/1.js?_token=boat-edge-secret`);
      expect(smallModule.status).toBe(200);
      expect(smallModule.headers.get("content-type")).toBe("application/javascript");
      expect(await smallModule.text()).toBe("export const n = 1;\n");

      const index = await fetch(`${base}/?_token=boat-edge-secret`);
      expect(index.status).toBe(200);
      expect(index.headers.get("content-type")).toBe("text/html");
      const html = await index.text();
      expect(html).toContain(`<title>Bench ${sandboxId}</title>`);
    } finally {
      proc.kill();
      await proc.exited;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("fetchWithEdgeCookie", () => {
  test("follows 302 redirect with Set-Cookie and forwards Cookie header on follow-up request", async () => {
    const calls: Array<{ url: string; cookie: string | undefined; redirect: RequestRedirect | undefined }> = [];
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      calls.push({ url, cookie: headers.get("cookie") ?? undefined, redirect: init?.redirect });

      if (calls.length === 1) {
        const resHeaders = new Headers({ location: "/id" });
        resHeaders.append("set-cookie", "boat_edge_session=tok123; Path=/; HttpOnly; Secure; SameSite=Lax");
        return new Response(null, { status: 302, headers: resHeaders });
      }
      if (headers.get("cookie") === "boat_edge_session=tok123") {
        return new Response("sb-edge-99", { status: 200, headers: { "content-type": "text/plain" } });
      }
      return new Response("unauthorized", { status: 401 });
    }) as typeof fetch;

    const res = await fetchWithEdgeCookie("https://demo-30000.on.boat.dev/id?_token=secret", {
      fetchImpl: mockFetch,
    });

    expect(res.status).toBe(200);
    expect(await res.text()).toBe("sb-edge-99");
    expect(calls).toEqual([
      { url: "https://demo-30000.on.boat.dev/id?_token=secret", cookie: undefined, redirect: "manual" },
      { url: "https://demo-30000.on.boat.dev/id", cookie: "boat_edge_session=tok123", redirect: "manual" },
    ]);
  });

  test("accumulates cookies across multiple redirects and overwrites updated values", async () => {
    const seenCookies: Array<string | undefined> = [];
    const seenUrls: string[] = [];
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      seenUrls.push(url);
      seenCookies.push(headers.get("cookie") ?? undefined);

      if (seenUrls.length === 1) {
        const h = new Headers({ location: "/step-2" });
        h.append("set-cookie", "a=1; Path=/");
        h.append("set-cookie", "b=old; HttpOnly");
        return new Response(null, { status: 302, headers: h });
      }
      if (seenUrls.length === 2) {
        const h = new Headers({ location: "https://demo-30000.on.boat.dev/final" });
        h.append("set-cookie", "b=new; Path=/; Secure");
        h.append("set-cookie", "c=3; SameSite=Strict");
        return new Response(null, { status: 307, headers: h });
      }
      return new Response("ok-final", { status: 200 });
    }) as typeof fetch;

    const res = await fetchWithEdgeCookie("https://demo-30000.on.boat.dev/start?_token=x", {
      fetchImpl: mockFetch,
    });

    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok-final");
    expect(seenUrls).toEqual([
      "https://demo-30000.on.boat.dev/start?_token=x",
      "https://demo-30000.on.boat.dev/step-2",
      "https://demo-30000.on.boat.dev/final",
    ]);
    expect(seenCookies).toEqual([undefined, "a=1; b=old", "a=1; b=new; c=3"]);
  });

  test("falls back to parsing set-cookie header when getSetCookie is absent", async () => {
    let followUpCookie: string | undefined;
    let callCount = 0;
    const mockFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      callCount++;
      if (callCount === 1) {
        const fakeHeaders = {
          get(name: string) {
            const lower = name.toLowerCase();
            if (lower === "location") return "/done";
            if (lower === "set-cookie") {
              return "sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, theme=dark; HttpOnly";
            }
            return null;
          },
        } as unknown as Headers;
        return { status: 302, headers: fakeHeaders, body: null } as unknown as Response;
      }
      followUpCookie = new Headers(init?.headers).get("cookie") ?? undefined;
      return new Response("fallback-ok", { status: 200 });
    }) as typeof fetch;

    const res = await fetchWithEdgeCookie("https://edge.example.test/entry?_token=1", {
      fetchImpl: mockFetch,
    });

    expect(res.status).toBe(200);
    expect(await res.text()).toBe("fallback-ok");
    expect(followUpCookie).toBe("sid=abc; theme=dark");
  });

  test("respects maxRedirects bound and returns the redirect response when exceeded", async () => {
    let calls = 0;
    const mockFetch = (async () => {
      calls++;
      return new Response("redirecting", {
        status: 302,
        headers: {
          location: `/hop-${calls}`,
          "set-cookie": `hop=${calls}; Path=/`,
        },
      });
    }) as typeof fetch;

    const res = await fetchWithEdgeCookie("https://edge.example.test/hop-0", {
      maxRedirects: 2,
      fetchImpl: mockFetch,
    });

    expect(res.status).toBe(302);
    expect(calls).toBe(3); // initial request + 2 redirects
  });

  test("returns direct 200 response with no redirects and no Cookie header", async () => {
    const calls: Array<{ url: string; cookie: string | undefined }> = [];
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push({ url, cookie: new Headers(init?.headers).get("cookie") ?? undefined });
      return new Response("direct-body", { status: 200 });
    }) as typeof fetch;

    const res = await fetchWithEdgeCookie("https://edge.example.test/id", {
      fetchImpl: mockFetch,
    });

    expect(res.status).toBe(200);
    expect(await res.text()).toBe("direct-body");
    expect(calls).toEqual([{ url: "https://edge.example.test/id", cookie: undefined }]);
  });
});
