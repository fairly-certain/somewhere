import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createMockCloudServer,
  fetchOperationState,
  isLoopbackUrl,
  isolatedShellEnv,
  portableShellExec,
  rewritePortableBinTrue,
  shouldUseOperationsLedger,
  type HttpResponse,
  type Net,
} from "../src/index.ts";

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("operations ledger gating helpers", () => {
  test("isLoopbackUrl distinguishes loopback mock servers from cloud URLs", () => {
    expect(isLoopbackUrl("https://127.0.0.1:18443/api")).toBe(true);
    expect(isLoopbackUrl("http://localhost:4321")).toBe(true);
    expect(isLoopbackUrl("https://[::1]:8443")).toBe(true);
    expect(isLoopbackUrl("http://mock.localhost:9000")).toBe(true);

    expect(isLoopbackUrl("https://app.daytona.io/api")).toBe(false);
    expect(isLoopbackUrl("https://api.e2b.app")).toBe(false);
    expect(isLoopbackUrl("https://api.vercel.com")).toBe(false);
    expect(isLoopbackUrl("https://api.novita.ai/v1")).toBe(false);
    expect(isLoopbackUrl(undefined)).toBe(false);
    expect(isLoopbackUrl("not-a-url")).toBe(false);
  });

  test("shouldUseOperationsLedger follows precedence: disable > enable > env > loopback", () => {
    expect(shouldUseOperationsLedger("https://api.e2b.app", undefined, {})).toBe(false);
    expect(shouldUseOperationsLedger("https://127.0.0.1:9999", undefined, {})).toBe(true);
    expect(shouldUseOperationsLedger("https://api.e2b.app", { enableOperationsLedger: true }, {})).toBe(true);
    expect(shouldUseOperationsLedger("https://127.0.0.1:9999", { enableOperationsLedger: false }, {})).toBe(false);
    expect(
      shouldUseOperationsLedger(
        "https://127.0.0.1:9999",
        { enableOperationsLedger: true, disableOperationsLedger: true },
        { SW_PROVIDER_OPERATIONS_LEDGER: "1" },
      ),
    ).toBe(false);
    expect(
      shouldUseOperationsLedger("https://api.e2b.app", undefined, { SW_PROVIDER_OPERATIONS_LEDGER: "1" }),
    ).toBe(true);
    expect(
      shouldUseOperationsLedger("https://127.0.0.1:9999", undefined, { SW_PROVIDER_OPERATIONS_LEDGER: "0" }),
    ).toBe(false);
  });

  test("fetchOperationState sends zero HTTP calls when http.enabled is false", async () => {
    let calls = 0;
    const net: Pick<Net, "http"> = {
      async http(): Promise<HttpResponse> {
        calls++;
        throw new Error("should not be called");
      },
    };
    const res = await fetchOperationState("op-key", {
      http: {
        net,
        destination: "cloud",
        path: "/operations/op-key",
        enabled: false,
      },
    });
    expect(calls).toBe(0);
    expect(res).toEqual({ found: false, source: "endpoint" });
  });
});

describe("portableShellExec and rewritePortableBinTrue", () => {
  test("rewrites plain and base64-wrapped /bin/true commands", () => {
    expect(rewritePortableBinTrue("/bin/true")).toBe("true");
    expect(rewritePortableBinTrue("cd /tmp && /bin/true")).toBe("cd /tmp && true");
    const encoded = Buffer.from("/bin/true && echo ok", "utf8").toString("base64");
    const wrapped = `echo '${encoded}' | base64 -d | sh`;
    const rewritten = rewritePortableBinTrue(wrapped);
    expect(rewritten).not.toBe(wrapped);
    const match = /echo '([A-Za-z0-9+/=]+)'/.exec(rewritten);
    expect(match).not.toBeNull();
    expect(Buffer.from(match![1]!, "base64").toString("utf8")).toBe("true && echo ok");
  });

  test("strips interactive/login shell hooks from isolatedShellEnv", () => {
    const prev = process.env.SSH_TTY;
    process.env.SSH_TTY = "/dev/pts/9";
    try {
      const env = isolatedShellEnv({ CUSTOM_FLAG: "1" });
      expect(env.SSH_TTY).toBeUndefined();
      expect(env.BASH_ENV).toBeUndefined();
      expect(env.CUSTOM_FLAG).toBe("1");
    } finally {
      if (prev === undefined) delete process.env.SSH_TTY;
      else process.env.SSH_TTY = prev;
    }
  });

  test("runs split stdout/stderr, binary stdin, and /bin/true probes cleanly", async () => {
    const probe = await portableShellExec("/bin/true");
    expect(probe.exitCode).toBe(0);
    expect(probe.stdout).toBe("");

    const split = await portableShellExec("printf 'out'; printf 'err' >&2; exit 3");
    expect(split.exitCode).toBe(3);
    expect(split.stdout).toBe("out");
    expect(split.stderr).toBe("err");

    const bin = new Uint8Array([0xff, 0x00, 0x41, 0x42]);
    const echoed = await portableShellExec("cat", { stdin: bin });
    expect(echoed.exitCode).toBe(0);
    expect([...echoed.stdoutBytes]).toEqual([0xff, 0x00, 0x41, 0x42]);

    const nestedDashC = await portableShellExec([
      "/bin/sh",
      "-c",
      'exec "$@"',
      "--",
      "/bin/sh",
      "-c",
      "/bin/true",
    ]);
    expect(nestedDashC.exitCode).toBe(0);

    const nestedDirect = await portableShellExec([
      "/bin/sh",
      "-c",
      'exec "$@"',
      "--",
      "/bin/true",
    ]);
    expect(nestedDirect.exitCode).toBe(0);
  });
});

describe("createMockCloudServer", () => {
  test("handles TLS, auth, idempotency ledger, and fault injection", async () => {
    const dir = makeTempDir("sw-mock-cloud-");
    let created = 0;
    const srv = await createMockCloudServer({
      certDir: dir,
      caCommonName: "Test Mock Cloud CA",
      auth: { kind: "header", headerName: "x-api-key", token: "secret-key" },
      operationsPrefix: "/operations/",
      handler(ctx) {
        if (ctx.method === "GET" && ctx.path === "/items") {
          return ctx.send(200, { items: ctx.omitFromList ? [] : ["a"], revision: ctx.revision });
        }
        if (ctx.method === "POST" && ctx.path === "/items") {
          if (ctx.replayOp()) return;
          created++;
          const rev = ctx.bumpRevision();
          const payload = { id: `item-${ctx.nextSeq()}`, name: ctx.jsonBody.name, rev };
          ctx.recordOp({ method: "POST", path: "/items", status: 201, response: payload });
          return ctx.send(201, payload);
        }
      },
    });

    const prevTls = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    try {
      expect(srv.baseUrl.startsWith("https://127.0.0.1:")).toBe(true);
      expect(srv.caPath).toBeDefined();

      // 1. Auth enforced
      const unauth = await fetch(`${srv.baseUrl}/items`);
      expect(unauth.status).toBe(401);

      const authHeaders = { "x-api-key": "secret-key", "content-type": "application/json" };

      // 2. Operation ledger miss returns revision
      const opMiss = await fetch(`${srv.baseUrl}/operations/k1`, { headers: authHeaders });
      expect(opMiss.status).toBe(404);
      expect(await opMiss.json()).toEqual({ revision: 1 });

      // 3. Idempotent write + replay + ledger read
      const w1 = await fetch(`${srv.baseUrl}/items`, {
        method: "POST",
        headers: { ...authHeaders, "Idempotency-Key": "k1" },
        body: JSON.stringify({ name: "one" }),
      });
      expect(w1.status).toBe(201);
      const body1 = await w1.json();

      const w2 = await fetch(`${srv.baseUrl}/items`, {
        method: "POST",
        headers: { ...authHeaders, "Idempotency-Key": "k1" },
        body: JSON.stringify({ name: "one" }),
      });
      expect(w2.status).toBe(201);
      expect(w2.headers.get("idempotent-replayed")).toBe("true");
      expect(await w2.json()).toEqual(body1);
      expect(created).toBe(1);

      const opHit = await fetch(`${srv.baseUrl}/operations/k1`, { headers: authHeaders });
      expect(opHit.status).toBe(200);
      expect((await opHit.json() as { response: unknown }).response).toEqual(body1);

      // 4. Disable operations ledger toggle
      srv.setDisableOperationsLedger(true);
      const opDisabled = await fetch(`${srv.baseUrl}/operations/k1`, { headers: authHeaders });
      expect(opDisabled.status).toBe(404);
      expect((await opDisabled.json() as { revision?: number }).revision).toBeUndefined();

      // 5. omitFromList + injectStatus fault hooks
      srv.setOmitFromList(true);
      const omitted = await fetch(`${srv.baseUrl}/items`, { headers: authHeaders });
      expect((await omitted.json() as { items: string[] }).items).toEqual([]);
      srv.setOmitFromList(false);

      srv.injectStatus(503, { message: "overloaded" }, { method: "GET", pathPrefix: "/items" });
      const faulted = await fetch(`${srv.baseUrl}/items`, { headers: authHeaders });
      expect(faulted.status).toBe(503);

      const recovered = await fetch(`${srv.baseUrl}/items`, { headers: authHeaders });
      expect(recovered.status).toBe(200);
      expect((await recovered.json() as { items: string[] }).items).toEqual(["a"]);
    } finally {
      if (prevTls === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTls;
      await srv.close();
    }
  });
});
