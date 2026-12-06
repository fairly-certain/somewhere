import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  deriveAttemptKey,
  Reason,
  Refusal,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { DEFAULT_LEASE_TTL_MS, startBrowserBridge } from "../bridge/server.ts";
import { createBrowserUnkernelProvider } from "../src/provider.ts";

interface MockRequest {
  instance: string;
  call: number;
  request: {
    socket: string;
    method: string;
    path: string;
    body?: string;
  };
}

function startHarness(
  handler: (req: MockRequest) => { status: number; body: unknown },
) {
  const app = createBrowserUnkernelProvider();
  const clientToServer = new PassThrough();
  const serverToClient = new PassThrough();
  const received: Array<Record<string, unknown>> = [];
  const seenCalls: MockRequest[] = [];
  let buf = "";

  serverToClient.on("data", (chunk: Buffer) => {
    buf += chunk.toString("utf8");
    while (buf.includes("\n")) {
      const idx = buf.indexOf("\n");
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      const msg = JSON.parse(line) as Record<string, unknown>;
      received.push(msg);
      if (msg.method === "deps.http" && typeof msg.id === "number") {
        const req = msg.params as unknown as MockRequest;
        seenCalls.push(req);
        const resp = handler(req);
        const b64 = Buffer.from(JSON.stringify(resp.body), "utf8").toString("base64");
        clientToServer.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              answered: {
                status: resp.status,
                headers: [["content-type", "application/json"]],
                body: b64,
              },
            },
          }) + "\n",
        );
      }
    }
  });

  const done = app.serve(clientToServer, serverToClient);
  const send = (msg: Record<string, unknown>) => {
    clientToServer.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
  };
  const waitForId = async (id: number): Promise<Record<string, unknown>> => {
    for (let i = 0; i < 100; i++) {
      const found = received.find((m) => m.id === id && ("result" in m || "error" in m));
      if (found) return found;
      await Bun.sleep(5);
    }
    throw new Error(`timeout waiting for id ${id}`);
  };

  return { app, clientToServer, done, send, waitForId, received, seenCalls };
}

/** Adapts live HTTP bridge calls to the provider SDK's `Net` interface for integration tests. */
function makeBridgeNet(httpBase: string): Net {
  return {
    async http(_dest: string, opts: {
      method: string;
      path: string;
      json?: unknown;
      headers?: Array<[string, string]> | Record<string, string>;
      signal?: AbortSignal;
    }): Promise<HttpResponse> {
      const headers: Record<string, string> = {};
      if (Array.isArray(opts.headers)) {
        for (const [k, v] of opts.headers) headers[k] = v;
      } else if (opts.headers) {
        Object.assign(headers, opts.headers);
      }
      let body: string | undefined;
      if (opts.json !== undefined) {
        headers["content-type"] = "application/json";
        body = JSON.stringify(opts.json);
      }
      const res = await fetch(`${httpBase}${opts.path}`, {
        method: opts.method,
        headers,
        body,
        signal: opts.signal,
      });
      const buf = new Uint8Array(await res.arrayBuffer());
      const text = Buffer.from(buf).toString("utf8");
      const headerEntries: Array<[string, string]> = [];
      res.headers.forEach((v, k) => headerEntries.push([k, v]));
      return {
        status: res.status,
        headers: headerEntries,
        body: buf,
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: (name: string) => res.headers.get(name) ?? undefined,
      };
    },
  } as unknown as Net;
}

describe("browser-unkernel compute provider", () => {
  test("manifest declares enroll-only inventory, start, stop, and run over unix bridge destination", () => {
    const app = createBrowserUnkernelProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-browser-unkernel");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("browser-unkernel");
    expect(provider.verbs).toEqual(["inventory", "start", "stop", "run"]);
    const constraints = provider.constraints as Record<string, unknown>;
    expect(constraints.allocation).toBe("enroll");
    expect(constraints.architectures).toEqual(["arm64"]);
  });

  test("lists running and paused browser tabs, executes commands on running tabs, and refuses hidden tabs", async () => {
    const spaces = [
      { id: "browser/tab-1", name: "tab-1", generation: 1, state: "running", visibility: "visible", distro: "alpine", boot_ms: 230 },
      { id: "browser/tab-2", name: "tab-2", generation: 2, state: "paused", visibility: "hidden", distro: "alpine", boot_ms: 260 },
    ];
    const h = startHarness((req) => {
      if (req.request.path === "/v1/health") {
        return { status: 200, body: { ok: true, spaces: spaces.length } };
      }
      if (req.request.path === "/v1/spaces") {
        return { status: 200, body: { spaces, count: spaces.length } };
      }
      if (req.request.path === "/v1/spaces/tab-1/exec") {
        const body = JSON.parse(Buffer.from(req.request.body ?? "", "base64").toString("utf8")) as {
          argv: string[];
          cwd: string;
        };
        return {
          status: 200,
          body: {
            exit_code: 0,
            stdout_b64: Buffer.from(`cwd=${body.cwd} ok\n`, "utf8").toString("base64"),
            stderr_b64: "",
          },
        };
      }
      return { status: 404, body: { error: "not_found" } };
    });

    h.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await h.waitForId(1);
    h.send({ id: 2, method: "instance.configure", params: { instance: "browser", configuration: {} } });
    await h.waitForId(2);

    // 1. Inventory lists both running and paused tabs with their generations
    h.send({ id: 10, method: "inventory.observe", params: { instance: "browser", query: {} } });
    const inv = await h.waitForId(10);
    expect(inv.error).toBeUndefined();
    const resources = ((inv.result as Record<string, unknown>).resources as Array<Record<string, unknown>>);
    expect(resources.map((r) => [r.name, r.state, r.generation])).toEqual([
      ["tab-1", "running", 1],
      ["tab-2", "hidden", 2],
    ]);

    // 2. Running tab executes command in /workspace/<under_home>
    const opKey = deriveAttemptKey("op_01TEST", 0);
    h.send({
      id: 11,
      method: "executor.run",
      params: {
        instance: "browser",
        op: {
          attempt: { operation: "op_01TEST", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "dmn_01TEST" },
          capability: "workspace.run.v1",
        },
        request: {
          machine: "tab-1",
          argv: ["echo", "hi"],
          dir: { under_home: "sub" },
          timeout: "PT10S",
        },
      },
    });
    const runOk = await h.waitForId(11);
    expect(runOk.error).toBeUndefined();
    expect(runOk.result).toEqual({ ran: { exit: 0, truncated: false } });
    const outFrame = h.received.find((m) => m.method === "run.output");
    expect(outFrame).toBeDefined();
    expect(
      Buffer.from(((outFrame!.params as Record<string, unknown>).bytes as string), "base64").toString("utf8"),
    ).toBe("cwd=/workspace/sub ok\n");

    // 3. Backgrounded/hidden tab returns not_running without executing
    h.send({
      id: 12,
      method: "executor.run",
      params: {
        instance: "browser",
        op: {
          attempt: { operation: "op_01TEST", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "dmn_01TEST" },
          capability: "workspace.run.v1",
        },
        request: {
          machine: "tab-2",
          argv: ["echo", "hi"],
          dir: "home",
          timeout: "PT10S",
        },
      },
    });
    const runPaused = await h.waitForId(12);
    expect(runPaused.error).toBeUndefined();
    expect(runPaused.result).toEqual({ not_running: { state: "hidden" } });

    // 4. Readiness and economics succeed with mobile tab notes
    h.send({ id: 13, method: "ready.check", params: { instance: "browser", step: "bridge" } });
    const ready = await h.waitForId(13);
    expect((ready.result as Record<string, unknown>).holds).toBe(true);

    h.send({ id: 14, method: "economics.observe", params: { instance: "browser" } });
    const econ = await h.waitForId(14);
    const econResult = econ.result as Record<string, unknown>;
    expect(econResult.billing_model).toBe("local_free");
    expect(String(econResult.notes)).toContain("volatile foreground browser/mobile tab (OPFS + Wake Lock)");

    h.clientToServer.end();
    await h.done;
  });

  test("never coerces signalled or null exit_code to Ran.exited(0)", async () => {
    const spaces = [
      { id: "browser/tab-1", name: "tab-1", state: "running", visibility: "visible", distro: "alpine", boot_ms: 200 },
    ];
    let execResponse: Record<string, unknown> = { exit_code: null, signal: 9, stdout_b64: "", stderr_b64: "" };
    const h = startHarness((req) => {
      if (req.request.path === "/v1/spaces") {
        return { status: 200, body: { spaces, count: spaces.length } };
      }
      if (req.request.path === "/v1/spaces/tab-1/exec") {
        return { status: 200, body: execResponse };
      }
      return { status: 404, body: { error: "not_found" } };
    });

    h.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await h.waitForId(1);
    h.send({ id: 2, method: "instance.configure", params: { instance: "browser", configuration: {} } });
    await h.waitForId(2);

    const runWith = (id: number, key: string) => {
      h.send({
        id,
        method: "executor.run",
        params: {
          instance: "browser",
          op: {
            attempt: { operation: key, restart: 0, fence: 1 },
            key: deriveAttemptKey(key, 0),
            daemon: { id: "dmn_01TEST" },
            capability: "workspace.run.v1",
          },
          request: { machine: "tab-1", argv: ["sleep", "10"], dir: "home", timeout: "PT10S" },
        },
      });
      return h.waitForId(id);
    };

    // 1. Numeric signal (SIGKILL=9) with exit_code: null -> non-zero POSIX signalled status (137), never 0.
    execResponse = { exit_code: null, signal: 9, stdout_b64: "", stderr_b64: "" };
    const sigRes = await runWith(20, "op_SIGKILL");
    expect(sigRes.error).toBeUndefined();
    expect(sigRes.result).toEqual({ ran: { exit: 137, truncated: false } });

    // 2. Null exit_code with no signal -> OutcomeUnknown error (SW_OUTCOME_UNKNOWN), never exit 0.
    execResponse = { exit_code: null, signal: null, stdout_b64: "", stderr_b64: "" };
    const nullRes = await runWith(21, "op_NULL");
    expect(nullRes.error).toBeDefined();
    expect((nullRes.error as { data?: Record<string, unknown> } | undefined)?.data?.code).toBe("outcome_unknown");

    h.clientToServer.end();
    await h.done;
  });

  test("refuses escaping under_home paths before contacting the bridge", async () => {
    let bridgeCalls = 0;
    const net = {
      async http(): Promise<HttpResponse> {
        bridgeCalls++;
        throw new Error("bridge must not be called for invalid under_home");
      },
    } as unknown as Net;
    const app = createBrowserUnkernelProvider();
    const inst = await app.spec.configure(
      {},
      { instance: "browser", clock: { now: () => new Date(), isManual: () => false }, net },
    );
    const fx = {
      attempt: { operation: "op-esc", restart: 0, fence: 1 },
      key: "k-esc",
      daemon: {},
      capability: "workspace.run.v1",
      signal: new AbortController().signal,
    };
    const out = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };

    for (const badPath of ["../etc", "/etc/passwd", "sub/../../root", "dir with space"]) {
      await expect(
        inst.run!(fx, { machine: "tab-1", argv: ["pwd"], dir: { under_home: badPath }, timeoutMs: 5_000, timeoutRaw: "PT5S" }, out),
      ).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      } satisfies Partial<Refusal>);
    }
    expect(bridgeCalls).toBe(0);
  });
});

describe("browser-unkernel mobile/tablet bridge", () => {
  test("enforces swg_ enrollment token and HttpOnly; SameSite=Lax cookie auth in non-loopback mode and exposes /join-info", async () => {
    const bridge = startBrowserBridge({ host: "0.0.0.0", port: 0, unixSocket: null });
    try {
      expect(bridge.authRequired).toBe(true);
      expect(bridge.enrollToken?.startsWith("swg_")).toBe(true);
      expect(bridge.leaseTtlMs).toBe(DEFAULT_LEASE_TTL_MS);
      expect(DEFAULT_LEASE_TTL_MS).toBe(30_000);

      // 1. Unauthenticated /guest/* is rejected with 401
      const unauthReg = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "phone-1" }),
      });
      expect(unauthReg.status).toBe(401);

      // 2. Wrong token on /join is rejected with 401
      const badJoin = await fetch(`${bridge.httpBase}/join?token=swg_wrong`);
      expect(badJoin.status).toBe(401);

      // 3. Valid /join?token=swg_... sets HttpOnly; SameSite=Lax session cookie
      const okJoin = await fetch(`${bridge.httpBase}/join?token=${encodeURIComponent(bridge.enrollToken!)}`);
      expect(okJoin.status).toBe(200);
      const setCookie = okJoin.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("sw_bridge_session=");
      expect(setCookie).toContain("HttpOnly");
      expect(setCookie).toContain("SameSite=Lax");
      const cookiePair = setCookie.split(";")[0]!;

      // 4. Session cookie authorizes /guest/register
      const authReg = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: cookiePair },
        body: JSON.stringify({ id: "phone-1" }),
      });
      expect(authReg.status).toBe(201);

      // 5. /join-info and /v1/* reject unauthenticated callers AND guest cookies on non-loopback TCP,
      //    while accepting the controller bearer token
      const unauthControl = await fetch(`${bridge.httpBase}/v1/spaces`);
      expect(unauthControl.status).toBe(401);
      const cookieControl = await fetch(`${bridge.httpBase}/v1/spaces`, {
        headers: { cookie: cookiePair },
      });
      expect(cookieControl.status).toBe(401);
      const cookieJoinInfo = await fetch(`${bridge.httpBase}/join-info`, {
        headers: { cookie: cookiePair },
      });
      expect(cookieJoinInfo.status).toBe(401);

      const joinInfoRes = await fetch(`${bridge.httpBase}/join-info`, {
        headers: { authorization: `Bearer ${bridge.enrollToken!}` },
      });
      expect(joinInfoRes.status).toBe(200);
      const joinInfo = (await joinInfoRes.json()) as { joinUrl: string; qrSvgOrAscii: string; tokenRequired: boolean };
      expect(joinInfo.tokenRequired).toBe(true);
      expect(joinInfo.joinUrl).toContain(`/join?token=${encodeURIComponent(bridge.enrollToken!)}`);
      expect(joinInfo.qrSvgOrAscii).toContain("<svg");
    } finally {
      await bridge.close();
    }
  });

  test("rejects duplicate active guest IDs under a different session secret with 409 Conflict", async () => {
    const bridge = startBrowserBridge({ host: "127.0.0.1", port: 0, unixSocket: null });
    try {
      const r1 = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "ipad-1", session_secret: "secret-alpha" }),
      });
      expect(r1.status).toBe(201);

      // Same session secret refreshes cleanly
      const rSame = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "ipad-1", session_secret: "secret-alpha" }),
      });
      expect(rSame.status).toBe(200);

      // Different session secret is refused with 409 Conflict
      const rConflict = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "ipad-1", session_secret: "secret-beta" }),
      });
      expect(rConflict.status).toBe(409);
    } finally {
      await bridge.close();
    }
  });

  test("bumps generation on stop/start transitions and enforces generation fencing", async () => {
    const bridge = startBrowserBridge({ host: "127.0.0.1", port: 0, unixSocket: null });
    try {
      const reg = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "pixel-1", session_secret: "s1", state: "running" }),
      });
      expect(reg.status).toBe(201);
      const regBody = (await reg.json()) as { generation: number };
      expect(regBody.generation).toBe(1);

      const app = createBrowserUnkernelProvider();
      const inst = await app.spec.configure(
        {},
        { instance: "browser", clock: { now: () => new Date(), isManual: () => false }, net: makeBridgeNet(bridge.httpBase) },
      );
      const fx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "machine",
        signal: new AbortController().signal,
      });

      // Stop transitions running -> stopped and bumps generation 1 -> 2
      const stopped = await inst.stop!(fx("k-stop"), { resource: "pixel-1", generation: 1 });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state).toEqual({ kind: "stopped" });
      expect(stopped.resource.generation).toBe(2);

      // Stale generation (1) on start is refused with SW_PROVIDER_TARGET_CHANGED
      await expect(inst.start!(fx("k-start-stale"), { resource: "pixel-1", generation: 1 })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_CHANGED,
      } satisfies Partial<Refusal>);

      // Matching generation (2) on start transitions stopped -> running and bumps generation 2 -> 3
      const started = await inst.start!(fx("k-start"), { resource: "pixel-1", generation: 2 });
      expect(started.changed).toBe(true);
      expect(started.resource.state).toEqual({ kind: "running" });
      expect(started.resource.generation).toBe(3);
    } finally {
      await bridge.close();
    }
  });

  test("preserves raw binary stdin bytes ([0xff, 0x00, 0x41]) end-to-end without UTF-8 corruption", async () => {
    const bridge = startBrowserBridge({ host: "127.0.0.1", port: 0, unixSocket: null });
    try {
      const reg = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "bin-tab", session_secret: "s-bin", state: "running" }),
      });
      expect(reg.status).toBe(201);

      const app = createBrowserUnkernelProvider();
      const inst = await app.spec.configure(
        {},
        { instance: "browser", clock: { now: () => new Date(), isManual: () => false }, net: makeBridgeNet(bridge.httpBase) },
      );

      const rawBytes = new Uint8Array([0xff, 0x00, 0x41]);
      const stdoutChunks: Uint8Array[] = [];

      const runPromise = inst.run!(
        {
          attempt: { operation: "op-bin", restart: 0, fence: 1 },
          key: "k-bin",
          daemon: {},
          capability: "workspace.run.v1",
          signal: new AbortController().signal,
        },
        {
          machine: "bin-tab",
          argv: ["cat"],
          dir: "home",
          stdin: rawBytes,
          timeoutMs: 5_000,
          timeoutRaw: "PT5S",
        },
        {
          stdout: async (chunk) => {
            stdoutChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : new Uint8Array(chunk));
          },
          stderr: async () => {},
          truncated: () => {},
        },
      );

      // Guest worker polls bridge queue and echoes stdin_b64 back as stdout_b64
      const pollRes = await fetch(`${bridge.httpBase}/guest/poll?id=bin-tab&wait_ms=3000`, {
        headers: { "x-guest-session": "s-bin" },
      });
      expect(pollRes.status).toBe(200);
      const polled = (await pollRes.json()) as {
        rpc: { id: string; method: string; params: { stdin_b64?: string; stdin?: string } } | null;
      };
      expect(polled.rpc).not.toBeNull();
      expect(polled.rpc!.method).toBe("exec");
      expect(polled.rpc!.params.stdin_b64).toBe(Buffer.from(rawBytes).toString("base64"));

      // Forged result from another guest session is rejected with 409
      const forgedRes = await fetch(`${bridge.httpBase}/guest/result`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-guest-session": "wrong-secret" },
        body: JSON.stringify({
          id: "bin-tab",
          rpc_id: polled.rpc!.id,
          result: { exit_code: 0, stdout_b64: "", stderr_b64: "" },
        }),
      });
      expect(forgedRes.status).toBe(409);

      const resultRes = await fetch(`${bridge.httpBase}/guest/result`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-guest-session": "s-bin" },
        body: JSON.stringify({
          id: "bin-tab",
          rpc_id: polled.rpc!.id,
          result: { exit_code: 0, stdout_b64: polled.rpc!.params.stdin_b64, stderr_b64: "" },
        }),
      });
      expect(resultRes.status).toBe(200);

      const ran = await runPromise;
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect([...Buffer.concat(stdoutChunks)]).toEqual([0xff, 0x00, 0x41]);
    } finally {
      await bridge.close();
    }
  });

  test("honors configurable leaseTtlMs expiry and allows re-registration once expired", async () => {
    let clockMs = 1_000_000;
    const bridge = startBrowserBridge({
      host: "127.0.0.1",
      port: 0,
      unixSocket: null,
      leaseTtlMs: 2_500,
      now: () => clockMs,
    });
    try {
      expect(bridge.leaseTtlMs).toBe(2_500);
      const r1 = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "safari-tab", session_secret: "old-sess" }),
      });
      expect(r1.status).toBe(201);

      // Still active at +2000ms -> conflict for a different session
      clockMs += 2_000;
      const mid = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "safari-tab", session_secret: "new-sess" }),
      });
      expect(mid.status).toBe(409);

      // Heartbeat extends the lease by another 2500ms
      const hb = await fetch(`${bridge.httpBase}/guest/heartbeat`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "safari-tab", session_secret: "old-sess" }),
      });
      expect(hb.status).toBe(200);

      clockMs += 2_000;
      const stillAlive = (await (await fetch(`${bridge.httpBase}/v1/spaces`)).json()) as { count: number };
      expect(stillAlive.count).toBe(1);

      // Advance past leaseTtlMs -> expired and pruned, new session can claim ID cleanly
      clockMs += 1_000;
      const afterExpire = (await (await fetch(`${bridge.httpBase}/v1/spaces`)).json()) as { count: number };
      expect(afterExpire.count).toBe(0);

      const r2 = await fetch(`${bridge.httpBase}/guest/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "safari-tab", session_secret: "new-sess" }),
      });
      expect(r2.status).toBe(201);
    } finally {
      await bridge.close();
    }
  });

  test("served worker HTML includes Wake Lock, OPFS vm.snapshot hook, visibilitychange/pagehide, and sendBeacon heartbeat", () => {
    const html = readFileSync(join(import.meta.dir, "..", "bridge", "public", "index.html"), "utf8");
    expect(html).toContain("navigator.wakeLock");
    expect(html).toContain("vm.snapshot");
    expect(html).toContain("navigator.storage");
    expect(html).toContain("visibilitychange");
    expect(html).toContain("pagehide");
    expect(html).toContain("navigator.sendBeacon");
  });

  test("validates Unix socket path before starting TCP listener and refuses relative or non-socket paths", () => {
    const dir = mkdtempSync(join(tmpdir(), "browser-bridge-sock-"));
    try {
      expect(() =>
        startBrowserBridge({ host: "127.0.0.1", port: 0, unixSocket: "relative.sock" }),
      ).toThrow(/relative Unix socket path/i);

      const regularFile = join(dir, "not-a-socket");
      writeFileSync(regularFile, "occupied");
      expect(() =>
        startBrowserBridge({ host: "127.0.0.1", port: 0, unixSocket: regularFile }),
      ).toThrow(/non-socket path/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
