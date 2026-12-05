/**
 * Regression tests for the E2B provider's adoption of the shared
 * `@somewhere/provider-sdk` exec-hardening primitives, driven through the
 * provider's public verbs with an in-process fake `Net` (no real upstream).
 */
import { describe, expect, test } from "bun:test";
import {
  NetError,
  OutcomeUnknown,
  Reason,
  Refusal,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createE2bProvider, encodeConnectFrame, INLINE_STDIN_MAX_BYTES } from "../src/provider.ts";

const INSTANCE = "e2b-hard";
const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };

function jsonResp(status: number, body: unknown): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => JSON.parse(text) as T,
    header: () => undefined,
  };
}

/** Builds the ConnectRPC `process.Process/Start` response frames for one exec. */
function execFrames(exitCode: number, stdout = "", stderr = ""): Uint8Array {
  const frames: Uint8Array[] = [];
  if (stdout) frames.push(encodeConnectFrame({ event: { data: { stdout: Buffer.from(stdout).toString("base64") } } }));
  if (stderr) frames.push(encodeConnectFrame({ event: { data: { stderr: Buffer.from(stderr).toString("base64") } } }));
  frames.push(encodeConnectFrame({ event: { end: { exitCode } } }));
  frames.push(encodeConnectFrame({}, 0x02));
  return Buffer.concat(frames);
}

function envdResp(exitCode: number, stdout = "", stderr = ""): HttpResponse {
  const bytes = execFrames(exitCode, stdout, stderr);
  return {
    status: 200,
    headers: [],
    body: bytes,
    text: () => Buffer.from(bytes).toString("utf8"),
    json: <T = unknown>() => JSON.parse(Buffer.from(bytes).toString("utf8")) as T,
    header: () => undefined,
  };
}

/** Decodes the `/bin/sh -c` command out of a single ConnectRPC request frame. */
function decodeCmd(body: Uint8Array): string {
  const buf = Buffer.from(body);
  const len = buf.readUInt32BE(1);
  const msg = JSON.parse(buf.subarray(5, 5 + len).toString("utf8")) as { process: { cmd: string; args?: string[] } };
  return msg.process.args?.[1] ?? "";
}

function runningSandbox(id: string, name: string): Record<string, unknown> {
  return {
    sandboxID: id,
    state: "running",
    generation: 1,
    metadata: { "sw.instance": INSTANCE, "sw.name": name },
    envdAccessToken: "tok",
  };
}

function runCx(key: string) {
  return {
    attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
    key,
    daemon: {},
    capability: "exec",
    signal: new AbortController().signal,
  };
}

function allocCx(key: string) {
  return {
    attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
    key,
    daemon: {},
    capability: "machine.create.v1",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function startCx(key: string) {
  return {
    attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
    key,
    daemon: {},
    capability: "machine.start.v1",
    signal: new AbortController().signal,
  };
}

const noop = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };

describe("provider-e2b exec hardening", () => {
  test("exec concurrency is bounded per-sandbox and globally, and permits are released after 500s and transport errors", async () => {
    let globalActive = 0;
    let globalPeak = 0;
    const perBox = new Map<string, number>();
    const perBoxPeak = new Map<string, number>();
    let failMode: "none" | "http500" | "throw" = "none";

    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string> },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [
            runningSandbox("sb-1", "m1"),
            runningSandbox("sb-2", "m2"),
            runningSandbox("sb-3", "m3"),
          ]);
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          const sid = req.headers?.["E2b-Sandbox-Id"] ?? "unknown";
          globalActive++;
          globalPeak = Math.max(globalPeak, globalActive);
          const cur = (perBox.get(sid) ?? 0) + 1;
          perBox.set(sid, cur);
          perBoxPeak.set(sid, Math.max(perBoxPeak.get(sid) ?? 0, cur));
          try {
            await new Promise((r) => setTimeout(r, 25));
            if (failMode === "http500") return jsonResp(500, { error: "boom", message: "transient 500" });
            if (failMode === "throw") throw new Error("socket reset");
            return envdResp(0, `${sid}\n`);
          } finally {
            globalActive--;
            perBox.set(sid, (perBox.get(sid) ?? 1) - 1);
          }
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ maxConcurrentExecGlobal: 3, maxConcurrentExecPerSandbox: 2, execSemaphoreWaitMs: 5_000 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });

    const runOne = (machine: string, key: string) =>
      inst.run!(runCx(key), { machine, argv: ["echo", machine], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" }, noop);

    // 6 concurrent commands on one sandbox are capped at the per-sandbox bound (2).
    const singleBox = await Promise.all(Array.from({ length: 6 }, (_, i) => runOne("m1", `k-sb-${i}`)));
    expect(singleBox.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(perBoxPeak.get("sb-1")).toBe(2);

    // Fan out across 3 sandboxes (6 total) to cap the global bound (3).
    globalPeak = 0;
    perBoxPeak.clear();
    const multiBox = await Promise.all([
      runOne("m1", "k-g-1"),
      runOne("m1", "k-g-2"),
      runOne("m2", "k-g-3"),
      runOne("m2", "k-g-4"),
      runOne("m3", "k-g-5"),
      runOne("m3", "k-g-6"),
    ]);
    expect(multiBox.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(globalPeak).toBe(3);
    expect(Math.max(...perBoxPeak.values())).toBeLessThanOrEqual(2);

    // Upstream 500s and thrown transport errors release permits (no leak), so fresh commands still run.
    failMode = "http500";
    await Promise.allSettled([runOne("m1", "k-err-1"), runOne("m1", "k-err-2"), runOne("m1", "k-err-3")]);
    failMode = "throw";
    await Promise.allSettled([runOne("m1", "k-err-4"), runOne("m1", "k-err-5")]);
    failMode = "none";
    const afterErrors = await Promise.all([runOne("m1", "k-ok-1"), runOne("m1", "k-ok-2")]);
    expect(afterErrors.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
  });

  test("per-sandbox saturation refuses with SW_PROVIDER_RATE_LIMITED naming the machine, instead of hanging", async () => {
    let releaseBlocker!: () => void;
    const blocker = new Promise<void>((resolve) => {
      releaseBlocker = resolve;
    });

    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [runningSandbox("sb-sat", "m-sat")]);
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          await blocker;
          return envdResp(0);
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ maxConcurrentExecGlobal: 4, maxConcurrentExecPerSandbox: 1, execSemaphoreWaitMs: 40 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const runOne = (key: string) =>
      inst.run!(runCx(key), { machine: "m-sat", argv: ["sleep", "1"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" }, noop);

    const first = runOne("k-hold");
    await new Promise((r) => setTimeout(r, 10));

    let caught: unknown;
    try {
      await runOne("k-blocked");
    } catch (err) {
      caught = err;
    } finally {
      releaseBlocker();
    }
    await first;

    expect(caught).toBeInstanceOf(Refusal);
    const refusal = caught as Refusal;
    expect(refusal.reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect(refusal.resource).toBe("m-sat");
    expect(refusal.message).toContain("m-sat");
    expect(refusal.message).toContain("1 in-flight per sandbox");
  });

  test("allocate and start report running only after a /bin/true probe exits 0, retrying transient failures", async () => {
    const probes: string[] = [];
    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; body?: Uint8Array },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [
            { sandboxID: "sb-start", state: "paused", generation: 1, metadata: { "sw.instance": INSTANCE, "sw.name": "m-start" }, envdAccessToken: "tok" },
          ]);
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          return jsonResp(201, { sandboxID: "sb-alloc", state: "running", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/sandboxes/sb-start/resume") {
          return jsonResp(201, { sandboxID: "sb-start", state: "running", generation: 2, envdAccessToken: "tok" });
        }
        if (req.method === "GET" && req.path === "/sandboxes/sb-start") {
          return jsonResp(200, { sandboxID: "sb-start", state: "running", generation: 2, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          const cmd = decodeCmd(req.body!);
          if (cmd === "/bin/true") {
            const sid = req.headers?.["E2b-Sandbox-Id"] ?? "unknown";
            const count = probes.filter((p) => p === sid).length + 1;
            probes.push(sid);
            if (count <= 2) return envdResp(1, "", "exec channel warming");
            return envdResp(0);
          }
          return envdResp(0);
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyTimeoutMs: 2_000, guestExecReadyPollMs: 10, guestExecProbeTimeoutSeconds: 2 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });

    const alloc = await inst.allocate!(allocCx("k-alloc"), { name: "m-alloc", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "running" });
    expect(probes.filter((p) => p === "sb-alloc")).toHaveLength(3);

    const started = await inst.start!(startCx("k-start"), { resource: "m-start", generation: 1 });
    expect(started.resource.state).toEqual({ kind: "running" });
    expect(probes.filter((p) => p === "sb-start")).toHaveLength(3);
  });

  test("a list that lags a fresh allocate is bridged by GET /sandboxes/{id}; only a 404 means absent", async () => {
    let directStatus = 200;
    let directReads = 0;
    const execTargets: string[] = [];
    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; body?: Uint8Array },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
        // The list never shows the new sandbox: E2B's list lags its writes.
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, []);
        if (req.method === "POST" && req.path === "/sandboxes") {
          return jsonResp(201, { sandboxID: "sb-lag", state: "running", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "GET" && req.path === "/sandboxes/sb-lag") {
          directReads++;
          // The direct read answers without metadata; the cache must re-apply name and instance.
          if (directStatus === 200) return jsonResp(200, { sandboxID: "sb-lag", state: "running", generation: 1, envdAccessToken: "tok" });
          return jsonResp(directStatus, { message: "upstream said no" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          execTargets.push(req.headers?.["E2b-Sandbox-Id"] ?? "unknown");
          return envdResp(0, "ok\n");
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const alloc = await inst.allocate!(allocCx("k-lag"), { name: "m-lag", spec: {} });
    expect(alloc.resource.name).toBe("m-lag");
    execTargets.length = 0;

    const preview = () => inst.preview!({ instance: INSTANCE, clock, signal: new AbortController().signal }, "m-lag", 8080);

    // 200: the fallback finds it, although the list is empty.
    await preview();
    expect(directReads).toBe(1);

    // 500: a failed read is surfaced, never reported as an absent machine, and the entry survives.
    directStatus = 500;
    let failed: unknown;
    try {
      await preview();
    } catch (err) {
      failed = err;
    }
    expect(failed).toBeInstanceOf(Error);
    expect((failed as Refusal).reason).not.toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
    directStatus = 200;
    await preview();

    // 404: the sandbox is gone; it is absent and forgotten, so no further direct reads happen.
    directStatus = 404;
    const readsBefore = directReads;
    for (let i = 0; i < 2; i++) {
      let gone: unknown;
      try {
        await preview();
      } catch (err) {
        gone = err;
      }
      expect((gone as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
    }
    expect(directReads).toBe(readsBefore + 1);
  });

  test("a probe that never succeeds ends in OutcomeUnknown within the configured budget", async () => {
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, []);
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          return jsonResp(201, { sandboxID: "sb-stuck", state: "running", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          return envdResp(1, "", "guest exec daemon not answering");
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyTimeoutMs: 60, guestExecReadyPollMs: 15, guestExecProbeTimeoutSeconds: 1 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    await expect(inst.allocate!(allocCx("k-stuck"), { name: "m-stuck", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("no readiness probe is sent when the settled state is not running", async () => {
    let envdCalls = 0;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, []);
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          return jsonResp(201, { sandboxID: "sb-paused", state: "paused", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          envdCalls++;
          return envdResp(0);
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyTimeoutMs: 60, guestExecReadyPollMs: 15 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const alloc = await inst.allocate!(allocCx("k-paused"), { name: "m-paused", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "stopped" });
    expect(envdCalls).toBe(0);
  });

  test("an envd exec transport timeout maps to SW_PROVIDER_TIMEOUT", async () => {
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [runningSandbox("sb-1", "m1")]);
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          throw new NetError("timeout", "broker", "timed out");
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider();
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    await expect(
      inst.run!(runCx("k-timeout"), { machine: "m1", argv: ["sleep", "5"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" }, noop),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TIMEOUT });
  });

  test("a staged-stdin integrity mismatch refuses with SW_PROVIDER_FAILED and issues the cleanup command", async () => {
    const commands: string[] = [];
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; body?: Uint8Array }): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [runningSandbox("sb-1", "m1")]);
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          const cmd = decodeCmd(req.body!);
          commands.push(cmd);
          if (cmd.includes("wc -c <")) return envdResp(125, "", "forge-e2b: staged stdin integrity mismatch");
          return envdResp(0);
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider();
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const payload = new Uint8Array(INLINE_STDIN_MAX_BYTES + 512);
    payload.fill(66);

    await expect(
      inst.run!(runCx("k-mismatch"), { machine: "m1", argv: ["cat"], dir: "home", stdin: payload, timeoutMs: 60_000, timeoutRaw: "PT60S" }, noop),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });

    expect(commands.some((c) => c.includes("wc -c <"))).toBe(true);
    // The last guest command is the best-effort cleanup removing the staged file and its directory.
    const last = commands[commands.length - 1]!;
    expect(last.includes("rm -rf")).toBe(true);
    expect(last.includes("mkdir")).toBe(false);
  });

  test("an upstream envd 401 still maps to SW_PROVIDER_CREDENTIALS_EXPIRED", async () => {
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return jsonResp(200, [runningSandbox("sb-1", "m1")]);
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          return jsonResp(401, { message: "invalid access token" });
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider();
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    await expect(
      inst.run!(runCx("k-401"), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" }, noop),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED });
  });

  test("the probe reads a missing envd token per attempt and recovers from an envd 401 with one re-read", async () => {
    let tokenReads = 0;
    const probeTokens: Array<string | undefined> = [];
    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; body?: Uint8Array },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, []);
        // The create answer omits the envd token.
        if (req.method === "POST" && req.path === "/sandboxes") return jsonResp(201, { sandboxID: "sb-tok", state: "running", generation: 1 });
        if (req.method === "GET" && req.path === "/sandboxes/sb-tok") {
          tokenReads++;
          // The first read fails transiently; later reads return the token.
          if (tokenReads === 1) return jsonResp(503, { message: "try again" });
          return jsonResp(200, { sandboxID: "sb-tok", state: "running", generation: 1, envdAccessToken: "real-tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          const token = req.headers?.["X-Access-Token"];
          probeTokens.push(token);
          return token === "real-tok" ? envdResp(0) : jsonResp(401, { message: "missing access token" });
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const alloc = await inst.allocate!(allocCx("k-tok"), { name: "m-tok", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "running" });
    // Probe 0 went out without a token (the read failed), got a 401, re-read the token, retried.
    expect(probeTokens).toEqual([undefined, "real-tok"]);
    expect(tokenReads).toBe(2);
  });

  test("an envd 401 with an unchanged token is a real credential failure and ends the probe at once", async () => {
    let probes = 0;
    let tokenReads = 0;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, []);
        if (req.method === "POST" && req.path === "/sandboxes") {
          return jsonResp(201, { sandboxID: "sb-bad", state: "running", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "GET" && req.path === "/sandboxes/sb-bad") {
          tokenReads++;
          return jsonResp(200, { sandboxID: "sb-bad", state: "running", generation: 1, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          probes++;
          return jsonResp(401, { message: "unauthorized" });
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyPollMs: 5, guestExecReadyTimeoutMs: 5_000 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
    const started = Date.now();
    let failed: unknown;
    try {
      await inst.allocate!(allocCx("k-bad"), { name: "m-bad", spec: {} });
    } catch (err) {
      failed = err;
    }
    expect((failed as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
    expect([probes, tokenReads]).toEqual([1, 1]);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("control-plane credential failures during the probe are final and are read once", async () => {
    // Shared scaffold: `control` answers GET /sandboxes/{id}; `envd` answers the probe.
    const scenario = async (opts: {
      createToken?: string;
      control: (read: number) => HttpResponse;
      envd: (token: string | undefined) => HttpResponse;
    }) => {
      let tokenReads = 0;
      let envdCalls = 0;
      const fakeNet = {
        async http(_dest: string, req: { method: string; path: string; headers?: Record<string, string> }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
          if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, []);
          if (req.method === "POST" && req.path === "/sandboxes") {
            return jsonResp(201, { sandboxID: "sb-c", state: "running", generation: 1, ...(opts.createToken ? { envdAccessToken: opts.createToken } : {}) });
          }
          if (req.method === "GET" && req.path === "/sandboxes/sb-c") return opts.control(++tokenReads);
          if (req.method === "POST" && req.path === "/process.Process/Start") {
            envdCalls++;
            return opts.envd(req.headers?.["X-Access-Token"]);
          }
          return jsonResp(404, { message: "unhandled" });
        },
      } as unknown as Net;
      const app = createE2bProvider({ guestExecReadyPollMs: 5, guestExecReadyTimeoutMs: 5_000 });
      const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
      const started = Date.now();
      let failed: unknown;
      try {
        await inst.allocate!(allocCx("k-cred"), { name: "m-cred", spec: {} });
      } catch (err) {
        failed = err;
      }
      return { failed, tokenReads, envdCalls, elapsedMs: Date.now() - started };
    };

    // A stale envd token, then a control plane that answers 403: final, not a 5 s retry loop.
    const forbidden = await scenario({
      createToken: "stale",
      control: () => jsonResp(403, { message: "forbidden" }),
      envd: () => jsonResp(401, { message: "unauthorized" }),
    });
    expect((forbidden.failed as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
    expect([forbidden.envdCalls, forbidden.tokenReads]).toEqual([1, 1]);
    expect(forbidden.elapsedMs).toBeLessThan(2_000);

    // No token in the create answer and an expired API key: one control-plane read, no probe sent.
    const expired = await scenario({
      control: () => jsonResp(401, { message: "unauthorized" }),
      envd: () => envdResp(0),
    });
    expect((expired.failed as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
    expect([expired.envdCalls, expired.tokenReads]).toEqual([0, 1]);
  });

  test("an unsecured sandbox costs one token read, not one per probe, and a failed read does not block the probe", async () => {
    const scenario = async (control: (read: number) => HttpResponse | Error) => {
      let tokenReads = 0;
      const probeTokens: Array<string | undefined> = [];
      const fakeNet = {
        async http(_dest: string, req: { method: string; path: string; headers?: Record<string, string> }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
          if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, []);
          if (req.method === "POST" && req.path === "/sandboxes") return jsonResp(201, { sandboxID: "sb-open", state: "running", generation: 1 });
          if (req.method === "GET" && req.path === "/sandboxes/sb-open") {
            const answer = control(++tokenReads);
            if (answer instanceof Error) throw answer;
            return answer;
          }
          if (req.method === "POST" && req.path === "/process.Process/Start") {
            probeTokens.push(req.headers?.["X-Access-Token"]);
            // envd needs five probes to come up.
            return probeTokens.length < 5 ? envdResp(1, "", "envd starting") : envdResp(0);
          }
          return jsonResp(404, { message: "unhandled" });
        },
      } as unknown as Net;
      const app = createE2bProvider({ guestExecReadyPollMs: 2 });
      const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });
      const alloc = await inst.allocate!(allocCx("k-open"), { name: "m-open", spec: {} });
      return { alloc, tokenReads, probeTokens };
    };

    // The control plane answers: the sandbox simply has no token.
    const answered = await scenario(() => jsonResp(200, { sandboxID: "sb-open", state: "running", generation: 1 }));
    expect(answered.alloc.resource.state).toEqual({ kind: "running" });
    expect(answered.probeTokens).toEqual([undefined, undefined, undefined, undefined, undefined]);
    expect(answered.tokenReads).toBe(1);

    // A transport error on the token read: the probe still goes out without a token.
    const unreachable = await scenario((read) =>
      read === 1 ? new NetError("timeout", "broker", "control plane timed out") : jsonResp(200, { sandboxID: "sb-open", state: "running", generation: 1 }),
    );
    expect(unreachable.alloc.resource.state).toEqual({ kind: "running" });
    expect(unreachable.probeTokens).toHaveLength(5);
    // Read again after the failure, then never again once the control plane has answered.
    expect(unreachable.tokenReads).toBe(2);
  });

  test("replay paths that re-read a running sandbox probe it: allocate by key, start when already running, in-place restore", async () => {
    const probed: string[] = [];
    let creates = 0;
    let ready = true;
    const listed = [
      { sandboxID: "sb-key", state: "running", generation: 1, metadata: { "sw.instance": INSTANCE, "sw.name": "m-key", "sw.attempt": "k-key" }, envdAccessToken: "tok" },
      { sandboxID: "sb-run", state: "running", generation: 1, metadata: { "sw.instance": INSTANCE, "sw.name": "m-run" }, envdAccessToken: "tok" },
      { sandboxID: "sb-old", state: "paused", generation: 1, metadata: { "sw.instance": INSTANCE, "sw.name": "m-inplace" }, envdAccessToken: "tok" },
    ];
    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; body?: Uint8Array },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return jsonResp(404, { message: "not found" });
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) return jsonResp(200, listed);
        if (req.method === "DELETE" && req.path === "/sandboxes/sb-old") return jsonResp(204, {});
        if (req.method === "POST" && req.path === "/sandboxes") {
          creates++;
          return jsonResp(201, { sandboxID: "sb-restored", state: "running", generation: 2, envdAccessToken: "tok" });
        }
        if (req.method === "POST" && req.path === "/process.Process/Start") {
          probed.push(req.headers?.["E2b-Sandbox-Id"] ?? "unknown");
          return ready ? envdResp(0) : envdResp(1, "", "envd not up");
        }
        return jsonResp(404, { message: "unhandled" });
      },
    } as unknown as Net;

    const app = createE2bProvider({ guestExecReadyPollMs: 5, guestExecReadyTimeoutMs: 60 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: fakeNet });

    // allocate retried with a key whose sandbox the list already shows.
    const again = await inst.allocate!(allocCx("k-key"), { name: "m-key", spec: {} });
    expect(again.repeated).toBe(true);
    expect(probed).toEqual(["sb-key"]);
    expect(creates).toBe(0);

    // The same retry while the exec channel is down is an unknown outcome, and never a second create.
    ready = false;
    let failed: unknown;
    try {
      await inst.allocate!(allocCx("k-key"), { name: "m-key", spec: {} });
    } catch (err) {
      failed = err;
    }
    expect(failed).toBeInstanceOf(OutcomeUnknown);
    expect(creates).toBe(0);
    ready = true;

    // start on a sandbox that is already running.
    probed.length = 0;
    const started = await inst.start!(startCx("k-run"), { resource: "m-run", generation: 1 });
    expect(started.changed).toBe(false);
    expect(probed).toEqual(["sb-run"]);

    // In-place restore reports running too.
    probed.length = 0;
    const restored = await inst.restore!(
      { ...startCx("k-inplace"), capability: "machine.restore.v1" },
      { capture: `${INSTANCE}::snap-1`, into: { in_place: { resource: "m-inplace", generation: 1 } } },
    );
    expect(restored.resource.state).toEqual({ kind: "running" });
    expect(probed).toEqual(["sb-restored"]);
  });
});
