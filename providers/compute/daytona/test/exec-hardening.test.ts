import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  NetError,
  OutcomeUnknown,
  Reason,
  Refusal,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { buildSplitStreamCommand, createDaytonaProvider, INLINE_STDIN_MAX_BYTES, SPLIT_STREAM_DIR_PREFIX } from "../src/provider.ts";
import { startMockDaytona } from "./mock-daytona.ts";

type Req = { method: string; path: string; body?: Uint8Array; json?: { command?: string; timeout?: number }; headers?: Record<string, string> };
type Options = Parameters<typeof createDaytonaProvider>[0];

const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };
const INSTANCE = "daytona-hx";

function mkResp(status: number, body: unknown): HttpResponse {
  const text = body === undefined ? "" : JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => JSON.parse(text) as T,
    header: () => undefined,
  };
}

function sandbox(id: string, name: string, state: string, labels = true) {
  return {
    id,
    name,
    state,
    generation: 1,
    memory: 1,
    toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox",
    ...(labels ? { labels: { "sw.instance": INSTANCE, "sw.name": name } } : {}),
  };
}

const TOOLBOX = /^\/([^/]+)\/process\/execute$/;

async function configure(http: (dest: string, req: Req) => Promise<HttpResponse>, options?: Options) {
  const app = createDaytonaProvider({ pollIntervalMs: 5, guestExecReadyPollMs: 5, ...options });
  return app.spec.configure({ size: "small" }, { instance: INSTANCE, clock, net: { http } as unknown as Net });
}

function fx(key: string) {
  return {
    attempt: { operation: key, restart: 0, fence: 1 },
    key,
    daemon: {},
    capability: "test",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function collect(): { output: RunOutputWriter; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  const text = (c: string | Uint8Array) => (typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
  return {
    out,
    err,
    output: {
      stdout: async (c) => void out.push(text(c)),
      stderr: async (c) => void err.push(text(c)),
      truncated: () => {},
    },
  };
}

function runReq(machine: string, extra?: { stdin?: Uint8Array; timeoutMs?: number }) {
  return {
    machine,
    argv: ["sh", "-c", "true"],
    dir: "home" as const,
    timeoutMs: extra?.timeoutMs ?? 15_000,
    timeoutRaw: "PT15S",
    ...(extra?.stdin ? { stdin: extra.stdin } : {}),
  };
}

describe("provider-daytona exec hardening", () => {
  describe("exec concurrency guard", () => {
    test("bounds per-sandbox and global in-flight toolbox execs", async () => {
      let globalActive = 0;
      let globalPeak = 0;
      const perBox = new Map<string, { active: number; peak: number }>();
      const inst = await configure(
        async (_dest, req) => {
          if (req.method === "GET" && req.path === "/sandbox") {
            return mkResp(200, { items: ["m1", "m2", "m3"].map((n) => sandbox(`sb-${n}`, n, "started")) });
          }
          const m = TOOLBOX.exec(req.path);
          if (req.method === "POST" && m) {
            const box = perBox.get(m[1]!) ?? { active: 0, peak: 0 };
            perBox.set(m[1]!, box);
            globalActive++;
            box.active++;
            globalPeak = Math.max(globalPeak, globalActive);
            box.peak = Math.max(box.peak, box.active);
            await new Promise((r) => setTimeout(r, 25));
            globalActive--;
            box.active--;
            return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
          }
          return mkResp(404, { message: `unhandled ${req.method} ${req.path}` });
        },
        { maxConcurrentExecPerSandbox: 2, maxConcurrentExecGlobal: 3, execSemaphoreWaitMs: 10_000 },
      );

      const runs = [];
      for (let i = 0; i < 12; i++) {
        const machine = i < 6 ? "m1" : i < 9 ? "m2" : "m3";
        runs.push(inst.run!(fx(`k-c-${i}`), runReq(machine), collect().output));
      }
      const results = await Promise.all(runs);
      expect(results.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
      expect(globalPeak).toBeGreaterThan(1);
      expect(globalPeak).toBeLessThanOrEqual(3);
      for (const box of perBox.values()) expect(box.peak).toBeLessThanOrEqual(2);
      expect(perBox.get("sb-m1")!.peak).toBe(2);
    });

    test("saturation refuses with SW_PROVIDER_RATE_LIMITED instead of hanging and does not trigger the cache-refresh retry", async () => {
      let toolboxCalls = 0;
      let listCalls = 0;
      let unblock: () => void = () => {};
      const gate = new Promise<void>((resolve) => (unblock = resolve));
      const inst = await configure(
        async (_dest, req) => {
          if (req.method === "GET" && req.path === "/sandbox") {
            listCalls++;
            return mkResp(200, { items: [sandbox("sb-1", "m1", "started")] });
          }
          if (req.method === "POST" && TOOLBOX.test(req.path)) {
            toolboxCalls++;
            await gate;
            return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
          }
          return mkResp(404, {});
        },
        { maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 4, execSemaphoreWaitMs: 40 },
      );

      const held = inst.run!(fx("k-held"), runReq("m1"), collect().output);
      while (toolboxCalls === 0) await new Promise((r) => setTimeout(r, 1));
      const listsBefore = listCalls;

      const startedAt = Date.now();
      let refused: unknown;
      try {
        await inst.run!(fx("k-sat"), runReq("m1"), collect().output);
      } catch (err) {
        refused = err;
      }
      expect(Date.now() - startedAt).toBeLessThan(2_000);
      expect(refused).toBeInstanceOf(Refusal);
      expect((refused as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
      expect((refused as Refusal).resource).toBe("m1");
      // A Refusal never re-resolves the target: no extra list and no second toolbox call.
      expect(listCalls).toBe(listsBefore);
      expect(toolboxCalls).toBe(1);

      unblock();
      expect(await held).toEqual({ kind: "exited", status: 0 });
    });

    test("releases permits after upstream HTTP 500s and thrown transport errors", async () => {
      let mode: "http500" | "throw" | "ok" = "http500";
      const inst = await configure(
        async (_dest, req) => {
          if (req.method === "GET" && req.path === "/sandbox") {
            return mkResp(200, { items: [sandbox("sb-1", "m1", "started")] });
          }
          if (req.method === "POST" && TOOLBOX.test(req.path)) {
            if (mode === "http500") return mkResp(500, { message: "toolbox crashed" });
            if (mode === "throw") throw new Error("socket hang up");
            return mkResp(200, { exitCode: 0, stdout: "fine\n", stderr: "" });
          }
          return mkResp(404, {});
        },
        // One permit in total and no queueing: a single leaked permit refuses the final run.
        { maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 1, execSemaphoreWaitMs: 0 },
      );

      for (const m of ["http500", "throw"] as const) {
        mode = m;
        for (let i = 0; i < 3; i++) {
          await expect(inst.run!(fx(`k-${m}-${i}`), runReq("m1"), collect().output)).rejects.toBeInstanceOf(OutcomeUnknown);
        }
      }
      mode = "ok";
      const sink = collect();
      expect(await inst.run!(fx("k-after"), runReq("m1"), sink.output)).toEqual({ kind: "exited", status: 0 });
      expect(sink.out.join("")).toBe("fine\n");
    });
  });

  describe("guest exec readiness", () => {
    function readinessNet(opts: { createdState: string; failures: number; never?: boolean; startedFromStop?: boolean }) {
      const events: string[] = [];
      let probes = 0;
      let state = opts.startedFromStop ? "stopped" : opts.createdState;
      let created = Boolean(opts.startedFromStop);
      const http = async (_dest: string, req: Req): Promise<HttpResponse> => {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return mkResp(404, {});
        if (req.method === "GET" && req.path === "/sandbox") {
          return mkResp(200, { items: created ? [sandbox("sb-r", "rbox", state)] : [] });
        }
        if (req.method === "POST" && req.path === "/sandbox") {
          created = true;
          events.push("create");
          return mkResp(200, sandbox("sb-r", "rbox", state));
        }
        if (req.method === "POST" && req.path === "/sandbox/sb-r/start") {
          state = "started";
          events.push("start");
          return mkResp(200, sandbox("sb-r", "rbox", state));
        }
        if (req.method === "POST" && req.path === "/sandbox/sb-r/stop") {
          state = "stopped";
          events.push("stop");
          return mkResp(200, sandbox("sb-r", "rbox", state));
        }
        if (req.method === "GET" && req.path === "/sandbox/sb-r") return mkResp(200, sandbox("sb-r", "rbox", state));
        if (req.method === "POST" && req.path === "/sb-r/process/execute") {
          expect(req.json?.command).toBe("/bin/true");
          const n = probes++;
          if (opts.never || n < opts.failures) {
            // Alternate a toolbox "not running" answer with a non-zero exit; `never` only says not running.
            if (opts.never || n % 2 === 0) {
              events.push("probe:not-running");
              return mkResp(400, { message: "Sandbox is not running" });
            }
            events.push("probe:exit1");
            return mkResp(200, { exitCode: 1, result: "agent warming up" });
          }
          events.push("probe:ok");
          return mkResp(200, { exitCode: 0, result: "" });
        }
        return mkResp(404, { message: `unhandled ${req.method} ${req.path}` });
      };
      return { http, events, probeCount: () => probes };
    }

    test("allocate reports running only after a /bin/true probe exits 0, retrying failed probes", async () => {
      const net = readinessNet({ createdState: "started", failures: 3 });
      const inst = await configure(net.http, { guestExecReadyTimeoutMs: 5_000 });
      const receipt = await inst.allocate!(fx("k-alloc"), { name: "rbox", spec: {} });
      expect(receipt.resource.state.kind).toBe("running");
      expect(net.events).toEqual(["create", "probe:not-running", "probe:exit1", "probe:not-running", "probe:ok"]);
    });

    test("start reports running only after a /bin/true probe exits 0", async () => {
      const net = readinessNet({ createdState: "started", failures: 1, startedFromStop: true });
      const inst = await configure(net.http, { guestExecReadyTimeoutMs: 5_000 });
      const receipt = await inst.start!(fx("k-start"), { resource: "rbox" });
      expect(receipt.resource.state.kind).toBe("running");
      expect(receipt.changed).toBe(true);
      expect(net.events).toEqual(["start", "probe:not-running", "probe:ok"]);
    });

    test("a probe that never succeeds ends in OutcomeUnknown within the configured budget", async () => {
      const net = readinessNet({ createdState: "started", failures: 0, never: true });
      const inst = await configure(net.http, { guestExecReadyTimeoutMs: 150, guestExecReadyPollMs: 10 });
      const startedAt = Date.now();
      let caught: unknown;
      try {
        await inst.allocate!(fx("k-never"), { name: "rbox", spec: {} });
      } catch (err) {
        caught = err;
      }
      const elapsed = Date.now() - startedAt;
      expect(caught).toBeInstanceOf(OutcomeUnknown);
      expect((caught as OutcomeUnknown).action).toBe("create");
      expect((caught as OutcomeUnknown).message).toContain("did not become ready");
      // The toolbox "not running" answer is mapped to not_running, not reported as a raw HTTP error.
      expect((caught as OutcomeUnknown).message).toContain("sandbox exec not ready yet (state=moving)");
      expect(net.probeCount()).toBeGreaterThan(1);
      expect(elapsed).toBeLessThan(2_000);
    });

    test("sends no probe when the settled state is stopped", async () => {
      const net = readinessNet({ createdState: "stopped", failures: 0 });
      const inst = await configure(net.http);
      const receipt = await inst.allocate!(fx("k-stopped"), { name: "rbox", spec: {} });
      expect(receipt.resource.state.kind).toBe("stopped");
      const stopped = await inst.stop!(fx("k-stop"), { resource: "rbox" });
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(net.probeCount()).toBe(0);
    });
  });

  describe("timeouts and errors", () => {
    function execNet(toolbox: (req: Req) => Promise<HttpResponse>) {
      return async (_dest: string, req: Req): Promise<HttpResponse> => {
        if (req.method === "GET" && req.path === "/sandbox") return mkResp(200, { items: [sandbox("sb-1", "m1", "started")] });
        if (req.method === "POST" && TOOLBOX.test(req.path)) return toolbox(req);
        return mkResp(404, {});
      };
    }

    test("exec timeouts still map to SW_PROVIDER_TIMEOUT", async () => {
      for (const toolbox of [
        async () => {
          throw new NetError("timeout", "forge-broker", "request timed out", 30_000, true);
        },
        async () => mkResp(408, { message: "request timeout" }),
        async () => mkResp(504, { message: "command timed out after 15s" }),
      ]) {
        const inst = await configure(execNet(toolbox));
        await expect(inst.run!(fx("k-to"), runReq("m1"), collect().output)).rejects.toMatchObject({
          reason: Reason.SW_PROVIDER_TIMEOUT,
        });
      }
    });

    test("upstream 401 on the toolbox still maps to SW_PROVIDER_CREDENTIALS_EXPIRED", async () => {
      const inst = await configure(execNet(async () => mkResp(401, { message: "unauthorized" })));
      await expect(inst.run!(fx("k-401"), runReq("m1"), collect().output)).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });
    });

    test("a staged stdin integrity mismatch refuses with SW_PROVIDER_FAILED and cleans up", async () => {
      const commands: string[] = [];
      const inst = await configure(
        execNet(async (req) => {
          const command = req.json?.command ?? "";
          commands.push(command);
          if (command.startsWith("t=") && command.includes("LC_ALL=C cat")) {
            return mkResp(200, {
              exitCode: 125,
              result: "forge-daytona: staged stdin integrity mismatch: bytes=1 (expected 40960)",
            });
          }
          return mkResp(200, { exitCode: 0, result: "" });
        }),
      );
      const stdin = new Uint8Array(INLINE_STDIN_MAX_BYTES + 8 * 1024).fill(0x61);
      let caught: unknown;
      try {
        await inst.run!(fx("k-mismatch"), runReq("m1", { stdin }), collect().output);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect((caught as Refusal).message).toContain("integrity mismatch");

      const prep = commands.find((c) => c.includes("mkdir -p"));
      expect(prep).toBeDefined();
      expect(commands.filter((c) => c.includes("| base64 -d >")).length).toBe(2);
      const cleanup = commands.at(-1)!;
      expect(cleanup).toMatch(/^rm -rf '\/tmp\/forge-stdin-[0-9a-f]{16}\.d' '\/tmp\/forge-stdin-[0-9a-f]{16}'$/);
      // The user command is never sent once staging fails.
      expect(commands.some((c) => c.includes("__SW_OUT__"))).toBe(false);
    });

    test("large stdin is staged, verified and fed to the command end to end", async () => {
      const dir = mkdtempSync(join(tmpdir(), "daytona-hx-"));
      const mock = await startMockDaytona(dir, 0, { initialState: "started" });
      const sent: string[] = [];
      try {
        const http = async (dest: string, req: Req): Promise<HttpResponse> => {
          if (dest !== "daytona-api") sent.push(req.path.replace(/^\/[^/]+|\?.*$/g, ""));
          const base = dest === "daytona-api" ? mock.apiBase : mock.toolboxBase;
          const resp = await fetch(`${base}${req.path}`, {
            method: req.method,
            headers: {
              Authorization: `Bearer ${mock.token}`,
              ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
              ...(req.headers ?? {}),
            },
            body: req.json !== undefined ? JSON.stringify(req.json) : req.body,
            tls: { rejectUnauthorized: false },
          } as RequestInit);
          const buf = new Uint8Array(await resp.arrayBuffer());
          return {
            status: resp.status,
            headers: [],
            body: buf,
            text: () => Buffer.from(buf).toString("utf8"),
            json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
            header: (name: string) => resp.headers.get(name) ?? undefined,
          };
        };
        const app = createDaytonaProvider({ apiBase: mock.apiBase, toolboxEuBase: mock.toolboxBase, toolboxUsBase: mock.toolboxBase, pollIntervalMs: 5 });
        const inst = await app.spec.configure({ size: "small" }, { instance: INSTANCE, clock, net: { http } as unknown as Net });
        await inst.allocate!(fx("k-big-alloc"), { name: "big", spec: {} });

        sent.length = 0;
        const stdin = new Uint8Array(3 * 1024 * 1024);
        for (let i = 0; i < stdin.length; i++) stdin[i] = i % 251;
        const sink = collect();
        const ran = await inst.run!(
          fx("k-big-run"),
          { machine: "big", argv: ["sh", "-c", "wc -c | tr -d ' '"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S", stdin },
          sink.output,
        );
        expect(ran).toEqual({ kind: "exited", status: 0 });
        expect(sink.out.join("").trim()).toBe(String(stdin.length));
        // The file, one upload, its check and the command, where 32 KiB chunks took 99 execs.
        expect(sent).toEqual(["/process/execute", "/files/upload", "/process/execute", "/process/execute"]);
      } finally {
        await mock.close();
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  test("eventual-consistency fallback hydrates a just-created sandbox through the SDK cache", async () => {
    let gone = false;
    let directGets = 0;
    const inst = await configure(async (_dest, req) => {
      if (req.method === "GET" && req.path.startsWith("/operations/")) return mkResp(404, {});
      // The list never shows the new sandbox.
      if (req.method === "GET" && req.path === "/sandbox") return mkResp(200, { items: [] });
      if (req.method === "POST" && req.path === "/sandbox") {
        const labels = (req.json as unknown as { labels: Record<string, string> }).labels;
        return mkResp(200, { ...sandbox("sb-evc", "evc", "stopped", false), labels });
      }
      if (req.method === "GET" && req.path === "/sandbox/sb-evc") {
        directGets++;
        // The direct read returns no labels at all; the cache must re-apply them.
        return gone ? mkResp(404, { message: "not found" }) : mkResp(200, sandbox("sb-evc", "evc", "stopped", false));
      }
      return mkResp(404, { message: `unhandled ${req.method} ${req.path}` });
    });

    const alloc = await inst.allocate!(
      { ...fx("k-evc"), metadata: { "sw.instance": INSTANCE, "sw.attempt": "k-evc", "team": "blue" } },
      { name: "evc", spec: {} },
    );
    expect(alloc.resource.id).toBe("sb-evc");

    const stopped = await inst.stop!(fx("k-evc-stop"), { resource: "evc" });
    expect(directGets).toBe(1);
    expect(stopped.resource.id).toBe("sb-evc");
    expect(stopped.resource.name).toBe("evc");
    expect(stopped.changed).toBe(false);
    expect(stopped.resource.metadata).toMatchObject({ "sw.instance": INSTANCE, "sw.name": "evc", team: "blue" });

    // Once the direct read 404s the cache forgets the name, so a later lookup sends no direct GET.
    gone = true;
    await expect(inst.stop!(fx("k-evc-gone"), { resource: "evc" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    });
    expect(directGets).toBe(2);
    await expect(inst.stop!(fx("k-evc-gone-2"), { resource: "evc" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    });
    expect(directGets).toBe(2);
  });

  test("a retried allocate whose sandbox exists but never becomes exec-ready is OutcomeUnknown, never a second POST /sandbox", async () => {
    let posts = 0;
    let probes = 0;
    const existing = { ...sandbox("sb-existing", "box-1", "started"), labels: { "sw.instance": INSTANCE, "sw.name": "box-1", "sw.attempt": "k-alloc-1" } };
    const inst = await configure(
      async (dest, req) => {
        if (dest === "daytona-api") {
          if (req.method === "GET" && req.path.startsWith("/operations/")) return mkResp(404, {});
          if (req.method === "GET" && req.path === "/sandbox") return mkResp(200, { items: [existing] });
          if (req.method === "GET" && req.path === "/sandbox/sb-existing") return mkResp(200, existing);
          if (req.method === "POST" && req.path === "/sandbox") {
            posts++;
            return mkResp(409, { message: "sandbox box-1 already exists" });
          }
          return mkResp(404, {});
        }
        if (req.method === "POST" && TOOLBOX.test(req.path)) {
          probes++;
          return mkResp(200, { exitCode: 1, result: "toolbox agent not listening" });
        }
        return mkResp(404, {});
      },
      { guestExecReadyTimeoutMs: 60 },
    );

    let failed: unknown;
    try {
      await inst.allocate!(fx("k-alloc-1"), { name: "box-1", spec: {} });
    } catch (err) {
      failed = err;
    }
    // The sandbox this key created exists: its readiness is unproven, so the outcome is
    // unknown. Falling through to another create would duplicate it or misreport a 409.
    expect(failed).toBeInstanceOf(OutcomeUnknown);
    expect((failed as Error).message).toContain("guest exec channel on box-1 did not become ready");
    expect(posts).toBe(0);
    expect(probes).toBeGreaterThan(0);
  });
});

describe("provider-daytona concurrent exec isolation", () => {
  const EXECS = 6;

  function fetchNet(mock: Awaited<ReturnType<typeof startMockDaytona>>, seen?: string[]) {
    return async (dest: string, req: Req): Promise<HttpResponse> => {
      if (seen && req.json?.command !== undefined) seen.push(req.json.command);
      const base = dest === "daytona-api" ? mock.apiBase : mock.toolboxBase;
      const resp = await fetch(`${base}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(req.headers ?? {}),
        },
        body: req.json !== undefined ? JSON.stringify(req.json) : undefined,
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      const buf = new Uint8Array(await resp.arrayBuffer());
      return {
        status: resp.status,
        headers: [],
        body: buf,
        text: () => Buffer.from(buf).toString("utf8"),
        json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
        header: (name: string) => resp.headers.get(name) ?? undefined,
      };
    };
  }

  async function waitFor(done: () => boolean, what: string): Promise<void> {
    const deadline = Date.now() + 20_000;
    while (!done()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  }

  // Fable-6 finding 1: one workspace.read.v1 call for six files answered with other files'
  // bytes in 20 of 20 calls. Every exec of one Operation carries the same attempt key, and
  // the capture files were named from that key alone.
  test("six simultaneous execs under ONE attempt key each return their own stdout, stderr and status", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-concurrent-"));
    const mock = await startMockDaytona(dir, 0, { initialState: "started" });
    try {
      const seen: string[] = [];
      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
        pollIntervalMs: 5,
        // All six must be in flight at once for the gate below to open.
        maxConcurrentExecPerSandbox: EXECS,
        maxConcurrentExecGlobal: EXECS,
      });
      const inst = await app.spec.configure({ size: "small" }, { instance: INSTANCE, clock, net: { http: fetchNet(mock, seen) } as unknown as Net });
      await inst.allocate!(fx("k-conc-alloc"), { name: "conc", spec: {} });

      for (let round = 0; round < 5; round++) {
        // Each command writes its own bytes, then holds its capture open until all six have
        // written: the overlap is forced, not left to timing.
        const gate = join(dir, `gate-${round}`);
        const ready = (i: number) => join(dir, `ready-${round}-${i}`);
        seen.length = 0;
        const sinks = Array.from({ length: EXECS }, () => collect());
        const runs = sinks.map((sink, i) =>
          inst.run!(
            // One Operation: the same key for every exec, as a batched read sends them.
            fx(`k-conc-run-${round}`),
            {
              machine: "conc",
              argv: [
                "sh",
                "-c",
                `printf 'out-${round}-${i}-%s\\n' "$(printf '%0${200 + i}d' 0)"; printf 'err-${round}-${i}\\n' >&2; ` +
                  `: > '${ready(i)}'; while [ ! -e '${gate}' ]; do sleep 0.01; done; printf 'tail-${i}\\n'; exit ${10 + i}`,
              ],
              dir: "home",
              timeoutMs: 30_000,
              timeoutRaw: "PT30S",
            },
            sink.output,
          ),
        );
        await waitFor(() => Array.from({ length: EXECS }, (_, i) => existsSync(ready(i))).every(Boolean), "six execs in flight");
        writeFileSync(gate, "");
        const results = await Promise.all(runs);

        for (let i = 0; i < EXECS; i++) {
          expect(results[i]).toEqual({ kind: "exited", status: 10 + i });
          expect(sinks[i]!.out.join("")).toBe(`out-${round}-${i}-${"0".repeat(200 + i)}\ntail-${i}\n`);
          expect(sinks[i]!.err.join("")).toBe(`err-${round}-${i}\n`);
        }
        // No two execs were given the same capture directory, and none is left behind.
        const dirs = seen.flatMap((c) => c.match(/\/tmp\/sw-run-[0-9a-f]{24}/)?.[0] ?? []);
        expect(dirs).toHaveLength(EXECS);
        expect(new Set(dirs).size).toBe(EXECS);
        for (const d of dirs) expect(existsSync(d)).toBe(false);
      }
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  test("the capture directory comes from a fresh nonce, never from the attempt key", () => {
    const a = buildSplitStreamCommand("true");
    const b = buildSplitStreamCommand("true");
    const dirOf = (c: string) => c.match(/mkdir -m 700 (\S+)/)?.[1];
    expect(dirOf(a)).toMatch(/^\/tmp\/sw-run-[0-9a-f]{24}$/);
    expect(dirOf(a)).not.toBe(dirOf(b));
    expect(buildSplitStreamCommand("echo hi", "0123456789abcdef")).toContain(`${SPLIT_STREAM_DIR_PREFIX}0123456789abcdef/out`);
    for (const bad of ["", "abc", "../etc", "0123456789abcdeg", "0123 4567", "$(id)aaaaaaaa"]) {
      expect(() => buildSplitStreamCommand("true", bad)).toThrow(RangeError);
    }
  });

  // Neon review finding 1: `(command)` around a command that starts with `(` made `((`, which
  // bash reads as arithmetic. /bin/sh is bash on Fedora and RHEL images.
  test("a command that starts with a subshell or ends in a comment runs under dash, bash and busybox ash", () => {
    const shells = [["dash"], ["bash", "--norc", "--noprofile"], ["busybox", "sh"]].filter((argv) => Bun.which(argv[0]!) !== null);
    expect(shells.map((argv) => argv[0])).toContain("bash");
    const { BASH_ENV: _bashEnv, ENV: _shEnv, SSH_CLIENT: _sc, SSH_CONNECTION: _sconn, ...cleanEnv } = process.env;
    for (const argv of shells) {
      for (const [command, out, err, status] of [
        ["(echo sub; echo warn >&2; exit 3)", "sub\n", "warn\n", 3],
        ["echo hi # a comment that must not swallow the closing parenthesis", "hi\n", "", 0],
      ] as const) {
        const proc = Bun.spawnSync([...argv, "-c", buildSplitStreamCommand(command)], { env: cleanEnv });
        const merged = proc.stdout.toString();
        const decode = (marker: string) => Buffer.from(merged.match(new RegExp(`${marker}=([A-Za-z0-9+/=]*)`))![1]!, "base64").toString("utf8");
        expect([argv[0], proc.exitCode, decode("__SW_OUT__"), decode("__SW_ERR__"), proc.stderr.toString()]).toEqual([argv[0], status, out, err, ""]);
      }
    }
  });

  test("an existing capture directory is refused with exit 125 on stderr, and its contents are left alone", async () => {
    const nonce = `${Date.now().toString(16).padStart(12, "0")}${"ab".repeat(6)}`;
    const taken = `${SPLIT_STREAM_DIR_PREFIX}${nonce}`;
    mkdirSync(taken);
    try {
      writeFileSync(join(taken, "out"), "someone else's bytes");
      const proc = Bun.spawnSync(["sh", "-c", buildSplitStreamCommand("echo must-not-run", nonce)]);
      expect(proc.exitCode).toBe(125);
      const merged = proc.stdout.toString();
      expect(merged).toContain("__SW_OUT__=\n");
      const err = Buffer.from(merged.match(/__SW_ERR__=([A-Za-z0-9+/=]*)/)![1]!, "base64").toString("utf8");
      expect(err).toBe(`forge-daytona: cannot create the private capture directory ${taken}\n`);
      expect(readFileSync(join(taken, "out"), "utf8")).toBe("someone else's bytes");
    } finally {
      rmSync(taken, { recursive: true, force: true });
    }
  });
});
