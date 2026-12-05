import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OutcomeUnknown,
  Reason,
  Refusal,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  AsyncSemaphore,
  createBoatProvider,
  INLINE_STDIN_MAX_BYTES,
  STAGE_STDIN_CHUNK_BYTES,
  STAGE_STDIN_CONCURRENCY,
  SW_PROVIDER_RATE_LIMITED,
} from "../src/provider.ts";
import { startMockBoat } from "./mock-boat.ts";

function mkResp(status: number, body: unknown): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => body as T,
    header: () => undefined,
  };
}

const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };

describe("provider-boat bulk exec hardening", () => {
  test("STAGE_STDIN_CONCURRENCY is bounded at 2 to avoid staging floods", () => {
    expect(STAGE_STDIN_CONCURRENCY).toBe(2);
  });

  test("AsyncSemaphore enforces limit, FIFO handoff, idempotent release, timeout, and abort", async () => {
    const sem = new AsyncSemaphore(2);
    expect(sem.active).toBe(0);
    expect(sem.queued).toBe(0);
    expect(sem.isIdle()).toBe(true);

    const rel1 = await sem.acquire();
    const rel2 = await sem.acquire();
    expect(sem.active).toBe(2);
    expect(sem.isIdle()).toBe(false);

    // Timeout while saturated throws custom error without leaking permits.
    await expect(
      sem.acquire({
        timeoutMs: 25,
        onTimeout: () => new Refusal(SW_PROVIDER_RATE_LIMITED, "saturated"),
      }),
    ).rejects.toMatchObject({ reason: SW_PROVIDER_RATE_LIMITED });
    expect(sem.active).toBe(2);
    expect(sem.queued).toBe(0);

    // Aborted queued waiter is removed cleanly.
    const ac = new AbortController();
    const abortedWait = sem.acquire({ signal: ac.signal });
    expect(sem.queued).toBe(1);
    ac.abort(new Error("cancelled-wait"));
    await expect(abortedWait).rejects.toThrow("cancelled-wait");
    expect(sem.queued).toBe(0);

    // Queued waiter receives permit on release; double release is a no-op.
    let acquired3 = false;
    const wait3 = sem.acquire().then((r) => {
      acquired3 = true;
      return r;
    });
    expect(sem.queued).toBe(1);
    rel1();
    rel1(); // idempotent double release
    const rel3 = await wait3;
    expect(acquired3).toBe(true);
    expect(sem.active).toBe(2);
    expect(sem.queued).toBe(0);

    rel2();
    rel3();
    expect(sem.active).toBe(0);
    expect(sem.queued).toBe(0);
    expect(sem.isIdle()).toBe(true);
  });

  test("exec concurrency semaphores bound per-sandbox & global in-flight commands and release permits on errors", async () => {
    let globalActive = 0;
    let globalPeak = 0;
    const perBoxActive = new Map<string, number>();
    const perBoxPeak = new Map<string, number>();
    let failMode: "none" | "http500" | "throw" = "none";

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [
              { id: "bx_1", name: "m1", state: "running", labels: { "sw.instance": "boat" } },
              { id: "bx_2", name: "m2", state: "running", labels: { "sw.instance": "boat" } },
              { id: "bx_3", name: "m3", state: "running", labels: { "sw.instance": "boat" } },
            ],
          });
        }
        const m = /^\/sandboxes\/([^/]+)\/commands$/.exec(req.path);
        if (req.method === "POST" && m) {
          const id = m[1]!;
          globalActive++;
          globalPeak = Math.max(globalPeak, globalActive);
          const cur = (perBoxActive.get(id) ?? 0) + 1;
          perBoxActive.set(id, cur);
          perBoxPeak.set(id, Math.max(perBoxPeak.get(id) ?? 0, cur));
          try {
            await new Promise((r) => setTimeout(r, 30));
            if (failMode === "http500") {
              return mkResp(500, { error: "boom", message: "transient 500" });
            }
            if (failMode === "throw") {
              throw new Error("socket reset");
            }
            return mkResp(200, { exitCode: 0, stdout: `${id}\n`, stderr: "" });
          } finally {
            globalActive--;
            perBoxActive.set(id, (perBoxActive.get(id) ?? 1) - 1);
          }
        }
        return mkResp(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = createBoatProvider({
      maxConcurrentExecGlobal: 3,
      maxConcurrentExecPerSandbox: 2,
      execSemaphoreWaitMs: 5_000,
    });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });

    const runOne = (machine: string, key: string) =>
      inst.run!(
        { attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine, argv: ["echo", machine], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
        { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
      );

    // 6 concurrent calls on a single sandbox -> capped at per-sandbox limit 2.
    const singleBoxResults = await Promise.all(Array.from({ length: 6 }, (_, i) => runOne("m1", `k-sb-${i}`)));
    expect(singleBoxResults.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(perBoxPeak.get("bx_1")).toBe(2);

    // Reset peaks, fan out 2 calls each across 3 sandboxes (6 total) -> capped at global limit 3.
    globalPeak = 0;
    perBoxPeak.clear();
    const multiBoxResults = await Promise.all([
      runOne("m1", "k-g-1"),
      runOne("m1", "k-g-2"),
      runOne("m2", "k-g-3"),
      runOne("m2", "k-g-4"),
      runOne("m3", "k-g-5"),
      runOne("m3", "k-g-6"),
    ]);
    expect(multiBoxResults.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(globalPeak).toBe(3);
    expect(Math.max(...perBoxPeak.values())).toBeLessThanOrEqual(2);

    // Errors (HTTP 500 and thrown transport errors) release permits cleanly in finally.
    failMode = "http500";
    await Promise.allSettled([runOne("m1", "k-err-1"), runOne("m1", "k-err-2"), runOne("m1", "k-err-3")]);
    failMode = "throw";
    await Promise.allSettled([runOne("m1", "k-err-4"), runOne("m1", "k-err-5")]);
    failMode = "none";
    const afterErrors = await Promise.all([runOne("m1", "k-ok-1"), runOne("m1", "k-ok-2")]);
    expect(afterErrors.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
  });

  test("exec semaphore wait timeout surfaces SW_PROVIDER_RATE_LIMITED instead of hanging", async () => {
    let releaseBlocker!: () => void;
    const blocker = new Promise<void>((resolve) => {
      releaseBlocker = resolve;
    });

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_sat", name: "m-sat", state: "running", labels: { "sw.instance": "boat" } }],
          });
        }
        await blocker;
        return mkResp(200, { exitCode: 0, stdout: "done\n", stderr: "" });
      },
    } as unknown as Net;

    const app = createBoatProvider({
      maxConcurrentExecGlobal: 4,
      maxConcurrentExecPerSandbox: 1,
      execSemaphoreWaitMs: 40,
    });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });

    const runOne = (key: string) =>
      inst.run!(
        { attempt: { operation: `op-${key}`, restart: 0, fence: 1 }, key, daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "m-sat", argv: ["sleep", "1"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
        { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
      );

    const first = runOne("k-hold");
    // Give the first request a tick to occupy the sole per-sandbox permit.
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
    expect((caught as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect((caught as Refusal).message).toContain("m-sat");
    expect((caught as Refusal).message).toContain("1 in-flight per sandbox");
  });

  test("stageLargeStdin() detects corrupted or truncated guest assembly, cleans up temp paths, and never runs user command", async () => {
    for (const mode of ["corrupt", "truncate"] as const) {
      let stagedDirSeen: string | undefined;
      let stagedPathSeen: string | undefined;
      let userCommandExecuted = false;

      const fakeNet = {
        async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
            return mkResp(200, {
              sandboxes: [{ id: `bx_${mode}`, name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
            });
          }
          const cmd = req.json?.command ?? "";
          const dirMatch = cmd.match(/\/tmp\/forge-stdin-[0-9a-f]+\.d/);
          if (dirMatch) stagedDirSeen = dirMatch[0];
          const pathMatch = cmd.match(/\/tmp\/forge-stdin-[0-9a-f]+(?!\.d)/);
          if (pathMatch) stagedPathSeen = pathMatch[0];
          if (cmd.includes("USER_COMMAND_SENTINEL")) {
            userCommandExecuted = true;
          }

          // Simulate a silent guest-side chunk corruption or truncation on part 1.
          let effectiveCmd = cmd;
          if (cmd.includes("/p000001")) {
            if (mode === "corrupt") {
              effectiveCmd = `${cmd} && printf 'X' | dd of=${stagedDirSeen}/p000001 bs=1 seek=0 count=1 conv=notrunc 2>/dev/null`;
            } else {
              effectiveCmd = `printf 'short' > ${stagedDirSeen}/p000001`;
            }
          }

          const proc = Bun.spawnSync(["bash", "-c", effectiveCmd], { stdout: "pipe", stderr: "pipe" });
          return mkResp(200, {
            exitCode: proc.exitCode,
            stdout: proc.stdout.toString(),
            stderr: proc.stderr.toString(),
          });
        },
      } as unknown as Net;

      const app = createBoatProvider();
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      const payload = new Uint8Array(STAGE_STDIN_CHUNK_BYTES * 2 + 100);
      payload.fill(66);

      let caught: unknown;
      try {
        await inst.run!(
          { attempt: { operation: `op-${mode}`, restart: 0, fence: 1 }, key: `k-${mode}-${Date.now()}`, daemon: {}, capability: "exec", signal: new AbortController().signal },
          { machine: "m1", argv: ["echo", "USER_COMMAND_SENTINEL"], dir: "home", stdin: payload, timeoutMs: 60_000, timeoutRaw: "PT60S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        );
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect(userCommandExecuted).toBe(false);
      expect(stagedDirSeen).toBeDefined();
      expect(stagedPathSeen).toBeDefined();
      expect(Bun.spawnSync(["test", "-e", stagedDirSeen!]).exitCode).not.toBe(0);
      expect(Bun.spawnSync(["test", "-e", stagedPathSeen!]).exitCode).not.toBe(0);
    }
  });

  test("stageLargeStdin() rejects mismatched BYTES/SHA stdout even if exitCode is 0 and cleans up", async () => {
    const commands: string[] = [];
    const payload = new Uint8Array(INLINE_STDIN_MAX_BYTES + 512);
    payload.fill(67);

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_badout", name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
          });
        }
        const cmd = req.json?.command ?? "";
        commands.push(cmd);
        if (cmd.includes("LC_ALL=C cat")) {
          return mkResp(200, { exitCode: 0, stdout: "BYTES=12\nSHA=0000000000000000000000000000000000000000000000000000000000000000\n", stderr: "" });
        }
        return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
      },
    } as unknown as Net;

    const app = createBoatProvider();
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    await expect(
      inst.run!(
        { attempt: { operation: "op-badout", restart: 0, fence: 1 }, key: "k-badout", daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "m1", argv: ["cat"], dir: "home", stdin: payload, timeoutMs: 60_000, timeoutRaw: "PT60S" },
        { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });

    // Last command must be the cleanup command removing stagedDir and remotePath.
    expect(commands[commands.length - 1]).toContain("rm -rf");
  });

  test("allocate() and start() retry transient guest-exec probe failures until /bin/true succeeds", async () => {
    let allocProbeCount = 0;
    let startProbeCount = 0;
    const seenProbeKeys: string[] = [];
    const seenProbeCommands: string[] = [];

    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; json?: { command?: string } },
      ): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          return mkResp(404, { error: "not_found" });
        }
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [
              { id: "bx_start", name: "m-start", state: "stopped", generation: 1, labels: { "sw.instance": "boat" } },
            ],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          return mkResp(201, { id: "bx_alloc", name: "m-alloc", state: "running", memoryGB: 4 });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_start/resume") {
          return mkResp(200, { sandbox: { id: "bx_start", name: "m-start", state: "running", generation: 2 }, changed: true });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_alloc/commands") {
          allocProbeCount++;
          seenProbeKeys.push(req.headers?.["Idempotency-Key"] ?? "");
          seenProbeCommands.push(req.json?.command ?? "");
          if (allocProbeCount === 1) return mkResp(503, { error: "starting", message: "guest exec daemon starting" });
          if (allocProbeCount === 2) return mkResp(409, { code: "sandbox_not_ready", state: "running" });
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_start/commands") {
          startProbeCount++;
          seenProbeKeys.push(req.headers?.["Idempotency-Key"] ?? "");
          seenProbeCommands.push(req.json?.command ?? "");
          if (startProbeCount === 1) return mkResp(200, { exitCode: 1, stdout: "", stderr: "exec channel warming" });
          if (startProbeCount === 2) throw new Error("ECONNRESET");
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mkResp(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = createBoatProvider({
      guestExecReadyTimeoutMs: 2_000,
      guestExecReadyPollMs: 10,
      guestExecProbeTimeoutSeconds: 2,
    });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });

    const alloc = await inst.allocate(
      {
        attempt: { operation: "op-alloc-probe", restart: 0, fence: 1 },
        key: "k-alloc-probe",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "m-alloc", spec: { memory_mib: 4096 } },
    );
    expect(alloc.resource.state).toEqual({ kind: "running" });
    expect(allocProbeCount).toBe(3);

    const started = await inst.start(
      {
        attempt: { operation: "op-start-probe", restart: 0, fence: 1 },
        key: "k-start-probe",
        daemon: {},
        capability: "machine.start.v1",
        signal: new AbortController().signal,
      },
      { resource: "m-start", generation: 1 },
    );
    expect(started.resource.state).toEqual({ kind: "running" });
    expect(startProbeCount).toBe(3);

    expect(seenProbeCommands.every((c) => c === "/bin/true")).toBe(true);
    // Every retry must use a distinct Idempotency-Key so Boat never replays a stale failure.
    expect(new Set(seenProbeKeys).size).toBe(seenProbeKeys.length);
  });

  test("allocate() throws OutcomeUnknown when guest exec channel never becomes reachable", async () => {
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, { sandboxes: [] });
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          return mkResp(201, { id: "bx_stuck", name: "m-stuck", state: "running", memoryGB: 4 });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_stuck/commands") {
          return mkResp(503, { error: "exec_unavailable", message: "guest exec daemon not answering" });
        }
        return mkResp(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = createBoatProvider({
      guestExecReadyTimeoutMs: 60,
      guestExecReadyPollMs: 15,
      guestExecProbeTimeoutSeconds: 1,
    });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });

    await expect(
      inst.allocate(
        {
          attempt: { operation: "op-stuck", restart: 0, fence: 1 },
          key: "k-stuck",
          daemon: {},
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
        },
        { name: "m-stuck", spec: { memory_mib: 4096 } },
      ),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("mock-boat handles allocate -> start (with /bin/true readiness probe) -> run cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "boat-probe-mock-"));
    const mock = await startMockBoat(dir, 0);
    try {
      const app = createBoatProvider({ base: mock.baseUrl });
      const realNet = {
        async http(_dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
          const resp = await fetch(`${mock.baseUrl}${req.path}`, {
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
          const hdrs: Array<[string, string]> = [];
          resp.headers.forEach((v, k) => hdrs.push([k, v]));
          return {
            status: resp.status,
            headers: hdrs,
            body: buf,
            text: () => Buffer.from(buf).toString("utf8"),
            json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
            header: (name: string) => resp.headers.get(name) ?? undefined,
          };
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat-mock", clock, net: realNet });
      const alloc = await inst.allocate(
        { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "machine.create.v1", signal: new AbortController().signal, metadata: {} },
        { name: "probe-box", spec: { memory_mib: 4096 } },
      );
      const started = await inst.start(
        { attempt: { operation: "op-2", restart: 0, fence: 1 }, key: "k-2", daemon: {}, capability: "machine.start.v1", signal: new AbortController().signal },
        { resource: alloc.resource.name, generation: alloc.resource.generation },
      );
      expect(started.resource.state).toEqual({ kind: "running" });

      const outs: string[] = [];
      const ran = await inst.run!(
        { attempt: { operation: "op-3", restart: 0, fence: 1 }, key: "k-3", daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "probe-box", argv: ["echo", "hello-ready"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
        { stdout: async (c) => { outs.push(String(c)); }, stderr: async () => {}, truncated: () => {} },
      );
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect(outs.join("").trim()).toBe("hello-ready");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("runDetachedWithStreaming() drains small trailing stdout/stderr slices after rc is written until empty", async () => {
    let pollCount = 0;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_drain", name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
          });
        }
        const cmd = req.json?.command ?? "";
        if (cmd.includes("printf 'RC=")) {
          pollCount++;
          if (pollCount === 1) {
            // rc appears alongside a small (< 64 KiB) stdout slice.
            return mkResp(200, {
              exitCode: 0,
              stdout: `RC=0\nOUT=${Buffer.from("chunk-1\n").toString("base64")}\nERR=\n`,
              stderr: "",
            });
          }
          if (pollCount === 2) {
            // Trailing small bytes flushed right as rc was written.
            return mkResp(200, {
              exitCode: 0,
              stdout: `RC=0\nOUT=${Buffer.from("flushed-tail\n").toString("base64")}\nERR=${Buffer.from("err-tail\n").toString("base64")}\n`,
              stderr: "",
            });
          }
          // Empty slice ends drain loop.
          return mkResp(200, { exitCode: 0, stdout: "RC=0\nOUT=\nERR=\n", stderr: "" });
        }
        return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
      },
    } as unknown as Net;

    const app = createBoatProvider({ longExecThresholdMs: 50, detachedPollIntervalMs: 10 });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    const outs: string[] = [];
    const errs: string[] = [];
    const ran = await inst.run!(
      { attempt: { operation: "op-drain", restart: 0, fence: 1 }, key: "k-drain", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { machine: "m1", argv: ["python3", "train.py"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      {
        stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
        stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
        truncated: () => {},
      },
    );

    expect(ran).toEqual({ kind: "exited", status: 0 });
    expect(pollCount).toBe(3);
    expect(outs.join("")).toBe("chunk-1\nflushed-tail\n");
    expect(errs.join("")).toBe("err-tail\n");
  });

  test("runDetachedWithStreaming() kills, runs final best-effort drain poll, cleans up, and throws SW_PROVIDER_TIMEOUT on timeout", async () => {
    const events: string[] = [];
    let killed = false;
    let cleaned = false;

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_to", name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
          });
        }
        const cmd = req.json?.command ?? "";
        if (cmd.includes("nohup")) {
          events.push("start");
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        if (cmd.includes("kill -TERM")) {
          events.push("kill");
          expect(cmd).not.toContain("rm -rf");
          killed = true;
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        if (cmd.includes("printf 'RC=")) {
          if (killed) {
            events.push("final-drain");
            expect(cleaned).toBe(false);
            return mkResp(200, {
              exitCode: 0,
              stdout: `RC=\nOUT=${Buffer.from("final-stdout-tail\n").toString("base64")}\nERR=${Buffer.from("final-stderr-tail\n").toString("base64")}\n`,
              stderr: "",
            });
          }
          events.push("poll");
          return mkResp(200, {
            exitCode: 0,
            stdout: `RC=\nOUT=${Buffer.from("progress\n").toString("base64")}\nERR=\n`,
            stderr: "",
          });
        }
        if (cmd.includes("rm -rf")) {
          events.push("clean");
          cleaned = true;
          return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mkResp(200, { exitCode: 0, stdout: "", stderr: "" });
      },
    } as unknown as Net;

    const app = createBoatProvider({ longExecThresholdMs: 50, detachedPollIntervalMs: 20 });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    const outs: string[] = [];
    const errs: string[] = [];

    let caught: unknown;
    try {
      await inst.run!(
        { attempt: { operation: "op-timeout", restart: 0, fence: 1 }, key: "k-timeout", daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "m1", argv: ["python3", "slow.py"], dir: "home", timeoutMs: 120, timeoutRaw: "PT1S" },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Refusal);
    expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect(outs.join("")).toContain("progress\n");
    expect(outs.join("")).toContain("final-stdout-tail\n");
    expect(errs.join("")).toContain("final-stderr-tail\n");
    expect(events.slice(-3)).toEqual(["kill", "final-drain", "clean"]);
  });

  test("runDetachedWithStreaming() real bash timeout flushes buffered output on SIGTERM before SW_PROVIDER_TIMEOUT and cleans job dir", async () => {
    let jobDirSeen: string | undefined;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mkResp(200, {
            sandboxes: [{ id: "bx_realto", name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
          });
        }
        const cmd = req.json?.command ?? "";
        const m = cmd.match(/\/tmp\/forge-job-[0-9a-f]+/);
        if (m) jobDirSeen = m[0];
        const proc = Bun.spawnSync(["bash", "-c", cmd], { stdout: "pipe", stderr: "pipe" });
        return mkResp(200, {
          exitCode: proc.exitCode,
          stdout: proc.stdout.toString(),
          stderr: proc.stderr.toString(),
        });
      },
    } as unknown as Net;

    const app = createBoatProvider({ longExecThresholdMs: 50, detachedPollIntervalMs: 50 });
    const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
    const outs: string[] = [];
    const errs: string[] = [];

    let caught: unknown;
    try {
      await inst.run!(
        { attempt: { operation: "op-real-to", restart: 0, fence: 1 }, key: `k-real-to-${Date.now()}`, daemon: {}, capability: "exec", signal: new AbortController().signal },
        {
          machine: "m1",
          argv: [
            "sh",
            "-c",
            "trap 'echo flushed-on-term; echo err-on-term >&2; exit 0' TERM; echo started-ok; while true; do sleep 0.05; done",
          ],
          dir: "home",
          timeoutMs: 600,
          timeoutRaw: "PT1S",
        },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Refusal);
    expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect(outs.join("")).toContain("started-ok");
    expect(outs.join("")).toContain("flushed-on-term");
    expect(errs.join("")).toContain("err-on-term");
    expect(jobDirSeen).toBeDefined();
    expect(Bun.spawnSync(["test", "-e", jobDirSeen!]).exitCode).not.toBe(0);
  });
});
