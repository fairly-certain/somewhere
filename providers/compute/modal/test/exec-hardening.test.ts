import { describe, expect, test } from "bun:test";
import {
  NetError,
  OutcomeUnknown,
  ProviderFailure,
  Reason,
  Refusal,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createModalProvider, type ModalProviderOptions } from "../src/provider.ts";

const INSTANCE = "modal-h";
const clock = { now: () => new Date("2026-12-05T00:00:00Z"), isManual: () => false };

function mkResp(status: number, body: unknown, headers: Array<[string, string]> = []): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers,
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => body as T,
    header: (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1],
  };
}

interface ExecCall {
  path: string;
  json: { argv?: string[]; stdin_b64?: string };
}

function sandbox(id: string, name: string, state: "running" | "stopped" = "running") {
  return { id, modal_id: id, name, state, generation: 1, memory_mib: 1024, labels: { "sw.instance": INSTANCE }, tunnels: {} };
}

const execCx = (key: string) => ({
  attempt: { operation: key, restart: 0, fence: 1 },
  key,
  daemon: {},
  capability: "exec",
  signal: new AbortController().signal,
  metadata: {},
});

const output = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };

async function configure(options: ModalProviderOptions, net: Net) {
  const app = createModalProvider({ base: "https://acme--forge-modal-bridge-api.modal.run", ...options });
  return app.spec.configure({ size: "small" }, { instance: INSTANCE, clock, net });
}

function runVerb(inst: Awaited<ReturnType<typeof configure>>, machine: string, key: string, stdin?: Uint8Array) {
  return inst.run!(
    execCx(key),
    { machine, argv: ["true"], dir: "home", ...(stdin ? { stdin } : {}), timeoutMs: 30_000, timeoutRaw: "PT30S" },
    output,
  );
}

function execBody(exitCode: number, stderr = ""): HttpResponse {
  return mkResp(200, {
    exitCode,
    stdout_b64: "",
    stderr_b64: Buffer.from(stderr).toString("base64"),
  });
}

function execProbeCount(calls: ExecCall[]): number {
  return calls.filter((c) => c.json.argv?.[2] === "/bin/true").length;
}

describe("provider-modal exec hardening: concurrency", () => {
  test("caps in-flight execs per sandbox and across the instance", async () => {
    let globalActive = 0;
    let globalPeak = 0;
    const perBoxActive = new Map<string, number>();
    const perBoxPeak = new Map<string, number>();

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          return mkResp(200, {
            sandboxes: [sandbox("sb-1", "m1"), sandbox("sb-2", "m2"), sandbox("sb-3", "m3")],
          });
        }
        const m = /^\/v1\/sandboxes\/([^/]+)\/exec$/.exec(req.path);
        if (req.method === "POST" && m) {
          const id = m[1]!;
          globalActive++;
          globalPeak = Math.max(globalPeak, globalActive);
          const cur = (perBoxActive.get(id) ?? 0) + 1;
          perBoxActive.set(id, cur);
          perBoxPeak.set(id, Math.max(perBoxPeak.get(id) ?? 0, cur));
          try {
            await new Promise((resolve) => setTimeout(resolve, 25));
            return execBody(0);
          } finally {
            globalActive--;
            perBoxActive.set(id, perBoxActive.get(id)! - 1);
          }
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure(
      { maxConcurrentExecGlobal: 3, maxConcurrentExecPerSandbox: 2, execSemaphoreWaitMs: 5_000 },
      net,
    );

    // Six execs on one sandbox: the per-sandbox bound is respected.
    const singleBox = await Promise.all(Array.from({ length: 6 }, (_, i) => runVerb(inst, "m1", `k-sb-${i}`)));
    expect(singleBox.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(perBoxPeak.get("sb-1")).toBe(2);

    // Six execs across three sandboxes: the global bound is respected.
    globalPeak = 0;
    perBoxPeak.clear();
    const multiBox = await Promise.all([
      runVerb(inst, "m1", "k-g-1"),
      runVerb(inst, "m1", "k-g-2"),
      runVerb(inst, "m2", "k-g-3"),
      runVerb(inst, "m2", "k-g-4"),
      runVerb(inst, "m3", "k-g-5"),
      runVerb(inst, "m3", "k-g-6"),
    ]);
    expect(multiBox.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
    expect(globalPeak).toBe(3);
    expect(Math.max(...perBoxPeak.values())).toBeLessThanOrEqual(2);
  });

  test("saturation refuses with SW_PROVIDER_RATE_LIMITED naming the machine instead of hanging", async () => {
    let releaseBlocker!: () => void;
    const blocker = new Promise<void>((resolve) => {
      releaseBlocker = resolve;
    });

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          return mkResp(200, { sandboxes: [sandbox("sb-sat", "m-sat")] });
        }
        await blocker;
        return execBody(0);
      },
    } as unknown as Net;

    const inst = await configure(
      { maxConcurrentExecGlobal: 4, maxConcurrentExecPerSandbox: 1, execSemaphoreWaitMs: 40 },
      net,
    );

    const first = runVerb(inst, "m-sat", "k-hold");
    await new Promise((resolve) => setTimeout(resolve, 10));

    let caught: unknown;
    const started = Date.now();
    try {
      await runVerb(inst, "m-sat", "k-blocked");
    } catch (err) {
      caught = err;
    } finally {
      releaseBlocker();
    }
    await first;

    expect(Date.now() - started).toBeGreaterThanOrEqual(30);
    expect(caught).toBeInstanceOf(Refusal);
    const refusal = caught as Refusal;
    expect(refusal.reason).toBe(SW_PROVIDER_RATE_LIMITED);
    expect(refusal.action).toBe("exec");
    expect(refusal.resource).toBe("m-sat");
    expect(refusal.message).toContain("Modal exec concurrency limit reached for m-sat (1 in-flight per sandbox)");
  });

  test("releases permits after upstream HTTP 500s and thrown transport errors", async () => {
    let mode: "ok" | "http500" | "throw" = "ok";

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          return mkResp(200, { sandboxes: [sandbox("sb-err", "m-err")] });
        }
        if (mode === "http500") return mkResp(500, { detail: "transient 500" });
        if (mode === "throw") throw new Error("socket reset");
        return execBody(0);
      },
    } as unknown as Net;

    const inst = await configure(
      { maxConcurrentExecGlobal: 2, maxConcurrentExecPerSandbox: 1, execSemaphoreWaitMs: 5_000 },
      net,
    );

    mode = "http500";
    const failed = await Promise.allSettled([runVerb(inst, "m-err", "k-500-1"), runVerb(inst, "m-err", "k-500-2")]);
    expect(failed.every((r) => r.status === "rejected")).toBe(true);
    expect(failed[0]!.status === "rejected" && failed[0]!.reason).toBeInstanceOf(OutcomeUnknown);

    mode = "throw";
    const thrown = await Promise.allSettled([runVerb(inst, "m-err", "k-throw-1"), runVerb(inst, "m-err", "k-throw-2")]);
    expect(thrown.every((r) => r.status === "rejected")).toBe(true);
    expect(thrown[0]!.status === "rejected" && thrown[0]!.reason).toBeInstanceOf(OutcomeUnknown);

    // The sole per-sandbox permit is free again, so both follow-up execs land promptly.
    mode = "ok";
    const afterErrors = await Promise.all([runVerb(inst, "m-err", "k-ok-1"), runVerb(inst, "m-err", "k-ok-2")]);
    expect(afterErrors.every((r) => r.kind === "exited" && r.status === 0)).toBe(true);
  });
});

describe("provider-modal exec hardening: readiness probing", () => {
  test("allocate reports running only after a /bin/true probe exits 0", async () => {
    const probes: ExecCall[] = [];
    const net = {
      async http(_dest: string, req: { method: string; path: string; json?: ExecCall["json"] }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return mkResp(404, { revision: 1 });
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) return mkResp(200, { sandboxes: [] });
        if (req.method === "POST" && req.path === "/v1/sandboxes") return mkResp(201, sandbox("sb-a", "m1"));
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-a/exec") {
          probes.push({ path: req.path, json: req.json ?? {} });
          return execBody(0);
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyPollMs: 1, enableOperationsLedger: true }, net);
    const alloc = await inst.allocate!(
      { ...execCx("k-alloc"), capability: "create" },
      { name: "m1", spec: {} },
    );

    expect(alloc.resource.state).toEqual({ kind: "running" });
    expect(probes).toHaveLength(1);
    expect(probes[0]!.json.argv).toEqual(["sh", "-c", "/bin/true"]);
    expect(probes[0]!.json.stdin_b64).toBeUndefined();
  });

  test("an Idempotent-Replayed create still probes, so a retry after a failed probe is not reported running unproven", async () => {
    let probes = 0;
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return mkResp(404, { revision: 1 });
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) return mkResp(200, { sandboxes: [] });
        if (req.method === "POST" && req.path === "/v1/sandboxes") {
          return mkResp(201, sandbox("sb-r", "m1"), [["Idempotent-Replayed", "true"]]);
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-r/exec") {
          probes++;
          return execBody(0);
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyPollMs: 1, enableOperationsLedger: true }, net);
    const alloc = await inst.allocate!({ ...execCx("k-replayed"), capability: "create" }, { name: "m1", spec: {} });
    expect(alloc.repeated).toBe(true);
    expect(probes).toBe(1);
  });

  test("a retried allocate that finds its sandbox by attempt key probes before reporting running", async () => {
    let probes = 0;
    let posts = 0;
    let ready = false;
    const listed = { ...sandbox("sb-att", "m1"), labels: { "sw.instance": INSTANCE, "sw.attempt": "k-retry" } };
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return mkResp(404, { revision: 1 });
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) return mkResp(200, { sandboxes: [listed] });
        if (req.method === "POST" && req.path === "/v1/sandboxes") {
          posts++;
          return mkResp(409, { detail: "m1 already exists" });
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-att/exec") {
          probes++;
          return ready ? execBody(0) : execBody(1, "exec agent not up");
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyPollMs: 1, guestExecReadyTimeoutMs: 40 }, net);
    const alloc = () => inst.allocate!({ ...execCx("k-retry"), capability: "create" }, { name: "m1", spec: {} });

    // Not ready: the retry is an unknown outcome, not an unproven "running".
    let failed: unknown;
    try {
      await alloc();
    } catch (err) {
      failed = err;
    }
    expect(failed).toBeInstanceOf(OutcomeUnknown);
    expect(probes).toBeGreaterThan(0);

    ready = true;
    const before = probes;
    const receipt = await alloc();
    expect(receipt.repeated).toBe(true);
    expect(receipt.resource.state).toEqual({ kind: "running" });
    expect(probes).toBe(before + 1);
    expect(posts).toBe(0);
  });

  test("start retries a failing probe until it succeeds", async () => {
    const probes: ExecCall[] = [];
    let attempt = 0;
    const net = {
      async http(_dest: string, req: { method: string; path: string; json?: ExecCall["json"] }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return mkResp(404, { revision: 1 });
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          return mkResp(200, { sandboxes: [sandbox("sb-a", "m1")] });
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-a/start") {
          return mkResp(200, { sandbox: sandbox("sb-a", "m1"), changed: true });
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-a/exec") {
          probes.push({ path: req.path, json: req.json ?? {} });
          attempt++;
          return attempt < 3 ? execBody(1, "agent not listening") : execBody(0);
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyPollMs: 1, guestExecReadyTimeoutMs: 2_000 }, net);
    const started = await inst.start!(
      { ...execCx("k-start"), capability: "start" },
      { resource: "m1" },
    );

    expect(started.resource.state).toEqual({ kind: "running" });
    expect(probes).toHaveLength(3);
    expect(execProbeCount(probes)).toBe(3);
  });

  test("a probe that never succeeds ends in OutcomeUnknown within the configured budget", async () => {
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return mkResp(404, { revision: 1 });
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) return mkResp(200, { sandboxes: [] });
        if (req.method === "POST" && req.path === "/v1/sandboxes") return mkResp(201, sandbox("sb-slow", "m-slow"));
        return mkResp(500, { detail: "guest agent not ready" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyTimeoutMs: 80, guestExecReadyPollMs: 5 }, net);
    const started = Date.now();
    let caught: unknown;
    try {
      await inst.allocate!({ ...execCx("k-slow"), capability: "create" }, { name: "m-slow", spec: {} });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(OutcomeUnknown);
    expect((caught as Error).message).toContain("guest exec channel on m-slow did not become ready within");
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("sends no probe for a non-running result or an idempotent replay", async () => {
    let probes = 0;
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) {
          if (req.path.endsWith(encodeURIComponent("k-replay:start"))) {
            return mkResp(200, {
              key: "k-replay:start",
              method: "POST",
              path: "/v1/sandboxes/sb-a/start",
              status: 200,
              response: { sandbox: sandbox("sb-a", "m1"), changed: true },
            });
          }
          return mkResp(404, { revision: 1 });
        }
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) return mkResp(200, { sandboxes: [] });
        if (req.method === "POST" && req.path === "/v1/sandboxes") return mkResp(201, sandbox("sb-stop", "m-stop", "stopped"));
        if (req.method === "POST" && req.path.endsWith("/exec")) {
          probes++;
          return execBody(0);
        }
        return mkResp(404, { detail: "unhandled" });
      },
    } as unknown as Net;

    const inst = await configure({ guestExecReadyPollMs: 1, enableOperationsLedger: true }, net);

    const alloc = await inst.allocate!(
      { ...execCx("k-stopped"), capability: "create" },
      { name: "m-stop", spec: {} },
    );
    expect(alloc.resource.state).toEqual({ kind: "stopped" });

    const repeated = await inst.start!(
      { ...execCx("k-replay"), capability: "start" },
      { resource: "m1" },
    );
    expect(repeated.repeated).toBe(true);
    expect(repeated.resource.state).toEqual({ kind: "running" });
    expect(probes).toBe(0);
  });
});

describe("provider-modal exec hardening: timeout and error mapping", () => {
  const netFor = (handler: () => HttpResponse | never): Net =>
    ({
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          return mkResp(200, { sandboxes: [sandbox("sb-1", "m1")] });
        }
        return handler();
      },
    }) as unknown as Net;

  test("a transport timeout on exec still maps to SW_PROVIDER_TIMEOUT", async () => {
    const inst = await configure(
      {},
      netFor(() => {
        throw new NetError("timeout", "modal", "request timed out", 30_000);
      }),
    );

    let caught: unknown;
    try {
      await runVerb(inst, "m1", "k-timeout");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Refusal);
    const refusal = caught as Refusal;
    expect(refusal.reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect(refusal.action).toBe("exec");
    expect(refusal.resource).toBe("m1");
  });

  test("upstream 401 and 429 still map as before", async () => {
    const inst401 = await configure({}, netFor(() => mkResp(401, { detail: "unauthorized" })));
    let err401: unknown;
    try {
      await runVerb(inst401, "m1", "k-401");
    } catch (err) {
      err401 = err;
    }
    expect(err401).toBeInstanceOf(Refusal);
    expect((err401 as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);

    const inst429 = await configure(
      {},
      netFor(() => mkResp(429, { detail: "rate limited" }, [["Retry-After", "31"]])),
    );
    let err429: unknown;
    try {
      await runVerb(inst429, "m1", "k-429");
    } catch (err) {
      err429 = err;
    }
    expect(err429).toBeInstanceOf(ProviderFailure);
    expect((err429 as ProviderFailure).upstream?.quotaHeaders?.["retry-after"]).toBe("31");
  });

  test("stdin_b64 is still sent unchanged and no guest-side staging is added", async () => {
    const calls: ExecCall[] = [];
    const stdin = new TextEncoder().encode("binary\x00payload\n");
    const inst = await configure(
      {},
      {
        async http(_dest: string, req: { method: string; path: string; json?: ExecCall["json"] }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
            return mkResp(200, { sandboxes: [sandbox("sb-1", "m1")] });
          }
          if (req.method === "POST" && req.path === "/v1/sandboxes/sb-1/exec") {
            calls.push({ path: req.path, json: req.json ?? {} });
            return execBody(0);
          }
          return mkResp(404, { detail: "unhandled" });
        },
      } as unknown as Net,
    );

    const ran = await runVerb(inst, "m1", "k-stdin", stdin);
    expect(ran.kind).toBe("exited");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.json.stdin_b64).toBe(Buffer.from(stdin).toString("base64"));
    expect(calls[0]!.json.argv).toEqual(["sh", "-c", `cd "\${HOME:-.}" && 'true'`]);
  });
});
