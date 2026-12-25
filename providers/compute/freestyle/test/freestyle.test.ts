import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildForgeMetadata,
  deriveAccountScope,
  formatEconomicsSummary,
  OutcomeUnknown,
  Reason,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_REAP_ACTION,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  buildFreestyleFirewall,
  buildFreestyleVmTimeouts,
  createFreestyleProvider,
  decodeFreestyleMetadata,
  DEFAULT_FREESTYLE_BASE,
  encodeFreestyleMetadata,
  FREESTYLE_FREE_POOL_NOTE,
  INLINE_STDIN_MAX_BYTES,
  mapFreestyleState,
  validateFreestyleBaseUrl,
} from "../src/provider.ts";
import { startMockFreestyle, type RunningMockFreestyle } from "./mock-freestyle.ts";

const INSTANCE = "fs-test";
const clock = { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true };
const readCx = () => ({ instance: INSTANCE, clock, signal: new AbortController().signal });
const fx = (key: string, metadata?: Record<string, string>) => ({
  attempt: { operation: key, restart: 0, fence: 1 },
  key,
  daemon: { id: "dmn_fs" },
  capability: "test",
  signal: new AbortController().signal,
  ...(metadata ? { metadata } : {}),
});

function netFor(mock: RunningMockFreestyle): Net {
  return {
    async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
      expect(dest).toBe("freestyle-api");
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
}

function collect(): { output: RunOutputWriter; out: string[]; err: string[]; isTruncated: () => boolean } {
  const out: string[] = [];
  const err: string[] = [];
  let truncated = false;
  const text = (c: string | Uint8Array) => (typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
  return {
    out,
    err,
    isTruncated: () => truncated,
    output: {
      stdout: async (c) => { out.push(text(c)); },
      stderr: async (c) => { err.push(text(c)); },
      truncated: () => { truncated = true; },
    },
  };
}

let tempDir: string | undefined;
let mock: RunningMockFreestyle | undefined;

afterEach(async () => {
  await mock?.close();
  mock = undefined;
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true });
    tempDir = undefined;
  }
});

describe("provider-freestyle", () => {
  test("manifest declares freestyle-api bearer destination, all 8 verbs, validates base URL, and honors SW_FREESTYLE_API_BASE", () => {
    const app = createFreestyleProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-freestyle");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("freestyle");
    expect((manifest.provider as Record<string, unknown>).verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "run",
      "capture",
      "restore",
      "delete",
    ]);
    expect(manifest.destinations).toEqual([
      { name: "freestyle-api", base: DEFAULT_FREESTYLE_BASE, account: "FREESTYLE_API_KEY", credential: "bearer" },
    ]);

    const prevEnv = process.env.SW_FREESTYLE_API_BASE;
    process.env.SW_FREESTYLE_API_BASE = "https://custom.freestyle.internal/";
    try {
      const overridden = createFreestyleProvider().manifest().manifest;
      expect(overridden.destinations).toEqual([
        { name: "freestyle-api", base: "https://custom.freestyle.internal", account: "FREESTYLE_API_KEY", credential: "bearer" },
      ]);
    } finally {
      if (prevEnv === undefined) delete process.env.SW_FREESTYLE_API_BASE;
      else process.env.SW_FREESTYLE_API_BASE = prevEnv;
    }

    // Base URL validation: accepts https:// and loopback http://, rejects non-loopback http, credentials, query, fragment
    expect(validateFreestyleBaseUrl("https://api.freestyle.sh/")).toBe("https://api.freestyle.sh");
    expect(validateFreestyleBaseUrl("http://127.0.0.1:9999")).toBe("http://127.0.0.1:9999");
    for (const bad of [
      "http://api.freestyle.sh",
      "https://user:pass@api.freestyle.sh",
      "https://api.freestyle.sh?foo=bar",
      "https://api.freestyle.sh#frag",
      "not-a-url",
    ]) {
      expect(() => createFreestyleProvider({ base: bad })).toThrow();
    }
  });

  test("maps exact /v5 VmState values and encodes/decodes 63-char metadata losslessly", () => {
    expect(mapFreestyleState("running")).toEqual({ kind: "running" });
    expect(mapFreestyleState("paused")).toEqual({ kind: "stopped" });
    expect(mapFreestyleState("stopped")).toEqual({ kind: "stopped" });
    expect(mapFreestyleState("starting")).toEqual({ kind: "moving", native: "starting" });
    expect(mapFreestyleState("pausing")).toEqual({ kind: "moving", native: "pausing" });

    const scope64 = deriveAccountScope("freestyle", "acct_12345");
    expect(scope64.length).toBe(64);
    const encoded = encodeFreestyleMetadata({
      [SW_META_MANAGED]: "true",
      [SW_META_ACCOUNT_SCOPE]: scope64,
      [SW_META_ATTEMPT]: "a".repeat(80),
    });
    for (const [k, v] of Object.entries(encoded)) {
      expect(k.length).toBeLessThanOrEqual(63);
      expect(v.length).toBeLessThanOrEqual(63);
    }
    expect(decodeFreestyleMetadata(encoded)).toEqual({
      [SW_META_MANAGED]: "true",
      [SW_META_ACCOUNT_SCOPE]: scope64,
      [SW_META_ATTEMPT]: "a".repeat(80),
    });

    const fw = buildFreestyleFirewall([3000, 8080]);
    expect(fw.rules).toEqual([
      { action: "allow", source: {}, destination: { public: true } },
      { action: "allow", source: { public: true }, destination: { port: 3000, protocol: "tcp" } },
      { action: "allow", source: { public: true }, destination: { port: 8080, protocol: "tcp" } },
    ]);
  });

  test("full /v5 lifecycle: allocate + resize -> start -> run (env validation + inline binary stdin) -> preview via /v5/tls -> pause -> snapshot -> restore (new + crash-safe in_place) -> retire -> delete", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-unit-"));
    mock = await startMockFreestyle(tempDir, 0, { defaultCpu: 1, defaultMemoryMiB: 2048 });
    mock.seedVm({ id: "vm-foreign", name: "foreign-vm", state: "paused", metadata: {} });

    const app = createFreestyleProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure(
      { plan: "free", vcpus: 2, memory_mib: 4096, expose_ports: [3000] },
      { instance: INSTANCE, clock, net: netFor(mock) },
    );

    expect(await inst.accountIdentity!(readCx())).toBeUndefined();

    const scope = deriveAccountScope("freestyle", "acct_test");
    const meta = buildForgeMetadata({ attemptKey: "k-alloc", instanceId: INSTANCE, daemon: { id: "dmn_fs" }, accountScope: scope });
    const alloc = await inst.allocate!(fx("k-alloc", { ...meta }) as never, { name: "box-1", spec: {} });
    expect(alloc.resource.name).toBe("box-1");
    expect(alloc.resource.state).toEqual({ kind: "stopped" });
    expect(alloc.resource.memory_mib).toBe(4096); // Post-create /v5/vms/{id}/resize grew memory from 2048 -> 4096
    expect(mock.requests.some((r) => r.method === "POST" && r.path.endsWith("/resize"))).toBe(true);
    expect(alloc.resource.metadata).toMatchObject({
      [SW_META_MANAGED]: "true",
      [SW_META_ATTEMPT]: "k-alloc",
      [SW_META_INSTANCE]: INSTANCE,
      [SW_META_ACCOUNT_SCOPE]: scope,
    });

    // Only owned machines appear in list()
    const inv = await inst.list(readCx(), { names: [] });
    expect(inv.resources.map((r) => r.name)).toEqual(["box-1"]);

    // Start + readiness probe; generation is NOT fabricated on start/stop
    const started = await inst.start!(fx("k-start"), { resource: "box-1" });
    expect(started.changed).toBe(true);
    expect(started.resource.state).toEqual({ kind: "running" });
    expect(started.resource.generation).toBe(alloc.resource.generation);

    // Run split stdout/stderr, env, and exit code via /v5/vms/{id}/exec-await
    const c1 = collect();
    const ran = await inst.run!(
      fx("k-run-1"),
      {
        machine: "box-1",
        argv: ["sh", "-c", "echo FSOUT:$MY_VAR; echo FSERR >&2; exit 7"],
        env: { MY_VAR: "hello-v5" },
        dir: "home",
        timeoutMs: 15_000,
        timeoutRaw: "PT15S",
      },
      c1.output,
    );
    expect(ran).toEqual({ kind: "exited", status: 7 });
    expect(c1.out.join("")).toBe("FSOUT:hello-v5\n");
    expect(c1.err.join("")).toBe("FSERR\n");

    // Invalid POSIX env key is refused BEFORE hitting upstream
    await expect(
      inst.run!(
        fx("k-bad-env"),
        { machine: "box-1", argv: ["true"], env: { "BAD-KEY": "1" }, dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // under_home path validation refuses traversal before sending exec
    await expect(
      inst.run!(
        fx("k-bad-dir"),
        { machine: "box-1", argv: ["pwd"], dir: { under_home: "../etc" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // Binary stdin (196 KiB < 1 MiB) delivered natively via ExecRequest.stdin base64
    const binStdin = new Uint8Array(192 * 1024 + 37).map((_, i) => i % 256);
    const cBin = collect();
    const binRan = await inst.run!(
      fx("k-run-bin"),
      { machine: "box-1", argv: ["wc", "-c"], dir: "home", stdin: binStdin, timeoutMs: 20_000, timeoutRaw: "PT20S" },
      cBin.output,
    );
    expect(binRan).toEqual({ kind: "exited", status: 0 });
    expect(Number(cBin.out.join("").trim())).toBe(binStdin.byteLength);

    // Over 1 MiB it is staged, in chunks as large as one exec's stdin may be.
    const bigStdin = new Uint8Array(3 * 1024 * 1024 + 5).map((_, i) => i % 253);
    const cBig = collect();
    const bigRan = await inst.run!(
      fx("k-run-big"),
      { machine: "box-1", argv: ["wc", "-c"], dir: "home", stdin: bigStdin, timeoutMs: 20_000, timeoutRaw: "PT20S" },
      cBig.output,
    );
    expect(bigRan).toEqual({ kind: "exited", status: 0 });
    expect(Number(cBig.out.join("").trim())).toBe(bigStdin.byteLength);

    // Preview without TLS rule refuses with SW_PROVIDER_ACTION_UNSUPPORTED (never fabricates *.vm.freestyle.sh)
    await expect(inst.preview!(readCx(), "box-1", 3000)).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });

    // Preview with matching /v5/tls rule returns exact domain & token_protected
    mock.seedTlsRule({
      id: "tls-1",
      action: "allow",
      domain: "app.example.com",
      protocol: "http",
      source: { public: true },
      destination: { vmId: alloc.resource.external_id!, port: 3000 },
      forwardAuth: null,
      freestyleAuth: null,
    });
    mock.seedTlsRule({
      id: "tls-2",
      action: "allow",
      domain: "admin.example.com",
      protocol: "http",
      source: { public: true },
      destination: { vmId: alloc.resource.external_id!, port: 8443 },
      forwardAuth: { id: "fa-1" },
      freestyleAuth: null,
    });
    expect(await inst.preview!(readCx(), "box-1", 3000)).toEqual({
      url: "https://app.example.com",
      token_protected: false,
    });
    expect(await inst.preview!(readCx(), "box-1", 8443)).toEqual({
      url: "https://admin.example.com",
      token_protected: true,
    });

    // Stop (pause) -> run returns not_running
    const stopped = await inst.stop!(fx("k-stop"), { resource: "box-1" });
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    expect(stopped.resource.generation).toBe(alloc.resource.generation);
    const notRun = await inst.run!(
      fx("k-not-run"),
      { machine: "box-1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(notRun.kind).toBe("not_running");

    // Capture -> restore into new -> restore in_place
    const cap = await inst.capture!(fx("k-cap"), { resource: "box-1" });
    expect(cap.capture).toStartWith(`${INSTANCE}::snap_`);

    const clone = await inst.restore!(fx("k-res-new"), { capture: cap.capture, into: { new: { name: "box-2", spec: {} } } });
    expect(clone.resource.name).toBe("box-2");
    expect(clone.resource.state).toEqual({ kind: "stopped" });

    const originalId = stopped.resource.id;
    const originalGen = stopped.resource.generation;
    const restoredInPlace = await inst.restore!(fx("k-res-inplace"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-1", generation: originalGen } },
    });
    expect(restoredInPlace.resource.id).toBe(originalId);
    expect(restoredInPlace.resource.external_id).not.toBe(alloc.resource.external_id);
    expect(restoredInPlace.resource.generation).toBe(originalGen + 1);
    expect(restoredInPlace.resource.state).toEqual({ kind: "stopped" });

    // Retire & delete
    await inst.retire!(fx("k-retire"), { capture: cap.capture, resource: "box-1" });
    await inst.delete!(fx("k-del-1"), { id: originalId, generation: restoredInPlace.resource.generation });
    await inst.delete!(fx("k-del-2"), { id: clone.resource.id, generation: clone.resource.generation });
    expect((await inst.list(readCx(), { names: [] })).resources).toEqual([]);
  });

  test("crash-safe restore creates & pauses replacement BEFORE deleting old VM, and retries cleanly after mid-restore crash", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-crash-restore-"));
    mock = await startMockFreestyle(tempDir, 0, { disableOperationsLedger: true, initialState: "running" });

    const app = createFreestyleProvider({ base: mock.baseUrl, disableOperationsLedger: true, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "free" }, { instance: INSTANCE, clock, net: netFor(mock) });

    const alloc = await inst.allocate!(fx("k-alloc") as never, { name: "box-safe", spec: {} });
    await inst.stop!(fx("k-stop"), { resource: "box-safe" });
    const cap = await inst.capture!(fx("k-cap"), { resource: "box-safe" });

    // Track exact order of POST /v5/vms -> POST /v5/vms/{new}/pause -> DELETE /v5/vms/{old}
    const reqStart = mock.requests.length;
    const restored = await inst.restore!(fx("k-res-ip"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-safe", generation: alloc.resource.generation } },
    });
    const trace = mock.requests.slice(reqStart).map((r) => `${r.method} ${r.path}`);
    const createIdx = trace.findIndex((t) => t === "POST /v5/vms");
    const pauseIdx = trace.findIndex((t) => t === `POST /v5/vms/${restored.resource.external_id}/pause`);
    const deleteIdx = trace.findIndex((t) => t === `DELETE /v5/vms/${alloc.resource.external_id}`);
    expect(createIdx).toBeGreaterThan(-1);
    expect(pauseIdx).toBeGreaterThan(createIdx);
    expect(deleteIdx).toBeGreaterThan(pauseIdx);
    expect(restored.resource.state).toEqual({ kind: "stopped" });
    expect(restored.resource.id).toBe(alloc.resource.id);
    expect(restored.resource.generation).toBe(alloc.resource.generation + 1);

    // into.new with initialState: "running" also pauses the newly restored VM before returning
    const clone = await inst.restore!(fx("k-res-new-running"), {
      capture: cap.capture,
      into: { new: { name: "box-new-paused", spec: {} } },
    });
    expect(clone.resource.state).toEqual({ kind: "stopped" });

    // Restoring from missing snapshot refuses BEFORE creating or deleting anything!
    const beforeMissing = mock.listVms().length;
    await expect(
      inst.restore!(fx("k-missing-snap"), {
        capture: `${INSTANCE}::snap_does_not_exist`,
        into: { in_place: { resource: "box-safe", generation: restored.resource.generation } },
      }),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_ABSENT });
    expect(mock.listVms().length).toBe(beforeMissing);
  });

  test("paginates GET /v5/vms beyond 100 VMs using totalCount", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-page-"));
    mock = await startMockFreestyle(tempDir);
    for (let i = 0; i < 125; i++) {
      mock.seedVm({
        id: `vm-p-${i}`,
        name: `vm-${i}`,
        state: "paused",
        metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": `vm-${i}` },
      });
    }
    const app = createFreestyleProvider({ base: mock.baseUrl });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    const page = await inst.list(readCx(), { names: [] });
    expect(page.resources.length).toBe(125);
    expect(mock.requests.filter((r) => r.method === "GET" && r.path === "/v5/vms").length).toBe(2);
  });

  test("sends zero /operations/ probes on production api.freestyle.sh", async () => {
    const seenPaths: string[] = [];
    const mk = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: () => undefined,
      };
    };
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        seenPaths.push(`${req.method} ${req.path}`);
        if (req.path.includes("/operations/")) {
          throw new Error(`unexpected speculative operations probe: ${req.path}`);
        }
        if (req.method === "GET" && req.path.startsWith("/v5/vms")) {
          return mk(200, { vms: [], totalCount: 0, runningCount: 0, startingCount: 0, pausedCount: 0, stoppedCount: 0 });
        }
        if (req.method === "POST" && req.path === "/v5/vms") {
          return mk(201, {
            id: "vm-1",
            displayName: "fs-prod",
            state: "paused",
            resources: { cpu: 2, memory: 4096, storage: 20480 },
            createdAt: "2026-12-06T00:00:01Z",
            updatedAt: "2026-12-06T00:00:01Z",
          });
        }
        return mk(404, { code: "NOT_FOUND", message: "not found" });
      },
    } as unknown as Net;

    const app = createFreestyleProvider({ base: DEFAULT_FREESTYLE_BASE });
    const inst = await app.spec.configure({}, { instance: "fs-prod", clock, net });
    const alloc = await inst.allocate!(fx("k-prod") as never, { name: "fs-prod", spec: {} });
    expect(alloc.resource.name).toBe("fs-prod");
    await inst.lookup!(fx("k-prod"), { verb: "allocate", request: { name: "fs-prod", spec: {} } });
    expect(seenPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
  });

  test("economics() defaults to PAYG ($0.13224/h for 2vcpu-4gb) and supports explicit free pool override", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-econ-"));
    mock = await startMockFreestyle(tempDir);
    mock.seedVm({ id: "vm-run-1", name: "r1", state: "running" });
    mock.seedVm({ id: "vm-pause-1", name: "p1", state: "paused" });

    // Default (no plan configured) MUST be payg to prevent silent paid spend!
    const defaultApp = createFreestyleProvider({ base: mock.baseUrl });
    const defaultInst = await defaultApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    const paygEcon = await defaultInst.economics!(readCx());
    expect(paygEcon.billing_model).toBe("payg");
    const tier2 = paygEcon.tiers.find((t) => t.size === "2vcpu-4gb");
    expect(tier2?.running_usd_per_hour).toBeCloseTo(0.13224, 5);
    // Active sandboxes counts runningCount + startingCount (1), NOT paused VMs
    expect(paygEcon.quotas?.active_sandboxes).toEqual({ used: 1, limit: 10, remaining: 9 });

    // Explicit plan: "free"
    const freeInst = await defaultApp.spec.configure({ plan: "free", max_concurrent_vms: 20 }, { instance: INSTANCE, clock, net: netFor(mock) });
    const freeEcon = await freeInst.economics!(readCx());
    expect(freeEcon.billing_model).toBe("included_pool");
    expect(freeEcon.tiers[0]?.running_usd_per_hour).toBe(0);
    expect(freeEcon.quotas?.active_sandboxes).toEqual({ used: 1, limit: 20, remaining: 19 });
    expect(freeEcon.notes).toContain(FREESTYLE_FREE_POOL_NOTE);
    expect(formatEconomicsSummary(freeEcon)).toContain("$0.000/h");

    expect((await defaultInst.checkReady!("api")).holds).toBe(true);
    await expect(defaultInst.checkReady!("bogus")).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
  });

  test("ExecConcurrencyGuard bounds parallel execs and refuses saturation with SW_PROVIDER_RATE_LIMITED", async () => {
    let unblock: () => void = () => {};
    const gate = new Promise<void>((r) => { unblock = r; });
    let execStarted = 0;

    const mk = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: () => undefined,
      };
    };
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v5/vms")) {
          return mk(200, {
            vms: [
              {
                id: "vm-1",
                displayName: "m1",
                state: "running",
                resources: { cpu: 2, memory: 4096, storage: 20480 },
                metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m1" },
                createdAt: "2026-12-06T00:00:01Z",
                updatedAt: "2026-12-06T00:00:01Z",
              },
            ],
            totalCount: 1,
            runningCount: 1,
            startingCount: 0,
            pausedCount: 0,
            stoppedCount: 0,
          });
        }
        if (req.method === "POST" && req.path === "/v5/vms/vm-1/exec-await") {
          execStarted++;
          await gate;
          return mk(200, { statusCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { code: "NOT_FOUND", message: "not found" });
      },
    } as unknown as Net;

    const app = createFreestyleProvider({
      base: DEFAULT_FREESTYLE_BASE,
      maxConcurrentExecPerSandbox: 1,
      maxConcurrentExecGlobal: 2,
      execSemaphoreWaitMs: 30,
    });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });

    const first = inst.run!(fx("k-1"), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output);
    while (execStarted === 0) await new Promise((r) => setTimeout(r, 1));
    await expect(
      inst.run!(fx("k-2"), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toMatchObject({ reason: SW_PROVIDER_RATE_LIMITED });
    unblock();
    expect(await first).toEqual({ kind: "exited", status: 0 });
  });

  test("never retries exec after OutcomeUnknown (5xx or VM_NON_RESPONSIVE), maps statusCode=null to timeout, and throws OutcomeUnknown if VM stays moving past deadline", async () => {
    let execCalls = 0;
    let execMode: "non_responsive" | "not_running" | "timeout_null" | "400" = "non_responsive";
    const mk = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: () => undefined,
      };
    };
    const runningVm = {
      id: "vm-r",
      displayName: "m-run",
      state: "running",
      resources: { cpu: 2, memory: 4096, storage: 20480 },
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run" },
      createdAt: "2026-12-06T00:00:01Z",
      updatedAt: "2026-12-06T00:00:01Z",
    };
    const stuckVm = {
      id: "vm-stuck",
      displayName: "m-stuck",
      state: "starting",
      resources: { cpu: 2, memory: 4096, storage: 20480 },
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-stuck" },
      createdAt: "2026-12-06T00:00:02Z",
      updatedAt: "2026-12-06T00:00:02Z",
    };

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v5/vms?")) {
          return mk(200, { vms: [runningVm, stuckVm], totalCount: 2, runningCount: 1, startingCount: 1, pausedCount: 0, stoppedCount: 0 });
        }
        if (req.method === "GET" && req.path === "/v5/vms/vm-stuck") {
          return mk(200, stuckVm);
        }
        if (req.method === "POST" && req.path === "/v5/vms/vm-r/exec-await") {
          execCalls++;
          if (execMode === "non_responsive") {
            return mk(409, { code: "VM_NON_RESPONSIVE", message: "guest stopped responding" });
          }
          if (execMode === "not_running") {
            return mk(409, { code: "CONFLICT", message: "VM is not running" });
          }
          if (execMode === "timeout_null") {
            return mk(200, { statusCode: null, stdout: "", stderr: "" });
          }
          return mk(400, { code: "BAD_REQUEST", message: "invalid timeoutMs" });
        }
        return mk(404, { code: "NOT_FOUND", message: "not found" });
      },
    } as unknown as Net;

    const app = createFreestyleProvider({ base: DEFAULT_FREESTYLE_BASE, pollIntervalMs: 5, stateWaitTimeoutMs: 25 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });

    // Seed runningCache by running once with timeout_null first (which hits exec-await once)
    execMode = "timeout_null";
    await expect(
      inst.run!(fx("k-to"), { machine: "m-run", argv: ["sleep", "10"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TIMEOUT });

    // Now m-run is in runningCache; VM_NON_RESPONSIVE must throw OutcomeUnknown and NEVER retry exec!
    execCalls = 0;
    execMode = "non_responsive";
    await expect(
      inst.run!(fx("k-nr"), { machine: "m-run", argv: ["touch", "/tmp/x"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(execCalls).toBe(1);

    // 409 CONFLICT (not VM_NON_RESPONSIVE) returns Ran.notRunning
    execMode = "not_running";
    const nr = await inst.run!(fx("k-stopped"), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output);
    expect(nr.kind).toBe("not_running");

    // 400 BAD_REQUEST -> SW_PROVIDER_ACTION_UNSUPPORTED
    execMode = "400";
    await expect(
      inst.run!(fx("k-400"), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // Stuck moving VM on start throws OutcomeUnknown when stateWaitTimeoutMs expires
    await expect(inst.start!(fx("k-stuck"), { resource: "m-stuck" })).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("waitForExecReady retries /bin/true probes before reporting running and fails with OutcomeUnknown on exhaustion", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-ready-"));
    mock = await startMockFreestyle(tempDir, 0, { initialState: "running", execReadyFailures: 2 });

    const okApp = createFreestyleProvider({
      base: mock.baseUrl,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
      guestExecReadyTimeoutMs: 2_000,
    });
    const okInst = await okApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    const alloc = await okInst.allocate!(fx("k-ready") as never, { name: "box-ready", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "running" });

    // Exhaust probe budget -> OutcomeUnknown
    await mock.close();
    mock = await startMockFreestyle(tempDir, 0, { initialState: "running", execReadyFailures: 100 });
    const failApp = createFreestyleProvider({
      base: mock.baseUrl,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
      guestExecReadyTimeoutMs: 40,
    });
    const failInst = await failApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    await expect(failInst.allocate!(fx("k-ready-fail") as never, { name: "box-unready", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("G06, G07, G08: rejects truncated JSON, 5xx on writes, and returns unavailable coverage on list() failures", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });

    const stoppedVm = {
      id: "vm-s",
      displayName: "m-stop",
      state: "paused",
      resources: { cpu: 2, memory: 4096, storage: 20480 },
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-stop", "sw.generation": "1" },
      createdAt: "2026-12-06T00:00:01Z",
      updatedAt: "2026-12-06T00:00:01Z",
    };
    const runningVm = {
      id: "vm-r",
      displayName: "m-run",
      state: "running",
      resources: { cpu: 2, memory: 4096, storage: 20480 },
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run", "sw.generation": "1" },
      createdAt: "2026-12-06T00:00:02Z",
      updatedAt: "2026-12-06T00:00:02Z",
    };

    let listMode: "ok" | "500" | "truncated" | "bad-env" | "throw" = "500";
    let writeMode: "502" | "truncated" = "502";

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v5/vms?")) {
          if (listMode === "throw") throw new Error("socket reset");
          if (listMode === "500") return rawResp(500, '{"code":"INTERNAL_ERROR","message":"outage"}');
          if (listMode === "truncated") return rawResp(200, '{"vms":[');
          if (listMode === "bad-env") return rawResp(200, '{"data":[]}');
          return rawResp(
            200,
            JSON.stringify({ vms: [stoppedVm, runningVm], totalCount: 2, runningCount: 1, startingCount: 0, pausedCount: 1, stoppedCount: 0 }),
          );
        }
        if (req.method === "GET" && req.path.startsWith("/v5/snapshots/snap-1")) {
          return rawResp(200, JSON.stringify({ id: "snap-1", createdAt: "2026-12-06T00:00:01Z", updatedAt: "2026-12-06T00:00:01Z" }));
        }
        if (req.method === "GET" && req.path.startsWith("/v5/snapshots/forge-")) {
          return rawResp(404, '{"code":"NOT_FOUND","message":"not found"}');
        }
        if (writeMode === "502") return rawResp(502, '{"code":"INTERNAL_ERROR","message":"bad gateway"}');
        return rawResp(200, '{"id":"vm-x"');
      },
    } as unknown as Net;

    const app = createFreestyleProvider({ base: DEFAULT_FREESTYLE_BASE, pollIntervalMs: 5 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });

    for (const m of ["throw", "500", "truncated", "bad-env"] as const) {
      listMode = m;
      const page = await inst.list(readCx(), { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }

    listMode = "ok";
    for (const m of ["502", "truncated"] as const) {
      writeMode = m;
      await expect(inst.allocate!(fx(`k-a-${m}`) as never, { name: "m-new", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.delete!(fx(`k-d-${m}`), { id: "vm-s", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.start!(fx(`k-s-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.stop!(fx(`k-p-${m}`), { resource: "m-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(fx(`k-c-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.restore!(fx(`k-r-${m}`), { capture: `${INSTANCE}::snap-1`, into: { new: { name: "m-res", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.retire!(fx(`k-t-${m}`), { capture: `${INSTANCE}::snap-1`, resource: "m-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.run!(fx(`k-e-${m}`), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    expect(INLINE_STDIN_MAX_BYTES).toBe(1024 * 1024);
  });

  test("sends ttlSeconds for reap_action=delete and PAYG lease/safety ceiling, and idleTimeoutSeconds for reap_action=stop", async () => {
    const nowMs = Date.parse("2026-12-06T00:00:00Z");
    expect(
      buildFreestyleVmTimeouts({
        plan: "payg",
        reapAction: "delete",
        ttlSeconds: 600,
        defaultTtlSeconds: 300,
        nowMs,
      }),
    ).toEqual({ ttlSeconds: 600 });

    expect(
      buildFreestyleVmTimeouts({
        plan: "payg",
        reapAction: "stop",
        ttlSeconds: 600,
        defaultTtlSeconds: 300,
        nowMs,
      }),
    ).toEqual({ idleTimeoutSeconds: 600 });

    expect(
      buildFreestyleVmTimeouts({
        plan: "payg",
        leaseUntil: "2026-12-06T00:30:00Z",
        defaultTtlSeconds: 300,
        nowMs,
      }),
    ).toEqual({ ttlSeconds: 1800 });

    expect(
      buildFreestyleVmTimeouts({
        plan: "payg",
        defaultTtlSeconds: 300,
        nowMs,
      }),
    ).toEqual({ ttlSeconds: 300 });

    tempDir = mkdtempSync(join(tmpdir(), "fs-ttl-"));
    mock = await startMockFreestyle(tempDir);
    const app = createFreestyleProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    // reap_action: "delete" -> ttlSeconds set, idleTimeoutSeconds null
    const delAlloc = await inst.allocate!(fx("k-ttl-del") as never, {
      name: "box-del",
      spec: {},
      reap_action: "delete",
      ttl_seconds: 900,
    });
    const delVm = mock.getVm(delAlloc.resource.external_id!)!;
    expect(delVm.ttlSeconds).toBe(900);
    expect(delVm.idleTimeoutSeconds).toBeNull();

    // reap_action: "stop" -> idleTimeoutSeconds set, ttlSeconds null
    const stopAlloc = await inst.allocate!(fx("k-ttl-stop") as never, {
      name: "box-stop",
      spec: {},
      reap_action: "stop",
      ttl_seconds: 720,
    });
    const stopVm = mock.getVm(stopAlloc.resource.external_id!)!;
    expect(stopVm.idleTimeoutSeconds).toBe(720);
    expect(stopVm.ttlSeconds).toBeNull();

    // Default PAYG safety ceiling with lease_until (reap_action omitted) -> ttlSeconds set
    const paygLeaseAlloc = await inst.allocate!(fx("k-ttl-payg") as never, {
      name: "box-payg",
      spec: {},
      lease_until: "2026-12-06T00:20:00Z",
    });
    const paygVm = mock.getVm(paygLeaseAlloc.resource.external_id!)!;
    expect(paygVm.ttlSeconds).toBe(1200);
  });

  test("completes interrupted /resize on allocate and restore replay (both in_place and into.new)", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-resize-replay-"));
    mock = await startMockFreestyle(tempDir, 0, {
      disableOperationsLedger: true,
      defaultCpu: 1,
      defaultMemoryMiB: 2048,
    });
    const app = createFreestyleProvider({
      base: mock.baseUrl,
      disableOperationsLedger: true,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
    });
    const inst = await app.spec.configure(
      { plan: "free", vcpus: 4, memory_mib: 8192 },
      { instance: INSTANCE, clock, net: netFor(mock) },
    );

    // Fail the first /resize during allocate -> OutcomeUnknown, then replay completes /resize!
    mock.injectStatus(502, { code: "INTERNAL_ERROR", message: "resize blip" }, { method: "POST", pathPrefix: "/v5/vms/vm-", count: 1 });
    await expect(
      inst.allocate!(fx("k-alloc-rz") as never, { name: "box-rz", spec: { cpus: 4, memory_mib: 8192 } }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    // VM was created at default 1vCPU / 2048 MiB before /resize failed
    const unresized = mock.listVms().find((v) => v.displayName === "box-rz")!;
    expect(unresized.resources.cpu).toBe(1);
    expect(unresized.resources.memory).toBe(2048);

    // Replay allocate with same attempt key finishes /resize to 4vCPU / 8192 MiB!
    const allocReplay = await inst.allocate!(fx("k-alloc-rz") as never, {
      name: "box-rz",
      spec: { cpus: 4, memory_mib: 8192 },
    });
    expect(allocReplay.repeated).toBe(true);
    expect(allocReplay.resource.memory_mib).toBe(8192);
    expect(mock.getVm(unresized.id)?.resources).toMatchObject({ cpu: 4, memory: 8192 });

    // Capture and test interrupted /resize during restore into.new
    const cap = await inst.capture!(fx("k-cap-rz"), { resource: "box-rz" });
    mock.injectStatus(502, { code: "INTERNAL_ERROR", message: "resize blip" }, { method: "POST", pathPrefix: "/v5/vms/vm-", count: 1 });
    await expect(
      inst.restore!(fx("k-res-new-rz"), { capture: cap.capture, into: { new: { name: "box-rz-clone", spec: { cpus: 2, memory_mib: 4096 } } } }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);

    const newReplay = await inst.restore!(fx("k-res-new-rz"), {
      capture: cap.capture,
      into: { new: { name: "box-rz-clone", spec: { cpus: 2, memory_mib: 4096 } } },
    });
    expect(newReplay.repeated).toBe(true);
    expect(newReplay.resource.memory_mib).toBe(4096);
    expect(mock.getVm(newReplay.resource.external_id!)?.resources).toMatchObject({ cpu: 2, memory: 4096 });

    // Test interrupted /resize during in_place restore (replacement inherits old VM's 4vCPU / 8192 MiB)
    mock.injectStatus(502, { code: "INTERNAL_ERROR", message: "resize blip" }, { method: "POST", pathPrefix: "/v5/vms/vm-", count: 1 });
    await expect(
      inst.restore!(fx("k-res-ip-rz"), {
        capture: cap.capture,
        into: { in_place: { resource: "box-rz", generation: allocReplay.resource.generation } },
      }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);

    const ipReplay = await inst.restore!(fx("k-res-ip-rz"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-rz", generation: allocReplay.resource.generation } },
    });
    expect(ipReplay.repeated).toBe(true);
    expect(ipReplay.resource.memory_mib).toBe(8192);
    expect(mock.getVm(ipReplay.resource.external_id!)?.resources).toMatchObject({ cpu: 4, memory: 8192 });
    // Old VM deleted after replay completed
    expect(mock.getVm(unresized.id)).toBeUndefined();
  });

  test("preserves lease metadata (sw.lease_until, sw.reap_action, ttlSeconds) and /v5/tls rules across in_place restore", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-restore-preserve-"));
    mock = await startMockFreestyle(tempDir, 0, { disableOperationsLedger: true });
    const app = createFreestyleProvider({
      base: mock.baseUrl,
      disableOperationsLedger: true,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
    });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    const leaseUntil = "2026-12-06T01:00:00Z";
    const alloc = await inst.allocate!(fx("k-alloc-pres") as never, {
      name: "box-pres",
      spec: {},
      reap_action: "delete",
      lease_until: leaseUntil,
    });
    const oldVmId = alloc.resource.external_id!;
    expect(mock.getVm(oldVmId)?.ttlSeconds).toBe(3600);

    // Attach two TLS rules to the existing VM (one public, one forwardAuth)
    mock.seedTlsRule({
      id: "tls-old-1",
      action: "allow",
      domain: "web.example.com",
      protocol: "http",
      source: { public: true },
      destination: { vmId: oldVmId, port: 3000 },
      forwardAuth: null,
      freestyleAuth: null,
    });
    mock.seedTlsRule({
      id: "tls-old-2",
      action: "allow",
      domain: "secure.example.com",
      protocol: "http",
      source: { public: true },
      destination: { vmId: oldVmId, port: 8443 },
      forwardAuth: { id: "fa-keep" },
      freestyleAuth: null,
    });

    const cap = await inst.capture!(fx("k-cap-pres"), { resource: "box-pres" });
    const restored = await inst.restore!(fx("k-res-pres"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-pres", generation: alloc.resource.generation } },
    });
    const newVmId = restored.resource.external_id!;
    expect(newVmId).not.toBe(oldVmId);
    expect(mock.getVm(oldVmId)).toBeUndefined();

    // Lease metadata & ttlSeconds propagated to replacement VM
    expect(restored.resource.metadata?.[SW_META_LEASE_UNTIL]).toBe(leaseUntil);
    expect(restored.resource.metadata?.[SW_META_REAP_ACTION]).toBe("delete");
    expect(mock.getVm(newVmId)?.ttlSeconds).toBe(3600);

    // TLS rules re-created on replacement VM and preview() keeps working seamlessly!
    expect(mock.listTlsRules(oldVmId)).toEqual([]);
    expect(mock.listTlsRules(newVmId).length).toBe(2);
    expect(await inst.preview!(readCx(), "box-pres", 3000)).toEqual({
      url: "https://web.example.com",
      token_protected: false,
    });
    expect(await inst.preview!(readCx(), "box-pres", 8443)).toEqual({
      url: "https://secure.example.com",
      token_protected: true,
    });
  });

  test("preserves non-UTF-8 binary stdout/stderr bytes losslessly across JSON exec-await", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-bin-"));
    mock = await startMockFreestyle(tempDir, 0, { disableOperationsLedger: true });
    const app = createFreestyleProvider({
      base: mock.baseUrl,
      disableOperationsLedger: true,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
    });
    const inst = await app.spec.configure({ plan: "free" }, { instance: INSTANCE, clock, net: netFor(mock) });
    await inst.allocate!(fx("k-bin-alloc") as never, { name: "box-bin", spec: {} });
    await inst.start!(fx("k-bin-start"), { resource: "box-bin" });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    const res = await inst.run!(
      fx("k-bin-run"),
      {
        machine: "box-bin",
        argv: ["sh", "-c", "printf '\\377\\000\\001\\002ok'; printf '\\376\\000err' >&2; exit 3"],
        dir: "home",
        timeoutMs: 10_000,
        timeoutRaw: "PT10S",
      },
      {
        stdout: async (chunk) => {
          outChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
        },
        stderr: async (chunk) => {
          errChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
        },
        truncated: () => {},
      },
    );
    expect(res).toEqual({ kind: "exited", status: 3 });
    expect([...Buffer.concat(outChunks)]).toEqual([0xff, 0x00, 0x01, 0x02, 0x6f, 0x6b]);
    expect([...Buffer.concat(errChunks)]).toEqual([0xfe, 0x00, 0x65, 0x72, 0x72]);
  });

  test("refuses in_place restore with OutcomeUnknown when /v5/tls pagination is truncated or returns 404 on a subsequent page", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-tls-trunc-"));
    mock = await startMockFreestyle(tempDir, 0, { disableOperationsLedger: true });
    const app = createFreestyleProvider({
      base: mock.baseUrl,
      disableOperationsLedger: true,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
    });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    const alloc = await inst.allocate!(fx("k-tls-alloc") as never, { name: "box-tls", spec: {} });
    const oldVmId = alloc.resource.external_id!;
    const cap = await inst.capture!(fx("k-tls-cap"), { resource: "box-tls" });

    // Case 1: /v5/tls claims totalCount=5 but returns 0 rules -> incomplete listing -> OutcomeUnknown
    mock.injectStatus(200, { rules: [], totalCount: 5 }, { method: "GET", pathPrefix: "/v5/tls", count: 1 });
    await expect(
      inst.restore!(fx("k-tls-res-1"), {
        capture: cap.capture,
        into: { in_place: { resource: "box-tls", generation: alloc.resource.generation } },
      }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    // Original VM must still exist untouched and no replacement was created
    expect(mock.getVm(oldVmId)).toBeDefined();
    expect(mock.listVms().length).toBe(1);

    // Case 2: Page 0 returns 1 rule with totalCount=2, page 1 returns 404 -> OutcomeUnknown
    mock.injectStatus(
      200,
      {
        rules: [
          {
            id: "tls-p0",
            action: "allow",
            domain: "p0.example.com",
            protocol: "http",
            source: { public: true },
            destination: { vmId: oldVmId, port: 3000 },
          },
        ],
        totalCount: 2,
      },
      { method: "GET", pathPrefix: "/v5/tls", count: 1 },
    );
    mock.injectStatus(404, { code: "NOT_FOUND", message: "page gone" }, { method: "GET", pathPrefix: "/v5/tls", count: 1 });
    await expect(
      inst.restore!(fx("k-tls-res-2"), {
        capture: cap.capture,
        into: { in_place: { resource: "box-tls", generation: alloc.resource.generation } },
      }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(mock.getVm(oldVmId)).toBeDefined();
    expect(mock.listVms().length).toBe(1);
  });
});
