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
  Refusal,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_MANAGED,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createFreestyleProvider,
  DEFAULT_FREESTYLE_BASE,
  FREESTYLE_FREE_POOL_NOTE,
  INLINE_STDIN_MAX_BYTES,
  mapFreestyleState,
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
  test("manifest declares freestyle-api bearer destination, all 8 verbs, and honors SW_FREESTYLE_API_BASE", () => {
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
  });

  test("maps states accurately", () => {
    expect(mapFreestyleState("running")).toEqual({ kind: "running" });
    expect(mapFreestyleState("active")).toEqual({ kind: "running" });
    expect(mapFreestyleState("paused")).toEqual({ kind: "stopped" });
    expect(mapFreestyleState("stopped")).toEqual({ kind: "stopped" });
    expect(mapFreestyleState("creating").kind).toBe("moving");
    expect(mapFreestyleState("error", "oom").kind).toBe("broken");
  });

  test("full lifecycle: allocate -> start -> run (under_home + binary/large stdin) -> stop -> capture -> restore (new + in_place preserving id & bumping generation) -> retire -> delete", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-unit-"));
    mock = await startMockFreestyle(tempDir);
    mock.seedVm({ id: "fsvm-foreign", name: "foreign-vm", state: "stopped", metadata: {} });

    const app = createFreestyleProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "free", vcpus: 2, memory_mib: 4096 }, { instance: INSTANCE, clock, net: netFor(mock) });

    const identity = await inst.accountIdentity!(readCx());
    expect(identity).toEqual({ kind: "freestyle", accountId: "acct_freestyle_mock" });
    const scope = deriveAccountScope(identity!.kind, identity!.accountId);

    const meta = buildForgeMetadata({ attemptKey: "k-alloc", instanceId: INSTANCE, daemon: { id: "dmn_fs" }, accountScope: scope });
    const alloc = await inst.allocate!(fx("k-alloc", { ...meta }) as never, { name: "box-1", spec: {} });
    expect(alloc.resource.name).toBe("box-1");
    expect(alloc.resource.state).toEqual({ kind: "stopped" });
    expect(alloc.resource.metadata).toMatchObject({
      [SW_META_MANAGED]: "true",
      [SW_META_ATTEMPT]: "k-alloc",
      [SW_META_INSTANCE]: INSTANCE,
      [SW_META_ACCOUNT_SCOPE]: scope,
    });

    // Only owned machines appear in list()
    const inv = await inst.list(readCx(), { names: [] });
    expect(inv.resources.map((r) => r.name)).toEqual(["box-1"]);

    // Start + readiness probe
    const started = await inst.start!(fx("k-start"), { resource: "box-1" });
    expect(started.changed).toBe(true);
    expect(started.resource.state).toEqual({ kind: "running" });

    // Run split stdout/stderr & exit code
    const c1 = collect();
    const ran = await inst.run!(
      fx("k-run-1"),
      { machine: "box-1", argv: ["sh", "-c", "echo FSOUT; echo FSERR >&2; exit 7"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
      c1.output,
    );
    expect(ran).toEqual({ kind: "exited", status: 7 });
    expect(c1.out.join("")).toBe("FSOUT\n");
    expect(c1.err.join("")).toBe("FSERR\n");

    // under_home path validation refuses traversal before sending exec
    await expect(
      inst.run!(
        fx("k-bad-dir"),
        { machine: "box-1", argv: ["pwd"], dir: { under_home: "../etc" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // Large binary stdin (> 32 KiB) uses stageStdinVerified + buildStagedStdinRunCommand
    const bigStdin = new Uint8Array(INLINE_STDIN_MAX_BYTES + 4096).map((_, i) => (i * 13 + 7) % 256);
    const cBig = collect();
    const bigRan = await inst.run!(
      fx("k-run-big"),
      { machine: "box-1", argv: ["wc", "-c"], dir: "home", stdin: bigStdin, timeoutMs: 20_000, timeoutRaw: "PT20S" },
      cBig.output,
    );
    expect(bigRan).toEqual({ kind: "exited", status: 0 });
    expect(Number(cBig.out.join("").trim())).toBe(bigStdin.byteLength);

    // Preview URL
    const prev = await inst.preview!(readCx(), "box-1", 3000);
    expect(prev.url).toMatch(/^https:\/\/fsvm-\d+\.vm\.freestyle\.sh$/);
    expect(prev.token_protected).toBe(false);

    // Stop -> run returns not_running
    const stopped = await inst.stop!(fx("k-stop"), { resource: "box-1" });
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    const notRun = await inst.run!(
      fx("k-not-run"),
      { machine: "box-1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(notRun.kind).toBe("not_running");

    // Capture -> restore into new -> restore in_place (disabling operations ledger so upstream creates a brand new VM ID!)
    const cap = await inst.capture!(fx("k-cap"), { resource: "box-1" });
    expect(cap.capture).toStartWith(`${INSTANCE}::fssnap_`);

    const clone = await inst.restore!(fx("k-res-new"), { capture: cap.capture, into: { new: { name: "box-2", spec: {} } } });
    expect(clone.resource.name).toBe("box-2");

    // Disable operations ledger temporarily or verify in_place preserves resource.id even when upstream creates a new VM ID!
    // (In mock-freestyle, preserve_id is only sent when operationsLedgerEnabled is true; let's test BOTH!)
    const originalId = stopped.resource.id;
    const originalGen = stopped.resource.generation;
    const restoredInPlace = await inst.restore!(fx("k-res-inplace"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-1", generation: originalGen } },
    });
    expect(restoredInPlace.resource.id).toBe(originalId);
    expect(restoredInPlace.resource.generation).toBe(originalGen + 1);
    expect(restoredInPlace.resource.state).toEqual({ kind: "stopped" });

    // Retire & delete
    await inst.retire!(fx("k-retire"), { capture: cap.capture, resource: "box-1" });
    await inst.delete!(fx("k-del-1"), { id: originalId, generation: restoredInPlace.resource.generation });
    await inst.delete!(fx("k-del-2"), { id: clone.resource.id, generation: clone.resource.generation });
    const afterInv = await inst.list(readCx(), { names: [] });
    expect(afterInv.resources).toEqual([]);
  });

  test("in_place restore preserves sw.resource_id and increments sw.generation even when upstream replaces VM ID without preserve_id", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-inplace-"));
    mock = await startMockFreestyle(tempDir, 0, { disableOperationsLedger: true });

    const app = createFreestyleProvider({ base: mock.baseUrl, disableOperationsLedger: true, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "free" }, { instance: INSTANCE, clock, net: netFor(mock) });

    const alloc = await inst.allocate!(fx("k-a") as never, { name: "box-ip", spec: {} });
    const cap = await inst.capture!(fx("k-c"), { resource: "box-ip" });

    const restored = await inst.restore!(fx("k-r"), {
      capture: cap.capture,
      into: { in_place: { resource: "box-ip", generation: alloc.resource.generation } },
    });

    // Upstream created a new VM external_id, while Forge resource.id stayed stable and generation incremented
    expect(restored.resource.external_id).not.toBe(alloc.resource.id);
    expect(restored.resource.id).toBe(alloc.resource.id);
    expect(restored.resource.generation).toBe(alloc.resource.generation + 1);
    expect(restored.resource.state).toEqual({ kind: "stopped" });

    // Stale generation is refused on delete
    await expect(inst.delete!(fx("k-del-stale"), { id: alloc.resource.id, generation: alloc.resource.generation })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_CHANGED,
    });

    // Deleting by preserved resource.id and new generation deletes the replacement VM cleanly
    await inst.delete!(fx("k-del-ok"), { id: alloc.resource.id, generation: restored.resource.generation });
    expect((await inst.list(readCx(), { names: [] })).resources).toEqual([]);
  });

  test("accountIdentity returns undefined when /account/v1 is unavailable (never merges tokens onto hostname)", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-acct-"));
    mock = await startMockFreestyle(tempDir, 0, { disableAccountEndpoint: true });
    const app = createFreestyleProvider({ base: mock.baseUrl });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    expect(await inst.accountIdentity!(readCx())).toBeUndefined();
  });

  test("sends zero /operations/ probes on production api.freestyle.sh or when enableOperationsLedger is false", async () => {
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
        if (req.method === "GET" && req.path === "/vms/v1") return mk(200, { vms: [] });
        if (req.method === "POST" && req.path === "/vms/v1") {
          return mk(201, { id: "fsvm-1", name: "fs-prod", state: "stopped", generation: 1 });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createFreestyleProvider({ base: DEFAULT_FREESTYLE_BASE });
    const inst = await app.spec.configure({}, { instance: "fs-prod", clock, net });
    const alloc = await inst.allocate!(fx("k-prod") as never, { name: "fs-prod", spec: {} });
    expect(alloc.resource.name).toBe("fs-prod");
    await inst.lookup!(fx("k-prod"), { verb: "allocate", request: { name: "fs-prod", spec: {} } });
    expect(seenPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
  });

  test("economics() reports Free hard-stop pool by default and supports PAYG override", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "fs-econ-"));
    mock = await startMockFreestyle(tempDir);

    const freeApp = createFreestyleProvider({ base: mock.baseUrl });
    const freeInst = await freeApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    const freeEcon = await freeInst.economics!(readCx());
    expect(freeEcon.billing_model).toBe("included_pool");
    expect(freeEcon.tiers[0]?.running_usd_per_hour).toBe(0);
    expect(freeEcon.tiers[0]?.stopped_usd_per_day).toBe(0);
    expect(freeEcon.quotas?.active_sandboxes).toEqual({ used: 0, limit: 10, remaining: 10 });
    expect(freeEcon.notes).toContain(FREESTYLE_FREE_POOL_NOTE);
    expect(formatEconomicsSummary(freeEcon)).toContain("$0.000/h");

    const paygApp = createFreestyleProvider({ base: mock.baseUrl });
    const paygInst = await paygApp.spec.configure({ plan: "payg", max_concurrent_vms: 50 }, { instance: INSTANCE, clock, net: netFor(mock) });
    const paygEcon = await paygInst.economics!(readCx());
    expect(paygEcon.billing_model).toBe("payg");
    expect(paygEcon.tiers[0]?.running_usd_per_hour).toBeGreaterThan(0);
    expect(paygEcon.quotas?.active_sandboxes?.limit).toBe(50);

    expect((await freeInst.checkReady!("api")).holds).toBe(true);
    await expect(freeInst.checkReady!("bogus")).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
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
        if (req.method === "GET" && req.path === "/vms/v1") {
          return mk(200, { vms: [{ id: "fsvm-1", name: "m1", state: "running", metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m1" } }] });
        }
        if (req.method === "POST" && req.path === "/vms/v1/fsvm-1/exec") {
          execStarted++;
          await gate;
          return mk(200, { exit_code: 0, stdout: "", stderr: "" });
        }
        return mk(404, {});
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

  test("G06, G07, G08: rejects missing exit_code, truncated JSON, 5xx on writes, and returns unavailable coverage on list() failures", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });

    const stoppedVm = { id: "fsvm-s", name: "m-stop", state: "stopped", generation: 1, metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-stop" } };
    const runningVm = { id: "fsvm-r", name: "m-run", state: "running", generation: 1, metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run" } };

    let listMode: "ok" | "500" | "truncated" | "bad-env" | "throw" = "500";
    let writeMode: "502" | "truncated" | "bad-exit" = "502";

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path === "/vms/v1") {
          if (listMode === "throw") throw new Error("socket reset");
          if (listMode === "500") return rawResp(500, '{"error":"outage"}');
          if (listMode === "truncated") return rawResp(200, '{"vms":[');
          if (listMode === "bad-env") return rawResp(200, '{"data":[]}');
          return rawResp(200, JSON.stringify({ vms: [stoppedVm, runningVm] }));
        }
        if (req.method === "GET" && req.path === "/vms/v1/snapshots") {
          return rawResp(200, JSON.stringify({ snapshots: [{ id: "snap-1", status: "ready" }] }));
        }
        if (writeMode === "bad-exit" && req.path.endsWith("/exec")) {
          return rawResp(200, JSON.stringify({ stdout: "", stderr: "", exit_code: null }));
        }
        if (writeMode === "502") return rawResp(502, '{"error":"bad gateway"}');
        return rawResp(200, '{"id":"fsvm-x"');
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
      await expect(inst.delete!(fx(`k-d-${m}`), { id: "fsvm-s", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.start!(fx(`k-s-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.stop!(fx(`k-p-${m}`), { resource: "m-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(fx(`k-c-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.restore!(fx(`k-r-${m}`), { capture: `${INSTANCE}::snap-1`, into: { new: { name: "m-res", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.retire!(fx(`k-t-${m}`), { capture: `${INSTANCE}::snap-1`, resource: "m-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.run!(fx(`k-e-${m}`), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    writeMode = "bad-exit";
    await expect(
      inst.run!(fx("k-e-null"), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });
});
