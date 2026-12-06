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
  SW_META_MANAGED,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createFlySpritesProvider,
  DEFAULT_SPRITES_BASE,
  INLINE_STDIN_MAX_BYTES,
  mapSpriteState,
  SPRITES_NOTES,
} from "../src/provider.ts";
import { startMockFlySprites, type RunningMockFlySprites } from "./mock-fly-sprites.ts";

const INSTANCE = "sprites-test";
const clock = { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true };
const readCx = () => ({ instance: INSTANCE, clock, signal: new AbortController().signal });
const fx = (key: string, metadata?: Record<string, string>) => ({
  attempt: { operation: key, restart: 0, fence: 1 },
  key,
  daemon: { id: "dmn_sp" },
  capability: "test",
  signal: new AbortController().signal,
  ...(metadata ? { metadata } : {}),
});

function netFor(mock: RunningMockFlySprites): Net {
  return {
    async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
      expect(dest).toBe("sprites-api");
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

function collect(): { output: RunOutputWriter; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  const text = (c: string | Uint8Array) => (typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
  return {
    out,
    err,
    output: {
      stdout: async (c) => { out.push(text(c)); },
      stderr: async (c) => { err.push(text(c)); },
      truncated: () => {},
    },
  };
}

let tempDir: string | undefined;
let mock: RunningMockFlySprites | undefined;

afterEach(async () => {
  await mock?.close();
  mock = undefined;
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true });
    tempDir = undefined;
  }
});

describe("provider-fly-sprites", () => {
  test("manifest declares sprites-api bearer destination, all 8 verbs, and honors SW_SPRITES_API_BASE", () => {
    const app = createFlySpritesProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-fly-sprites");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("fly-sprites");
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
      { name: "sprites-api", base: DEFAULT_SPRITES_BASE, account: "SPRITES_TOKEN", credential: "bearer" },
    ]);

    const prevEnv = process.env.SW_SPRITES_API_BASE;
    process.env.SW_SPRITES_API_BASE = "https://sprites.internal.example/";
    try {
      const overridden = createFlySpritesProvider().manifest().manifest;
      expect(overridden.destinations).toEqual([
        { name: "sprites-api", base: "https://sprites.internal.example", account: "SPRITES_TOKEN", credential: "bearer" },
      ]);
    } finally {
      if (prevEnv === undefined) delete process.env.SW_SPRITES_API_BASE;
      else process.env.SW_SPRITES_API_BASE = prevEnv;
    }
  });

  test("maps Fly Sprites states accurately", () => {
    expect(mapSpriteState("running")).toEqual({ kind: "running" });
    expect(mapSpriteState("warm")).toEqual({ kind: "running" });
    expect(mapSpriteState("cold")).toEqual({ kind: "stopped" });
    expect(mapSpriteState("sleeping")).toEqual({ kind: "stopped" });
    expect(mapSpriteState("stopped")).toEqual({ kind: "stopped" });
    expect(mapSpriteState("waking").kind).toBe("moving");
    expect(mapSpriteState("error", "disk").kind).toBe("broken");
  });

  test("full lifecycle: allocate -> start -> run (cmd sh -c, under_home, large binary stdin) -> preview -> stop -> capture -> native in_place restore -> into.new -> retire -> delete", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-unit-"));
    mock = await startMockFlySprites(tempDir);
    mock.seedSprite({ id: "sp-foreign", name: "foreign-sprite", status: "stopped", metadata: {} });

    const app = createFlySpritesProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "payg", cpus: 2, memory_mb: 2048 }, { instance: INSTANCE, clock, net: netFor(mock) });

    const identity = await inst.accountIdentity!(readCx());
    expect(identity).toEqual({ kind: "fly-sprites", accountId: "fly-sprites-mock-org" });
    const scope = deriveAccountScope(identity!.kind, identity!.accountId);

    const meta = buildForgeMetadata({ attemptKey: "k-alloc", instanceId: INSTANCE, daemon: { id: "dmn_sp" }, accountScope: scope });
    const alloc = await inst.allocate!(fx("k-alloc", { ...meta }) as never, { name: "my-sprite", spec: {} });
    expect(alloc.resource.name).toBe("my-sprite");
    expect(alloc.resource.address).toBe("https://my-sprite.sprites.app");
    expect(alloc.resource.metadata).toMatchObject({
      [SW_META_MANAGED]: "true",
      [SW_META_ATTEMPT]: "k-alloc",
      [SW_META_INSTANCE]: INSTANCE,
      [SW_META_ACCOUNT_SCOPE]: scope,
    });

    const inv = await inst.list(readCx(), { names: [] });
    expect(inv.resources.map((r) => r.name)).toEqual(["my-sprite"]);

    const started = await inst.start!(fx("k-start"), { resource: "my-sprite" });
    expect(started.changed).toBe(true);
    expect(started.resource.state).toEqual({ kind: "running" });

    const c1 = collect();
    const ran = await inst.run!(
      fx("k-run"),
      { machine: "my-sprite", argv: ["sh", "-c", "echo SPOUT; echo SPERR >&2; exit 4"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
      c1.output,
    );
    expect(ran).toEqual({ kind: "exited", status: 4 });
    expect(c1.out.join("")).toBe("SPOUT\n");
    expect(c1.err.join("")).toBe("SPERR\n");

    await expect(
      inst.run!(
        fx("k-bad-dir"),
        { machine: "my-sprite", argv: ["pwd"], dir: { under_home: "/abs/escape" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    const bigStdin = new Uint8Array(INLINE_STDIN_MAX_BYTES + 2048).map((_, i) => (i * 11 + 3) % 256);
    const cBig = collect();
    const bigRan = await inst.run!(
      fx("k-big"),
      { machine: "my-sprite", argv: ["wc", "-c"], dir: "home", stdin: bigStdin, timeoutMs: 20_000, timeoutRaw: "PT20S" },
      cBig.output,
    );
    expect(bigRan).toEqual({ kind: "exited", status: 0 });
    expect(Number(cBig.out.join("").trim())).toBe(bigStdin.byteLength);

    const prev = await inst.preview!(readCx(), "my-sprite", 8080);
    expect(prev).toEqual({ url: "https://my-sprite.sprites.app", token_protected: false });

    const stopped = await inst.stop!(fx("k-stop"), { resource: "my-sprite" });
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    const notRun = await inst.run!(
      fx("k-not-run"),
      { machine: "my-sprite", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(notRun.kind).toBe("not_running");

    // Capture stateful ext4 checkpoint
    const cap = await inst.capture!(fx("k-cap"), { resource: "my-sprite" });
    expect(cap.capture).toMatch(/^sprites-test::my-sprite:chk-/);

    // Native in-place checkpoint restore preserves sprite identity (id + external_id) and bumps generation
    const restoredInPlace = await inst.restore!(fx("k-res-ip"), {
      capture: cap.capture,
      into: { in_place: { resource: "my-sprite", generation: stopped.resource.generation } },
    });
    expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
    expect(restoredInPlace.resource.external_id).toBe(alloc.resource.external_id);
    expect(restoredInPlace.resource.generation).toBe(stopped.resource.generation + 1);
    expect(restoredInPlace.resource.state).toEqual({ kind: "stopped" });

    // Restore into a new sprite from checkpoint
    const cloned = await inst.restore!(fx("k-res-new"), {
      capture: cap.capture,
      into: { new: { name: "my-sprite-clone", spec: {} } },
    });
    expect(cloned.resource.name).toBe("my-sprite-clone");
    expect(cloned.resource.address).toBe("https://my-sprite-clone.sprites.app");

    // Retire & delete
    await inst.retire!(fx("k-ret"), { capture: cap.capture, resource: "my-sprite" });
    await inst.delete!(fx("k-del-1"), { id: restoredInPlace.resource.id, generation: restoredInPlace.resource.generation });
    await inst.delete!(fx("k-del-2"), { id: cloned.resource.id, generation: cloned.resource.generation });
    expect((await inst.list(readCx(), { names: [] })).resources).toEqual([]);
  });

  test("accountIdentity returns undefined when /v1/account unavailable and sends zero /operations/ probes on production base", async () => {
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
        if (req.method === "GET" && req.path === "/v1/account") return mk(404, { error: "not found" });
        if (req.method === "GET" && req.path === "/v1/sprites") return mk(200, { sprites: [] });
        if (req.method === "POST" && req.path === "/v1/sprites") {
          return mk(201, { id: "sp-1", name: "sp-prod", status: "stopped", generation: 1 });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createFlySpritesProvider({ base: DEFAULT_SPRITES_BASE });
    const inst = await app.spec.configure({}, { instance: "sp-prod", clock, net });
    expect(await inst.accountIdentity!(readCx())).toBeUndefined();
    const alloc = await inst.allocate!(fx("k-prod") as never, { name: "sp-prod", spec: {} });
    expect(alloc.resource.name).toBe("sp-prod");
    await inst.lookup!(fx("k-prod"), { verb: "allocate", request: { name: "sp-prod", spec: {} } });
    expect(seenPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
  });

  test("economics() supports both payg and included_pool with stopped_usd_per_day=0 and wake notes", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-econ-"));
    mock = await startMockFlySprites(tempDir);

    const app = createFlySpritesProvider({ base: mock.baseUrl });
    const payg = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });
    const paygEcon = await payg.economics!(readCx());
    expect(paygEcon.billing_model).toBe("payg");
    expect(paygEcon.tiers.every((t) => t.stopped_usd_per_day === 0)).toBe(true);
    expect(paygEcon.notes).toContain(SPRITES_NOTES);

    const pool = await app.spec.configure({ plan: "included_pool" }, { instance: INSTANCE, clock, net: netFor(mock) });
    const poolEcon = await pool.economics!(readCx());
    expect(poolEcon.billing_model).toBe("included_pool");
    expect(poolEcon.tiers.every((t) => t.running_usd_per_hour === 0 && t.stopped_usd_per_day === 0)).toBe(true);
    expect(formatEconomicsSummary(poolEcon)).toContain("$0.000/h");

    expect((await payg.checkReady!("api")).holds).toBe(true);
    await expect(payg.checkReady!("unknown")).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
  });

  test("ExecConcurrencyGuard and waitForExecReady enforce concurrency limits and probe readiness", async () => {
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
        if (req.method === "GET" && req.path === "/v1/sprites") {
          return mk(200, { sprites: [{ id: "sp-1", name: "m1", status: "running", metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m1" } }] });
        }
        if (req.method === "POST" && req.path === "/v1/sprites/m1/exec") {
          execStarted++;
          await gate;
          return mk(200, { exit_code: 0, stdout: "", stderr: "" });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const guardApp = createFlySpritesProvider({
      base: DEFAULT_SPRITES_BASE,
      maxConcurrentExecPerSandbox: 1,
      maxConcurrentExecGlobal: 2,
      execSemaphoreWaitMs: 30,
    });
    const guardInst = await guardApp.spec.configure({}, { instance: INSTANCE, clock, net });
    const first = guardInst.run!(fx("k-1"), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output);
    while (execStarted === 0) await new Promise((r) => setTimeout(r, 1));
    await expect(
      guardInst.run!(fx("k-2"), { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toMatchObject({ reason: SW_PROVIDER_RATE_LIMITED });
    unblock();
    expect(await first).toEqual({ kind: "exited", status: 0 });

    tempDir = mkdtempSync(join(tmpdir(), "sp-ready-"));
    mock = await startMockFlySprites(tempDir, 0, { initialState: "running", execReadyFailures: 2 });
    const readyApp = createFlySpritesProvider({
      base: mock.baseUrl,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
      guestExecReadyTimeoutMs: 2_000,
    });
    const readyInst = await readyApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    const alloc = await readyInst.allocate!(fx("k-ready") as never, { name: "sp-ready", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "running" });

    mock = await startMockFlySprites(tempDir, 0, { initialState: "running", execReadyFailures: 100 });
    const failApp = createFlySpritesProvider({
      base: mock.baseUrl,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
      guestExecReadyTimeoutMs: 40,
    });
    const failInst = await failApp.spec.configure({}, { instance: INSTANCE, clock, net: netFor(mock) });
    await expect(failInst.allocate!(fx("k-unready") as never, { name: "sp-unready", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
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

    const stoppedSp = { id: "sp-s", name: "m-stop", status: "stopped", generation: 1, metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-stop" } };
    const runningSp = { id: "sp-r", name: "m-run", status: "running", generation: 1, metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run" } };

    let listMode: "ok" | "500" | "truncated" | "bad-env" | "throw" = "500";
    let writeMode: "502" | "truncated" | "bad-exit" = "502";

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path === "/v1/sprites") {
          if (listMode === "throw") throw new Error("socket reset");
          if (listMode === "500") return rawResp(500, '{"error":"outage"}');
          if (listMode === "truncated") return rawResp(200, '{"sprites":[');
          if (listMode === "bad-env") return rawResp(200, '{"data":[]}');
          return rawResp(200, JSON.stringify({ sprites: [stoppedSp, runningSp] }));
        }
        if (req.method === "GET" && req.path.endsWith("/checkpoints")) {
          return rawResp(200, JSON.stringify({ checkpoints: [{ id: "chk-1", status: "ready" }] }));
        }
        if (writeMode === "bad-exit" && req.path.endsWith("/exec")) {
          return rawResp(200, JSON.stringify({ stdout: "", stderr: "", exit_code: null }));
        }
        if (writeMode === "502") return rawResp(502, '{"error":"bad gateway"}');
        return rawResp(200, '{"name":"m-x"');
      },
    } as unknown as Net;

    const app = createFlySpritesProvider({ base: DEFAULT_SPRITES_BASE, pollIntervalMs: 5 });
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
      await expect(inst.delete!(fx(`k-d-${m}`), { id: "sp-s", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.start!(fx(`k-s-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.stop!(fx(`k-p-${m}`), { resource: "m-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(fx(`k-c-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.restore!(fx(`k-r-${m}`), { capture: `${INSTANCE}::m-stop:chk-1`, into: { new: { name: "m-res", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.retire!(fx(`k-t-${m}`), { capture: `${INSTANCE}::m-stop:chk-1`, resource: "m-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);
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
