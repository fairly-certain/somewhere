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
  decodeMetaFromLabels,
  decodeSpritesExecOutput,
  DEFAULT_SPRITES_BASE,
  encodeLabelsFromMeta,
  mapSpriteState,
  parseCheckpointNdjson,
  SPRITES_NOTES,
  validateFlySpritesBaseUrl,
} from "../src/provider.ts";
import { encodeSpritesExecOutput, startMockFlySprites, type RunningMockFlySprites } from "./mock-fly-sprites.ts";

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
    async http(
      dest: string,
      req: { method: string; path: string; json?: unknown; body?: Uint8Array | string; headers?: Record<string, string> },
    ): Promise<HttpResponse> {
      expect(dest).toBe("sprites-api");
      const reqBody = req.json !== undefined ? JSON.stringify(req.json) : req.body;
      const resp = await fetch(`${mock.baseUrl}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(req.headers ?? {}),
        },
        body: reqBody as RequestInit["body"],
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
  test("manifest declares sprites-api bearer destination, honest verbs, validates base URL, and honors SW_SPRITES_API_BASE", () => {
    const app = createFlySpritesProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-fly-sprites");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("fly-sprites");
    // Fly Sprites has no /start or /stop, no DELETE checkpoint, and no cross-sprite restore.
    expect((manifest.provider as Record<string, unknown>).verbs).toEqual([
      "inventory",
      "allocate",
      "run",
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

    expect(validateFlySpritesBaseUrl("https://api.sprites.dev/")).toBe("https://api.sprites.dev");
    expect(validateFlySpritesBaseUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    for (const bad of [
      "http://api.sprites.dev",
      "https://user:pass@api.sprites.dev",
      "https://api.sprites.dev?foo=1",
      "https://api.sprites.dev#hash",
      "bad-url",
    ]) {
      expect(() => createFlySpritesProvider({ base: bad })).toThrow();
    }
  });

  test("maps exact /v1 states, encodes/decodes labels: string[], and parses binary exec + NDJSON streams", () => {
    expect(mapSpriteState("running")).toEqual({ kind: "running" });
    expect(mapSpriteState("warm")).toEqual({ kind: "running" });
    expect(mapSpriteState("cold")).toEqual({ kind: "stopped" });
    expect(mapSpriteState("suspended")).toEqual({ kind: "stopped" });
    expect(mapSpriteState("warming")).toEqual({ kind: "moving", native: "warming" });

    const meta = { "sw.managed": "true", "sw.instance": "sp-1", "sw.name": "box", "sw.extra": "a=b=c" };
    const labels = encodeLabelsFromMeta(meta);
    expect(Array.isArray(labels)).toBe(true);
    expect(decodeMetaFromLabels(labels)).toEqual(meta);

    // Binary exec output framing
    const framed = encodeSpritesExecOutput(
      new TextEncoder().encode("hello out\n"),
      new TextEncoder().encode("hello err\n"),
      7,
    );
    expect(decodeSpritesExecOutput(framed, "sp")).toEqual({
      exitCode: 7,
      stdout: "hello out\n",
      stderr: "hello err\n",
    });
    expect(() => decodeSpritesExecOutput(new Uint8Array([1, 65, 66]), "sp")).toThrow(OutcomeUnknown);

    // NDJSON checkpoint stream parsing
    const okStream = [
      JSON.stringify({ type: "info", data: "working", time: "2026-12-06T00:00:00Z" }),
      JSON.stringify({ type: "keepalive", time: "2026-12-06T00:00:01Z" }),
      JSON.stringify({ type: "complete", data: "done", time: "2026-12-06T00:00:02Z" }),
    ].join("\n");
    expect(parseCheckpointNdjson(okStream, "checkpoint", "sp").length).toBe(3);

    // Truncated stream without terminal complete -> OutcomeUnknown
    const truncStream = JSON.stringify({ type: "info", data: "working", time: "2026-12-06T00:00:00Z" });
    expect(() => parseCheckpointNdjson(truncStream, "checkpoint", "sp")).toThrow(OutcomeUnknown);

    // Error terminal event -> Refusal(SW_PROVIDER_FAILED)
    const errStream = JSON.stringify({ type: "error", error: "disk full", time: "2026-12-06T00:00:00Z" });
    expect(() => parseCheckpointNdjson(errStream, "checkpoint", "sp")).toThrow();
  });

  test("full /v1 lifecycle: allocate (labels array) -> run (binary exec, env, large binary stdin) -> preview (url_settings.auth) -> NDJSON checkpoint -> in_place restore persisting generation across restart -> honest refusals -> delete", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-unit-"));
    mock = await startMockFlySprites(tempDir);
    mock.seedSprite({ id: "sp-foreign", name: "foreign-sprite", status: "cold" });

    const app = createFlySpritesProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "payg", cpus: 2, memory_mb: 2048 }, { instance: INSTANCE, clock, net: netFor(mock) });

    // accountIdentity reads organization slug from GET /v1/sprites?max_results=1 (no /v1/account)
    const identity = await inst.accountIdentity!(readCx());
    expect(identity).toEqual({ kind: "fly-sprites", accountId: "fly-sprites-mock-org" });
    const scope = deriveAccountScope(identity!.kind, identity!.accountId);

    const meta = buildForgeMetadata({ attemptKey: "k-alloc", instanceId: INSTANCE, daemon: { id: "dmn_sp" }, accountScope: scope });
    const alloc = await inst.allocate!(fx("k-alloc", { ...meta }) as never, { name: "my-sprite", spec: {} });
    expect(alloc.resource.name).toBe("my-sprite");
    expect(alloc.resource.actions).toEqual([]);
    expect(alloc.resource.address).toBe("https://my-sprite-mock.sprites.app");
    expect(alloc.resource.metadata).toMatchObject({
      [SW_META_MANAGED]: "true",
      [SW_META_ATTEMPT]: "k-alloc",
      [SW_META_INSTANCE]: INSTANCE,
      [SW_META_ACCOUNT_SCOPE]: scope,
    });

    // Only owned sprites appear in list()
    const inv = await inst.list(readCx(), { names: [] });
    expect(inv.resources.map((r) => r.name)).toEqual(["my-sprite"]);

    // Run auto-wakes cold sprite and uses binary-framed HTTP POST /v1/sprites/{name}/exec with env query params
    const c1 = collect();
    const ran = await inst.run!(
      fx("k-run"),
      {
        machine: "my-sprite",
        argv: ["sh", "-c", "echo SPOUT:$SP_ENV; echo SPERR >&2; exit 4"],
        env: { SP_ENV: "ok-v1" },
        dir: "home",
        timeoutMs: 15_000,
        timeoutRaw: "PT15S",
      },
      c1.output,
    );
    expect(ran).toEqual({ kind: "exited", status: 4 });
    expect(c1.out.join("")).toBe("SPOUT:ok-v1\n");
    expect(c1.err.join("")).toBe("SPERR\n");

    // Invalid POSIX env key refused BEFORE upstream call
    await expect(
      inst.run!(
        fx("k-bad-env"),
        { machine: "my-sprite", argv: ["true"], env: { "9BAD": "x" }, dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // under_home path traversal refused BEFORE upstream call
    await expect(
      inst.run!(
        fx("k-bad-dir"),
        { machine: "my-sprite", argv: ["pwd"], dir: { under_home: "/abs/escape" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // Large binary stdin (196 KiB, all byte values 0x00..0xFF) sent directly via raw application/octet-stream body
    const bigStdin = new Uint8Array(192 * 1024 + 37).map((_, i) => i % 256);
    const cBig = collect();
    const bigRan = await inst.run!(
      fx("k-big"),
      { machine: "my-sprite", argv: ["wc", "-c"], dir: "home", stdin: bigStdin, timeoutMs: 20_000, timeoutRaw: "PT20S" },
      cBig.output,
    );
    expect(bigRan).toEqual({ kind: "exited", status: 0 });
    expect(Number(cBig.out.join("").trim())).toBe(bigStdin.byteLength);

    // Preview reads found.url and url_settings.auth ("sprite" -> token_protected: true)
    const prev = await inst.preview!(readCx(), "my-sprite", 8080);
    expect(prev).toEqual({ url: "https://my-sprite-mock.sprites.app", token_protected: true });

    // Public sprite -> token_protected: false; null url -> refused with SW_PROVIDER_ACTION_UNSUPPORTED
    mock.seedSprite({
      name: "pub-sprite",
      url: "https://pub-sprite.sprites.app",
      url_settings: { auth: "public" },
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "pub-sprite" }),
    });
    expect(await inst.preview!(readCx(), "pub-sprite", 8080)).toEqual({
      url: "https://pub-sprite.sprites.app",
      token_protected: false,
    });
    mock.seedSprite({
      name: "nourl-sprite",
      url: null,
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "nourl-sprite" }),
    });
    await expect(inst.preview!(readCx(), "nourl-sprite", 8080)).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });

    // Capture stateful ext4 checkpoint via singular POST /v1/sprites/{name}/checkpoint (NDJSON)
    const cap = await inst.capture!(fx("k-cap"), { resource: "my-sprite" });
    expect(cap.capture).toBe(`${INSTANCE}::my-sprite:v1`);
    expect(mock.requests.some((r) => r.method === "POST" && r.path === "/v1/sprites/my-sprite/checkpoint")).toBe(true);

    // Idempotent repeat capture returns the same checkpoint without creating v2
    const capAgain = await inst.capture!(fx("k-cap"), { resource: "my-sprite" });
    expect(capAgain.repeated).toBe(true);
    expect(capAgain.capture).toBe(cap.capture);
    expect(mock.listCheckpoints("my-sprite").length).toBe(1);

    // Native in-place NDJSON restore persists sw.generation & sw.restore_attempt via PUT /v1/sprites/{name}
    const restoredInPlace = await inst.restore!(fx("k-res-ip"), {
      capture: cap.capture,
      into: { in_place: { resource: "my-sprite", generation: alloc.resource.generation } },
    });
    expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
    expect(restoredInPlace.resource.generation).toBe(alloc.resource.generation + 1);

    // Build a brand new provider instance (simulating restart!) and verify bumped generation & lookup survive!
    const restartedInst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });
    const afterRestart = await restartedInst.list(readCx(), { names: ["my-sprite"] });
    expect(afterRestart.resources[0]?.generation).toBe(alloc.resource.generation + 1);
    const restoreLookup = await restartedInst.lookup!(fx("k-res-ip"), {
      verb: "restore",
      request: { capture: cap.capture, into: { in_place: { resource: "my-sprite", generation: alloc.resource.generation } } },
    });
    expect(restoreLookup.kind).toBe("completed");

    // Honest refusals: into.new and retire are refused BEFORE any side effect
    const countBeforeRefusal = mock.listSprites().length;
    await expect(
      inst.restore!(fx("k-res-new"), { capture: cap.capture, into: { new: { name: "clone-nope", spec: {} } } }),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
    expect(mock.listSprites().length).toBe(countBeforeRefusal);

    await expect(inst.retire!(fx("k-ret"), { capture: cap.capture, resource: "my-sprite" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });

    // Delete cleans up sprite
    await inst.delete!(fx("k-del-1"), { id: restoredInPlace.resource.id, generation: restoredInPlace.resource.generation });
    expect((await inst.list(readCx(), { names: ["my-sprite"] })).resources).toEqual([]);
  });

  test("paginates GET /v1/sprites across continuation_token pages and reads running_limit/warm_limit in economics()", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-page-"));
    mock = await startMockFlySprites(tempDir, 0, { defaultPageSize: 2, runningLimit: 15, warmLimit: 25 });
    for (let i = 0; i < 5; i++) {
      mock.seedSprite({
        name: `sp-${i}`,
        status: i === 0 ? "running" : "cold",
        labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": `sp-${i}` }),
      });
    }
    const app = createFlySpritesProvider({ base: mock.baseUrl });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });
    const page = await inst.list(readCx(), { names: [] });
    expect(page.resources.length).toBe(5);
    expect(mock.requests.filter((r) => r.method === "GET" && r.path === "/v1/sprites").length).toBe(3);

    const econ = await inst.economics!(readCx());
    expect(econ.billing_model).toBe("payg");
    expect(econ.quotas?.active_sandboxes).toEqual({ used: 1, limit: 15, remaining: 14 });
    expect(econ.notes).toContain("warm_limit=25");
    expect(econ.notes).toContain(SPRITES_NOTES);

    const pool = await app.spec.configure({ plan: "included_pool" }, { instance: INSTANCE, clock, net: netFor(mock) });
    const poolEcon = await pool.economics!(readCx());
    expect(poolEcon.billing_model).toBe("included_pool");
    expect(poolEcon.tiers.every((t) => t.running_usd_per_hour === 0 && t.stopped_usd_per_day === 0)).toBe(true);
    expect(formatEconomicsSummary(poolEcon)).toContain("$0.000/h");

    expect((await inst.checkReady!("api")).holds).toBe(true);
    await expect(inst.checkReady!("unknown")).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
  });

  test("sends zero /operations/ or /v1/account probes on production base and never retries exec after OutcomeUnknown", async () => {
    const seenPaths: string[] = [];
    let execCalls = 0;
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
    const spriteObj = {
      id: "sp-1",
      name: "sp-prod",
      organization: "my-org",
      url: "https://sp-prod.sprites.app",
      url_settings: { auth: "sprite" },
      status: "running",
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: "sp-prod-inst", "sw.name": "sp-prod", [SW_META_ATTEMPT]: "k-prod" }),
      created_at: "2026-12-06T00:00:01Z",
      updated_at: "2026-12-06T00:00:01Z",
      version: "v1",
      environment_version: "v1",
      last_running_at: null,
      last_warming_at: null,
    };
    let created = false;
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        seenPaths.push(`${req.method} ${req.path}`);
        if (req.path.includes("/operations/") || req.path === "/v1/account") {
          throw new Error(`unexpected non-existent endpoint probe: ${req.path}`);
        }
        if (req.method === "GET" && req.path.startsWith("/v1/sprites?")) {
          return mk(200, {
            sprites: created ? [spriteObj] : [],
            has_more: false,
            next_continuation_token: null,
            running: created ? 1 : 0,
            warm: 0,
            suspended: 0,
            cold: 0,
            running_limit: 10,
            warm_limit: 10,
            name: null,
            org: null,
          });
        }
        if (req.method === "POST" && req.path === "/v1/sprites") {
          created = true;
          return mk(201, { ...spriteObj, status: "cold" });
        }
        if (req.method === "POST" && req.path.startsWith("/v1/sprites/sp-prod/exec?")) {
          execCalls++;
          return mk(502, { error: "bad gateway" });
        }
        return mk(404, { error: "not found" });
      },
    } as unknown as Net;

    const app = createFlySpritesProvider({ base: DEFAULT_SPRITES_BASE });
    const inst = await app.spec.configure({}, { instance: "sp-prod-inst", clock, net });
    expect(await inst.accountIdentity!(readCx())).toBeUndefined();
    const alloc = await inst.allocate!(fx("k-prod") as never, { name: "sp-prod", spec: {} });
    expect(alloc.resource.name).toBe("sp-prod");
    await inst.lookup!(fx("k-prod"), { verb: "allocate", request: { name: "sp-prod", spec: {} } });
    expect(seenPaths.filter((p) => p.includes("/operations/") || p.includes("/v1/account"))).toEqual([]);

    // sp-prod is in runningCache now; 502 on /exec throws OutcomeUnknown and MUST NOT retry!
    await expect(
      inst.run!(fx("k-exec-502"), { machine: "sp-prod", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(execCalls).toBe(1);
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
        if (req.method === "GET" && req.path.startsWith("/v1/sprites?")) {
          return mk(200, {
            sprites: [
              {
                id: "sp-1",
                name: "m1",
                organization: "org",
                url: "https://m1.sprites.app",
                url_settings: { auth: "sprite" },
                status: "running",
                labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "m1" }),
                created_at: "2026-12-06T00:00:01Z",
                updated_at: "2026-12-06T00:00:01Z",
                version: "v1",
                environment_version: "v1",
                last_running_at: null,
                last_warming_at: null,
              },
            ],
            has_more: false,
            next_continuation_token: null,
            running: 1,
            warm: 0,
            suspended: 0,
            cold: 0,
            running_limit: 10,
            warm_limit: 10,
            name: "org",
          });
        }
        if (req.method === "POST" && req.path.startsWith("/v1/sprites/m1/exec?")) {
          execStarted++;
          await gate;
          const framed = encodeSpritesExecOutput(new Uint8Array(0), new Uint8Array(0), 0);
          return {
            status: 200,
            headers: [["content-type", "application/octet-stream"]],
            body: framed,
            text: () => Buffer.from(framed).toString("utf8"),
            json: <T>() => JSON.parse("{}") as T,
            header: () => undefined,
          };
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

    await mock.close();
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

  test("G06, G07, G08: rejects truncated binary exec frame, truncated JSON, 5xx on writes, and returns unavailable coverage on list() failures", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });

    const coldSp = {
      id: "sp-s",
      name: "m-cold",
      organization: "org",
      url: "https://m-cold.sprites.app",
      url_settings: { auth: "sprite" },
      status: "cold",
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-cold", "sw.generation": "1" }),
      created_at: "2026-12-06T00:00:01Z",
      updated_at: "2026-12-06T00:00:01Z",
      version: "v1",
      environment_version: "v1",
      last_running_at: null,
      last_warming_at: null,
    };

    let listMode: "ok" | "500" | "truncated" | "bad-env" | "throw" = "500";
    let writeMode: "502" | "truncated" | "bad-exit" = "502";

    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/sprites?")) {
          if (listMode === "throw") throw new Error("socket reset");
          if (listMode === "500") return rawResp(500, '{"error":"outage"}');
          if (listMode === "truncated") return rawResp(200, '{"sprites":[');
          if (listMode === "bad-env") return rawResp(200, '{"data":[]}');
          return rawResp(
            200,
            JSON.stringify({
              sprites: [coldSp],
              has_more: false,
              next_continuation_token: null,
              running: 0,
              warm: 0,
              suspended: 0,
              cold: 1,
              running_limit: 10,
              warm_limit: 10,
              name: "org",
            }),
          );
        }
        if (req.method === "GET" && req.path.endsWith("/checkpoints")) {
          return rawResp(200, JSON.stringify([]));
        }
        if (req.method === "GET" && req.path.includes("/checkpoints/")) {
          return rawResp(200, JSON.stringify({ id: "v1", create_time: "2026-12-06T00:00:01Z", is_auto: false }));
        }
        if (writeMode === "bad-exit" && req.path.includes("/exec")) {
          return rawResp(200, "\x01hello without exit frame");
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
      await expect(inst.capture!(fx(`k-c-${m}`), { resource: "m-cold", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.restore!(fx(`k-r-${m}`), { capture: `${INSTANCE}::m-cold:v1`, into: { in_place: { resource: "m-cold", generation: 1 } } }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.run!(fx(`k-e-${m}`), { machine: "m-cold", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    writeMode = "bad-exit";
    await expect(
      inst.run!(fx("k-e-no-exit"), { machine: "m-cold", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });
});
