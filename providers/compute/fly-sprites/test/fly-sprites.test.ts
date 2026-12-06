import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildForgeMetadata,
  deriveAccountScope,
  formatEconomicsSummary,
  NetError,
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
  SpriteStreamID,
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

function collect(): {
  output: RunOutputWriter;
  out: string[];
  err: string[];
  outBytes: Uint8Array[];
  errBytes: Uint8Array[];
} {
  const out: string[] = [];
  const err: string[] = [];
  const outBytes: Uint8Array[] = [];
  const errBytes: Uint8Array[] = [];
  const text = (c: string | Uint8Array) => (typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
  const bytes = (c: string | Uint8Array) => (typeof c === "string" ? new Uint8Array(Buffer.from(c, "utf8")) : new Uint8Array(c));
  return {
    out,
    err,
    outBytes,
    errBytes,
    output: {
      stdout: async (c) => {
        out.push(text(c));
        outBytes.push(bytes(c));
      },
      stderr: async (c) => {
        err.push(text(c));
        errBytes.push(bytes(c));
      },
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
    // Fly Sprites declares inventory, allocate, start, stop, run, and delete end-to-end.
    expect((manifest.provider as Record<string, unknown>).verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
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
    expect(mapSpriteState("error")).toEqual({ kind: "broken", native: "sprite error" });
    expect(mapSpriteState("error", ["sw.desired_state=stopped"], "kernel panic")).toEqual({
      kind: "broken",
      native: "kernel panic",
    });
    expect(mapSpriteState("running", ["sw.desired_state=stopped"])).toEqual({ kind: "stopped" });
    expect(mapSpriteState("warm", ["sw.desired_state=stopped"])).toEqual({ kind: "stopped" });

    const meta = { "sw.managed": "true", "sw.instance": "sp-1", "sw.name": "box", "sw.extra": "a=b=c" };
    const labels = encodeLabelsFromMeta(meta);
    expect(Array.isArray(labels)).toBe(true);
    expect(decodeMetaFromLabels(labels)).toEqual(meta);

    // Binary exec output framing (fallback without SWEXEC envelope)
    const framed = encodeSpritesExecOutput(
      new TextEncoder().encode("hello out\n"),
      new TextEncoder().encode("hello err\n"),
      7,
    );
    expect(decodeSpritesExecOutput(framed, "sp")).toMatchObject({
      exitCode: 7,
      stdout: "hello out\n",
      stderr: "hello err\n",
      timedOut: false,
    });
    expect(() => decodeSpritesExecOutput(new Uint8Array([1, 65, 66]), "sp")).toThrow(OutcomeUnknown);

    // Multi-chunk coalesced [0x01, part1, 0x01, part2, 0x03, 0] with SWEXEC envelope carrying raw \x01\x02\x03\xff\xfe
    const rawBinOut = new Uint8Array([0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x41]);
    const rawBinErr = new Uint8Array([0x01, 0x02, 0x03, 0xff, 0x42]);
    const envStr = `SWEXEC:0:5:${Buffer.from(rawBinOut).toString("base64")}:${Buffer.from(rawBinErr).toString("base64")}:SWEND\n`;
    const envBytes = new TextEncoder().encode(envStr);
    const coalesced = new Uint8Array(
      Buffer.concat([
        new Uint8Array([SpriteStreamID.Stdout]),
        envBytes.subarray(0, 11),
        new Uint8Array([SpriteStreamID.Stdout]),
        envBytes.subarray(11, 23),
        new Uint8Array([SpriteStreamID.Stdout]),
        envBytes.subarray(23),
        new Uint8Array([SpriteStreamID.Exit, 0]),
      ]),
    );
    const decodedCoalesced = decodeSpritesExecOutput(coalesced, "sp");
    expect(decodedCoalesced.exitCode).toBe(5);
    expect(decodedCoalesced.timedOut).toBe(false);
    expect(decodedCoalesced.stdoutBytes).toEqual(rawBinOut);
    expect(decodedCoalesced.stderrBytes).toEqual(rawBinErr);
    expect(decodedCoalesced.stdout).toBe(Buffer.from(rawBinOut).toString("utf8"));
    expect(decodedCoalesced.stderr).toBe(Buffer.from(rawBinErr).toString("utf8"));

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
    expect(alloc.resource.state).toEqual({ kind: "stopped" });
    expect(alloc.resource.actions).toEqual(["start", "stop"]);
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

    // Run on stopped (cold) sprite refuses without waking it
    const notRun = await inst.run!(
      fx("k-run-stopped"),
      { machine: "my-sprite", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(notRun).toEqual({ kind: "not_running", state: { kind: "stopped" } });
    expect(mock.getSprite("my-sprite")?.status).toBe("cold");

    // Start wakes the sprite via PUT labels + POST /exec /bin/true and settles in running
    const started = await inst.start!(fx("k-start-1"), { resource: "my-sprite" });
    expect(started.changed).toBe(true);
    expect(started.repeated).toBe(false);
    expect(started.resource.state).toEqual({ kind: "running" });

    // Delete while running is refused
    await expect(
      inst.delete!(fx("k-del-running"), { id: alloc.resource.id, generation: alloc.resource.generation }),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

    // Run on running sprite uses wrapped binary-safe HTTP POST /v1/sprites/{name}/exec with env query params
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

    // Stop before delete; stop marks sw.desired_state=stopped even while upstream status stays "running"
    const stopped = await inst.stop!(fx("k-stop-1"), { resource: "my-sprite" });
    expect(stopped.changed).toBe(true);
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    expect(mock.getSprite("my-sprite")?.status).toBe("running");

    // Delete cleans up stopped sprite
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
    const runSp = {
      ...coldSp,
      id: "sp-r",
      name: "m-run",
      url: "https://m-run.sprites.app",
      status: "running",
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run", "sw.generation": "1" }),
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
              sprites: [coldSp, runSp],
              has_more: false,
              next_continuation_token: null,
              running: 1,
              warm: 0,
              suspended: 0,
              cold: 1,
              running_limit: 10,
              warm_limit: 10,
              name: "org",
            }),
          );
        }
        if (req.method === "GET" && req.path === "/v1/sprites/m-cold") {
          return rawResp(200, JSON.stringify(coldSp));
        }
        if (req.method === "GET" && req.path === "/v1/sprites/m-run") {
          return rawResp(200, JSON.stringify(runSp));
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
      await expect(inst.start!(fx(`k-s-${m}`), { resource: "m-cold", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.stop!(fx(`k-p-${m}`), { resource: "m-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(fx(`k-c-${m}`), { resource: "m-cold", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.restore!(fx(`k-r-${m}`), { capture: `${INSTANCE}::m-cold:v1`, into: { in_place: { resource: "m-cold", generation: 1 } } }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(
        inst.run!(fx(`k-e-${m}`), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    writeMode = "bad-exit";
    await expect(
      inst.run!(fx("k-e-no-exit"), { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, collect().output),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("start/stop reconcile via labels across restarts, broken status maps to State.broken and allows delete, and run verifies live state/ownership", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-life-"));
    mock = await startMockFlySprites(tempDir, 0, { disableOperationsLedger: true });
    mock.seedSprite({
      id: "sp-foreign",
      name: "foreign-box",
      status: "running",
      labels: ["sw.instance=other-instance", "sw.name=foreign-box"],
    });
    mock.seedSprite({
      id: "sp-err",
      name: "err-box",
      status: "error",
      error: "ext4 mount failed",
      labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "err-box", "sw.generation": "1" }),
    });

    const app = createFlySpritesProvider({
      base: mock.baseUrl,
      disableOperationsLedger: true,
      pollIntervalMs: 5,
      guestExecReadyPollMs: 5,
    });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    // Unowned / missing sprites refused with SW_PROVIDER_TARGET_ABSENT on start and stop
    await expect(inst.start!(fx("k-foreign-start"), { resource: "foreign-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    });
    await expect(inst.stop!(fx("k-foreign-stop"), { resource: "foreign-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    });

    // Broken ("error") sprite maps to State.broken, refuses start/stop, returns not_running on run, and allows delete immediately
    const errInv = await inst.list(readCx(), { names: ["err-box"] });
    expect(errInv.resources[0]?.state).toEqual({ kind: "broken", native: "ext4 mount failed" });
    await expect(inst.start!(fx("k-err-start"), { resource: "err-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });
    await expect(inst.stop!(fx("k-err-stop"), { resource: "err-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });
    const errRun = await inst.run!(
      fx("k-err-run"),
      { machine: "err-box", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(errRun).toEqual({ kind: "not_running", state: { kind: "broken", native: "ext4 mount failed" } });
    await inst.delete!(fx("k-err-del"), { id: "sp-err", generation: 1 });
    expect(mock.getSprite("err-box")).toBeUndefined();

    // Allocate -> start -> lookup across restart -> stop -> lookup across restart
    const alloc = await inst.allocate!(fx("k-alloc") as never, { name: "life-box", spec: {} });
    const restarted = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    const beforeStart = await restarted.lookup!(fx("k-start-op"), { verb: "start", request: { resource: "life-box" } });
    expect(beforeStart.kind).toBe("absent");

    const started = await inst.start!(fx("k-start-op"), { resource: "life-box" });
    expect(started.changed).toBe(true);
    expect(started.resource.state).toEqual({ kind: "running" });

    // Idempotent replay of start returns repeated: true without extra wake
    const startedAgain = await inst.start!(fx("k-start-op"), { resource: "life-box" });
    expect(startedAgain.repeated).toBe(true);
    expect(startedAgain.resource.state).toEqual({ kind: "running" });

    const afterStart = await restarted.lookup!(fx("k-start-op"), { verb: "start", request: { resource: "life-box" } });
    expect(afterStart.kind).toBe("completed");

    const beforeStop = await restarted.lookup!(fx("k-stop-op"), { verb: "stop", request: { resource: "life-box" } });
    expect(beforeStop.kind).toBe("absent");

    const stopped = await inst.stop!(fx("k-stop-op"), { resource: "life-box" });
    expect(stopped.changed).toBe(true);
    expect(stopped.resource.state).toEqual({ kind: "stopped" });

    const afterStop = await restarted.lookup!(fx("k-stop-op"), { verb: "stop", request: { resource: "life-box" } });
    expect(afterStop.kind).toBe("completed");

    // Start again, verify run works, then externally transition to error and then replace with foreign sprite:
    // run() MUST NOT bypass ownership/state checks via stale cache!
    await inst.start!(fx("k-start-2"), { resource: "life-box" });
    const okRun = await inst.run!(
      fx("k-run-ok"),
      { machine: "life-box", argv: ["echo", "hi"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(okRun).toEqual({ kind: "exited", status: 0 });

    // External failure to "error" -> run returns not_running(broken) without executing
    mock.setSpriteStatus("life-box", "error", "vm crashed");
    const crashedRun = await inst.run!(
      fx("k-run-err"),
      { machine: "life-box", argv: ["echo", "nope"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      collect().output,
    );
    expect(crashedRun).toEqual({ kind: "not_running", state: { kind: "broken", native: "vm crashed" } });

    // External replacement with an unowned sprite of the same name -> run refuses TARGET_ABSENT
    mock.deleteSpriteExternally("life-box");
    mock.seedSprite({
      id: "sp-hijack",
      name: "life-box",
      status: "running",
      labels: ["sw.instance=other-instance", "sw.name=life-box"],
    });
    await expect(
      inst.run!(
        fx("k-run-hijack"),
        { machine: "life-box", argv: ["echo", "nope"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_ABSENT });
    expect(alloc.resource.name).toBe("life-box");
  });

  test("exec preserves binary bytes (0x00..0x03, 0xff/0xfe) across multi-chunk coalescing, enforces 1s guest timeout, and maps post-dispatch HTTP timeout to OutcomeUnknown", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "sp-exec-"));
    // Force tiny 12-byte HTTP chunks so every SWEXEC envelope splits across dozens of [0x01, ...] frames!
    mock = await startMockFlySprites(tempDir, 0, { execChunkBytes: 12 });
    const app = createFlySpritesProvider({ base: mock.baseUrl, pollIntervalMs: 5, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: netFor(mock) });

    await inst.allocate!(fx("k-alloc") as never, { name: "bin-box", spec: {} });
    await inst.start!(fx("k-start"), { resource: "bin-box" });

    // Binary stdout & stderr containing NUL, 0x01, 0x02, 0x03, and invalid UTF-8 0xff 0xfe
    const cBin = collect();
    const binRes = await inst.run!(
      fx("k-bin"),
      {
        machine: "bin-box",
        argv: ["sh", "-c", "printf '\\000\\001\\002\\003\\377\\376OK'; printf '\\001\\002\\003\\377ERR' >&2"],
        dir: "home",
        timeoutMs: 10_000,
        timeoutRaw: "PT10S",
      },
      cBin.output,
    );
    expect(binRes).toEqual({ kind: "exited", status: 0 });
    expect(new Uint8Array(Buffer.concat(cBin.outBytes))).toEqual(
      new Uint8Array([0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x4f, 0x4b]),
    );
    expect(new Uint8Array(Buffer.concat(cBin.errBytes))).toEqual(
      new Uint8Array([0x01, 0x02, 0x03, 0xff, 0x45, 0x52, 0x52]),
    );

    // Short 1s command timeout returns SW_PROVIDER_TIMEOUT within ~1-3s
    const t0 = Date.now();
    await expect(
      inst.run!(
        fx("k-short-to"),
        { machine: "bin-box", argv: ["sleep", "10"], dir: "home", timeoutMs: 1_000, timeoutRaw: "PT1S" },
        collect().output,
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TIMEOUT });
    expect(Date.now() - t0).toBeLessThan(4_000);

    // Post-dispatch HTTP transport timeout on POST /v1/sprites/{name}/exec returns OutcomeUnknown
    // and passes timeoutMs = Math.min(300_000, Math.max(5_000, reqTimeoutMs + 5_000))
    let observedExecTimeoutMs: number | undefined;
    const rawResp = (status: number, body: unknown): HttpResponse => {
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
    const timeoutNet = {
      async http(_dest: string, req: { method: string; path: string; timeoutMs?: number }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path === "/v1/sprites/to-box") {
          return rawResp(200, {
            id: "sp-to",
            name: "to-box",
            organization: "org",
            url: "https://to-box.sprites.app",
            url_settings: { auth: "sprite" },
            status: "running",
            labels: encodeLabelsFromMeta({ [SW_META_INSTANCE]: INSTANCE, "sw.name": "to-box" }),
            created_at: "2026-12-06T00:00:01Z",
            updated_at: "2026-12-06T00:00:01Z",
            version: "v1",
            environment_version: "v1",
            last_running_at: null,
            last_warming_at: null,
          });
        }
        if (req.method === "POST" && req.path.startsWith("/v1/sprites/to-box/exec?")) {
          observedExecTimeoutMs = req.timeoutMs;
          throw new NetError("timeout", "sw-broker", "HTTP exec timed out after dispatch", req.timeoutMs, true);
        }
        return rawResp(404, { error: "not found" });
      },
    } as unknown as Net;

    const toInst = await app.spec.configure({ plan: "payg" }, { instance: INSTANCE, clock, net: timeoutNet });
    await expect(
      toInst.run!(
        fx("k-http-to"),
        { machine: "to-box", argv: ["echo", "hi"], dir: "home", timeoutMs: 2_000, timeoutRaw: "PT2S" },
        collect().output,
      ),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(observedExecTimeoutMs).toBe(7_000);
  });
});
