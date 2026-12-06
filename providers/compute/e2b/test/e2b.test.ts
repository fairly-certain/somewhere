import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildForgeMetadata,
  deriveAccountScope,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  formatEconomicsSummary,
  OutcomeUnknown,
  ProviderFailure,
  Reason,
  Refusal,
  selectPriceTier,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createE2bProvider,
  DEFAULT_E2B_API_BASE,
  DEFAULT_E2B_ENVD_BASE,
  E2B_TIERS,
  encodeConnectFrame,
  parseConnectProcessFrames,
  sanitizeSandboxForReceipt,
} from "../src/provider.ts";
import { startMockE2b } from "./mock-e2b.ts";

describe("provider-e2b manifest, ConnectRPC framing, and lifecycle", () => {
  test("declares e2b-api and e2b-envd destinations with X-API-Key header and all 8 verbs", () => {
    const app = createE2bProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-e2b");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("e2b");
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
      { name: "e2b-api", base: DEFAULT_E2B_API_BASE, account: "E2B_API_KEY", credential: { header: "X-API-Key" } },
      { name: "e2b-envd", base: DEFAULT_E2B_ENVD_BASE, account: "E2B_API_KEY", credential: { header: "X-API-Key" } },
    ]);
  });

  test("ConnectRPC framing round-trips stdout, stderr, and exitCode cleanly and strips secret tokens", () => {
    const combined = Buffer.concat([
      Buffer.from(encodeConnectFrame({ event: { data: { stdout: Buffer.from("hello\n").toString("base64") } } })),
      Buffer.from(encodeConnectFrame({ event: { data: { stderr: Buffer.from("warn\n").toString("base64") } } })),
      Buffer.from(encodeConnectFrame({ event: { end: { exitCode: 42 } } })),
      Buffer.from(encodeConnectFrame({}, 0x02)),
    ]);
    const parsed = parseConnectProcessFrames(combined);
    expect(parsed.stdout.toString()).toBe("hello\n");
    expect(parsed.stderr.toString()).toBe("warn\n");
    expect(parsed.exitCode).toBe(42);

    const safe = sanitizeSandboxForReceipt({
      sandboxID: "sb1",
      envdAccessToken: "secret-1",
      trafficAccessToken: "secret-2",
    });
    expect(JSON.stringify(safe)).not.toContain("secret-1");
    expect(JSON.stringify(safe)).not.toContain("secret-2");
  });

  test("allocate -> run -> pause(stop) -> resume(start) -> economics", async () => {
    const dir = mkdtempSync(join(tmpdir(), "e2b-unit-"));
    const mock = await startMockE2b(dir);
    try {
      const app = createE2bProvider({ apiBase: mock.apiBase, envdBase: mock.envdBase });
      const realNet = {
        async http(
          dest: string,
          req: { method: string; path: string; json?: unknown; body?: Uint8Array; headers?: Record<string, string> },
        ): Promise<HttpResponse> {
          const base = dest === "e2b-api" ? mock.apiBase : mock.envdBase;
          const resp = await fetch(`${base}${req.path}`, {
            method: req.method,
            headers: {
              "X-API-Key": mock.apiKey,
              ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
              ...(req.headers ?? {}),
            },
            body: req.body !== undefined ? req.body : req.json !== undefined ? JSON.stringify(req.json) : undefined,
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

      const inst = await app.spec.configure(
        { template: "base", expose_ports: [30000] },
        { instance: "e2b-test", clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true }, net: realNet },
      );
      const cx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "test",
        signal: new AbortController().signal,
        metadata: {},
      });

      const alloc = await inst.allocate!(cx("k-alloc"), { name: "m1", spec: {} });
      expect(JSON.stringify(alloc)).not.toContain("envdtok_");
      const started = await inst.start!(cx("k-start0"), { resource: "m1" });
      expect(started.resource.address).toMatch(/^https:\/\/30000-e2b\d+mock\.e2b\.app$/);

      const preview = await inst.preview!(
        {
          instance: "e2b-test",
          clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true },
          signal: new AbortController().signal,
        },
        "m1",
        30000,
      );
      expect(preview.url).toBe(started.resource.address!);
      expect(preview.url).not.toContain("traffic");

      const outs: string[] = [];
      const errs: string[] = [];
      const ran = await inst.run!(
        cx("k-run"),
        { machine: "m1", argv: ["sh", "-c", "echo EOUT; echo EERR >&2; exit 9"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 9 });
      expect(outs.join("")).toBe("EOUT\n");
      expect(errs.join("")).toBe("EERR\n");

      const stopped = await inst.stop!(cx("k-stop"), { resource: "m1" });
      expect(stopped.resource.state).toEqual({ kind: "stopped" });
      const resumed = await inst.start!(cx("k-start"), { resource: "m1" });
      expect(resumed.resource.state).toEqual({ kind: "running" });

      const econ = await inst.economics!({
        instance: "e2b-test",
        clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true },
        signal: new AbortController().signal,
      });
      expect(selectPriceTier(econ, 512)?.running_usd_per_hour).toBe(E2B_TIERS[0]!.rate);
      expect(formatEconomicsSummary(econ, 512)).toContain("$0.109/h");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("stamps canonical forge.* metadata, honors cx.ttlSeconds, derives accountIdentity, filters foreign sandboxes, and recovers via defaultLookupByAttempt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "e2b-std-"));
    const mock = await startMockE2b(dir, 0, { disableOperationsLedger: true, teamId: "team_e2b_42" });
    try {
      mock.seedSandbox({ sandboxID: "e2b-foreign", state: "paused", metadata: {} });
      mock.seedSandbox({
        sandboxID: "e2b-other",
        state: "paused",
        metadata: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "e2b-other", "sw.name": "other-box" },
      });
      mock.seedSandbox({
        sandboxID: "e2b-unmanaged",
        state: "paused",
        metadata: { [SW_META_MANAGED]: "false", [SW_META_INSTANCE]: "e2b-std", "sw.name": "unmanaged-box" },
      });

      const app = createE2bProvider({ apiBase: mock.apiBase, envdBase: mock.envdBase });
      const realNet = {
        async http(
          dest: string,
          req: { method: string; path: string; json?: unknown; body?: Uint8Array; headers?: Record<string, string> },
        ): Promise<HttpResponse> {
          const base = dest === "e2b-api" ? mock.apiBase : mock.envdBase;
          const resp = await fetch(`${base}${req.path}`, {
            method: req.method,
            headers: {
              "X-API-Key": mock.apiKey,
              ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
              ...(req.headers ?? {}),
            },
            body: req.body !== undefined ? req.body : req.json !== undefined ? JSON.stringify(req.json) : undefined,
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

      const inst = await app.spec.configure(
        { template: "base" },
        { instance: "e2b-std", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const readCx = { instance: "e2b-std", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };

      const identity = await inst.accountIdentity!(readCx);
      expect(identity).toEqual({ kind: "e2b", accountId: "team_e2b_42" });
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);
      expect(scope).not.toContain(mock.apiKey);

      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-e2b-alloc",
        instanceId: "e2b-std",
        daemon: { id: "dmn_e2b" },
        accountScope: scope,
        leaseUntil,
        reapAction: "stop",
      });
      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-e1", restart: 0, fence: 1 },
          key: "k-e2b-alloc",
          daemon: { id: "dmn_e2b" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: meta,
          ttlSeconds: 900,
        },
        { name: "e2b-owned", spec: {} },
      );
      expect(mock.getSandbox(alloc.resource.id)?.timeout).toBe(900);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: "k-e2b-alloc",
        [SW_META_OWNER_DAEMON]: "dmn_e2b",
        [SW_META_ACCOUNT_SCOPE]: scope,
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_INSTANCE]: "e2b-std",
      });

      const inv = await inst.list(readCx, { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["e2b-owned"]);
      expect(inv.resources[0]?.metadata).toMatchObject(meta);

      const allocLook = await inst.lookup!(
        { attempt: { operation: "op-e1", restart: 0, fence: 1 }, key: "k-e2b-alloc", daemon: { id: "dmn_e2b" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "e2b-owned", spec: {} } },
      );
      expect(allocLook.kind).toBe("completed");
      const absentLook = await inst.lookup!(
        { attempt: { operation: "op-e-miss", restart: 0, fence: 1 }, key: "k-e2b-miss", daemon: { id: "dmn_e2b" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "missing", spec: {} } },
      );
      expect(absentLook.kind).toBe("absent");

      await inst.delete!(
        { attempt: { operation: "op-e-del", restart: 0, fence: 1 }, key: "k-e2b-del", daemon: { id: "dmn_e2b" }, capability: "test", signal: new AbortController().signal },
        { id: alloc.resource.id, generation: alloc.resource.generation },
      );
      const delLook = await inst.lookup!(
        { attempt: { operation: "op-e-del", restart: 0, fence: 1 }, key: "k-e2b-del", daemon: { id: "dmn_e2b" }, capability: "test", signal: new AbortController().signal },
        { verb: "delete", request: { id: alloc.resource.id, generation: alloc.resource.generation } },
      );
      expect(delLook.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("handles 5xx/truncated writes, 429 Retry-After, inventory envelope errors, paused vs running quotas, configurable concurrency limit, pre-restore DELETE errors, and memory_mib constraints", async () => {
    const rawResp = (status: number, text: string, headers: Array<[string, string]> = []): HttpResponse => ({
      status,
      headers,
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1],
    });

    const pausedSb = {
      sandboxID: "e2b-paused-1",
      state: "paused",
      generation: 1,
      memoryMB: 512,
      metadata: { "sw.instance": "e2b-f", "sw.name": "m-paused" },
    };
    const runningSb = {
      sandboxID: "e2b-run-1",
      state: "running",
      generation: 1,
      memoryMB: 512,
      metadata: { "sw.instance": "e2b-f", "sw.name": "m-run" },
    };

    let mode = "list-bad-envelope";
    let postSandboxesCalls = 0;

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return rawResp(404, '{"message":"not found"}');
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          if (mode === "list-bad-envelope") return rawResp(200, JSON.stringify({ data: [runningSb] }));
          if (mode === "list-truncated") return rawResp(200, '[{"sandboxID":');
          if (mode === "list-500") return rawResp(500, '{"error":"upstream down"}');
          if (mode === "quota") return rawResp(200, JSON.stringify([runningSb, pausedSb, { ...pausedSb, sandboxID: "e2b-paused-2", metadata: { "sw.instance": "e2b-f", "sw.name": "m-paused-2" } }]));
          if (mode === "alloc-500" || mode === "alloc-truncated" || mode === "alloc-429") return rawResp(200, "[]");
          return rawResp(200, JSON.stringify([runningSb, pausedSb]));
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          postSandboxesCalls++;
          if (mode === "alloc-500") return rawResp(500, '{"error":"boom"}');
          if (mode === "alloc-truncated") return rawResp(201, '{"sandboxID":"e2b-cut"');
          if (mode === "alloc-429") {
            return rawResp(429, '{"error":"too many sandboxes"}', [["Retry-After", "19"]]);
          }
        }
        if (req.method === "DELETE" && req.path === "/sandboxes/e2b-paused-1") {
          if (mode === "restore-del-500") return rawResp(500, '{"error":"delete failed"}');
          if (mode === "del-502") return rawResp(502, "bad gateway");
        }
        if (req.method === "POST" && req.path === "/sandboxes/e2b-paused-1/resume") {
          if (mode === "start-503") return rawResp(503, '{"error":"overloaded"}');
          if (mode === "start-truncated") return rawResp(200, '{"sandboxID":');
        }
        return rawResp(404, '{"message":"unhandled"}');
      },
    } as unknown as Net;

    const app = createE2bProvider();
    const { schemas } = app.manifest();
    const cfgSchema = Object.values(schemas)[0] as { properties?: Record<string, { maximum?: number }> };
    expect(cfgSchema.properties?.max_memory_mib?.maximum).toBe(8192);
    expect(cfgSchema.properties?.max_concurrent_sandboxes).toBeDefined();

    const inst = await app.spec.configure(
      { template: "base", max_concurrent_sandboxes: 100 },
      { instance: "e2b-f", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const readCx = { instance: "e2b-f", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
      metadata: {},
    });

    // 1. Inventory safety: unexpected 200 shape, truncated JSON, and 500 -> unavailable coverage.
    for (const m of ["list-bad-envelope", "list-truncated", "list-500"]) {
      mode = m;
      const page = await inst.list(readCx, { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }

    // 2. Active concurrency quota counts ONLY running sandboxes (not paused), and honors max_concurrent_sandboxes.
    mode = "quota";
    const econ = await inst.economics!(readCx);
    expect(econ.quotas?.active_sandboxes).toEqual({ used: 1, limit: 100, remaining: 99 });
    expect(econ.quotas?.can_start).toBe(true);

    // 3. spec.memory_mib exceeding template/configured max is refused before calling E2B.
    postSandboxesCalls = 0;
    await expect(inst.allocate!(fx("k-mem"), { name: "too-big", spec: { memory_mib: 4096 } })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    } satisfies Partial<Refusal>);
    expect(postSandboxesCalls).toBe(0);

    // 4. 5xx & truncated 2xx writes -> OutcomeUnknown; 429 preserves Retry-After.
    mode = "alloc-500";
    await expect(inst.allocate!(fx("k-a500"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "alloc-truncated";
    await expect(inst.allocate!(fx("k-at"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "alloc-429";
    let err429: unknown;
    try {
      await inst.allocate!(fx("k-429"), { name: "m1", spec: {} });
    } catch (e) {
      err429 = e;
    }
    expect(err429).toBeInstanceOf(ProviderFailure);
    expect((err429 as ProviderFailure).message).toContain("retry-after=19");
    expect((err429 as ProviderFailure).upstream?.quotaHeaders?.["retry-after"]).toBe("19");

    mode = "start-503";
    await expect(inst.start!(fx("k-s503"), { resource: "m-paused" })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "start-truncated";
    await expect(inst.start!(fx("k-st"), { resource: "m-paused" })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "del-502";
    await expect(inst.delete!(fx("k-d502"), { id: "e2b-paused-1", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 5. In-place restore surfaces pre-restore DELETE error instead of silently leaking the old sandbox.
    mode = "restore-del-500";
    postSandboxesCalls = 0;
    await expect(
      inst.restore!(fx("k-rest-del"), {
        capture: "e2b-f::snap-1",
        into: { in_place: { resource: "m-paused", generation: 1 } },
      }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(postSandboxesCalls).toBe(0);
  });

  test("G06: execEnvd throws OutcomeUnknown on nullExit, noEnd, connectError, endError, string exitCode, or truncated stream", async () => {
    const mk = (status: number, body: Uint8Array | string): HttpResponse => {
      const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
      const text = typeof body === "string" ? body : Buffer.from(body).toString("utf8");
      return { status, headers: [], body: bytes, text: () => text, json: <T>() => JSON.parse(text) as T, header: () => undefined };
    };
    const app = createE2bProvider();
    const streams: Array<[string, Uint8Array]> = [
      ["nullExit", encodeConnectFrame({ event: { end: { exitCode: null } } })],
      ["noEnd", encodeConnectFrame({ event: { data: { stdout: Buffer.from("hi").toString("base64") } } })],
      ["connectError", encodeConnectFrame({ error: { code: "internal", message: "sandbox killed" } }, 0x02)],
      ["endError", encodeConnectFrame({ event: { end: { exitCode: 0, error: "OOM killed" } } })],
      ["stringExit", encodeConnectFrame({ event: { end: { exitCode: "3" } } })],
      ["truncatedFrame", encodeConnectFrame({ event: { end: { exitCode: 0 } } }).slice(0, 8)],
    ];

    for (const [, streamBody] of streams) {
      const net = {
        async http(dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (dest === "e2b-api" && req.method === "GET") {
            return mk(
              200,
              JSON.stringify([
                { sandboxID: "e2b-1", state: "running", metadata: { "sw.instance": "e2b", "sw.name": "m1" }, envdAccessToken: "tok" },
              ]),
            );
          }
          return mk(200, streamBody);
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "e2b", clock: { now: () => new Date(), isManual: () => false }, net });
      await expect(
        inst.run!(
          { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "exec", signal: new AbortController().signal },
          { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });

  test("G12: in-place restore recovers via -del operation ledger when retry follows pre-DELETE + create 5xx", async () => {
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
    const sandboxes = new Map<string, Record<string, unknown>>([
      [
        "e2b-old",
        {
          sandboxID: "e2b-old",
          templateID: "base",
          state: "paused",
          generation: 1,
          metadata: { "sw.instance": "e2b-r", "sw.name": "m-inplace" },
        },
      ],
    ]);
    const ops = new Map<string, Record<string, unknown>>();
    let failCreate = true;
    let createPosts = 0;
    let seenPreserveId: string | undefined;

    const net = {
      async http(_dest: string, req: { method: string; path: string; headers?: Record<string, string>; json?: Record<string, unknown> }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          const key = decodeURIComponent(req.path.slice("/operations/".length));
          const op = ops.get(key);
          return op ? mk(200, op) : mk(404, {});
        }
        if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
          return mk(200, [...sandboxes.values()]);
        }
        if (req.method === "DELETE" && req.path === "/sandboxes/e2b-old") {
          const old = sandboxes.get("e2b-old");
          sandboxes.delete("e2b-old");
          const key = req.headers?.["Idempotency-Key"];
          if (key) ops.set(key, { key, method: "DELETE", path: "/sandboxes/e2b-old", status: 200, response: old ?? {} });
          return mk(204, {});
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          createPosts++;
          seenPreserveId = typeof req.json?.preserveId === "string" ? req.json.preserveId : undefined;
          if (failCreate) {
            failCreate = false;
            return mk(500, { error: "create exploded" });
          }
          const created = {
            sandboxID: seenPreserveId ?? "e2b-new",
            templateID: String(req.json?.templateID ?? "snap-retry"),
            state: "paused",
            generation: 2,
            metadata: req.json?.metadata ?? {},
          };
          sandboxes.set(created.sandboxID, created);
          const key = req.headers?.["Idempotency-Key"];
          if (key) ops.set(key, { key, method: "POST", path: "/sandboxes", status: 201, response: created });
          return mk(201, created);
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createE2bProvider({ enableOperationsLedger: true });
    const clock = { now: () => new Date("2026-12-04T00:00:00Z"), isManual: () => true };
    const cx = {
      attempt: { operation: "op-r", restart: 0, fence: 1 },
      key: "k-r-retry",
      daemon: {},
      capability: "restore",
      signal: new AbortController().signal,
    };
    const req = { capture: "e2b-r::snap-retry", into: { in_place: { resource: "m-inplace", generation: 1 } } } as const;

    // Attempt 1: DELETE succeeds, create POST returns 500 -> OutcomeUnknown.
    const inst1 = await app.spec.configure({ template: "base" }, { instance: "e2b-r", clock, net });
    await expect(inst1.restore!(cx, req)).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(sandboxes.has("e2b-old")).toBe(false);
    expect(createPosts).toBe(1);

    // Attempt 2 on a fresh instance (simulating process restart!) under the same cx.key recovers via `${cx.key}-del`.
    const inst2 = await app.spec.configure({ template: "base" }, { instance: "e2b-r", clock, net });
    const receipt = await inst2.restore!(cx, req);
    expect(receipt.action).toBe("restore");
    expect(receipt.resource.id).toBe("e2b-old");
    expect(seenPreserveId).toBe("e2b-old");
    expect(createPosts).toBe(2);
    expect(sandboxes.has("e2b-old")).toBe(true);
  });

  test("supports Novita Sandbox custom domains, SW_E2B_* env overrides, envd routing, and zero /operations/ probes", async () => {
    const prevApi = process.env.SW_E2B_API_BASE;
    const prevEnvd = process.env.SW_E2B_ENVD_BASE;
    process.env.SW_E2B_API_BASE = "https://api.novita.ai/v1/";
    process.env.SW_E2B_ENVD_BASE = "https://sandbox.novita.ai/";
    try {
      const envApp = createE2bProvider();
      const { manifest } = envApp.manifest();
      const dests = manifest.destinations as Array<{ name: string; base: string }>;
      expect(dests.find((d) => d.name === "e2b-api")?.base).toBe("https://api.novita.ai/v1");
      expect(dests.find((d) => d.name === "e2b-envd")?.base).toBe("https://sandbox.novita.ai");

      const seenApiPaths: string[] = [];
      const seenEnvdCalls: Array<{ path: string; headers?: Record<string, string> }> = [];
      const seenCreatePayloads: Array<Record<string, unknown>> = [];
      const mkJson = (status: number, body: unknown): HttpResponse => {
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
      const mkEnvd = (stdout: string): HttpResponse => {
        const buf = Buffer.concat([
          Buffer.from(encodeConnectFrame({ event: { data: { stdout: Buffer.from(stdout).toString("base64") } } })),
          Buffer.from(encodeConnectFrame({ event: { end: { exitCode: 0 } } })),
          Buffer.from(encodeConnectFrame({}, 0x02)),
        ]);
        return {
          status: 200,
          headers: [["content-type", "application/connect+json"]],
          body: new Uint8Array(buf),
          text: () => "",
          json: <T>() => ({}) as T,
          header: () => undefined,
        };
      };

      const sb = {
        sandboxID: "nv_sbx_1",
        templateID: "base",
        state: "running",
        generation: 1,
        envdAccessToken: "nv_tok_1",
        trafficAccessToken: "nv_pub_1",
        metadata: { "sw.instance": "novita-1", "sw.name": "novita-vm" },
      };
      let created = false;
      const net = {
        async http(
          dest: string,
          req: { method: string; path: string; headers?: Record<string, string>; json?: Record<string, unknown> },
        ): Promise<HttpResponse> {
          if (dest === "e2b-envd") {
            seenEnvdCalls.push({ path: req.path, headers: req.headers });
            return mkEnvd("novita-ok\n");
          }
          seenApiPaths.push(`${req.method} ${req.path}`);
          if (req.path.includes("/operations/")) {
            throw new Error(`unexpected speculative operations probe: ${req.path}`);
          }
          if (req.method === "GET" && req.path === "/teams") return mkJson(404, { message: "not found" });
          if (req.method === "GET" && (req.path.startsWith("/v2/sandboxes") || req.path === "/sandboxes")) {
            return mkJson(200, created ? [sb] : []);
          }
          if (req.method === "POST" && req.path === "/sandboxes") {
            seenCreatePayloads.push(req.json ?? {});
            created = true;
            return mkJson(201, sb);
          }
          if (req.method === "GET" && req.path === "/sandboxes/nv_sbx_1") {
            return created ? mkJson(200, sb) : mkJson(404, { message: "not found" });
          }
          if (req.method === "POST" && req.path === "/sandboxes/nv_sbx_1/pause") {
            sb.state = "paused";
            sb.generation = 2;
            return mkJson(204, {});
          }
          if (req.method === "DELETE" && req.path === "/sandboxes/nv_sbx_1") {
            created = false;
            return mkJson(204, {});
          }
          return mkJson(404, {});
        },
      } as unknown as Net;

      const clock = { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true };
      const inst = await envApp.spec.configure(
        {
          template: "base",
          api_base: "https://api.novita.ai/v1",
          envd_domain: "sandbox.novita.ai",
          expose_ports: [8080],
        },
        { instance: "novita-1", clock, net },
      );

      const acct = await inst.accountIdentity!({ instance: "novita-1", clock, signal: new AbortController().signal });
      expect(acct).toBeUndefined();

      const fx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "machine",
        signal: new AbortController().signal,
        metadata: {},
      });

      const alloc = await inst.allocate!(fx("k-nv-alloc"), { name: "novita-vm", spec: {} });
      expect(alloc.resource.address).toBe("https://8080-nv_sbx_1.sandbox.novita.ai");

      const preview = await inst.preview!({ instance: "novita-1", clock, signal: new AbortController().signal }, "novita-vm", 3000);
      expect(preview.url).toBe("https://3000-nv_sbx_1.sandbox.novita.ai");
      expect(preview.token_protected).toBe(true);

      let out = "";
      const ran = await inst.run!(
        fx("k-nv-run"),
        { machine: "novita-vm", argv: ["echo", "novita-ok"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        {
          stdout: async (chunk) => {
            out += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
          },
          stderr: async () => {},
          truncated: () => {},
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect(out).toBe("novita-ok\n");
      expect(seenEnvdCalls.some((c) => c.path === "/process.Process/Start" && c.headers?.["E2b-Sandbox-Id"] === "nv_sbx_1")).toBe(true);

      // Stop then delete: confirms zero /operations/ probes across allocate, run, stop, and delete
      const stopped = await inst.stop!(fx("k-nv-stop"), { resource: "novita-vm", generation: 1 });
      expect(stopped.resource.generation).toBe(2);
      await inst.delete!(fx("k-nv-del"), { id: "nv_sbx_1", generation: 2 });
      expect(seenApiPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
      expect(seenApiPaths.some((p) => p.includes("/v1/v1"))).toBe(false);
      expect("preserveId" in seenCreatePayloads[0]!).toBe(false);
    } finally {
      if (prevApi === undefined) delete process.env.SW_E2B_API_BASE;
      else process.env.SW_E2B_API_BASE = prevApi;
      if (prevEnvd === undefined) delete process.env.SW_E2B_ENVD_BASE;
      else process.env.SW_E2B_ENVD_BASE = prevEnvd;
    }

    // Same-origin api_base sub-path prefix (/v1) when manifest apiBase is root origin (https://api.novita.ai)
    const seenPrefixed: string[] = [];
    const rootApp = createE2bProvider({ apiBase: "https://api.novita.ai", envdBase: "https://sandbox.novita.ai" });
    const rootInst = await rootApp.spec.configure(
      { api_base: "https://api.novita.ai/v1", domain: "sandbox.novita.ai" },
      {
        instance: "novita-2",
        clock: { now: () => new Date(), isManual: () => false },
        net: {
          async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
            seenPrefixed.push(req.path);
            const text = JSON.stringify([]);
            return {
              status: 200,
              headers: [],
              body: new TextEncoder().encode(text),
              text: () => text,
              json: <T>() => JSON.parse(text) as T,
              header: () => undefined,
            };
          },
        } as unknown as Net,
      },
    );
    const ready = await rootInst.checkReady!("api");
    expect(ready.holds).toBe(true);
    expect(ready.detail).toContain("api.novita.ai");
    expect(seenPrefixed[0]).toBe("/v1/v2/sandboxes?state=running,paused");

    // Cross-origin api_base or mismatched domain against default manifest refuses at configure()
    const defaultApp = createE2bProvider();
    expect(() =>
      defaultApp.spec.configure(
        { api_base: "https://api.novita.ai/v1" },
        { instance: "bad-origin", clock: { now: () => new Date(), isManual: () => false }, net: {} as unknown as Net },
      ),
    ).toThrow(/SW_E2B_API_BASE/);
    expect(() =>
      defaultApp.spec.configure(
        { envd_domain: "sandbox.novita.ai" },
        { instance: "bad-domain", clock: { now: () => new Date(), isManual: () => false }, net: {} as unknown as Net },
      ),
    ).toThrow(/SW_E2B_ENVD_BASE/);
  });

  test("refuses invalid POSIX env keys in run() before making any upstream HTTP calls", async () => {
    let httpCalls = 0;
    const countingNet = {
      async http(): Promise<HttpResponse> {
        httpCalls++;
        throw new Error("should not call upstream");
      },
    } as unknown as Net;
    const app = createE2bProvider();
    const inst = await app.spec.configure(
      {},
      { instance: "e2b-env-precheck", clock: { now: () => new Date(), isManual: () => false }, net: countingNet },
    );
    await expect(
      inst.run!(
        {
          attempt: { operation: "op-bad-env", restart: 0, fence: 1 },
          key: "k-bad-env",
          daemon: {},
          capability: "exec",
          signal: new AbortController().signal,
        },
        {
          machine: "missing-box",
          argv: ["true"],
          dir: "home",
          env: { "BAD-KEY": "1" },
          timeoutMs: 5_000,
          timeoutRaw: "PT5S",
        },
        { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
      ),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });
    expect(httpCalls).toBe(0);
  });
});
