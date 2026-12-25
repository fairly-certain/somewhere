import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
  Reason,
  Refusal,
  NetError,
  selectPriceTier,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  AsyncSemaphore,
  createBoatProvider,
  DEFAULT_BOAT_BASE,
  formatBenchmarkPerfNote,
  INLINE_STDIN_MAX_BYTES,
  LONG_EXEC_THRESHOLD_MS,
  readLatestBenchmarkNote,
  savedSnapshotNameFor,
  snapshotPrefixFor,
  STAGE_STDIN_CHUNK_BYTES,
  STAGE_STDIN_CONCURRENCY,
  stripHostedUrlToken,
  SW_PROVIDER_RATE_LIMITED,
} from "../src/provider.ts";
import { spawnIsolatedBash, startMockBoat } from "./mock-boat.ts";

describe("provider-boat manifest and configuration", () => {
  test("declares boat.dev HTTPS destination with bearer credential and all 8 compute verbs", () => {
    const app = createBoatProvider();
    const { manifest, schemas } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-boat");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("boat");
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
      {
        name: "boat",
        base: DEFAULT_BOAT_BASE,
        account: "BOAT_API_KEY",
        credential: "bearer",
      },
    ]);
    const configSchema = Object.values(schemas)[0] as { properties?: Record<string, unknown> };
    expect(configSchema.properties?.from).toEqual({
      type: "string",
      pattern: "^[a-z0-9][a-z0-9-]{0,62}$",
    });
  });

  test("generates deterministic, Boat-valid, instance-scoped saved snapshot names", () => {
    const a1 = savedSnapshotNameFor("boat-a", "key-1");
    const a2 = savedSnapshotNameFor("boat-a", "key-1");
    const b1 = savedSnapshotNameFor("boat-b", "key-1");
    expect(a1).toBe(a2);
    expect(a1).not.toBe(b1);
    expect(a1.startsWith(snapshotPrefixFor("boat-a"))).toBe(true);
    expect(/^[a-z0-9][a-z0-9-]{0,62}$/.test(a1)).toBe(true);
    expect(/^[a-z0-9][a-z0-9-]{0,62}$/.test(b1)).toBe(true);
  });

  test("economics() parses live /limits + /saved-snapshots into normalized tiers, allowance, and quotas", async () => {
    const app = createBoatProvider();
    expect((app.manifest().manifest.provider as Record<string, unknown>).economics).toBe(true);
    const fakeNet = {
      async http(_dest: string, req: { path: string }): Promise<HttpResponse> {
        const body =
          req.path === "/limits"
            ? {
                activeSandboxes: 0,
                maxActiveSandboxes: 100,
                canStart: true,
                sandboxPlanDollars: 20,
                subscriptionRemainingSeconds: 1_998_178,
                creditSecondsPerDollar: 100_000,
                subscriptionCurrentPeriodEnd: "2026-12-05T11:37:44.000Z",
                wallet: { balanceDollars: 0 },
                overagePrices: { vmHourDollars: 0.036, savedSnapshotDayDollars: 0.056 },
                starts: {
                  minute: { used: 0, limit: 12, remaining: 12 },
                  hour: { used: 2, limit: 60, remaining: 58 },
                  day: { used: 4, limit: 200, remaining: 196 },
                },
                machineTypes: [
                  { type: "small", available: true, reason: null },
                  { type: "default", available: true, reason: null },
                  { type: "large", available: true, reason: null },
                  { type: "xlarge", available: false, reason: "needs the $100/month plan or higher" },
                ],
              }
            : { snapshots: [{ name: "app-boat-8gb-warm", status: "ready" }] };
        const text = JSON.stringify(body);
        return {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T = unknown>() => body as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      { size: "default" },
      { instance: "boat", clock: { now: () => new Date("2026-11-23T00:00:00Z"), isManual: () => true }, net: fakeNet },
    );
    const econ = await inst.economics!({
      instance: "boat",
      clock: { now: () => new Date("2026-11-23T00:00:00Z"), isManual: () => true },
      signal: new AbortController().signal,
    });
    expect(econ.billing_model).toBe("included_pool");
    expect(econ.source).toBe("api");
    expect(econ.allowance?.included_remaining_usd).toBeCloseTo(19.9818, 3);
    expect(econ.allowance?.wallet_usd).toBe(0);
    expect(econ.quotas?.saved_snapshots).toEqual({
      used: 1,
      limit: 10,
      remaining: 9,
      overage_usd_per_unit: 0.056,
    });
    expect(selectPriceTier(econ, 8192)?.size).toBe("default");
    expect(selectPriceTier(econ, 32768)).toBeUndefined();
    expect(formatEconomicsSummary(econ, 8192)).toContain("$0.036/h");
    expect(formatEconomicsSummary(econ, 8192)).toContain("1/10 snapshots");
  });

  test("allocate waits for creating -> running and start treats 409 on running sandbox as idempotent no-op", async () => {
    const app = createBoatProvider();
    let getCount = 0;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T = unknown>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "POST" && req.path === "/sandboxes") {
          return mk(201, { id: "bx_abc123", name: "boat-wait", state: "creating", memoryGB: 4 });
        }
        if (req.method === "GET" && req.path === "/sandboxes/bx_abc123") {
          getCount++;
          return mk(200, { id: "bx_abc123", name: "boat-wait", state: "running", memoryGB: 4 });
        }
        if (req.method === "GET" && (req.path === "/sandboxes" || req.path.startsWith("/sandboxes?"))) {
          return mk(200, {
            sandboxes: [
              {
                id: "bx_abc123",
                name: "boat-wait",
                state: "running",
                memoryGB: 4,
                labels: { "sw.managed": "true", "sw.instance": "boat" },
              },
            ],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_abc123/resume") {
          return mk(409, { error: "already_running", message: "sandbox is already running" });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_abc123/commands") {
          return mk(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const alloc = await inst.allocate(
      {
        attempt: { operation: "op-alloc-1", restart: 0, fence: 1 },
        key: "k-alloc-1",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "boat-wait", spec: { memory_mib: 4096 } },
    );
    expect(alloc.resource.state).toEqual({ kind: "running" });
    expect(getCount).toBeGreaterThanOrEqual(1);

    const started = await inst.start(
      {
        attempt: { operation: "op-start-1", restart: 0, fence: 1 },
        key: "k-start-1",
        daemon: {},
        capability: "machine.start.v1",
        signal: new AbortController().signal,
      },
      { resource: "boat-wait" },
    );
    expect(started.resource.state).toEqual({ kind: "running" });
    expect(started.changed).toBe(false);
  });

  test("expose_ports registers Boat edge HTTPS URLs and strips _token secrets from receipts and address", async () => {
    const app = createBoatProvider();
    const { schemas } = app.manifest();
    const configSchema = Object.values(schemas)[0] as { properties?: Record<string, unknown> };
    expect(configSchema.properties?.expose_ports).toEqual({
      type: "array",
      items: { type: "integer", minimum: 1, maximum: 65535 },
    });

    const hostCalls: Array<{ path: string; json: unknown }> = [];
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: unknown }): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T = unknown>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "POST" && req.path === "/sandboxes") {
          return mk(201, { id: "bx_h2test", name: "boat-web", state: "running", memoryGB: 8 });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_h2test/host") {
          hostCalls.push({ path: req.path, json: req.json });
          return mk(200, {
            ok: true,
            url: "https://box-node-abc-30000.on.boat.dev?_token=super_secret_should_not_leak",
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_h2test/commands") {
          return mk(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;

    const inst = await app.spec.configure(
      { size: "default", expose_ports: [30000] },
      { instance: "boat-core", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const alloc = await inst.allocate(
      {
        attempt: { operation: "op-1", restart: 0, fence: 1 },
        key: "k-expose-1",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "boat-web", spec: { memory_mib: 8192 } },
    );

    expect(hostCalls).toEqual([{ path: "/sandboxes/bx_h2test/host", json: { port: 30000, title: "boat-web:30000" } }]);
    expect(alloc.resource.address).toBe("https://box-node-abc-30000.on.boat.dev");
    expect(JSON.stringify(alloc)).not.toContain("super_secret_should_not_leak");
    const nativeObj = alloc.native as Record<string, unknown>;
    expect(nativeObj.hosted_ports).toEqual([
      { port: 30000, url: "https://box-node-abc-30000.on.boat.dev", token_protected: true },
    ]);
  });

  test("stripHostedUrlToken strips _token while preserving origin and non-token params", () => {
    expect(stripHostedUrlToken("https://box-1-30000.on.boat.dev/?_token=abc123")).toEqual({
      cleanUrl: "https://box-1-30000.on.boat.dev",
      tokenProtected: true,
    });
    expect(stripHostedUrlToken("https://box-1-30000.on.boat.dev")).toEqual({
      cleanUrl: "https://box-1-30000.on.boat.dev",
      tokenProtected: false,
    });
  });

  test("economics() merges latest benchmark JSONL telemetry into notes when present", async () => {
    const dir = mkdtempSync(join(tmpdir(), "boat-bench-note-"));
    try {
      const histPath = join(dir, "boat.jsonl");
      writeFileSync(
        histPath,
        JSON.stringify({
          timestamp: "2026-11-23T21:44:02.228Z",
          bootP50Ms: 7427,
          execRttP50Ms: 73,
          coldLoadMs: 1471,
          warmLoadMs: 484,
          httpProtocol: "h2",
          pass: true,
        }) + "\n",
      );
      expect(readLatestBenchmarkNote("boat", histPath)).toBe(
        "bench 2026-11-23: boot 7.4s, exec 73ms, h2 cold 1.47s / warm 0.48s",
      );
      expect(formatBenchmarkPerfNote({})).toBeUndefined();

      const app = createBoatProvider();
      const fakeNet = {
        async http(_dest: string, req: { path: string }): Promise<HttpResponse> {
          const body =
            req.path === "/limits"
              ? { sandboxPlanDollars: 20, subscriptionRemainingSeconds: 1_900_000, wallet: { balanceDollars: 0 } }
              : { snapshots: [] };
          const text = JSON.stringify(body);
          return {
            status: 200,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T = unknown>() => body as T,
            header: () => undefined,
          };
        },
      } as unknown as Net;
      const inst = await app.spec.configure(
        { benchmark_history_path: histPath },
        { instance: "boat", clock: { now: () => new Date("2026-11-23T22:00:00Z"), isManual: () => true }, net: fakeNet },
      );
      const econ = await inst.economics!({
        instance: "boat",
        clock: { now: () => new Date("2026-11-23T22:00:00Z"), isManual: () => true },
        signal: new AbortController().signal,
      });
      expect(econ.notes).toContain("bench 2026-11-23: boot 7.4s, exec 73ms, h2 cold 1.47s / warm 0.48s");
      expect(econ.tiers?.length).toBe(4);

      const pinned = await app.spec.configure(
        { size: "large", from: "fullstack-extended", ttl_seconds: 14400, benchmark_history_path: histPath },
        { instance: "boat-app-full", clock: { now: () => new Date("2026-11-23T22:00:00Z"), isManual: () => true }, net: fakeNet },
      );
      const pinnedEcon = await pinned.economics!({
        instance: "boat-app-full",
        clock: { now: () => new Date("2026-11-23T22:00:00Z"), isManual: () => true },
        signal: new AbortController().signal,
      });
      expect(pinnedEcon.tiers?.map((t) => t.size)).toEqual(["large"]);
      expect(pinnedEcon.tiers?.[0]?.running_usd_per_hour).toBe(0.072);
      expect(pinnedEcon.notes).toContain("from fullstack-extended");
      expect(pinnedEcon.notes).toContain("ttl 4h");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("run() forwards broker timeoutMs headroom beyond request.timeoutMs", async () => {
    let seenTimeoutMs: number | undefined;
    const app = createBoatProvider();
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; timeoutMs?: number }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          const body = { sandboxes: [{ id: "bx_1", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] };
          const text = JSON.stringify(body);
          return { status: 200, headers: [], body: new TextEncoder().encode(text), text: () => text, json: <T>() => body as T, header: () => undefined };
        }
        seenTimeoutMs = req.timeoutMs;
        const body = { exitCode: 0, stdout: "ok\n", stderr: "" };
        const text = JSON.stringify(body);
        return { status: 200, headers: [], body: new TextEncoder().encode(text), text: () => text, json: <T>() => body as T, header: () => undefined };
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date("2026-11-24T00:00:00Z"), isManual: () => true }, net: fakeNet },
    );
    const ran = await inst.run!(
      { attempt: { operation: "op-exec-timeout", restart: 0, fence: 1 }, key: "k-exec-timeout", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { machine: "m1", argv: ["echo", "ok"], dir: "home", timeoutMs: 120_000, timeoutRaw: "PT120S" },
      { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
    );
    expect(ran.kind).toBe("exited");
    expect(seenTimeoutMs).toBeGreaterThanOrEqual(135_000);
  });

  test("run() stages large stdin in safe chunks with SHA-256 verification", async () => {
    const commands: string[] = [];
    const payload = new Uint8Array(INLINE_STDIN_MAX_BYTES * 2 + 123);
    payload.fill(65);
    const expectedSha = new Bun.CryptoHasher("sha256").update(payload).digest("hex");
    const app = createBoatProvider({ commandStdin: false });
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        const mk = (body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status: 200,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk({ sandboxes: [{ id: "bx_big", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] });
        }
        const cmd = req.json?.command ?? "";
        commands.push(cmd);
        if (cmd.includes("LC_ALL=C cat")) {
          return mk({ exitCode: 0, stdout: `BYTES=${payload.byteLength}\nSHA=${expectedSha}\n`, stderr: "" });
        }
        return mk({ exitCode: 0, stdout: "staged-ok\n", stderr: "" });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date("2026-11-24T00:00:00Z"), isManual: () => true }, net: fakeNet },
    );
    const outChunks: string[] = [];
    const ran = await inst.run!(
      { attempt: { operation: "op-big-stdin", restart: 0, fence: 1 }, key: "k-big-stdin", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { machine: "m1", argv: ["sh", "-s"], dir: "home", stdin: payload, timeoutMs: 60_000, timeoutRaw: "PT60S" },
      {
        stdout: async (c) => {
          outChunks.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        stderr: async () => {},
        truncated: () => {},
      },
    );
    expect(ran).toEqual({ kind: "exited", status: 0 });
    // 1 prep mkdir + 3 parallel per-part chunk writes + 1 cat/verify/cleanup + 1 verified execution = 6 commands.
    expect(commands.length).toBe(6);
    expect(commands[0]).toContain("mkdir -p");
    const partWrites = commands.slice(1, 4);
    expect(partWrites.every((c) => c.includes("base64 -d >") && c.includes("/p00000"))).toBe(true);
    expect(commands[4]).toContain("LC_ALL=C cat");
    expect(commands[4]).toContain("wc -c");
    expect(commands[4]).toContain("sha256sum");
    expect(commands[4]).toContain("shasum -a 256");
    expect(commands[4]).toContain("rm -rf");
    expect(commands[5]).toContain("sha256sum");
    expect(commands[5]).toContain("rm -f \"$t\"");
    expect(outChunks.join("")).toBe("staged-ok\n");
  });

  test("run() uploads large stdin chunks concurrently (capped at STAGE_STDIN_CONCURRENCY), reassembles intact in bash, and cleans temp parts", async () => {
    let activeChunkWrites = 0;
    let peakChunkWrites = 0;
    let stagedDirSeen: string | undefined;
    let stagedPathSeen: string | undefined;
    const app = createBoatProvider();
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        const mk = (body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status: 200,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk({ sandboxes: [{ id: "bx_par", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] });
        }
        const cmd = req.json?.command ?? "";
        const dirMatch = cmd.match(/\/tmp\/forge-stdin-[0-9a-f]+\.d/);
        if (dirMatch) stagedDirSeen = dirMatch[0];
        const pathMatch = cmd.match(/\/tmp\/forge-stdin-[0-9a-f]+(?!\.d)/);
        if (pathMatch) stagedPathSeen = pathMatch[0];
        const isPartWrite = cmd.includes("base64 -d >") && cmd.includes("/p00");
        if (isPartWrite) {
          activeChunkWrites++;
          peakChunkWrites = Math.max(peakChunkWrites, activeChunkWrites);
          await new Promise((r) => setTimeout(r, 15));
        }
        try {
          const proc = spawnIsolatedBash(cmd);
          return mk({
            exitCode: proc.exitCode,
            stdout: proc.stdout.toString(),
            stderr: proc.stderr.toString(),
          });
        } finally {
          if (isPartWrite) activeChunkWrites--;
        }
      },
    } as unknown as Net;

    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    // 10 chunks (10 * 48 KiB + 77 bytes) exercises concurrency up to STAGE_STDIN_CONCURRENCY (2).
    const payload = new Uint8Array(STAGE_STDIN_CHUNK_BYTES * 10 + 77);
    for (let i = 0; i < payload.length; i++) payload[i] = i % 251;
    const expectedSha = new Bun.CryptoHasher("sha256").update(payload).digest("hex");

    const outChunks: string[] = [];
    const ran = await inst.run!(
      { attempt: { operation: "op-parallel-stdin", restart: 0, fence: 1 }, key: "k-parallel-stdin", daemon: {}, capability: "exec", signal: new AbortController().signal },
      {
        machine: "m1",
        argv: ["sh", "-c", "if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi"],
        dir: "home",
        stdin: payload,
        timeoutMs: 60_000,
        timeoutRaw: "PT60S",
      },
      {
        stdout: async (c) => {
          outChunks.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        stderr: async () => {},
        truncated: () => {},
      },
    );
    expect(ran).toEqual({ kind: "exited", status: 0 });
    expect(peakChunkWrites).toBeGreaterThan(1);
    expect(peakChunkWrites).toBeLessThanOrEqual(STAGE_STDIN_CONCURRENCY);
    expect(outChunks.join("").trim().startsWith(expectedSha)).toBe(true);
    expect(stagedDirSeen).toBeDefined();
    expect(stagedPathSeen).toBeDefined();
    expect(Bun.spawnSync(["test", "-e", stagedDirSeen!]).exitCode).not.toBe(0);
    expect(Bun.spawnSync(["test", "-e", stagedPathSeen!]).exitCode).not.toBe(0);
  });

  test("exposeConfiguredPorts runs concurrently with Promise.allSettled and tolerates partial failures", async () => {
    let activeHostCalls = 0;
    let peakHostCalls = 0;
    const app = createBoatProvider();
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { port?: number } }): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T = unknown>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "POST" && req.path === "/sandboxes") {
          return mk(201, { id: "bx_multi", name: "boat-multi", state: "running", memoryGB: 8 });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_multi/host") {
          activeHostCalls++;
          peakHostCalls = Math.max(peakHostCalls, activeHostCalls);
          await new Promise((r) => setTimeout(r, 20));
          activeHostCalls--;
          const port = req.json?.port;
          if (port === 4000) {
            throw new Error("transient edge error");
          }
          if (port === 5000) {
            return mk(500, { error: "internal" });
          }
          return mk(200, { ok: true, url: `https://box-${port}.on.boat.dev?_token=tok_${port}` });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_multi/commands") {
          return mk(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;

    const inst = await app.spec.configure(
      { size: "default", expose_ports: [3000, 4000, 5000, 8080] },
      { instance: "boat-core", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const alloc = await inst.allocate(
      {
        attempt: { operation: "op-multi", restart: 0, fence: 1 },
        key: "k-expose-multi",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "boat-multi", spec: { memory_mib: 8192 } },
    );
    expect(peakHostCalls).toBe(4);
    expect(alloc.resource.address).toBe("https://box-3000.on.boat.dev");
    const nativeObj = alloc.native as Record<string, unknown>;
    expect(nativeObj.hosted_ports).toEqual([
      { port: 3000, url: "https://box-3000.on.boat.dev", token_protected: true },
      { port: 8080, url: "https://box-8080.on.boat.dev", token_protected: true },
    ]);
  });

  test("run() uses detached streaming execution when timeoutMs exceeds LONG_EXEC_THRESHOLD_MS", async () => {
    const commands: string[] = [];
    let pollCount = 0;
    const app = createBoatProvider();
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        const mk = (body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status: 200,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk({ sandboxes: [{ id: "bx_long", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] });
        }
        const cmd = req.json?.command ?? "";
        commands.push(cmd);
        if (cmd.includes("nohup setsid")) {
          return mk({ exitCode: 0, stdout: "", stderr: "" });
        }
        if (cmd.includes("printf 'RC=")) {
          pollCount++;
          if (pollCount === 1) {
            return mk({
              exitCode: 0,
              stdout: `RC=\nOUT=${Buffer.from("step 1\n").toString("base64")}\nERR=\n`,
              stderr: "",
            });
          }
          if (pollCount === 2) {
            return mk({
              exitCode: 0,
              stdout: `RC=0\nOUT=${Buffer.from("step 2\n").toString("base64")}\nERR=${Buffer.from("warn\n").toString("base64")}\n`,
              stderr: "",
            });
          }
          return mk({
            exitCode: 0,
            stdout: "RC=0\nOUT=\nERR=\n",
            stderr: "",
          });
        }
        return mk({ exitCode: 0, stdout: "", stderr: "" });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const outs: string[] = [];
    const errs: string[] = [];
    const ran = await inst.run!(
      { attempt: { operation: "op-long-build", restart: 0, fence: 1 }, key: "k-long-build", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { machine: "m1", argv: ["echo", "build"], dir: "home", timeoutMs: LONG_EXEC_THRESHOLD_MS + 60_000, timeoutRaw: "PT300S" },
      {
        stdout: async (c) => {
          outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        stderr: async (c) => {
          errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        truncated: () => {},
      },
    );
    expect(ran).toEqual({ kind: "exited", status: 0 });
    expect(outs).toEqual(["step 1\n", "step 2\n"]);
    expect(errs).toEqual(["warn\n"]);
    expect(commands[0]).toContain("nohup setsid");
    expect(commands[commands.length - 1]).toContain("rm -rf");
  });

  test("stop() waits until transient running/stopping states settle to stopped", async () => {
    let getPolls = 0;
    const app = createBoatProvider();
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && (req.path === "/sandboxes" || req.path.startsWith("/sandboxes?"))) {
          return mk(200, {
            sandboxes: [
              {
                id: "bx_stop",
                name: "m1",
                state: "running",
                memoryGB: 8,
                labels: { "sw.managed": "true", "sw.instance": "boat" },
              },
            ],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_stop/stop") {
          // Simulate Boat answering 200 while sandbox still briefly reports running.
          return mk(200, { sandbox: { id: "bx_stop", name: "m1", state: "running", memoryGB: 8 }, changed: true });
        }
        if (req.method === "GET" && req.path === "/sandboxes/bx_stop") {
          getPolls++;
          const state = getPolls === 1 ? "stopping" : "archived";
          return mk(200, { id: "bx_stop", name: "m1", state, memoryGB: 8 });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const stopped = await inst.stop(
      { attempt: { operation: "op-stop-settle", restart: 0, fence: 1 }, key: "k-stop-settle", daemon: {}, capability: "machine.stop.v1", signal: new AbortController().signal },
      { resource: "m1" },
    );
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    expect(getPolls).toBe(2);
  });

  test("run() detached streaming executes cleanly in a real bash shell, streams output, propagates exit code, and cleans up", async () => {
    const app = createBoatProvider();
    let jobDirSeen: string | undefined;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        const mk = (body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status: 200,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk({ sandboxes: [{ id: "bx_realsh", name: "m1", state: "running", labels: { "sw.instance": "boat" } }] });
        }
        const cmd = req.json?.command ?? "";
        const m = cmd.match(/\/tmp\/forge-job-[0-9a-f]+/);
        if (m) jobDirSeen = m[0];
        const proc = spawnIsolatedBash(cmd);
        return mk({
          exitCode: proc.exitCode,
          stdout: proc.stdout.toString(),
          stderr: proc.stderr.toString(),
        });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const outs: string[] = [];
    const errs: string[] = [];
    const ran = await inst.run!(
      {
        attempt: { operation: "op-real-detached", restart: 0, fence: 1 },
        key: `k-real-detached-${Date.now()}`,
        daemon: {},
        capability: "exec",
        signal: new AbortController().signal,
      },
      {
        machine: "m1",
        argv: ["bash", "-lc", "echo line-1; sleep 0.2; echo line-2; echo err-1 >&2; exit 7"],
        dir: "home",
        timeoutMs: LONG_EXEC_THRESHOLD_MS + 60_000,
        timeoutRaw: "PT300S",
      },
      {
        stdout: async (c) => {
          outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        stderr: async (c) => {
          errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
        },
        truncated: () => {},
      },
    );
    expect(ran).toEqual({ kind: "exited", status: 7 });
    expect(outs.join("")).toBe("line-1\nline-2\n");
    expect(errs.join("")).toBe("err-1\n");
    expect(jobDirSeen).toBeDefined();
    expect(Bun.spawnSync(["test", "-e", jobDirSeen!]).exitCode).not.toBe(0);
  });

  test("allocate() deduplicates retries via forge.attempt-key label and lookup() returns unknown when /operations is unsupported", async () => {
    const app = createBoatProvider();
    let postCount = 0;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          const sandboxes =
            postCount > 0
              ? [
                  {
                    id: "bx_idem1",
                    name: "m-idem",
                    state: "running",
                    memoryGB: 8,
                    labels: { "sw.instance": "boat", "sw.attempt-key": "k-idem-1" },
                  },
                ]
              : [];
          return mk(200, { sandboxes });
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          postCount++;
          return mk(201, {
            id: "bx_idem1",
            name: "m-idem",
            state: "running",
            memoryGB: 8,
            labels: { "sw.instance": "boat", "sw.attempt-key": "k-idem-1" },
          });
        }
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          // Simulate live boat.dev (404 without a revision ledger).
          return mk(404, { error: "not_found" });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_idem1/commands") {
          return mk(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      {},
      { instance: "boat", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const first = await inst.allocate(
      { attempt: { operation: "op-idem-1", restart: 0, fence: 1 }, key: "k-idem-1", daemon: {}, capability: "machine.create.v1", signal: new AbortController().signal, metadata: {} },
      { name: "m-idem", spec: { memory_mib: 8192 } },
    );
    expect(first.repeated).toBe(false);
    const second = await inst.allocate(
      { attempt: { operation: "op-idem-1", restart: 0, fence: 1 }, key: "k-idem-1", daemon: {}, capability: "machine.create.v1", signal: new AbortController().signal, metadata: {} },
      { name: "m-idem", spec: { memory_mib: 8192 } },
    );
    expect(second.repeated).toBe(true);
    expect(postCount).toBe(1);

    const startLookup = await inst.lookup(
      { attempt: { operation: "op-start-recover", restart: 0, fence: 1 }, key: "k-start-recover", daemon: {}, capability: "machine.start.v1", signal: new AbortController().signal },
      { verb: "start", request: { resource: "m-idem" } },
    );
    expect(startLookup.kind).toBe("completed");
    if (startLookup.kind === "completed") {
      expect(startLookup.done.kind).toBe("moved");
    }

    const runLookup = await inst.lookup(
      { attempt: { operation: "op-run-unknown", restart: 0, fence: 1 }, key: "k-run-unknown", daemon: {}, capability: "exec", signal: new AbortController().signal },
      { verb: "run", request: { machine: "m-idem", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" } },
    );
    expect(runLookup.kind).toBe("unknown");
  });

  test("stamps canonical forge.* metadata, honors cx.ttlSeconds, derives accountIdentity, filters foreign sandboxes, and recovers via defaultLookupByAttempt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "boat-std-"));
    const mock = await startMockBoat(dir, 0, {
      disableOperationsLedger: true,
      accountId: "acct_boat_42",
      ignoreLabelFilter: true,
    });
    try {
      mock.seedSandbox({ name: "foreign-unlabeled", state: "stopped", labels: {} });
      mock.seedSandbox({
        name: "other-instance-box",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "boat-other" },
      });
      mock.seedSandbox({
        name: "unmanaged-box",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "false", [SW_META_INSTANCE]: "boat-std" },
      });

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

      const inst = await app.spec.configure(
        { size: "small" },
        { instance: "boat-std", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );

      const readCx = { instance: "boat-std", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };
      const identity = await inst.accountIdentity!(readCx);
      expect(identity).toEqual({ kind: "boat", accountId: "acct_boat_42" });
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);
      expect(scope).not.toContain(mock.token);

      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-boat-alloc",
        instanceId: "boat-std",
        daemon: { id: "dmn_boat_1" },
        accountScope: scope,
        leaseUntil,
        reapAction: "stop",
      });
      const allocCx = {
        attempt: { operation: "op-boat-1", restart: 0, fence: 1 },
        key: "k-boat-alloc",
        daemon: { id: "dmn_boat_1" },
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: meta,
        ttlSeconds: 3600,
      };
      const alloc = await inst.allocate!(allocCx, { name: "boat-owned", spec: { memory_mib: 4096 } });
      expect(mock.getSandbox("boat-owned")?.ttlSeconds).toBe(3600);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: "k-boat-alloc",
        [SW_META_OWNER_DAEMON]: "dmn_boat_1",
        [SW_META_ACCOUNT_SCOPE]: scope,
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_INSTANCE]: "boat-std",
      });

      const inv = await inst.list(readCx, { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["boat-owned"]);
      expect(inv.resources[0]?.metadata).toMatchObject(meta);

      const allocLook = await inst.lookup!(
        { attempt: { operation: "op-boat-1", restart: 0, fence: 1 }, key: "k-boat-alloc", daemon: { id: "dmn_boat_1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "boat-owned", spec: {} } },
      );
      expect(allocLook.kind).toBe("completed");
      const absentLook = await inst.lookup!(
        { attempt: { operation: "op-boat-miss", restart: 0, fence: 1 }, key: "k-boat-miss", daemon: { id: "dmn_boat_1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "boat-missing", spec: {} } },
      );
      expect(absentLook.kind).toBe("absent");

      await inst.delete!(
        { attempt: { operation: "op-boat-del", restart: 0, fence: 1 }, key: "k-boat-del", daemon: { id: "dmn_boat_1" }, capability: "machine.delete.v1", signal: new AbortController().signal },
        { id: alloc.resource.id, generation: alloc.resource.generation },
      );
      const delLook = await inst.lookup!(
        { attempt: { operation: "op-boat-del", restart: 0, fence: 1 }, key: "k-boat-del", daemon: { id: "dmn_boat_1" }, capability: "test", signal: new AbortController().signal },
        { verb: "delete", request: { id: alloc.resource.id, generation: alloc.resource.generation } },
      );
      expect(delLook.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("sends Idempotency-Key on /host, surfaces partial/total port-exposure failures, honors lease_until in allocate(), and redacts _token on sandboxToResource address", async () => {
    const fixedNow = new Date("2026-11-28T10:00:00Z");
    const seenHostHeaders: Array<Record<string, string> | undefined> = [];
    let seenAllocTtl: number | undefined;
    let hostMode: "partial" | "total-fail" | "preview-ok" = "partial";

    const fakeNet = {
      async http(
        _dest: string,
        req: { method: string; path: string; json?: Record<string, unknown>; headers?: Record<string, string> },
      ): Promise<HttpResponse> {
        const mk = (status: number, body: unknown): HttpResponse => {
          const text = JSON.stringify(body);
          return {
            status,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => body as T,
            header: () => undefined,
          };
        };
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk(200, {
            sandboxes: [
              {
                id: "bx_tok",
                name: "boat-tok",
                state: "running",
                memoryGB: 4,
                address: "https://bx-tok-3000.on.boat.dev?_token=leak_me_not",
                labels: { "sw.managed": "true", "sw.instance": "boat-h" },
              },
            ],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes") {
          seenAllocTtl = req.json?.ttlSeconds as number | undefined;
          return mk(201, {
            id: "bx_h1",
            name: String(req.json?.name ?? "boat-h1"),
            state: "running",
            memoryGB: 4,
            address: "https://bx-h1-3000.on.boat.dev?_token=secret_alloc_tok",
          });
        }
        if (req.method === "POST" && req.path.endsWith("/host")) {
          seenHostHeaders.push(req.headers);
          const port = Number(req.json?.port ?? 3000);
          if (hostMode === "total-fail" || (hostMode === "partial" && port === 4000)) {
            return mk(500, { error: "edge_down", message: `port ${port} failed` });
          }
          return mk(200, { ok: true, url: `https://bx-${port}.on.boat.dev?_token=host_secret` });
        }
        if (req.method === "POST" && req.path.endsWith("/commands")) {
          return mk(200, { exitCode: 0, stdout: "", stderr: "" });
        }
        return mk(404, { error: "not_found" });
      },
    } as unknown as Net;

    const app = createBoatProvider();
    const inst = await app.spec.configure(
      { size: "small", expose_ports: [3000, 4000] },
      { instance: "boat-h", clock: { now: () => fixedNow, isManual: () => true }, net: fakeNet },
    );

    // 1. Inventory redacts _token on sandboxToResource address.
    const listed = await inst.list(
      { instance: "boat-h", clock: { now: () => fixedNow, isManual: () => true }, signal: new AbortController().signal },
      { names: [] },
    );
    expect(listed.resources[0]?.address).toBe("https://bx-tok-3000.on.boat.dev");
    expect(JSON.stringify(listed)).not.toContain("leak_me_not");

    // 2. allocate() honors lease_until (45 min = 2700s), sends Idempotency-Key on /host, and surfaces partial port errors.
    hostMode = "partial";
    const partialAlloc = await inst.allocate!(
      {
        attempt: { operation: "op-lease", restart: 0, fence: 1 },
        key: "k-lease-1",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "boat-lease", spec: { memory_mib: 4096 }, lease_until: "2026-11-28T10:45:00Z" },
    );
    expect(seenAllocTtl).toBe(2700);
    expect(seenHostHeaders.length).toBe(2);
    expect(seenHostHeaders.every((h) => Boolean(h?.["Idempotency-Key"]))).toBe(true);
    const partialNative = partialAlloc.native as Record<string, unknown>;
    expect(partialNative.port_exposure_status).toBe("partial");
    expect(partialNative.hosted_port_errors).toEqual([
      expect.objectContaining({ port: 4000 }),
    ]);

    // 3. Total port-exposure failure surfaces port_exposure_status="failed" and hosted_port_errors (and redacts _token).
    hostMode = "total-fail";
    const failAlloc = await inst.allocate!(
      {
        attempt: { operation: "op-fail", restart: 0, fence: 1 },
        key: "k-fail-ports",
        daemon: {},
        capability: "machine.create.v1",
        signal: new AbortController().signal,
        metadata: {},
      },
      { name: "boat-total-fail", spec: { memory_mib: 4096 } },
    );
    expect(failAlloc.resource.address).toBe("https://bx-h1-3000.on.boat.dev");
    expect(JSON.stringify(failAlloc)).not.toContain("secret_alloc_tok");
    const failNative = failAlloc.native as Record<string, unknown>;
    expect(failNative.port_exposure_status).toBe("failed");
    expect((failNative.hosted_port_errors as unknown[]).length).toBe(2);

    // 4. preview() sends Idempotency-Key on POST /host.
    seenHostHeaders.length = 0;
    hostMode = "preview-ok";
    const preview = await inst.preview!(
      { instance: "boat-h", clock: { now: () => fixedNow, isManual: () => true }, signal: new AbortController().signal },
      "boat-tok",
      3000,
    );
    expect(preview.url).toBe("https://bx-3000.on.boat.dev");
    expect(seenHostHeaders[0]?.["Idempotency-Key"]).toBe("preview:boat-h:bx_tok:3000");
  });

  test("G06: run() and lookup() never coerce null/missing/non-integer exit status to 0", async () => {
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
    const app = createBoatProvider();
    const clock = { now: () => new Date("2026-12-04T00:00:00Z"), isManual: () => true };

    for (const badBody of [
      { exitCode: null, stdout: "partial\n", stderr: "" },
      { stdout: "partial\n", stderr: "" },
      { exitCode: "3", stdout: "", stderr: "" },
      { exitCode: 3.7, stdout: "", stderr: "" },
    ]) {
      const fakeNet = {
        async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
            return mk(200, {
              sandboxes: [{ id: "bx_1", name: "m1", state: "running", labels: { "sw.instance": "boat" } }],
            });
          }
          if (req.method === "GET" && req.path.startsWith("/operations/")) {
            return mk(200, { key: "k-lookup", method: "POST", path: "/sandboxes/bx_1/commands", status: 200, response: badBody });
          }
          return mk(200, badBody);
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      await expect(
        inst.run!(
          { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "exec", signal: new AbortController().signal },
          { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 60_000, timeoutRaw: "PT60S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);

      const found = await inst.lookup!(
        { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-lookup", daemon: {}, capability: "exec", signal: new AbortController().signal },
        { verb: "run", request: { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 60_000, timeoutRaw: "PT60S" } },
      );
      expect(found.kind).toBe("unknown");
    }
  });

  test("G07: truncated 2xx write bodies and shapeless 202 envelopes throw OutcomeUnknown", async () => {
    const mkRaw = (status: number, raw: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(raw),
      text: () => raw,
      json: <T>() => JSON.parse(raw) as T,
      header: () => undefined,
    });
    const app = createBoatProvider();
    const clock = { now: () => new Date("2026-12-04T00:00:00Z"), isManual: () => true };
    const cx = (key: string) => ({
      attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "machine",
      signal: new AbortController().signal,
      metadata: {},
    });
    const stoppedBox = { id: "bx_1", name: "m1", state: "stopped", generation: 3, labels: { "sw.instance": "boat" } };

    // allocate truncated 202
    {
      const fakeNet = {
        async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET") return mkRaw(200, JSON.stringify({ sandboxes: [] }));
          return mkRaw(202, '{"ok":true,"sandbox":{"id":"bx_1"');
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      await expect(inst.allocate!(cx("k1"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    // allocate shapeless 202
    {
      const fakeNet = {
        async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET") return mkRaw(200, JSON.stringify({ sandboxes: [] }));
          return mkRaw(202, JSON.stringify({ ok: true, type: "sandbox.created" }));
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      await expect(inst.allocate!(cx("k2"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    // delete truncated 200
    {
      const fakeNet = {
        async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/operations/")) return mkRaw(404, "{}");
          if (req.method === "GET") return mkRaw(200, JSON.stringify({ sandboxes: [stoppedBox] }));
          return mkRaw(200, '{"id":"bx_1","name":"m1"');
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      await expect(inst.delete!(cx("k3"), { id: "bx_1", generation: 3 })).rejects.toBeInstanceOf(OutcomeUnknown);
    }

    // start truncated 200
    {
      const fakeNet = {
        async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/operations/")) return mkRaw(404, "{}");
          if (req.method === "GET") return mkRaw(200, JSON.stringify({ sandboxes: [stoppedBox] }));
          return mkRaw(200, '{"sandbox":{"id":"bx_1"');
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      await expect(inst.start!(cx("k4"), { resource: "m1", generation: 3 })).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });

  test("G09: malformed 200 inventory envelope reports unavailable/incomplete instead of complete empty", async () => {
    const app = createBoatProvider();
    const clock = { now: () => new Date("2026-12-04T00:00:00Z"), isManual: () => true };
    for (const body of [{ ok: true, revision: 7 }, { sandboxes: null, revision: 7 }, { sandboxes: ["not-an-object"] }]) {
      const raw = JSON.stringify(body);
      const fakeNet = {
        async http(): Promise<HttpResponse> {
          return { status: 200, headers: [], body: new TextEncoder().encode(raw), text: () => raw, json: <T>() => JSON.parse(raw) as T, header: () => undefined };
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "boat", clock, net: fakeNet });
      const page = await inst.list({ instance: "boat", clock, signal: new AbortController().signal }, { names: [] });
      expect(page.coverage[0]?.status).toBe("unavailable");
      expect(page.coverage[0]?.complete).toBe(false);
    }
  });

  test("G10: _token is stripped across delete, restore, start, and lookup replay receipts", async () => {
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
    const leaky = {
      id: "bx_1",
      name: "boat-s-1",
      state: "stopped",
      generation: 3,
      address: "https://bx-1-3000.on.boat.dev?_token=leak_me",
      labels: { "sw.instance": "boat-s" },
    };
    const fakeNet = {
      async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) return mk(200, { sandboxes: [leaky] });
        if (req.method === "GET" && req.path === "/operations/k-del") {
          return mk(200, { key: "k-del", method: "DELETE", path: "/sandboxes/bx_1", status: 200, response: leaky });
        }
        if (req.method === "GET" && req.path === "/operations/k-res") {
          return mk(200, { key: "k-res", method: "POST", path: "/saved-snapshots/forge-boat-s-abc/restore", status: 200, response: leaky });
        }
        if (req.method === "GET" && req.path === "/operations/k-start") {
          return mk(200, { key: "k-start", method: "POST", path: "/sandboxes/bx_1/resume", status: 200, response: { sandbox: leaky, changed: true } });
        }
        if (req.method === "DELETE" && req.path === "/sandboxes/bx_1") {
          return mk(200, { sandbox: leaky });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createBoatProvider({ enableOperationsLedger: true });
    const clock = { now: () => new Date("2026-12-04T00:00:00Z"), isManual: () => true };
    const inst = await app.spec.configure({}, { instance: "boat-s", clock, net: fakeNet });
    const cx = (key: string) => ({
      attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "machine",
      signal: new AbortController().signal,
    });

    const delReplay = await inst.delete!(cx("k-del"), { id: "bx_1", generation: 3 });
    const delFresh = await inst.delete!(cx("k-del-fresh"), { id: "bx_1", generation: 3 });
    const resReplay = await inst.restore!(cx("k-res"), {
      capture: "forge-boat-s-abc",
      into: { in_place: { resource: "boat-s-1", generation: 3 } },
    });
    const startReplay = await inst.start!(cx("k-start"), { resource: "boat-s-1", generation: 3 });
    const lookupDel = await inst.lookup!(
      { attempt: { operation: "op-l", restart: 0, fence: 1 }, key: "k-del", daemon: {}, capability: "delete", signal: new AbortController().signal },
      { verb: "delete", request: { id: "bx_1", generation: 3 } },
    );

    for (const item of [delReplay, delFresh, resReplay, startReplay, lookupDel]) {
      expect(JSON.stringify(item)).not.toContain("leak_me");
      expect(JSON.stringify(item)).not.toContain("_token");
    }
  });

  test("run() preserves OutcomeUnknown with SW_BROKER_BODY_LIMIT diagnostic on oversized /commands response", async () => {
    const mk = (status: number, body: unknown): HttpResponse => {
      const raw = Buffer.from(JSON.stringify(body), "utf8");
      return {
        status,
        headers: [["content-type", "application/json"]],
        body: raw,
        header: (n: string) => (n.toLowerCase() === "content-type" ? "application/json" : undefined),
        text: () => raw.toString("utf8"),
        json: <T = unknown>() => JSON.parse(raw.toString("utf8")) as T,
      };
    };
    const fakeNet = {
      async http(_d: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/sandboxes")) {
          return mk(200, {
            sandboxes: [
              { id: "bx_big", name: "big-out", state: "running", generation: 1, labels: { "sw.instance": "boat-s" } },
            ],
          });
        }
        if (req.method === "POST" && req.path === "/sandboxes/bx_big/commands") {
          throw new NetError(
            "io",
            "sw-broker",
            "the answer's body exceeded the 4194304-byte limit",
            undefined,
            true,
            "body_limit",
            4 * 1024 * 1024,
          );
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createBoatProvider();
    const clock = { now: () => new Date("2026-12-15T00:00:00Z"), isManual: () => true };
    const inst = await app.spec.configure({}, { instance: "boat-s", clock, net: fakeNet });
    const cx = {
      attempt: { operation: "op-big", restart: 0, fence: 1 },
      key: "k-big",
      daemon: {},
      capability: "machine.exec.v1",
      signal: new AbortController().signal,
    };
    const output = {
      stdout: async () => {},
      stderr: async () => {},
      truncated: () => {},
    };

    let caught: unknown;
    try {
      await inst.run!(cx, { machine: "big-out", dir: "home", argv: ["base64", "30mb.bin"], timeoutMs: 30_000, timeoutRaw: "30s" }, output);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OutcomeUnknown);
    const unknown = caught as OutcomeUnknown;
    expect(unknown.upstream?.code).toBe(Reason.SW_BROKER_BODY_LIMIT);
    expect(unknown.causeMessage).toContain(Reason.SW_BROKER_BODY_LIMIT);
    expect(unknown.causeMessage).toContain("4194304-byte limit");
    expect(unknown.causeMessage).not.toContain("aborted");
  });
});
