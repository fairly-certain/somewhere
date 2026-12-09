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
  createDaytonaProvider,
  DAYTONA_TIERS,
  daytonaSnapshotNameFor,
  DEFAULT_DAYTONA_API_BASE,
  DEFAULT_DAYTONA_TOOLBOX_EU_BASE,
  DEFAULT_DAYTONA_TOOLBOX_US_BASE,
  selectToolboxDestination,
} from "../src/provider.ts";
import { startMockDaytona } from "./mock-daytona.ts";

describe("provider-daytona manifest, routing, and economics", () => {
  test("declares Daytona API + EU/US toolbox destinations with bearer auth and all 8 verbs", () => {
    const app = createDaytonaProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-daytona");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("daytona");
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
      { name: "daytona-api", base: DEFAULT_DAYTONA_API_BASE, account: "DAYTONA_API_KEY", credential: "bearer" },
      { name: "daytona-toolbox-eu", base: DEFAULT_DAYTONA_TOOLBOX_EU_BASE, account: "DAYTONA_API_KEY", credential: "bearer" },
      { name: "daytona-toolbox-us", base: DEFAULT_DAYTONA_TOOLBOX_US_BASE, account: "DAYTONA_API_KEY", credential: "bearer" },
    ]);
  });

  test("selects regional toolbox destination from sandbox metadata and defaults to eu", () => {
    expect(selectToolboxDestination({ id: "1", state: "started", toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox" })).toBe("daytona-toolbox-eu");
    expect(selectToolboxDestination({ id: "2", state: "started", toolboxProxyUrl: "https://proxy.app.daytona.io/toolbox" })).toBe("daytona-toolbox-us");
    expect(selectToolboxDestination({ id: "3", state: "started", target: "us" })).toBe("daytona-toolbox-us");
    expect(selectToolboxDestination({ id: "4", state: "started" })).toBe("daytona-toolbox-eu");
  });

  test("generates deterministic snapshot names and accurate PAYG economics", async () => {
    const s1 = daytonaSnapshotNameFor("daytona-eu", "k1");
    const s2 = daytonaSnapshotNameFor("daytona-eu", "k1");
    expect(s1).toBe(s2);
    expect(s1).toMatch(/^forge-daytona-eu-[0-9a-f]{20}$/);

    const app = createDaytonaProvider();
    const fakeNet = {
      async http(): Promise<HttpResponse> {
        const body = { items: [] };
        const text = JSON.stringify(body);
        return {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => body as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const inst = await app.spec.configure(
      { size: "small", auto_stop_minutes: 15 },
      { instance: "daytona", clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true }, net: fakeNet },
    );
    const econ = await inst.economics!({
      instance: "daytona",
      clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true },
      signal: new AbortController().signal,
    });
    expect(econ.billing_model).toBe("payg");
    expect(econ.source).toBe("provider_default");
    expect(selectPriceTier(econ, 1024)?.running_usd_per_hour).toBe(DAYTONA_TIERS.small.rate);
    expect(formatEconomicsSummary(econ, 1024)).toContain("$0.067/h");
  });

  test("resolves organizationId via /api-keys/current (even when /organizations returns 401), reads live /usage quotas, and honours optional prepaid_credit_usd", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-econ-"));
    const mock = await startMockDaytona(dir, 0, {
      orgId: "org_live_key_123",
      organizationsStatus: 401,
      orgUsage: {
        regionUsage: [
          {
            regionId: "eu",
            sandboxClass: "container",
            totalCpuQuota: 10,
            totalMemoryQuota: 6,
            totalDiskQuota: 30,
            currentCpuUsage: 2,
            currentMemoryUsage: 2,
            currentDiskUsage: 5,
          },
        ],
        totalSnapshotQuota: 30,
        currentSnapshotUsage: 4,
      },
    });
    try {
      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
      });
      const realNet = {
        async http(dest: string, req: { method: string; path: string; headers?: Record<string, string> }): Promise<HttpResponse> {
          const base = dest === "daytona-api" ? mock.apiBase : mock.toolboxBase;
          const resp = await fetch(`${base}${req.path}`, {
            method: req.method,
            headers: {
              Authorization: `Bearer ${mock.token}`,
              ...(req.headers ?? {}),
            },
            tls: { ca: Bun.file(mock.caPath) },
          } as RequestInit);
          const text = await resp.text();
          return {
            status: resp.status,
            headers: [...resp.headers.entries()],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => JSON.parse(text) as T,
            header: (name: string) => resp.headers.get(name) ?? undefined,
          };
        },
      } as unknown as Net;
      const clock = { now: () => new Date("2026-12-09T22:00:00Z"), isManual: () => true };
      const readCx = { instance: "daytona", clock, signal: new AbortController().signal };

      const inst = await app.spec.configure({ region: "eu" }, { instance: "daytona", clock, net: realNet });
      const identity = await inst.accountIdentity!(readCx);
      expect(identity).toEqual({ kind: "daytona", accountId: "org_live_key_123" });

      const econ = await inst.economics!(readCx);
      expect(econ.source).toBe("api");
      expect(econ.billing_model).toBe("payg");
      expect(econ.allowance).toBeUndefined();
      expect(econ.quotas?.can_start).toBe(true);
      expect(econ.quotas?.saved_snapshots).toEqual({ used: 4, limit: 30, remaining: 26 });
      expect(econ.tiers.find((t) => t.size === "large")?.available).toBe(false);
      expect(econ.tiers.find((t) => t.size === "medium")?.available).toBe(true);
      expect(econ.notes).toContain("eu quota 2/10 vCPU, 2/6 GiB RAM, 5/30 GiB disk");

      const creditInst = await app.spec.configure(
        { region: "eu", size: "small", prepaid_credit_usd: 199.49 },
        { instance: "daytona", clock, net: realNet },
      );
      const creditEcon = await creditInst.economics!(readCx);
      expect(creditEcon.billing_model).toBe("included_pool");
      expect(creditEcon.allowance?.included_remaining_usd).toBe(199.49);
      expect(creditEcon.notes).toContain("prepaid credit configured ($199.49)");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("marks can_start false when Daytona region CPU or memory quota is exhausted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-quota-"));
    const mock = await startMockDaytona(dir, 0, {
      organizationsStatus: 401,
      orgUsage: {
        regionUsage: [
          {
            regionId: "eu",
            sandboxClass: "container",
            totalCpuQuota: 4,
            totalMemoryQuota: 4,
            totalDiskQuota: 30,
            currentCpuUsage: 4,
            currentMemoryUsage: 2,
            currentDiskUsage: 5,
          },
        ],
        totalSnapshotQuota: 30,
        currentSnapshotUsage: 0,
      },
    });
    try {
      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
      });
      const realNet = {
        async http(dest: string, req: { method: string; path: string; headers?: Record<string, string> }): Promise<HttpResponse> {
          const base = dest === "daytona-api" ? mock.apiBase : mock.toolboxBase;
          const resp = await fetch(`${base}${req.path}`, {
            method: req.method,
            headers: {
              Authorization: `Bearer ${mock.token}`,
              ...(req.headers ?? {}),
            },
            tls: { ca: Bun.file(mock.caPath) },
          } as RequestInit);
          const text = await resp.text();
          return {
            status: resp.status,
            headers: [...resp.headers.entries()],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => JSON.parse(text) as T,
            header: (name: string) => resp.headers.get(name) ?? undefined,
          };
        },
      } as unknown as Net;
      const clock = { now: () => new Date("2026-12-09T22:00:00Z"), isManual: () => true };
      const inst = await app.spec.configure({ region: "eu", size: "small" }, { instance: "daytona", clock, net: realNet });
      const econ = await inst.economics!({ instance: "daytona", clock, signal: new AbortController().signal });
      expect(econ.quotas?.can_start).toBe(false);
      expect(econ.quotas?.start_blocked_reason).toContain("CPU quota exhausted");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("run() splits stdout and stderr cleanly over merged toolbox execute", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-unit-"));
    const mock = await startMockDaytona(dir);
    try {
      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
      });
      const realNet = {
        async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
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
        { size: "small", expose_ports: [30000] },
        { instance: "daytona-test", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const alloc = await inst.allocate!(
        { attempt: { operation: "op1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "machine.create.v1", signal: new AbortController().signal, metadata: {} },
        { name: "m1", spec: {} },
      );
      expect(alloc.resource.name).toBe("m1");
      const started = await inst.start!(
        { attempt: { operation: "op1b", restart: 0, fence: 1 }, key: "k-1b", daemon: {}, capability: "machine.start.v1", signal: new AbortController().signal },
        { resource: "m1" },
      );
      expect(started.resource.address).toMatch(/^https:\/\/30000-dt-\d+\.daytonaproxy01\.eu$/);
      expect(JSON.stringify(started)).not.toContain("tok_dt");

      const preview = await inst.preview!(
        {
          instance: "daytona-test",
          clock: { now: () => new Date(), isManual: () => false },
          signal: new AbortController().signal,
        },
        "m1",
        30000,
      );
      expect(preview.url).toBe(started.resource.address!);
      expect(preview.token_protected).toBe(true);
      expect(preview.headers?.["X-Daytona-Preview-Token"]).toMatch(/^tok_dt/);

      const outs: string[] = [];
      const errs: string[] = [];
      const ran = await inst.run!(
        { attempt: { operation: "op2", restart: 0, fence: 1 }, key: "k-2", daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "m1", argv: ["sh", "-c", "echo OUT1; echo ERR1 >&2; exit 7"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 7 });
      expect(outs.join("")).toBe("OUT1\n");
      expect(errs.join("")).toBe("ERR1\n");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("delete() waits for async teardown and lagging /sandbox list before returning", async () => {
    const jsonResp = (status: number, body: unknown): HttpResponse => {
      const text = body === undefined ? "" : JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => (body as T),
        header: () => undefined,
      };
    };

    const sb = {
      id: "sb-async-1",
      name: "b-daytona-1",
      state: "stopped",
      generation: 1,
      memory: 1,
      labels: { "sw.instance": "daytona", "sw.name": "b-daytona-1" },
    };
    let deleted = false;
    let getAfterDelete = 0;
    let listAfterDelete = 0;

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          return jsonResp(404, { message: "not found" });
        }
        if (req.method === "DELETE" && req.path === "/sandbox/sb-async-1") {
          deleted = true;
          return jsonResp(202, undefined);
        }
        if (req.method === "GET" && req.path === "/sandbox/sb-async-1") {
          if (!deleted) return jsonResp(200, sb);
          getAfterDelete++;
          if (getAfterDelete <= 2) {
            return jsonResp(200, { ...sb, state: "destroying" });
          }
          return jsonResp(404, { message: "not found" });
        }
        if (req.method === "GET" && req.path === "/sandbox") {
          if (!deleted) return jsonResp(200, { items: [sb] });
          listAfterDelete++;
          // Simulate Daytona's /sandbox list lagging behind GET /sandbox/{id} by 2 polls.
          if (listAfterDelete <= 2) {
            return jsonResp(200, { items: [sb] });
          }
          return jsonResp(200, { items: [] });
        }
        return jsonResp(404, { message: `unhandled ${req.method} ${req.path}` });
      },
    } as unknown as Net;

    const app = createDaytonaProvider({ pollIntervalMs: 5, deleteWaitTimeoutMs: 2_000 });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "daytona", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );

    const receipt = await inst.delete!(
      {
        attempt: { operation: "op-del-1", restart: 0, fence: 1 },
        key: "k-del-1",
        daemon: {},
        capability: "machine.delete.v1",
        signal: new AbortController().signal,
      },
      { id: "sb-async-1", generation: 1 },
    );
    expect(receipt.action).toBe("delete");
    expect(receipt.resource.id).toBe("sb-async-1");
    expect(getAfterDelete).toBeGreaterThanOrEqual(3);
    expect(listAfterDelete).toBeGreaterThanOrEqual(3);

    // An immediate post-delete inventory read must observe zero sandboxes.
    const inv = await inst.list(
      { instance: "daytona", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal },
      { names: [] },
    );
    expect(inv.resources).toHaveLength(0);
  });

  test("list() and delete() treat destroyed tombstones as absent", async () => {
    const jsonResp = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => (body as T),
        header: () => undefined,
      };
    };

    let state = "stopped";
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          return jsonResp(404, { message: "not found" });
        }
        const sb = {
          id: "sb-tomb-1",
          name: "b-daytona-tomb",
          state,
          generation: 1,
          memory: 1,
          labels: { "sw.instance": "daytona", "sw.name": "b-daytona-tomb" },
        };
        if (req.method === "DELETE" && req.path === "/sandbox/sb-tomb-1") {
          state = "destroyed";
          return jsonResp(200, { ...sb, state });
        }
        if (req.method === "GET" && req.path === "/sandbox/sb-tomb-1") {
          return jsonResp(200, sb);
        }
        if (req.method === "GET" && req.path === "/sandbox") {
          return jsonResp(200, { items: [sb] });
        }
        return jsonResp(404, { message: "not found" });
      },
    } as unknown as Net;

    const app = createDaytonaProvider({ pollIntervalMs: 5, deleteWaitTimeoutMs: 1_000 });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "daytona", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );

    await inst.delete!(
      {
        attempt: { operation: "op-del-tomb", restart: 0, fence: 1 },
        key: "k-del-tomb",
        daemon: {},
        capability: "machine.delete.v1",
        signal: new AbortController().signal,
      },
      { id: "sb-tomb-1", generation: 1 },
    );
    const inv = await inst.list(
      { instance: "daytona", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal },
      { names: [] },
    );
    expect(inv.resources).toHaveLength(0);
  });

  test("delete() retries DELETE when sandbox stays stopped and throws OutcomeUnknown on timeout", async () => {
    const jsonResp = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => (body as T),
        header: () => undefined,
      };
    };

    const sb = {
      id: "sb-stuck-1",
      name: "b-daytona-stuck",
      state: "stopped",
      generation: 1,
      memory: 1,
      labels: { "sw.instance": "daytona", "sw.name": "b-daytona-stuck" },
    };

    let deleteCalls = 0;
    let vanishOnRetry = true;
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          return jsonResp(404, { message: "not found" });
        }
        if (req.method === "DELETE" && req.path === "/sandbox/sb-stuck-1") {
          deleteCalls++;
          return jsonResp(200, sb);
        }
        const gone = vanishOnRetry && deleteCalls >= 2;
        if (req.method === "GET" && req.path === "/sandbox/sb-stuck-1") {
          return gone ? jsonResp(404, { message: "not found" }) : jsonResp(200, sb);
        }
        if (req.method === "GET" && req.path === "/sandbox") {
          return jsonResp(200, { items: gone ? [] : [sb] });
        }
        return jsonResp(404, { message: "not found" });
      },
    } as unknown as Net;

    const app = createDaytonaProvider({
      pollIntervalMs: 5,
      deleteWaitTimeoutMs: 120,
      deleteRetryAfterPolls: 2,
    });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "daytona", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );

    // 1. First DELETE leaves sandbox stopped; retry on poll 2 converges cleanly.
    const receipt = await inst.delete!(
      {
        attempt: { operation: "op-del-retry", restart: 0, fence: 1 },
        key: "k-del-retry",
        daemon: {},
        capability: "machine.delete.v1",
        signal: new AbortController().signal,
      },
      { id: "sb-stuck-1", generation: 1 },
    );
    expect(receipt.action).toBe("delete");
    expect(deleteCalls).toBe(2);

    // 2. If sandbox remains stuck past deadline, delete() surfaces OutcomeUnknown rather than claiming success.
    deleteCalls = 0;
    vanishOnRetry = false;
    await expect(
      inst.delete!(
        {
          attempt: { operation: "op-del-timeout", restart: 0, fence: 1 },
          key: "k-del-timeout",
          daemon: {},
          capability: "machine.delete.v1",
          signal: new AbortController().signal,
        },
        { id: "sb-stuck-1", generation: 1 },
      ),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
    expect(deleteCalls).toBeGreaterThanOrEqual(2);
  });

  test("stamps canonical forge.* metadata, honors cx.ttlSeconds as autoStopInterval, derives accountIdentity, filters foreign sandboxes, and recovers via defaultLookupByAttempt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-std-"));
    const mock = await startMockDaytona(dir, 0, { disableOperationsLedger: true, orgId: "org_daytona_99" });
    try {
      mock.seedSandbox({ name: "foreign-unlabeled", state: "stopped", labels: {} });
      mock.seedSandbox({
        name: "other-instance-dt",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "daytona-other", "sw.name": "other-instance-dt" },
      });
      mock.seedSandbox({
        name: "unmanaged-dt",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "false", [SW_META_INSTANCE]: "daytona-std", "sw.name": "unmanaged-dt" },
      });

      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
      });
      const realNet = {
        async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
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
        { instance: "daytona-std", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const readCx = { instance: "daytona-std", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };

      const identity = await inst.accountIdentity!(readCx);
      expect(identity).toEqual({ kind: "daytona", accountId: "org_daytona_99" });
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);
      expect(scope).not.toContain(mock.token);

      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-dt-alloc",
        instanceId: "daytona-std",
        daemon: { id: "dmn_dt" },
        accountScope: scope,
        leaseUntil,
        reapAction: "stop",
      });
      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-dt1", restart: 0, fence: 1 },
          key: "k-dt-alloc",
          daemon: { id: "dmn_dt" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: meta,
          ttlSeconds: 1200,
        },
        { name: "dt-owned", spec: {} },
      );
      expect(mock.getSandbox(alloc.resource.id)?.autoStopInterval).toBe(20);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: "k-dt-alloc",
        [SW_META_OWNER_DAEMON]: "dmn_dt",
        [SW_META_ACCOUNT_SCOPE]: scope,
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_INSTANCE]: "daytona-std",
      });

      const inv = await inst.list(readCx, { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["dt-owned"]);
      expect(inv.resources[0]?.metadata).toMatchObject(meta);

      const allocLook = await inst.lookup!(
        { attempt: { operation: "op-dt1", restart: 0, fence: 1 }, key: "k-dt-alloc", daemon: { id: "dmn_dt" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "dt-owned", spec: {} } },
      );
      expect(allocLook.kind).toBe("completed");
      const absentLook = await inst.lookup!(
        { attempt: { operation: "op-dt-miss", restart: 0, fence: 1 }, key: "k-dt-miss", daemon: { id: "dmn_dt" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "dt-missing", spec: {} } },
      );
      expect(absentLook.kind).toBe("absent");

      await inst.delete!(
        { attempt: { operation: "op-dt-del", restart: 0, fence: 1 }, key: "k-dt-del", daemon: { id: "dmn_dt" }, capability: "test", signal: new AbortController().signal },
        { id: alloc.resource.id, generation: alloc.resource.generation },
      );
      const delLook = await inst.lookup!(
        { attempt: { operation: "op-dt-del", restart: 0, fence: 1 }, key: "k-dt-del", daemon: { id: "dmn_dt" }, capability: "test", signal: new AbortController().signal },
        { verb: "delete", request: { id: alloc.resource.id, generation: alloc.resource.generation } },
      );
      expect(delLook.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("maps 5xx and truncated 2xx writes to OutcomeUnknown, preserves 429 Retry-After, guards inventory envelopes, and scopes retire() to owned snapshots", async () => {
    const rawResp = (status: number, text: string, headers: Array<[string, string]> = []): HttpResponse => ({
      status,
      headers,
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1],
    });

    const sb = {
      id: "sb-f-1",
      name: "dt-box",
      state: "stopped",
      generation: 1,
      memory: 1,
      labels: { "sw.instance": "daytona-f", "sw.name": "dt-box" },
    };
    let mode = "list-bad-envelope";
    const deletedSnapshots: string[] = [];

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/operations/")) return rawResp(404, '{"message":"not found"}');
        if (req.method === "GET" && req.path === "/sandbox") {
          if (mode === "list-bad-envelope") return rawResp(200, JSON.stringify({ data: [sb] }));
          if (mode === "list-truncated") return rawResp(200, '{"items":[');
          if (mode === "list-500") return rawResp(500, '{"error":"db down"}');
          if (mode === "alloc-500" || mode === "alloc-truncated" || mode === "alloc-429") return rawResp(200, JSON.stringify({ items: [] }));
          return rawResp(200, JSON.stringify({ items: [sb] }));
        }
        if (req.method === "POST" && req.path === "/sandbox") {
          if (mode === "alloc-500") return rawResp(500, '{"error":"internal crash"}');
          if (mode === "alloc-truncated") return rawResp(201, '{"id":"sb-cut","state":');
          if (mode === "alloc-429") {
            return rawResp(429, '{"message":"rate limit exceeded"}', [
              ["Retry-After", "23"],
              ["X-RateLimit-Remaining", "0"],
            ]);
          }
        }
        if (req.method === "POST" && req.path === "/sandbox/sb-f-1/start") {
          if (mode === "start-502") return rawResp(502, "bad gateway");
          if (mode === "start-truncated") return rawResp(200, '{"sandbox":');
        }
        if (req.method === "DELETE" && req.path === "/sandbox/sb-f-1") {
          return rawResp(503, '{"error":"unavailable"}');
        }
        if (req.method === "GET" && req.path === "/snapshots") {
          return rawResp(
            200,
            JSON.stringify({
              items: [
                { id: "snap-shared", name: "daytona-small" },
                { id: "snap-owned", name: "forge-daytona-f-abc123" },
              ],
            }),
          );
        }
        if (req.method === "DELETE" && req.path.startsWith("/snapshots/")) {
          deletedSnapshots.push(req.path);
          return rawResp(204, "");
        }
        return rawResp(404, '{"message":"unhandled"}');
      },
    } as unknown as Net;

    const app = createDaytonaProvider({ pollIntervalMs: 5 });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "daytona-f", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const readCx = { instance: "daytona-f", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
      metadata: {},
    });

    // 1. Inventory envelope safety: unexpected 200 shape, truncated JSON, and 500 -> unavailable (never checked/complete:true).
    for (const m of ["list-bad-envelope", "list-truncated", "list-500"]) {
      mode = m;
      const page = await inst.list(readCx, { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }

    // 2. 5xx & truncated 2xx writes -> OutcomeUnknown (never Refusal or SyntaxError).
    mode = "alloc-500";
    await expect(inst.allocate!(fx("k-a500"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "alloc-truncated";
    await expect(inst.allocate!(fx("k-at"), { name: "m1", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 3. HTTP 429 preserves Retry-After in message, hint, and upstream quotaHeaders.
    mode = "alloc-429";
    let err429: unknown;
    try {
      await inst.allocate!(fx("k-429"), { name: "m1", spec: {} });
    } catch (e) {
      err429 = e;
    }
    expect(err429).toBeInstanceOf(ProviderFailure);
    expect((err429 as ProviderFailure).message).toContain("retry-after=23");
    expect((err429 as ProviderFailure).hint).toContain("retry-after: 23");
    expect((err429 as ProviderFailure).upstream?.quotaHeaders?.["retry-after"]).toBe("23");

    mode = "start-502";
    await expect(inst.start!(fx("k-s502"), { resource: "dt-box" })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "start-truncated";
    await expect(inst.start!(fx("k-st"), { resource: "dt-box" })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "del-503";
    await expect(inst.delete!(fx("k-d503"), { id: "sb-f-1", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 4. retire() refuses arbitrary shared org snapshots & foreign instance snapshots, allows owned forge-* snapshot.
    await expect(inst.retire!(fx("k-ret-shared"), { capture: "daytona-small", resource: "dt-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    } satisfies Partial<Refusal>);
    await expect(inst.retire!(fx("k-ret-foreign"), { capture: "forge-other-inst-deadbeef", resource: "dt-box" })).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TARGET_ABSENT,
    } satisfies Partial<Refusal>);
    expect(deletedSnapshots).toEqual([]);

    const retired = await inst.retire!(fx("k-ret-owned"), { capture: "forge-daytona-f-abc123", resource: "dt-box" });
    expect(retired.action).toBe("retire");
    expect(deletedSnapshots).toEqual(["/snapshots/snap-owned"]);
  });

  test("G06: execToolbox rejects null/missing/non-integer exitCode with OutcomeUnknown", async () => {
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
    const app = createDaytonaProvider();
    for (const badExec of [{ exitCode: null, result: "" }, { result: "" }, { exitCode: "0", result: "" }, { exitCode: 1.5, result: "" }]) {
      const net = {
        async http(dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (dest === "daytona-api" && req.method === "GET" && req.path === "/sandbox") {
            return mk(200, [{ id: "sb-1", state: "started", labels: { "sw.instance": "dt", "sw.name": "m1" } }]);
          }
          return mk(200, badExec);
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: "dt", clock: { now: () => new Date(), isManual: () => false }, net });
      await expect(
        inst.run!(
          { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "exec", signal: new AbortController().signal },
          { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });

  test("G07: truncated 200 poll body during allocate/start/stop throws OutcomeUnknown", async () => {
    const mkRaw = (status: number, raw: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(raw),
      text: () => raw,
      json: <T>() => JSON.parse(raw) as T,
      header: () => undefined,
    });
    const app = createDaytonaProvider({ pollIntervalMs: 5 });
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path === "/sandbox") return mkRaw(200, "[]");
        if (req.method === "GET" && req.path.startsWith("/operations/")) return mkRaw(404, "{}");
        if (req.method === "POST" && req.path === "/sandbox") {
          return mkRaw(201, JSON.stringify({ id: "sb-poll", state: "creating", labels: { "sw.instance": "dt", "sw.name": "m1" } }));
        }
        if (req.method === "GET" && req.path === "/sandbox/sb-poll") {
          return mkRaw(200, '{"id":"sb-poll","state":"started"');
        }
        return mkRaw(404, "{}");
      },
    } as unknown as Net;
    const inst = await app.spec.configure({}, { instance: "dt", clock: { now: () => new Date(), isManual: () => false }, net });
    await expect(
      inst.allocate!(
        { attempt: { operation: "op-p", restart: 0, fence: 1 }, key: "k-poll", daemon: {}, capability: "create", signal: new AbortController().signal, metadata: {} },
        { name: "m1", spec: {} },
      ),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("G11: delete replay and lookup re-probe sandbox absence before returning completed", async () => {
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
    const sb = { id: "sb-stuck", state: "stopped", generation: 1, labels: { "sw.instance": "dt", "sw.name": "m1" } };
    let stillAlive = true;
    const opLedger = new Map<string, unknown>();
    const app = createDaytonaProvider({ pollIntervalMs: 5, deleteWaitTimeoutMs: 40, deleteRetryAfterPolls: 2, enableOperationsLedger: true });
    const net = {
      async http(_dest: string, req: { method: string; path: string; headers?: Record<string, string> }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path === "/sandbox") {
          return mk(200, stillAlive ? [sb] : []);
        }
        if (req.method === "GET" && req.path === "/sandbox/sb-stuck") {
          return stillAlive ? mk(200, sb) : mk(404, { message: "not found" });
        }
        if (req.method === "DELETE" && req.path === "/sandbox/sb-stuck") {
          const key = req.headers?.["Idempotency-Key"] ?? "k-del";
          opLedger.set(key, { key, method: "DELETE", path: "/sandbox/sb-stuck", status: 200, response: sb });
          return mk(200, sb);
        }
        if (req.method === "GET" && req.path.startsWith("/operations/")) {
          const key = decodeURIComponent(req.path.slice("/operations/".length));
          const op = opLedger.get(key);
          return op ? mk(200, op) : mk(404, {});
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const inst = await app.spec.configure({}, { instance: "dt", clock: { now: () => new Date(), isManual: () => false }, net });
    const delCx = { attempt: { operation: "op-del", restart: 0, fence: 1 }, key: "k-del", daemon: {}, capability: "delete", signal: new AbortController().signal };

    // 1. Initial delete times out because sandbox remains present.
    await expect(inst.delete!(delCx, { id: "sb-stuck", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 2. Lookup MUST NOT return completed while sandbox is still present.
    const foundWhileAlive = await inst.lookup!(delCx, { verb: "delete", request: { id: "sb-stuck", generation: 1 } });
    expect(foundWhileAlive.kind).toBe("unknown");

    // 3. Replaying delete() while still present MUST NOT return completed.
    await expect(inst.delete!(delCx, { id: "sb-stuck", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 4. Once sandbox actually disappears, both lookup() and replay delete() confirm completed.
    stillAlive = false;
    const foundGone = await inst.lookup!(delCx, { verb: "delete", request: { id: "sb-stuck", generation: 1 } });
    expect(foundGone.kind).toBe("completed");
    const delDone = await inst.delete!(delCx, { id: "sb-stuck", generation: 1 });
    expect(delDone.action).toBe("delete");
    expect(delDone.repeated).toBe(true);
  });

  test("allocate() selects snapshot tier from memory_mib/config and never sends cpu/memory/disk alongside snapshot", async () => {
    const jsonResp = (status: number, body: unknown): HttpResponse => {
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

    const runAllocate = async (
      config: Parameters<ReturnType<typeof createDaytonaProvider>["spec"]["configure"]>[0],
      spec: { memory_mib?: number },
    ): Promise<Record<string, unknown>> => {
      const seenPayloads: Array<Record<string, unknown>> = [];
      const fakeNet = {
        async http(_dest: string, req: { method: string; path: string; json?: unknown }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path === "/sandbox") return jsonResp(200, { items: [] });
          if (req.method === "POST" && req.path === "/sandbox") {
            const payload = (req.json ?? {}) as Record<string, unknown>;
            seenPayloads.push(payload);
            return jsonResp(200, {
              id: "sb-tier-1",
              name: String(payload.name ?? "m1"),
              state: "stopped",
              snapshot: payload.snapshot,
              generation: 1,
              labels: payload.labels ?? {},
            });
          }
          return jsonResp(404, { message: `unhandled ${req.method} ${req.path}` });
        },
      } as unknown as Net;
      const app = createDaytonaProvider({ pollIntervalMs: 5 });
      const inst = await app.spec.configure(config, {
        instance: "daytona-tier",
        clock: { now: () => new Date(), isManual: () => false },
        net: fakeNet,
      });
      await inst.allocate!(
        {
          attempt: { operation: "op-tier", restart: 0, fence: 1 },
          key: "k-tier",
          daemon: {},
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
        },
        { name: "m1", spec },
      );
      expect(seenPayloads).toHaveLength(1);
      return seenPayloads[0]!;
    };

    // 1. memory_mib: 4096 -> daytona-medium, no cpu/memory/disk keys.
    const med = await runAllocate({ size: "small" }, { memory_mib: 4096 });
    expect(med.snapshot).toBe("daytona-medium");
    expect("cpu" in med).toBe(false);
    expect("memory" in med).toBe(false);
    expect("disk" in med).toBe(false);

    // 2. memory_mib: 1024 -> daytona-small, no cpu/memory/disk keys.
    const small = await runAllocate({ size: "large" }, { memory_mib: 1024 });
    expect(small.snapshot).toBe("daytona-small");
    expect("cpu" in small).toBe(false);
    expect("memory" in small).toBe(false);
    expect("disk" in small).toBe(false);

    // 3. memory_mib: 8192 -> daytona-large, no cpu/memory/disk keys.
    const large = await runAllocate({ size: "small" }, { memory_mib: 8192 });
    expect(large.snapshot).toBe("daytona-large");
    expect("cpu" in large).toBe(false);
    expect("memory" in large).toBe(false);
    expect("disk" in large).toBe(false);

    // 4. config.memory_gib without request.spec.memory_mib selects matching tier and omits resource overrides.
    const fromConfigMem = await runAllocate({ cpu: 2, memory_gib: 4, disk_gib: 10 }, {});
    expect(fromConfigMem.snapshot).toBe("daytona-medium");
    expect("cpu" in fromConfigMem).toBe(false);
    expect("memory" in fromConfigMem).toBe(false);
    expect("disk" in fromConfigMem).toBe(false);

    // 5. Explicit config.snapshot is preserved and never sends cpu/memory/disk even with request/config resources.
    const pinned = await runAllocate(
      { snapshot: "custom-org-snap", cpu: 4, memory_gib: 8, disk_gib: 20 },
      { memory_mib: 4096 },
    );
    expect(pinned.snapshot).toBe("custom-org-snap");
    expect("cpu" in pinned).toBe(false);
    expect("memory" in pinned).toBe(false);
    expect("disk" in pinned).toBe(false);
  });

  test("handles eventual consistency when GET /sandbox lags behind POST /sandbox for start, exec, stop, and delete", async () => {
    const runScenario = async (initialState: "stopped" | "started") => {
      const dir = mkdtempSync(join(tmpdir(), `daytona-evc-${initialState}-`));
      const mock = await startMockDaytona(dir, 0, { omitFromList: true, initialState });
      try {
        const app = createDaytonaProvider({
          apiBase: mock.apiBase,
          toolboxEuBase: mock.toolboxBase,
          toolboxUsBase: mock.toolboxBase,
          pollIntervalMs: 5,
        });
        const realNet = {
          async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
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
          { instance: "daytona-evc", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
        );
        const fx = (key: string, capability: string) => ({
          attempt: { operation: key, restart: 0, fence: 1 },
          key,
          daemon: {},
          capability,
          signal: new AbortController().signal,
          metadata: {},
        });

        const alloc = await inst.allocate!(fx("k-alloc", "machine.create.v1"), { name: "evc-box", spec: {} });
        expect(alloc.resource.name).toBe("evc-box");

        // Confirm GET /sandbox is indeed omitting the newly created sandbox.
        const inv = await inst.list(
          { instance: "daytona-evc", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal },
          { names: [] },
        );
        expect(inv.resources).toHaveLength(0);

        // Immediate start succeeds via direct GET /sandbox/{id} fallback.
        const started = await inst.start!(fx("k-start", "machine.start.v1"), { resource: "evc-box" });
        expect(started.resource.id).toBe(alloc.resource.id);
        expect(started.resource.name).toBe("evc-box");
        expect(started.resource.state.kind).toBe("running");
        expect(started.changed).toBe(initialState === "stopped");

        // Immediate exec succeeds cleanly.
        const outs: string[] = [];
        const ran = await inst.run!(
          fx("k-exec", "exec"),
          { machine: "evc-box", argv: ["sh", "-c", "printf hello-evc"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
          {
            stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
            stderr: async () => {},
            truncated: () => {},
          },
        );
        expect(ran).toEqual({ kind: "exited", status: 0 });
        expect(outs.join("")).toBe("hello-evc");

        // Immediate stop succeeds via direct GET /sandbox/{id} fallback.
        const stopped = await inst.stop!(fx("k-stop", "machine.stop.v1"), { resource: "evc-box" });
        expect(stopped.resource.state.kind).toBe("stopped");

        // Immediate delete succeeds via direct GET /sandbox/{id} fallback.
        const deleted = await inst.delete!(fx("k-del", "machine.delete.v1"), {
          id: alloc.resource.id,
          generation: stopped.resource.generation,
        });
        expect(deleted.action).toBe("delete");
        expect(deleted.resource.id).toBe(alloc.resource.id);
        expect(mock.getSandbox(alloc.resource.id)).toBeUndefined();
      } finally {
        await mock.close();
        rmSync(dir, { recursive: true, force: true });
      }
    };

    await runScenario("stopped");
    await runScenario("started");
  });

  test("run() falls back to cached ID + GET /sandbox/{id} and hydrates labels when GET /sandbox omits the sandbox", async () => {
    const jsonResp = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => (body as T),
        header: () => undefined,
      };
    };

    let execAttempts = 0;
    const fakeNet = {
      async http(dest: string, req: { method: string; path: string; json?: { command?: string } }): Promise<HttpResponse> {
        if (dest === "daytona-api") {
          if (req.method === "GET" && req.path === "/sandbox") return jsonResp(200, { items: [] });
          if (req.method === "POST" && req.path === "/sandbox") {
            return jsonResp(200, {
              id: "sb-evc-run",
              name: "evc-run",
              state: "running",
              generation: 1,
              labels: { "sw.instance": "daytona-evc", "sw.name": "evc-run" },
            });
          }
          if (req.method === "GET" && req.path === "/sandbox/sb-evc-run") {
            // Return sandbox without labels to verify label hydration from allocate cache.
            return jsonResp(200, { id: "sb-evc-run", state: "running", generation: 1 });
          }
        }
        if (dest === "daytona-toolbox-eu" && req.method === "POST" && req.path === "/sb-evc-run/process/execute") {
          // allocate() probes the exec channel with /bin/true before reporting running; not a run() attempt.
          if (req.json?.command === "/bin/true") return jsonResp(200, { exitCode: 0, result: "" });
          execAttempts++;
          if (execAttempts === 1) {
            // Force cache miss retry through resolveTarget(false) -> listSandboxes() -> getSandbox(cachedId).
            return jsonResp(503, { message: "transient toolbox hiccup" });
          }
          return jsonResp(200, { exitCode: 0, stdout: "ok-after-fallback\n", stderr: "" });
        }
        return jsonResp(404, { message: `unhandled ${dest} ${req.method} ${req.path}` });
      },
    } as unknown as Net;

    const app = createDaytonaProvider({ pollIntervalMs: 5 });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "daytona-evc", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
      metadata: {},
    });

    await inst.allocate!(fx("k-alloc-r"), { name: "evc-run", spec: {} });
    const outs: string[] = [];
    const ran = await inst.run!(
      fx("k-exec-r"),
      { machine: "evc-run", argv: ["echo", "ok"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
      {
        stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
        stderr: async () => {},
        truncated: () => {},
      },
    );
    expect(execAttempts).toBe(2);
    expect(ran).toEqual({ kind: "exited", status: 0 });
    expect(outs.join("")).toBe("ok-after-fallback\n");
  });

  test("raises SW_PROVIDER_TARGET_ABSENT when both GET /sandbox and GET /sandbox/{id} are absent or foreign", async () => {
    const dir = mkdtempSync(join(tmpdir(), "daytona-absent-"));
    const mock = await startMockDaytona(dir, 0, { omitFromList: true });
    try {
      mock.seedSandbox({
        id: "dt-foreign",
        name: "foreign-box",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "daytona-other", "sw.name": "foreign-box" },
      });

      const app = createDaytonaProvider({
        apiBase: mock.apiBase,
        toolboxEuBase: mock.toolboxBase,
        toolboxUsBase: mock.toolboxBase,
        pollIntervalMs: 5,
      });
      const realNet = {
        async http(dest: string, req: { method: string; path: string; json?: unknown; headers?: Record<string, string> }): Promise<HttpResponse> {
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
        { instance: "daytona-abs", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const fx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "test",
        signal: new AbortController().signal,
        metadata: {},
      });

      // 1. Unknown machine raises SW_PROVIDER_TARGET_ABSENT on start, exec, and delete.
      await expect(inst.start!(fx("k-s-miss"), { resource: "no-such-box" })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);
      await expect(
        inst.run!(
          fx("k-r-miss"),
          { machine: "no-such-box", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);
      await expect(inst.delete!(fx("k-d-miss"), { id: "dt-missing", generation: 1 })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);

      // 2. Previously allocated sandbox deleted externally (404 on both GET /sandbox and GET /sandbox/{id}) raises SW_PROVIDER_TARGET_ABSENT.
      const alloc = await inst.allocate!(fx("k-alloc-vanish"), { name: "vanishing-box", spec: {} });
      mock.deleteSandboxExternally(alloc.resource.id);

      await expect(inst.start!(fx("k-s-vanish"), { resource: "vanishing-box" })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);
      await expect(
        inst.run!(
          fx("k-r-vanish"),
          { machine: "vanishing-box", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);
      await expect(inst.delete!(fx("k-d-vanish"), { id: alloc.resource.id, generation: alloc.resource.generation })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);

      // 3. Direct GET fallback in delete() still enforces instance ownership isolation.
      await expect(inst.delete!(fx("k-d-foreign"), { id: "dt-foreign", generation: 1 })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_TARGET_ABSENT,
      } satisfies Partial<Refusal>);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("sends zero /operations/ probes and omits preserveId on non-loopback production URLs", async () => {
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
    const seenPaths: string[] = [];
    const createPayloads: Array<Record<string, unknown>> = [];
    let sb: Record<string, unknown> | undefined = {
      id: "dt-prod-1",
      name: "prod-box",
      state: "stopped",
      generation: 1,
      labels: { "sw.instance": "dt-prod", "sw.name": "prod-box" },
    };
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: Record<string, unknown> }): Promise<HttpResponse> {
        seenPaths.push(`${req.method} ${req.path}`);
        if (req.path.startsWith("/operations/")) {
          throw new Error(`unexpected speculative operations probe: ${req.path}`);
        }
        if (req.method === "GET" && req.path === "/sandbox") return mk(200, { items: sb ? [sb] : [] });
        if (req.method === "GET" && req.path === "/sandbox/dt-prod-1") return sb ? mk(200, sb) : mk(404, { message: "not found" });
        if (req.method === "POST" && req.path === "/sandbox/dt-prod-1/start") {
          sb = { ...sb!, state: "started", generation: 2 };
          return mk(200, sb);
        }
        if (req.method === "POST" && req.path === "/sandbox/dt-prod-1/stop") {
          sb = { ...sb!, state: "stopped", generation: 3 };
          return mk(200, sb);
        }
        if (req.method === "POST" && req.path === "/sandbox/dt-prod-1/snapshot") {
          return mk(200, sb);
        }
        if (req.method === "GET" && req.path === "/snapshots") {
          return mk(200, { items: [{ id: "snap-1", name: "forge-dt-prod-snap1" }] });
        }
        if (req.method === "DELETE" && req.path === "/sandbox/dt-prod-1") {
          const old = sb;
          sb = undefined;
          return mk(200, old ?? {});
        }
        if (req.method === "POST" && req.path === "/sandbox") {
          createPayloads.push(req.json ?? {});
          sb = { id: "dt-prod-2", name: "prod-box", state: "stopped", generation: 1, labels: req.json?.labels };
          return mk(200, sb);
        }
        if (req.method === "POST" && req.path.endsWith("/process/execute")) {
          return mk(200, { exitCode: 0, result: "" });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createDaytonaProvider({ pollIntervalMs: 5, deleteWaitTimeoutMs: 500, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure(
      { size: "small" },
      { instance: "dt-prod", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
    });

    await inst.start!(fx("k-start"), { resource: "prod-box", generation: 1 });
    await inst.stop!(fx("k-stop"), { resource: "prod-box", generation: 2 });
    await inst.capture!(fx("k-cap"), { resource: "prod-box", generation: 3 });
    await inst.restore!(fx("k-res"), { capture: "forge-dt-prod-snap1", into: { in_place: { resource: "prod-box", generation: 3 } } });
    await inst.lookup!(fx("k-lookup"), { verb: "allocate", request: { name: "prod-box", spec: {} } });

    expect(seenPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
    expect(createPayloads.length).toBe(1);
    expect("preserveId" in createPayloads[0]!).toBe(false);
  });
});
