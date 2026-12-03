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
});
