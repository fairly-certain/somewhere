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
  NetError,
  OutcomeUnknown,
  Reason,
  Refusal,
  selectPriceTier,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createVercelProvider, DEFAULT_VERCEL_BASE, VERCEL_TIERS } from "../src/provider.ts";
import { startMockVercel } from "./mock-vercel.ts";

describe("provider-vercel manifest, lifecycle, and economics", () => {
  test("declares single api.vercel.com HTTPS destination with bearer auth and all 8 verbs", () => {
    const app = createVercelProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-vercel");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("vercel");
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
      { name: "vercel", base: DEFAULT_VERCEL_BASE, account: "VERCEL_TOKEN", credential: "bearer" },
    ]);
  });

  test("economics() reports Vercel active-CPU tiers and live counts", async () => {
    const app = createVercelProvider();
    const fakeNet = {
      async http(_dest: string, req: { path: string }): Promise<HttpResponse> {
        const body = req.path.includes("/snapshots") ? { snapshots: [{ id: "snap_1", status: "created" }] } : { sandboxes: [] };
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
      { team_id: "team_1", project_id: "prj_1", vcpus: 2, runtime: "node24", timeout_ms: 300_000 },
      { instance: "vercel", clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true }, net: fakeNet },
    );
    const econ = await inst.economics!({
      instance: "vercel",
      clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true },
      signal: new AbortController().signal,
    });
    expect(econ.billing_model).toBe("payg");
    expect(selectPriceTier(econ, 4096)?.running_usd_per_hour).toBe(VERCEL_TIERS[1]!.active_rate);
    expect(formatEconomicsSummary(econ, 4096)).toContain("1/100 snapshots");
  });

  test("allocate -> run (separate stdout/stderr) -> stop -> start -> capture -> restore -> delete", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vercel-unit-"));
    const mock = await startMockVercel(dir);
    try {
      const app = createVercelProvider({ base: mock.baseUrl });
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
        { team_id: "team_1", project_id: "prj_1", vcpus: 2, expose_ports: [30000] },
        { instance: "vercel-test", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const cx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "test",
        signal: new AbortController().signal,
        metadata: {},
      });

      const alloc = await inst.allocate!(cx("k-alloc"), { name: "vm-1", spec: {} });
      expect(alloc.resource.address).toMatch(/^https:\/\/sb-sbx_\d+\.vercel\.run$/);
      await inst.start!(cx("k-start"), { resource: "vm-1" });

      const outs: string[] = [];
      const errs: string[] = [];
      const ran = await inst.run!(
        cx("k-run"),
        { machine: "vm-1", argv: ["sh", "-c", "echo VOUT; echo VERR >&2; exit 5"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 5 });
      expect(outs.join("")).toBe("VOUT\n");
      expect(errs.join("")).toBe("VERR\n");

      // Stdin past the inline limit is staged in verified chunks, then fed to the command.
      const big = new Uint8Array(100 * 1024).map((_, i) => (i * 7) % 251);
      const bigOut: string[] = [];
      const bigRan = await inst.run!(
        cx("k-run-big-stdin"),
        { machine: "vm-1", argv: ["wc", "-c"], dir: "home", stdin: big, timeoutMs: 15_000, timeoutRaw: "PT15S" },
        { stdout: async (c) => { bigOut.push(String(c)); }, stderr: async () => {}, truncated: () => {} },
      );
      expect(bigRan).toEqual({ kind: "exited", status: 0 });
      expect(bigOut.join("").trim()).toBe(String(big.byteLength));

      const stopped = await inst.stop!(cx("k-stop"), { resource: "vm-1" });
      expect(stopped.resource.state).toEqual({ kind: "stopped" });
      const cap = await inst.capture!(cx("k-cap"), { resource: "vm-1" });
      expect(cap.capture).toMatch(/^vercel-test::snap_/);
      const restored = await inst.restore!(cx("k-res"), { capture: cap.capture, into: { new: { name: "vm-2", spec: {} } } });
      expect(restored.resource.name).toBe("vm-2");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("stamps canonical forge.* metadata, honors cx.ttlSeconds, derives accountIdentity, filters foreign sandboxes, and recovers via defaultLookupByAttempt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vercel-std-"));
    const mock = await startMockVercel(dir, 0, { disableOperationsLedger: true });
    try {
      mock.seedSandbox({ name: "foreign-unlabeled", status: "stopped" });
      mock.seedSandbox({
        name: "other-instance-vm",
        status: "stopped",
        metadata: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "vercel-other" },
      });
      mock.seedSandbox({
        name: "unmanaged-vm",
        status: "stopped",
        metadata: { [SW_META_MANAGED]: "false", [SW_META_INSTANCE]: "vercel-std" },
      });

      const app = createVercelProvider({ base: mock.baseUrl });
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
        { team_id: "team_vercel_7", project_id: "prj_1", vcpus: 2 },
        { instance: "vercel-std", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const readCx = { instance: "vercel-std", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };

      const identity = await inst.accountIdentity!(readCx);
      expect(identity).toEqual({ kind: "vercel", accountId: "team_vercel_7" });
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);
      expect(scope).not.toContain(mock.token);

      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-vercel-alloc",
        instanceId: "vercel-std",
        daemon: { id: "dmn_v1" },
        accountScope: scope,
        leaseUntil,
        reapAction: "delete",
      });
      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-v1", restart: 0, fence: 1 },
          key: "k-vercel-alloc",
          daemon: { id: "dmn_v1" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: meta,
          ttlSeconds: 600,
        },
        { name: "owned-vm", spec: {} },
      );
      expect(mock.getSandbox("owned-vm")?.timeout).toBe(600_000);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: "k-vercel-alloc",
        [SW_META_OWNER_DAEMON]: "dmn_v1",
        [SW_META_ACCOUNT_SCOPE]: scope,
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "delete",
        [SW_META_INSTANCE]: "vercel-std",
      });

      const inv = await inst.list(readCx, { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["owned-vm"]);
      expect(inv.resources[0]?.metadata).toMatchObject(meta);

      // Foreign sandboxes cannot be started or deleted.
      await expect(
        inst.start!(
          { attempt: { operation: "op-for", restart: 0, fence: 1 }, key: "k-for", daemon: {}, capability: "test", signal: new AbortController().signal },
          { resource: "foreign-unlabeled" },
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_ABSENT } satisfies Partial<Refusal>);

      // Crash recovery via defaultLookupByAttempt without /operations ledger.
      const allocLook = await inst.lookup!(
        { attempt: { operation: "op-v1", restart: 0, fence: 1 }, key: "k-vercel-alloc", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "owned-vm", spec: {} } },
      );
      expect(allocLook.kind).toBe("completed");
      const missLook = await inst.lookup!(
        { attempt: { operation: "op-v-miss", restart: 0, fence: 1 }, key: "k-vercel-miss", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "missing-vm", spec: {} } },
      );
      expect(missLook.kind).toBe("absent");

      await inst.start!(
        { attempt: { operation: "op-v2", restart: 0, fence: 1 }, key: "k-vercel-start", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { resource: "owned-vm" },
      );
      const startLook = await inst.lookup!(
        { attempt: { operation: "op-v2", restart: 0, fence: 1 }, key: "k-vercel-start", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { verb: "start", request: { resource: "owned-vm" } },
      );
      expect(startLook.kind).toBe("completed");

      const stopped = await inst.stop!(
        { attempt: { operation: "op-v3", restart: 0, fence: 1 }, key: "k-vercel-stop", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { resource: "owned-vm" },
      );
      await inst.delete!(
        { attempt: { operation: "op-v4", restart: 0, fence: 1 }, key: "k-vercel-del", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { id: "owned-vm", generation: stopped.resource.generation },
      );
      const delLook = await inst.lookup!(
        { attempt: { operation: "op-v4", restart: 0, fence: 1 }, key: "k-vercel-del", daemon: { id: "dmn_v1" }, capability: "test", signal: new AbortController().signal },
        { verb: "delete", request: { id: "owned-vm", generation: stopped.resource.generation } },
      );
      expect(delLook.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("never coerces null/signalled command exitCode to 0 and returns unavailable coverage on inventory failures", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });

    const runningSb = {
      name: "vm-sig",
      status: "running",
      currentSessionId: "sess_1",
      vcpus: 2,
      memory: 4096,
      metadata: { "sw.managed": "true", "sw.instance": "vercel-f" },
    };

    let invMode = "bad-envelope";
    let waitBody: Record<string, unknown> = { command: { id: "cmd_1", exitCode: null } };

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes?")) {
          if (invMode === "bad-envelope") return rawResp(200, JSON.stringify({ data: [runningSb] }));
          if (invMode === "truncated") return rawResp(200, '{"sandboxes":[');
          if (invMode === "500") return rawResp(500, '{"error":"vercel api outage"}');
          return rawResp(200, JSON.stringify({ sandboxes: [runningSb] }));
        }
        if (req.method === "POST" && req.path.includes("/sessions/sess_1/cmd")) {
          return rawResp(200, JSON.stringify({ command: { id: "cmd_1" } }));
        }
        if (req.method === "GET" && req.path.includes("/cmd/cmd_1/logs")) {
          return rawResp(200, "");
        }
        if (req.method === "GET" && req.path.includes("/cmd/cmd_1")) {
          return rawResp(200, JSON.stringify(waitBody));
        }
        return rawResp(404, '{"error":"unhandled"}');
      },
    } as unknown as Net;

    const app = createVercelProvider();
    const inst = await app.spec.configure(
      { team_id: "team_1", project_id: "prj_1", vcpus: 2 },
      { instance: "vercel-f", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const readCx = { instance: "vercel-f", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };

    // 1. Inventory envelope & 500 safety -> structured unavailable coverage (never bare Error or empty complete:true).
    for (const m of ["bad-envelope", "truncated", "500"]) {
      invMode = m;
      const page = await inst.list(readCx, { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }

    invMode = "ok";
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "exec",
      signal: new AbortController().signal,
    });
    const sink = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };

    // 2. Null exitCode without signal -> OutcomeUnknown (never Ran.exited(0)).
    waitBody = { command: { id: "cmd_1", exitCode: null, status: "killed" } };
    await expect(
      inst.run!(fx("k-null"), { machine: "vm-sig", argv: ["sleep", "5"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink),
    ).rejects.toBeInstanceOf(OutcomeUnknown);

    // 3. Signalled exitCode (SIGKILL) -> non-zero 137 (never 0).
    waitBody = { command: { id: "cmd_1", exitCode: null, signal: "SIGKILL" } };
    const sigRan = await inst.run!(
      fx("k-sig"),
      { machine: "vm-sig", argv: ["sleep", "5"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
      sink,
    );
    expect(sigRan).toEqual({ kind: "exited", status: 137 });
  });

  test("G08 & G07: 5xx and truncated 2xx bodies on all mutating verbs throw OutcomeUnknown", async () => {
    const mkRaw = (status: number, raw: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(raw),
      text: () => raw,
      json: <T>() => JSON.parse(raw) as T,
      header: () => undefined,
    });
    const stoppedSb = {
      name: "vm-stop",
      status: "stopped",
      currentSessionId: "sess_stop",
      generation: 1,
      metadata: { "sw.instance": "vercel-w", "sw.managed": "true" },
    };
    const runningSb = {
      name: "vm-run",
      status: "running",
      currentSessionId: "sess_run",
      generation: 1,
      metadata: { "sw.instance": "vercel-w", "sw.managed": "true" },
    };

    let faultMode: "502" | "truncated" = "502";
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes/operations/")) return mkRaw(404, "{}");
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes/snapshots")) {
          return mkRaw(200, JSON.stringify({ snapshots: [{ id: "snap-1", status: "ready" }] }));
        }
        if (req.method === "GET" && req.path.includes("resume=true")) {
          return faultMode === "502" ? mkRaw(502, '{"error":{"message":"bad gateway"}}') : mkRaw(200, '{"sandbox":{"name":"vm-stop"');
        }
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes?")) {
          return mkRaw(200, JSON.stringify({ sandboxes: [stoppedSb, runningSb] }));
        }
        if (faultMode === "502") {
          return mkRaw(502, '{"error":{"message":"bad gateway"}}');
        }
        return mkRaw(200, '{"truncated":');
      },
    } as unknown as Net;

    const app = createVercelProvider();
    const inst = await app.spec.configure(
      { team_id: "team_1", project_id: "prj_1", vcpus: 2 },
      { instance: "vercel-w", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
      metadata: {},
    });

    // G08: HTTP 502 on all 7 mutating verbs -> OutcomeUnknown
    faultMode = "502";
    await expect(inst.allocate!(fx("k-alloc-502"), { name: "vm-new", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.restore!(fx("k-rest-502"), { capture: "vercel-w::snap-1", into: { new: { name: "vm-res", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.delete!(fx("k-del-502"), { id: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.start!(fx("k-start-502"), { resource: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.stop!(fx("k-stop-502"), { resource: "vm-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.capture!(fx("k-cap-502"), { resource: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.retire!(fx("k-ret-502"), { capture: "vercel-w::snap-1", resource: "vm-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);

    // G07: Truncated 2xx bodies on mutating writes -> OutcomeUnknown (never raw SyntaxError)
    faultMode = "truncated";
    await expect(inst.allocate!(fx("k-alloc-t"), { name: "vm-new", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.delete!(fx("k-del-t"), { id: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.start!(fx("k-start-t"), { resource: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.capture!(fx("k-cap-t"), { resource: "vm-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(inst.retire!(fx("k-ret-t"), { capture: "vercel-w::snap-1", resource: "vm-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(
      inst.run!(
        fx("k-exec-t"),
        { machine: "vm-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
      ),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });

  test("G13: /logs NetError (>4MiB) and non-200 status call output.truncated() while preserving Ran.exited(exitCode)", async () => {
    const mk = (status: number, body: unknown): HttpResponse => {
      const text = typeof body === "string" ? body : JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: () => undefined,
      };
    };

    let logsMode: "net-error" | "503" = "net-error";
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes?")) {
          return mk(200, {
            sandboxes: [
              { name: "vm-logs", status: "running", currentSessionId: "sess_logs", generation: 1, metadata: { "sw.instance": "vercel-l", "sw.managed": "true" } },
            ],
          });
        }
        if (req.method === "POST" && req.path.includes("/cmd")) {
          return mk(200, { command: { id: "cmd_1" } });
        }
        if (req.method === "GET" && req.path.includes("/cmd/cmd_1/logs")) {
          if (logsMode === "net-error") {
            throw new NetError("io", "vercel", "response body exceeded 4 MiB broker limit");
          }
          return mk(503, '{"error":{"message":"logs temporarily unavailable"}}');
        }
        if (req.method === "GET" && req.path.includes("/cmd/cmd_1")) {
          return mk(200, { command: { id: "cmd_1", exitCode: 0, status: "completed" } });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createVercelProvider();
    const inst = await app.spec.configure(
      { team_id: "team_1", project_id: "prj_1", vcpus: 2 },
      { instance: "vercel-l", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );

    for (const mode of ["net-error", "503"] as const) {
      logsMode = mode;
      let truncatedCount = 0;
      const ran = await inst.run!(
        { attempt: { operation: `op-${mode}`, restart: 0, fence: 1 }, key: `k-${mode}`, daemon: {}, capability: "exec", signal: new AbortController().signal },
        { machine: "vm-logs", argv: ["echo", "big"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        {
          stdout: async () => {},
          stderr: async () => {},
          truncated: () => {
            truncatedCount++;
          },
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 0 });
      expect(truncatedCount).toBe(1);
    }
  });

  test("sends zero /operations/ probes on production api.vercel.com or when enableOperationsLedger is false", async () => {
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
    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        seenPaths.push(`${req.method} ${req.path}`);
        if (req.path.includes("/operations/")) {
          throw new Error(`unexpected speculative operations probe: ${req.path}`);
        }
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes?")) {
          return mk(200, { sandboxes: [] });
        }
        if (req.method === "POST" && req.path.startsWith("/v2/sandboxes?")) {
          return mk(200, {
            sandbox: { name: "vc-prod", status: "running", currentSessionId: "sbx_1", generation: 1 },
            session: { id: "sbx_1", status: "running" },
            routes: [],
          });
        }
        if (req.method === "GET" && req.path.startsWith("/v2/sandboxes/sessions/sbx_1")) {
          return mk(200, { session: { id: "sbx_1", status: "running" } });
        }
        return mk(404, {});
      },
    } as unknown as Net;

    const app = createVercelProvider({ base: "https://127.0.0.1:9999", enableOperationsLedger: false });
    const inst = await app.spec.configure(
      { team_id: "team_1", project_id: "prj_1" },
      { instance: "vercel-prod", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "create",
      signal: new AbortController().signal,
      metadata: {},
    });
    const alloc = await inst.allocate!(fx("k-vc-1"), { name: "vc-prod", spec: {} });
    expect(alloc.resource.name).toBe("vc-prod");
    await inst.lookup!(fx("k-vc-1"), { verb: "allocate", request: { name: "vc-prod", spec: {} } });
    expect(seenPaths.filter((p) => p.includes("/operations/"))).toEqual([]);
  });

  test("refuses invalid POSIX env keys in run() before making any upstream HTTP calls", async () => {
    let httpCalls = 0;
    const countingNet = {
      async http(): Promise<HttpResponse> {
        httpCalls++;
        throw new Error("should not call upstream");
      },
    } as unknown as Net;
    const app = createVercelProvider();
    const inst = await app.spec.configure(
      { team_id: "team_1", project_id: "prj_1" },
      { instance: "vercel-env-precheck", clock: { now: () => new Date(), isManual: () => false }, net: countingNet },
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
