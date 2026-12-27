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
  selectPriceTier,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createModalProvider,
  DEFAULT_MODAL_BRIDGE_BASE,
  estimateModalGpuHourlyRate,
  EXPECTED_PROTOCOL_VERSION,
  MIN_BRIDGE_VERSION,
  MODAL_GPU_RATES_USD_PER_HOUR,
  MODAL_TIERS,
} from "../src/provider.ts";
import { startMockModal } from "./mock-modal.ts";

describe("provider-modal manifest, bridge lifecycle, and economics", () => {
  test("declares modal HTTPS destination with bearer auth and all 8 verbs", () => {
    const app = createModalProvider({ base: "https://example--forge-modal-bridge-api.modal.run" });
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-modal");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("modal");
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
        name: "modal",
        base: "https://example--forge-modal-bridge-api.modal.run",
        account: "MODAL_BRIDGE_TOKEN",
        credential: "bearer",
        allowed_hosts: ["*.modal.run"],
        configurable_base: true,
      },
    ]);
  });

  test("default manifest is immutable and ignores MODAL_BRIDGE_BASE env var", async () => {
    const prevEnv = process.env.MODAL_BRIDGE_BASE;
    try {
      delete process.env.MODAL_BRIDGE_BASE;
      const mUnset = createModalProvider().manifest();

      process.env.MODAL_BRIDGE_BASE = "https://alice--forge-modal-bridge-api.modal.run";
      const mAlice = createModalProvider().manifest();

      process.env.MODAL_BRIDGE_BASE = "https://bob--forge-modal-bridge-api.modal.run";
      const mBob = createModalProvider().manifest();

      expect(mUnset.manifest).toEqual(mAlice.manifest);
      expect(mUnset.manifest).toEqual(mBob.manifest);
      expect(mUnset.digest).toBe(mAlice.digest);
      expect(mUnset.digest).toBe(mBob.digest);
      expect(mUnset.manifest.destinations).toEqual([
        {
          name: "modal",
          base: DEFAULT_MODAL_BRIDGE_BASE,
          account: "MODAL_BRIDGE_TOKEN",
          credential: "bearer",
          allowed_hosts: ["*.modal.run"],
          configurable_base: true,
        },
      ]);

      const noopNet = {
        async http(): Promise<HttpResponse> {
          throw new Error("unexpected network call");
        },
      } as unknown as Net;
      const defaultInst = await createModalProvider().spec.configure(
        {},
        { instance: "modal-default", clock: { now: () => new Date(), isManual: () => false }, net: noopNet },
      );
      expect(
        await defaultInst.accountIdentity!({
          instance: "modal-default",
          clock: { now: () => new Date(), isManual: () => false },
          signal: new AbortController().signal,
        }),
      ).toBeUndefined();
    } finally {
      if (prevEnv === undefined) delete process.env.MODAL_BRIDGE_BASE;
      else process.env.MODAL_BRIDGE_BASE = prevEnv;
    }
  });

  test("checkReady enforces bridge_version handshake and emits config.toml fix hints", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [["content-type", "application/json"]],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: (name: string) => (name.toLowerCase() === "content-type" ? "application/json" : undefined),
    });

    const configureWith = async (handler: () => Promise<HttpResponse>) => {
      const app = createModalProvider();
      return await app.spec.configure(
        {},
        {
          instance: "modal-ready",
          clock: { now: () => new Date(), isManual: () => false },
          net: { http: handler } as unknown as Net,
        },
      );
    };

    expect(MIN_BRIDGE_VERSION).toBe(2);
    expect(EXPECTED_PROTOCOL_VERSION).toBe(1);

    const okFalse = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: false, sandboxes: 0, bridge_version: 2, protocol_version: 1 })),
    );
    const okFalseRes = await okFalse.checkReady!("api");
    expect(okFalseRes.holds).toBe(false);
    expect(okFalseRes.detail).toContain("ok=false");
    expect(okFalseRes.fix).toContain("modal deploy providers/compute/modal/bridge/app.py");

    const v2 = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0, bridge_version: 2, protocol_version: 1 })),
    );
    expect(await v2.checkReady!("api")).toEqual({
      holds: true,
      detail: "Modal bridge v2 reachable and authenticated",
    });

    const badProto = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0, bridge_version: 2, protocol_version: 2 })),
    );
    const badProtoRes = await badProto.checkReady!("api");
    expect(badProtoRes.holds).toBe(false);
    expect(badProtoRes.detail).toContain("SW_BRIDGE_OUTDATED");
    expect(badProtoRes.detail).toContain("protocol_version 2");
    expect(badProtoRes.fix).toContain("modal deploy providers/compute/modal/bridge/app.py");

    const missingProto = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0, bridge_version: 2 })),
    );
    const missingProtoRes = await missingProto.checkReady!("api");
    expect(missingProtoRes.holds).toBe(false);
    expect(missingProtoRes.detail).toContain("SW_BRIDGE_OUTDATED");
    expect(missingProtoRes.detail).toContain("protocol_version missing");
    expect(missingProtoRes.fix).toContain("modal deploy providers/compute/modal/bridge/app.py");

    const v1 = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0, bridge_version: 1, protocol_version: 1 })),
    );
    const v1Res = await v1.checkReady!("api");
    expect(v1Res.holds).toBe(false);
    expect(v1Res.detail).toContain("SW_BRIDGE_OUTDATED");
    expect(v1Res.detail).toContain("v1");
    expect(v1Res.detail).toContain("v2");
    expect(v1Res.fix).toContain("modal deploy providers/compute/modal/bridge/app.py");

    const legacy = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0 })),
    );
    const legacyRes = await legacy.checkReady!("api");
    expect(legacyRes.holds).toBe(false);
    expect(legacyRes.detail).toBe("SW_BRIDGE_OUTDATED: Modal bridge is v1, provider expects v2.");
    expect(legacyRes.fix).toContain("modal deploy providers/compute/modal/bridge/app.py");

    const nonInteger = await configureWith(async () =>
      rawResp(200, JSON.stringify({ ok: true, sandboxes: 0, bridge_version: 1.5 })),
    );
    const nonIntRes = await nonInteger.checkReady!("api");
    expect(nonIntRes.holds).toBe(false);
    expect(nonIntRes.detail).toContain("SW_BRIDGE_OUTDATED");

    const notFound = await configureWith(async () => rawResp(404, '{"detail":"not found"}'));
    const notFoundRes = await notFound.checkReady!("api");
    expect(notFoundRes.holds).toBe(false);
    expect(notFoundRes.fix).toContain("[destinations.modal].base");
    expect(notFoundRes.fix).toContain("~/.config/somewhere/config.toml");

    const unreachable = await configureWith(async () => {
      throw new Error("connection refused");
    });
    const unreachRes = await unreachable.checkReady!("api");
    expect(unreachRes.holds).toBe(false);
    expect(unreachRes.fix).toContain("[destinations.modal].base");
    expect(unreachRes.fix).toContain("~/.config/somewhere/config.toml");
    expect(unreachRes.fix).toContain("MODAL_BRIDGE_TOKEN");
    expect(unreachRes.fix).not.toContain("MODAL_BRIDGE_BASE");
  });

  test("allocate -> start -> run (binary stdin + split stdout/stderr) -> stop -> capture -> restore -> economics", async () => {
    const dir = mkdtempSync(join(tmpdir(), "modal-unit-"));
    const mock = await startMockModal(dir);
    try {
      const app = createModalProvider({ base: mock.baseUrl });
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
        { size: "small", expose_ports: [30000] },
        { instance: "modal-test", clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true }, net: realNet },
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
      expect(alloc.resource.address).toMatch(/^https:\/\/ta-sb-mock-\d+-30000\.w\.modal\.host$/);
      await inst.start!(cx("k-start"), { resource: "m1" });

      const outs: string[] = [];
      const errs: string[] = [];
      const ran = await inst.run!(
        cx("k-run"),
        {
          machine: "m1",
          argv: ["sh", "-c", "cat; echo MERR >&2; exit 3"],
          dir: "home",
          stdin: new TextEncoder().encode("MINPUT\n"),
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        {
          stdout: async (c) => { outs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          stderr: async (c) => { errs.push(typeof c === "string" ? c : Buffer.from(c).toString("utf8")); },
          truncated: () => {},
        },
      );
      expect(ran).toEqual({ kind: "exited", status: 3 });
      expect(outs.join("")).toBe("MINPUT\n");
      expect(errs.join("")).toBe("MERR\n");

      const stopped = await inst.stop!(cx("k-stop"), { resource: "m1" });
      expect(stopped.resource.state).toEqual({ kind: "stopped" });
      const cap = await inst.capture!(cx("k-cap"), { resource: "m1" });
      expect(cap.capture).toMatch(/^modal-test::im-mock-/);
      const restored = await inst.restore!(cx("k-res"), { capture: cap.capture, into: { new: { name: "m2", spec: {} } } });
      expect(restored.resource.name).toBe("m2");

      const econ = await inst.economics!({
        instance: "modal-test",
        clock: { now: () => new Date("2026-11-25T00:00:00Z"), isManual: () => true },
        signal: new AbortController().signal,
      });
      expect(selectPriceTier(econ, 1024)?.running_usd_per_hour).toBe(MODAL_TIERS.small.rate);
      expect(formatEconomicsSummary(econ, 1024)).toContain("$0.166/h");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("stamps canonical forge.* metadata, honors cx.ttlSeconds, derives accountIdentity, filters foreign sandboxes, and recovers via defaultLookupByAttempt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "modal-std-"));
    const mock = await startMockModal(dir, 0, { disableOperationsLedger: true, ignoreInstanceFilter: true });
    try {
      mock.seedSandbox({ name: "foreign-unlabeled", state: "stopped", labels: {} });
      mock.seedSandbox({
        name: "other-instance-m",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "true", [SW_META_INSTANCE]: "modal-other" },
      });
      mock.seedSandbox({
        name: "unmanaged-m",
        state: "stopped",
        labels: { [SW_META_MANAGED]: "false", [SW_META_INSTANCE]: "modal-std" },
      });

      const app = createModalProvider({ base: mock.baseUrl });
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

      const cloudApp = createModalProvider({ base: "https://acme-corp--forge-modal-bridge-api.modal.run" });
      const cloudInst = await cloudApp.spec.configure(
        { size: "small" },
        { instance: "modal-cloud", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      expect(
        await cloudInst.accountIdentity!({
          instance: "modal-cloud",
          clock: { now: () => new Date(), isManual: () => false },
          signal: new AbortController().signal,
        }),
      ).toEqual({ kind: "modal", accountId: "acme-corp" });

      const inst = await app.spec.configure(
        { size: "small" },
        { instance: "modal-std", clock: { now: () => new Date(), isManual: () => false }, net: realNet },
      );
      const readCx = { instance: "modal-std", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };

      const identity = await inst.accountIdentity!(readCx);
      expect(identity?.kind).toBe("modal");
      expect(identity?.accountId).toBeTruthy();
      expect(identity?.accountId).not.toContain(mock.token);
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);

      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-modal-alloc",
        instanceId: "modal-std",
        daemon: { id: "dmn_m1" },
        accountScope: scope,
        leaseUntil,
        reapAction: "stop",
      });
      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-m1", restart: 0, fence: 1 },
          key: "k-modal-alloc",
          daemon: { id: "dmn_m1" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: meta,
          ttlSeconds: 450,
        },
        { name: "modal-owned", spec: {} },
      );
      expect(mock.getSandbox("modal-owned")?.timeout_seconds).toBe(450);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: "k-modal-alloc",
        [SW_META_OWNER_DAEMON]: "dmn_m1",
        [SW_META_ACCOUNT_SCOPE]: scope,
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_INSTANCE]: "modal-std",
      });

      const inv = await inst.list(readCx, { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["modal-owned"]);
      expect(inv.resources[0]?.metadata).toMatchObject(meta);

      const allocLook = await inst.lookup!(
        { attempt: { operation: "op-m1", restart: 0, fence: 1 }, key: "k-modal-alloc", daemon: { id: "dmn_m1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "modal-owned", spec: {} } },
      );
      expect(allocLook.kind).toBe("completed");
      const absentLook = await inst.lookup!(
        { attempt: { operation: "op-m-miss", restart: 0, fence: 1 }, key: "k-modal-miss", daemon: { id: "dmn_m1" }, capability: "test", signal: new AbortController().signal },
        { verb: "allocate", request: { name: "missing", spec: {} } },
      );
      expect(absentLook.kind).toBe("absent");

      await inst.delete!(
        { attempt: { operation: "op-m-del", restart: 0, fence: 1 }, key: "k-modal-del", daemon: { id: "dmn_m1" }, capability: "test", signal: new AbortController().signal },
        { id: alloc.resource.id, generation: alloc.resource.generation },
      );
      const delLook = await inst.lookup!(
        { attempt: { operation: "op-m-del", restart: 0, fence: 1 }, key: "k-modal-del", daemon: { id: "dmn_m1" }, capability: "test", signal: new AbortController().signal },
        { verb: "delete", request: { id: alloc.resource.id, generation: alloc.resource.generation } },
      );
      expect(delLook.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("maps 5xx/truncated writes to OutcomeUnknown, preserves 429 Retry-After, guards inventory envelopes, and restores tunnels on start()", async () => {
    const rawResp = (status: number, text: string, headers: Array<[string, string]> = []): HttpResponse => ({
      status,
      headers,
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1],
    });

    const stoppedSb = {
      id: "sb-m-1",
      name: "m-box",
      state: "stopped",
      generation: 2,
      memory_mib: 1024,
      labels: { "sw.instance": "modal-f" },
      tunnels: {},
    };
    const runningSb = {
      id: "sb-m-1",
      name: "m-box",
      state: "running",
      generation: 3,
      memory_mib: 1024,
      labels: { "sw.instance": "modal-f" },
      tunnels: { "30000": "https://restored-tunnel.w.modal.host" },
    };

    let mode = "list-bad-envelope";
    let startPayloadSeen: unknown;

    const fakeNet = {
      async http(_dest: string, req: { method: string; path: string; json?: unknown }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/operations/")) return rawResp(404, '{"detail":"not found"}');
        if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
          if (mode === "list-bad-envelope") return rawResp(200, JSON.stringify({ data: [stoppedSb] }));
          if (mode === "list-truncated") return rawResp(200, '{"sandboxes":[');
          if (mode === "list-500") return rawResp(500, '{"detail":"modal dict unavailable"}');
          if (mode === "alloc-500" || mode === "alloc-truncated" || mode === "alloc-429") return rawResp(200, JSON.stringify({ sandboxes: [] }));
          if (mode === "stop-500") return rawResp(200, JSON.stringify({ sandboxes: [runningSb] }));
          return rawResp(200, JSON.stringify({ sandboxes: [stoppedSb] }));
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes") {
          if (mode === "alloc-500") return rawResp(500, '{"detail":"bridge error"}');
          if (mode === "alloc-truncated") return rawResp(201, '{"id":"sb-cut"');
          if (mode === "alloc-429") return rawResp(429, '{"detail":"rate limited"}', [["Retry-After", "31"]]);
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-m-1/stop") {
          return rawResp(500, '{"detail":"snapshot_filesystem failed before stop"}');
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-m-1/exec") {
          // start() now waits for the guest exec readiness probe before reporting running.
          return rawResp(200, JSON.stringify({ exitCode: 0, stdout_b64: "", stderr_b64: "" }));
        }
        if (req.method === "POST" && req.path === "/v1/sandboxes/sb-m-1/start") {
          startPayloadSeen = req.json;
          if (mode === "start-truncated") return rawResp(200, '{"sandbox":');
          if (mode === "start-restore-tunnels") return rawResp(200, JSON.stringify({ sandbox: runningSb, changed: true }));
        }
        if (req.method === "DELETE" && req.path === "/v1/sandboxes/sb-m-1") {
          return rawResp(502, "bad gateway");
        }
        return rawResp(404, '{"detail":"unhandled"}');
      },
    } as unknown as Net;

    const app = createModalProvider({ base: "https://acme--forge-modal-bridge-api.modal.run" });
    const inst = await app.spec.configure(
      { size: "small", expose_ports: [30000] },
      { instance: "modal-f", clock: { now: () => new Date(), isManual: () => false }, net: fakeNet },
    );
    const readCx = { instance: "modal-f", clock: { now: () => new Date(), isManual: () => false }, signal: new AbortController().signal };
    const fx = (key: string) => ({
      attempt: { operation: key, restart: 0, fence: 1 },
      key,
      daemon: {},
      capability: "test",
      signal: new AbortController().signal,
      metadata: {},
    });

    // 1. Inventory envelope safety: bad shape, truncated JSON, 500 -> unavailable coverage.
    for (const m of ["list-bad-envelope", "list-truncated", "list-500"]) {
      mode = m;
      const page = await inst.list(readCx, { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }

    // Stopped sandbox must not advertise stale tunnel address.
    mode = "normal";
    const listedStopped = await inst.list(readCx, { names: [] });
    expect(listedStopped.resources[0]?.address).toBeUndefined();

    // 2. 5xx & truncated 2xx writes -> OutcomeUnknown; 429 preserves Retry-After.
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
    expect((err429 as ProviderFailure).message).toContain("retry-after=31");
    expect((err429 as ProviderFailure).upstream?.quotaHeaders?.["retry-after"]).toBe("31");

    // 3. stop() snapshot_filesystem failure (500) surfaces OutcomeUnknown (never silent success/Refusal).
    mode = "stop-500";
    await expect(inst.stop!(fx("k-stop-500"), { resource: "m-box" })).rejects.toBeInstanceOf(OutcomeUnknown);

    mode = "start-truncated";
    await expect(inst.start!(fx("k-st"), { resource: "m-box" })).rejects.toBeInstanceOf(OutcomeUnknown);
    mode = "del-502";
    await expect(inst.delete!(fx("k-d502"), { id: "sb-m-1", generation: 2 })).rejects.toBeInstanceOf(OutcomeUnknown);

    // 4. start() forwards encrypted_ports & timeout_seconds and surfaces restored tunnel URL.
    mode = "start-restore-tunnels";
    const started = await inst.start!(fx("k-start-tun"), { resource: "m-box" });
    expect(startPayloadSeen).toEqual({ encrypted_ports: [30000], timeout_seconds: 300 });
    expect(started.resource.address).toBe("https://restored-tunnel.w.modal.host");
  });

  test("G06: run() rejects null, omitted, string, and float exitCode with OutcomeUnknown", async () => {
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
    const app = createModalProvider();
    for (const badExec of [
      { exitCode: null, stdout_b64: "", stderr_b64: "" },
      { stdout_b64: "", stderr_b64: "" },
      { exitCode: "3", stdout_b64: "", stderr_b64: "" },
      { exitCode: 3.7, stdout_b64: "", stderr_b64: "" },
    ]) {
      const net = {
        async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/v1/sandboxes")) {
            return mk(200, { sandboxes: [{ id: "sb-m-1", name: "m1", state: "running", labels: { "sw.instance": "modal" } }] });
          }
          return mk(200, badExec);
        },
      } as unknown as Net;
      const inst = await app.spec.configure(
        {},
        { instance: "modal", clock: { now: () => new Date(), isManual: () => false }, net },
      );
      await expect(
        inst.run!(
          { attempt: { operation: "op-1", restart: 0, fence: 1 }, key: "k-1", daemon: {}, capability: "exec", signal: new AbortController().signal },
          { machine: "m1", argv: ["true"], dir: "home", timeoutMs: 30_000, timeoutRaw: "PT30S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });

  test("economics includes GPU hourly meter, handles multi-GPU/fallbacks, and fails closed on unpriced GPU specs", async () => {
    const emptyNet = {
      async http(): Promise<HttpResponse> {
        const text = JSON.stringify({ sandboxes: [] });
        return {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const app = createModalProvider();
    const readCx = {
      instance: "modal-gpu",
      clock: { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true },
      signal: new AbortController().signal,
    };

    expect(estimateModalGpuHourlyRate("t4")?.rate).toBe(MODAL_GPU_RATES_USD_PER_HOUR.T4);
    expect(estimateModalGpuHourlyRate("L4:8")?.rate).toBe(Number((MODAL_GPU_RATES_USD_PER_HOUR.L4! * 8).toFixed(4)));
    expect(estimateModalGpuHourlyRate("A10:4")?.rate).toBe(Number((MODAL_GPU_RATES_USD_PER_HOUR.A10! * 4).toFixed(4)));
    expect(estimateModalGpuHourlyRate("A10:8")).toBeUndefined();
    expect(estimateModalGpuHourlyRate("H100!")?.rate).toBe(MODAL_GPU_RATES_USD_PER_HOUR.H100);
    expect(estimateModalGpuHourlyRate("H100:2")?.rate).toBe(Number((MODAL_GPU_RATES_USD_PER_HOUR.H100! * 2).toFixed(4)));
    expect(estimateModalGpuHourlyRate("A100-80GB,H100")).toBeUndefined();
    expect(estimateModalGpuHourlyRate("UNKNOWN-GPU")).toBeUndefined();
    expect(estimateModalGpuHourlyRate("H100:0")).toBeUndefined();

    // Known GPU adds GPU rate on top of CPU+memory tier rate.
    const h100Inst = await app.spec.configure(
      { size: "default", gpu: "H100" },
      { instance: "modal-h100", clock: readCx.clock, net: emptyNet },
    );
    const h100Econ = await h100Inst.economics!(readCx);
    const h100Tier = selectPriceTier(h100Econ, 4096);
    expect(h100Tier?.available).toBe(true);
    expect(h100Tier?.running_usd_per_hour).toBe(
      Number((MODAL_TIERS.default.rate + MODAL_GPU_RATES_USD_PER_HOUR.H100!).toFixed(4)),
    );
    expect(h100Econ.quotas?.can_start).toBe(true);
    expect(h100Econ.notes).toContain("gpu H100 (+$4.29/h)");

    // Multi-GPU + custom CPU/memory overrides quote accurately.
    const multiInst = await app.spec.configure(
      { size: "small", cpu: 4, memory_mib: 8192, gpu: "A100-80GB:2" },
      { instance: "modal-2xa100", clock: readCx.clock, net: emptyNet },
    );
    const multiEcon = await multiInst.economics!(readCx);
    const expectedCpuMem = Number((4 * 0.1419 + 8 * 0.024).toFixed(4));
    expect(selectPriceTier(multiEcon, 8192)?.running_usd_per_hour).toBe(
      Number((expectedCpuMem + MODAL_GPU_RATES_USD_PER_HOUR["A100-80GB"]! * 2).toFixed(4)),
    );

    // Unrecognized GPU fails closed on both economics and direct allocate().
    const badGpuInst = await app.spec.configure(
      { size: "small", gpu: "B999" },
      { instance: "modal-bad-gpu", clock: readCx.clock, net: emptyNet },
    );
    const badEcon = await badGpuInst.economics!(readCx);
    expect(badEcon.tiers.every((t) => !t.available)).toBe(true);
    expect(badEcon.quotas?.can_start).toBe(false);
    expect(badEcon.notes).toContain("unpriced gpu B999");
    await expect(
      badGpuInst.allocate!(
        { attempt: { operation: "op-bad", restart: 0, fence: 1 }, key: "k-bad-gpu", daemon: {}, capability: "machine.create.v1", signal: readCx.signal, metadata: {} },
        { name: "m-bad", spec: {} },
      ),
    ).rejects.toThrow("unsupported or unpriced Modal gpu specification");

    // restore() forwards configured gpu and region so restored GPU sandboxes do not silently downgrade to CPU.
    let restoreBody: Record<string, unknown> | undefined;
    const captureNet = {
      async http(_dest: string, req: { method: string; path: string; json?: unknown }): Promise<HttpResponse> {
        if (req.method === "POST" && req.path === "/v1/sandboxes") {
          restoreBody = req.json as Record<string, unknown>;
          const text = JSON.stringify({ id: "sb-gpu-2", name: "m-restored", state: "stopped", memory_mib: 4096 });
          return {
            status: 201,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => JSON.parse(text) as T,
            header: () => undefined,
          };
        }
        const text = JSON.stringify({ sandboxes: [] });
        return {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: () => undefined,
        };
      },
    } as unknown as Net;
    const restoreInst = await app.spec.configure(
      { size: "default", gpu: "l4", region: "us-east" },
      { instance: "modal-l4", clock: readCx.clock, net: captureNet },
    );
    await restoreInst.restore!(
      { attempt: { operation: "op-res", restart: 0, fence: 1 }, key: "k-res-gpu", daemon: {}, capability: "machine.restore.v1", signal: readCx.signal },
      { capture: "modal-l4::im-snap-1", into: { new: { name: "m-restored", spec: {} } } },
    );
    expect(restoreBody?.gpu).toBe("L4");
    expect(restoreBody?.region).toBe("us-east");
  });
});
