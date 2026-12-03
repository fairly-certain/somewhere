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
import { createModalProvider, MODAL_TIERS } from "../src/provider.ts";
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
      },
    ]);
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
});
