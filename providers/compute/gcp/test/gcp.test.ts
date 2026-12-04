import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OutcomeUnknown, type HttpResponse, type Net } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  attemptKeyToRequestId,
  createGcpProvider,
  DEFAULT_GCP_BASE,
  sanitizeGceLabel,
} from "../src/provider.ts";
import { startMockGcp } from "./mock-gcp.ts";

describe("provider-gcp manifest, UUIDv4 requestId, and GCE labels", () => {
  test("declares gcp-compute HTTPS destination with gcp_bearer credential", () => {
    const app = createGcpProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-gcp");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("gcp");
    expect((manifest.provider as Record<string, unknown>).verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "capture",
      "restore",
      "delete",
    ]);
    expect(manifest.destinations).toEqual([
      {
        name: "gcp-compute",
        base: DEFAULT_GCP_BASE,
        account: "gcloud",
        credential: "gcp_bearer",
        paths: ["/compute/v1/projects/"],
      },
    ]);
  });

  test("derives deterministic RFC 4122 UUIDv4 requestId from Forge AttemptKey", () => {
    const uuid = attemptKeyToRequestId("0123456789abcdef0123456789abcdef");
    expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(attemptKeyToRequestId("0123456789abcdef0123456789abcdef")).toBe(uuid);
    expect(sanitizeGceLabel("GCP.Prod/Eu-West")).toBe("gcp-prod-eu-west");
  });

  test("full GCE lifecycle against mock-gcp: checkReady, allocate, list, start, stop, capture, restore, retire, delete, lookup, and 401 remediation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-gcp-lifecycle-"));
    const stateDir = join(dir, "state");
    const mock = await startMockGcp(dir, 0);
    try {
      const makeNet = (token: string): Net =>
        ({
          async http(
            _dest: string,
            req: { method: string; path: string; json?: unknown; headers?: Record<string, string> },
          ): Promise<HttpResponse> {
            const resp = await fetch(`${mock.baseUrl}${req.path}`, {
              method: req.method,
              headers: {
                Authorization: `Bearer ${token}`,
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
        }) as unknown as Net;

      const app = createGcpProvider({ base: mock.baseUrl });
      const clock = { now: () => new Date("2026-11-28T00:00:00Z"), isManual: () => true };
      const inst = await app.spec.configure(
        { project: "demo-proj", zone: "europe-west1-b", state_dir: stateDir },
        { instance: "gcp-test", clock, net: makeNet(mock.token) },
      );

      // 1. Readiness with valid token holds; with invalid token prints `sw admin accounts login gcloud` remediation.
      const readyOk = await inst.checkReady!("api");
      expect(readyOk.holds).toBe(true);

      const badAuthInst = await app.spec.configure(
        { project: "demo-proj", zone: "europe-west1-b", state_dir: stateDir },
        { instance: "gcp-test", clock, net: makeNet("ya29.wrong_token") },
      );
      const readyBad = await badAuthInst.checkReady!("api");
      expect(readyBad.holds).toBe(false);
      expect(readyBad.fix).toContain("sw admin accounts login gcloud");
      expect(readyBad.fix).not.toContain("forge gcloud login");

      const readCx = { instance: "gcp-test", clock, signal: new AbortController().signal };
      const fx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: { id: "dmn_gcp" },
        capability: "test",
        signal: new AbortController().signal,
        metadata: {},
      });

      // 2. Allocate -> list -> start -> stop
      const alloc = await inst.allocate!(fx("k-gcp-alloc"), { name: "gce-vm-1", spec: { memory_mib: 4096 } });
      expect(alloc.resource.name).toBe("gce-vm-1");
      expect(alloc.resource.state.kind).toBe("stopped");

      const inv1 = await inst.list(readCx, { names: [] });
      expect(inv1.resources.map((r) => r.name)).toEqual(["gce-vm-1"]);

      const started = await inst.start!(fx("k-gcp-start"), {
        resource: "gce-vm-1",
        generation: alloc.resource.generation,
      });
      expect(started.resource.state.kind).toBe("running");
      expect(started.changed).toBe(true);

      const stopped = await inst.stop!(fx("k-gcp-stop"), {
        resource: "gce-vm-1",
        generation: started.resource.generation,
      });
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.changed).toBe(true);

      // 3. Capture -> restore into new -> retire
      const cap = await inst.capture!(fx("k-gcp-cap"), {
        resource: "gce-vm-1",
        generation: stopped.resource.generation,
      });
      expect(cap.capture).toMatch(/^snap-/);

      const restored = await inst.restore!(fx("k-gcp-restore"), {
        capture: cap.capture,
        into: { new: { name: "gce-vm-2", spec: { memory_mib: 4096 } } },
      });
      expect(restored.resource.name).toBe("gce-vm-2");

      const retired = await inst.retire!(fx("k-gcp-retire"), {
        capture: cap.capture,
        resource: "gce-vm-1",
      });
      expect(retired.action).toBe("retire");

      // 4. Lookup replays allocate cleanly, then delete both VMs
      const allocLook = await inst.lookup!(fx("k-gcp-alloc"), {
        verb: "allocate",
        request: { name: "gce-vm-1", spec: { memory_mib: 4096 } },
      });
      expect(allocLook.kind).toBe("completed");

      await inst.delete!(fx("k-gcp-del-1"), { id: alloc.resource.id, generation: stopped.resource.generation });
      await inst.delete!(fx("k-gcp-del-2"), { id: restored.resource.id, generation: restored.resource.generation });

      const invEnd = await inst.list(readCx, { names: [] });
      expect(invEnd.resources).toEqual([]);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("G07: truncated 2xx write and operations.wait bodies throw OutcomeUnknown", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });
    const dir = mkdtempSync(join(tmpdir(), "gcp-g07-"));
    try {
      const stoppedInst = {
        id: "1001",
        name: "gce-vm-1",
        status: "TERMINATED",
        generation: 1,
        labels: { "forge-instance": "gcp-g07" },
        disks: [{ boot: true, source: "zones/us-central1-a/disks/gce-vm-1" }],
      };
      let mode: "write-truncated" | "wait-truncated" = "write-truncated";
      const net = {
        async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.includes("/operations?")) return rawResp(200, JSON.stringify({ items: [] }));
          if (req.method === "GET" && req.path.includes("/instances?")) {
            return rawResp(200, JSON.stringify({ items: [stoppedInst] }));
          }
          if (req.method === "GET" && req.path.includes("/snapshots?")) {
            return rawResp(200, JSON.stringify({ items: [{ id: "s1", name: "snap-1", labels: { "forge-instance": "gcp-g07" } }] }));
          }
          if (req.method === "POST" && req.path.endsWith("/wait")) {
            return rawResp(200, '{"name":"op-1","status":"DO');
          }
          if (mode === "wait-truncated") {
            return rawResp(200, JSON.stringify({ name: "op-1", operationType: "insert", status: "RUNNING" }));
          }
          return rawResp(200, '{"name":"op-1","status":"DO');
        },
      } as unknown as Net;

      const app = createGcpProvider();
      const inst = await app.spec.configure(
        { project: "p1", zone: "us-central1-a", state_dir: dir },
        { instance: "gcp-g07", clock: { now: () => new Date(), isManual: () => false }, net },
      );
      const fx = (key: string) => ({
        attempt: { operation: key, restart: 0, fence: 1 },
        key,
        daemon: {},
        capability: "test",
        signal: new AbortController().signal,
        metadata: {},
      });

      mode = "write-truncated";
      await expect(inst.allocate!(fx("k-ins"), { name: "gce-vm-new", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.delete!(fx("k-del"), { id: "1001", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.start!(fx("k-start"), { resource: "gce-vm-1", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(fx("k-cap"), { resource: "gce-vm-1", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.restore!(fx("k-res"), { capture: "snap-1", into: { new: { name: "gce-vm-2", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.retire!(fx("k-ret"), { capture: "snap-1", resource: "gce-vm-1" })).rejects.toBeInstanceOf(OutcomeUnknown);

      mode = "wait-truncated";
      await expect(inst.allocate!(fx("k-wait"), { name: "gce-vm-wait", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
