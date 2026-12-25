/**
 * Realistic local HTTPS stand-in for Daytona's REST API + Toolbox proxy
 * used by unit tests and full 54-part `forge-conform` runs.
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export interface MockSandbox {
  id: string;
  name: string;
  state: "started" | "stopped";
  target: string;
  snapshot: string;
  cpu: number;
  memory: number;
  disk: number;
  autoStopInterval?: number;
  generation: number;
  labels: Record<string, string>;
  toolboxProxyUrl: string;
}

interface MockSnapshot {
  id: string;
  name: string;
  state: "active";
  sourceId: string;
}

export interface MockDaytonaOptions {
  disableOperationsLedger?: boolean;
  orgId?: string;
  omitFromList?: boolean;
  initialState?: "started" | "stopped";
  organizationsStatus?: number;
  orgUsage?: {
    regionUsage?: Array<{
      regionId: string;
      sandboxClass?: string;
      totalCpuQuota: number;
      totalMemoryQuota: number;
      totalDiskQuota: number;
      currentCpuUsage: number;
      currentMemoryUsage: number;
      currentDiskUsage: number;
    }>;
    totalSnapshotQuota?: number;
    currentSnapshotUsage?: number;
  };
}

export interface RunningMockDaytona {
  apiBase: string;
  toolboxBase: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { id?: string; name: string; state?: "started" | "stopped"; labels?: Record<string, string> }): void;
  getSandbox(id: string): MockSandbox | undefined;
  setOmitFromList(omit: boolean): void;
  deleteSandboxExternally(id: string): void;
  close(): Promise<void>;
}

export async function startMockDaytona(certDir: string, port = 0, options?: MockDaytonaOptions): Promise<RunningMockDaytona> {
  const sandboxes = new Map<string, MockSandbox>();
  const snapshots = new Map<string, MockSnapshot>();

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Daytona CA",
    auth: { kind: "bearer", tokenPrefix: "daytona_mock_" },
    operationsPrefix: "/api/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    omitFromList: options?.omitFromList,
    async handler(ctx) {
      const { method, path, jsonBody } = ctx;

      const orgId = options?.orgId ?? "org_daytona_mock";

      if (method === "GET" && path === "/api/api-keys/current") {
        return ctx.send(200, {
          name: "somewhere",
          organizationId: orgId,
          permissions: ["write:sandboxes", "write:snapshots", "delete:snapshots"],
        });
      }

      if (method === "GET" && path === "/api/organizations") {
        if (options?.organizationsStatus && options.organizationsStatus !== 200) {
          return ctx.send(options.organizationsStatus, { message: "Invalid credentials" });
        }
        return ctx.send(200, [{ id: orgId, name: "Forge Mock Org" }]);
      }

      if (method === "GET" && path === `/api/organizations/${orgId}/usage`) {
        return ctx.send(
          200,
          options?.orgUsage ?? {
            regionUsage: [
              {
                regionId: "eu",
                sandboxClass: "container",
                totalCpuQuota: 10,
                totalMemoryQuota: 10,
                totalDiskQuota: 30,
                currentCpuUsage: 0,
                currentMemoryUsage: 0,
                currentDiskUsage: 0,
              },
            ],
            totalSnapshotQuota: 30,
            currentSnapshotUsage: 0,
          },
        );
      }

      if (method === "GET" && path === "/api/sandbox") {
        return ctx.send(200, { items: ctx.omitFromList ? [] : [...sandboxes.values()], nextCursor: null });
      }

      if (method === "POST" && path === "/api/sandbox") {
        if (ctx.replayOp()) return;
        const name = String(jsonBody.name ?? `sb-${ctx.nextSeq()}`);
        const inst = jsonBody.labels?.["sw.instance"];
        const dup = [...sandboxes.values()].find((s) => (s.labels["sw.name"] ?? s.name) === name && s.labels["sw.instance"] === inst);
        if (dup) return ctx.send(409, { message: `${name} already exists` });
        if (jsonBody.snapshot && (jsonBody.cpu !== undefined || jsonBody.memory !== undefined || jsonBody.disk !== undefined)) {
          return ctx.send(400, { message: "Cannot specify Sandbox resources when using a snapshot." });
        }
        if (jsonBody.snapshot && String(jsonBody.snapshot).startsWith("forge-") && !snapshots.has(jsonBody.snapshot)) {
          return ctx.send(404, { message: `snapshot ${jsonBody.snapshot} not found` });
        }
        const id = typeof jsonBody.preserveId === "string" && jsonBody.preserveId ? jsonBody.preserveId : `dt-${ctx.nextSeq()}`;
        const gen = ctx.bumpRevision();
        const snapshot = String(jsonBody.snapshot ?? "daytona-small");
        const tierDefaults =
          snapshot === "daytona-large"
            ? { cpu: 4, memory: 8, disk: 10 }
            : snapshot === "daytona-medium"
              ? { cpu: 2, memory: 4, disk: 8 }
              : { cpu: 1, memory: 1, disk: 3 };
        const sb: MockSandbox = {
          id,
          name,
          state: options?.initialState ?? "stopped",
          target: jsonBody.target ?? "eu",
          snapshot,
          cpu: jsonBody.cpu ?? tierDefaults.cpu,
          memory: jsonBody.memory ?? tierDefaults.memory,
          disk: jsonBody.disk ?? tierDefaults.disk,
          autoStopInterval: typeof jsonBody.autoStopInterval === "number" ? jsonBody.autoStopInterval : undefined,
          generation: gen,
          labels: { ...(jsonBody.labels ?? {}) },
          toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox",
        };
        sandboxes.set(id, sb);
        ctx.recordOp({ method: "POST", path: "/sandbox", status: 200, response: { ...sb } });
        return ctx.send(200, sb);
      }

      const sbMatch = path.match(/^\/api\/sandbox\/([^/]+)(?:\/(.*))?$/);
      if (sbMatch) {
        const id = decodeURIComponent(sbMatch[1]!);
        const sub = sbMatch[2] ?? "";
        const sb = sandboxes.get(id);

        if (method === "GET" && sub === "") {
          return sb ? ctx.send(200, sb) : ctx.send(404, { message: "not found" });
        }
        if (method === "DELETE" && sub === "") {
          if (ctx.replayOp()) return;
          if (!sb) return ctx.send(404, { message: "not found" });
          sandboxes.delete(id);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/sandbox/${id}`, status: 200, response: sb });
          return ctx.send(200, sb);
        }
        if (method === "POST" && (sub === "start" || sub === "stop")) {
          if (ctx.replayOp(undefined, (prev) => ({ body: (prev.response as { sandbox: MockSandbox }).sandbox }))) return;
          if (!sb) return ctx.send(404, { message: "not found" });
          const want = sub === "start" ? "started" : "stopped";
          const changed = sb.state !== want;
          sb.state = want;
          if (changed) sb.generation++;
          ctx.bumpRevision();
          ctx.recordOp({ method: "POST", path: `/sandbox/${id}/${sub}`, status: 200, response: { sandbox: { ...sb }, changed } });
          return ctx.send(200, sb);
        }
        if (method === "POST" && sub === "snapshot") {
          if (ctx.replayOp()) return;
          if (!sb) return ctx.send(404, { message: "not found" });
          const snapName = String(jsonBody.name ?? `snap-${ctx.nextSeq()}`);
          snapshots.set(snapName, { id: `snap-${ctx.nextSeq()}`, name: snapName, state: "active", sourceId: sb.id });
          ctx.bumpRevision();
          ctx.recordOp({ method: "POST", path: `/sandbox/${id}/snapshot`, status: 200, response: { capture: snapName, sandbox: { ...sb } } });
          return ctx.send(200, sb);
        }
        const portMatch = sub.match(/^ports\/(\d+)\/preview-url$/);
        if (method === "GET" && portMatch) {
          if (!sb) return ctx.send(404, { message: "not found" });
          return ctx.send(200, { url: `https://${portMatch[1]}-${sb.id}.daytonaproxy01.eu`, token: `tok_${sb.id}` });
        }
      }

      if (method === "GET" && path === "/api/snapshots") {
        return ctx.send(200, { items: [...snapshots.values()] });
      }
      if (method === "DELETE" && path.startsWith("/api/snapshots/")) {
        const id = decodeURIComponent(path.slice("/api/snapshots/".length));
        const found = [...snapshots.values()].find((s) => s.id === id || s.name === id);
        if (!found) return ctx.send(404, { message: "snapshot not found" });
        snapshots.delete(found.name);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: `/snapshots/${id}`, status: 200, response: found });
        return ctx.send(200, found);
      }

      const tbMatch = path.match(/^\/toolbox\/([^/]+)\/process\/execute$/);
      if (method === "POST" && tbMatch) {
        const id = decodeURIComponent(tbMatch[1]!);
        if (!sandboxes.has(id)) return ctx.send(404, { message: "sandbox not found" });
        const res = await portableShellExec(String(jsonBody.command ?? ""));
        return ctx.send(200, { exitCode: res.exitCode, result: res.stdout + res.stderr });
      }

      const upMatch = path.match(/^\/toolbox\/([^/]+)\/files\/upload$/);
      if (method === "POST" && upMatch) {
        if (!sandboxes.has(decodeURIComponent(upMatch[1]!))) return ctx.send(404, { message: "sandbox not found" });
        const form = await new Response(new Uint8Array(ctx.rawBody), { headers: { "Content-Type": String(ctx.req.headers["content-type"]) } }).formData();
        const file = form.get("file");
        const target = ctx.url.searchParams.get("path");
        if (!(file instanceof Blob) || !target) return ctx.send(400, { message: "file and path are required" });
        await Bun.write(target, file);
        return ctx.send(200, {});
      }
    },
  });

  return {
    apiBase: `${srv.baseUrl}/api`,
    toolboxBase: `${srv.baseUrl}/toolbox`,
    token: srv.token,
    caPath: srv.caPath!,
    seedSandbox(seed) {
      const id = seed.id ?? `dt-seed-${srv.nextSeq()}`;
      const gen = srv.bumpRevision();
      sandboxes.set(id, {
        id,
        name: seed.name,
        state: seed.state ?? "stopped",
        target: "eu",
        snapshot: "daytona-small",
        cpu: 1,
        memory: 1,
        disk: 3,
        generation: gen,
        labels: { ...(seed.labels ?? {}) },
        toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox",
      });
    },
    getSandbox: (id) => sandboxes.get(id),
    setOmitFromList: (omit) => srv.setOmitFromList(omit),
    deleteSandboxExternally: (id) => {
      sandboxes.delete(id);
    },
    close: () => srv.close(),
  };
}
