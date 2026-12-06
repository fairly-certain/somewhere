/**
 * Portable local HTTPS stand-in for Blaxel Sandboxes (`api.blaxel.ai/v0` control plane +
 * `run.blaxel.ai` data plane) using `@somewhere/provider-sdk`'s `createMockCloudServer`
 * and `portableShellExec`.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  createMockCloudServer,
  portableShellExec,
  type MockCloudServer,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type { BlaxelSandbox, BlaxelSnapshot } from "../src/provider.ts";

export interface MockBlaxelOptions {
  disableOperationsLedger?: boolean;
  workspace?: string;
}

export interface RunningMockBlaxel {
  apiBase: string;
  runBase: string;
  token: string;
  caPath: string;
  server: MockCloudServer;
  sandboxes: Map<string, BlaxelSandbox>;
  snapshots: Map<string, BlaxelSnapshot>;
  execLog: Array<{ workspace: string; sandbox: string; command: string; workingDir?: string }>;
  seedSandbox(sb: BlaxelSandbox): void;
  close(): Promise<void>;
}

export async function startMockBlaxel(
  certDir: string,
  port = 0,
  options?: MockBlaxelOptions,
): Promise<RunningMockBlaxel> {
  const sandboxes = new Map<string, BlaxelSandbox>();
  const sandboxHomes = new Map<string, string>();
  const snapshots = new Map<string, BlaxelSnapshot>();
  const execLog: RunningMockBlaxel["execLog"] = [];
  const defaultWorkspace = options?.workspace ?? "default";

  const homeFor = (name: string): string => {
    let dir = sandboxHomes.get(name);
    if (!dir) {
      dir = join(certDir, `home-${name.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      sandboxHomes.set(name, dir);
    }
    return dir;
  };

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Somewhere Mock Blaxel CA",
    auth: {
      kind: "bearer",
      tokenPrefix: "bl_mock_",
      unauthorizedBody: { error: "unauthorized", message: "invalid BL_API_KEY" },
    },
    operationsPrefix: "/v0/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    async handler(ctx) {
      const { method, path, jsonBody } = ctx;

      // ---- Data plane: /run/{workspace}/sandboxes/{name}/process ----
      const procMatch = path.match(/^\/run\/([^/]+)\/sandboxes\/([^/]+)\/process$/);
      if (procMatch && method === "POST") {
        const workspace = decodeURIComponent(procMatch[1]!);
        const name = decodeURIComponent(procMatch[2]!);
        const sb = sandboxes.get(name);
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        if ((sb.status ?? "").toLowerCase() !== "running") {
          return ctx.send(409, { error: "conflict", message: `sandbox ${name} is ${sb.status}` });
        }
        const command = String(jsonBody.command ?? "");
        const workingDir = typeof jsonBody.workingDir === "string" ? jsonBody.workingDir : undefined;
        execLog.push({ workspace, sandbox: name, command, workingDir });

        const home = homeFor(name);
        const env: Record<string, string> = { HOME: home };
        if (jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)) {
          for (const [k, v] of Object.entries(jsonBody.env as Record<string, unknown>)) {
            if (typeof v === "string") env[k] = v;
          }
        }
        const timeoutMs =
          typeof jsonBody.timeout === "number" && jsonBody.timeout > 0
            ? jsonBody.timeout * 1000
            : 30_000;
        const ran = await portableShellExec(command, { cwd: home, env, timeoutMs });
        return ctx.send(200, {
          status: "completed",
          exitCode: ran.exitCode,
          stdout: ran.stdout,
          stderr: ran.stderr,
        });
      }

      // ---- Control plane: /v0/... ----
      if (!path.startsWith("/v0/")) return;
      const apiPath = path.slice("/v0".length);

      if (method === "GET" && apiPath === "/workspaces") {
        return ctx.send(200, [{ name: defaultWorkspace, id: `ws_${defaultWorkspace}` }]);
      }

      if (method === "GET" && apiPath === "/snapshots") {
        return ctx.send(200, [...snapshots.values()]);
      }
      const snapDel = apiPath.match(/^\/snapshots\/([^/]+)$/);
      if (snapDel) {
        const sid = decodeURIComponent(snapDel[1]!);
        const snap = snapshots.get(sid);
        if (method === "GET") {
          return snap ? ctx.send(200, snap) : ctx.send(404, { error: "not_found", message: "snapshot not found" });
        }
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!snap) return ctx.send(404, { error: "not_found", message: "snapshot not found" });
          snapshots.delete(sid);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: snap });
          return ctx.send(200, { deleted: true, id: sid });
        }
      }

      if (method === "GET" && apiPath === "/sandboxes") {
        const list = ctx.omitFromList ? [] : [...sandboxes.values()];
        return ctx.send(200, list, { ETag: `"rev-${ctx.revision}"` });
      }

      if (method === "POST" && apiPath === "/sandboxes") {
        if (ctx.replayOp()) return;
        const meta = (jsonBody.metadata ?? {}) as { name?: string; labels?: Record<string, string> };
        const name = String(meta.name ?? `sb-${ctx.nextSeq()}`);
        if (sandboxes.has(name)) {
          return ctx.send(409, { error: "conflict", message: `sandbox ${name} already exists` });
        }
        const runtime = (jsonBody.spec?.runtime ?? {}) as {
          memory?: number;
          image?: string;
          snapshotId?: string;
          ports?: Array<{ target: number; protocol?: string }>;
        };
        if (runtime.snapshotId && !snapshots.has(runtime.snapshotId)) {
          return ctx.send(404, { error: "not_found", message: `snapshot ${runtime.snapshotId} not found` });
        }
        const labels = meta.labels && typeof meta.labels === "object" ? { ...meta.labels } : {};
        const sb: BlaxelSandbox = {
          metadata: {
            name,
            workspace: defaultWorkspace,
            labels,
            url: `https://${name}-${defaultWorkspace}.blaxel.run`,
            createdAt: new Date().toISOString(),
          },
          spec: {
            ...(jsonBody.spec?.region ? { region: String(jsonBody.spec.region) } : {}),
            runtime: {
              memory: typeof runtime.memory === "number" ? runtime.memory : 4096,
              image: typeof runtime.image === "string" ? runtime.image : "blaxel/base-image:latest",
              ...(runtime.snapshotId ? { snapshotId: runtime.snapshotId } : {}),
              ...(runtime.ports ? { ports: runtime.ports } : {}),
            },
          },
          status: "running",
          generation: Number(labels["sw.generation"] ?? 0) || 1,
        };
        sandboxes.set(name, sb);
        homeFor(name);
        ctx.bumpRevision();
        ctx.recordOp({ method: "POST", path: apiPath, status: 201, response: sb });
        return ctx.send(201, sb);
      }

      const sbMatch = apiPath.match(/^\/sandboxes\/([^/]+)(?:\/(.+))?$/);
      if (!sbMatch) return;
      const name = decodeURIComponent(sbMatch[1]!);
      const sub = sbMatch[2] ?? "";
      const sb = sandboxes.get(name);

      if (method === "GET" && sub === "") {
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        return ctx.send(200, sb);
      }
      if (method === "DELETE" && sub === "") {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        sandboxes.delete(name);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: sb });
        return ctx.send(200, sb);
      }
      if (method === "POST" && (sub === "pause" || sub === "resume")) {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        const wantStatus = sub === "pause" ? "paused" : "running";
        const changed = sb.status !== wantStatus;
        sb.status = wantStatus;
        if (changed) sb.generation = (sb.generation ?? 1) + 1;
        ctx.bumpRevision();
        const payload = { sandbox: { ...sb }, changed };
        ctx.recordOp({ method: "POST", path: apiPath, status: 200, response: payload });
        return ctx.send(200, sb);
      }
      if (method === "POST" && sub === "snapshots") {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        const snapId = `blsnap_${ctx.nextSeq()}`;
        const snap: BlaxelSnapshot = {
          id: snapId,
          name: typeof jsonBody.name === "string" ? jsonBody.name : snapId,
          sandboxName: name,
          status: "ready",
          createdAt: new Date().toISOString(),
        };
        snapshots.set(snapId, snap);
        ctx.bumpRevision();
        ctx.recordOp({
          method: "POST",
          path: apiPath,
          status: 201,
          response: { capture: snapId, sandbox: { ...sb } },
        });
        return ctx.send(201, snap);
      }
    },
  });

  return {
    apiBase: `${srv.baseUrl}/v0`,
    runBase: `${srv.baseUrl}/run`,
    token: srv.token,
    caPath: srv.caPath!,
    server: srv,
    sandboxes,
    snapshots,
    execLog,
    seedSandbox(sb: BlaxelSandbox) {
      sandboxes.set(sb.metadata.name, sb);
      homeFor(sb.metadata.name);
    },
    close: () => srv.close(),
  };
}
