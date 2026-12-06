/**
 * Portable local HTTPS stand-in for Blaxel Sandboxes (`api.blaxel.ai/v0` control plane +
 * `run.blaxel.ai` data plane) matching `@blaxel/core@0.3.42` wire routes and headers.
 */
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  createMockCloudServer,
  portableShellExec,
  type MockCloudServer,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type {
  BlaxelPreview,
  BlaxelPreviewToken,
  BlaxelSandbox,
  BlaxelSnapshot,
} from "../src/provider.ts";

export interface MockBlaxelOptions {
  disableOperationsLedger?: boolean;
  workspace?: string;
  pageSize?: number;
  restoreStartsDeploying?: boolean;
}

export interface RunningMockBlaxel {
  apiBase: string;
  runBase: string;
  token: string;
  caPath: string;
  server: MockCloudServer;
  sandboxes: Map<string, BlaxelSandbox>;
  snapshots: Map<string, BlaxelSnapshot>;
  previews: Map<string, Map<string, BlaxelPreview>>;
  previewTokens: Map<string, BlaxelPreviewToken[]>;
  forkPayloads: Array<Record<string, unknown>>;
  execLog: Array<{
    workspace: string;
    headerWorkspace: string;
    sandbox: string;
    command: string;
    workingDir?: string;
    env?: Record<string, string>;
  }>;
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
  const snapshotDirs = new Map<string, string>();
  const previews = new Map<string, Map<string, BlaxelPreview>>();
  const previewTokens = new Map<string, BlaxelPreviewToken[]>();
  const forkPayloads: Array<Record<string, unknown>> = [];
  const deployingPolls = new Map<string, number>();
  const execLog: RunningMockBlaxel["execLog"] = [];
  const defaultWorkspace = options?.workspace ?? "default";
  const pageSize = options?.pageSize;

  const homeFor = (name: string): string => {
    let dir = sandboxHomes.get(name);
    if (!dir) {
      dir = join(certDir, `home-${name.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      sandboxHomes.set(name, dir);
    }
    return dir;
  };

  const snapDirFor = (snapId: string): string => {
    let dir = snapshotDirs.get(snapId);
    if (!dir) {
      dir = join(certDir, `snap-${snapId.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      snapshotDirs.set(snapId, dir);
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
      const rawWs = ctx.headers["x-blaxel-workspace"];
      const headerWorkspace = (Array.isArray(rawWs) ? rawWs[0] : rawWs)?.trim() ?? "";

      if (!headerWorkspace) {
        return ctx.send(400, {
          error: "bad_request",
          message: "X-Blaxel-Workspace header is required",
        });
      }

      // ---- Data plane: /{workspace}/sandboxes/{name}/process (also accept /run/{workspace}/... alias) ----
      const procMatch = path.match(/^(?:\/run)?\/([^/]+)\/sandboxes\/([^/]+)\/process$/);
      if (procMatch && method === "POST") {
        const workspace = decodeURIComponent(procMatch[1]!);
        const name = decodeURIComponent(procMatch[2]!);
        if (workspace !== headerWorkspace) {
          return ctx.send(400, {
            error: "workspace_mismatch",
            message: `path workspace ${workspace} does not match X-Blaxel-Workspace ${headerWorkspace}`,
          });
        }
        const sb = sandboxes.get(name);
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        if ((sb.status ?? "").toUpperCase() !== "DEPLOYED") {
          return ctx.send(409, { error: "conflict", message: `sandbox ${name} is ${sb.status}` });
        }
        const command = String(jsonBody.command ?? "");
        const workingDir = typeof jsonBody.workingDir === "string" ? jsonBody.workingDir : undefined;
        const reqEnv: Record<string, string> = {};
        if (jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)) {
          for (const [k, v] of Object.entries(jsonBody.env as Record<string, unknown>)) {
            if (typeof v === "string") reqEnv[k] = v;
          }
        }
        execLog.push({
          workspace,
          headerWorkspace,
          sandbox: name,
          command,
          workingDir,
          env: reqEnv,
        });

        const home = homeFor(name);
        const env: Record<string, string> = { HOME: home, ...reqEnv };
        const timeoutMs =
          typeof jsonBody.timeout === "number" && jsonBody.timeout > 0
            ? jsonBody.timeout * 1000
            : 30_000;
        const ran = await portableShellExec(command, { cwd: home, env, timeoutMs });
        return ctx.send(200, {
          pid: `pid-${ctx.nextSeq()}`,
          name: typeof jsonBody.name === "string" ? jsonBody.name : `proc-${ctx.nextSeq()}`,
          command,
          workingDir: workingDir ?? "/blaxel",
          status: ran.exitCode === 0 ? "completed" : "failed",
          exitCode: ran.exitCode,
          stdout: ran.stdout,
          stderr: ran.stderr,
          logs: ran.stdout + ran.stderr,
        });
      }

      // ---- Control plane: /v0/... ----
      if (!path.startsWith("/v0/")) return;
      const apiPath = path.slice("/v0".length);

      if (method === "GET" && apiPath === "/workspaces") {
        return ctx.send(200, [{ name: headerWorkspace || defaultWorkspace, id: `ws_${headerWorkspace}` }]);
      }

      // ---- Snapshots: /snapshots, /snapshots/{id}, /snapshots/{id}/fork ----
      if (method === "GET" && apiPath === "/snapshots") {
        const all = [...snapshots.values()];
        if (pageSize && pageSize > 0) {
          const offset = Number(ctx.url.searchParams.get("cursor") ?? "0") || 0;
          const slice = all.slice(offset, offset + pageSize);
          const nextOffset = offset + slice.length;
          const nextCursor = nextOffset < all.length ? String(nextOffset) : undefined;
          return ctx.send(200, {
            data: slice,
            meta: nextCursor ? { nextCursor, hasMore: true } : { hasMore: false },
          });
        }
        return ctx.send(200, all);
      }
      if (method === "POST" && apiPath === "/snapshots") {
        if (ctx.replayOp()) return;
        const source = jsonBody.source as { name?: string; kind?: string } | undefined;
        const srcName = typeof source?.name === "string" ? source.name : "";
        const sb = srcName ? sandboxes.get(srcName) : undefined;
        if (!sb) {
          return ctx.send(404, { error: "not_found", message: `source sandbox ${srcName} not found` });
        }
        const snapId = `blsnap_${ctx.nextSeq()}`;
        const sDir = snapDirFor(snapId);
        rmSync(sDir, { recursive: true, force: true });
        mkdirSync(sDir, { recursive: true });
        const srcHome = homeFor(srcName);
        if (existsSync(srcHome)) {
          cpSync(srcHome, sDir, { recursive: true });
        }
        const snap: BlaxelSnapshot = {
          id: snapId,
          name: typeof jsonBody.name === "string" ? jsonBody.name : snapId,
          sandboxName: srcName,
          source: { name: srcName, kind: source?.kind ?? "sandbox" },
          status: "ready",
          workspace: headerWorkspace,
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

      const snapForkMatch = apiPath.match(/^\/snapshots\/([^/]+)\/fork$/);
      if (snapForkMatch && method === "POST") {
        if (ctx.replayOp()) return;
        forkPayloads.push({ ...jsonBody });
        const sid = decodeURIComponent(snapForkMatch[1]!);
        const snap = snapshots.get(sid);
        if (!snap) return ctx.send(404, { error: "not_found", message: `snapshot ${sid} not found` });
        const targetName =
          typeof jsonBody.targetName === "string" && jsonBody.targetName.trim()
            ? jsonBody.targetName.trim()
            : `fork-${ctx.nextSeq()}`;
        if (sandboxes.has(targetName)) {
          return ctx.send(409, { error: "conflict", message: `sandbox ${targetName} already exists` });
        }
        const dstHome = homeFor(targetName);
        rmSync(dstHome, { recursive: true, force: true });
        mkdirSync(dstHome, { recursive: true });
        const sDir = snapshotDirs.get(sid);
        if (sDir && existsSync(sDir)) {
          cpSync(sDir, dstHome, { recursive: true });
        }
        const incomingLabels =
          jsonBody.metadata &&
          typeof jsonBody.metadata === "object" &&
          (jsonBody.metadata as { labels?: Record<string, string> }).labels &&
          typeof (jsonBody.metadata as { labels?: Record<string, string> }).labels === "object"
            ? { ...(jsonBody.metadata as { labels: Record<string, string> }).labels }
            : {};
        const initialStatus = options?.restoreStartsDeploying ? "DEPLOYING" : "DEPLOYED";
        if (options?.restoreStartsDeploying) deployingPolls.set(targetName, 1);
        const sb: BlaxelSandbox = {
          metadata: {
            name: targetName,
            workspace: headerWorkspace,
            labels: incomingLabels,
            url: `https://${targetName}-${headerWorkspace}.blaxel.run`,
            createdAt: new Date().toISOString(),
          },
          spec: {
            runtime: {
              memory: 4096,
              image: "blaxel/base-image:latest",
              generation: "mk3",
            },
          },
          status: initialStatus,
        };
        sandboxes.set(targetName, sb);
        ctx.bumpRevision();
        const resp = { name: targetName, snapshotId: sid, type: jsonBody.targetType ?? "sandbox" };
        ctx.recordOp({ method: "POST", path: apiPath, status: 200, response: resp });
        return ctx.send(200, resp);
      }

      const snapItemMatch = apiPath.match(/^\/snapshots\/([^/]+)$/);
      if (snapItemMatch) {
        const sid = decodeURIComponent(snapItemMatch[1]!);
        const snap = snapshots.get(sid);
        if (method === "GET") {
          return snap ? ctx.send(200, snap) : ctx.send(404, { error: "not_found", message: "snapshot not found" });
        }
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!snap) return ctx.send(404, { error: "not_found", message: "snapshot not found" });
          snapshots.delete(sid);
          const sDir = snapshotDirs.get(sid);
          if (sDir) rmSync(sDir, { recursive: true, force: true });
          snapshotDirs.delete(sid);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: snap });
          return ctx.send(200, { deleted: true, id: sid });
        }
      }

      // ---- Sandboxes ----
      if (method === "GET" && apiPath === "/sandboxes") {
        const list = ctx.omitFromList ? [] : [...sandboxes.values()];
        if (pageSize && pageSize > 0) {
          const offset = Number(ctx.url.searchParams.get("cursor") ?? "0") || 0;
          const slice = list.slice(offset, offset + pageSize);
          const nextOffset = offset + slice.length;
          const nextCursor = nextOffset < list.length ? String(nextOffset) : undefined;
          return ctx.send(
            200,
            {
              data: slice,
              meta: nextCursor ? { nextCursor, hasMore: true } : { hasMore: false },
            },
            { ETag: `"rev-${ctx.revision}"` },
          );
        }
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
          ports?: Array<{ target: number; protocol?: string }>;
          generation?: string;
        };
        const labels = meta.labels && typeof meta.labels === "object" ? { ...meta.labels } : {};
        const sb: BlaxelSandbox = {
          metadata: {
            name,
            workspace: headerWorkspace,
            labels,
            url: `https://${name}-${headerWorkspace}.blaxel.run`,
            createdAt: new Date().toISOString(),
          },
          spec: {
            ...(jsonBody.spec?.region ? { region: String(jsonBody.spec.region) } : {}),
            runtime: {
              memory: typeof runtime.memory === "number" ? runtime.memory : 4096,
              image: typeof runtime.image === "string" ? runtime.image : "blaxel/base-image:latest",
              generation: runtime.generation ?? "mk3",
              ...(runtime.ports ? { ports: runtime.ports } : {}),
            },
          },
          status: "DEPLOYED",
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
        const rem = deployingPolls.get(name);
        if (rem !== undefined) {
          if (rem <= 0) {
            deployingPolls.delete(name);
            sb.status = "DEPLOYED";
          } else {
            deployingPolls.set(name, rem - 1);
          }
        }
        return ctx.send(200, sb);
      }

      if (method === "PUT" && sub === "") {
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        const incomingMeta = (jsonBody.metadata ?? {}) as { labels?: Record<string, string> };
        sb.metadata = {
          ...sb.metadata,
          ...(incomingMeta.labels ? { labels: { ...incomingMeta.labels } } : {}),
          updatedAt: new Date().toISOString(),
        };
        if (jsonBody.spec && typeof jsonBody.spec === "object") {
          sb.spec = { ...sb.spec, ...jsonBody.spec };
        }
        ctx.bumpRevision();
        return ctx.send(200, sb);
      }

      if (method === "DELETE" && sub === "") {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        sandboxes.delete(name);
        previews.delete(name);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: sb });
        return ctx.send(200, sb);
      }

      if (method === "POST" && (sub === "archive" || sub === "unarchive")) {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        if (sub === "archive" && (sb.status ?? "").toUpperCase() !== "DEPLOYED") {
          return ctx.send(409, {
            error: "conflict",
            message: `cannot archive sandbox ${name} while status is ${sb.status}`,
          });
        }
        const wantStatus = sub === "archive" ? "ARCHIVED" : "DEPLOYED";
        const changed = (sb.status ?? "").toUpperCase() !== wantStatus;
        sb.status = wantStatus;
        ctx.bumpRevision();
        const payload = { sandbox: { ...sb }, changed };
        ctx.recordOp({ method: "POST", path: apiPath, status: 200, response: payload });
        return ctx.send(200, sb);
      }

      // ---- Sandbox snapshot restore: POST /sandboxes/{name}/snapshots/{id}/restore ----
      const sbRestoreMatch = sub.match(/^snapshots\/([^/]+)\/restore$/);
      if (sbRestoreMatch && method === "POST") {
        if (ctx.replayOp()) return;
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        const sid = decodeURIComponent(sbRestoreMatch[1]!);
        const snap = snapshots.get(sid);
        if (!snap) return ctx.send(404, { error: "not_found", message: `snapshot ${sid} not found` });
        const dstHome = homeFor(name);
        rmSync(dstHome, { recursive: true, force: true });
        mkdirSync(dstHome, { recursive: true });
        const sDir = snapshotDirs.get(sid);
        if (sDir && existsSync(sDir)) {
          cpSync(sDir, dstHome, { recursive: true });
        }
        sb.status = options?.restoreStartsDeploying ? "DEPLOYING" : "DEPLOYED";
        if (options?.restoreStartsDeploying) deployingPolls.set(name, 1);
        ctx.bumpRevision();
        const resp = { name, snapshotId: sid };
        ctx.recordOp({ method: "POST", path: apiPath, status: 200, response: resp });
        return ctx.send(200, resp);
      }

      // ---- Sandbox previews: /sandboxes/{name}/previews... ----
      if (sub === "previews") {
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        let map = previews.get(name);
        if (!map) {
          map = new Map();
          previews.set(name, map);
        }
        if (method === "GET") {
          return ctx.send(200, [...map.values()]);
        }
        if (method === "POST") {
          const pName =
            typeof jsonBody.metadata?.name === "string" && jsonBody.metadata.name
              ? jsonBody.metadata.name
              : `preview-${jsonBody.spec?.port ?? 8080}`;
          if (map.has(pName)) {
            return ctx.send(409, { error: "conflict", message: `preview ${pName} already exists` });
          }
          const portNum = Number(jsonBody.spec?.port ?? 8080);
          const isPublic = jsonBody.spec?.public === true;
          const preview: BlaxelPreview = {
            metadata: { name: pName, resourceName: name, workspace: headerWorkspace },
            spec: {
              port: portNum,
              public: isPublic,
              url: `https://${pName}-${name}-${headerWorkspace}.blaxel.run`,
            },
            status: "DEPLOYED",
          };
          map.set(pName, preview);
          return ctx.send(201, preview);
        }
      }

      const prevMatch = sub.match(/^previews\/([^/]+)(?:\/(tokens))?$/);
      if (prevMatch) {
        if (!sb) return ctx.send(404, { error: "not_found", message: `sandbox ${name} not found` });
        const pName = decodeURIComponent(prevMatch[1]!);
        const tokenSeg = prevMatch[2];
        const preview = previews.get(name)?.get(pName);
        if (!preview) return ctx.send(404, { error: "not_found", message: `preview ${pName} not found` });
        if (!tokenSeg && method === "GET") {
          return ctx.send(200, preview);
        }
        if (tokenSeg === "tokens") {
          const tKey = `${name}/${pName}`;
          const list = previewTokens.get(tKey) ?? [];
          if (method === "GET") {
            return ctx.send(200, list);
          }
          if (method === "POST") {
            const tok: BlaxelPreviewToken = {
              metadata: {
                name:
                  typeof jsonBody.metadata?.name === "string"
                    ? jsonBody.metadata.name
                    : `token-${ctx.nextSeq()}`,
                previewName: pName,
                resourceName: name,
              },
              spec: {
                token: `blpt_${ctx.nextSeq()}_${Math.random().toString(16).slice(2, 10)}`,
                expiresAt:
                  typeof jsonBody.spec?.expiresAt === "string"
                    ? jsonBody.spec.expiresAt
                    : new Date(Date.now() + 86_400_000).toISOString(),
                expired: false,
              },
            };
            list.push(tok);
            previewTokens.set(tKey, list);
            return ctx.send(201, tok);
          }
        }
      }
    },
  });

  return {
    apiBase: `${srv.baseUrl}/v0`,
    runBase: srv.baseUrl,
    token: srv.token,
    caPath: srv.caPath!,
    server: srv,
    sandboxes,
    snapshots,
    previews,
    previewTokens,
    forkPayloads,
    execLog,
    seedSandbox(sb: BlaxelSandbox) {
      sandboxes.set(sb.metadata.name, sb);
      homeFor(sb.metadata.name);
    },
    close: () => srv.close(),
  };
}
