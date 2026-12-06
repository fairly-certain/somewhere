/**
 * Realistic local HTTPS stand-in for Vercel Sandbox `/v2/sandboxes` API.
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export interface MockVercelSandbox {
  name: string;
  status: "running" | "stopped";
  currentSessionId: string;
  currentSnapshotId: string | null;
  vcpus: number;
  memory: number;
  runtime: string;
  timeout?: number;
  generation: number;
  routes: Array<{ url: string; subdomain: string; port: number }>;
  metadata?: Record<string, string>;
}

interface MockCmd {
  id: string;
  exitCode: number;
  stdout: string;
  stderr: string;
}

interface MockSnap {
  id: string;
  status: "created" | "deleted";
  sourceSessionId: string;
}

export interface MockVercelOptions {
  disableOperationsLedger?: boolean;
}

export interface RunningMockVercel {
  baseUrl: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { name: string; status?: "running" | "stopped"; metadata?: Record<string, string> }): void;
  getSandbox(name: string): MockVercelSandbox | undefined;
  close(): Promise<void>;
}

export async function startMockVercel(certDir: string, port = 0, options?: MockVercelOptions): Promise<RunningMockVercel> {
  const sandboxes = new Map<string, MockVercelSandbox>();
  const cmds = new Map<string, MockCmd>();
  const snapshots = new Map<string, MockSnap>();

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Vercel CA",
    auth: {
      kind: "bearer",
      tokenPrefix: "vercel_mock_",
      unauthorizedBody: { error: { code: "unauthorized", message: "invalid token" } },
    },
    operationsPrefix: "/v2/sandboxes/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    ledgerDisabledBody: { error: { message: "not found" } },
    async handler(ctx) {
      const { method, path, query, jsonBody } = ctx;

      if (method === "GET" && path === "/v2/sandboxes/snapshots") {
        return ctx.send(200, { snapshots: [...snapshots.values()] });
      }
      if (method === "DELETE" && path.startsWith("/v2/sandboxes/snapshots/")) {
        const sid = decodeURIComponent(path.slice("/v2/sandboxes/snapshots/".length));
        const snap = snapshots.get(sid);
        if (!snap || snap.status === "deleted") return ctx.send(404, { error: { message: "snapshot not found" } });
        snap.status = "deleted";
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path, status: 200, response: { snapshot: snap } });
        return ctx.send(200, { snapshot: snap });
      }

      if (method === "GET" && path === "/v2/sandboxes") {
        return ctx.send(200, { sandboxes: [...sandboxes.values()] });
      }
      if (method === "POST" && path === "/v2/sandboxes") {
        if (ctx.replayOp()) return;
        const name = String(jsonBody.name ?? `sb-${ctx.nextSeq()}`);
        if (sandboxes.has(name)) return ctx.send(409, { error: { code: "conflict", message: `${name} exists` } });
        if (jsonBody.source?.type === "snapshot") {
          const sn = snapshots.get(jsonBody.source.snapshotId);
          if (!sn || sn.status === "deleted") return ctx.send(404, { error: { message: "snapshot not found" } });
        }
        const sessId = `sbx_${ctx.nextSeq()}`;
        const vcpus = jsonBody.resources?.vcpus ?? 2;
        const ports: number[] = jsonBody.ports ?? [];
        const routes = ports.map((p) => ({ url: `https://sb-${sessId}.vercel.run`, subdomain: `sb-${sessId}`, port: p }));
        const gen = ctx.bumpRevision();
        const sb: MockVercelSandbox = {
          name,
          status: "stopped",
          currentSessionId: sessId,
          currentSnapshotId: null,
          vcpus,
          memory: vcpus * 2048,
          runtime: jsonBody.runtime ?? "node24",
          timeout: typeof jsonBody.timeout === "number" ? jsonBody.timeout : undefined,
          generation: gen,
          routes,
          ...(jsonBody.metadata && typeof jsonBody.metadata === "object" ? { metadata: { ...jsonBody.metadata } } : {}),
        };
        sandboxes.set(name, sb);
        const payload = { sandbox: { ...sb }, session: { id: sessId, status: "stopped", vcpus, memory: sb.memory }, routes };
        ctx.recordOp({ method: "POST", path, status: 200, response: payload });
        return ctx.send(200, payload);
      }

      const sessMatch = path.match(/^\/v2\/sandboxes\/sessions\/([^/]+)(?:\/(.*))?$/);
      if (sessMatch) {
        const sid = decodeURIComponent(sessMatch[1]!);
        const sub = sessMatch[2] ?? "";
        const sb = [...sandboxes.values()].find((s) => s.currentSessionId === sid);

        if (method === "GET" && sub === "") {
          if (!sb) return ctx.send(404, { error: { message: "session not found" } });
          return ctx.send(200, { session: { id: sid, status: sb.status, vcpus: sb.vcpus, memory: sb.memory } });
        }
        if (method === "POST" && sub === "stop") {
          if (ctx.replayOp()) return;
          if (!sb) return ctx.send(404, { error: { message: "session not found" } });
          const changed = sb.status !== "stopped";
          sb.status = "stopped";
          if (changed) sb.generation++;
          const snapId = `snap_${ctx.nextSeq()}`;
          snapshots.set(snapId, { id: snapId, status: "created", sourceSessionId: sid });
          sb.currentSnapshotId = snapId;
          ctx.bumpRevision();
          ctx.recordOp({ method: "POST", path, status: 200, response: { sandbox: { ...sb }, changed } });
          return ctx.send(200, { sandbox: sb });
        }
        if (method === "POST" && sub === "snapshot") {
          if (!sb) return ctx.send(404, { error: { message: "session not found" } });
          const snapId = `snap_${ctx.nextSeq()}`;
          const snap: MockSnap = { id: snapId, status: "created", sourceSessionId: sid };
          snapshots.set(snapId, snap);
          sb.currentSnapshotId = snapId;
          ctx.bumpRevision();
          ctx.recordOp({ method: "POST", path, status: 200, response: { capture: snapId, sandbox: { ...sb } } });
          return ctx.send(200, { snapshot: snap });
        }
        if (method === "POST" && sub === "cmd") {
          if (!sb) return ctx.send(404, { error: { message: "session not found" } });
          const args: string[] = Array.isArray(jsonBody.args) ? jsonBody.args : [];
          const proc = await portableShellExec([String(jsonBody.command ?? "sh"), ...args]);
          const cid = `cmd_${ctx.nextSeq()}`;
          cmds.set(cid, { id: cid, exitCode: proc.exitCode, stdout: proc.stdout, stderr: proc.stderr });
          return ctx.send(200, { command: { id: cid } });
        }
        const cmdMatch = sub.match(/^cmd\/([^/]+)(?:\/(.*))?$/);
        if (cmdMatch) {
          const cid = decodeURIComponent(cmdMatch[1]!);
          const csub = cmdMatch[2] ?? "";
          const c = cmds.get(cid);
          if (!c) return ctx.send(404, { error: { message: "cmd not found" } });
          if (method === "GET" && csub === "") {
            return ctx.send(200, { command: { id: cid, exitCode: c.exitCode } });
          }
          if (method === "GET" && csub === "logs") {
            const lines: string[] = [];
            if (c.stdout) lines.push(JSON.stringify({ data: c.stdout, stream: "stdout" }));
            if (c.stderr) lines.push(JSON.stringify({ data: c.stderr, stream: "stderr" }));
            return ctx.sendText(200, lines.join("\n") + (lines.length ? "\n" : ""), "application/x-ndjson");
          }
        }
      }

      const nameMatch = path.match(/^\/v2\/sandboxes\/([^/]+)$/);
      if (nameMatch) {
        const name = decodeURIComponent(nameMatch[1]!);
        const sb = sandboxes.get(name);
        if (method === "GET") {
          if (!sb) return ctx.send(404, { error: { message: "not found" } });
          if (query.get("resume") === "true") {
            if (ctx.replayOp()) return;
            const changed = sb.status !== "running";
            sb.status = "running";
            sb.currentSessionId = `sbx_${ctx.nextSeq()}`;
            if (changed) sb.generation++;
            ctx.bumpRevision();
            const payload = { sandbox: { ...sb }, session: { id: sb.currentSessionId, status: "running" }, routes: sb.routes, changed };
            ctx.recordOp({ method: "GET", path: `${path}?resume=true`, status: 200, response: payload });
            return ctx.send(200, payload);
          }
          return ctx.send(200, { sandbox: sb });
        }
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!sb) return ctx.send(404, { error: { message: "not found" } });
          sandboxes.delete(name);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path, status: 200, response: sb });
          return ctx.send(200, { sandbox: sb });
        }
      }
    },
  });

  return {
    baseUrl: srv.baseUrl,
    token: srv.token,
    caPath: srv.caPath!,
    seedSandbox(seed) {
      const sessId = `sbx_${srv.nextSeq()}`;
      const gen = srv.bumpRevision();
      sandboxes.set(seed.name, {
        name: seed.name,
        status: seed.status ?? "stopped",
        currentSessionId: sessId,
        currentSnapshotId: null,
        vcpus: 2,
        memory: 4096,
        runtime: "node24",
        generation: gen,
        routes: [],
        ...(seed.metadata ? { metadata: { ...seed.metadata } } : {}),
      });
    },
    getSandbox: (name) => sandboxes.get(name),
    close: () => srv.close(),
  };
}
