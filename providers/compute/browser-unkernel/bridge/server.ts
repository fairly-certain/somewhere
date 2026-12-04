import { join, normalize } from "node:path";
import { statSync, unlinkSync } from "node:fs";
import type { ServerWebSocket } from "bun";

const PORT = Number(process.env.PORT ?? 4321);
const HOST = process.env.HOST ?? "127.0.0.1";
const UNIX_SOCKET = process.env.UNIX_SOCKET ?? "/tmp/sw-browser-space.sock";
const ROOT = import.meta.dir;
const UNKERNEL_DIST = join(ROOT, "node_modules/unkernel/dist");
const ALPINE_PATH =
  process.env.ALPINE_EROFS ??
  join(
    process.env.HOME ?? "",
    ".cache/unkernel/v0.2.0-261127-3b71fa5/alpine.erofs",
  );

interface SpaceRecord {
  id: string;
  kind: "browser-unkernel";
  state: "booting" | "running" | "paused";
  visibility: string;
  isolation: "wasm";
  persistence: "memory" | "indexeddb";
  liveness: "volatile_foreground";
  distro: string;
  bootMs: number | null;
  connectedAt: string;
  lastHeartbeatAt: string;
  userAgent: string;
  support: Record<string, unknown>;
  capabilities: string[];
  ws: ServerWebSocket<WsData>;
}

interface WsData {
  spaceId: string;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const spaces = new Map<string, SpaceRecord>();
const pending = new Map<string, PendingRpc>();
let rpcSeq = 0;

function coiHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    ...extra,
  };
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2) + "\n", {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function resolveSpace(idOrFirst: string): SpaceRecord | undefined {
  if (idOrFirst === "default" || idOrFirst === "latest") {
    const all = [...spaces.values()];
    return all[all.length - 1];
  }
  const direct = spaces.get(idOrFirst);
  if (direct) return direct;
  const stripped = idOrFirst.replace(/^browser\//, "");
  return spaces.get(stripped);
}

function callTab(
  space: SpaceRecord,
  method: string,
  params: Record<string, unknown>,
  timeoutMs = 30_000,
): Promise<unknown> {
  const rpcId = `rpc_${++rpcSeq}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(rpcId);
      reject(new Error(`RPC ${method} timed out after ${timeoutMs}ms (tab may be backgrounded/suspended)`));
    }, timeoutMs);
    pending.set(rpcId, { resolve, reject, timer });
    space.ws.send(JSON.stringify({ type: "rpc", id: rpcId, method, params }));
  });
}

function serveFileWithRange(req: Request, filePath: string, contentType: string): Response {
  const file = Bun.file(filePath);
  let size: number;
  try {
    size = statSync(filePath).size;
  } catch {
    return new Response("Not found\n", { status: 404 });
  }

  const range = req.headers.get("range");
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
    if (!match) {
      return new Response("Invalid Range", { status: 416, headers: { "Content-Range": `bytes */${size}` } });
    }
    const start = match[1] ? Number(match[1]) : 0;
    const end = match[2] ? Math.min(Number(match[2]), size - 1) : size - 1;
    if (start > end || start >= size) {
      return new Response("Range Not Satisfiable", { status: 416, headers: { "Content-Range": `bytes */${size}` } });
    }
    return new Response(file.slice(start, end + 1), {
      status: 206,
      headers: coiHeaders({
        "Content-Type": contentType,
        "Accept-Ranges": "bytes",
        "Content-Length": String(end - start + 1),
        "Content-Range": `bytes ${start}-${end}/${size}`,
        "Cache-Control": "no-cache",
      }),
    });
  }

  return new Response(file, {
    status: 200,
    headers: coiHeaders({
      "Content-Type": contentType,
      "Accept-Ranges": "bytes",
      "Content-Length": String(size),
      "Cache-Control": "no-cache",
    }),
  });
}

function mimeFor(path: string): string {
  if (path.endsWith(".mjs") || path.endsWith(".js")) return "application/javascript; charset=utf-8";
  if (path.endsWith(".wasm")) return "application/wasm";
  if (path.endsWith(".json")) return "application/json; charset=utf-8";
  if (path.endsWith(".html")) return "text/html; charset=utf-8";
  if (path.endsWith(".css")) return "text/css; charset=utf-8";
  return "application/octet-stream";
}

function summarizeSpace(s: SpaceRecord) {
  return {
    id: `browser/${s.id}`,
    name: s.id,
    kind: s.kind,
    state: s.state,
    visibility: s.visibility,
    constraints: {
      isolation: s.isolation,
      persistence: s.persistence,
      liveness: s.liveness,
      allocation: "enroll",
    },
    distro: s.distro,
    boot_ms: s.bootMs,
    capabilities: s.capabilities,
    connected_at: s.connectedAt,
    last_heartbeat_at: s.lastHeartbeatAt,
    user_agent: s.userAgent,
    support: s.support,
  };
}

const server = Bun.serve<WsData>({
  hostname: HOST,
  port: PORT,
  async fetch(req, srv) {
    const url = new URL(req.url);
    const { pathname } = url;

    // 1. Reverse WebSocket endpoint for browser tabs
    if (pathname === "/ws/space") {
      const requestedId = url.searchParams.get("id")?.replace(/[^a-zA-Z0-9_-]/g, "") || `tab-${Math.random().toString(36).slice(2, 6)}`;
      if (srv.upgrade(req, { data: { spaceId: requestedId } })) {
        return;
      }
      return new Response("WebSocket upgrade failed", { status: 400 });
    }

    // 2. Worker page
    if (pathname === "/" || pathname === "/index.html") {
      return new Response(Bun.file(join(ROOT, "public/index.html")), {
        headers: coiHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    }

    // 3. Static unkernel SDK + wasm assets
    if (pathname.startsWith("/unkernel/")) {
      const rel = normalize(pathname.slice("/unkernel/".length)).replace(/^(\.\.\/)+/, "");
      const full = join(UNKERNEL_DIST, rel);
      if (!full.startsWith(UNKERNEL_DIST)) {
        return new Response("Forbidden", { status: 403 });
      }
      return serveFileWithRange(req, full, mimeFor(full));
    }

    // 4. Local Alpine EROFS distro image (Range-served)
    if (pathname === "/distros/alpine.erofs") {
      return serveFileWithRange(req, ALPINE_PATH, "application/octet-stream");
    }

    // 5. Somewhere-shaped REST control plane
    if (pathname === "/v1/health" && req.method === "GET") {
      return jsonResponse({ ok: true, spaces: spaces.size });
    }

    if (pathname === "/v1/spaces" && req.method === "GET") {
      return jsonResponse({
        spaces: [...spaces.values()].map(summarizeSpace),
        count: spaces.size,
      });
    }

    const spaceMatch = /^\/v1\/spaces\/([^/]+)\/(.+)$/.exec(pathname);
    if (spaceMatch && spaceMatch[1] !== undefined && spaceMatch[2] !== undefined) {
      const spaceId = spaceMatch[1];
      const action = spaceMatch[2];
      const space = resolveSpace(decodeURIComponent(spaceId));
      if (!space) {
        return jsonResponse(
          { error: "SW_PROVIDER_TARGET_ABSENT", message: `no connected browser space '${spaceId}'` },
          404,
        );
      }

      try {
        if (action === "exec" && req.method === "POST") {
          const body = (await req.json()) as {
            argv?: string[];
            cwd?: string;
            stdin?: string;
            stdin_b64?: string;
            timeout_ms?: number;
          };
          if (!Array.isArray(body.argv) || body.argv.length === 0) {
            return jsonResponse({ error: "invalid_arguments", message: "argv must be a non-empty string array" }, 400);
          }
          const stdin =
            body.stdin !== undefined
              ? body.stdin
              : body.stdin_b64
                ? Buffer.from(body.stdin_b64, "base64").toString("utf8")
                : undefined;
          const t0 = performance.now();
          const result = (await callTab(
            space,
            "exec",
            { argv: body.argv, cwd: body.cwd ?? "/workspace", stdin },
            body.timeout_ms ?? 30_000,
          )) as { exit_code?: number | null; signal?: number | string | null; stdout?: string; stderr?: string };
          const exitCode = typeof result.exit_code === "number" ? result.exit_code : null;
          const signal =
            (typeof result.signal === "number" && result.signal > 0) ||
            (typeof result.signal === "string" && result.signal.trim().length > 0)
              ? result.signal
              : null;
          return jsonResponse({
            space: `browser/${space.id}`,
            wall_ms: Math.round(performance.now() - t0),
            exit_code: exitCode,
            signal,
            stdout: result.stdout ?? "",
            stderr: result.stderr ?? "",
            stdout_b64: Buffer.from(result.stdout ?? "", "utf8").toString("base64"),
            stderr_b64: Buffer.from(result.stderr ?? "", "utf8").toString("base64"),
          });
        }

        if (action === "fs/list" && req.method === "GET") {
          const path = url.searchParams.get("path") ?? "/";
          const result = await callTab(space, "fs.list", { path });
          return jsonResponse({ space: `browser/${space.id}`, ...(result as Record<string, unknown>) });
        }

        if (action === "fs/read" && req.method === "GET") {
          const path = url.searchParams.get("path") ?? "";
          if (!path) return jsonResponse({ error: "invalid_arguments", message: "missing path query param" }, 400);
          const result = await callTab(space, "fs.read", { path });
          return jsonResponse({ space: `browser/${space.id}`, ...(result as Record<string, unknown>) });
        }

        if (action === "fs/write" && req.method === "POST") {
          const body = (await req.json()) as { path: string; content: string; expected_sha256?: string };
          const result = await callTab(space, "fs.write", body);
          return jsonResponse({ space: `browser/${space.id}`, ...(result as Record<string, unknown>) });
        }

        if (action === "fs/patch" && req.method === "POST") {
          const body = (await req.json()) as {
            path: string;
            target: string;
            replacement: string;
            expected_sha256?: string;
          };
          const result = await callTab(space, "fs.patch", body);
          return jsonResponse({ space: `browser/${space.id}`, ...(result as Record<string, unknown>) });
        }

        if (action === "stats" && req.method === "GET") {
          const result = await callTab(space, "stats", {});
          return jsonResponse({ space: summarizeSpace(space), stats: result });
        }

        const previewMatch = /^preview\/(\d+)(\/.*)?$/.exec(action);
        if (previewMatch) {
          const port = Number(previewMatch[1]);
          const subPath = (previewMatch[2] ?? "/") + url.search;
          const bodyText = req.method === "GET" || req.method === "HEAD" ? undefined : await req.text();
          const result = (await callTab(space, "preview", {
            port,
            method: req.method,
            path: subPath,
            body: bodyText,
          })) as { status: number; headers: Record<string, string>; body: string };
          return new Response(result.body, {
            status: result.status,
            headers: result.headers,
          });
        }
      } catch (err) {
        return jsonResponse(
          { error: "SW_PROVIDER_FAILED", message: err instanceof Error ? err.message : String(err) },
          502,
        );
      }
    }

    return new Response("Not found\n", { status: 404 });
  },

  websocket: {
    open(ws) {
      const id = ws.data.spaceId;
      const now = new Date().toISOString();
      spaces.set(id, {
        id,
        kind: "browser-unkernel",
        state: "booting",
        visibility: "visible",
        isolation: "wasm",
        persistence: "memory",
        liveness: "volatile_foreground",
        distro: "alpine",
        bootMs: null,
        connectedAt: now,
        lastHeartbeatAt: now,
        userAgent: "",
        support: {},
        capabilities: ["inventory", "run", "workspace_fs", "preview"],
        ws,
      });
      console.log(`[space] + connected browser/${id}`);
    },
    message(ws, raw) {
      const id = ws.data.spaceId;
      const space = spaces.get(id);
      if (!space) return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw));
      } catch {
        return;
      }

      if (msg.type === "ready") {
        space.state = msg.visibility === "hidden" ? "paused" : "running";
        space.bootMs = typeof msg.bootMs === "number" ? msg.bootMs : null;
        space.distro = typeof msg.distro === "string" ? msg.distro : "alpine";
        space.userAgent = typeof msg.userAgent === "string" ? msg.userAgent : "";
        space.visibility = typeof msg.visibility === "string" ? msg.visibility : "visible";
        space.support = (msg.support as Record<string, unknown>) ?? {};
        space.lastHeartbeatAt = new Date().toISOString();
        console.log(`[space] ✓ ready browser/${id} (${space.distro}, boot ${space.bootMs}ms)`);
        return;
      }

      if (msg.type === "state") {
        space.visibility = typeof msg.visibility === "string" ? msg.visibility : space.visibility;
        space.state = space.visibility === "hidden" ? "paused" : "running";
        space.lastHeartbeatAt = new Date().toISOString();
        console.log(`[space] ~ browser/${id} state=${space.state} (visibility=${space.visibility})`);
        return;
      }

      if (msg.type === "heartbeat") {
        space.lastHeartbeatAt = new Date().toISOString();
        return;
      }

      if (msg.type === "rpc_result" && typeof msg.id === "string") {
        const entry = pending.get(msg.id);
        if (!entry) return;
        pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.reject(new Error(String(msg.error)));
        } else {
          entry.resolve(msg.result);
        }
      }
    },
    close(ws) {
      const id = ws.data.spaceId;
      spaces.delete(id);
      console.log(`[space] - disconnected browser/${id}`);
    },
  },
});

try {
  unlinkSync(UNIX_SOCKET);
} catch {
  // Ignore if socket does not exist.
}

const unixServer = Bun.serve({
  unix: UNIX_SOCKET,
  fetch(req) {
    return server.fetch(req);
  },
});

console.log(`Somewhere Browser-Space Bridge listening on http://${server.hostname}:${server.port} and unix://${unixServer.url.pathname}`);
console.log(`Open http://${server.hostname}:${server.port}/ in a browser tab to join as a live Linux space.`);
