import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, lstatSync, statSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, normalize, resolve } from "node:path";
import type { Server, ServerWebSocket } from "bun";
import {
  ensurePrivateSocketDir,
  MAX_UNIX_SOCKET_PATH_BYTES,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_LEASE_TTL_MS = 30_000;

const ROOT = import.meta.dir;
const UNKERNEL_DIST = join(ROOT, "node_modules/unkernel/dist");
const DEFAULT_ALPINE_PATH =
  process.env.ALPINE_EROFS ??
  join(
    process.env.HOME ?? "",
    ".cache/unkernel/v0.2.0-261127-3b71fa5/alpine.erofs",
  );

const SESSION_COOKIE_NAME = "sw_bridge_session";

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.byteLength !== bb.byteLength) return false;
  return timingSafeEqual(ab, bb);
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function formatUrlHost(host: string): string {
  const trimmed = host.trim();
  return trimmed.includes(":") && !trimmed.startsWith("[") ? `[${trimmed}]` : trimmed;
}

/**
 * Generates a compact deterministic SVG matrix representing `joinUrl` for enrollment screens
 * and `/join-info` callers without external QR runtime dependencies.
 */
function renderJoinQrSvg(joinUrl: string): string {
  const size = 21;
  const cell = 8;
  const margin = 16;
  const total = size * cell + margin * 2;
  const bytes = Buffer.from(joinUrl, "utf8");
  const isFinder = (r: number, c: number) =>
    (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);
  const finderBit = (r: number, c: number) => {
    const lr = r < 7 ? r : r - (size - 7);
    const lc = c < 7 ? c : c - (size - 7);
    if (lr === 0 || lr === 6 || lc === 0 || lc === 6) return true;
    if (lr >= 2 && lr <= 4 && lc >= 2 && lc <= 4) return true;
    return false;
  };
  const rects: string[] = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      let dark = false;
      if (isFinder(r, c)) {
        dark = finderBit(r, c);
      } else {
        const idx = r * size + c;
        const b = bytes[idx % Math.max(1, bytes.length)] ?? 0;
        dark = (((b >> (idx % 8)) ^ (r * 3 + c * 5)) & 1) === 1;
      }
      if (dark) {
        rects.push(`<rect x="${margin + c * cell}" y="${margin + r * cell}" width="${cell}" height="${cell}" />`);
      }
    }
  }
  const escaped = joinUrl.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${total}" height="${total}" role="img" aria-label="${escaped}"><title>${escaped}</title><rect width="100%" height="100%" fill="#ffffff"/><g fill="#111111">${rects.join("")}</g></svg>`;
}

export interface BrowserBridgeOptions {
  /** Bind host (default `BRIDGE_HOST` ?? `HOST` ?? `"127.0.0.1"`). */
  host?: string;
  /** Bind port (default `PORT` ?? `4321`; pass `0` for ephemeral port). */
  port?: number;
  /** Unix socket path for local control plane (`null` disables Unix listener). */
  unixSocket?: string | null;
  /** Enrollment bearer token (`swg_...`). Auto-generated when binding non-loopback if omitted. */
  enrollToken?: string;
  /** Lease expiry grace in ms for idle/backgrounded guests (default `30_000`). */
  leaseTtlMs?: number;
  /** Optional public origin used when formatting `joinUrl` in `/join-info`. */
  publicBaseUrl?: string;
  /** Optional Alpine EROFS path override. */
  alpinePath?: string;
  /** Injectable wall clock for deterministic lease expiry tests. */
  now?: () => number;
}

export interface RunningBrowserBridge {
  readonly host: string;
  readonly port: number;
  readonly httpBase: string;
  readonly unixSocket: string | null;
  readonly enrollToken: string | undefined;
  readonly authRequired: boolean;
  readonly leaseTtlMs: number;
  close(): Promise<void>;
}

interface QueuedRpc {
  id: string;
  method: string;
  params: Record<string, unknown>;
}

interface SpaceRecord {
  id: string;
  sessionSecret: string;
  generation: number;
  kind: "browser-unkernel";
  state: "booting" | "running" | "paused" | "stopped";
  visibility: string;
  isolation: "wasm";
  persistence: "memory" | "indexeddb" | "opfs";
  liveness: "volatile_foreground";
  distro: string;
  bootMs: number | null;
  connectedAt: string;
  lastHeartbeatMs: number;
  lastHeartbeatAt: string;
  userAgent: string;
  support: Record<string, unknown>;
  capabilities: string[];
  ws?: ServerWebSocket<WsData>;
  rpcQueue: QueuedRpc[];
  pollWaiters: Array<(item: QueuedRpc | null) => void>;
}

interface WsData {
  spaceId: string;
  sessionSecret: string;
}

interface PendingRpc {
  spaceId: string;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface RecordedTransitionOp {
  space: ReturnType<typeof summarizeSpace>;
  changed: boolean;
}

function summarizeSpace(s: SpaceRecord) {
  return {
    id: `browser/${s.id}`,
    name: s.id,
    generation: s.generation,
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

function coiHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    ...extra,
  };
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2) + "\n", {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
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

function sanitizeSpaceId(raw: string | null | undefined): string {
  const clean = (raw ?? "").replace(/[^a-zA-Z0-9_-]/g, "");
  return clean || `tab-${randomBytes(3).toString("hex")}`;
}

export function startBrowserBridge(options: BrowserBridgeOptions = {}): RunningBrowserBridge {
  const host = options.host ?? process.env.BRIDGE_HOST ?? process.env.HOST ?? "127.0.0.1";
  const port = options.port ?? Number(process.env.PORT ?? 4321);
  const unixSocket =
    options.unixSocket === undefined
      ? (process.env.UNIX_SOCKET ?? "/tmp/sw-browser-space.sock")
      : options.unixSocket;
  const leaseTtlMs =
    options.leaseTtlMs ??
    (process.env.BRIDGE_LEASE_TTL_MS ? Number(process.env.BRIDGE_LEASE_TTL_MS) : DEFAULT_LEASE_TTL_MS);
  const alpinePath = options.alpinePath ?? DEFAULT_ALPINE_PATH;
  const now = options.now ?? (() => Date.now());

  const explicitToken = (options.enrollToken ?? process.env.BRIDGE_ENROLL_TOKEN)?.trim() || undefined;
  const enrollToken =
    explicitToken ?? (!isLoopbackHost(host) ? `swg_${randomBytes(24).toString("hex")}` : undefined);
  const authRequired = Boolean(enrollToken) || !isLoopbackHost(host);

  const spaces = new Map<string, SpaceRecord>();
  const lastGenerationById = new Map<string, number>();
  const pending = new Map<string, PendingRpc>();
  const validSessions = new Set<string>();
  const transitionOps = new Map<string, RecordedTransitionOp>();
  let rpcSeq = 0;

  function pruneExpiredSpaces(): void {
    const currentMs = now();
    for (const [id, space] of spaces) {
      if (currentMs - space.lastHeartbeatMs >= leaseTtlMs) {
        spaces.delete(id);
        if (space.ws) {
          try {
            space.ws.close(4008, "lease expired");
          } catch {
            // Socket already closed.
          }
          space.ws = undefined;
        }
        for (const waiter of space.pollWaiters.splice(0)) waiter(null);
        for (const [rpcId, entry] of pending) {
          if (entry.spaceId === id) {
            pending.delete(rpcId);
            clearTimeout(entry.timer);
            entry.reject(new Error(`browser space '${id}' lease expired after ${leaseTtlMs}ms`));
          }
        }
      }
    }
  }

  function resolveSpace(idOrFirst: string): SpaceRecord | undefined {
    pruneExpiredSpaces();
    if (idOrFirst === "default" || idOrFirst === "latest") {
      const all = [...spaces.values()];
      return all[all.length - 1];
    }
    const direct = spaces.get(idOrFirst);
    if (direct) return direct;
    const stripped = idOrFirst.replace(/^browser\//, "");
    return spaces.get(stripped);
  }

  function extractBearerToken(req: Request): string | undefined {
    const auth = req.headers.get("authorization");
    if (!auth) return undefined;
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    return match?.[1]?.trim();
  }

  function extractSessionCookie(req: Request): string | undefined {
    const cookies = parseCookies(req.headers.get("cookie"));
    return cookies[SESSION_COOKIE_NAME];
  }

  function isControllerAuthorized(req: Request, isUnixControlPlane: boolean): boolean {
    if (isUnixControlPlane) return true;
    // Reject cross-site browser requests (e.g. text/plain CSRF to loopback)
    const secFetchSite = req.headers.get("sec-fetch-site")?.toLowerCase();
    if (secFetchSite === "cross-site") return false;
    if (!authRequired) return true;
    // On non-loopback / token-protected bridges, control-plane & /join-info require the bearer
    // token explicitly (guest session cookies are NOT accepted for controller endpoints).
    return isValidEnrollToken(extractBearerToken(req));
  }

  function hasMatchingOrigin(req: Request, url: URL): boolean {
    const origin = req.headers.get("origin");
    if (!origin) return true;
    if (origin === url.origin) return true;
    const pubBase = options.publicBaseUrl ?? process.env.BRIDGE_PUBLIC_BASE;
    if (pubBase) {
      try {
        if (origin === new URL(pubBase).origin) return true;
      } catch {
        // Ignore malformed publicBaseUrl.
      }
    }
    return false;
  }

  function isValidEnrollToken(candidate: string | null | undefined): boolean {
    if (!enrollToken || !candidate) return false;
    return timingSafeStringEqual(candidate, enrollToken);
  }

  function isGuestAuthorized(req: Request, url: URL): { ok: boolean; sessionCookie?: string } {
    const cookie = extractSessionCookie(req);
    if (!authRequired) return { ok: true, sessionCookie: cookie };
    if (cookie && validSessions.has(cookie)) {
      return { ok: true, sessionCookie: cookie };
    }
    const bearer = extractBearerToken(req);
    if (isValidEnrollToken(bearer)) {
      return { ok: true };
    }
    const qToken = url.searchParams.get("token");
    if (isValidEnrollToken(qToken)) {
      return { ok: true };
    }
    return { ok: false };
  }

  function registerOrRefreshSpace(input: {
    id: string;
    sessionSecret: string;
    state?: "booting" | "running" | "paused" | "stopped";
    visibility?: string;
    distro?: string;
    bootMs?: number | null;
    userAgent?: string;
    support?: Record<string, unknown>;
    ws?: ServerWebSocket<WsData>;
  }): { conflict: true } | { conflict: false; space: SpaceRecord; created: boolean } {
    pruneExpiredSpaces();
    const existing = spaces.get(input.id);
    const nowMs = now();
    const nowIso = new Date(nowMs).toISOString();

    if (existing) {
      if (!timingSafeStringEqual(existing.sessionSecret, input.sessionSecret)) {
        return { conflict: true };
      }
      const nextState = input.state ?? existing.state;
      if (nextState !== existing.state && (nextState === "running" || existing.state === "running")) {
        existing.generation++;
        lastGenerationById.set(existing.id, existing.generation);
      }
      existing.state = nextState;
      if (input.visibility !== undefined) existing.visibility = input.visibility;
      if (input.distro !== undefined) existing.distro = input.distro;
      if (input.bootMs !== undefined) existing.bootMs = input.bootMs;
      if (input.userAgent !== undefined) existing.userAgent = input.userAgent;
      if (input.support !== undefined) existing.support = input.support;
      if (input.ws !== undefined) existing.ws = input.ws;
      existing.lastHeartbeatMs = nowMs;
      existing.lastHeartbeatAt = nowIso;
      return { conflict: false, space: existing, created: false };
    }

    const gen = (lastGenerationById.get(input.id) ?? 0) + 1;
    lastGenerationById.set(input.id, gen);
    const space: SpaceRecord = {
      id: input.id,
      sessionSecret: input.sessionSecret,
      generation: gen,
      kind: "browser-unkernel",
      state: input.state ?? "running",
      visibility: input.visibility ?? "visible",
      isolation: "wasm",
      persistence: "opfs",
      liveness: "volatile_foreground",
      distro: input.distro ?? "alpine",
      bootMs: input.bootMs ?? null,
      connectedAt: nowIso,
      lastHeartbeatMs: nowMs,
      lastHeartbeatAt: nowIso,
      userAgent: input.userAgent ?? "",
      support: input.support ?? {},
      capabilities: ["inventory", "start", "stop", "run", "workspace_fs", "preview"],
      ws: input.ws,
      rpcQueue: [],
      pollWaiters: [],
    };
    spaces.set(input.id, space);
    return { conflict: false, space, created: true };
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
        const qIdx = space.rpcQueue.findIndex((q) => q.id === rpcId);
        if (qIdx >= 0) space.rpcQueue.splice(qIdx, 1);
        reject(new Error(`RPC ${method} timed out after ${timeoutMs}ms (tab may be backgrounded/suspended)`));
      }, timeoutMs);
      pending.set(rpcId, { spaceId: space.id, resolve, reject, timer });

      if (space.ws) {
        space.ws.send(JSON.stringify({ type: "rpc", id: rpcId, method, params }));
        return;
      }
      const item: QueuedRpc = { id: rpcId, method, params };
      const waiter = space.pollWaiters.shift();
      if (waiter) {
        waiter(item);
      } else {
        space.rpcQueue.push(item);
      }
    });
  }

  let server: Server<WsData>;
  let unixServer: Server<unknown> | undefined;

  async function handleFetch(req: Request, srv: Server<WsData>, isUnixControlPlane: boolean): Promise<Response | undefined> {
    const url = new URL(req.url);
    const { pathname } = url;

    // 1. Enrollment link endpoint: validates ?token=swg_... -> sets HttpOnly; SameSite=Lax cookie
    if (pathname === "/join" && req.method === "GET") {
      if (authRequired) {
        const candidate = url.searchParams.get("token") ?? extractBearerToken(req);
        if (!isValidEnrollToken(candidate)) {
          return jsonResponse(
            { error: "unauthorized", message: "valid swg_ enrollment token required" },
            401,
          );
        }
      }
      if (validSessions.size >= 1024) {
        const oldest = validSessions.values().next().value;
        if (oldest) validSessions.delete(oldest);
      }
      const sessionSecret = `sess_${randomBytes(24).toString("hex")}`;
      validSessions.add(sessionSecret);
      const isSecure =
        url.protocol === "https:" ||
        req.headers.get("x-forwarded-proto")?.toLowerCase() === "https";
      const cookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionSecret)}; HttpOnly; SameSite=Lax; Path=/${isSecure ? "; Secure" : ""}`;
      return new Response(Bun.file(join(ROOT, "public/index.html")), {
        status: 200,
        headers: coiHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Set-Cookie": cookie,
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        }),
      });
    }

    // 2. Enrollment info endpoint (join URL + QR SVG) — controller-only when authRequired
    if (pathname === "/join-info" && req.method === "GET") {
      if (!isControllerAuthorized(req, isUnixControlPlane)) {
        return jsonResponse({ error: "unauthorized", message: "controller bearer token or unix socket required for /join-info" }, 401);
      }
      const advertisedHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : formatUrlHost(host);
      const baseOrigin = (options.publicBaseUrl ?? process.env.BRIDGE_PUBLIC_BASE ?? `http://${advertisedHost}:${server.port}`).replace(/\/+$/, "");
      const joinUrl = enrollToken
        ? `${baseOrigin}/join?token=${encodeURIComponent(enrollToken)}`
        : `${baseOrigin}/join`;
      return jsonResponse({
        joinUrl,
        tokenRequired: authRequired,
        qrSvgOrAscii: renderJoinQrSvg(joinUrl),
      });
    }

    // 3. Reverse WebSocket endpoint for browser tabs
    if (pathname === "/ws/space") {
      if (!hasMatchingOrigin(req, url)) {
        return jsonResponse({ error: "forbidden", message: "cross-origin WebSocket upgrade rejected" }, 403);
      }
      const auth = isGuestAuthorized(req, url);
      if (!auth.ok) {
        return jsonResponse({ error: "unauthorized", message: "enrollment cookie or bearer token required" }, 401);
      }
      const requestedId = sanitizeSpaceId(url.searchParams.get("id"));
      const sessionSecret =
        url.searchParams.get("session") ??
        req.headers.get("x-guest-session") ??
        `gs_${randomBytes(16).toString("hex")}`;
      pruneExpiredSpaces();
      const existing = spaces.get(requestedId);
      if (existing && !timingSafeStringEqual(existing.sessionSecret, sessionSecret)) {
        return jsonResponse(
          { error: "conflict", message: `active guest '${requestedId}' is already registered under a different session` },
          409,
        );
      }
      if (srv.upgrade(req, { data: { spaceId: requestedId, sessionSecret } })) {
        return undefined;
      }
      return new Response("WebSocket upgrade failed", { status: 400 });
    }

    // 4. Guest HTTP routes (/guest/*) — mobile/beacon/polling workers
    if (pathname.startsWith("/guest/")) {
      const auth = isGuestAuthorized(req, url);
      if (!auth.ok) {
        return jsonResponse(
          { error: "unauthorized", message: "enrollment cookie or bearer token required" },
          401,
        );
      }

      if (pathname === "/guest/register" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          id?: string;
          session_secret?: string;
          state?: "booting" | "running" | "paused" | "stopped";
          visibility?: string;
          distro?: string;
          boot_ms?: number | null;
          user_agent?: string;
          support?: Record<string, unknown>;
        };
        const id = sanitizeSpaceId(body.id);
        const sessionSecret =
          body.session_secret ??
          req.headers.get("x-guest-session") ??
          `gs_${randomBytes(16).toString("hex")}`;
        const reg = registerOrRefreshSpace({
          id,
          sessionSecret,
          state: body.state ?? "running",
          visibility: body.visibility ?? "visible",
          distro: body.distro,
          bootMs: body.boot_ms,
          userAgent: body.user_agent,
          support: body.support,
        });
        if (reg.conflict) {
          return jsonResponse(
            { error: "conflict", message: `active guest '${id}' is already registered under a different session` },
            409,
          );
        }
        return jsonResponse(
          {
            id: reg.space.id,
            session_secret: reg.space.sessionSecret,
            generation: reg.space.generation,
            lease_ttl_ms: leaseTtlMs,
            space: summarizeSpace(reg.space),
          },
          reg.created ? 201 : 200,
        );
      }

      if (pathname === "/guest/heartbeat" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          id?: string;
          session_secret?: string;
          visibility?: string;
        };
        if (!body.id) {
          return jsonResponse({ error: "invalid_arguments", message: "missing id" }, 400);
        }
        const space = resolveSpace(body.id);
        if (!space) {
          return jsonResponse({ error: "not_found", message: `guest '${body.id}' not registered` }, 404);
        }
        const callerSecret = body.session_secret ?? req.headers.get("x-guest-session");
        if (!callerSecret || !timingSafeStringEqual(space.sessionSecret, callerSecret)) {
          return jsonResponse({ error: "conflict", message: `session mismatch for guest '${space.id}'` }, 409);
        }
        const nowMs = now();
        space.lastHeartbeatMs = nowMs;
        space.lastHeartbeatAt = new Date(nowMs).toISOString();
        if (typeof body.visibility === "string") {
          space.visibility = body.visibility;
          if (space.state !== "stopped") {
            const nextState = body.visibility === "hidden" ? "paused" : "running";
            if (space.state !== nextState) {
              space.state = nextState;
              space.generation++;
              lastGenerationById.set(space.id, space.generation);
            }
          }
        }
        return jsonResponse({ ok: true, id: space.id, generation: space.generation, lease_ttl_ms: leaseTtlMs });
      }

      if (pathname === "/guest/state" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          id?: string;
          session_secret?: string;
          state?: "running" | "paused" | "stopped";
          visibility?: string;
        };
        if (!body.id) return jsonResponse({ error: "invalid_arguments", message: "missing id" }, 400);
        const space = resolveSpace(body.id);
        if (!space) return jsonResponse({ error: "not_found", message: `guest '${body.id}' not registered` }, 404);
        const callerSecret = body.session_secret ?? req.headers.get("x-guest-session");
        if (!callerSecret || !timingSafeStringEqual(space.sessionSecret, callerSecret)) {
          return jsonResponse({ error: "conflict", message: `session mismatch for guest '${space.id}'` }, 409);
        }
        const prev = space.state;
        if (body.visibility !== undefined) space.visibility = body.visibility;
        if (body.state !== undefined) {
          space.state = body.state;
        } else if (body.visibility !== undefined && space.state !== "stopped") {
          space.state = body.visibility === "hidden" ? "paused" : "running";
        }
        if (space.state !== prev) {
          space.generation++;
          lastGenerationById.set(space.id, space.generation);
        }
        const nowMs = now();
        space.lastHeartbeatMs = nowMs;
        space.lastHeartbeatAt = new Date(nowMs).toISOString();
        return jsonResponse({ ok: true, space: summarizeSpace(space) });
      }

      if (pathname === "/guest/poll" && req.method === "GET") {
        const id = url.searchParams.get("id");
        if (!id) return jsonResponse({ error: "invalid_arguments", message: "missing id query param" }, 400);
        const space = resolveSpace(id);
        if (!space) return jsonResponse({ error: "not_found", message: `guest '${id}' not registered` }, 404);
        const callerSecret = req.headers.get("x-guest-session") ?? url.searchParams.get("session_secret");
        if (!callerSecret || !timingSafeStringEqual(space.sessionSecret, callerSecret)) {
          return jsonResponse({ error: "conflict", message: `session mismatch for guest '${space.id}'` }, 409);
        }
        const nowMs = now();
        space.lastHeartbeatMs = nowMs;
        space.lastHeartbeatAt = new Date(nowMs).toISOString();

        while (space.rpcQueue.length > 0) {
          const queued = space.rpcQueue.shift()!;
          if (pending.has(queued.id)) return jsonResponse({ rpc: queued });
        }

        const waitMs = Math.min(25_000, Math.max(0, Number(url.searchParams.get("wait_ms") ?? 0)));
        if (waitMs <= 0) return jsonResponse({ rpc: null });

        const next = await new Promise<QueuedRpc | null>((resolve) => {
          const timer = setTimeout(() => {
            const idx = space.pollWaiters.indexOf(onItem);
            if (idx >= 0) space.pollWaiters.splice(idx, 1);
            resolve(null);
          }, waitMs);
          const onItem = (item: QueuedRpc | null) => {
            clearTimeout(timer);
            resolve(item);
          };
          space.pollWaiters.push(onItem);
        });
        return jsonResponse({ rpc: next });
      }

      if (pathname === "/guest/result" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as {
          id?: string;
          session_secret?: string;
          rpc_id?: string;
          result?: unknown;
          error?: string;
        };
        if (!body.rpc_id) return jsonResponse({ error: "invalid_arguments", message: "missing rpc_id" }, 400);
        const entry = pending.get(body.rpc_id);
        if (!entry) return jsonResponse({ error: "not_found", message: `no pending RPC ${body.rpc_id}` }, 404);
        const ownerSpace = spaces.get(entry.spaceId);
        const callerSecret = body.session_secret ?? req.headers.get("x-guest-session");
        if (
          (body.id && sanitizeSpaceId(body.id) !== entry.spaceId) ||
          !ownerSpace ||
          !callerSecret ||
          !timingSafeStringEqual(ownerSpace.sessionSecret, callerSecret)
        ) {
          return jsonResponse({ error: "conflict", message: `session mismatch for RPC ${body.rpc_id}` }, 409);
        }
        pending.delete(body.rpc_id);
        clearTimeout(entry.timer);
        if (body.error) {
          entry.reject(new Error(String(body.error)));
        } else {
          entry.resolve(body.result ?? {});
        }
        return jsonResponse({ ok: true });
      }

      return jsonResponse({ error: "not_found", message: `unknown guest route ${pathname}` }, 404);
    }

    // 5. Worker page
    if (pathname === "/" || pathname === "/index.html") {
      return new Response(Bun.file(join(ROOT, "public/index.html")), {
        headers: coiHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    }

    // 6. Static unkernel SDK + wasm assets
    if (pathname.startsWith("/unkernel/")) {
      const rel = normalize(pathname.slice("/unkernel/".length)).replace(/^(\.\.\/)+/, "");
      const full = join(UNKERNEL_DIST, rel);
      if (full !== UNKERNEL_DIST && !full.startsWith(`${UNKERNEL_DIST}/`)) {
        return new Response("Forbidden", { status: 403 });
      }
      return serveFileWithRange(req, full, mimeFor(full));
    }

    // 7. Local Alpine EROFS distro image (Range-served)
    if (pathname === "/distros/alpine.erofs") {
      return serveFileWithRange(req, alpinePath, "application/octet-stream");
    }

    // 8. Somewhere-shaped REST control plane — require Unix control socket or controller bearer token
    if (pathname.startsWith("/v1/")) {
      if (!isControllerAuthorized(req, isUnixControlPlane)) {
        return jsonResponse(
          { error: "unauthorized", message: "control-plane routes require Unix socket or controller bearer token" },
          401,
        );
      }
    }
    if (pathname === "/v1/health" && req.method === "GET") {
      pruneExpiredSpaces();
      return jsonResponse({ ok: true, spaces: spaces.size, lease_ttl_ms: leaseTtlMs });
    }

    if (pathname === "/v1/spaces" && req.method === "GET") {
      pruneExpiredSpaces();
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
        if ((action === "start" || action === "stop") && req.method === "POST") {
          const idemKey = req.headers.get("idempotency-key") ?? undefined;
          const scopedIdemKey = idemKey ? `${space.id}:${action}:${idemKey}` : undefined;
          if (scopedIdemKey && transitionOps.has(scopedIdemKey)) {
            const prev = transitionOps.get(scopedIdemKey)!;
            return jsonResponse(prev, 200, { "idempotent-replayed": "true" });
          }
          const body = (await req.json().catch(() => ({}))) as { expected_generation?: number };
          if (
            typeof body.expected_generation === "number" &&
            space.generation !== body.expected_generation
          ) {
            return jsonResponse(
              {
                error: "SW_PROVIDER_TARGET_CHANGED",
                message: `${space.id} is at generation ${space.generation}, not ${body.expected_generation}`,
              },
              409,
            );
          }
          const wantState = action === "start" ? "running" : "stopped";
          const changed = space.state !== wantState;
          if (changed) {
            space.state = wantState;
            space.visibility = wantState === "running" ? "visible" : "hidden";
            space.generation++;
            lastGenerationById.set(space.id, space.generation);
            if (space.ws) {
              space.ws.send(JSON.stringify({ type: "control", action, generation: space.generation }));
            }
          }
          const summary = summarizeSpace(space);
          const payload: RecordedTransitionOp = { space: summary, changed };
          if (scopedIdemKey) {
            if (transitionOps.size >= 512) {
              const oldest = transitionOps.keys().next().value;
              if (oldest) transitionOps.delete(oldest);
            }
            transitionOps.set(scopedIdemKey, payload);
          }
          return jsonResponse(payload, 200);
        }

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
          // Preserve raw binary bytes in stdin_b64 alongside best-effort UTF-8 stdin.
          const stdinB64 =
            typeof body.stdin_b64 === "string"
              ? body.stdin_b64
              : typeof body.stdin === "string"
                ? Buffer.from(body.stdin, "utf8").toString("base64")
                : undefined;
          const stdin =
            body.stdin !== undefined
              ? body.stdin
              : stdinB64 !== undefined
                ? Buffer.from(stdinB64, "base64").toString("utf8")
                : undefined;
          const t0 = performance.now();
          const result = (await callTab(
            space,
            "exec",
            {
              argv: body.argv,
              cwd: body.cwd ?? "/workspace",
              ...(stdin !== undefined ? { stdin } : {}),
              ...(stdinB64 !== undefined ? { stdin_b64: stdinB64 } : {}),
            },
            body.timeout_ms ?? 30_000,
          )) as {
            exit_code?: number | null;
            signal?: number | string | null;
            stdout?: string;
            stderr?: string;
            stdout_b64?: string;
            stderr_b64?: string;
          };
          const exitCode = typeof result.exit_code === "number" ? result.exit_code : null;
          const signal =
            (typeof result.signal === "number" && result.signal > 0) ||
            (typeof result.signal === "string" && result.signal.trim().length > 0)
              ? result.signal
              : null;
          const stdoutB64 =
            typeof result.stdout_b64 === "string"
              ? result.stdout_b64
              : Buffer.from(result.stdout ?? "", "utf8").toString("base64");
          const stderrB64 =
            typeof result.stderr_b64 === "string"
              ? result.stderr_b64
              : Buffer.from(result.stderr ?? "", "utf8").toString("base64");
          return jsonResponse({
            space: `browser/${space.id}`,
            wall_ms: Math.round(performance.now() - t0),
            exit_code: exitCode,
            signal,
            stdout: result.stdout ?? Buffer.from(stdoutB64, "base64").toString("utf8"),
            stderr: result.stderr ?? Buffer.from(stderrB64, "base64").toString("utf8"),
            stdout_b64: stdoutB64,
            stderr_b64: stderrB64,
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
          const portNum = Number(previewMatch[1]);
          const subPath = (previewMatch[2] ?? "/") + url.search;
          const bodyText = req.method === "GET" || req.method === "HEAD" ? undefined : await req.text();
          const result = (await callTab(space, "preview", {
            port: portNum,
            method: req.method,
            path: subPath,
            body: bodyText,
          })) as { status: number; headers: Record<string, string>; body: string };
          const safeHeaders: Record<string, string> = {};
          for (const [hk, hv] of Object.entries(result.headers ?? {})) {
            const lk = hk.toLowerCase();
            if (lk === "set-cookie" || lk === "set-cookie2") continue;
            safeHeaders[hk] = hv;
          }
          return new Response(result.body, {
            status: result.status,
            headers: safeHeaders,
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
  }

  let resolvedUnixSocket: string | null = null;
  if (unixSocket) {
    if (!isAbsolute(unixSocket)) {
      throw new Error(`refusing to use relative Unix socket path: ${unixSocket}`);
    }
    resolvedUnixSocket = resolve(unixSocket);
    if (
      resolvedUnixSocket.length > MAX_UNIX_SOCKET_PATH_BYTES ||
      Buffer.byteLength(resolvedUnixSocket, "utf8") > MAX_UNIX_SOCKET_PATH_BYTES
    ) {
      throw new Error(
        `refusing to use Unix socket path longer than ${MAX_UNIX_SOCKET_PATH_BYTES} bytes: ${resolvedUnixSocket}`,
      );
    }
    const sockDir = dirname(resolvedUnixSocket);
    const sharedTempDirs = new Set(["/tmp", "/private/tmp", "/var/tmp", resolve(tmpdir())]);
    if (sharedTempDirs.has(sockDir)) {
      const st = statSync(sockDir);
      if (!st.isDirectory()) {
        throw new Error(`refusing to use insecure directory ${sockDir}: not a real directory`);
      }
    } else {
      ensurePrivateSocketDir(sockDir, resolvedUnixSocket);
    }
    const existing = lstatSync(resolvedUnixSocket, { throwIfNoEntry: false });
    if (existing && !existing.isSocket()) {
      throw new Error(`refusing to replace non-socket path ${resolvedUnixSocket}`);
    }
  }

  server = Bun.serve<WsData>({
    hostname: host,
    port,
    fetch(req, srv) {
      return handleFetch(req, srv, false);
    },
    websocket: {
      open(ws) {
        const { spaceId: id, sessionSecret } = ws.data;
        const reg = registerOrRefreshSpace({
          id,
          sessionSecret,
          state: "booting",
          visibility: "visible",
          ws,
        });
        if (reg.conflict) {
          ws.close(4009, "duplicate guest id");
          return;
        }
      },
      message(ws, raw) {
        const id = ws.data.spaceId;
        const space = spaces.get(id);
        if (!space || space.ws !== ws) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw));
        } catch {
          return;
        }

        const nowMs = now();
        const nowIso = new Date(nowMs).toISOString();

        if (msg.type === "ready") {
          if (space.state !== "stopped") {
            const nextState = msg.visibility === "hidden" ? "paused" : "running";
            if (space.state !== nextState && space.state === "paused") {
              space.generation++;
              lastGenerationById.set(space.id, space.generation);
            }
            space.state = nextState;
          }
          space.bootMs = typeof msg.bootMs === "number" ? msg.bootMs : null;
          space.distro = typeof msg.distro === "string" ? msg.distro : "alpine";
          space.userAgent = typeof msg.userAgent === "string" ? msg.userAgent : "";
          space.visibility = typeof msg.visibility === "string" ? msg.visibility : "visible";
          space.support = (msg.support as Record<string, unknown>) ?? {};
          space.lastHeartbeatMs = nowMs;
          space.lastHeartbeatAt = nowIso;
          return;
        }

        if (msg.type === "state") {
          space.visibility = typeof msg.visibility === "string" ? msg.visibility : space.visibility;
          if (space.state !== "stopped") {
            const nextState = space.visibility === "hidden" ? "paused" : "running";
            if (space.state !== nextState) {
              space.state = nextState;
              space.generation++;
              lastGenerationById.set(space.id, space.generation);
            }
          }
          space.lastHeartbeatMs = nowMs;
          space.lastHeartbeatAt = nowIso;
          return;
        }

        if (msg.type === "heartbeat") {
          space.lastHeartbeatMs = nowMs;
          space.lastHeartbeatAt = nowIso;
          return;
        }

        if (msg.type === "rpc_result" && typeof msg.id === "string") {
          const entry = pending.get(msg.id);
          if (!entry || entry.spaceId !== space.id) return;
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
        const space = spaces.get(id);
        if (space && space.ws === ws) {
          // Detach WS so mobile tabs that briefly disconnect while backgrounded stay alive for leaseTtlMs.
          space.ws = undefined;
        }
      },
    },
  });

  if (resolvedUnixSocket) {
    try {
      const existing = lstatSync(resolvedUnixSocket, { throwIfNoEntry: false });
      if (existing) {
        if (!existing.isSocket()) {
          throw new Error(`refusing to replace non-socket path ${resolvedUnixSocket}`);
        }
        try {
          unlinkSync(resolvedUnixSocket);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
        }
      }
      unixServer = Bun.serve({
        unix: resolvedUnixSocket,
        async fetch(req) {
          return (await handleFetch(req, server, true)) ?? new Response("Bad request\n", { status: 400 });
        },
      });
      chmodSync(resolvedUnixSocket, 0o600);
    } catch (err) {
      if (unixServer) {
        try {
          unixServer.stop(true);
        } catch {
          // Ignore cleanup errors.
        }
      }
      server.stop(true);
      throw err;
    }
  }

  const advertisedHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : formatUrlHost(host);
  const httpBase = `http://${advertisedHost}:${server.port}`;

  return {
    host,
    port: server.port ?? port,
    httpBase,
    unixSocket: resolvedUnixSocket,
    enrollToken,
    authRequired,
    leaseTtlMs,
    async close() {
      for (const [, entry] of pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error("bridge closed"));
      }
      pending.clear();
      for (const space of spaces.values()) {
        for (const waiter of space.pollWaiters.splice(0)) waiter(null);
      }
      server.stop(true);
      if (unixServer) {
        unixServer.stop(true);
        if (resolvedUnixSocket) {
          try {
            unlinkSync(resolvedUnixSocket);
          } catch {
            // Ignore cleanup errors.
          }
        }
      }
    },
  };
}

if (import.meta.main) {
  const running = startBrowserBridge();
  console.log(
    `Somewhere Browser-Space Bridge listening on ${running.httpBase}` +
      (running.unixSocket ? ` and unix://${running.unixSocket}` : "") +
      ` (lease TTL ${running.leaseTtlMs}ms)`,
  );
  if (running.enrollToken) {
    console.log(`Enrollment URL: ${running.httpBase}/join?token=${encodeURIComponent(running.enrollToken)}`);
  } else {
    console.log(`Open ${running.httpBase}/ in a browser tab to join as a live Linux space.`);
  }
}
