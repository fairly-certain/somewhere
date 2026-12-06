/**
 * Shared macOS/Linux-portable HTTPS/HTTP mock cloud server and host shell runner
 * for compute provider unit tests and `sw-conform` fixtures.
 */
import { randomBytes } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import { generateSelfSignedCert } from "./test-tls.ts";

const STRIPPED_SHELL_ENV_KEYS = [
  "BASH_ENV",
  "ENV",
  "SSH_CLIENT",
  "SSH_CONNECTION",
  "SSH_TTY",
] as const;

const BASE64_PIPE_RE =
  /((?:echo|printf\s+(?:'%s'|"%s"|%s))\s+['"]?)([A-Za-z0-9+/=]+)(['"]?\s*\|\s*base64\s+(?:-d|--decode)\s*\|\s*(?:\/bin\/)?sh\b)/g;

/**
 * Rewrites `/bin/true` to PATH `true` so guest readiness probes run identically on
 * Linux (`/bin/true`) and macOS (`/usr/bin/true`, no `/bin/true`). Also rewrites
 * `/bin/true` inside `echo/printf <b64> | base64 -d | sh` wrappers.
 */
export function rewritePortableBinTrue(cmd: string): string {
  if (cmd.trim() === "/bin/true") return "true";
  let out = cmd.replace(/(^|[\s;&|('"])\/bin\/true(?=$|[\s;&|)'"])/g, "$1true");
  out = out.replace(BASE64_PIPE_RE, (full, prefix: string, b64: string, suffix: string) => {
    try {
      const decoded = Buffer.from(b64, "base64").toString("utf8");
      if (!decoded.includes("/bin/true")) return full;
      const rewritten = rewritePortableBinTrue(decoded);
      return `${prefix}${Buffer.from(rewritten, "utf8").toString("base64")}${suffix}`;
    } catch {
      return full;
    }
  });
  return out;
}

/**
 * Returns a clean host shell environment with interactive/login hooks stripped
 * (`BASH_ENV`, `ENV`, `SSH_CLIENT`, `SSH_CONNECTION`, `SSH_TTY`).
 */
export function isolatedShellEnv(extra?: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  for (const key of STRIPPED_SHELL_ENV_KEYS) {
    delete env[key];
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      env[k] = v;
    }
  }
  return env;
}

export interface PortableShellExecOptions {
  /** Optional stdin delivered to the spawned process (binary-safe when Uint8Array). */
  stdin?: string | Uint8Array;
  /** Optional working directory for the host process. */
  cwd?: string;
  /** Additional environment variables merged on top of {@link isolatedShellEnv}. */
  env?: Record<string, string>;
  /** Optional timeout in milliseconds after which the process is killed. */
  timeoutMs?: number;
}

export interface PortableShellExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  stdoutBytes: Uint8Array;
  stderrBytes: Uint8Array;
}

/**
 * Runs a guest command or argv asynchronously on the host shell with `/bin/true`
 * portability, isolated env, split stdout/stderr, and optional binary-safe stdin.
 */
export async function portableShellExec(
  commandOrArgv: string | readonly string[],
  options?: PortableShellExecOptions,
): Promise<PortableShellExecResult> {
  let argv: string[];
  if (typeof commandOrArgv === "string") {
    const trimmed = commandOrArgv.trim();
    if ((trimmed === "/bin/true" || trimmed === "true") && options?.stdin === undefined) {
      return {
        exitCode: 0,
        stdout: "",
        stderr: "",
        stdoutBytes: new Uint8Array(),
        stderrBytes: new Uint8Array(),
      };
    }
    argv = ["sh", "-c", rewritePortableBinTrue(commandOrArgv)];
  } else {
    if (commandOrArgv.length === 0) {
      throw new RangeError("portableShellExec requires a non-empty argv");
    }
    argv = commandOrArgv.map((part, idx) => {
      if ((idx === 0 || commandOrArgv[idx - 1] === "--") && part === "/bin/true") {
        return "true";
      }
      if (
        idx >= 2 &&
        commandOrArgv[idx - 1] === "-c" &&
        /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash)$/.test(commandOrArgv[idx - 2] ?? "")
      ) {
        return rewritePortableBinTrue(part);
      }
      return part;
    });
  }

  const proc = Bun.spawn(argv, {
    stdout: "pipe",
    stderr: "pipe",
    stdin: options?.stdin !== undefined ? "pipe" : "ignore",
    cwd: options?.cwd,
    env: isolatedShellEnv(options?.env),
  });

  if (options?.stdin !== undefined && proc.stdin && typeof proc.stdin !== "number") {
    proc.stdin.write(options.stdin);
    await proc.stdin.end();
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  if (options?.timeoutMs !== undefined && options.timeoutMs > 0) {
    timer = setTimeout(() => {
      try {
        proc.kill();
      } catch {
        // Process already exited.
      }
    }, options.timeoutMs);
  }

  try {
    const [stdoutBuf, stderrBuf, exitCode] = await Promise.all([
      new Response(proc.stdout).arrayBuffer(),
      new Response(proc.stderr).arrayBuffer(),
      proc.exited,
    ]);
    const stdoutBytes = new Uint8Array(stdoutBuf);
    const stderrBytes = new Uint8Array(stderrBuf);
    return {
      exitCode,
      stdout: Buffer.from(stdoutBytes).toString("utf8"),
      stderr: Buffer.from(stderrBytes).toString("utf8"),
      stdoutBytes,
      stderrBytes,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface MockCloudOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export type MockCloudAuthConfig =
  | "none"
  | {
      kind: "bearer";
      token?: string;
      tokenPrefix?: string;
      unauthorizedStatus?: number;
      unauthorizedBody?: unknown;
    }
  | {
      kind: "header";
      headerName: string;
      token?: string;
      tokenPrefix?: string;
      unauthorizedStatus?: number;
      unauthorizedBody?: unknown;
    };

export interface MockCloudFaultMatch {
  method?: string;
  pathPrefix?: string;
  /** Number of matching requests to fault (default `1`). */
  count?: number;
}

interface StatusFault {
  status: number;
  body: unknown;
  method?: string;
  pathPrefix?: string;
  remaining: number;
}

interface DropFault {
  when: "before" | "after";
  remaining: number;
}

export interface MockCloudRequestContext {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly url: URL;
  readonly method: string;
  readonly path: string;
  readonly query: URLSearchParams;
  readonly headers: IncomingMessage["headers"];
  readonly rawBody: Buffer;
  readonly textBody: string;
  readonly jsonBody: Record<string, any>;
  readonly idemKey: string | undefined;
  readonly ops: Map<string, MockCloudOperation>;
  readonly revision: number;
  readonly omitFromList: boolean;
  bumpRevision(): number;
  nextSeq(): number;
  send(status: number, body: unknown, extraHeaders?: Record<string, string>): void;
  sendText(status: number, text: string, contentType?: string, extraHeaders?: Record<string, string>): void;
  sendRaw(status: number, buf: Uint8Array, contentType: string, extraHeaders?: Record<string, string>): void;
  /**
   * Replays an already recorded `Idempotency-Key` response with `"idempotent-replayed": "true"`.
   * Returns `true` if a reply was sent.
   */
  replayOp(
    key?: string,
    transform?: (op: MockCloudOperation) => { status?: number; body?: unknown },
  ): boolean;
  /** Stores an operation record in the in-memory ledger under `key ?? idemKey`. */
  recordOp(op: Omit<MockCloudOperation, "key">, key?: string): void;
}

export interface CreateMockCloudServerOptions {
  /** Directory for ephemeral self-signed CA + leaf cert (required when `tls` is not `false`). */
  certDir?: string;
  /** Set `false` to bind plain HTTP instead of HTTPS. Defaults to `true` when `certDir` is set. */
  tls?: boolean;
  /** Common Name for the generated self-signed CA. */
  caCommonName?: string;
  /** Bind host (default `"127.0.0.1"`). */
  host?: string;
  /** Bind port (default `0` for ephemeral port). */
  port?: number;
  /** Auth verification policy (default bearer token with random secret). */
  auth?: MockCloudAuthConfig;
  /**
   * Path prefix(es) served automatically by the built-in `GET <prefix><key>` operation ledger
   * (e.g. `"/api/operations/"` or `"/v2/sandboxes/operations/"`).
   */
  operationsPrefix?: string | readonly string[];
  /** Disable the built-in operation ledger (returns 404 without `revision`). */
  disableOperationsLedger?: boolean;
  /** Custom 404 JSON body when `disableOperationsLedger` is active. */
  ledgerDisabledBody?: unknown;
  /** Initial `omitFromList` fault flag (default `false`). */
  omitFromList?: boolean;
  /** Route handler invoked after auth, fault injection, and built-in operation-ledger lookup. */
  handler: (ctx: MockCloudRequestContext) => Promise<void> | void;
}

export interface MockCloudServer {
  readonly baseUrl: string;
  readonly port: number;
  readonly token: string;
  readonly caPath: string | undefined;
  readonly ops: Map<string, MockCloudOperation>;
  readonly requests: Array<{ method: string; path: string; status?: number }>;
  getRevision(): number;
  bumpRevision(): number;
  nextSeq(): number;
  setOmitFromList(omit: boolean): void;
  isOmitFromList(): boolean;
  setDisableOperationsLedger(disabled: boolean): void;
  dropNextResponse(opts?: { when?: "before" | "after"; count?: number }): void;
  injectStatus(status: number, body?: unknown, match?: MockCloudFaultMatch): void;
  clearFaults(): void;
  close(): Promise<void>;
}

/**
 * Starts a portable HTTPS (or HTTP) mock cloud server owning TLS generation, auth checks,
 * JSON body parsing, an `Idempotency-Key` operation ledger, and fault-injection hooks.
 */
export async function createMockCloudServer(
  options: CreateMockCloudServerOptions,
): Promise<MockCloudServer> {
  const useTls = options.tls ?? Boolean(options.certDir);
  let tlsCreds: { key: string; cert: string; caPath: string } | undefined;
  if (useTls) {
    if (!options.certDir) {
      throw new RangeError("createMockCloudServer requires certDir when tls is enabled");
    }
    tlsCreds = generateSelfSignedCert(options.certDir, {
      caCommonName: options.caCommonName ?? "Forge Mock Cloud CA",
    });
  }

  const auth = options.auth ?? { kind: "bearer" as const };
  const token =
    auth === "none"
      ? ""
      : (auth.token ?? `${auth.tokenPrefix ?? "mock_"}${randomBytes(12).toString("hex")}`);

  const opPrefixes =
    options.operationsPrefix === undefined
      ? []
      : Array.isArray(options.operationsPrefix)
        ? [...options.operationsPrefix]
        : [options.operationsPrefix];

  const ops = new Map<string, MockCloudOperation>();
  const requests: Array<{ method: string; path: string; status?: number }> = [];
  let revision = 1;
  let seq = 1;
  let omitFromList = Boolean(options.omitFromList);
  let disableOperationsLedger = Boolean(options.disableOperationsLedger);
  const statusFaults: StatusFault[] = [];
  const dropFaults: DropFault[] = [];

  const handleRequest = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", `${useTls ? "https" : "http"}://127.0.0.1`);
    const method = (req.method ?? "GET").toUpperCase();
    const path = url.pathname;
    const reqLog: { method: string; path: string; status?: number } = { method, path };
    requests.push(reqLog);

    let dropAfter = false;
    if (dropFaults.length > 0) {
      const nextDrop = dropFaults[0]!;
      nextDrop.remaining--;
      if (nextDrop.remaining <= 0) dropFaults.shift();
      if (nextDrop.when === "before") {
        req.socket.destroy();
        return;
      }
      dropAfter = true;
    }

    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rawBody = Buffer.concat(chunks);
    const textBody = rawBody.toString("utf8");

    let jsonBody: Record<string, any> = {};
    if (rawBody.byteLength > 0) {
      const ct = String(req.headers["content-type"] ?? "").toLowerCase();
      if (!ct || ct.includes("json") || ct.includes("text/plain")) {
        try {
          const parsed = JSON.parse(textBody) as unknown;
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            jsonBody = parsed as Record<string, any>;
          }
        } catch {
          // Non-JSON payloads (e.g. ConnectRPC binary frames) remain available via rawBody.
        }
      }
    }

    const finishOrDrop = (fn: () => void) => {
      if (dropAfter) {
        req.socket.destroy();
        return;
      }
      fn();
    };

    const send = (status: number, body: unknown, extraHeaders: Record<string, string> = {}) => {
      reqLog.status = status;
      finishOrDrop(() => {
        res.writeHead(status, { "Content-Type": "application/json", ...extraHeaders });
        res.end(JSON.stringify(body));
      });
    };

    const sendText = (
      status: number,
      text: string,
      contentType = "text/plain; charset=utf-8",
      extraHeaders: Record<string, string> = {},
    ) => {
      reqLog.status = status;
      finishOrDrop(() => {
        res.writeHead(status, { "Content-Type": contentType, ...extraHeaders });
        res.end(text);
      });
    };

    const sendRaw = (
      status: number,
      buf: Uint8Array,
      contentType: string,
      extraHeaders: Record<string, string> = {},
    ) => {
      reqLog.status = status;
      finishOrDrop(() => {
        res.writeHead(status, { "Content-Type": contentType, ...extraHeaders });
        res.end(Buffer.from(buf));
      });
    };

    // Auth check
    if (auth !== "none") {
      const ok =
        auth.kind === "bearer"
          ? req.headers.authorization === `Bearer ${token}`
          : req.headers[auth.headerName.toLowerCase()] === token;
      if (!ok) {
        send(
          auth.unauthorizedStatus ?? 401,
          auth.unauthorizedBody ?? { message: "unauthorized" },
        );
        return;
      }
    }

    // Status fault injection
    const faultIdx = statusFaults.findIndex(
      (f) =>
        (!f.method || f.method === method) &&
        (!f.pathPrefix || path.startsWith(f.pathPrefix)),
    );
    if (faultIdx >= 0) {
      const fault = statusFaults[faultIdx]!;
      fault.remaining--;
      if (fault.remaining <= 0) statusFaults.splice(faultIdx, 1);
      send(fault.status, fault.body);
      return;
    }

    // Built-in operation ledger lookup
    if (method === "GET") {
      for (const prefix of opPrefixes) {
        if (path.startsWith(prefix)) {
          if (disableOperationsLedger) {
            send(404, options.ledgerDisabledBody ?? { message: "not found" });
            return;
          }
          const key = decodeURIComponent(path.slice(prefix.length));
          const found = ops.get(key);
          if (!found) {
            send(404, { revision });
            return;
          }
          send(200, found);
          return;
        }
      }
    }

    const idemKey =
      typeof req.headers["idempotency-key"] === "string"
        ? req.headers["idempotency-key"]
        : undefined;

    const ctx: MockCloudRequestContext = {
      req,
      res,
      url,
      method,
      path,
      query: url.searchParams,
      headers: req.headers,
      rawBody,
      textBody,
      jsonBody,
      idemKey,
      ops,
      get revision() {
        return revision;
      },
      get omitFromList() {
        return omitFromList;
      },
      bumpRevision() {
        revision++;
        return revision;
      },
      nextSeq() {
        return seq++;
      },
      send,
      sendText,
      sendRaw,
      replayOp(key = idemKey, transform) {
        if (!key || !ops.has(key)) return false;
        const prev = ops.get(key)!;
        const override = transform ? transform(prev) : undefined;
        send(override?.status ?? prev.status, override?.body !== undefined ? override.body : prev.response, {
          "idempotent-replayed": "true",
        });
        return true;
      },
      recordOp(op, key = idemKey) {
        if (!key) return;
        ops.set(key, { key, ...op });
      },
    };

    await options.handler(ctx);
    if (!res.writableEnded && !dropAfter) {
      send(404, { message: `unhandled ${method} ${path}` });
    } else if (dropAfter && !req.socket.destroyed) {
      req.socket.destroy();
    }
  };

  const server = useTls
    ? https.createServer({ key: tlsCreds!.key, cert: tlsCreds!.cert }, handleRequest)
    : http.createServer(handleRequest);

  const host = options.host ?? "127.0.0.1";
  const bindPort = options.port ?? 0;
  await new Promise<void>((resolve) => server.listen(bindPort, host, () => resolve()));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : bindPort;

  const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return {
    baseUrl: `${useTls ? "https" : "http"}://${urlHost}:${actualPort}`,
    port: actualPort,
    token,
    caPath: tlsCreds?.caPath,
    ops,
    requests,
    getRevision: () => revision,
    bumpRevision: () => ++revision,
    nextSeq: () => seq++,
    setOmitFromList(omit) {
      omitFromList = omit;
    },
    isOmitFromList: () => omitFromList,
    setDisableOperationsLedger(disabled) {
      disableOperationsLedger = disabled;
    },
    dropNextResponse(opts) {
      dropFaults.push({
        when: opts?.when ?? "before",
        remaining: Math.max(1, opts?.count ?? 1),
      });
    },
    injectStatus(status, body = { message: `injected HTTP ${status}` }, match) {
      statusFaults.push({
        status,
        body,
        method: match?.method?.toUpperCase(),
        pathPrefix: match?.pathPrefix,
        remaining: Math.max(1, match?.count ?? 1),
      });
    },
    clearFaults() {
      statusFaults.length = 0;
      dropFaults.length = 0;
      omitFromList = false;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
