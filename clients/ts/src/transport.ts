/**
 * Dual transport layer for `@somewhere/client` :
 * - `UnixSocketTransport`: host HTTP-over-Unix-socket (`sw-api.sock`) with `X-Sw-API: 1`,
 *   `X-Sw-Context` isolation, and cancel-safe SSE streaming.
 * - `BundleProtocol2Transport`: confined Plane-2 JSON-RPC (`host.view` / `host.invoke` /
 *   `host.events`) so bundles running inside `bwrap --unshare-net` share the exact same client API.
 */
import http from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
import { CONTRACT_VERSION } from "./generated.ts";

export { CONTRACT_VERSION };
export const SW_API_HEADER = "X-Sw-API";
export const SW_CONTEXT_HEADER = "X-Sw-Context";
export const DEFAULT_CONTEXT = "default";

export function defaultDaemonSocket(): string {
  if (process.env.SOMEWHERE_SOCKET?.trim()) {
    return process.env.SOMEWHERE_SOCKET.trim();
  }
  return join(homedir(), ".local", "state", "somewhere", "sw-api.sock");
}

export class SomewhereClientError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly hint?: string;

  constructor(code: string, message: string, opts?: { status?: number; hint?: string; cause?: unknown }) {
    super(message, opts?.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = "SomewhereClientError";
    this.code = code;
    this.status = opts?.status;
    this.hint = opts?.hint;
  }
}

export { SomewhereClientError as SwdError };

/** Parsed monotonic daemon log cursor (`<authority>:<epoch>:<seq>`). */
export interface ParsedCursor {
  readonly authority: string;
  readonly epoch: number;
  readonly seq: number;
  readonly raw: string;
}

const NON_NEG_INT = /^\d+$/;

export function parseCursor(text: string): ParsedCursor | undefined {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  const parts = trimmed.split(":");
  if (parts.length !== 3) return undefined;
  const [authority, epochRaw, seqRaw] = parts;
  if (!authority || !epochRaw || !seqRaw) return undefined;
  if (!NON_NEG_INT.test(epochRaw) || !NON_NEG_INT.test(seqRaw)) return undefined;
  const epoch = Number(epochRaw);
  const seq = Number(seqRaw);
  if (!Number.isSafeInteger(epoch) || !Number.isSafeInteger(seq)) return undefined;
  return { authority, epoch, seq, raw: trimmed };
}

export function formatCursor(authority: string, epoch: number, seq: number): string {
  return `${authority}:${epoch}:${seq}`;
}

export function cursorsEqual(
  a: ParsedCursor | string | undefined,
  b: ParsedCursor | string | undefined,
): boolean {
  if (a === undefined || b === undefined) return false;
  const pa = typeof a === "string" ? parseCursor(a) : a;
  const pb = typeof b === "string" ? parseCursor(b) : b;
  if (pa && pb) {
    return pa.authority === pb.authority && pa.epoch === pb.epoch && pa.seq === pb.seq;
  }
  const ra = typeof a === "string" ? a.trim() : a.raw;
  const rb = typeof b === "string" ? b.trim() : b.raw;
  return ra.length > 0 && ra === rb;
}

export interface TransportRequest {
  readonly method: string;
  readonly path: string;
  readonly body?: string;
  readonly context?: string;
  readonly headers?: Record<string, string>;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

export interface RawHttpResult {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: string;
}

export interface TransportSseRequest {
  readonly path: string;
  readonly context?: string;
  readonly headers?: Record<string, string>;
  readonly signal?: AbortSignal;
}

export interface TransportSseConnection {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly bodyText?: string;
  readonly chunks: AsyncIterable<string>;
  close(): void;
}

export interface SomewhereTransport {
  readonly kind: "unix-socket" | "bundle-protocol-2";
  readonly endpoint: string;
  request(req: TransportRequest): Promise<RawHttpResult>;
  openSseStream(req: TransportSseRequest): Promise<TransportSseConnection>;
}

function normalizeContext(context?: string): string | undefined {
  const trimmed = context?.trim();
  if (!trimmed || trimmed === DEFAULT_CONTEXT) return undefined;
  return trimmed;
}

function appendContextQuery(path: string, context?: string): string {
  const ctx = normalizeContext(context);
  if (!ctx) return path;
  const qIdx = path.indexOf("?");
  if (qIdx === -1) {
    return `${path}?context=${encodeURIComponent(ctx)}`;
  }
  const base = path.slice(0, qIdx);
  const params = new URLSearchParams(path.slice(qIdx + 1));
  if (!params.has("context")) {
    params.set("context", ctx);
  }
  return `${base}?${params.toString()}`;
}

export class UnixSocketTransport implements SomewhereTransport {
  readonly kind = "unix-socket" as const;
  readonly endpoint: string;

  constructor(socketPath: string = defaultDaemonSocket()) {
    this.endpoint = socketPath;
  }

  request(req: TransportRequest): Promise<RawHttpResult> {
    const socketPath = this.endpoint;
    const timeoutMs = req.timeoutMs ?? 30_000;
    const ctx = normalizeContext(req.context);

    if (req.signal?.aborted) {
      return Promise.reject(
        new SomewhereClientError("SW_REQUEST_ABORTED", "the request was cancelled before sending"),
      );
    }

    return new Promise<RawHttpResult>((resolve, reject) => {
      let settled = false;
      const headers: Record<string, string> = {
        [SW_API_HEADER]: "1",
        host: "swd",
        ...(req.headers ?? {}),
      };
      if (ctx) {
        headers[SW_CONTEXT_HEADER] = ctx;
      }

      let payload: Buffer | undefined;
      if (req.body !== undefined) {
        payload = Buffer.from(req.body, "utf8");
        headers["content-type"] = "application/json";
        headers["content-length"] = String(payload.byteLength);
      }

      const finish = (err: Error | null, res?: RawHttpResult) => {
        if (settled) return;
        settled = true;
        if (req.signal) {
          req.signal.removeEventListener("abort", onAbort);
        }
        if (err) reject(err);
        else resolve(res!);
      };

      const httpReq = http.request(
        {
          socketPath,
          method: req.method,
          path: req.path,
          headers,
          agent: false,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (chunk: Buffer) => chunks.push(chunk));
          res.on("end", () => {
            const outHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (typeof v === "string") outHeaders[k.toLowerCase()] = v;
              else if (Array.isArray(v)) outHeaders[k.toLowerCase()] = v.join(", ");
            }
            finish(null, {
              status: res.statusCode ?? 0,
              headers: outHeaders,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
          res.on("error", (err) => {
            finish(
              new SomewhereClientError(
                "SW_DAEMON_UNAVAILABLE",
                `swd connection error on ${socketPath}: ${err.message}`,
              ),
            );
          });
        },
      );

      const onAbort = () => {
        httpReq.destroy();
        finish(new SomewhereClientError("SW_REQUEST_ABORTED", "the request was cancelled"));
      };
      if (req.signal) {
        req.signal.addEventListener("abort", onAbort, { once: true });
      }

      httpReq.setTimeout(timeoutMs, () => {
        httpReq.destroy(new Error(`request timed out after ${timeoutMs}ms`));
      });
      httpReq.on("error", (err) => {
        const code =
          (err as NodeJS.ErrnoException).code === "ENOENT"
            ? "SW_DAEMON_NOT_INSTALLED"
            : "SW_DAEMON_UNAVAILABLE";
        finish(
          new SomewhereClientError(code, `swd is not answering on ${socketPath}: ${err.message}`),
        );
      });

      if (payload) httpReq.write(payload);
      httpReq.end();
    });
  }

  openSseStream(req: TransportSseRequest): Promise<TransportSseConnection> {
    const socketPath = this.endpoint;
    const ctx = normalizeContext(req.context);

    if (req.signal?.aborted) {
      return Promise.reject(
        new SomewhereClientError("SW_REQUEST_ABORTED", "the event stream was cancelled"),
      );
    }

    return new Promise<TransportSseConnection>((resolve, reject) => {
      let opened = false;
      let activeRes: http.IncomingMessage | undefined;
      const headers: Record<string, string> = {
        [SW_API_HEADER]: "1",
        accept: "text/event-stream",
        host: "swd",
        ...(req.headers ?? {}),
      };
      if (ctx) {
        headers[SW_CONTEXT_HEADER] = ctx;
      }

      const httpReq = http.request(
        {
          socketPath,
          method: "GET",
          path: appendContextQuery(req.path, ctx),
          headers,
          agent: false,
        },
        (res) => {
          opened = true;
          activeRes = res;
          const status = res.statusCode ?? 0;
          const outHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") outHeaders[k.toLowerCase()] = v;
            else if (Array.isArray(v)) outHeaders[k.toLowerCase()] = v.join(", ");
          }

          if (status !== 200) {
            const errChunks: Buffer[] = [];
            res.on("data", (c: Buffer) => errChunks.push(c));
            res.on("end", () => {
              resolve({
                status,
                headers: outHeaders,
                bodyText: Buffer.concat(errChunks).toString("utf8"),
                chunks: (async function* () {})(),
                close: () => {
                  res.destroy();
                  httpReq.socket?.destroy();
                  httpReq.destroy();
                },
              });
            });
            res.on("error", () => {
              resolve({
                status,
                headers: outHeaders,
                bodyText: Buffer.concat(errChunks).toString("utf8"),
                chunks: (async function* () {})(),
                close: () => {
                  res.destroy();
                  httpReq.socket?.destroy();
                  httpReq.destroy();
                },
              });
            });
            return;
          }

          res.setEncoding("utf8");
          const close = () => {
            if (req.signal) {
              req.signal.removeEventListener("abort", onAbort);
            }
            res.destroy();
            httpReq.socket?.destroy();
            httpReq.destroy();
          };

          const chunks: AsyncIterable<string> = {
            async *[Symbol.asyncIterator]() {
              try {
                for await (const chunk of res) {
                  if (req.signal?.aborted) break;
                  yield typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
                }
              } finally {
                close();
              }
            },
          };

          resolve({ status, headers: outHeaders, chunks, close });
        },
      );

      const onAbort = () => {
        activeRes?.destroy();
        httpReq.socket?.destroy();
        httpReq.destroy();
        if (!opened) {
          reject(new SomewhereClientError("SW_REQUEST_ABORTED", "the event stream was cancelled"));
        }
      };
      if (req.signal) {
        req.signal.addEventListener("abort", onAbort, { once: true });
      }

      httpReq.on("error", (err) => {
        if (req.signal) {
          req.signal.removeEventListener("abort", onAbort);
        }
        if (!opened) {
          const code =
            (err as NodeJS.ErrnoException).code === "ENOENT"
              ? "SW_DAEMON_NOT_INSTALLED"
              : "SW_DAEMON_UNAVAILABLE";
          reject(
            new SomewhereClientError(
              code,
              `swd event stream failed on ${socketPath}: ${err.message}`,
            ),
          );
        }
      });

      httpReq.end();
    });
  }
}

/** Injectable Bundle Protocol 2 RPC sender (`host.view`, `host.invoke`, `host.events`). */
export type BundleHostRpcSender = (
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal,
) => Promise<unknown>;

export interface BundleProtocol2TransportOptions {
  readonly rpc: BundleHostRpcSender;
  readonly endpoint?: string;
}

export function setOwnField(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function parseCursorOffset(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const plusIdx = trimmed.lastIndexOf("+");
  if (plusIdx !== -1) {
    const suffix = trimmed.slice(plusIdx + 1);
    if (NON_NEG_INT.test(suffix)) {
      const parsed = Number(suffix);
      if (Number.isSafeInteger(parsed)) return parsed;
    }
    return undefined;
  }
  if (NON_NEG_INT.test(trimmed)) {
    const parsed = Number(trimmed);
    if (Number.isSafeInteger(parsed)) return parsed;
  }
  return undefined;
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

const RESULT_OUTPUT_KEY = "_output";
const RESULT_ENVELOPE_KEYS = new Set([
  "state",
  "summary",
  "artifacts",
  "error",
  "last_entry",
  "sealed",
  "output_artifact",
  "diagnostic_artifact",
  RESULT_OUTPUT_KEY,
]);

/**
 * Rebuilds the `Result` `swd` would have sent inline: preserves envelope members,
 * flattens non-reserved verb output members beside them, relocates envelope-colliding
 * keys under `_output`, and clears `output_artifact`.
 */
export function mergeSpilledOutput(
  envelope: Record<string, unknown>,
  output: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...envelope };
  delete merged.output_artifact;
  const existingRelocated = asRecord(merged[RESULT_OUTPUT_KEY]);
  let relocated: Record<string, unknown> | undefined = existingRelocated
    ? { ...existingRelocated }
    : undefined;
  for (const [key, value] of Object.entries(output)) {
    if (!RESULT_ENVELOPE_KEYS.has(key)) {
      setOwnField(merged, key, value);
      continue;
    }
    if (!relocated) relocated = {};
    setOwnField(relocated, key, value);
  }
  if (relocated && Object.keys(relocated).length > 0) {
    merged[RESULT_OUTPUT_KEY] = relocated;
  }
  return merged;
}

/**
 * Normalizes a Bundle Protocol 2 `host.view(view: "operation", operation: id)` response.
 *
 * `swd`'s `handle_view` returns a `ViewPage` (`{ view: "operation", rows: [operationRow] }`),
 * whereas some unit-test mocks return the `SomewhereOperation` object directly. Unwrapping
 * `rows[0]` ensures `getOperation` and `waitOperation` see identical shapes across HTTP and
 * Bundle Protocol 2 stdio transports.
 */
function unwrapOperationViewResponse(res: unknown, opId: string): unknown {
  if (res && typeof res === "object" && !Array.isArray(res)) {
    const obj = res as Record<string, unknown>;
    if (Array.isArray(obj.rows)) {
      if (obj.rows.length === 0) {
        throw new SomewhereClientError(
          "SW_OPERATION_UNKNOWN",
          `operation ${opId} was not returned by the operation View`,
          { status: 404 },
        );
      }
      return obj.rows[0] ?? {};
    }
    return obj;
  }
  return res ?? {};
}

/**
 * Normalizes a Bundle Protocol 2 `host.invoke` response.
 *
 * `daemon/extensions/src/host_callbacks.rs` returns `HostInvokeResponse`
 * (`{ operation, state, existing, summary?, output?, error? }`), whereas existing mock tests
 * return `SomewhereOperation` (`{ id, state, capability, result }`). Converting
 * `HostInvokeResponse` into `SomewhereOperation` (including `_output` relocation for
 * envelope-colliding output keys) ensures `submitIntent` sees identical shapes across both.
 */
function unwrapInvokeResponse(res: unknown, capability?: unknown): unknown {
  const obj = asRecord(res);
  if (!obj || obj.id !== undefined || typeof obj.operation !== "string") {
    return res ?? {};
  }
  const envelope: Record<string, unknown> = {};
  if (obj.summary !== undefined) envelope.summary = obj.summary;
  if (obj.error !== undefined) envelope.error = obj.error;
  const outputObj = asRecord(obj.output);
  const result =
    obj.result !== undefined
      ? obj.result
      : outputObj
        ? mergeSpilledOutput(envelope, outputObj)
        : Object.keys(envelope).length > 0
          ? envelope
          : undefined;
  return {
    id: obj.operation,
    state: typeof obj.state === "string" ? obj.state : "accepted",
    capability:
      typeof obj.capability === "string"
        ? obj.capability
        : typeof capability === "string"
          ? capability
          : "",
    ...(obj.error !== undefined ? { error: obj.error } : {}),
    ...(result !== undefined ? { result } : {}),
  };
}

/**
 * Confined Plane-2 transport speaking Bundle Protocol 2 `host.view` / `host.invoke` /
 * `host.events` over stdio JSON-RPC so bundles running under `bwrap --unshare-net`
 * never open sockets yet use the exact same `SomewhereClient` API.
 */
export class BundleProtocol2Transport implements SomewhereTransport {
  readonly kind = "bundle-protocol-2" as const;
  readonly endpoint: string;
  private readonly rpc: BundleHostRpcSender;

  constructor(opts: BundleProtocol2TransportOptions) {
    this.rpc = opts.rpc;
    this.endpoint = opts.endpoint ?? "bundle-protocol-2://stdio";
  }

  async request(req: TransportRequest): Promise<RawHttpResult> {
    const ctx = normalizeContext(req.context);
    const [pathname = "", queryString = ""] = req.path.split("?", 2);
    const params = new URLSearchParams(queryString);
    const parsedBody =
      req.body !== undefined && req.body.trim().length > 0
        ? (JSON.parse(req.body) as Record<string, unknown>)
        : undefined;

    try {
      if (req.method === "GET" && pathname.startsWith("/v1/views/")) {
        const view = decodeURIComponent(pathname.slice("/v1/views/".length));
        const viewArgs: Record<string, string> = {};
        let cursor: string | undefined;
        let operation: string | undefined;
        let rows: number | undefined;
        let bytes: number | undefined;
        let offset: number | undefined;
        for (const [k, v] of params.entries()) {
          if (k === "cursor") cursor = v;
          else if (k === "operation") operation = v;
          else if (k === "rows") rows = Number(v);
          else if (k === "bytes") bytes = Number(v);
          else if (k === "offset") offset = Number(v);
          else if (k !== "context") viewArgs[k] = v;
        }
        if (offset === undefined && cursor !== undefined) {
          offset = parseCursorOffset(cursor);
        }
        const rpcParams: Record<string, unknown> = {
          view,
          arguments: viewArgs,
          ...(operation ? { operation } : {}),
          ...(rows !== undefined && Number.isFinite(rows) ? { rows } : {}),
          ...(bytes !== undefined && Number.isFinite(bytes) ? { bytes } : {}),
          ...(offset !== undefined && Number.isFinite(offset) ? { offset } : {}),
          ...(ctx ? { context: ctx } : {}),
        };
        const res = await this.rpc("host.view", rpcParams, req.signal);
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(res ?? {}),
        };
      }

      if (req.method === "POST" && pathname === "/v1/intents") {
        const invokeParams: Record<string, unknown> = {
          ...(parsedBody?.call_token !== undefined ? { call_token: parsedBody.call_token } : {}),
          ...(parsedBody?.capability !== undefined ? { capability: parsedBody.capability } : {}),
          ...(parsedBody?.key !== undefined ? { key: parsedBody.key } : {}),
          arguments: parsedBody?.arguments ?? {},
          ...(parsedBody?.wait !== undefined ? { wait: parsedBody.wait } : {}),
          ...(parsedBody?.timeout_ms !== undefined ? { timeout_ms: parsedBody.timeout_ms } : {}),
          ...(ctx
            ? { context: ctx }
            : parsedBody?.context !== undefined
              ? { context: parsedBody.context }
              : {}),
          ...(parsedBody?.principal !== undefined ? { principal: parsedBody.principal } : {}),
        };
        const res = await this.rpc("host.invoke", invokeParams, req.signal);
        const obj = asRecord(res);
        let unwrapped: unknown;
        if (obj && obj.id === undefined && typeof obj.operation === "string") {
          const viewRes = await this.rpc(
            "host.view",
            {
              view: "operation",
              operation: obj.operation,
              ...(ctx ? { context: ctx } : {}),
            },
            req.signal,
          );
          const viewObj = asRecord(viewRes);
          if (viewObj && Array.isArray(viewObj.rows)) {
            unwrapped =
              viewObj.rows.length > 0
                ? unwrapOperationViewResponse(viewRes, obj.operation)
                : unwrapInvokeResponse(res, parsedBody?.capability);
          } else if (viewObj && typeof viewObj.id === "string") {
            unwrapped = unwrapOperationViewResponse(viewRes, obj.operation);
          } else {
            unwrapped = unwrapInvokeResponse(res, parsedBody?.capability);
          }
        } else {
          unwrapped = unwrapInvokeResponse(res, parsedBody?.capability);
        }
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(unwrapped),
        };
      }

      if (
        req.method === "POST" &&
        pathname.startsWith("/v1/operations/") &&
        pathname.endsWith("/intents")
      ) {
        throw new SomewhereClientError(
          "SW_TRANSPORT_UNSUPPORTED",
          `bundle-protocol-2 transport does not support ${req.method} ${pathname}; child intents bind parent authority via call_token`,
        );
      }

      if (req.method === "GET" && pathname.startsWith("/v1/operations/")) {
        const opId = decodeURIComponent(pathname.slice("/v1/operations/".length));
        const res = await this.rpc(
          "host.view",
          {
            view: "operation",
            operation: opId,
            ...(ctx ? { context: ctx } : {}),
          },
          req.signal,
        );
        const unwrapped = unwrapOperationViewResponse(res, opId);
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(unwrapped),
        };
      }

      throw new SomewhereClientError(
        "SW_TRANSPORT_UNSUPPORTED",
        `bundle-protocol-2 transport does not support ${req.method} ${pathname}`,
      );
    } catch (err) {
      if (err instanceof SomewhereClientError) throw err;
      if (req.signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
        throw new SomewhereClientError("SW_REQUEST_ABORTED", "the request was cancelled", {
          cause: err,
        });
      }
      const rpcErr = err as {
        code?: string | number;
        reason?: string;
        status?: number;
        message?: string;
        hint?: string;
        data?: { code?: string; reason?: string; message?: string; hint?: string };
      };
      const code =
        rpcErr.data?.reason ??
        rpcErr.reason ??
        rpcErr.data?.code ??
        (typeof rpcErr.code === "string" ? rpcErr.code : undefined) ??
        "SW_BUNDLE_RPC_FAILED";
      throw new SomewhereClientError(
        code,
        rpcErr.data?.message ?? rpcErr.message ?? String(err),
        { status: rpcErr.status, hint: rpcErr.data?.hint ?? rpcErr.hint, cause: err },
      );
    }
  }

  async openSseStream(req: TransportSseRequest): Promise<TransportSseConnection> {
    const ctx = normalizeContext(req.context);
    const [, queryString = ""] = req.path.split("?", 2);
    const params = new URLSearchParams(queryString);
    const after = params.get("after") ?? undefined;
    const view = params.get("view") ?? undefined;

    const raw = (await this.rpc(
      "host.events",
      {
        ...(after ? { after } : {}),
        ...(view ? { view } : {}),
        ...(ctx ? { context: ctx } : {}),
      },
      req.signal,
    )) as
      | {
          status?: number;
          frames?: Array<{ id?: string; event?: string; data: unknown }>;
          resnapshot?: { cursor: string; view: string; budget?: { rows?: number; bytes?: number } };
        }
      | undefined;

    const status = raw?.status ?? 200;
    if (status !== 200) {
      return {
        status,
        headers: { "content-type": "application/json" },
        bodyText: JSON.stringify(raw ?? {}),
        chunks: (async function* () {})(),
        close: () => {},
      };
    }

    let closed = false;
    const chunks: AsyncIterable<string> = {
      async *[Symbol.asyncIterator]() {
        if (closed || req.signal?.aborted) return;
        if (raw?.resnapshot) {
          yield `id: ${raw.resnapshot.cursor}\nevent: resnapshot\ndata: ${JSON.stringify(raw.resnapshot)}\n\n`;
        }
        for (const frame of raw?.frames ?? []) {
          if (closed || req.signal?.aborted) break;
          const lines: string[] = [];
          if (frame.id) lines.push(`id: ${frame.id}`);
          if (frame.event) lines.push(`event: ${frame.event}`);
          lines.push(`data: ${typeof frame.data === "string" ? frame.data : JSON.stringify(frame.data)}`);
          yield `${lines.join("\n")}\n\n`;
        }
      },
    };

    return {
      status: 200,
      headers: { "content-type": "text/event-stream" },
      chunks,
      close: () => {
        closed = true;
      },
    };
  }
}
