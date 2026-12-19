/**
 * Network handle for Forge TypeScript providers:
 * - HTTPS destinations travel over the host's broker Unix socket (`<method> /<dest>/<path>`),
 *   so the provider process never holds secrets or direct internet access.
 * - Unix socket destinations travel through `deps.http` / `deps.http.part` on protocol 2.
 * - `createFetch(destination)` returns a standard Web `fetch`-compatible function routed
 *   exclusively through the Forge broker (ready for AlchemyJS and cloud SDK clients).
 */
import { createHash } from "node:crypto";
import http from "node:http";
import type { Writable } from "node:stream";
import { resolveJsonPointer } from "./digest.ts";
import type { Destination } from "./types.ts";
import { Reason, Refusal } from "./errors.ts";

/**
 * Exact forbidden credential headers blocked by `forge-broker` (`daemon/broker/src/lib.rs:42-48`).
 * Stripped case-insensitively before any request reaches the broker socket.
 */
export const CREDENTIAL_HEADERS = [
  "authorization",
  "proxy-authorization",
  "private-token",
  "x-apikey",
  "x-api-key",
] as const;

const CREDENTIAL_HEADER_SET = new Set<string>(CREDENTIAL_HEADERS);

/** Chunk size used when streaming request bodies over 1 MiB to the broker socket. */
export const BROKER_STREAM_CHUNK_BYTES = 1024 * 1024;

/**
 * Strips all five `forge-broker` `CREDENTIAL_HEADERS` case-insensitively, plus any
 * client-specific auth headers (e.g. `x-goog-api-key`) provided in `extraStripHeaders`.
 */
export function stripCredentialHeaders(
  headers: Array<[string, string]> | Record<string, string>,
  extraStripHeaders?: Iterable<string>,
): Array<[string, string]> {
  const extra = new Set<string>();
  if (extraStripHeaders) {
    for (const h of extraStripHeaders) {
      const lower = h.trim().toLowerCase();
      if (lower) extra.add(lower);
    }
  }
  const entries = Array.isArray(headers) ? headers : Object.entries(headers);
  const out: Array<[string, string]> = [];
  for (const [k, v] of entries) {
    const lower = k.toLowerCase();
    if (CREDENTIAL_HEADER_SET.has(lower) || extra.has(lower)) continue;
    out.push([k, v]);
  }
  return out;
}

export interface HttpRequestOptions {
  method: string;
  /** Path and query relative to the destination base, e.g. `/v1/machines?label=a=b`. */
  path: string;
  headers?: Array<[string, string]> | Record<string, string>;
  body?: Uint8Array | string | AsyncIterable<Uint8Array>;
  /** JSON convenience payload; sets `Content-Type: application/json` when provided. */
  json?: unknown;
  /** Overall exchange timeout in milliseconds (default 30_000). */
  timeoutMs?: number;
  /** Maximum response body bytes read into memory (default 4 MiB). */
  limit?: number;
  /** Optional scoped transfer handle for Unix `deps.http` destinations (default `"in_memory"`). */
  transfer?: WireTransferSpec;
  signal?: AbortSignal;
}

export interface HttpResponse {
  status: number;
  headers: Array<[string, string]>;
  body: Uint8Array;
  header(name: string): string | undefined;
  text(): string;
  json<T = unknown>(): T;
}

export class NetError extends Error {
  readonly kind: "timeout" | "io" | "spawn";
  readonly program: string;
  readonly timeoutMs?: number;
  /** True when request bytes had already started leaving the process before the failure. */
  readonly bytesSent: boolean;
  /** Structured transport fault subtype when known (for example `body_limit`). */
  readonly code?: "body_limit";
  /** Configured byte cap when `code === "body_limit"`. */
  readonly limitBytes?: number;

  constructor(
    kind: "timeout" | "io" | "spawn",
    program: string,
    message: string,
    timeoutMs?: number,
    bytesSent = false,
    code?: "body_limit",
    limitBytes?: number,
  ) {
    super(message);
    this.name = "NetError";
    this.kind = kind;
    this.program = program;
    this.timeoutMs = timeoutMs;
    this.bytesSent = bytesSent;
    this.code = code;
    this.limitBytes = limitBytes;
  }
}

export interface StreamRequestOptions {
  method: string;
  /** Path and query relative to the destination base, e.g. `/v1/files/download`. */
  path: string;
  headers?: Array<[string, string]> | Record<string, string>;
  body?: Uint8Array | string | AsyncIterable<Uint8Array>;
  /** Optional explicit Content-Length when streaming a known-size `AsyncIterable<Uint8Array>`. */
  contentLength?: number;
  /** Header/connect timeout in milliseconds (default 30_000). */
  timeoutMs?: number;
  /** Maximum idle gap between consecutive response chunks in milliseconds (default 60_000). */
  idleTimeoutMs?: number;
  /** Optional hard response byte ceiling (`NetError` with `code: "body_limit"` when exceeded). */
  maxResponseBytes?: number;
  signal?: AbortSignal;
}

export interface StreamHttpResponse {
  readonly status: number;
  readonly headers: Array<[string, string]>;
  header(name: string): string | undefined;
  /** Live backpressured response body stream. */
  readonly body: AsyncIterable<Uint8Array>;
  /** Total response body bytes yielded so far. */
  bytesRead(): number;
  /** Immediately destroys the underlying broker socket connection. */
  abort(): void;
}

export interface DownloadIntoOptions extends StreamRequestOptions {
  /** Optional lowercase/uppercase hex SHA-256 verified before returning. */
  expectedSha256?: string;
  /** When true and `sink` is a Node `Writable`, ends `sink` after flushing all chunks. */
  endSink?: boolean;
}

export interface StreamTransferResult {
  readonly status: number;
  readonly headers: Array<[string, string]>;
  header(name: string): string | undefined;
  readonly bytes: number;
  readonly sha256: string;
}

export interface UploadFromOptions extends Omit<StreamRequestOptions, "body" | "maxResponseBytes" | "idleTimeoutMs"> {
  /** Streaming request payload (such as a `fs.ReadStream` or `AsyncIterable<Uint8Array>`). */
  source: AsyncIterable<Uint8Array>;
  /** Buffered response body limit in bytes (default 4 MiB). */
  responseLimit?: number;
}

export type WireTransferSpec =
  | "in_memory"
  | { upload: string }
  | { download: string }
  | { upload_range: { handle: string; offset: number; len: number } }
  | { download_bounded: { handle: string; max_bytes?: number; expected_sha256?: string } };

export type UnixRpcSender = (request: {
  socket: string;
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body?: Uint8Array;
  timeoutMs: number;
  limit: number;
  transfer: WireTransferSpec;
}) => Promise<HttpResponse>;

interface HttpsRule {
  base: string;
  methods: Set<string>;
  paths: string[];
}

function makeResponse(status: number, headers: Array<[string, string]>, body: Uint8Array): HttpResponse {
  return {
    status,
    headers,
    body,
    header(name: string): string | undefined {
      const lower = name.toLowerCase();
      for (const [k, v] of headers) {
        if (k.toLowerCase() === lower) return v;
      }
      return undefined;
    },
    text(): string {
      return Buffer.from(body).toString("utf8");
    },
    json<T = unknown>(): T {
      return JSON.parse(Buffer.from(body).toString("utf8")) as T;
    },
  };
}

function normalizeHeaders(
  input?: Array<[string, string]> | Record<string, string>,
): Array<[string, string]> {
  if (!input) return [];
  if (Array.isArray(input)) {
    return input.map(([k, v]) => [k, v]);
  }
  return Object.entries(input);
}

function isAsyncIterableBytes(value: unknown): value is AsyncIterable<Uint8Array> {
  return (
    value !== null &&
    typeof value === "object" &&
    !(value instanceof Uint8Array) &&
    Symbol.asyncIterator in (value as Record<PropertyKey, unknown>)
  );
}

/** Sends one HTTP/1.1 request over the broker's Unix domain socket (streaming bodies > 1 MiB in parts). */
export async function sendOverBrokerSocket(
  socketPath: string,
  destination: string,
  path: string,
  opts: {
    method: string;
    headers: Array<[string, string]>;
    body?: Uint8Array | AsyncIterable<Uint8Array>;
    timeoutMs: number;
    limit: number;
    signal?: AbortSignal;
  },
): Promise<HttpResponse> {
  if (opts.signal?.aborted) {
    throw new NetError("io", "sw-broker", "the request was cancelled", undefined, false);
  }

  return await new Promise<HttpResponse>((resolve, reject) => {
    let settled = false;
    let bytesSent = false;

    const finish = (err: Error | null, res?: HttpResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (opts.signal) {
        opts.signal.removeEventListener("abort", onAbort);
      }
      if (err) reject(err);
      else resolve(res!);
    };

    const reqHeaders: Record<string, string | string[]> = {
      host: "broker",
    };
    for (const [k, v] of opts.headers) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "transfer-encoding") continue;
      const existing = reqHeaders[lower];
      if (existing === undefined) {
        reqHeaders[lower] = v;
      } else if (Array.isArray(existing)) {
        existing.push(v);
      } else {
        reqHeaders[lower] = [existing, v];
      }
    }

    const isStreamBody = isAsyncIterableBytes(opts.body);
    const bodyBuf = !isStreamBody && opts.body instanceof Uint8Array ? Buffer.from(opts.body) : undefined;
    if (bodyBuf !== undefined) {
      reqHeaders["content-length"] = String(bodyBuf.byteLength);
    }

    const req = http.request(
      {
        socketPath,
        method: opts.method.toUpperCase(),
        path: `/${destination}${path}`,
        headers: reqHeaders,
        agent: false,
      },
      (res) => {
        bytesSent = true;
        const status = res.statusCode ?? 0;
        const headers: Array<[string, string]> = [];
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          const name = res.rawHeaders[i];
          const val = res.rawHeaders[i + 1];
          if (name !== undefined && val !== undefined) {
            headers.push([name.toLowerCase(), val]);
          }
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        res.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > opts.limit) {
            truncated = true;
            // Settle before destroying the request so a synchronous `aborted` event
            // never masks the typed body-limit error as an opaque broker abort.
            finish(
              new NetError(
                "io",
                "sw-broker",
                `the answer's body exceeded the ${opts.limit}-byte limit`,
                undefined,
                bytesSent,
                "body_limit",
                opts.limit,
              ),
            );
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          if (truncated) return;
          if (!res.complete) {
            finish(
              new NetError(
                "io",
                "sw-broker",
                "the broker closed the connection mid-body",
                undefined,
                bytesSent,
              ),
            );
            return;
          }
          finish(null, makeResponse(status, headers, new Uint8Array(Buffer.concat(chunks))));
        });

        res.on("aborted", () => {
          if (truncated) return;
          finish(
            new NetError(
              "io",
              "sw-broker",
              "the broker aborted the response",
              undefined,
              bytesSent,
            ),
          );
        });

        res.on("error", (err) => {
          finish(
            new NetError(
              "io",
              "sw-broker",
              `the answer's body: ${err.message}`,
              undefined,
              bytesSent,
            ),
          );
        });
      },
    );

    req.on("socket", (socket) => {
      socket.once("connect", () => {
        bytesSent = true;
      });
    });

    const onAbort = () => {
      req.destroy();
      finish(new NetError("io", "sw-broker", "the request was cancelled", undefined, bytesSent));
    };
    if (opts.signal) {
      opts.signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      req.destroy();
      finish(
        new NetError(
          "timeout",
          "sw-broker",
          `the broker did not answer within ${opts.timeoutMs}ms`,
          opts.timeoutMs,
          bytesSent,
        ),
      );
    }, opts.timeoutMs);

    req.on("error", (err) => {
      finish(
        new NetError(
          "io",
          "sw-broker",
          `the broker's socket ${socketPath}: ${err.message}`,
          undefined,
          bytesSent,
        ),
      );
    });

    const writeChunk = (chunk: Buffer): Promise<void> =>
      new Promise<void>((resWrite, rejWrite) => {
        if (settled || req.destroyed) {
          resWrite();
          return;
        }
        bytesSent = true;
        let done = false;
        const finishWrite = (err?: Error) => {
          if (done) return;
          done = true;
          req.off("drain", onDrain);
          req.off("close", onClose);
          req.off("error", onErr);
          if (err) rejWrite(err);
          else resWrite();
        };
        const onDrain = () => finishWrite();
        const onClose = () => finishWrite();
        const onErr = (err: Error) => finishWrite(err);
        const ok = req.write(chunk, (err) => {
          if (err) finishWrite(err);
        });
        if (ok) {
          finishWrite();
        } else {
          req.once("drain", onDrain);
          req.once("close", onClose);
          req.once("error", onErr);
        }
      });

    if (isStreamBody) {
      const iterable = opts.body as AsyncIterable<Uint8Array>;
      void (async () => {
        try {
          for await (const rawChunk of iterable) {
            if (settled || opts.signal?.aborted) return;
            const buf = Buffer.from(rawChunk);
            for (let offset = 0; offset < buf.byteLength; offset += BROKER_STREAM_CHUNK_BYTES) {
              const slice = buf.subarray(offset, offset + BROKER_STREAM_CHUNK_BYTES);
              await writeChunk(slice);
            }
          }
          if (!settled && !req.destroyed) {
            bytesSent = true;
            req.end();
          }
        } catch (err) {
          req.destroy();
          finish(
            new NetError(
              "io",
              "sw-broker",
              `streaming request body failed: ${err instanceof Error ? err.message : String(err)}`,
              undefined,
              bytesSent,
            ),
          );
        }
      })();
    } else if (bodyBuf !== undefined && bodyBuf.byteLength > BROKER_STREAM_CHUNK_BYTES) {
      void (async () => {
        try {
          for (let offset = 0; offset < bodyBuf.byteLength; offset += BROKER_STREAM_CHUNK_BYTES) {
            if (settled || opts.signal?.aborted) return;
            await writeChunk(bodyBuf.subarray(offset, offset + BROKER_STREAM_CHUNK_BYTES));
          }
          if (!settled && !req.destroyed) {
            bytesSent = true;
            req.end();
          }
        } catch (err) {
          req.destroy();
          finish(
            new NetError(
              "io",
              "sw-broker",
              `writing large request body failed: ${err instanceof Error ? err.message : String(err)}`,
              undefined,
              bytesSent,
            ),
          );
        }
      })();
    } else {
      if (bodyBuf !== undefined && bodyBuf.byteLength > 0) {
        bytesSent = true;
        req.write(bodyBuf);
      }
      req.end();
    }
  });
}

function headerLookup(headers: Array<[string, string]>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of headers) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

/**
 * Opens a streaming HTTP/1.1 exchange over the broker Unix domain socket without buffering
 * the response body in memory. Preserves natural Node stream backpressure in both directions,
 * enforces optional `maxResponseBytes` and `idleTimeoutMs`, and rejects truncated or revoked
 * streams instead of returning silent EOF.
 */
export async function requestStreamOverBrokerSocket(
  socketPath: string,
  destination: string,
  path: string,
  opts: {
    method: string;
    headers: Array<[string, string]>;
    body?: Uint8Array | AsyncIterable<Uint8Array>;
    contentLength?: number;
    timeoutMs: number;
    idleTimeoutMs?: number;
    maxResponseBytes?: number;
    signal?: AbortSignal;
  },
): Promise<StreamHttpResponse> {
  if (opts.signal?.aborted) {
    throw new NetError("io", "sw-broker", "the request was cancelled", undefined, false);
  }

  return await new Promise<StreamHttpResponse>((resolve, reject) => {
    let headerSettled = false;
    let bytesSent = false;

    const reqHeaders: Record<string, string | string[]> = {
      host: "broker",
      // Keep the server from closing the Unix socket immediately on res.end() while a slow
      // consumer is still draining buffered bytes (triggers ECONNRESET on Darwin/Bun); the
      // dedicated non-pooled socket is destroyed by the client once the stream finishes.
      connection: "keep-alive",
    };
    for (const [k, v] of opts.headers) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "transfer-encoding") continue;
      const existing = reqHeaders[lower];
      if (existing === undefined) {
        reqHeaders[lower] = v;
      } else if (Array.isArray(existing)) {
        existing.push(v);
      } else {
        reqHeaders[lower] = [existing, v];
      }
    }

    const isStreamBody = isAsyncIterableBytes(opts.body);
    const bodyBuf = !isStreamBody && opts.body instanceof Uint8Array ? Buffer.from(opts.body) : undefined;
    if (bodyBuf !== undefined) {
      reqHeaders["content-length"] = String(bodyBuf.byteLength);
    } else if (opts.contentLength !== undefined && Number.isFinite(opts.contentLength) && opts.contentLength >= 0) {
      reqHeaders["content-length"] = String(Math.trunc(opts.contentLength));
    }

    const settleHeader = (err: Error | null, res?: StreamHttpResponse) => {
      if (headerSettled) return;
      headerSettled = true;
      clearTimeout(headerTimer);
      if (opts.signal) {
        opts.signal.removeEventListener("abort", onHeaderAbort);
      }
      if (err) reject(err);
      else resolve(res!);
    };

    const req = http.request(
      {
        socketPath,
        method: opts.method.toUpperCase(),
        path: `/${destination}${path}`,
        headers: reqHeaders,
        agent: false,
      },
      (res) => {
        bytesSent = true;
        const status = res.statusCode ?? 0;
        const headers: Array<[string, string]> = [];
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          const name = res.rawHeaders[i];
          const val = res.rawHeaders[i + 1];
          if (name !== undefined && val !== undefined) {
            headers.push([name.toLowerCase(), val]);
          }
        }
        // Pause immediately until the consumer starts iterating so backpressure starts at byte 0.
        res.pause();

        let totalBytes = 0;
        let consumed = false;
        let streamAborted = false;
        let abortedByBroker = false;
        res.once("aborted", () => {
          abortedByBroker = true;
        });

        const idleTimeoutMs = opts.idleTimeoutMs ?? 60_000;
        const maxBytes = opts.maxResponseBytes;

        const abortStream = () => {
          streamAborted = true;
          req.destroy();
          res.destroy();
        };

        const bodyIterable: AsyncIterable<Uint8Array> = {
          async *[Symbol.asyncIterator]() {
            if (consumed) {
              throw new NetError("io", "sw-broker", "response stream body was already consumed", undefined, true);
            }
            consumed = true;

            const onStreamAbort = () => {
              abortStream();
            };
            if (opts.signal) {
              if (opts.signal.aborted) {
                abortStream();
                throw new NetError("io", "sw-broker", "the request was cancelled", undefined, true);
              }
              opts.signal.addEventListener("abort", onStreamAbort, { once: true });
            }

            const iter = res[Symbol.asyncIterator]();
            let reachedEof = false;
            try {
              while (true) {
                let idleTimer: ReturnType<typeof setTimeout> | undefined;
                let timedOut = false;
                const nextPromise = iter.next();
                let step: IteratorResult<Buffer | Uint8Array>;
                try {
                  step =
                    idleTimeoutMs > 0
                      ? await Promise.race([
                          nextPromise,
                          new Promise<never>((_, rejIdle) => {
                            idleTimer = setTimeout(() => {
                              timedOut = true;
                              abortStream();
                              rejIdle(
                                new NetError(
                                  "timeout",
                                  "sw-broker",
                                  `the broker stream was idle for more than ${idleTimeoutMs}ms`,
                                  idleTimeoutMs,
                                  true,
                                ),
                              );
                            }, idleTimeoutMs);
                          }),
                        ])
                      : await nextPromise;
                } finally {
                  if (idleTimer !== undefined) clearTimeout(idleTimer);
                }
                if (timedOut) break;
                if (step.done) {
                  reachedEof = true;
                  break;
                }
                const raw = step.value as Buffer | Uint8Array;
                const chunk = raw instanceof Uint8Array ? raw : Buffer.from(raw);
                const nextTotal = totalBytes + chunk.byteLength;
                if (maxBytes !== undefined && nextTotal > maxBytes) {
                  abortStream();
                  throw new NetError(
                    "io",
                    "sw-broker",
                    `the answer's body exceeded the ${maxBytes}-byte limit`,
                    undefined,
                    true,
                    "body_limit",
                    maxBytes,
                  );
                }
                totalBytes = nextTotal;
                yield chunk;
              }
              if (opts.signal?.aborted) {
                throw new NetError("io", "sw-broker", "the request was cancelled", undefined, true);
              }
              if (!streamAborted && (abortedByBroker || !res.complete)) {
                throw new NetError(
                  "io",
                  "sw-broker",
                  "the broker closed the connection mid-body",
                  undefined,
                  true,
                );
              }
            } catch (err) {
              if (err instanceof NetError) throw err;
              if (opts.signal?.aborted) {
                throw new NetError("io", "sw-broker", "the request was cancelled", undefined, true);
              }
              throw new NetError(
                "io",
                "sw-broker",
                `the answer's body: ${err instanceof Error ? err.message : String(err)}`,
                undefined,
                true,
              );
            } finally {
              if (opts.signal) {
                opts.signal.removeEventListener("abort", onStreamAbort);
              }
              if (!reachedEof) {
                abortStream();
                if (typeof iter.return === "function") {
                  void iter.return().catch(() => {});
                }
              } else {
                req.destroy();
              }
            }
          },
        };

        settleHeader(null, {
          status,
          headers,
          header(name: string): string | undefined {
            return headerLookup(headers, name);
          },
          body: bodyIterable,
          bytesRead(): number {
            return totalBytes;
          },
          abort: abortStream,
        });
      },
    );

    req.on("socket", (socket) => {
      socket.once("connect", () => {
        bytesSent = true;
      });
    });

    const onHeaderAbort = () => {
      req.destroy();
      settleHeader(new NetError("io", "sw-broker", "the request was cancelled", undefined, bytesSent));
    };
    if (opts.signal) {
      opts.signal.addEventListener("abort", onHeaderAbort, { once: true });
    }

    const headerTimer = setTimeout(() => {
      req.destroy();
      settleHeader(
        new NetError(
          "timeout",
          "sw-broker",
          `the broker did not answer within ${opts.timeoutMs}ms`,
          opts.timeoutMs,
          bytesSent,
        ),
      );
    }, opts.timeoutMs);

    req.on("error", (err) => {
      settleHeader(
        new NetError(
          "io",
          "sw-broker",
          `the broker's socket ${socketPath}: ${err.message}`,
          undefined,
          bytesSent,
        ),
      );
    });

    const writeChunk = (chunk: Buffer): Promise<void> =>
      new Promise<void>((resWrite, rejWrite) => {
        if (req.destroyed) {
          resWrite();
          return;
        }
        bytesSent = true;
        let done = false;
        const finishWrite = (err?: Error) => {
          if (done) return;
          done = true;
          req.off("drain", onDrain);
          req.off("close", onClose);
          req.off("error", onErr);
          if (err) rejWrite(err);
          else resWrite();
        };
        const onDrain = () => finishWrite();
        const onClose = () => finishWrite();
        const onErr = (err: Error) => finishWrite(err);
        const ok = req.write(chunk, (err) => {
          if (err) finishWrite(err);
        });
        if (ok) finishWrite();
        else {
          req.once("drain", onDrain);
          req.once("close", onClose);
          req.once("error", onErr);
        }
      });

    if (isStreamBody) {
      const iterable = opts.body as AsyncIterable<Uint8Array>;
      void (async () => {
        try {
          for await (const rawChunk of iterable) {
            if (req.destroyed || opts.signal?.aborted) return;
            const buf = Buffer.from(rawChunk);
            for (let offset = 0; offset < buf.byteLength; offset += BROKER_STREAM_CHUNK_BYTES) {
              if (req.destroyed || opts.signal?.aborted) return;
              await writeChunk(buf.subarray(offset, offset + BROKER_STREAM_CHUNK_BYTES));
            }
          }
          if (!req.destroyed) {
            bytesSent = true;
            req.end();
          }
        } catch (err) {
          req.destroy();
          settleHeader(
            new NetError(
              "io",
              "sw-broker",
              `streaming request body failed: ${err instanceof Error ? err.message : String(err)}`,
              undefined,
              bytesSent,
            ),
          );
        }
      })();
    } else if (bodyBuf !== undefined && bodyBuf.byteLength > BROKER_STREAM_CHUNK_BYTES) {
      void (async () => {
        try {
          for (let offset = 0; offset < bodyBuf.byteLength; offset += BROKER_STREAM_CHUNK_BYTES) {
            if (req.destroyed || opts.signal?.aborted) return;
            await writeChunk(bodyBuf.subarray(offset, offset + BROKER_STREAM_CHUNK_BYTES));
          }
          if (!req.destroyed) {
            bytesSent = true;
            req.end();
          }
        } catch (err) {
          req.destroy();
          settleHeader(
            new NetError(
              "io",
              "sw-broker",
              `writing large request body failed: ${err instanceof Error ? err.message : String(err)}`,
              undefined,
              bytesSent,
            ),
          );
        }
      })();
    } else {
      if (bodyBuf !== undefined && bodyBuf.byteLength > 0) {
        bytesSent = true;
        req.write(bodyBuf);
      }
      req.end();
    }
  });
}

function armSingleErrorSwallow(sink: Writable): void {
  if (sink.listenerCount("error") === 0) {
    sink.once("error", () => {});
  }
}

async function writeToWritable(sink: Writable, chunk: Uint8Array): Promise<void> {
  if (sink.destroyed || sink.writableEnded) {
    throw new Error("destination sink is already closed");
  }
  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let cbDone = false;
    let drainDone = false;
    let errorEventSeen = false;
    const settle = (err?: Error | null) => {
      if (settled) return;
      settled = true;
      sink.off("drain", onDrain);
      sink.off("error", onError);
      sink.off("close", onClose);
      if (err) {
        if (!errorEventSeen) {
          armSingleErrorSwallow(sink);
        }
        reject(err);
      } else {
        resolve();
      }
    };
    const maybeComplete = () => {
      if (cbDone && drainDone) {
        settle();
      }
    };
    const onDrain = () => {
      drainDone = true;
      maybeComplete();
    };
    const onError = (err: Error) => {
      errorEventSeen = true;
      settle(err);
    };
    const onClose = () => {
      if (!cbDone || !drainDone) {
        settle(new Error("destination sink closed before write completed"));
      }
    };
    sink.once("error", onError);
    sink.once("close", onClose);
    const ok = sink.write(chunk, (err) => {
      if (err) {
        settle(err);
        return;
      }
      cbDone = true;
      maybeComplete();
    });
    if (ok) {
      drainDone = true;
      maybeComplete();
    } else {
      sink.once("drain", onDrain);
    }
  });
}

/**
 * The provider's sole outbound network handle. Enforces declared destinations,
 * methods, and path prefixes before any request leaves the process.
 */
export class Net {
  private readonly unixSockets = new Map<string, string>();
  private readonly httpsRules = new Map<string, HttpsRule>();
  private readonly getBroker: () => string | undefined;
  private readonly unixRpc?: UnixRpcSender;

  constructor(
    destinations: Destination[],
    configuration: unknown,
    getBroker: () => string | undefined,
    unixRpc?: UnixRpcSender,
  ) {
    this.getBroker = getBroker;
    this.unixRpc = unixRpc;
    for (const dest of destinations) {
      if (dest.kind === "unix") {
        const val = resolveJsonPointer(configuration, dest.pointer);
        const socketPath = typeof val === "string" ? val : dest.default;
        if (socketPath) {
          this.unixSockets.set(dest.name, socketPath);
        }
      } else {
        this.httpsRules.set(dest.name, {
          base: dest.base.replace(/\/+$/, ""),
          methods: new Set((dest.methods ?? []).map((m) => m.toUpperCase())),
          paths: dest.paths ?? [],
        });
      }
    }
  }

  /** Returns the declared HTTPS rule for `destination`, if any. */
  getHttpsRule(destination: string): Readonly<HttpsRule> | undefined {
    return this.httpsRules.get(destination);
  }

  /** Lists all declared HTTPS destination names and their base URLs. */
  listHttpsDestinations(): Array<{ name: string; base: string }> {
    const out: Array<{ name: string; base: string }> = [];
    for (const [name, rule] of this.httpsRules) {
      out.push({ name, base: rule.base });
    }
    return out;
  }

  private resolveHttpsBroker(
    destination: string,
    method: string,
    path: string,
  ): { brokerSocket: string; normalizedPath: string } | undefined {
    const httpsRule = this.httpsRules.get(destination);
    if (!httpsRule) return undefined;
    if (httpsRule.methods.size > 0 && !httpsRule.methods.has(method)) {
      throw new NetError(
        "io",
        "forge-sdk",
        `the kind declares ${method} for no request to ${destination}`,
      );
    }
    const bare = path.split(/[?#]/, 1)[0] ?? "";
    if (httpsRule.paths.length > 0 && !httpsRule.paths.some((p) => bare.startsWith(p))) {
      throw new NetError(
        "io",
        "forge-sdk",
        `the kind declares no path of ${destination} under which ${bare} falls`,
      );
    }
    const brokerSocket = this.getBroker();
    if (!brokerSocket) {
      throw new NetError(
        "io",
        "forge-sdk",
        "the host named no broker socket, so the process reaches no HTTPS destination",
      );
    }
    return { brokerSocket, normalizedPath: path };
  }

  /** Sends an HTTP request to a declared HTTPS or Unix destination (buffered up to `limit`, default 4 MiB). */
  async http(destination: string, options: HttpRequestOptions): Promise<HttpResponse> {
    const method = options.method.toUpperCase();
    const headers = normalizeHeaders(options.headers);
    let body: Uint8Array | AsyncIterable<Uint8Array> | undefined;
    if (options.json !== undefined) {
      body = Buffer.from(JSON.stringify(options.json), "utf8");
      if (!headers.some(([k]) => k.toLowerCase() === "content-type")) {
        headers.push(["Content-Type", "application/json"]);
      }
    } else if (typeof options.body === "string") {
      body = Buffer.from(options.body, "utf8");
    } else if (options.body instanceof Uint8Array || isAsyncIterableBytes(options.body)) {
      body = options.body;
    }

    const timeoutMs = options.timeoutMs ?? 30_000;
    const limit = options.limit ?? 4 * 1024 * 1024;
    const path = options.path.startsWith("/") ? options.path : `/${options.path}`;

    const resolvedHttps = this.resolveHttpsBroker(destination, method, path);
    if (resolvedHttps) {
      if (options.transfer !== undefined && options.transfer !== "in_memory") {
        throw new NetError(
          "io",
          "forge-sdk",
          "scoped transfer handles are only supported on Unix deps.http destinations; use requestStream/downloadInto/uploadFrom for HTTPS",
          undefined,
          false,
        );
      }
      return await sendOverBrokerSocket(resolvedHttps.brokerSocket, destination, resolvedHttps.normalizedPath, {
        method,
        headers,
        body,
        timeoutMs,
        limit,
        signal: options.signal,
      });
    }

    const socket = this.unixSockets.get(destination);
    if (!socket) {
      throw new NetError("io", "forge-sdk", `the kind declares no destination ${destination}`);
    }
    if (!this.unixRpc) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        "the process was given no client for Unix sockets",
      );
    }
    let bufferedBody: Uint8Array | undefined;
    if (body instanceof Uint8Array) {
      bufferedBody = body;
    } else if (isAsyncIterableBytes(body)) {
      throw new NetError(
        "io",
        "forge-sdk",
        "streaming AsyncIterable request bodies are not supported on Unix deps.http; pass a bounded Uint8Array or use scoped transfer handles",
        undefined,
        false,
      );
    }
    return await this.unixRpc({
      socket,
      method,
      path,
      headers,
      body: bufferedBody,
      timeoutMs,
      limit,
      transfer: options.transfer ?? "in_memory",
    });
  }

  /**
   * Opens a streaming HTTP exchange to a declared HTTPS destination over `sw-broker`
   * without buffering the response body in memory.
   */
  async requestStream(
    destination: string,
    options: StreamRequestOptions,
  ): Promise<StreamHttpResponse> {
    const rawTransfer = (options as { transfer?: unknown }).transfer;
    if (rawTransfer !== undefined && rawTransfer !== "in_memory") {
      throw new NetError(
        "io",
        "forge-sdk",
        "scoped transfer handles are not supported on HTTPS streaming methods",
        undefined,
        false,
      );
    }
    const method = options.method.toUpperCase();
    const headers = normalizeHeaders(options.headers);
    let body: Uint8Array | AsyncIterable<Uint8Array> | undefined;
    if (typeof options.body === "string") {
      body = Buffer.from(options.body, "utf8");
    } else if (options.body instanceof Uint8Array || isAsyncIterableBytes(options.body)) {
      body = options.body;
    }
    const timeoutMs = options.timeoutMs ?? 30_000;
    const path = options.path.startsWith("/") ? options.path : `/${options.path}`;
    const resolvedHttps = this.resolveHttpsBroker(destination, method, path);
    if (!resolvedHttps) {
      throw new NetError(
        "io",
        "forge-sdk",
        `the kind declares no HTTPS destination ${destination} for streaming`,
      );
    }
    return await requestStreamOverBrokerSocket(
      resolvedHttps.brokerSocket,
      destination,
      resolvedHttps.normalizedPath,
      {
        method,
        headers,
        body,
        contentLength: options.contentLength,
        timeoutMs,
        idleTimeoutMs: options.idleTimeoutMs,
        maxResponseBytes: options.maxResponseBytes,
        signal: options.signal,
      },
    );
  }

  /**
   * Streams a response body from a declared HTTPS destination directly into `sink`
   * (Node `Writable` with `drain` backpressure, or an async chunk callback), computing
   * incremental SHA-256 and verifying `expectedSha256` when supplied.
   */
  async downloadInto(
    destination: string,
    options: DownloadIntoOptions,
    sink: Writable | ((chunk: Uint8Array) => void | Promise<void>),
  ): Promise<StreamTransferResult> {
    const response = await this.requestStream(destination, options);
    const hash = createHash("sha256");
    let bytes = 0;
    const isCallback = typeof sink === "function";
    try {
      for await (const chunk of response.body) {
        hash.update(chunk);
        bytes += chunk.byteLength;
        if (isCallback) {
          await sink(chunk);
        } else {
          await writeToWritable(sink, chunk);
        }
      }
      const sha256 = hash.digest("hex");
      if (
        options.expectedSha256 !== undefined &&
        sha256.toLowerCase() !== options.expectedSha256.toLowerCase()
      ) {
        throw new NetError(
          "io",
          "sw-broker",
          `SW_TRANSFER_INTEGRITY: downloaded sha256 ${sha256} did not match expected ${options.expectedSha256}`,
          undefined,
          true,
        );
      }
      if (!isCallback && options.endSink) {
        await new Promise<void>((resolve, reject) => {
          let settled = false;
          let errorEventSeen = false;
          const done = (err?: Error | null) => {
            if (settled) return;
            settled = true;
            sink.off("error", onEndErr);
            sink.off("close", onEndClose);
            if (err) {
              if (!errorEventSeen) {
                armSingleErrorSwallow(sink);
              }
              reject(err);
            } else {
              resolve();
            }
          };
          const onEndErr = (err: Error) => {
            errorEventSeen = true;
            done(err);
          };
          const onEndClose = () => {
            done(new Error("destination sink closed before finalization completed"));
          };
          sink.once("error", onEndErr);
          sink.once("close", onEndClose);
          sink.end((err?: Error | null) => done(err));
        });
      }
      return {
        status: response.status,
        headers: response.headers,
        header: response.header,
        bytes,
        sha256,
      };
    } catch (err) {
      response.abort();
      throw err;
    }
  }

  /**
   * Streams `options.source` to a declared HTTPS destination over `sw-broker` with
   * backpressure, returning the bounded metadata response (default 4 MiB cap).
   */
  async uploadFrom(destination: string, options: UploadFromOptions): Promise<HttpResponse> {
    const rawTransfer = (options as { transfer?: unknown }).transfer;
    if (rawTransfer !== undefined && rawTransfer !== "in_memory") {
      throw new NetError(
        "io",
        "forge-sdk",
        "scoped transfer handles are not supported on HTTPS streaming methods",
        undefined,
        false,
      );
    }
    const method = options.method.toUpperCase();
    const headers = normalizeHeaders(options.headers);
    const path = options.path.startsWith("/") ? options.path : `/${options.path}`;
    const resolvedHttps = this.resolveHttpsBroker(destination, method, path);
    if (!resolvedHttps) {
      throw new NetError(
        "io",
        "forge-sdk",
        `the kind declares no HTTPS destination ${destination} for streaming upload`,
      );
    }
    const responseLimit = options.responseLimit ?? 4 * 1024 * 1024;
    const stream = await requestStreamOverBrokerSocket(
      resolvedHttps.brokerSocket,
      destination,
      resolvedHttps.normalizedPath,
      {
        method,
        headers,
        body: options.source,
        contentLength: options.contentLength,
        timeoutMs: options.timeoutMs ?? 30_000,
        maxResponseBytes: responseLimit,
        signal: options.signal,
      },
    );
    const chunks: Buffer[] = [];
    for await (const chunk of stream.body) {
      chunks.push(Buffer.from(chunk));
    }
    return makeResponse(stream.status, stream.headers, new Uint8Array(Buffer.concat(chunks)));
  }

  /** Sends an HTTP request with optional `If-None-Match` and handles `304 Not Modified`. */
  async httpWithEtag(destination: string, options: EtagRequestOptions): Promise<EtagHttpResult> {
    return await fetchWithEtag(this, destination, options);
  }

  /**
   * Returns a Web `fetch`-compatible function bound to a declared HTTPS destination,
   * routing every request through the Forge broker Unix socket so AlchemyJS / SDK
   * clients work cleanly inside `--unshare-net` confinement without holding credentials.
   *
   * Strips all five `forge-broker` `CREDENTIAL_HEADERS` case-insensitively plus any
   * configured `extraStripHeaders` before the broker sees the request.
   */
  createBrokerFetch(
    destination: string,
    defaultTimeoutMsOrOpts: number | BrokerFetchOptions = 30_000,
  ): typeof fetch {
    const rule = this.httpsRules.get(destination);
    if (!rule) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `the kind declares no HTTPS destination ${destination}`,
      );
    }
    const opts: BrokerFetchOptions =
      typeof defaultTimeoutMsOrOpts === "number"
        ? { timeoutMs: defaultTimeoutMsOrOpts }
        : defaultTimeoutMsOrOpts;
    const defaultTimeoutMs = opts.timeoutMs ?? 30_000;
    const net = this;

    const brokerFetch = async (
      input: string | URL | Request,
      init?: RequestInit,
    ): Promise<Response> => {
      const effectiveBase = (opts.baseFromConfig ? opts.baseFromConfig() : rule.base).replace(
        /\/+$/,
        "",
      );
      const req =
        input instanceof Request
          ? input
          : new Request(
              typeof input === "string" && input.startsWith("/")
                ? `${effectiveBase}${input}`
                : input instanceof URL
                  ? input.toString()
                  : input,
              init,
            );
      const url = new URL(req.url);
      const baseUrl = new URL(effectiveBase);
      const allowedOrigins = new Set<string>([
        baseUrl.origin,
        new URL(rule.base).origin,
        ...(opts.allowedOrigins ?? []).map((o) => new URL(o).origin),
      ]);
      if (!allowedOrigins.has(url.origin)) {
        throw new NetError(
          "io",
          "forge-sdk",
          `refused broker fetch to ${url.origin}; destination ${destination} only allows ${[...allowedOrigins].join(", ")}`,
        );
      }
      const basePath = baseUrl.pathname.replace(/\/+$/, "");
      let relPath = url.pathname + url.search;
      if (basePath && relPath.startsWith(basePath)) {
        relPath = relPath.slice(basePath.length) || "/";
      }
      const rawHeaders: Array<[string, string]> = [];
      req.headers.forEach((value, key) => {
        rawHeaders.push([key, value]);
      });
      const headers = stripCredentialHeaders(rawHeaders, opts.extraStripHeaders);

      let body: Uint8Array | AsyncIterable<Uint8Array> | undefined;
      if (req.body !== null) {
        const reader = req.body.getReader();
        body = {
          async *[Symbol.asyncIterator]() {
            try {
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (value && value.byteLength > 0) yield value;
              }
            } finally {
              reader.releaseLock();
            }
          },
        };
      }
      const res = await net.http(destination, {
        method: req.method,
        path: relPath,
        headers,
        body,
        timeoutMs: defaultTimeoutMs,
        signal: init?.signal ?? req.signal,
      });
      const responseHeaders = new Headers();
      for (const [k, v] of res.headers) {
        responseHeaders.append(k, v);
      }
      return new Response(res.body as ConstructorParameters<typeof Response>[0], {
        status: res.status,
        headers: responseHeaders,
      });
    };
    return brokerFetch as typeof fetch;
  }
}

export interface BrokerFetchOptions {
  readonly timeoutMs?: number;
  /** Additional client-specific auth headers to strip alongside `CREDENTIAL_HEADERS`. */
  readonly extraStripHeaders?: readonly string[];
  /** Additional config-resolved allowed origins (for regional endpoints / `base_from_config`). */
  readonly allowedOrigins?: readonly string[];
  /** Optional config-resolved base URL overriding the static destination base. */
  readonly baseFromConfig?: () => string;
}

export interface EtagRequestOptions extends HttpRequestOptions {
  /** Previous entity tag sent via `If-None-Match` header. */
  ifNoneMatch?: string;
}

export type EtagHttpResult =
  | { notModified: true; status: 304; etag?: string; response: HttpResponse }
  | { notModified: false; status: number; etag?: string; response: HttpResponse };

/**
 * Performs an HTTP request via `net.http`, attaching `If-None-Match` when `ifNoneMatch`
 * is provided, and returning `{ notModified: true, status: 304, etag, response }` on HTTP 304.
 */
export async function fetchWithEtag(
  net: Pick<Net, "http">,
  destination: string,
  options: EtagRequestOptions,
): Promise<EtagHttpResult> {
  const headers = normalizeHeaders(options.headers);
  const tag = options.ifNoneMatch?.trim();
  if (tag && !headers.some(([k]) => k.toLowerCase() === "if-none-match")) {
    headers.push(["If-None-Match", tag]);
  }
  const response = await net.http(destination, {
    ...options,
    headers,
  });
  const responseEtag = response.header("etag")?.trim() || undefined;
  if (response.status === 304) {
    return {
      notModified: true,
      status: 304,
      etag: responseEtag ?? tag,
      response,
    };
  }
  return {
    notModified: false,
    status: response.status,
    etag: responseEtag,
    response,
  };
}

/** Alias exported for AlchemyJS and cloud SDK adapters. */
export function ForgeBrokerFetch(
  net: Net,
  destination: string,
  defaultTimeoutMsOrOpts?: number | BrokerFetchOptions,
): typeof fetch {
  return net.createBrokerFetch(destination, defaultTimeoutMsOrOpts);
}
