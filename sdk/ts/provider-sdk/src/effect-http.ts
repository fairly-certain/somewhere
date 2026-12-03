/**
 * Effect v4 `HttpClient` broker layer, `AttemptKeyFiberRef` (`cx.key`) idempotency injection,
 * distilled credential stubs, and write-retry suppression for `@somewhere/provider-sdk`.
 *
 * All outbound requests travel exclusively through `Net` (`forge-broker` Unix socket):
 * - Strips all 5 `forge-broker` `CREDENTIAL_HEADERS` plus client-specific auth headers
 *   (e.g. `x-goog-api-key`) case-insensitively before the broker sees the request.
 * - Maps request URLs to declared destinations (supporting static `rule.base`, `allowedOrigins`,
 *   and config-resolved `baseFromConfig` callbacks).
 * - Reads `cx.key` from `AttemptKeyFiberRef` (`withAttemptKey(cx.key, effect)`) and attaches
 *   `Idempotency-Key` (or deterministic GCE `?requestId=<uuid>`) on mutating HTTP methods
 *   (`POST`, `PUT`, `PATCH`, `DELETE`) even when generated `@distilled.cloud/*` methods omit one.
 * - Streams bodies > 1 MiB cleanly in parts and aborts immediately on Effect fiber interruption.
 * - Disables ALL write retries: a dropped connection or timeout after write bytes leave the
 *   process immediately fails with `OutcomeUnknown` so `lookup` reconciles it.
 */
import { createHash } from "node:crypto";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import type * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Stream from "effect/Stream";
import {
  Net,
  NetError,
  stripCredentialHeaders,
  type HttpResponse,
} from "./broker.ts";
import {
  OutcomeUnknown,
  parseCloudError,
  Reason,
  Refusal,
  type UpstreamErrorDetails,
} from "./errors.ts";
import { pollOperation, sleepAbortable, type PollOperationOptions } from "./helpers.ts";
import type { Action } from "./types.ts";

/** Placeholder credential passed to `@distilled.cloud/*` layers; stripped before `forge-broker`. */
export const BROKER_PLACEHOLDER_TOKEN = "sw-broker-injected";

/**
 * Fiber-scoped reference carrying the current Forge `cx.key` (`AttemptKey`) into the
 * Effect `HttpClient` broker layer for automatic write idempotency injection.
 */
export const AttemptKeyFiberRef = Context.Reference<string | undefined>(
  "forge/provider-sdk/AttemptKey",
  { defaultValue: () => undefined },
);

/**
 * Optional fiber-scoped reference naming the logical Forge `Action` (e.g. `"create"`, `"delete"`)
 * used when a dropped write surfaces `OutcomeUnknown`.
 */
export const AttemptActionFiberRef = Context.Reference<Action>(
  "forge/provider-sdk/AttemptAction",
  { defaultValue: () => "create" },
);

/** Scopes `AttemptKeyFiberRef` (and optional `action`) for an Effect fiber. */
export function withAttemptKey<A, E, R>(
  key: string,
  effect: Effect.Effect<A, E, R>,
  action?: Action,
): Effect.Effect<A, E, R> {
  const withKey = Effect.provideService(effect, AttemptKeyFiberRef, key);
  return action !== undefined ? Effect.provideService(withKey, AttemptActionFiberRef, action) : withKey;
}

/** Returns true for HTTP methods that may mutate remote state (`POST`, `PUT`, `PATCH`, `DELETE`). */
export function isMutatingHttpMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "POST" || upper === "PUT" || upper === "PATCH" || upper === "DELETE";
}

/**
 * Derives a deterministic RFC 4122 v5-formatted UUID from `cx.key` suitable for GCP
 * Compute Engine's `?requestId=<uuid>` idempotency query parameter.
 */
export function deterministicRequestId(key: string): string {
  const hash = createHash("sha256").update(`forge-gce-request-id:${key}`).digest();
  // Set RFC 4122 version (5) and variant (10xx) bits.
  hash[6] = ((hash[6] ?? 0) & 0x0f) | 0x50;
  hash[8] = ((hash[8] ?? 0) & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Extracts an embedded `OutcomeUnknown` from an Effect `HttpClientError` or cause chain. */
export function extractOutcomeUnknown(err: unknown): OutcomeUnknown | undefined {
  if (err instanceof OutcomeUnknown) return err;
  if (!err || typeof err !== "object") return undefined;
  const obj = err as Record<string, unknown>;
  if (obj.cause instanceof OutcomeUnknown) return obj.cause;
  const reason = obj.reason;
  if (reason && typeof reason === "object") {
    const r = reason as Record<string, unknown>;
    if (r.cause instanceof OutcomeUnknown) return r.cause;
  }
  return undefined;
}

export interface BrokerRouteBinding {
  readonly destination: string;
  /** Optional config-resolved base URL overriding the static destination base. */
  readonly baseFromConfig?: () => string;
  /** Optional additional allowed origins for this destination (e.g. regional endpoints). */
  readonly allowedOrigins?: readonly string[];
  /** Optional per-destination auth headers to strip alongside `CREDENTIAL_HEADERS`. */
  readonly stripHeaders?: readonly string[];
}

export interface ReadRetryOptions {
  /** Maximum attempts for idempotent `GET`/`HEAD` reads (default `1` = no retries unless opted in). */
  readonly maxAttempts?: number;
  /** Base delay in ms for full-jitter exponential backoff (default `100`). */
  readonly baseDelayMs?: number;
  /** Maximum delay in ms between retries (default `2_000`). */
  readonly maxDelayMs?: number;
  /** Total deadline in ms covering all read attempts (default `15_000`). */
  readonly deadlineMs?: number;
  /** Injectable RNG for deterministic retry tests. */
  readonly rng?: () => number;
}

export interface BrokerHttpClientOptions {
  /** Single declared HTTPS destination name (alternative to `routes`). */
  readonly destination?: string;
  /** Multi-destination route bindings (matches by origin/base). */
  readonly routes?: readonly BrokerRouteBinding[];
  /** Optional config-resolved base URL for `destination` (e.g. regional Daytona/Boat host). */
  readonly baseFromConfig?: () => string;
  /** Additional allowed origins for `destination`. */
  readonly allowedOrigins?: readonly string[];
  /** Additional client-specific auth headers to strip alongside `CREDENTIAL_HEADERS` (e.g. `x-goog-api-key`). */
  readonly stripHeaders?: readonly string[];
  /**
   * Idempotency injection mode for mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`):
   * - `"header"` (default): sets `Idempotency-Key: <cx.key>` (or `idempotencyHeaderName`)
   * - `"gce-request-id"`: sets `?requestId=<deterministicRequestId(cx.key)>`
   * - `"none"`: disables automatic injection
   */
  readonly idempotencyMode?: "header" | "gce-request-id" | "none";
  /** Header name used when `idempotencyMode === "header"` (default `"Idempotency-Key"`). */
  readonly idempotencyHeaderName?: string;
  /** Fallback attempt key if `AttemptKeyFiberRef` is not set on the calling fiber. */
  readonly defaultAttemptKey?: string;
  /** Default action name when a dropped write surfaces `OutcomeUnknown` (default `"create"`). */
  readonly defaultAction?: Action;
  /** Request timeout in ms (default `30_000`). */
  readonly timeoutMs?: number;
  /** Max response body size in bytes (default `4 MiB`). */
  readonly limit?: number;
  /** Optional bounded retry policy for idempotent `GET`/`HEAD` reads ONLY (mutating methods NEVER retry). */
  readonly readRetry?: ReadRetryOptions;
}

interface ResolvedRoute {
  readonly destination: string;
  readonly relPath: string;
  readonly extraStripHeaders: string[];
}

function resolveBrokerRoute(
  net: Net,
  url: URL,
  options: BrokerHttpClientOptions,
): ResolvedRoute {
  const candidates: BrokerRouteBinding[] = [];
  if (options.routes && options.routes.length > 0) {
    candidates.push(...options.routes);
  } else if (options.destination) {
    candidates.push({
      destination: options.destination,
      baseFromConfig: options.baseFromConfig,
      allowedOrigins: options.allowedOrigins,
      stripHeaders: options.stripHeaders,
    });
  } else {
    for (const d of net.listHttpsDestinations()) {
      candidates.push({ destination: d.name, stripHeaders: options.stripHeaders });
    }
  }

  for (const binding of candidates) {
    const rule = net.getHttpsRule(binding.destination);
    if (!rule) continue;
    const effectiveBase = (binding.baseFromConfig ? binding.baseFromConfig() : rule.base).replace(
      /\/+$/,
      "",
    );
    const baseUrl = new URL(effectiveBase);
    const allowed = new Set<string>([
      baseUrl.origin,
      new URL(rule.base).origin,
      ...(binding.allowedOrigins ?? []).map((o) => new URL(o).origin),
    ]);
    if (!allowed.has(url.origin)) continue;

    const basePath = baseUrl.pathname.replace(/\/+$/, "");
    let relPath = url.pathname + url.search;
    if (basePath && (url.pathname === basePath || url.pathname.startsWith(`${basePath}/`))) {
      const stripped = url.pathname.slice(basePath.length) || "/";
      relPath = stripped + url.search;
    }

    const extraStripHeaders = [
      ...(options.stripHeaders ?? []),
      ...(binding.stripHeaders ?? []),
    ];
    if (options.idempotencyMode === "gce-request-id") {
      extraStripHeaders.push("x-goog-api-key");
    }

    return {
      destination: binding.destination,
      relPath,
      extraStripHeaders,
    };
  }

  throw new Refusal(
    Reason.SW_PROVIDER_CONFIGURATION,
    `refused Effect HttpClient request to undeclared origin ${url.origin}; configure a matching broker destination`,
  );
}

function bodyFromHttpRequest(
  request: HttpClientRequest.HttpClientRequest,
): { body?: Uint8Array | AsyncIterable<Uint8Array>; contentType?: string } {
  const b = request.body;
  switch (b._tag) {
    case "Empty":
      return {};
    case "Uint8Array":
      return { body: b.body, contentType: b.contentType };
    case "Raw": {
      if (b.body instanceof Uint8Array) {
        return { body: b.body, contentType: b.contentType };
      }
      if (typeof b.body === "string") {
        return { body: Buffer.from(b.body, "utf8"), contentType: b.contentType };
      }
      if (b.body !== undefined && b.body !== null) {
        return {
          body: Buffer.from(JSON.stringify(b.body), "utf8"),
          contentType: b.contentType ?? "application/json",
        };
      }
      return {};
    }
    case "Stream":
      return {
        body: Stream.toAsyncIterable(b.stream as Stream.Stream<Uint8Array, unknown, never>),
        contentType: b.contentType,
      };
    case "FormData": {
      const tempRes = new Response(b.formData);
      const contentType = tempRes.headers.get("content-type") ?? undefined;
      const reader = tempRes.body?.getReader();
      if (!reader) return { contentType };
      const iterable: AsyncIterable<Uint8Array> = {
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
      return { body: iterable, contentType };
    }
  }
}

function isRetryableReadStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

/**
 * Gateway/proxy errors on mutating writes (`POST`, `PUT`, `PATCH`, `DELETE`) leave remote
 * side effects ambiguous (the upstream may have accepted the mutation before the proxy
 * returned 502/503/504), so they must surface `OutcomeUnknown` without retrying.
 */
function isAmbiguousWriteGatewayStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

function buildAmbiguousGatewayOutcomeUnknown(
  action: Action,
  method: string,
  relPath: string,
  res: HttpResponse,
): OutcomeUnknown {
  const parsed = parseCloudError(res);
  const upstream: UpstreamErrorDetails = {};
  if (parsed.status !== undefined) upstream.status = parsed.status;
  if (parsed.requestId !== undefined) upstream.requestId = parsed.requestId;
  if (Object.keys(parsed.quotaHeaders).length > 0) upstream.quotaHeaders = parsed.quotaHeaders;
  if (parsed.rawBody) upstream.body = parsed.rawBody;
  if (parsed.code !== undefined) upstream.code = parsed.code;

  const parts = [`${method} ${relPath} received ambiguous gateway status HTTP ${res.status}`];
  if (parsed.requestId) parts.push(`request_id=${parsed.requestId}`);
  const quotaKeys = Object.keys(parsed.quotaHeaders);
  if (quotaKeys.length > 0) {
    parts.push(`quota=[${quotaKeys.map((k) => `${k}=${parsed.quotaHeaders[k]}`).join(", ")}]`);
  }
  const bodySnippet = parsed.rawBody.trim();
  if (bodySnippet) parts.push(`body=${bodySnippet}`);

  return new OutcomeUnknown(action, parts.join(" | ")).withUpstream(upstream);
}

function toWebResponse(res: HttpResponse): Response {
  const responseHeaders = new Headers();
  for (const [k, v] of res.headers) {
    responseHeaders.append(k, v);
  }
  const body: ConstructorParameters<typeof Response>[0] =
    res.status === 204 || res.status === 205 || res.status === 304
      ? null
      : (res.body as ConstructorParameters<typeof Response>[0]);
  return new Response(body, {
    status: res.status,
    headers: responseHeaders,
  });
}

function appendGceRequestId(relPath: string, attemptKey: string): string {
  const qIdx = relPath.indexOf("?");
  const pathname = qIdx === -1 ? relPath : relPath.slice(0, qIdx);
  const query = qIdx === -1 ? "" : relPath.slice(qIdx + 1);
  const params = new URLSearchParams(query);
  if (!params.has("requestId")) {
    params.set("requestId", deterministicRequestId(attemptKey));
  }
  const encoded = params.toString();
  return encoded ? `${pathname}?${encoded}` : pathname;
}

/**
 * Constructs an Effect v4 `HttpClient.HttpClient` backed exclusively by Forge's `Net` broker.
 */
export function createBrokerHttpClient(
  net: Net,
  options: BrokerHttpClientOptions,
): HttpClient.HttpClient {
  const idempotencyMode = options.idempotencyMode ?? "header";
  const idempotencyHeaderName = options.idempotencyHeaderName ?? "Idempotency-Key";
  const defaultTimeoutMs = options.timeoutMs ?? 30_000;
  const limit = options.limit ?? 4 * 1024 * 1024;

  return HttpClient.make((request, url, signal, fiber) => {
    const method = request.method.toUpperCase();
    const isWrite = isMutatingHttpMethod(method);
    const attemptKey =
      Context.get(fiber.context, AttemptKeyFiberRef) ?? options.defaultAttemptKey;
    const action =
      Context.get(fiber.context, AttemptActionFiberRef) ?? options.defaultAction ?? "create";

    let route: ResolvedRoute;
    try {
      route = resolveBrokerRoute(net, url, options);
    } catch (err) {
      return Effect.fail(
        new HttpClientError.HttpClientError({
          reason: new HttpClientError.TransportError({
            request,
            cause: err,
            description: err instanceof Error ? err.message : String(err),
          }),
        }),
      );
    }

    let relPath = route.relPath;
    const rawHeaders: Array<[string, string]> = Object.entries(request.headers).map(([k, v]) => [
      k,
      String(v),
    ]);
    const headers = stripCredentialHeaders(rawHeaders, route.extraStripHeaders);

    if (isWrite && attemptKey) {
      if (idempotencyMode === "gce-request-id") {
        relPath = appendGceRequestId(relPath, attemptKey);
      } else if (idempotencyMode === "header") {
        const lowerTarget = idempotencyHeaderName.toLowerCase();
        if (!headers.some(([k]) => k.toLowerCase() === lowerTarget)) {
          headers.push([idempotencyHeaderName, attemptKey]);
        }
      }
    }

    const { body, contentType } = bodyFromHttpRequest(request);
    if (contentType && !headers.some(([k]) => k.toLowerCase() === "content-type")) {
      headers.push(["content-type", contentType]);
    }

    const maxReadAttempts =
      !isWrite && options.readRetry?.maxAttempts && options.readRetry.maxAttempts > 1
        ? options.readRetry.maxAttempts
        : 1;
    const readDeadline =
      !isWrite && options.readRetry?.deadlineMs
        ? Date.now() + options.readRetry.deadlineMs
        : undefined;

    return Effect.tryPromise({
      try: async () => {
        for (let attempt = 0; attempt < maxReadAttempts; attempt++) {
          const remainingMs =
            readDeadline !== undefined ? Math.max(1, readDeadline - Date.now()) : defaultTimeoutMs;
          const attemptTimeout = Math.min(defaultTimeoutMs, remainingMs);

          try {
            const res = await net.http(route.destination, {
              method,
              path: relPath,
              headers,
              body,
              timeoutMs: attemptTimeout,
              limit,
              signal,
            });

            if (isWrite && isAmbiguousWriteGatewayStatus(res.status)) {
              throw buildAmbiguousGatewayOutcomeUnknown(action, method, relPath, res);
            }

            if (
              !isWrite &&
              attempt + 1 < maxReadAttempts &&
              isRetryableReadStatus(res.status) &&
              !signal.aborted
            ) {
              const rem = readDeadline !== undefined ? readDeadline - Date.now() : defaultTimeoutMs;
              if (rem > 0) {
                const base = options.readRetry?.baseDelayMs ?? 100;
                const max = options.readRetry?.maxDelayMs ?? 2_000;
                const rng = options.readRetry?.rng ?? Math.random;
                const delay = Math.floor(
                  Math.min(1, Math.max(0, rng())) * Math.min(max, base * 2 ** attempt),
                );
                await sleepAbortable(Math.min(rem, Math.max(1, delay)), signal);
                continue;
              }
            }

            return HttpClientResponse.fromWeb(request, toWebResponse(res));
          } catch (err) {
            if (isWrite) {
              if (err instanceof OutcomeUnknown) {
                throw err;
              }
              // Step 6: NEVER retry writes. Once bytes left the process, surface OutcomeUnknown!
              const bytesSent = err instanceof NetError ? err.bytesSent : true;
              if (bytesSent && !signal.aborted) {
                throw new OutcomeUnknown(
                  action,
                  err instanceof Error ? err.message : String(err),
                );
              }
              throw err;
            }

            if (attempt + 1 < maxReadAttempts && !signal.aborted) {
              const rem = readDeadline !== undefined ? readDeadline - Date.now() : defaultTimeoutMs;
              if (rem > 0) {
                const base = options.readRetry?.baseDelayMs ?? 100;
                const max = options.readRetry?.maxDelayMs ?? 2_000;
                const rng = options.readRetry?.rng ?? Math.random;
                const delay = Math.floor(
                  Math.min(1, Math.max(0, rng())) * Math.min(max, base * 2 ** attempt),
                );
                await sleepAbortable(Math.min(rem, Math.max(1, delay)), signal);
                continue;
              }
            }
            throw err;
          }
        }
        throw new NetError("io", "sw-broker", "read attempts exhausted");
      },
      catch: (cause) =>
        new HttpClientError.HttpClientError({
          reason: new HttpClientError.TransportError({
            request,
            cause,
            description: cause instanceof Error ? cause.message : String(cause),
          }),
        }),
    });
  });
}

/** Provides the Forge broker Effect `HttpClient` as a `Layer`. */
export function BrokerHttpClientLayer(
  net: Net,
  options: BrokerHttpClientOptions,
): Layer.Layer<HttpClient.HttpClient> {
  return Layer.succeed(HttpClient.HttpClient, createBrokerHttpClient(net, options));
}

/** Distilled `Policy` shape that disables all automatic retries (`while: () => false`). */
export function noWriteRetryPolicy(): { readonly while: (error: unknown) => boolean } {
  return { while: () => false };
}

/**
 * Provides a zero-retry `Layer` for any `@distilled.cloud/*` `Retry` Context.Service tag
 * (e.g. `Boat.Retry.Retry` or `GCP.Retry.Retry`) so mutating operations never auto-retry.
 */
export function disableDistilledRetries<I, S>(
  retryTag: Context.Key<I, S>,
): Layer.Layer<I> {
  return Layer.succeed(retryTag, noWriteRetryPolicy() as unknown as S);
}

/**
 * Generic broker credential stub Layer for any `@distilled.cloud/*` `Credentials` service.
 * Supplies a placeholder redacted token and destination base URL; the broker strips the
 * placeholder header and injects the real secret outside the bundle.
 */
export function createDistilledBrokerCredentials<I, TConfig, TErr = never>(
  credentialsTag: Context.Key<I, Effect.Effect<TConfig, TErr>>,
  config: TConfig,
): Layer.Layer<I> {
  return Layer.succeed(credentialsTag, Effect.succeed(config));
}

export interface BoatBrokerCredentialsConfig {
  readonly apiKey: Redacted.Redacted<string>;
  readonly apiBaseUrl: string;
  readonly org?: string;
}

/** Broker credential stub for `@distilled.cloud/boat-dev/Credentials`. */
export function createBoatBrokerCredentials<I, TErr = never>(
  credentialsTag: Context.Key<I, Effect.Effect<BoatBrokerCredentialsConfig, TErr>>,
  opts?: { apiBaseUrl?: string; org?: string },
): Layer.Layer<I> {
  return createDistilledBrokerCredentials(credentialsTag, {
    apiKey: Redacted.make(BROKER_PLACEHOLDER_TOKEN),
    apiBaseUrl: opts?.apiBaseUrl ?? "https://boat.dev/api/v1",
    org: opts?.org,
  });
}

export interface StaticGcpCredentialsConfig {
  readonly accessToken: Redacted.Redacted<string>;
  readonly project?: string | undefined;
  readonly region?: string | undefined;
  readonly quotaProject?: string | undefined;
}

/**
 * Static GCP token stub Layer for `@distilled.cloud/gcp/Credentials`.
 *
 * Supplies a static redacted placeholder token with ZERO network calls so
 * `@distilled.cloud/gcp` NEVER contacts `oauth2.googleapis.com` or GCE metadata servers
 * inside confined K4 bundles (`forge-broker` injects the real `gcp_bearer` token).
 */
export function createStaticGcpAuthStub<I, TErr = never>(
  credentialsTag: Context.Key<I, Effect.Effect<StaticGcpCredentialsConfig, TErr>>,
  opts?: { project?: string; region?: string; quotaProject?: string },
): Layer.Layer<I> {
  return createDistilledBrokerCredentials(credentialsTag, {
    accessToken: Redacted.make(BROKER_PLACEHOLDER_TOKEN),
    project: opts?.project,
    region: opts?.region,
    quotaProject: opts?.quotaProject,
  });
}

/** Effect-native cancel-safe wrapper over `pollOperation`. */
export function pollOperationEffect<T>(
  opts: Omit<PollOperationOptions<T>, "signal">,
): Effect.Effect<T, unknown> {
  return Effect.callback<T, unknown>((resume) => {
    const ac = new AbortController();
    void pollOperation({ ...opts, signal: ac.signal })
      .then((val) => resume(Effect.succeed(val)))
      .catch((err) => resume(Effect.fail(err)));
    return Effect.sync(() => {
      ac.abort();
    });
  });
}
