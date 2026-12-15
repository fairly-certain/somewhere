/**
 * Typed Forge provider errors, refusals, reason constants, verb state-admission checks,
 * and constraint checks matching `core/compute/src/error.rs` and `daemon/bundle/src/wire.rs`.
 */
import type { Action, Constraints, MachineState, RestoreInto, Spec, Standing, Verb } from "./types.ts";
import { machineStateWord } from "./types.ts";

export const Reason = {
  SW_PROVIDER_ACTION_UNSUPPORTED: "SW_PROVIDER_ACTION_UNSUPPORTED",
  SW_PROVIDER_TARGET_CHANGED: "SW_PROVIDER_TARGET_CHANGED",
  SW_PROVIDER_TARGET_ABSENT: "SW_PROVIDER_TARGET_ABSENT",
  SW_PROVIDER_KEY_CONFLICT: "SW_PROVIDER_KEY_CONFLICT",
  SW_PROVIDER_RESOURCE_EXISTS: "SW_PROVIDER_RESOURCE_EXISTS",
  SW_PROVIDER_TIMEOUT: "SW_PROVIDER_TIMEOUT",
  SW_PROVIDER_CONFIGURATION: "SW_PROVIDER_CONFIGURATION",
  SW_PROVIDER_CREDENTIALS_EXPIRED: "SW_PROVIDER_CREDENTIALS_EXPIRED",
  SW_PROVIDER_READ_FAILED: "SW_PROVIDER_READ_FAILED",
  SW_PROVIDER_FAILED: "SW_PROVIDER_FAILED",
  SW_PROVIDER_OWNER_CONFLICT: "SW_PROVIDER_OWNER_CONFLICT",
  SW_PROVIDER_OWNER_REVOKED: "SW_PROVIDER_OWNER_REVOKED",
  SW_EXTENSION_PROTOCOL: "SW_EXTENSION_PROTOCOL",
  SW_OUTCOME_UNKNOWN: "SW_OUTCOME_UNKNOWN",
  SW_BROKER_BODY_LIMIT: "SW_BROKER_BODY_LIMIT",
  SW_TRANSFER_SOURCE_CHANGED: "SW_TRANSFER_SOURCE_CHANGED",
  SW_TRANSFER_INTEGRITY: "SW_TRANSFER_INTEGRITY",
  SW_TRANSFER_PATH_UNSAFE: "SW_TRANSFER_PATH_UNSAFE",
  SW_TRANSFER_CONFLICT: "SW_TRANSFER_CONFLICT",
  SW_TRANSFER_UNSUPPORTED: "SW_TRANSFER_UNSUPPORTED",
  SW_TRANSFER_GENERATION_CHANGED: "SW_TRANSFER_GENERATION_CHANGED",
  SW_TRANSFER_NO_SPACE: "SW_TRANSFER_NO_SPACE",
  SW_TRANSFER_REVOKED: "SW_TRANSFER_REVOKED",
  SW_TRANSFER_NETWORK_FORBIDDEN: "SW_TRANSFER_NETWORK_FORBIDDEN",
  SW_TRANSFER_RESUME_EXPIRED: "SW_TRANSFER_RESUME_EXPIRED",
} as const;

export type ProviderReason = (typeof Reason)[keyof typeof Reason];

export const RPC_FAILED = -32000;
export const RPC_METHOD_NOT_FOUND = -32601;

export interface UpstreamErrorDetails {
  status?: number;
  requestId?: string;
  quotaHeaders?: Record<string, string>;
  body?: string;
  code?: string;
}

export interface RpcErrorDetail {
  code: "refused" | "outcome_unknown" | "failed";
  reason: string;
  message: string;
  hint?: string;
  action?: string;
  resource?: string;
  constraint?: string;
  upstream?: UpstreamErrorDetails;
}

export interface RpcError {
  code: number;
  message: string;
  data?: RpcErrorDetail;
}

/** A refusal returned before any side effect occurred. */
export class Refusal extends Error {
  readonly kind = "refused" as const;
  readonly reason: string;
  action?: string;
  resource?: string;
  constraint?: string;
  hint?: string;
  upstream?: UpstreamErrorDetails;

  constructor(reason: string, message: string) {
    super(message);
    this.name = "Refusal";
    this.reason = reason;
  }

  withAction(action: Action): this {
    this.action = action;
    return this;
  }

  withResource(resource: string): this {
    this.resource = resource;
    return this;
  }

  withConstraint(constraint: string): this {
    this.constraint = constraint;
    return this;
  }

  withHint(hint: string): this {
    this.hint = hint;
    return this;
  }

  withUpstream(upstream: UpstreamErrorDetails): this {
    this.upstream = upstream;
    return this;
  }

  toDetail(): RpcErrorDetail {
    const detail: RpcErrorDetail = {
      code: "refused",
      reason: this.reason,
      message: this.message,
    };
    if (this.action !== undefined) detail.action = this.action;
    if (this.resource !== undefined) detail.resource = this.resource;
    if (this.constraint !== undefined) detail.constraint = this.constraint;
    if (this.hint !== undefined) detail.hint = this.hint;
    if (this.upstream !== undefined) detail.upstream = this.upstream;
    return detail;
  }
}

/** Returned when a write may have taken effect on the remote provider but the answer was lost. */
export class OutcomeUnknown extends Error {
  readonly kind = "outcome_unknown" as const;
  readonly action: Action;
  readonly causeMessage: string;
  upstream?: UpstreamErrorDetails;

  constructor(action: Action, cause: string) {
    super(`${action}: outcome unknown (${cause}); its reconcile read resolves it`);
    this.name = "OutcomeUnknown";
    this.action = action;
    this.causeMessage = cause;
  }

  withUpstream(upstream: UpstreamErrorDetails): this {
    this.upstream = upstream;
    return this;
  }

  toDetail(): RpcErrorDetail {
    const detail: RpcErrorDetail = {
      code: "outcome_unknown",
      reason: Reason.SW_OUTCOME_UNKNOWN,
      message: this.causeMessage,
      action: this.action,
    };
    if (this.upstream !== undefined) detail.upstream = this.upstream;
    return detail;
  }
}

/** A provider failure (only silent about effects for reads). */
export class ProviderFailure extends Error {
  readonly kind = "failed" as const;
  readonly reason: string;
  hint?: string;
  upstream?: UpstreamErrorDetails;

  constructor(reason: string, message: string) {
    super(message);
    this.name = "ProviderFailure";
    this.reason = reason;
  }

  withHint(hint: string): this {
    this.hint = hint;
    return this;
  }

  withUpstream(upstream: UpstreamErrorDetails): this {
    this.upstream = upstream;
    return this;
  }

  toDetail(): RpcErrorDetail {
    const detail: RpcErrorDetail = {
      code: "failed",
      reason: this.reason,
      message: this.message,
    };
    if (this.hint !== undefined) detail.hint = this.hint;
    if (this.upstream !== undefined) detail.upstream = this.upstream;
    return detail;
  }
}

export type ProviderError = Refusal | OutcomeUnknown | ProviderFailure;

function isBodyLimitError(err: unknown): err is Error & { code: "body_limit"; limitBytes?: number } {
  return err instanceof Error && (err as { code?: unknown }).code === "body_limit";
}

/**
 * Runs an async provider write action, rethrowing typed provider errors (`Refusal`, `OutcomeUnknown`,
 * `ProviderFailure`) unchanged and wrapping transport/runtime failures in `OutcomeUnknown(action, ...)`.
 *
 * When a buffered broker response exceeds its byte limit after request bytes were sent, the
 * mutation may already have taken effect upstream, so this preserves `OutcomeUnknown` for
 * reconciliation while attaching the structured `SW_BROKER_BODY_LIMIT` diagnostic.
 */
export async function orUnknown<T>(action: Action, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof Refusal || err instanceof OutcomeUnknown || err instanceof ProviderFailure) {
      throw err;
    }
    if (isBodyLimitError(err)) {
      throw new OutcomeUnknown(action, `${Reason.SW_BROKER_BODY_LIMIT}: ${err.message}`).withUpstream({
        code: Reason.SW_BROKER_BODY_LIMIT,
      });
    }
    throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
  }
}

export function protocolError(message: string): ProviderFailure {
  return new ProviderFailure(Reason.SW_EXTENSION_PROTOCOL, message);
}

export function toRpcError(err: unknown): RpcError {
  if (err instanceof Refusal || err instanceof OutcomeUnknown || err instanceof ProviderFailure) {
    return {
      code: RPC_FAILED,
      message: err.message,
      data: err.toDetail(),
    };
  }
  const message = err instanceof Error ? err.message : String(err);
  return {
    code: RPC_FAILED,
    message,
    data: {
      code: "failed",
      reason: Reason.SW_PROVIDER_FAILED,
      message,
    },
  };
}

export function verbAction(verb: Verb): Action {
  switch (verb) {
    case "inventory":
      return "inventory";
    case "allocate":
      return "create";
    case "start":
      return "start";
    case "stop":
      return "stop";
    case "run":
      return "exec";
    case "capture":
      return "checkpoint";
    case "restore":
      return "restore";
    case "delete":
      return "delete";
  }
}

export function verbStartsFrom(verb: Verb): string {
  switch (verb) {
    case "inventory":
      return "inventory: any machine";
    case "allocate":
      return "create: a name the instance does not list";
    case "restore":
      return "restore: into a name the instance does not list";
    case "start":
      return "start: a stopped or running machine";
    case "stop":
      return "stop: a running or stopped machine";
    case "capture":
      return "capture: a stopped machine";
    case "run":
      return "run: a running machine";
    case "delete":
      return "delete: a stopped or broken machine";
  }
}

export function verbAdmits(verb: Verb, standing: Standing): boolean {
  if (verb === "inventory") return true;
  if (verb === "allocate" || verb === "restore") return standing.kind === "unlisted";
  if (standing.kind !== "listed") return false;
  const s: MachineState = standing.state;
  switch (verb) {
    case "start":
    case "stop":
      return s.kind === "stopped" || s.kind === "running";
    case "capture":
      return s.kind === "stopped";
    case "run":
      return s.kind === "running";
    case "delete":
      return s.kind === "stopped" || s.kind === "broken";
  }
}

/**
 * Checks whether `verb` may start from `standing` for `resource`, throwing a typed `Refusal`
 * before any side effect when it may not. Matches `forge_compute::Verb::admit`.
 */
export function admitVerb(verb: Verb, resource: string, standing: Standing): void {
  if (verbAdmits(verb, standing)) {
    return;
  }
  const action = verbAction(verb);
  const startsFrom = verbStartsFrom(verb);
  if (standing.kind === "unlisted") {
    throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no machine ${resource}`)
      .withAction(action)
      .withResource(resource)
      .withConstraint(startsFrom);
  }
  const stateWord = machineStateWord(standing.state);
  if (verb === "allocate" || verb === "restore") {
    throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, `${resource} is already listed, ${stateWord}`)
      .withAction(action)
      .withResource(resource)
      .withConstraint(startsFrom);
  }
  const states = startsFrom.includes(": ") ? startsFrom.split(": ").slice(1).join(": ") : "";
  throw new Refusal(
    Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    `${resource} is ${stateWord}, and a ${action} starts from ${states}`,
  )
    .withAction(action)
    .withResource(resource)
    .withConstraint(startsFrom);
}

/** Matches `forge_compute::RestoreInto::admit`. */
export function admitRestoreInto(into: RestoreInto, standing: Standing): void {
  if ("new" in into) {
    admitVerb("restore", into.new.name, standing);
    return;
  }
  const resource = into.in_place.resource;
  const constraint = "restore in place: a stopped machine";
  if (standing.kind === "listed" && standing.state.kind === "stopped") {
    return;
  }
  if (standing.kind === "unlisted") {
    throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no machine ${resource}`)
      .withAction("restore")
      .withResource(resource)
      .withConstraint(constraint);
  }
  const stateWord = machineStateWord(standing.state);
  throw new Refusal(
    Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    `${resource} is ${stateWord}, and a restore in place starts from a stopped machine`,
  )
    .withAction("restore")
    .withResource(resource)
    .withConstraint(constraint);
}

/** Returns the broken constraint message, or undefined when `spec` fits `constraints`. */
export function constraintsRefuse(constraints: Constraints, spec: Spec): string | undefined {
  if (spec.arch !== undefined && !constraints.architectures.includes(spec.arch)) {
    return `architectures: ${constraints.architectures.join(", ")} (asked ${spec.arch})`;
  }
  if (
    constraints.max_memory_mib !== undefined &&
    spec.memory_mib !== undefined &&
    spec.memory_mib > constraints.max_memory_mib
  ) {
    return `max_memory_mib: ${constraints.max_memory_mib} (asked ${spec.memory_mib})`;
  }
  if (spec.channel !== undefined && !constraints.channel) {
    return "channel: none (its machines take no broker channel)";
  }
  return undefined;
}

export interface ParsedCloudError {
  readonly status?: number;
  readonly code?: string;
  readonly message: string;
  readonly rawBody: string;
  readonly requestId?: string;
  readonly quotaHeaders: Record<string, string>;
}

export interface UpstreamErrorInput {
  readonly status?: number;
  readonly headers?: Array<[string, string]> | Record<string, string> | Headers;
  readonly body?: Uint8Array | string;
  readonly text?: () => string;
  readonly message?: string;
  readonly code?: string;
  readonly requestId?: string;
}

const REQUEST_ID_HEADERS = [
  "x-request-id",
  "x-amzn-requestid",
  "x-goog-request-id",
  "request-id",
  "x-correlation-id",
  "cf-ray",
];

function isQuotaHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === "retry-after" ||
    lower.startsWith("x-ratelimit-") ||
    lower.startsWith("ratelimit-") ||
    lower.startsWith("x-quota-") ||
    lower.startsWith("x-goog-quota-")
  );
}

function headerEntriesOf(
  headers?: Array<[string, string]> | Record<string, string> | Headers,
): Array<[string, string]> {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers;
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const out: Array<[string, string]> = [];
    headers.forEach((v, k) => out.push([k, v]));
    return out;
  }
  return Object.entries(headers);
}

/**
 * Extracts structured + verbatim upstream error details from either a raw broker
 * `HttpResponse`, a Web `Response`-like object, or a `@distilled.cloud/*` / Effect error.
 * Never strips or flattens the raw upstream body, status, request ID, or quota headers.
 */
export function parseCloudError(input: unknown): ParsedCloudError {
  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;

    // Unwrap Effect HttpClientError or distilled error shapes if present.
    const reasonObj =
      obj.reason && typeof obj.reason === "object" ? (obj.reason as Record<string, unknown>) : undefined;
    const responseObj =
      (obj.response && typeof obj.response === "object"
        ? (obj.response as Record<string, unknown>)
        : undefined) ??
      (reasonObj?.response && typeof reasonObj.response === "object"
        ? (reasonObj.response as Record<string, unknown>)
        : undefined);

    const status =
      typeof obj.status === "number"
        ? obj.status
        : typeof obj.statusCode === "number"
          ? obj.statusCode
          : typeof responseObj?.status === "number"
            ? responseObj.status
            : undefined;

    const rawHeaders =
      (obj.headers as UpstreamErrorInput["headers"]) ??
      (responseObj?.headers as UpstreamErrorInput["headers"]);
    const entries = headerEntriesOf(rawHeaders);

    let requestId: string | undefined =
      typeof obj.requestId === "string"
        ? obj.requestId
        : typeof obj.request_id === "string"
          ? obj.request_id
          : undefined;
    const quotaHeaders: Record<string, string> = {};
    for (const [k, v] of entries) {
      const lower = k.toLowerCase();
      if (!requestId && REQUEST_ID_HEADERS.includes(lower) && v.trim()) {
        requestId = v.trim();
      }
      if (isQuotaHeader(lower) && v.trim()) {
        quotaHeaders[lower] = v.trim();
      }
    }

    let rawBody = "";
    if (typeof obj.rawBody === "string") {
      rawBody = obj.rawBody;
    } else if (typeof obj.body === "string") {
      rawBody = obj.body;
    } else if (obj.body instanceof Uint8Array) {
      rawBody = Buffer.from(obj.body).toString("utf8");
    } else if (obj.body !== undefined && obj.body !== null && typeof obj.body === "object") {
      try {
        rawBody = JSON.stringify(obj.body);
      } catch {
        rawBody = String(obj.body);
      }
    } else if (typeof obj.text === "function") {
      try {
        const t = (obj.text as () => unknown)();
        if (typeof t === "string") rawBody = t;
      } catch {
        // ignore async text() on Web Response; callers pass string/Uint8Array body
      }
    } else if (typeof obj.message === "string") {
      rawBody = obj.message;
    }

    let code: string | undefined =
      typeof obj.code === "string"
        ? obj.code
        : typeof obj._tag === "string"
          ? obj._tag
          : undefined;
    let message = typeof obj.message === "string" && obj.message.trim() ? obj.message.trim() : rawBody.trim();

    if (rawBody.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(rawBody) as Record<string, unknown>;
        const nestedErr =
          parsed.error && typeof parsed.error === "object"
            ? (parsed.error as Record<string, unknown>)
            : undefined;
        if (!requestId) {
          const bodyReqId =
            parsed.requestId ?? parsed.request_id ?? nestedErr?.requestId ?? nestedErr?.request_id;
          if (typeof bodyReqId === "string" && bodyReqId.trim()) {
            requestId = bodyReqId.trim();
          }
        }
        if (!code) {
          const bodyCode = nestedErr?.status ?? nestedErr?.code ?? parsed.code ?? parsed.error;
          if (typeof bodyCode === "string" && bodyCode.trim()) code = bodyCode.trim();
          else if (typeof bodyCode === "number") code = String(bodyCode);
        }
        const extracted =
          nestedErr?.message ??
          parsed.message ??
          parsed.detail ??
          (typeof parsed.error === "string" ? parsed.error : undefined);
        if (typeof extracted === "string" && extracted.trim()) {
          message = extracted.trim();
        }
      } catch {
        // retain verbatim non-JSON body
      }
    }

    return {
      status,
      code,
      message: message || (status !== undefined ? `HTTP ${status}` : "upstream provider error"),
      rawBody,
      requestId,
      quotaHeaders,
    };
  }

  const rawBody = String(input ?? "");
  return {
    message: rawBody || "upstream provider error",
    rawBody,
    quotaHeaders: {},
  };
}

export interface MapUpstreamErrorOptions {
  readonly provider?: string;
  readonly action?: Action;
  readonly resource?: string;
  /** Distinguishes HTTP 409 `SW_PROVIDER_KEY_CONFLICT` vs `SW_PROVIDER_RESOURCE_EXISTS` (default `"resource"`). */
  readonly conflictKind?: "key" | "resource";
  /** True when the failed HTTP call was a mutating write (`POST`/`PUT`/`PATCH`/`DELETE`). */
  readonly isWrite?: boolean;
  /** True when request bytes already left the process before the transport dropped/timed out. */
  readonly bytesSent?: boolean;
}

function formatVerbatimUpstreamMessage(
  prefix: string,
  parsed: ParsedCloudError,
): string {
  const parts: string[] = [prefix];
  if (parsed.status !== undefined) {
    parts.push(`HTTP ${parsed.status}`);
  }
  if (parsed.requestId) {
    parts.push(`request_id=${parsed.requestId}`);
  }
  const quotaKeys = Object.keys(parsed.quotaHeaders);
  if (quotaKeys.length > 0) {
    parts.push(
      `quota=[${quotaKeys.map((k) => `${k}=${parsed.quotaHeaders[k]}`).join(", ")}]`,
    );
  }
  const bodySnippet = parsed.rawBody.trim() || parsed.message;
  if (bodySnippet) {
    parts.push(`body=${bodySnippet}`);
  }
  return parts.join(" | ");
}

function toUpstreamDetails(parsed: ParsedCloudError): UpstreamErrorDetails {
  const details: UpstreamErrorDetails = {};
  if (parsed.status !== undefined) details.status = parsed.status;
  if (parsed.requestId !== undefined) details.requestId = parsed.requestId;
  if (Object.keys(parsed.quotaHeaders).length > 0) details.quotaHeaders = parsed.quotaHeaders;
  if (parsed.rawBody) details.body = parsed.rawBody;
  if (parsed.code !== undefined) details.code = parsed.code;
  return details;
}

function isTimeoutLike(input: unknown, parsed: ParsedCloudError): boolean {
  if (parsed.status === 408 || parsed.status === 504) return true;
  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;
    if (obj.kind === "timeout") return true;
    if (obj.name === "TimeoutError" || obj._tag === "TimeoutException") return true;
    if (obj.cause && typeof obj.cause === "object") {
      if (isTimeoutLike(obj.cause, parseCloudError(obj.cause))) return true;
    }
  }
  return /\b(timed out|timeout|ETIMEDOUT|ESOCKETTIMEDOUT)\b/i.test(parsed.message);
}

/**
 * Unified error mapper for both `@distilled.cloud/*` and non-distilled HTTP provider calls.
 *
 * Maps HTTP statuses & timeouts to exact Forge `Reason` codes with actionable next-action hints,
 * while preserving the **verbatim** upstream HTTP status, request ID, quota headers, and raw
 * error body so Forge Doctor's Step 3 verbatim-quote verification always succeeds.
 */
export function mapUpstreamHttpError(
  input: unknown,
  opts: MapUpstreamErrorOptions = {},
): ProviderError {
  if (input instanceof OutcomeUnknown) return input;
  if (input instanceof Refusal || input instanceof ProviderFailure) return input;

  // Unwrap an embedded OutcomeUnknown (e.g. from Effect HttpClient TransportError cause).
  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;
    if (obj.cause instanceof OutcomeUnknown) return obj.cause;
    const reasonObj =
      obj.reason && typeof obj.reason === "object" ? (obj.reason as Record<string, unknown>) : undefined;
    if (reasonObj?.cause instanceof OutcomeUnknown) return reasonObj.cause;
  }

  const parsed = parseCloudError(input);
  const upstream = toUpstreamDetails(parsed);
  const label = opts.provider ? `${opts.provider} upstream` : "upstream provider";

  // Transport drop or timeout AFTER write bytes left the process -> OutcomeUnknown (never retry!).
  const hasHttpStatus = parsed.status !== undefined && parsed.status > 0;
  if (!hasHttpStatus && opts.isWrite && opts.bytesSent) {
    return new OutcomeUnknown(
      opts.action ?? "create",
      formatVerbatimUpstreamMessage(`${label} transport lost after write`, parsed),
    );
  }

  if (parsed.status === 401 || parsed.status === 403) {
    const ref = new Refusal(
      Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      formatVerbatimUpstreamMessage(`${label} rejected credentials`, parsed),
    )
      .withHint(
        `Refresh or re-grant credentials for ${opts.provider ?? "this provider"} via \`sw accounts\` and retry.`,
      )
      .withUpstream(upstream);
    if (opts.action) ref.withAction(opts.action);
    if (opts.resource) ref.withResource(opts.resource);
    return ref;
  }

  if (parsed.status === 404) {
    const ref = new Refusal(
      Reason.SW_PROVIDER_TARGET_ABSENT,
      formatVerbatimUpstreamMessage(`${label} target not found`, parsed),
    )
      .withHint(
        `Verify the target exists with \`sw fleet\` / provider inventory before retrying${opts.resource ? ` (${opts.resource})` : ""}.`,
      )
      .withUpstream(upstream);
    if (opts.action) ref.withAction(opts.action);
    if (opts.resource) ref.withResource(opts.resource);
    return ref;
  }

  if (parsed.status === 409) {
    const conflictReason =
      opts.conflictKind === "key"
        ? Reason.SW_PROVIDER_KEY_CONFLICT
        : Reason.SW_PROVIDER_RESOURCE_EXISTS;
    const hint =
      opts.conflictKind === "key"
        ? "Reconcile the existing attempt via lookup or issue a fresh intent key with matching arguments."
        : "Inspect existing resources with inventory, adopt/reuse the target, or choose a new resource name.";
    const ref = new Refusal(
      conflictReason,
      formatVerbatimUpstreamMessage(`${label} conflict`, parsed),
    )
      .withHint(hint)
      .withUpstream(upstream);
    if (opts.action) ref.withAction(opts.action);
    if (opts.resource) ref.withResource(opts.resource);
    return ref;
  }

  if (opts.isWrite && parsed.status !== undefined && parsed.status >= 500 && parsed.status < 600) {
    return new OutcomeUnknown(
      opts.action ?? "create",
      formatVerbatimUpstreamMessage(`${label} ambiguous HTTP ${parsed.status} response after write`, parsed),
    ).withUpstream(upstream);
  }

  if (isTimeoutLike(input, parsed)) {
    if (opts.isWrite && opts.bytesSent) {
      return new OutcomeUnknown(
        opts.action ?? "create",
        formatVerbatimUpstreamMessage(`${label} timed out after write`, parsed),
      ).withUpstream(upstream);
    }
    return new ProviderFailure(
      Reason.SW_PROVIDER_TIMEOUT,
      formatVerbatimUpstreamMessage(`${label} timed out`, parsed),
    )
      .withHint(
        opts.isWrite
          ? "Check provider inventory/lookup to confirm whether the write landed before retrying."
          : "Retry the read or increase the operation timeout if the upstream API is degraded.",
      )
      .withUpstream(upstream);
  }

  const retryAfter = parsed.quotaHeaders["retry-after"];
  const hint =
    parsed.status === 429
      ? `Upstream rate limit hit${retryAfter ? ` (retry-after: ${retryAfter})` : ""}; wait and retry or select an alternate provider.`
      : "Inspect the verbatim upstream error body and request ID, then retry or run diagnostics.";

  const failureReason =
    !opts.isWrite && opts.action === "inventory"
      ? Reason.SW_PROVIDER_READ_FAILED
      : Reason.SW_PROVIDER_FAILED;

  return new ProviderFailure(
    failureReason,
    formatVerbatimUpstreamMessage(`${label} failed`, parsed),
  )
    .withHint(hint)
    .withUpstream(upstream);
}

/**
 * Parses a JSON body from an upstream HTTP response.
 *
 * On truncated, empty, or malformed JSON:
 * - For mutating writes (`opts.isWrite === true`), throws `OutcomeUnknown` with verbatim
 *   upstream status/headers/body snippet so the daemon reconciles instead of leaking `SyntaxError`.
 * - For reads (`!opts.isWrite`), throws `ProviderFailure(SW_PROVIDER_READ_FAILED)` with
 *   verbatim upstream details.
 */
export function parseUpstreamJson<T>(
  res: UpstreamErrorInput & { status: number },
  opts: MapUpstreamErrorOptions = {},
): T {
  const parsedErr = parseCloudError(res);
  const raw = parsedErr.rawBody;
  if (!raw.trim()) {
    const label = opts.provider ? `${opts.provider} upstream` : "upstream provider";
    const upstream = toUpstreamDetails(parsedErr);
    if (opts.isWrite) {
      throw new OutcomeUnknown(
        opts.action ?? "create",
        formatVerbatimUpstreamMessage(`${label} returned empty JSON body after write`, parsedErr),
      ).withUpstream(upstream);
    }
    throw new ProviderFailure(
      Reason.SW_PROVIDER_READ_FAILED,
      formatVerbatimUpstreamMessage(`${label} returned empty JSON body`, parsedErr),
    ).withUpstream(upstream);
  }
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    const label = opts.provider ? `${opts.provider} upstream` : "upstream provider";
    const upstream = toUpstreamDetails(parsedErr);
    const parseMsg = err instanceof Error ? err.message : String(err);
    if (opts.isWrite) {
      throw new OutcomeUnknown(
        opts.action ?? "create",
        formatVerbatimUpstreamMessage(
          `${label} returned malformed/truncated JSON after write (${parseMsg})`,
          parsedErr,
        ),
      ).withUpstream(upstream);
    }
    throw new ProviderFailure(
      Reason.SW_PROVIDER_READ_FAILED,
      formatVerbatimUpstreamMessage(
        `${label} returned malformed/truncated JSON (${parseMsg})`,
        parsedErr,
      ),
    ).withUpstream(upstream);
  }
}

/**
 * Constructs a structured `ProviderError` when an upstream 2xx JSON response does not
 * match the expected envelope shape (e.g. `{ data: [...] }` instead of an array or
 * `{ items: [...] }`), preventing silent coercion to an empty `complete: true` inventory.
 */
export function invalidUpstreamEnvelope(
  res: UpstreamErrorInput,
  expected: string,
  opts: MapUpstreamErrorOptions = {},
): ProviderError {
  const parsed = parseCloudError(res);
  const upstream = toUpstreamDetails(parsed);
  const label = opts.provider ? `${opts.provider} upstream` : "upstream provider";
  if (opts.isWrite) {
    return new OutcomeUnknown(
      opts.action ?? "create",
      formatVerbatimUpstreamMessage(
        `${label} returned unexpected response shape after write (expected ${expected})`,
        parsed,
      ),
    ).withUpstream(upstream);
  }
  return new ProviderFailure(
    Reason.SW_PROVIDER_READ_FAILED,
    formatVerbatimUpstreamMessage(
      `${label} returned unexpected response shape (expected ${expected})`,
      parsed,
    ),
  ).withUpstream(upstream);
}

const POSIX_SIGNALS: Readonly<Record<string, number>> = {
  HUP: 1,
  INT: 2,
  QUIT: 3,
  ILL: 4,
  TRAP: 5,
  ABRT: 6,
  BUS: 7,
  FPE: 8,
  KILL: 9,
  USR1: 10,
  SEGV: 11,
  USR2: 12,
  PIPE: 13,
  ALRM: 14,
  TERM: 15,
  CHLD: 17,
  CONT: 18,
  STOP: 19,
  TSTP: 20,
};

function parseSignalNumber(signal: unknown): number | undefined {
  if (typeof signal === "number" && Number.isSafeInteger(signal) && signal > 0) {
    return signal;
  }
  if (typeof signal === "string") {
    const trimmed = signal.trim().toUpperCase();
    if (!trimmed) return undefined;
    const stripped = trimmed.startsWith("SIG") ? trimmed.slice(3) : trimmed;
    const named = Object.hasOwn(POSIX_SIGNALS, stripped) ? POSIX_SIGNALS[stripped] : undefined;
    if (named !== undefined) return named;
    if (/^\d+$/.test(stripped)) {
      const n = Number(stripped);
      if (Number.isSafeInteger(n) && n > 0) return n;
    }
  }
  return undefined;
}

export interface RequireExitStatusOptions {
  /** Action for the thrown OutcomeUnknown (defaults to `"exec"`). */
  readonly action?: Action;
  /** Optional signal reported alongside or instead of an integer exit code (number or POSIX signal name). */
  readonly signal?: unknown;
  /** Optional runtime/stream error string; when non-empty, always throws OutcomeUnknown. */
  readonly error?: string;
  /** Optional upstream error metadata attached to OutcomeUnknown. */
  readonly upstream?: UpstreamErrorDetails;
}

/**
 * Validates that an exec response reported a concrete integer exit status (or recognized
 * POSIX termination signal mapped to `128 + sig`).
 *
 * Never coerces `null`, `undefined`, `NaN`, floats, strings, or errored/truncated streams to `0`;
 * throws `OutcomeUnknown` so callers never mistake an undecidable command outcome for exit-0 success.
 */
export function requireExitStatus(
  raw: unknown,
  context: string,
  opts: RequireExitStatusOptions = {},
): number {
  const action = opts.action ?? "exec";
  if (typeof opts.error === "string" && opts.error.trim().length > 0) {
    const err = new OutcomeUnknown(action, `${context}: stream error (${opts.error.trim()})`);
    return ((): never => {
      throw opts.upstream ? err.withUpstream(opts.upstream) : err;
    })();
  }
  if (opts.signal !== undefined && opts.signal !== null) {
    const sigNum = parseSignalNumber(opts.signal);
    if (sigNum !== undefined) {
      return 128 + sigNum;
    }
    if (typeof opts.signal === "string") {
      if (opts.signal.trim().length > 0) {
        const err = new OutcomeUnknown(action, `${context}: terminated by unrecognized signal ${JSON.stringify(opts.signal)}`);
        throw opts.upstream ? err.withUpstream(opts.upstream) : err;
      }
    } else if (opts.signal !== 0) {
      let sigRendered: string;
      try {
        sigRendered =
          typeof opts.signal === "number"
            ? String(opts.signal)
            : (JSON.stringify(opts.signal) ?? String(opts.signal));
      } catch {
        sigRendered = String(opts.signal);
      }
      const err = new OutcomeUnknown(action, `${context}: terminated by invalid signal ${sigRendered}`);
      throw opts.upstream ? err.withUpstream(opts.upstream) : err;
    }
  }
  if (typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0) {
    return raw === 0 ? 0 : raw;
  }
  const rendered =
    raw === undefined
      ? "undefined"
      : typeof raw === "number" && !Number.isFinite(raw)
        ? String(raw)
        : (() => {
            try {
              return JSON.stringify(raw);
            } catch {
              return String(raw);
            }
          })();
  const sigNote =
    opts.signal !== undefined && opts.signal !== null ? `, signal=${String(opts.signal)}` : "";
  const err = new OutcomeUnknown(
    action,
    `${context}: missing or non-integer exit status (got ${rendered}${sigNote})`,
  );
  throw opts.upstream ? err.withUpstream(opts.upstream) : err;
}
