/**
 * Shared typed client for `swd` .
 *
 * Enforces Forge's core durable and reactive invariants:
 * - Context-aware requests (`X-Sw-Context` + `context` scoping, default `"default"`).
 * - Dual transport: host HTTP-over-Unix-socket (`sw-api.sock`) AND confined
 *   Bundle Protocol 2 (`host.view` / `host.invoke` / `host.events`).
 * - Tear-free `Cursor`-aligned multi-View reads (`readAlignedViews`, Law 5).
 * - Cancel-safe `Effect.Stream` event/View subscriptions + contiguous-prefix watermarks (Law 7).
 * - `Decision` asks (`listDecisions`, `answerOperation`), `conditions` View reads, and
 *   `EvidenceRef` fetches (`readEvidence`, `readEvidenceString`).
 */
import { randomBytes } from "node:crypto";
import type * as Stream from "effect/Stream";
import {
  canonicalDigest,
  selectPriceTier,
  type JsonValue,
  type ProviderEconomics,
} from "./digest.ts";
import {
  sleepAbortable,
  subscribeEvents,
  subscribeViewFeed,
  type SomewhereStreamEvent,
  type SubscribeEventsOptions,
} from "./stream.ts";
import {
  BundleProtocol2Transport,
  CONTRACT_VERSION,
  cursorsEqual,
  DEFAULT_CONTEXT,
  defaultDaemonSocket,
  SomewhereClientError,
  parseCursor,
  UnixSocketTransport,
  type BundleHostRpcSender,
  type SomewhereTransport,
  type ParsedCursor,
} from "./transport.ts";

export interface SomewhereOperation {
  id: string;
  state: string;
  capability: string;
  key?: string;
  context?: string;
  result?: Record<string, unknown>;
  error?: {
    code?: string;
    reason?: string;
    message?: string;
    hint?: string;
  };
  evidence?: Array<{ ref: string; kind?: string; summary?: string }>;
}

export interface ExecResult {
  status: number;
  stdout: string;
  stderr: string;
  operationId: string;
}

export interface MachineRow {
  machine: string;
  name?: string;
  provider?: string;
  state?: string;
  [key: string]: unknown;
}

export interface ProviderViewRow {
  instance: string;
  kind: string;
  primary?: boolean;
  health?: string;
  cost?: { per_hour: number; currency: string } | null;
  economics?: ProviderEconomics;
  [key: string]: unknown;
}

export interface JournalSpendEntry {
  machine: string;
  provider: string;
  runningHours: number;
  hourlyUsd: number;
  estimatedUsd: number;
  billingModel: string;
}

export interface JournalSpendReport {
  currency: string;
  totalEstimatedUsd: number;
  entries: JournalSpendEntry[];
  /** True when one or more backing Views failed so the estimate may be incomplete. */
  degraded?: boolean;
  /** Human-readable warnings explaining partial failures that degraded the estimate. */
  warnings?: string[];
}

export interface ViewPage<TRow = Record<string, unknown>> {
  readonly view: string;
  readonly cursor?: string;
  readonly parsedCursor?: ParsedCursor;
  readonly rows: TRow[];
  readonly arguments?: Record<string, unknown>;
  readonly omissions?: {
    readonly continuation?: string;
    readonly [key: string]: unknown;
  };
}

export interface AlignedViewSpec {
  readonly name: string;
  readonly args?: Record<string, string>;
}

export interface AlignedViewsResult {
  readonly cursor: string;
  readonly parsedCursor?: ParsedCursor;
  readonly attempts: number;
  readonly views: Record<string, ViewPage<Record<string, unknown>>>;
}

export interface ConditionRow {
  readonly subject?: string;
  readonly type?: string;
  readonly status?: string;
  readonly reason?: string;
  readonly message?: string;
  readonly generation?: number;
  readonly remaining_repair_budget?: number;
  readonly permitted_next_actions?: string[];
  readonly [key: string]: unknown;
}

export interface DecisionAskRow {
  readonly id?: string;
  readonly decision?: string;
  readonly operation?: string;
  readonly ask?: string;
  readonly addressee?: string;
  readonly prompt?: string;
  readonly state?: string;
  readonly deadline?: string;
  readonly [key: string]: unknown;
}

export interface EvidenceDocument {
  readonly ref: string;
  readonly selector: string;
  readonly text: string;
  readonly value?: unknown;
  readonly cursor?: string;
  readonly truncated: boolean;
}

export interface SomewhereClientOptions {
  /** Path to `sw-api.sock` (host Unix-socket transport). */
  socketPath?: string;
  /** Context name (`X-Sw-Context`); defaults to `"default"`. */
  context?: string;
  /** Default operation/request timeout in milliseconds (default 600_000). */
  timeoutMs?: number;
  /** Explicit transport override (takes precedence over `bundleRpc` and `socketPath`). */
  transport?: SomewhereTransport;
  /** Confined Plane-2 Bundle Protocol 2 RPC sender (`host.view` / `host.invoke` / `host.events`). */
  bundleRpc?: BundleHostRpcSender;
}

export interface CallOptions {
  context?: string;
  signal?: AbortSignal;
}

/**
 * Default bounded server-side output hydration limit (4 MiB) sent on operation GETs.
 * Collapses spilled-output reads into a single round-trip when the output fits within 4 MiB.
 */
export const DEFAULT_HYDRATE_MAX_BYTES = 4 * 1024 * 1024;

export interface GetOperationOptions extends CallOptions {
  /** Leave `result` as recorded in the journal (omits `hydrate_max_bytes` and skips fallback hydration). */
  rawResults?: boolean;
  /** Override the server-side `hydrate_max_bytes` bound (defaults to `DEFAULT_HYDRATE_MAX_BYTES`). */
  hydrateMaxBytes?: number;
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

const EVIDENCE_READ_BUDGETS = [1 << 20, 2 << 10, 512] as const;
const EVIDENCE_DEPTH_LIMIT = 128;
const EVIDENCE_PAGE_LIMIT = 1 << 16;

interface EvidenceRow {
  selector?: string;
  value?: unknown;
  offset?: number;
  text?: string;
}

interface EvidencePart {
  row: EvidenceRow;
  partial: boolean;
}

interface RawEvidencePage {
  cursor?: string;
  coverage?: Array<{ complete?: boolean; [key: string]: unknown }>;
  rows?: EvidenceRow[];
  omissions?: {
    bytes?: number;
    rows?: number;
    continuation?: string;
    detail?: string;
    truncated?: boolean;
    [key: string]: unknown;
  };
}

function evidencePagedOnly(ref: string): string {
  return `Parts of ${ref} past the budget; read on from the continuation.`;
}

function evidenceOwnRow(rowSelector: string, selector: string): boolean {
  const normalized = selector === "/" ? "" : selector;
  return rowSelector === normalized;
}

function evidenceNarrowable(value: unknown): boolean {
  return typeof value === "string" || (typeof value === "object" && value !== null);
}

function evidenceIsPreview(partial: boolean, value: unknown): boolean {
  if (typeof value === "object" && value !== null) {
    return true;
  }
  return partial && typeof value === "string";
}

function evidenceIsArray(preview: unknown, tokens: string[]): boolean {
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] !== String(i)) return false;
  }
  if (Array.isArray(preview)) return true;
  const obj = asRecord(preview);
  if (obj) {
    for (const token of tokens) {
      if (!(token in obj)) return true;
    }
    return false;
  }
  return true;
}

function evidencePageIsPartial(ref: string, page: RawEvidencePage): boolean {
  const omissions = page.omissions;
  const continuation = typeof omissions?.continuation === "string" ? omissions.continuation : "";
  const detail = typeof omissions?.detail === "string" ? omissions.detail : "";
  if (continuation !== "") {
    return detail !== evidencePagedOnly(ref);
  }
  const omittedBytes = typeof omissions?.bytes === "number" ? omissions.bytes : 0;
  const omittedRows = typeof omissions?.rows === "number" ? omissions.rows : 0;
  if (omittedBytes > 0 || omittedRows > 0 || detail !== "" || omissions?.truncated === true) {
    return true;
  }
  if (Array.isArray(page.coverage)) {
    for (const entry of page.coverage) {
      if (entry && entry.complete === false) {
        return true;
      }
    }
  }
  return false;
}

function assembleEvidenceChunks(
  parts: EvidencePart[],
): { ok: true; text: string } | { ok: false } {
  const chunks: Array<{ offset: number; text: string }> = [];
  let numbered = 0;
  for (const part of parts) {
    if (typeof part.row.text !== "string") return { ok: false };
    const hasOffset = typeof part.row.offset === "number" && Number.isFinite(part.row.offset);
    if (hasOffset) numbered += 1;
    chunks.push({
      offset: hasOffset ? part.row.offset! : chunks.length,
      text: part.row.text,
    });
  }
  chunks.sort((a, b) => a.offset - b.offset);
  let byteOffset = 0;
  let out = "";
  for (const ch of chunks) {
    if (numbered === chunks.length && ch.offset !== byteOffset) {
      return { ok: false };
    }
    out += ch.text;
    byteOffset += Buffer.byteLength(ch.text, "utf8");
  }
  return { ok: true, text: out };
}

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  if (err instanceof SomewhereClientError && err.code === "SW_REQUEST_ABORTED") return true;
  if (err instanceof Error && err.name === "AbortError") return true;
  return false;
}

function unescapeJsonPointerToken(token: string): string {
  return token.replaceAll("~1", "/").replaceAll("~0", "~");
}

function mergeSpilledOutput(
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
      merged[key] = value;
      continue;
    }
    if (!relocated) relocated = {};
    relocated[key] = value;
  }
  if (relocated && Object.keys(relocated).length > 0) {
    merged[RESULT_OUTPUT_KEY] = relocated;
  }
  return merged;
}

const CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * Decodes the 48-bit Unix epoch millisecond timestamp embedded in a prefixed Crockford ULID
 * Operation ID (for example `op_01JBQ8M7A4C6E8G0J274N6Q8S0`).
 */
export function parseOperationIdTimestampMs(id: unknown): number | undefined {
  if (typeof id !== "string") return undefined;
  const trimmed = id.trim();
  const ulid = trimmed.startsWith("op_") ? trimmed.slice(3) : trimmed;
  if (ulid.length !== 26) return undefined;
  let ms = 0;
  for (let i = 0; i < 10; i++) {
    const val = CROCKFORD_B32.indexOf(ulid[i]!.toUpperCase());
    if (val < 0) return undefined;
    ms = ms * 32 + val;
  }
  if (!Number.isSafeInteger(ms) || ms <= 0 || ms > 0xffff_ffff_ffff) return undefined;
  return ms;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function extractOperationMachineAndState(rawResult: unknown): {
  machine?: string;
  state?: string;
} {
  const resultObj = asRecord(rawResult);
  const payload = asRecord(resultObj?.output) ?? resultObj;
  const machineRaw = payload?.machine;
  const machineObj = asRecord(machineRaw);
  const machineRow = asRecord(machineObj?.row);
  const machineResult = asRecord(machineObj?.result) ?? asRecord(payload?.result);
  const machine =
    asNonEmptyString(machineObj?.name) ??
    asNonEmptyString(machineRow?.machine) ??
    asNonEmptyString(machineResult?.machine) ??
    asNonEmptyString(machineObj?.machine) ??
    asNonEmptyString(machineRaw);
  const state =
    asNonEmptyString(machineObj?.state) ??
    asNonEmptyString(machineRow?.observed) ??
    asNonEmptyString(machineResult?.state) ??
    asNonEmptyString(payload?.state);
  return { machine, state };
}

function isTerminalState(state: string): boolean {
  return (
    state === "succeeded" ||
    state === "failed" ||
    state === "cancelled" ||
    state === "faulted" ||
    state === "outcome_unknown"
  );
}

function makeIntentKey(prefix: string): string {
  const clean = prefix.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 40) || "alc";
  return `alc-${clean}-${Date.now().toString(36)}-${randomBytes(4).toString("hex")}`;
}

export class SomewhereClient {
  readonly socketPath: string;
  readonly context: string;
  readonly transport: SomewhereTransport;
  private readonly timeoutMs: number;
  private cachedAuthority?: string;
  private registrySchemas?: Map<string, string>;

  constructor(opts?: SomewhereClientOptions) {
    this.socketPath = opts?.socketPath ?? defaultDaemonSocket();
    this.context = opts?.context?.trim() || DEFAULT_CONTEXT;
    if (opts?.transport) {
      this.transport = opts.transport;
    } else if (opts?.bundleRpc) {
      this.transport = new BundleProtocol2Transport({ rpc: opts.bundleRpc });
    } else {
      this.transport = new UnixSocketTransport(this.socketPath);
    }
    const envTimeout = Number(process.env.SOMEWHERE_ALCHEMY_TIMEOUT_MS ?? "");
    this.timeoutMs =
      opts?.timeoutMs ?? (Number.isFinite(envTimeout) && envTimeout > 0 ? envTimeout : 600_000);
  }

  private resolveContext(override?: string): string {
    return override?.trim() || this.context;
  }

  private async jsonRequest<T>(
    method: string,
    path: string,
    body?: unknown,
    opts?: CallOptions,
  ): Promise<T> {
    const ctx = this.resolveContext(opts?.context);
    const raw = await this.transport.request({
      method,
      path,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      context: ctx,
      timeoutMs: Math.min(this.timeoutMs, 30_000),
      signal: opts?.signal,
    });
    if (raw.status !== 200 && raw.status !== 202) {
      let detail: { code?: string; reason?: string; message?: string; hint?: string } | undefined;
      try {
        const parsed = JSON.parse(raw.body) as { error?: typeof detail };
        detail = parsed.error;
      } catch {
        // plain error
      }
      const code = detail?.reason ?? detail?.code ?? `SW_DAEMON_HTTP_${raw.status}`;
      const message =
        detail?.message ??
        `swd answered ${method} ${path} with ${raw.status}: ${raw.body.trim()}`;
      throw new SomewhereClientError(code, message, { status: raw.status, hint: detail?.hint });
    }
    if (!raw.body.trim()) return {} as T;
    return JSON.parse(raw.body) as T;
  }

  /** Reads the daemon ID from `GET /v1/daemon`. */
  async authority(opts?: CallOptions): Promise<string> {
    if (this.cachedAuthority) return this.cachedAuthority;
    const view = await this.jsonRequest<{
      arguments?: Record<string, string>;
      daemon?: string;
      rows?: Array<{ daemon?: string }>;
    }>("GET", "/v1/daemon", undefined, opts);
    const id = view.arguments?.daemon ?? view.daemon ?? view.rows?.[0]?.daemon;
    if (!id) {
      throw new SomewhereClientError("SW_DAEMON_INVALID", "the daemon View names no daemon");
    }
    this.cachedAuthority = id;
    return id;
  }

  /** Reads one named View completely across cursor continuation pages, returning its `Cursor`. */
  async viewPage<TRow = Record<string, unknown>>(
    name: string,
    args?: Record<string, string>,
    opts?: CallOptions & { cursor?: string; maxPages?: number },
  ): Promise<ViewPage<TRow>> {
    const rows: TRow[] = [];
    const maxPages = opts?.maxPages ?? 100;
    let continuation = opts?.cursor ?? "";
    let pageCursor: string | undefined;
    let lastOmissions: ViewPage<TRow>["omissions"];
    let lastArguments: Record<string, unknown> | undefined;
    const ctx = this.resolveContext(opts?.context);

    for (let pageIdx = 0; pageIdx < maxPages; pageIdx++) {
      const qs = new URLSearchParams({ rows: "1000", bytes: "1048576" });
      for (const [k, v] of Object.entries(args ?? {})) {
        if (k && v) qs.set(k, v);
      }
      if (ctx !== DEFAULT_CONTEXT && !qs.has("context")) {
        qs.set("context", ctx);
      }
      if (continuation) qs.set("cursor", continuation);

      const page = await this.jsonRequest<{
        cursor?: string;
        rows?: TRow[];
        arguments?: Record<string, unknown>;
        omissions?: { continuation?: string; [key: string]: unknown };
      }>("GET", `/v1/views/${encodeURIComponent(name)}?${qs.toString()}`, undefined, opts);

      if (pageIdx === 0 && typeof page.cursor === "string" && page.cursor) {
        pageCursor = page.cursor;
      } else if (
        name !== "evidence" &&
        pageCursor &&
        typeof page.cursor === "string" &&
        page.cursor &&
        !cursorsEqual(pageCursor, page.cursor)
      ) {
        throw new SomewhereClientError(
          "SW_VIEW_CURSOR_SKEW",
          `view ${name} cursor moved mid-pagination from ${pageCursor} to ${page.cursor}`,
        );
      }

      const batch = page.rows ?? [];
      rows.push(...batch);
      lastOmissions = page.omissions;
      if (page.arguments && typeof page.arguments === "object") {
        lastArguments = page.arguments;
      }
      const next = page.omissions?.continuation ?? "";
      if (!next || batch.length === 0) break;
      continuation = next;
    }

    return {
      view: name,
      cursor: pageCursor,
      parsedCursor: pageCursor ? parseCursor(pageCursor) : undefined,
      rows,
      ...(lastArguments ? { arguments: lastArguments } : {}),
      omissions: lastOmissions,
    };
  }

  /**
   * Reads a named View completely across cursor pages.
   *
   * When the caller did not pin an explicit `cursor`, retries from page 0 on
   * `SW_VIEW_CURSOR_SKEW` (up to `maxAttempts`, default 3) so concurrent commits between
   * pages do not fail high-level View reads. When an explicit `cursor` is provided,
   * `SW_VIEW_CURSOR_SKEW` propagates immediately.
   */
  async view<TRow = Record<string, unknown>>(
    name: string,
    args?: Record<string, string>,
    opts?: CallOptions & { cursor?: string; maxPages?: number; maxAttempts?: number },
  ): Promise<TRow[]> {
    const pinnedCursor = Boolean(opts?.cursor);
    const maxAttempts = pinnedCursor ? 1 : Math.max(1, opts?.maxAttempts ?? 3);

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const page = await this.viewPage<TRow>(name, args, opts);
        return page.rows;
      } catch (err) {
        if (
          !pinnedCursor &&
          !opts?.signal?.aborted &&
          err instanceof SomewhereClientError &&
          err.code === "SW_VIEW_CURSOR_SKEW" &&
          attempt < maxAttempts
        ) {
          continue;
        }
        throw err;
      }
    }

    throw new SomewhereClientError(
      "SW_VIEW_CURSOR_SKEW",
      `view ${name} cursor skewed across ${maxAttempts} attempts`,
    );
  }

  /**
   * Tear-free `Cursor`-aligned multi-View read helper (Core Invariant Law 5).
   *
   * Reads every requested View and verifies that ALL returned pages share the exact same
   * `(authority, epoch, seq)` `Cursor`. If a concurrent commit advances `cursor.seq` between
   * reads, retries up to `maxAttempts` times; never returns torn cross-`seq` state.
   */
  async readAlignedViews(
    specs: ReadonlyArray<AlignedViewSpec>,
    opts?: CallOptions & { maxAttempts?: number },
  ): Promise<AlignedViewsResult> {
    if (specs.length === 0) {
      throw new SomewhereClientError(
        "SW_ALIGNED_VIEWS_EMPTY",
        "readAlignedViews requires at least one View specification",
      );
    }
    const maxAttempts = Math.max(1, opts?.maxAttempts ?? 5);
    let lastObserved: string[] = [];

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      let pages: ViewPage<Record<string, unknown>>[];
      try {
        pages = await Promise.all(
          specs.map((spec) => this.viewPage<Record<string, unknown>>(spec.name, spec.args, opts)),
        );
      } catch (err) {
        if (err instanceof SomewhereClientError && err.code === "SW_VIEW_CURSOR_SKEW" && attempt < maxAttempts) {
          continue;
        }
        throw err;
      }

      const firstCursor = pages[0]?.cursor;
      if (!firstCursor) {
        throw new SomewhereClientError(
          "SW_VIEW_CURSOR_MISSING",
          `view ${specs[0]!.name} returned no cursor; cannot prove single-seq alignment`,
        );
      }
      const parsedFirst = parseCursor(firstCursor);
      if (!parsedFirst) {
        throw new SomewhereClientError(
          "SW_CURSOR_INVALID",
          `view ${specs[0]!.name} returned malformed cursor ${JSON.stringify(firstCursor)}`,
        );
      }

      let aligned = true;
      lastObserved = pages.map((p) => `${p.view}@${p.cursor ?? "missing"}`);
      for (let i = 1; i < pages.length; i++) {
        const cur = pages[i]?.cursor;
        if (!cur || !cursorsEqual(parsedFirst, cur)) {
          aligned = false;
          break;
        }
      }

      if (aligned) {
        const views: Record<string, ViewPage<Record<string, unknown>>> = {};
        for (const page of pages) {
          views[page.view] = page;
        }
        return {
          cursor: firstCursor,
          parsedCursor: parsedFirst,
          attempts: attempt,
          views,
        };
      }
    }

    throw new SomewhereClientError(
      "SW_VIEW_CURSOR_SKEW",
      `could not align Views [${specs.map((s) => s.name).join(", ")}] onto one Cursor within ${maxAttempts} attempts (last: ${lastObserved.join(", ")})`,
      { hint: "Retry the aligned read or read a single kernel-folded composite View / PacketDecl." },
    );
  }

  /** Reads the `conditions` View with optional subject/domain filters. */
  async readConditions(
    filter?: { subject?: string; domain?: string; activeOnly?: boolean },
    opts?: CallOptions,
  ): Promise<{ cursor?: string; conditions: ConditionRow[] }> {
    const args: Record<string, string> = {};
    if (filter?.subject) args.subject = filter.subject;
    if (filter?.domain) args.domain = filter.domain;
    if (filter?.activeOnly !== undefined) args.active_only = String(filter.activeOnly);
    const page = await this.viewPage<Record<string, unknown>>("conditions", args, opts);
    const conditions: ConditionRow[] = page.rows.map((raw) =>
      (raw.current && typeof raw.current === "object" ? raw.current : raw) as ConditionRow,
    );
    return { cursor: page.cursor, conditions };
  }

  /** Lists pending `Decision` asks from `swd`'s `decisions` View. */
  async listDecisions(
    filter?: { subject?: string; operation?: string },
    opts?: CallOptions,
  ): Promise<{ cursor?: string; decisions: DecisionAskRow[] }> {
    const args: Record<string, string> = {};
    if (filter?.subject) args.subject = filter.subject;
    if (filter?.operation) args.operation = filter.operation;
    const page = await this.viewPage<Record<string, unknown>>("decisions", args, opts);
    const decisions: DecisionAskRow[] = page.rows.map((raw) =>
      (raw.current && typeof raw.current === "object" ? raw.current : raw) as DecisionAskRow,
    );
    return { cursor: page.cursor, decisions };
  }

  /** Answers a waiting Operation's `Decision` ask via `kernel.operation.answer.v1`. */
  async answerOperation(
    operation: string,
    answer: JsonValue,
    opts?: CallOptions & { ask?: string; revision?: number; key?: string },
  ): Promise<SomewhereOperation> {
    const args: Record<string, JsonValue> = {
      operation,
      answer,
    };
    if (opts?.ask !== undefined) args.ask = opts.ask;
    if (opts?.revision !== undefined) args.revision = opts.revision;
    return await this.submitIntent("kernel.operation.answer.v1", args, {
      key: opts?.key,
      context: opts?.context,
      signal: opts?.signal,
    });
  }

  /** Subscribes to `/v1/events?after=<cursor>` as a cancel-safe `Effect.Stream`. */
  eventsStream(opts?: SubscribeEventsOptions): Stream.Stream<SomewhereStreamEvent, SomewhereClientError> {
    return subscribeEvents(this.transport, {
      ...opts,
      context: this.resolveContext(opts?.context),
    });
  }

  /** Subscribes to a named View feed as a cancel-safe `Effect.Stream`. */
  viewFeedStream(
    view: string,
    opts?: Omit<SubscribeEventsOptions, "view">,
  ): Stream.Stream<SomewhereStreamEvent, SomewhereClientError> {
    return subscribeViewFeed(this.transport, view, {
      ...opts,
      context: this.resolveContext(opts?.context),
    });
  }

  /** Reads a capability's input schema digest from the `registry` View (1 filtered page per capability). */
  async schemaIn(capability: string, opts?: CallOptions): Promise<string> {
    if (!this.registrySchemas) {
      this.registrySchemas = new Map<string, string>();
    }
    const cached = this.registrySchemas.get(capability);
    if (cached) return cached;
    const rows = await this.view<{ capability?: string; schema_in?: string }>(
      "registry",
      { capability },
      opts,
    );
    for (const row of rows) {
      if (row.capability && row.schema_in) {
        this.registrySchemas.set(row.capability, row.schema_in);
      }
    }
    const digest = this.registrySchemas.get(capability);
    if (!digest) {
      throw new SomewhereClientError(
        "SW_CAPABILITY_UNKNOWN",
        `the daemon registry lists no ${capability}`,
      );
    }
    return digest;
  }

  private withHydrateQuery(basePath: string, opts?: GetOperationOptions): string {
    if (opts?.rawResults) {
      return basePath;
    }
    const maxBytes = opts?.hydrateMaxBytes ?? DEFAULT_HYDRATE_MAX_BYTES;
    if (Number.isFinite(maxBytes) && maxBytes >= 0) {
      const sep = basePath.includes("?") ? "&" : "?";
      return `${basePath}${sep}hydrate_max_bytes=${Math.floor(maxBytes)}`;
    }
    return basePath;
  }

  private operationPath(id: string, opts?: GetOperationOptions): string {
    return this.withHydrateQuery(`/v1/operations/${encodeURIComponent(id)}`, opts);
  }

  private async readEvidenceParts(
    ref: string,
    selector: string,
    budget: number,
    opts?: CallOptions,
  ): Promise<{ parts: EvidencePart[]; truncated: boolean }> {
    const normalizedSelector = selector || "/";
    const ctx = this.resolveContext(opts?.context);
    const parts: EvidencePart[] = [];
    let continuation = "";

    for (let pageIdx = 0; pageIdx < EVIDENCE_PAGE_LIMIT; pageIdx++) {
      if (opts?.signal?.aborted) {
        throw new SomewhereClientError(
          "SW_REQUEST_ABORTED",
          `reading evidence ${ref} at ${normalizedSelector} was cancelled`,
        );
      }
      const qs = new URLSearchParams({
        rows: "1000",
        bytes: String(budget),
        ref,
        selector: normalizedSelector,
      });
      if (ctx !== DEFAULT_CONTEXT) {
        qs.set("context", ctx);
      }
      if (continuation) {
        qs.set("cursor", continuation);
      }

      const page = await this.jsonRequest<RawEvidencePage>(
        "GET",
        `/v1/views/evidence?${qs.toString()}`,
        undefined,
        opts,
      );
      const partial = evidencePageIsPartial(ref, page);
      const batch = page.rows ?? [];
      for (const row of batch) {
        parts.push({ row, partial });
      }
      const next = typeof page.omissions?.continuation === "string" ? page.omissions.continuation : "";
      if (!next) {
        return { parts, truncated: false };
      }
      if (batch.length === 0 || next === continuation) {
        return { parts, truncated: true };
      }
      continuation = next;
    }

    return { parts, truncated: true };
  }

  private async readEvidenceValue(
    ref: string,
    selector: string,
    preview: unknown,
    depth: number,
    opts?: CallOptions,
  ): Promise<{ ok: true; value: unknown } | { ok: false }> {
    if (depth > EVIDENCE_DEPTH_LIMIT) {
      return { ok: false };
    }
    for (const budget of EVIDENCE_READ_BUDGETS) {
      const { parts, truncated } = await this.readEvidenceParts(ref, selector, budget, opts);
      if (truncated) {
        return { ok: false };
      }
      if (parts.length === 0) {
        if (Array.isArray(preview) && preview.length === 0) {
          return { ok: true, value: [] };
        }
        const rec = asRecord(preview);
        if (rec && Object.keys(rec).length === 0) {
          return { ok: true, value: {} };
        }
        return { ok: false };
      }
      if (typeof parts[0]!.row.text === "string") {
        for (const part of parts) {
          if (
            typeof part.row.text !== "string" ||
            (part.row.selector !== undefined && !evidenceOwnRow(part.row.selector, selector))
          ) {
            return { ok: false };
          }
        }
        const assembled = assembleEvidenceChunks(parts);
        if (!assembled.ok) return { ok: false };
        return { ok: true, value: assembled.text };
      }
      if (
        parts.length === 1 &&
        evidenceOwnRow(typeof parts[0]!.row.selector === "string" ? parts[0]!.row.selector : "", selector)
      ) {
        const val = parts[0]!.row.value;
        if (val === undefined) return { ok: false };
        if (!evidenceIsPreview(parts[0]!.partial, val)) {
          return { ok: true, value: val };
        }
        continue;
      }

      const prefix = selector === "/" ? "/" : `${selector}/`;
      const tokens: string[] = [];
      const values: unknown[] = [];
      for (const part of parts) {
        const sel = typeof part.row.selector === "string" ? part.row.selector : "";
        if (!sel.startsWith(prefix)) return { ok: false };
        const token = sel.slice(prefix.length);
        if (token.includes("/") || typeof part.row.text === "string" || part.row.value === undefined) {
          return { ok: false };
        }
        let val: unknown = part.row.value;
        if (part.partial && evidenceNarrowable(val)) {
          const whole = await this.readEvidenceValue(ref, sel, val, depth + 1, opts);
          if (!whole.ok) return { ok: false };
          val = whole.value;
        }
        tokens.push(token);
        values.push(val);
      }
      if (evidenceIsArray(preview, tokens)) {
        return { ok: true, value: values };
      }
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < tokens.length; i++) {
        obj[unescapeJsonPointerToken(tokens[i]!)] = values[i];
      }
      return { ok: true, value: obj };
    }
    return { ok: false };
  }

  private async readEvidenceObject(
    ref: string,
    opts?: CallOptions,
  ): Promise<Record<string, unknown> | undefined> {
    const { parts, truncated } = await this.readEvidenceParts(
      ref,
      "/",
      EVIDENCE_READ_BUDGETS[0],
      opts,
    );
    if (truncated || parts.length === 0) {
      return undefined;
    }

    if (parts.every((p) => typeof p.row.text === "string")) {
      const assembled = assembleEvidenceChunks(parts);
      if (!assembled.ok) return undefined;
      try {
        return asRecord(JSON.parse(assembled.text));
      } catch {
        return undefined;
      }
    }

    if (parts.length === 1) {
      const sel = typeof parts[0]!.row.selector === "string" ? parts[0]!.row.selector : "";
      if ((sel === "" || sel === "/") && parts[0]!.row.value !== undefined) {
        if (parts[0]!.partial) {
          return undefined;
        }
        return asRecord(parts[0]!.row.value);
      }
    }

    const out: Record<string, unknown> = {};
    let hasMember = false;
    for (const part of parts) {
      const sel = typeof part.row.selector === "string" ? part.row.selector : "";
      if (!sel.startsWith("/")) continue;
      const token = sel.slice(1);
      if (token.length === 0 || token.includes("/") || part.row.value === undefined) continue;
      let val: unknown = part.row.value;
      if (part.partial && evidenceNarrowable(val)) {
        const whole = await this.readEvidenceValue(ref, sel, val, 1, opts);
        if (!whole.ok) {
          return undefined;
        }
        val = whole.value;
      }
      out[unescapeJsonPointerToken(token)] = val;
      hasMember = true;
    }

    return hasMember ? out : undefined;
  }

  private async hydrateOperationOutput(
    op: SomewhereOperation,
    opts?: GetOperationOptions,
  ): Promise<SomewhereOperation> {
    if (opts?.rawResults || !isTerminalState(op.state) || !op.result) {
      return op;
    }
    const ref =
      typeof op.result.output_artifact === "string" && op.result.output_artifact.trim().length > 0
        ? op.result.output_artifact
        : undefined;
    if (!ref) {
      return op;
    }
    try {
      const output = await this.readEvidenceObject(ref, opts);
      if (!output || Object.keys(output).length === 0) {
        return op;
      }
      return {
        ...op,
        result: mergeSpilledOutput(op.result, output),
      };
    } catch (err) {
      if (isAbortError(err, opts?.signal)) {
        throw err;
      }
      return op;
    }
  }

  /**
   * Reads one Operation record (`GET /v1/operations/{id}`).
   *
   * Unless `opts.rawResults` is set, passes `?hydrate_max_bytes=4194304` so `swd` hydrates
   * spilled outputs inline in 1 round-trip, and seamlessly falls back to `evidence` reads
   * when `output_artifact` remains present (`> 4 MiB`, F33 `derived_from`, or older daemons).
   */
  async getOperation(id: string, opts?: GetOperationOptions): Promise<SomewhereOperation> {
    const op = await this.jsonRequest<SomewhereOperation>(
      "GET",
      this.operationPath(id, opts),
      undefined,
      opts,
    );
    return await this.hydrateOperationOutput(op, opts);
  }

  /** Polls an Operation until it reaches a terminal state, returning the hydrated record. */
  async waitOperation(
    opOrId: string | SomewhereOperation,
    opts?: GetOperationOptions & {
      pollMs?: number;
      maxPollMs?: number;
      onProgress?: (op: SomewhereOperation) => void;
      capability?: string;
    },
  ): Promise<SomewhereOperation> {
    let op: SomewhereOperation;
    if (typeof opOrId === "string") {
      op = await this.getOperation(opOrId, opts);
      opts?.onProgress?.(op);
    } else {
      op = opOrId;
    }

    const capability = opts?.capability ?? op.capability;
    const initialPollMs = Math.max(1, opts?.pollMs ?? 50);
    const maxPollMs = Math.max(initialPollMs, opts?.maxPollMs ?? 500);
    let currentPollMs = initialPollMs;
    const deadline = Date.now() + this.timeoutMs;
    while (!isTerminalState(op.state)) {
      if (opts?.signal?.aborted) {
        throw new SomewhereClientError(
          "SW_REQUEST_ABORTED",
          `waiting for operation ${op.id} (${capability}) was cancelled`,
        );
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new SomewhereClientError(
          "SW_OPERATION_TIMEOUT",
          `operation ${op.id} (${capability}) did not settle within ${this.timeoutMs}ms (state=${op.state})`,
        );
      }
      await sleepAbortable(Math.min(currentPollMs, remainingMs), opts?.signal);
      if (opts?.signal?.aborted) {
        throw new SomewhereClientError(
          "SW_REQUEST_ABORTED",
          `waiting for operation ${op.id} (${capability}) was cancelled`,
        );
      }
      currentPollMs = Math.min(maxPollMs, currentPollMs * 2);
      op = await this.getOperation(op.id, opts);
      opts?.onProgress?.(op);
    }

    return await this.hydrateOperationOutput(op, opts);
  }

  /** Submits a root Intent to `swd` and waits until its Operation settles. */
  async submitIntent(
    capability: string,
    args: Record<string, JsonValue>,
    opts?: GetOperationOptions & {
      key?: string;
      pollMs?: number;
      maxPollMs?: number;
      onProgress?: (op: SomewhereOperation) => void;
    },
  ): Promise<SomewhereOperation> {
    const [authority, schema] = await Promise.all([
      this.authority(opts),
      this.schemaIn(capability, opts),
    ]);
    const key = opts?.key ?? makeIntentKey(capability);
    const payloadDigest = canonicalDigest(args);
    const ctx = this.resolveContext(opts?.context);
    const intent: Record<string, unknown> = {
      contract_version: CONTRACT_VERSION,
      key,
      capability,
      authority,
      schema,
      arguments: args,
      payload_digest: payloadDigest,
    };
    if (ctx !== DEFAULT_CONTEXT) {
      intent.context = ctx;
    }

    let op = await this.jsonRequest<SomewhereOperation>(
      "POST",
      this.withHydrateQuery("/v1/intents", opts),
      intent,
      opts,
    );
    opts?.onProgress?.(op);
    op = await this.waitOperation(op, { ...opts, capability });

    if (op.state !== "succeeded") {
      const errObj =
        op.error ??
        (op.result?.error && typeof op.result.error === "object"
          ? (op.result.error as { code?: string; reason?: string; message?: string; hint?: string })
          : undefined);
      throw new SomewhereClientError(
        errObj?.reason ?? errObj?.code ?? `SW_OPERATION_${op.state.toUpperCase()}`,
        errObj?.message ??
          (typeof op.result?.summary === "string" ? op.result.summary : undefined) ??
          `operation ${op.id} (${capability}) ended ${op.state}`,
        { hint: errObj?.hint },
      );
    }
    return op;
  }

  /** Lists configured provider instances and their economics from `swd`'s `providers` View. */
  async listProviders(
    opts?: CallOptions & {
      /** When true, asks `swd` to re-observe providers before returning (`max_age=0`). */
      refresh?: boolean;
      /** Maximum acceptable observation age in seconds (`max_age`). */
      maxAgeSeconds?: number;
      /** Seconds to wait for an on-demand refresh (`wait`, default 10 when refreshing). */
      waitSeconds?: number;
    },
  ): Promise<ProviderViewRow[]> {
    let viewArgs: Record<string, string> | undefined;
    if (opts?.refresh || opts?.maxAgeSeconds !== undefined) {
      const maxAge = Math.max(0, Math.floor(opts.maxAgeSeconds ?? 0));
      const wait = Math.max(0, Math.floor(opts.waitSeconds ?? 10));
      viewArgs = { max_age: String(maxAge), wait: String(wait) };
    }
    const rawRows = await this.view<Record<string, unknown>>("providers", viewArgs, opts);
    const out: ProviderViewRow[] = [];
    for (const raw of rawRows) {
      const cur = (raw.current && typeof raw.current === "object" ? raw.current : raw) as Record<
        string,
        unknown
      >;
      const instance = String(cur.instance ?? "");
      if (!instance) continue;
      out.push({
        ...cur,
        instance,
        kind: String(cur.kind ?? instance),
        primary: Boolean(cur.primary),
        health: typeof cur.health === "string" ? cur.health : undefined,
        cost: (cur.cost as ProviderViewRow["cost"]) ?? null,
        economics: cur.economics as ProviderEconomics | undefined,
      });
    }
    return out;
  }

  private async readAllOperations(opts?: CallOptions): Promise<Record<string, unknown>[]> {
    const allRows: Record<string, unknown>[] = [];
    let afterSeq = 0;
    const maxPages = 50;
    for (let pageIdx = 0; pageIdx < maxPages; pageIdx++) {
      const viewArgs = afterSeq > 0 ? { after_seq: String(afterSeq) } : undefined;
      let page: ViewPage<Record<string, unknown>> | undefined;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          page = await this.viewPage<Record<string, unknown>>("operations", viewArgs, opts);
          break;
        } catch (err) {
          if (
            !opts?.signal?.aborted &&
            err instanceof SomewhereClientError &&
            err.code === "SW_VIEW_CURSOR_SKEW" &&
            attempt < 3
          ) {
            continue;
          }
          throw err;
        }
      }
      if (!page) break;
      allRows.push(...page.rows);
      const pageArgs = page.arguments;
      const hasMore = pageArgs?.has_more === true;
      const scanSeq = typeof pageArgs?.scan_seq === "number" ? pageArgs.scan_seq : 0;
      if (!hasMore || scanSeq <= afterSeq) {
        break;
      }
      afterSeq = scanSeq;
    }
    return allRows;
  }

  /**
   * Estimates cumulative compute spend from `swd`'s `operations` journal (`machine.start.v1` /
   * `machine.create.v1` paired with `machine.stop.v1` / `machine.delete.v1`) multiplied by each
   * provider's observed rate card. Works for every provider even without a vendor billing API.
   */
  async estimateJournalSpend(now: Date = new Date(), opts?: CallOptions): Promise<JournalSpendReport> {
    const warnings: string[] = [];
    const [providers, ops] = await Promise.all([
      this.listProviders(opts).catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        warnings.push(`providers view unavailable; rate cards defaulted to $0.00/h (${msg})`);
        return [] as ProviderViewRow[];
      }),
      this.readAllOperations(opts).catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        warnings.push(`operations view unavailable; runtime spans omitted (${msg})`);
        return [] as Record<string, unknown>[];
      }),
    ]);
    const byProvider = new Map<string, ProviderViewRow>();
    let primaryProvider: string | undefined;
    for (const p of providers) {
      byProvider.set(p.instance, p);
      if (!byProvider.has(p.kind)) byProvider.set(p.kind, p);
      if (p.primary && !primaryProvider) primaryProvider = p.instance;
    }

    type SpanEvent = {
      atMs: number;
      kind: "start" | "stop";
      provider?: string;
      memoryMiB?: number;
    };
    const perMachine = new Map<string, SpanEvent[]>();
    const bareEvents: Array<{ bare: string; event: SpanEvent }> = [];

    for (const raw of ops) {
      const op = (raw.current && typeof raw.current === "object" ? raw.current : raw) as Record<
        string,
        unknown
      >;
      if (op.state !== "succeeded") continue;
      const cap = String(op.capability ?? "");
      const isStart = cap === "machine.start.v1" || cap === "machine.create.v1";
      const isStop = cap === "machine.stop.v1" || cap === "machine.delete.v1";
      if (!isStart && !isStop) continue;

      const tsRaw = op.settled_at ?? op.ended_at ?? op.updated_at ?? op.created_at;
      let atMs = typeof tsRaw === "string" && tsRaw.trim() ? Date.parse(tsRaw) : Number.NaN;
      if (!Number.isFinite(atMs)) {
        atMs = parseOperationIdTimestampMs(op.id) ?? Number.NaN;
      }
      if (!Number.isFinite(atMs)) continue;

      const args = asRecord(op.arguments);
      const resultObj = asRecord(op.result);
      const outputObj = asRecord(resultObj?.output);
      const payload = outputObj ?? resultObj;
      const outMachineRaw = payload?.machine;
      const outMachineObj = asRecord(outMachineRaw);
      const outMachineRow = asRecord(outMachineObj?.row);
      const outMachineFleet = asRecord(outMachineRow?.fleet);
      const outMachineResult = asRecord(outMachineObj?.result) ?? asRecord(payload?.result);

      if (cap === "machine.create.v1") {
        if (
          args?.dry_run === true ||
          outMachineResult?.dry_run === true ||
          outMachineResult?.action === "would-create"
        ) {
          continue;
        }
        const createdState =
          asNonEmptyString(outMachineResult?.state) ??
          asNonEmptyString(outMachineObj?.state) ??
          asNonEmptyString(outMachineRow?.observed);
        if (createdState === "stopped") {
          continue;
        }
      }

      let leaseMachine: string | undefined;
      if (Array.isArray(op.leases)) {
        for (const item of op.leases) {
          const lease = asRecord(item);
          const resource = asRecord(lease?.resource);
          const kind = asNonEmptyString(resource?.kind);
          const rid = asNonEmptyString(resource?.id);
          if (!rid || kind === "busy") continue;
          if (rid.startsWith("checkpoint:") || rid.startsWith("spend:")) continue;
          leaseMachine = rid;
          if (rid.includes("/")) break;
        }
      }

      const machineCandidates = [
        asNonEmptyString(outMachineObj?.name),
        asNonEmptyString(outMachineRow?.machine),
        asNonEmptyString(outMachineResult?.machine),
        leaseMachine,
        asNonEmptyString(args?.machine),
        asNonEmptyString(outMachineObj?.machine),
        asNonEmptyString(outMachineRaw),
        asNonEmptyString(resultObj?.machine),
        asNonEmptyString(op.resource),
      ].filter((v): v is string => Boolean(v));
      const machineRaw =
        machineCandidates.find((c) => c.includes("/")) ?? machineCandidates[0];
      if (!machineRaw) continue;

      const explicitProvider =
        asNonEmptyString(args?.instance) ??
        asNonEmptyString(args?.provider) ??
        asNonEmptyString(outMachineObj?.instance) ??
        asNonEmptyString(outMachineRow?.provider_instance) ??
        asNonEmptyString(outMachineFleet?.provider) ??
        asNonEmptyString(outMachineResult?.instance) ??
        asNonEmptyString(outMachineResult?.provider) ??
        asNonEmptyString(payload?.instance);
      const machinePrefix = machineRaw.includes("/") ? machineRaw.split("/")[0] : undefined;
      const provider = explicitProvider ?? machinePrefix;
      const memoryMiB =
        typeof args?.memory_mib === "number"
          ? args.memory_mib
          : typeof outMachineRow?.memory_mib === "number"
            ? outMachineRow.memory_mib
            : typeof outMachineResult?.memory_mib === "number"
              ? outMachineResult.memory_mib
              : undefined;

      const event: SpanEvent = {
        atMs,
        kind: isStart ? "start" : "stop",
        provider,
        memoryMiB,
      };
      if (!machineRaw.includes("/") && !explicitProvider) {
        bareEvents.push({ bare: machineRaw, event });
      } else {
        const machineKey =
          !machineRaw.includes("/") && explicitProvider
            ? `${explicitProvider}/${machineRaw}`
            : machineRaw;
        const list = perMachine.get(machineKey) ?? [];
        list.push(event);
        perMachine.set(machineKey, list);
      }
    }

    // Coalesce bare machine events (e.g. legacy or lease-less `machine.delete.v1` returning a
    // bare machine name) onto a uniquely matching qualified `<provider>/<bare>` machine key.
    for (const { bare, event } of bareEvents) {
      const suffix = `/${bare}`;
      const matches = [...perMachine.keys()].filter((k) => k.endsWith(suffix));
      const targetKey = matches.length === 1 ? matches[0]! : bare;
      const list = perMachine.get(targetKey) ?? [];
      list.push(event);
      perMachine.set(targetKey, list);
    }

    const entries: JournalSpendEntry[] = [];
    let totalEstimatedUsd = 0;
    const nowMs = now.getTime();
    for (const [machine, events] of perMachine) {
      events.sort((a, b) => a.atMs - b.atMs);
      let runningMs = 0;
      let openStart: number | undefined;
      let provider: string | undefined = machine.includes("/") ? machine.split("/")[0] : undefined;
      let memoryMiB: number | undefined;
      for (const ev of events) {
        if (ev.provider && (!provider || byProvider.has(ev.provider))) {
          provider = ev.provider;
        }
        if (ev.memoryMiB !== undefined) memoryMiB = ev.memoryMiB;
        if (ev.kind === "start" && openStart === undefined) {
          openStart = ev.atMs;
        } else if (ev.kind === "stop" && openStart !== undefined) {
          runningMs += Math.max(0, ev.atMs - openStart);
          openStart = undefined;
        }
      }
      const resolvedProvider = provider ?? primaryProvider ?? "local";
      if (openStart !== undefined) {
        runningMs += Math.max(0, nowMs - openStart);
      }
      const pRow = byProvider.get(resolvedProvider);
      const tier = pRow?.economics ? selectPriceTier(pRow.economics, memoryMiB) : undefined;
      const hourlyUsd = tier?.running_usd_per_hour ?? pRow?.cost?.per_hour ?? 0;
      const billingModel =
        pRow?.economics?.billing_model ?? (hourlyUsd === 0 ? "local_free" : "payg");
      const runningHours = Number((runningMs / 3_600_000).toFixed(4));
      const estimatedUsd = Number((runningHours * hourlyUsd).toFixed(4));
      totalEstimatedUsd += estimatedUsd;
      entries.push({
        machine,
        provider: resolvedProvider,
        runningHours,
        hourlyUsd,
        estimatedUsd,
        billingModel,
      });
    }
    const report: JournalSpendReport = {
      currency: "USD",
      totalEstimatedUsd: Number(totalEstimatedUsd.toFixed(4)),
      entries,
    };
    if (warnings.length > 0) {
      report.degraded = true;
      report.warnings = warnings;
    }
    return report;
  }

  /** Lists machines currently observed in `swd`'s `machines` View (handles both live `{ current }` rows and flat rows). */
  async listMachines(opts?: CallOptions): Promise<MachineRow[]> {
    const rawRows = await this.view<Record<string, unknown>>("machines", undefined, opts);
    const out: MachineRow[] = [];
    for (const raw of rawRows) {
      const cur = (raw.current && typeof raw.current === "object" ? raw.current : raw) as Record<
        string,
        unknown
      >;
      const fleet = (cur.fleet && typeof cur.fleet === "object" ? cur.fleet : {}) as Record<
        string,
        unknown
      >;
      const machine = String(cur.machine ?? "");
      if (!machine) continue;
      out.push({
        ...cur,
        machine,
        name: String(fleet.name ?? cur.name ?? machine.split("/").pop() ?? machine),
        provider: String(
          fleet.provider ?? cur.provider ?? cur.provider_instance ?? machine.split("/")[0] ?? "auto",
        ),
        state: String(cur.observed ?? fleet.state ?? cur.state ?? "unknown"),
      });
    }
    return out;
  }

  /** Reads a structured `EvidenceRef` document from `swd`'s `evidence` View. */
  async readEvidence(
    ref: string,
    selector = "/",
    opts?: CallOptions,
  ): Promise<EvidenceDocument> {
    const page = await this.viewPage<{
      selector?: string;
      value?: unknown;
      offset?: number;
      text?: string;
    }>("evidence", { ref, selector }, opts);

    const chunks = page.rows
      .filter((r) => typeof r.text === "string")
      .sort((a, b) => (a.offset ?? 0) - (b.offset ?? 0));

    let text = "";
    let value: unknown;
    if (chunks.length > 0) {
      text = chunks.map((c) => c.text!).join("");
    }
    for (const r of page.rows) {
      if (r.value !== undefined) {
        value = r.value;
        if (!text && typeof r.value === "string") {
          text = r.value;
        }
        break;
      }
    }

    return {
      ref,
      selector,
      text,
      value,
      cursor: page.cursor,
      truncated: Boolean(page.omissions?.continuation),
    };
  }

  /** Reads a string member from a `swd` evidence artifact ref. */
  async readEvidenceString(ref: string, selector = "/", opts?: CallOptions): Promise<string> {
    const doc = await this.readEvidence(ref, selector, opts);
    return doc.text;
  }

  private async hydrateStream(value: unknown, selector: string, opts?: CallOptions): Promise<string> {
    if (typeof value === "string") return value;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const obj = value as Record<string, unknown>;
      const ref =
        typeof obj.ref === "string"
          ? obj.ref
          : typeof obj.artifact === "string"
            ? obj.artifact
            : undefined;
      if (ref) {
        return await this.readEvidenceString(ref, selector, opts);
      }
    }
    return "";
  }

  /** Ensures a machine exists and is running on `swd` (matches live `machine.create.v1` / `machine.start.v1` schemas). */
  async ensureMachine(opts: {
    name: string;
    provider?: string;
    memoryMiB?: number;
    arch?: string;
    base?: string;
    offline?: boolean;
    noCredentials?: boolean;
    noAgentCredentials?: boolean;
    context?: string;
  }): Promise<MachineRow> {
    const callOpts: CallOptions = { context: opts.context };
    const requestedProvider = opts.provider && opts.provider !== "auto" ? opts.provider : undefined;
    const matchesTarget = (m: MachineRow, qualifiedHint?: string): boolean => {
      if (qualifiedHint && m.machine === qualifiedHint) return true;
      const nameMatch =
        m.name === opts.name || m.machine === opts.name || m.machine.endsWith(`/${opts.name}`);
      if (!nameMatch) return false;
      if (!requestedProvider) return true;
      const inst = typeof m.provider_instance === "string" ? m.provider_instance : "";
      const prefix = m.machine.includes("/") ? m.machine.split("/")[0] : "";
      return (
        m.provider === requestedProvider ||
        inst === requestedProvider ||
        prefix === requestedProvider
      );
    };
    const existing = (await this.listMachines(callOpts)).find((m) => matchesTarget(m));
    let qualified = existing?.machine;
    let state = existing?.state;
    let resolvedProvider = existing?.provider;
    let resolvedInstance: string | undefined =
      typeof existing?.provider_instance === "string" && existing.provider_instance
        ? existing.provider_instance
        : undefined;

    if (!existing) {
      const args: Record<string, JsonValue> = { machine: opts.name };
      if (opts.provider && opts.provider !== "auto") {
        let instanceName = opts.provider;
        try {
          const providers = await this.view<Record<string, unknown>>("providers", undefined, callOpts);
          const unwrap = (p: Record<string, unknown>) =>
            (p.current && typeof p.current === "object" ? p.current : p) as Record<string, unknown>;
          const exactInstance = providers.find((p) => unwrap(p).instance === opts.provider);
          const matched = exactInstance ?? providers.find((p) => unwrap(p).kind === opts.provider);
          if (matched) {
            const cur = unwrap(matched);
            if (typeof cur.instance === "string" && cur.instance) {
              instanceName = cur.instance;
            }
          }
        } catch {
          // fall back to passing opts.provider directly
        }
        args.instance = instanceName;
        resolvedInstance = instanceName;
      }
      if (opts.memoryMiB !== undefined) args.memory_mib = opts.memoryMiB;
      if (opts.base) args.from = opts.base;
      if (opts.offline) args.offline = true;
      if (opts.noCredentials) args.no_credentials = true;
      if (opts.noAgentCredentials) args.no_agent_credentials = true;
      const op = await this.submitIntent("machine.create.v1", args, callOpts);
      const createdMeta = extractOperationMachineAndState(op.result);
      qualified = createdMeta.machine;
      state = createdMeta.state;

      const createdRow = (await this.listMachines(callOpts)).find((m) => matchesTarget(m, qualified));
      if (createdRow) {
        qualified = createdRow.machine;
        state = createdRow.state;
        resolvedProvider = createdRow.provider;
        if (typeof createdRow.provider_instance === "string" && createdRow.provider_instance) {
          resolvedInstance = createdRow.provider_instance;
        }
      }
    }

    const qualifyName = (raw?: string): string => {
      const base = raw && raw.length > 0 ? raw : opts.name;
      const slashIdx = base.indexOf("/");
      const bareName = slashIdx >= 0 ? base.slice(slashIdx + 1) : base;
      if (resolvedInstance && resolvedInstance !== "local") {
        return `${resolvedInstance}/${bareName}`;
      }
      return base;
    };

    const targetMachine = qualifyName(qualified);
    if (state !== "running") {
      const startOp = await this.submitIntent("machine.start.v1", { machine: targetMachine }, callOpts);
      const startedMeta = extractOperationMachineAndState(startOp.result);
      qualified = qualifyName(startedMeta.machine ?? targetMachine);
      state = startedMeta.state ?? "running";
    }

    return {
      machine: qualifyName(qualified ?? targetMachine),
      name: opts.name,
      provider: resolvedProvider ?? resolvedInstance ?? opts.provider ?? "auto",
      state: state ?? "running",
    };
  }

  async stopMachine(machine: string, opts?: CallOptions): Promise<void> {
    await this.submitIntent("machine.stop.v1", { machine }, opts);
  }

  async deleteMachine(machine: string, opts?: CallOptions & { force?: boolean }): Promise<void> {
    const args: Record<string, JsonValue> = { machine };
    if (opts?.force) args.force = true;
    try {
      await this.submitIntent("machine.delete.v1", args, opts);
    } catch (err) {
      if (
        opts?.force &&
        err instanceof SomewhereClientError &&
        err.code === "SW_PROVIDER_ACTION_UNSUPPORTED" &&
        /running/i.test(err.message)
      ) {
        await this.stopMachine(machine, opts);
        await this.submitIntent("machine.delete.v1", args, opts);
        return;
      }
      throw err;
    }
  }

  /** Executes a command inside a running machine via `machine.exec.v1` (live swd schema). */
  async exec(
    machine: string,
    argv: string[],
    opts?: CallOptions & {
      cwd?: string;
      env?: Record<string, string>;
      stdin?: string;
      timeoutSeconds?: number;
    },
  ): Promise<ExecResult> {
    let finalArgv = [...argv];
    if (opts?.env && Object.keys(opts.env).length > 0) {
      const pairs = Object.entries(opts.env).map(([k, v]) => `${k}=${v}`);
      finalArgv = ["env", ...pairs, ...finalArgv];
    }
    const args: Record<string, JsonValue> = {
      machine,
      argv: finalArgv,
    };
    if (opts?.cwd) {
      if (opts.cwd.startsWith("/")) {
        args.argv = ["/bin/sh", "-c", 'cd "$1" && shift && exec "$@"', "--", opts.cwd, ...finalArgv];
      } else {
        args.dir = opts.cwd;
      }
    }
    if (opts?.stdin !== undefined) args.stdin = opts.stdin;
    if (opts?.timeoutSeconds !== undefined) args.timeout_seconds = opts.timeoutSeconds;

    const op = await this.submitIntent("machine.exec.v1", args, opts);
    const res = op.result ?? {};
    const status =
      typeof res.status === "number" ? res.status : typeof res.exit === "number" ? res.exit : 0;
    let stdout = await this.hydrateStream(res.stdout, "/stdout", opts);
    let stderr = await this.hydrateStream(res.stderr, "/stderr", opts);
    if (!stdout && typeof res.stdout_ref === "string") {
      stdout = await this.readEvidenceString(res.stdout_ref, "/stdout", opts);
    }
    if (!stderr && typeof res.stderr_ref === "string") {
      stderr = await this.readEvidenceString(res.stderr_ref, "/stderr", opts);
    }
    return { status, stdout, stderr, operationId: op.id };
  }

  /** Atomically writes a file inside `machine` using base64 over `machine.exec.v1`. */
  async writeFile(
    machine: string,
    path: string,
    content: string,
    opts?: CallOptions & { mode?: string },
  ): Promise<void> {
    const b64 = Buffer.from(content, "utf8").toString("base64");
    const mode = opts?.mode ?? "0644";
    const script = [
      "set -eu",
      'TARGET="$1"',
      'MODE="$2"',
      'DIR="$(dirname "$TARGET")"',
      'TMP="/tmp/forge-write.$$"',
      "trap 'rm -f \"$TMP\"' EXIT",
      'base64 -d > "$TMP"',
      'chmod "$MODE" "$TMP"',
      'if mkdir -p "$DIR" 2>/dev/null && mv -f "$TMP" "$TARGET" 2>/dev/null; then exit 0; fi',
      'if command -v sudo >/dev/null 2>&1; then sudo mkdir -p "$DIR" && sudo mv -f "$TMP" "$TARGET" && exit 0; fi',
      'mkdir -p "$DIR"',
      'mv -f "$TMP" "$TARGET"',
    ].join("\n");
    const res = await this.exec(machine, ["sh", "-c", script, "--", path, mode], {
      ...opts,
      stdin: b64,
    });
    if (res.status !== 0) {
      throw new SomewhereClientError(
        "SW_FILE_WRITE_FAILED",
        `writing ${path} in ${machine} failed (exit ${res.status}): ${res.stderr.trim() || res.stdout.trim()}`,
      );
    }
  }

  async vpnOn(
    profile: string,
    opts?: CallOptions & { machine?: string; verifyHosts?: string[] },
  ): Promise<void> {
    const args: Record<string, JsonValue> = profile ? { vpn: profile } : {};
    await this.submitIntent("vpn.on.v1", args, opts);
    if (opts?.machine && opts.verifyHosts && opts.verifyHosts.length > 0) {
      await this.submitIntent(
        "network.verify.v1",
        {
          guest: opts.machine,
          services: opts.verifyHosts.map((host) => ({
            service: host,
            host,
            port: 443,
            protocol: "https",
            dns: "private",
          })),
        },
        opts,
      );
    }
  }

  async grantAccess(machine: string, service: string, opts?: CallOptions): Promise<void> {
    await this.submitIntent("access.grant.v1", { machine, destination: service }, opts);
  }

  async revokeAccess(machine: string, service: string, opts?: CallOptions): Promise<void> {
    await this.submitIntent("access.revoke.v1", { machine, destination: service }, opts);
  }
}

