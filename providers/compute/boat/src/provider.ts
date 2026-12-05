/**
 * Forge compute provider for `boat.dev` isolated Linux VM sandboxes.
 *
 * All outbound traffic travels through the Forge broker Unix socket under the
 * declared `boat` HTTPS destination (`Authorization: Bearer <BOAT_API_KEY>` added
 * by `forge-broker`). Every mutating call passes `Idempotency-Key: cx.key` and
 * stamps canonical `forge.*` labels on sandboxes.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  defaultLookupByAttempt,
  defineComputeProvider,
  fetchOperationState,
  fetchWithEtag,
  cleanMetadata,
  SW_META_INSTANCE,
  formatBenchmarkNote,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  readBenchmarkNote,
  readAttempt,
  Reason,
  Refusal,
  requireExitStatus,
  shellQuote,
  sleepAbortable,
  State,
  verbStartsFrom,
  type AccountIdentity,
  type Action,
  type AllocateContext,
  type AllocateRequest,
  type AllocationReceipt,
  type Attempted,
  type CaptureReceipt,
  type CaptureRef,
  type Clock,
  type ComputeInstance,
  type ComputeProviderApp,
  type DeleteRequest,
  type EffectContext,
  type Found,
  type HttpResponse,
  type InventoryPage,
  type InventoryQuery,
  type JsonValue,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type PreviewAccess,
  type PriceTier,
  type ProviderEconomics,
  type RanResult,
  type ReadContext,
  type ReadinessReading,
  type ReapAction,
  type Resource,
  type RestoreRequest,
  type RunOutputWriter,
  type RunRequest,
  type Standing,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_BOAT_BASE = "https://boat.dev/api/v1";
const DESTINATION = "boat";
const DEFAULT_TTL_SECONDS = 7200;

export const INLINE_STDIN_MAX_BYTES = 48 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 48 * 1024;
export const STAGE_STDIN_CONCURRENCY = 2;
export const LONG_EXEC_THRESHOLD_MS = 540_000;
export const SW_PROVIDER_RATE_LIMITED = "SW_PROVIDER_RATE_LIMITED";
export const DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL = 12;
export const DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX = 3;
export const DEFAULT_EXEC_SEMAPHORE_WAIT_MS = 30_000;
export const DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS = 15_000;
export const DEFAULT_GUEST_EXEC_READY_POLL_MS = 500;
export const DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS = 5;
const DETACHED_POLL_INTERVAL_MS = 1500;
const DETACHED_READ_SLICE_BYTES = 64 * 1024;
const DETACHED_MAX_DRAIN_POLLS = 256;
const SAVED_SNAPSHOT_POLL_MS = 2_000;
const SAVED_SNAPSHOT_WAIT_MS = 300_000;

export interface BoatProviderOptions {
  base?: string;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
  longExecThresholdMs?: number;
  detachedPollIntervalMs?: number;
}

/**
 * Lightweight FIFO async semaphore with bounded wait timeout and AbortSignal support.
 * Returns a one-shot idempotent releaser so permits are always returned cleanly in `finally`.
 */
export class AsyncSemaphore {
  private inFlight = 0;
  private readonly waiters: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
    cleanup: () => void;
  }> = [];

  constructor(private readonly limit: number) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new RangeError(`AsyncSemaphore limit must be a positive integer, got ${limit}`);
    }
  }

  get active(): number {
    return this.inFlight;
  }

  get queued(): number {
    return this.waiters.length;
  }

  isIdle(): boolean {
    return this.inFlight === 0 && this.waiters.length === 0;
  }

  async acquire(options?: {
    timeoutMs?: number;
    signal?: AbortSignal;
    onTimeout?: () => Error;
  }): Promise<() => void> {
    if (options?.signal?.aborted) {
      throw options.signal.reason instanceof Error ? options.signal.reason : new Error("aborted");
    }
    if (this.inFlight < this.limit) {
      this.inFlight++;
      return this.makeReleaser();
    }
    const timeoutMs = options?.timeoutMs;
    if (timeoutMs !== undefined && timeoutMs <= 0) {
      throw options?.onTimeout?.() ?? new Error("semaphore acquire timed out");
    }

    await new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const onAbort = () => {
        removeWaiter();
        cleanup();
        reject(options?.signal?.reason instanceof Error ? options.signal.reason : new Error("aborted"));
      };
      const cleanup = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        options?.signal?.removeEventListener("abort", onAbort);
      };
      const waiter = { resolve, reject, cleanup };
      const removeWaiter = () => {
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) this.waiters.splice(idx, 1);
      };

      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          removeWaiter();
          cleanup();
          reject(options?.onTimeout?.() ?? new Error(`semaphore acquire timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }
      options?.signal?.addEventListener("abort", onAbort, { once: true });
      this.waiters.push(waiter);
    });

    return this.makeReleaser();
  }

  private makeReleaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiters.shift();
      if (next) {
        next.cleanup();
        next.resolve();
      } else {
        this.inFlight = Math.max(0, this.inFlight - 1);
      }
    };
  }
}

export interface BoatConfig {
  size?: "small" | "default" | "large" | "xlarge";
  ttl_seconds?: number;
  region?: string;
  max_memory_mib?: number;
  from?: string;
  expose_ports?: number[];
  benchmark_history_path?: string;
}

export interface HostedPortInfo {
  port: number;
  url: string;
  token_protected: boolean;
}

/** Strips any `_token` query parameter from a Boat hosted URL so tokens never enter receipts or views. */
export function stripHostedUrlToken(rawUrl: string): { cleanUrl: string; tokenProtected: boolean } {
  try {
    const parsed = new URL(rawUrl);
    const tokenProtected = parsed.searchParams.has("_token");
    parsed.searchParams.delete("_token");
    return { cleanUrl: parsed.toString().replace(/\/+$/, ""), tokenProtected };
  } catch {
    return {
      cleanUrl: rawUrl.replace(/[?&]_token=[^&]*/g, "").replace(/[?&]$/, ""),
      tokenProtected: rawUrl.includes("_token="),
    };
  }
}

const URL_TOKEN_KEYS = new Set([
  "address",
  "url",
  "hostedUrl",
  "hosted_url",
  "launchUrl",
  "launch_url",
  "previewUrl",
  "preview_url",
]);

/** Recursively strips `_token` query parameters from URL/address fields in receipt `native` payloads. */
export function sanitizeSandboxForReceipt(value: unknown): JsonValue {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") {
    return value.includes("_token=") ? stripHostedUrlToken(value).cleanUrl : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeSandboxForReceipt(item));
  }
  if (typeof value === "object") {
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined) continue;
      if (typeof v === "string" && (URL_TOKEN_KEYS.has(k) || v.includes("_token="))) {
        out[k] = stripHostedUrlToken(v).cleanUrl;
      } else {
        out[k] = sanitizeSandboxForReceipt(v);
      }
    }
    return out;
  }
  return String(value);
}

export { formatBenchmarkNote as formatBenchmarkPerfNote };

export function readLatestBenchmarkNote(instanceId: string, overridePath?: string): string | undefined {
  return readBenchmarkNote(instanceId, { overridePath, kind: "boat" });
}

interface BoatSandbox {
  id: string;
  name: string;
  state: string;
  generation?: number;
  type?: string;
  memory_mib?: number;
  memoryGB?: number;
  address?: string;
  ip?: string | null;
  labels?: Record<string, string>;
  created_at?: string;
  createdAt?: string;
  updated_at?: string;
  updatedAt?: string;
}

interface BoatSavedSnapshot {
  name: string;
  status?: string;
  sourceSandboxId?: string;
  snapshotId?: string | null;
  type?: string;
  createdAt?: string;
  updatedAt?: string;
  error?: string | null;
  id?: string;
  sandbox_id?: string;
  sandbox_name?: string;
  labels?: Record<string, string>;
}

interface BoatOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
  at?: string;
}

interface BoatErrorBody {
  error?: string;
  code?: string;
  message?: string;
  state?: string;
  revision?: number;
  reason?: string;
}

function slugifyInstance(instanceId: string): string {
  return (instanceId.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "inst").slice(0, 24);
}

export function snapshotPrefixFor(instanceId: string): string {
  return `forge-${slugifyInstance(instanceId)}-`;
}

export function savedSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 24);
  return `${snapshotPrefixFor(instanceId)}${digest}`;
}

function unwrapSandbox(raw: unknown): BoatSandbox | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const obj = raw as { sandbox?: BoatSandbox } & Partial<BoatSandbox>;
  if (obj.sandbox && typeof obj.sandbox.id === "string") return obj.sandbox;
  if (typeof obj.id === "string" && typeof obj.name === "string") return obj as BoatSandbox;
  return undefined;
}

function unwrapSavedSnapshot(raw: unknown): BoatSavedSnapshot | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const obj = raw as { snapshot?: BoatSavedSnapshot } & Partial<BoatSavedSnapshot>;
  if (obj.snapshot && typeof obj.snapshot.name === "string") return obj.snapshot;
  if (typeof obj.name === "string") return obj as BoatSavedSnapshot;
  if (typeof obj.id === "string") return { ...(obj as BoatSavedSnapshot), name: obj.id };
  return undefined;
}

function sizeToMemoryMiB(size?: string): number {
  if (size === "small") return 4096;
  if (size === "large") return 16384;
  if (size === "xlarge") return 32768;
  return 8192;
}

function memoryMiBToBoatType(memoryMiB?: number, configuredSize?: BoatConfig["size"]): string {
  if (configuredSize) return configuredSize;
  if (memoryMiB === undefined) return "default";
  if (memoryMiB <= 4096) return "small";
  if (memoryMiB >= 32768) return "xlarge";
  if (memoryMiB >= 16384) return "large";
  return "default";
}

function formatCompactTtl(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

function mapBoatState(raw: string): MachineState {
  const s = raw.toLowerCase();
  if (s === "running" || s === "ready" || s === "idle") return State.running();
  if (s === "stopped" || s === "archived" || s === "suspended" || s === "paused_disk") return State.stopped();
  if (s === "paused") return State.paused(raw);
  if (s === "failed" || s === "error" || s === "dead") return State.broken(raw);
  return State.moving(raw);
}

function sandboxToResource(sb: BoatSandbox, defaultMemMiB: number): Resource {
  const rawAddr = sb.address ?? sb.ip ?? undefined;
  const addr = rawAddr ? stripHostedUrlToken(rawAddr).cleanUrl : undefined;
  const meta = cleanMetadata(sb.labels);
  return {
    id: sb.id,
    name: sb.name,
    external_id: sb.id,
    generation: sb.generation ?? 1,
    state: mapBoatState(sb.state),
    platform: { os: "linux", arch: "amd64" },
    memory_mib:
      sb.memory_mib ??
      (typeof sb.memoryGB === "number" && sb.memoryGB > 0 ? Math.round(sb.memoryGB * 1024) : defaultMemMiB),
    actions: ["start", "stop"],
    ...(addr ? { address: addr } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function parseError(res: HttpResponse): BoatErrorBody {
  try {
    return JSON.parse(res.text()) as BoatErrorBody;
  } catch {
    return { message: res.text() || `HTTP ${res.status}` };
  }
}

function isReplayed(res: HttpResponse): boolean {
  return res.header("idempotent-replayed") === "true";
}

class BoatInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  private readonly defaultMemMiB: number;
  private readonly maxConcurrentExecGlobal: number;
  private readonly maxConcurrentExecPerSandbox: number;
  private readonly execSemaphoreWaitMs: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly longExecThresholdMs: number;
  private readonly detachedPollIntervalMs: number;
  private readonly globalExecSemaphore: AsyncSemaphore;
  private readonly perSandboxSemaphores = new Map<string, AsyncSemaphore>();

  constructor(
    private readonly instanceId: string,
    private readonly config: BoatConfig,
    private readonly net: Net,
    private readonly baseUrl: string,
    private readonly clock?: Clock,
    runtimeOptions?: Omit<BoatProviderOptions, "base">,
  ) {
    this.defaultMemMiB = sizeToMemoryMiB(config.size);
    this.defaultTtlSeconds = config.ttl_seconds ?? DEFAULT_TTL_SECONDS;
    this.maxConcurrentExecGlobal = runtimeOptions?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL;
    this.maxConcurrentExecPerSandbox = runtimeOptions?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX;
    this.execSemaphoreWaitMs = runtimeOptions?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS;
    this.guestExecReadyTimeoutMs = runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.longExecThresholdMs = runtimeOptions?.longExecThresholdMs ?? LONG_EXEC_THRESHOLD_MS;
    this.detachedPollIntervalMs = runtimeOptions?.detachedPollIntervalMs ?? DETACHED_POLL_INTERVAL_MS;
    this.globalExecSemaphore = new AsyncSemaphore(this.maxConcurrentExecGlobal);
  }

  private getSandboxSemaphore(sandboxId: string): AsyncSemaphore {
    let sem = this.perSandboxSemaphores.get(sandboxId);
    if (!sem) {
      sem = new AsyncSemaphore(this.maxConcurrentExecPerSandbox);
      this.perSandboxSemaphores.set(sandboxId, sem);
    }
    return sem;
  }

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DESTINATION, { method: "GET", path: "/limits", timeoutMs: 10_000, signal: cx.signal });
      if (res.status === 200) {
        const b = parseUpstreamJson<{ accountId?: string; organizationId?: string; orgId?: string; teamId?: string; userId?: string }>(res, {
          provider: "boat",
          action: "inventory",
          isWrite: false,
        });
        const acct = b.accountId?.trim() || b.organizationId?.trim() || b.orgId?.trim() || b.teamId?.trim() || b.userId?.trim();
        if (acct) return { kind: "boat", accountId: acct };
      }
    } catch {
      // Fall back to non-secret endpoint/region scope.
    }
    try {
      const host = new URL(this.baseUrl).host;
      if (host) return { kind: "boat", accountId: `${host}${this.config.region?.trim() ? `:${this.config.region.trim()}` : ""}` };
    } catch {
      // Ignore malformed URL.
    }
    return undefined;
  }

  private resolveLabels(
    cx: AllocateContext | EffectContext,
    request?: {
      purpose?: string;
      metadata?: Record<string, string>;
      reap_action?: ReapAction;
      lease_until?: string;
    },
  ): Record<string, string> {
    const built = buildForgeMetadata({
      attemptKey: cx.key,
      instanceId: this.instanceId,
      daemon: cx.daemon,
      leaseUntil: request?.lease_until,
      reapAction: request?.reap_action,
      requestMetadata: request?.metadata,
    });
    const base =
      cx.metadata && Object.keys(cx.metadata).length > 0
        ? { ...built, ...cx.metadata }
        : { ...built };
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private resolveTtlSeconds(cx: EffectContext, leaseUntil?: string): number {
    if (leaseUntil) {
      const parsed = Date.parse(leaseUntil);
      if (Number.isFinite(parsed)) {
        const nowMs = this.clock ? this.clock.now().getTime() : Date.now();
        return Math.max(60, Math.ceil((parsed - nowMs) / 1000));
      }
    }
    return Math.max(60, Math.round(cx.ttlSeconds ?? this.defaultTtlSeconds));
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ revision: number; sandboxes: BoatSandbox[]; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DESTINATION, {
      method: "GET",
      path: `/sandboxes?label=${encodeURIComponent(`${SW_META_INSTANCE}=${this.instanceId}`)}`,
      ifNoneMatch,
      signal,
    });
    if (res.notModified) return { revision: 0, sandboxes: [], etag: res.etag, notModified: true };
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)").withAction("inventory");
    }
    if (res.status !== 200) {
      const body = parseError(res.response);
      throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
    }
    const payload = parseUpstreamJson<{ revision?: number; sandboxes?: unknown; items?: unknown }>(res.response, {
      provider: "boat",
      action: "inventory",
      isWrite: false,
    });
    const rawList = Array.isArray(payload.sandboxes)
      ? payload.sandboxes
      : Array.isArray(payload.items)
        ? payload.items
        : undefined;
    if (!rawList) {
      throw invalidUpstreamEnvelope(res.response, "object with sandboxes or items array", {
        provider: "boat",
        action: "inventory",
        isWrite: false,
      });
    }
    const all: BoatSandbox[] = [];
    for (const entry of rawList) {
      if (
        !entry ||
        typeof entry !== "object" ||
        typeof (entry as Partial<BoatSandbox>).id !== "string" ||
        typeof (entry as Partial<BoatSandbox>).name !== "string"
      ) {
        throw invalidUpstreamEnvelope(res.response, "sandbox objects with string id and name", {
          provider: "boat",
          action: "inventory",
          isWrite: false,
        });
      }
      all.push(entry as BoatSandbox);
    }
    const owned = all.filter((sb) =>
      isOwnedMachine(
        { name: sb.name, id: sb.id, metadata: sb.labels },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    return { revision: payload.revision ?? 0, sandboxes: owned, etag: res.etag };
  }

  private ownsSnapshotName(name: string): boolean {
    return !name.startsWith("forge-") || name.startsWith(snapshotPrefixFor(this.instanceId));
  }

  private async getSavedSnapshot(
    name: string,
    signal?: AbortSignal,
    isWrite = false,
  ): Promise<{ found: true; snapshot: BoatSavedSnapshot } | { found: false }> {
    const res = await this.net.http(DESTINATION, { method: "GET", path: `/saved-snapshots/${encodeURIComponent(name)}`, signal });
    if (res.status === 401) throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)");
    if (res.status === 404) return { found: false };
    if (res.status !== 200) {
      const body = parseError(res);
      throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
    }
    const snap = unwrapSavedSnapshot(
      parseUpstreamJson<unknown>(res, { provider: "boat", action: "checkpoint", resource: name, isWrite }),
    );
    return snap ? { found: true, snapshot: snap } : { found: false };
  }

  private async waitForSavedSnapshot(name: string, initial: BoatSavedSnapshot, signal?: AbortSignal): Promise<BoatSavedSnapshot> {
    let snap = initial;
    const deadline = Date.now() + SAVED_SNAPSHOT_WAIT_MS;
    while (snap.status === "saving") {
      if (Date.now() >= deadline) {
        throw new OutcomeUnknown("checkpoint", `saved snapshot ${name} is still saving after ${SAVED_SNAPSHOT_WAIT_MS / 1000}s`);
      }
      await sleepAbortable(SAVED_SNAPSHOT_POLL_MS, signal);
      const got = await this.getSavedSnapshot(name, signal, true);
      if (!got.found) throw new OutcomeUnknown("checkpoint", `saved snapshot ${name} disappeared while saving`);
      snap = got.snapshot;
    }
    if (snap.status === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, snap.error ?? `saved snapshot ${name} failed`).withAction("checkpoint").withResource(name);
    }
    return snap;
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<BoatOperation>(key, {
      http: {
        net: this.net,
        destination: DESTINATION,
        path: `/operations/${encodeURIComponent(key)}`,
        notFoundStatuses: [403],
        unauthorizedMessage: "boat.dev rejected the bearer token (401 unauthorized)",
        signal,
      },
    });
  }

  private async sendWrite(
    action: Action,
    key: string,
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
    extraHeaders?: Record<string, string>,
    timeoutMs?: number,
  ): Promise<HttpResponse> {
    const res = await orUnknown(action, () =>
      this.net.http(DESTINATION, {
        method,
        path,
        headers: { "Idempotency-Key": key, ...(extraHeaders ?? {}) },
        json: body,
        signal,
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      }),
    );
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)").withAction(action);
    }
    if (res.status === 403) {
      const errBody = parseError(res);
      const reason =
        errBody.reason === "SW_ACCESS_NOT_GRANTED" || errBody.reason === "SW_ACCESS_EXPIRED"
          ? Reason.SW_PROVIDER_CREDENTIALS_EXPIRED
          : Reason.SW_PROVIDER_FAILED;
      throw new Refusal(reason, errBody.message ?? `broker refused ${method} ${path} (403)`).withAction(action);
    }
    if (res.status === 422 || res.status === 409) {
      const errBody = parseError(res);
      if (errBody.error === "key_conflict" || errBody.code === "key_conflict" || errBody.code === "idempotency_key_reused") {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, errBody.message ?? `idempotency key ${key} was already used for another write`).withAction(action);
      }
    }
    if (res.status >= 500) {
      throw new OutcomeUnknown(action, parseError(res).message ?? `boat.dev answered HTTP ${res.status}`);
    }
    return res;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { sandboxes, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
      if (notModified) {
        return { resources: [], coverage: [{ scope: "inventory", status: "checked", complete: true }], ...(etag ? { etag } : {}), not_modified: true };
      }
      const filtered = query.names.length > 0 ? sandboxes.filter((sb) => query.names.includes(sb.name)) : sandboxes;
      return {
        resources: filtered.map((sb) => sandboxToResource(sb, this.defaultMemMiB)),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
        ...(etag ? { etag } : {}),
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
      return {
        resources: [],
        coverage: [{ scope: "inventory", status: "unavailable", complete: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    }
  }

  private async waitForSandboxSettled(sb: BoatSandbox, signal?: AbortSignal, expectedKind?: "running" | "stopped"): Promise<BoatSandbox> {
    const settled = (candidate: BoatSandbox): boolean => {
      const kind = mapBoatState(candidate.state).kind;
      if (kind === "broken") return true;
      if (kind === "moving") return false;
      return !expectedKind || kind === expectedKind;
    };
    if (settled(sb)) return sb;
    let current = sb;
    const deadline = Date.now() + (expectedKind === "stopped" ? 30_000 : 90_000);
    while (Date.now() < deadline && !settled(current) && !signal?.aborted) {
      await sleepAbortable(500, signal).catch(() => {});
      if (signal?.aborted) break;
      try {
        const res = await this.net.http(DESTINATION, { method: "GET", path: `/sandboxes/${encodeURIComponent(current.id)}`, signal });
        if (res.status === 200) {
          const got = unwrapSandbox(parseUpstreamJson<unknown>(res, { provider: "boat", isWrite: true }));
          if (got) current = got;
        }
      } catch {
        // retry until deadline or abort
      }
    }
    return current;
  }

  private async exposeConfiguredPorts(
    sb: BoatSandbox,
    signal?: AbortSignal,
    idempotencyPrefix?: string,
  ): Promise<{ hosted: HostedPortInfo[]; errors: Array<{ port: number; error: string }> }> {
    const ports = this.config.expose_ports;
    if (!ports?.length || mapBoatState(sb.state).kind !== "running") return { hosted: [], errors: [] };
    const results = await Promise.allSettled(
      ports.map(async (port): Promise<HostedPortInfo> => {
        const res = await this.net.http(DESTINATION, {
          method: "POST",
          path: `/sandboxes/${encodeURIComponent(sb.id)}/host`,
          json: { port, title: `${sb.name}:${port}` },
          headers: { "Idempotency-Key": `${idempotencyPrefix ?? sb.id}:host:${port}` },
          signal,
        });
        if (res.status >= 200 && res.status < 300) {
          const payload = parseUpstreamJson<{ url?: string; host?: { url?: string }; hostedUrl?: string }>(res, {
            provider: "boat",
            isWrite: false,
          });
          const rawUrl = payload.url ?? payload.host?.url ?? payload.hostedUrl;
          if (typeof rawUrl === "string" && rawUrl.length > 0) {
            const { cleanUrl, tokenProtected } = stripHostedUrlToken(rawUrl);
            return { port, url: cleanUrl, token_protected: tokenProtected };
          }
          throw new Error(`boat.dev /host for port ${port} returned no URL`);
        }
        throw new Error(`boat.dev /host for port ${port} returned HTTP ${res.status}: ${parseError(res).message ?? res.text()}`);
      }),
    );
    const hosted: HostedPortInfo[] = [];
    const errors: Array<{ port: number; error: string }> = [];
    for (let i = 0; i < results.length; i++) {
      const settled = results[i]!;
      const port = ports[i]!;
      if (settled.status === "fulfilled") {
        hosted.push(settled.value);
      } else {
        const reason = settled.reason;
        errors.push({ port, error: reason instanceof Error ? reason.message : String(reason) });
      }
    }
    return { hosted, errors };
  }

  private async waitForGuestExecReady(
    sandboxId: string,
    key: string,
    signal?: AbortSignal,
    machineName?: string,
    action: Action = "start",
  ): Promise<void> {
    const deadline = Date.now() + this.guestExecReadyTimeoutMs;
    let attempt = 0;
    let lastError = "guest exec channel did not answer";

    while (true) {
      if (signal?.aborted) {
        throw new OutcomeUnknown(action, `guest exec readiness probe aborted on ${machineName ?? sandboxId}`);
      }
      const remainingMs = deadline - Date.now();
      const probeTimeoutSeconds = Math.max(1, Math.min(this.guestExecProbeTimeoutSeconds, Math.ceil(Math.max(1_000, remainingMs) / 1000)));
      const probeHttpTimeoutMs = Math.max(1_000, Math.min(probeTimeoutSeconds * 1000 + 2_000, Math.max(1_000, remainingMs)));
      try {
        const res = await this.execSingleCommand(
          sandboxId,
          `${key}-exec-ready-${attempt++}`,
          "/bin/true",
          probeTimeoutSeconds,
          signal,
          machineName,
          probeHttpTimeoutMs,
        );
        if (res.kind === "ran" && res.exitCode === 0) {
          return;
        }
        if (res.kind === "not_running") {
          lastError = `sandbox exec not ready yet (state=${res.state.kind})`;
        } else {
          lastError = `/bin/true exited ${res.exitCode}${res.stderr.trim() ? `: ${res.stderr.trim()}` : ""}`;
        }
      } catch (err) {
        if (signal?.aborted) {
          throw new OutcomeUnknown(action, `guest exec readiness probe aborted on ${machineName ?? sandboxId}`);
        }
        if (
          err instanceof Refusal &&
          (err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED ||
            err.reason === Reason.SW_PROVIDER_TARGET_ABSENT ||
            err.reason === Reason.SW_PROVIDER_KEY_CONFLICT)
        ) {
          throw err;
        }
        lastError = err instanceof Error ? err.message : String(err);
      }

      const leftMs = deadline - Date.now();
      if (leftMs <= 0) {
        throw new OutcomeUnknown(
          action,
          `guest exec channel on ${machineName ?? sandboxId} did not become ready within ${Math.ceil(this.guestExecReadyTimeoutMs / 1000)}s after ${attempt} probe(s): ${lastError}`,
        );
      }
      await sleepAbortable(Math.min(this.guestExecReadyPollMs, leftMs), signal).catch(() => {});
    }
  }

  private async settleAndEnrich(
    rawSb: BoatSandbox,
    labels: Record<string, string> | undefined,
    signal?: AbortSignal,
    expectedKind?: "running" | "stopped",
    idempotencyPrefix?: string,
    action: Action = "create",
  ): Promise<{ resource: Resource; native: JsonValue }> {
    if (labels) rawSb.labels = { ...labels, ...(rawSb.labels ?? {}) };
    const sb = await this.waitForSandboxSettled(rawSb, signal, expectedKind);
    if (labels) sb.labels = { ...labels, ...(sb.labels ?? {}) };
    if (mapBoatState(sb.state).kind === "running") {
      await this.waitForGuestExecReady(sb.id, idempotencyPrefix ?? sb.id, signal, sb.name, action);
    }
    const { hosted, errors } = await this.exposeConfiguredPorts(sb, signal, idempotencyPrefix);
    const resource = sandboxToResource(sb, this.defaultMemMiB);
    const nativeObj = sanitizeSandboxForReceipt(sb) as Record<string, JsonValue>;
    if (hosted.length > 0) {
      resource.address = hosted[0]!.url;
      nativeObj.hosted_ports = hosted as unknown as JsonValue;
    }
    if (errors.length > 0) {
      nativeObj.hosted_port_errors = errors as unknown as JsonValue;
      nativeObj.port_exposure_status = hosted.length > 0 ? "partial" : "failed";
    }
    return { resource, native: nativeObj };
  }

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `boat-${cx.key.slice(0, 12)}`;
    try {
      const { sandboxes } = await this.listSandboxes(cx.signal);
      const byKey = sandboxes.find((sb) => readAttempt(sb.labels) === cx.key);
      if (byKey) {
        if (byKey.name !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${byKey.name}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        const { resource, native } = await this.settleAndEnrich(byKey, undefined, cx.signal, undefined, cx.key);
        return { action: "create", resource, repeated: true, native };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const labels = this.resolveLabels(cx, request);
    const payload: Record<string, unknown> = {
      name,
      type: memoryMiBToBoatType(request.spec.memory_mib, this.config.size),
      ttlSeconds: this.resolveTtlSeconds(cx, request.lease_until),
      labels,
      ...(this.config.from ? { from: this.config.from } : {}),
    };

    const res = await this.sendWrite("create", cx.key, "POST", "/sandboxes", payload, cx.signal);
    if (res.status === 201 || res.status === 200 || res.status === 202) {
      const raw = parseUpstreamJson<unknown>(res, {
        provider: "boat",
        action: "create",
        resource: name,
        isWrite: true,
      });
      const sb = unwrapSandbox(raw);
      if (!sb || typeof sb.state !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id, name, and state", {
          provider: "boat",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      const { resource, native } = await this.settleAndEnrich(sb, labels, cx.signal, undefined, cx.key);
      return { action: "create", resource, repeated: isReplayed(res), native };
    }
    const errBody = parseError(res);
    if (res.status === 409 && (errBody.error === "name_taken" || errBody.code === "name_taken")) {
      throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, `${name} is already listed`)
        .withAction("create")
        .withResource(name)
        .withConstraint(verbStartsFrom("allocate"));
    }
    if (res.status === 429) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        errBody.message ?? `boat.dev start rate limit reached (HTTP 429) while creating ${name}; pace bursts within the plan start window`,
      )
        .withAction("create")
        .withResource(name);
    }
    if (res.status === 402) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `boat.dev credit/allowance required (HTTP 402) while creating ${name}`)
        .withAction("create")
        .withResource(name);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `create ${name} failed with HTTP ${res.status}`)
      .withAction("create")
      .withResource(name);
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const prev = await orUnknown("delete", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status === 200) {
      if (prev.operation.method !== "DELETE" || !prev.operation.path.startsWith("/sandboxes/")) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const sb = prev.operation.response as BoatSandbox;
      if (sb.id !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${sb.id}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      return {
        action: "delete",
        resource: sandboxToResource(sb, this.defaultMemMiB),
        repeated: true,
        native: sanitizeSandboxForReceipt(sb),
      };
    }

    const sandboxes = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const target = sandboxes.find((sb) => sb.id === request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox with ID ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    admitVerb("delete", target.name, { kind: "listed", state: mapBoatState(target.state) });
    if ((target.generation ?? 1) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.name} is at generation ${target.generation ?? 1}, not ${request.generation}`)
        .withAction("delete")
        .withResource(target.name);
    }

    const res = await this.sendWrite("delete", cx.key, "DELETE", `/sandboxes/${encodeURIComponent(target.id)}`, undefined, cx.signal, {
      "X-Ascii-Confirm-Delete": target.id,
    });
    if (res.status === 200 || res.status === 202) {
      const body = parseUpstreamJson<{ sandbox?: BoatSandbox } & Partial<BoatSandbox>>(res, {
        provider: "boat",
        action: "delete",
        resource: target.name,
        isWrite: true,
      });
      const unwrapped = unwrapSandbox(body);
      const sb = unwrapped && typeof unwrapped.state === "string" ? unwrapped : target;
      return {
        action: "delete",
        resource: sandboxToResource(sb, this.defaultMemMiB),
        repeated: isReplayed(res),
        native: sanitizeSandboxForReceipt(body),
      };
    }
    const errBody = parseError(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `${target.name} absent`).withAction("delete").withResource(target.name);
    }
    if (res.status === 409 && errBody.error === "generation_changed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, errBody.message ?? `${target.name} changed`).withAction("delete").withResource(target.name);
    }
    if (res.status === 409 && errBody.error === "sandbox_running") {
      admitVerb("delete", target.name, { kind: "listed", state: State.running() });
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `delete ${target.name} failed with HTTP ${res.status}`)
      .withAction("delete")
      .withResource(target.name);
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const endpointAction = action === "start" ? "resume" : "stop";
    const prev = await orUnknown(action, () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status === 200) {
      if (prev.operation.method !== "POST" || !prev.operation.path.endsWith(`/${endpointAction}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: BoatSandbox; changed: boolean };
      return {
        action,
        resource: sandboxToResource(payload.sandbox, this.defaultMemMiB),
        changed: payload.changed,
        repeated: true,
        native: sanitizeSandboxForReceipt(payload),
      };
    }

    const sandboxes = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    const standing: Standing = found ? { kind: "listed", state: mapBoatState(found.state) } : { kind: "unlisted" };
    admitVerb(action, target.resource, standing);
    if (found && target.generation !== undefined && found.generation !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found.generation}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const wantKind = action === "start" ? "running" : "stopped";
    const res = await this.sendWrite(action, cx.key, "POST", `/sandboxes/${encodeURIComponent(found!.id)}/${endpointAction}`, undefined, cx.signal);
    if (res.status === 200 || res.status === 202) {
      const payload = parseUpstreamJson<{ sandbox?: BoatSandbox; changed?: boolean }>(res, {
        provider: "boat",
        action,
        resource: target.resource,
        isWrite: true,
      });
      let sb = unwrapSandbox(payload);
      if (!sb) {
        const getRes = await orUnknown(action, () =>
          this.net.http(DESTINATION, { method: "GET", path: `/sandboxes/${encodeURIComponent(found!.id)}`, signal: cx.signal }),
        );
        if (getRes.status === 200) {
          sb = unwrapSandbox(
            parseUpstreamJson<unknown>(getRes, { provider: "boat", action, resource: target.resource, isWrite: true }),
          );
        }
      }
      sb = await this.waitForSandboxSettled(sb ?? { ...found!, state: action === "start" ? "running" : "archived" }, cx.signal, wantKind);
      if (action === "start" && mapBoatState(sb.state).kind === "running") {
        await this.waitForGuestExecReady(sb.id, cx.key, cx.signal, sb.name, action);
      }
      return {
        action,
        resource: sandboxToResource(sb, this.defaultMemMiB),
        changed: payload.changed ?? true,
        repeated: isReplayed(res),
        native: sanitizeSandboxForReceipt(payload),
      };
    }
    const errBody = parseError(res);
    if (res.status === 400 || res.status === 409) {
      let latest = found!;
      try {
        const getRes = await this.net.http(DESTINATION, { method: "GET", path: `/sandboxes/${encodeURIComponent(found!.id)}`, signal: cx.signal });
        if (getRes.status === 200) {
          latest = unwrapSandbox(parseUpstreamJson<unknown>(getRes, { provider: "boat", action, isWrite: false })) ?? latest;
        }
      } catch {
        // fall through to standing check
      }
      latest = await this.waitForSandboxSettled(latest, cx.signal, wantKind);
      if (mapBoatState(latest.state).kind === wantKind) {
        if (action === "start") {
          await this.waitForGuestExecReady(latest.id, cx.key, cx.signal, latest.name, action);
        }
        return {
          action,
          resource: sandboxToResource(latest, this.defaultMemMiB),
          changed: false,
          repeated: false,
          native: sanitizeSandboxForReceipt(latest),
        };
      }
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `the instance lists no sandbox ${target.resource}`)
        .withAction(action)
        .withResource(target.resource);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `${action} ${target.resource} failed with HTTP ${res.status}`)
      .withAction(action)
      .withResource(target.resource);
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  private async execSingleCommand(
    sandboxId: string,
    key: string,
    command: string,
    timeoutSeconds: number,
    signal?: AbortSignal,
    machineName?: string,
    httpTimeoutMs?: number,
  ): Promise<{ kind: "not_running"; state: MachineState } | { kind: "ran"; exitCode: number; stdout: string; stderr: string }> {
    const resourceLabel = machineName ?? sandboxId;
    const waitDeadline = Date.now() + this.execSemaphoreWaitMs;
    const sandboxSem = this.getSandboxSemaphore(sandboxId);
    let releaseSandbox: (() => void) | undefined;
    let releaseGlobal: (() => void) | undefined;
    try {
      releaseSandbox = await sandboxSem.acquire({
        timeoutMs: Math.max(0, waitDeadline - Date.now()),
        signal,
        onTimeout: () =>
          new Refusal(
            SW_PROVIDER_RATE_LIMITED,
            `boat.dev exec concurrency limit reached for ${resourceLabel} (${this.maxConcurrentExecPerSandbox} in-flight per sandbox) after waiting ${this.execSemaphoreWaitMs}ms; retry once active commands finish or reduce parallel execs`,
          )
            .withAction("exec")
            .withResource(resourceLabel),
      });
      releaseGlobal = await this.globalExecSemaphore.acquire({
        timeoutMs: Math.max(0, waitDeadline - Date.now()),
        signal,
        onTimeout: () =>
          new Refusal(
            SW_PROVIDER_RATE_LIMITED,
            `boat.dev global exec concurrency limit reached (${this.maxConcurrentExecGlobal} in-flight across instance ${this.instanceId}) after waiting ${this.execSemaphoreWaitMs}ms; retry once active commands finish or reduce parallel execs`,
          )
            .withAction("exec")
            .withResource(resourceLabel),
      });

      const res = await this.sendWrite(
        "exec",
        key,
        "POST",
        `/sandboxes/${encodeURIComponent(sandboxId)}/commands`,
        { command, timeoutSeconds },
        signal,
        undefined,
        httpTimeoutMs ?? Math.max(30_000, timeoutSeconds * 1000 + 15_000),
      );
      if (res.status === 409) {
        const errBody = parseError(res);
        if (errBody.error === "not_running" || errBody.code === "machine_not_running" || errBody.code === "sandbox_not_ready") {
          return { kind: "not_running", state: mapBoatState(errBody.state ?? "stopped") };
        }
      }
      if (res.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${resourceLabel}`)
          .withAction("exec")
          .withResource(resourceLabel);
      }
      if (res.status === 429) {
        const errBody = parseError(res);
        throw new Refusal(
          SW_PROVIDER_RATE_LIMITED,
          errBody.message ?? `boat.dev exec rate limit reached (HTTP 429) on ${resourceLabel}; retry after backing off`,
        )
          .withAction("exec")
          .withResource(resourceLabel);
      }
      if (res.status !== 200) {
        throw new OutcomeUnknown("exec", parseError(res).message ?? `command failed with HTTP ${res.status}`);
      }
      const ran = parseUpstreamJson<{ exitCode?: unknown; exit_code?: unknown; status?: unknown; signal?: unknown; stdout?: string; stderr?: string }>(res, {
        provider: "boat",
        action: "exec",
        resource: resourceLabel,
        isWrite: true,
      });
      const rawExit = ran.exitCode !== undefined ? ran.exitCode : ran.exit_code !== undefined ? ran.exit_code : ran.status;
      const exitCode = requireExitStatus(rawExit, "boat /commands", { signal: ran.signal });
      return { kind: "ran", exitCode, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
    } finally {
      releaseGlobal?.();
      releaseSandbox?.();
      if (sandboxSem.isIdle() && this.perSandboxSemaphores.get(sandboxId) === sandboxSem) {
        this.perSandboxSemaphores.delete(sandboxId);
      }
    }
  }

  private async stageLargeStdin(
    sandboxId: string,
    key: string,
    stdin: Uint8Array,
    signal?: AbortSignal,
    machineName?: string,
  ): Promise<{ kind: "not_running"; state: MachineState } | { kind: "staged"; remotePath: string; digest: string }> {
    const nonce = randomBytes(4).toString("hex");
    const keyHash = createHash("sha256").update(`${this.instanceId}\0${key}\0${nonce}`).digest("hex").slice(0, 16);
    const remotePath = `/tmp/forge-stdin-${keyHash}`;
    const stagedDir = `/tmp/forge-stdin-${keyHash}.d`;
    const digest = createHash("sha256").update(stdin).digest("hex");

    const chunks: Array<{ part: number; partPath: string; b64: string }> = [];
    for (let offset = 0, part = 0; offset < stdin.byteLength; offset += STAGE_STDIN_CHUNK_BYTES, part++) {
      const slice = stdin.subarray(offset, Math.min(stdin.byteLength, offset + STAGE_STDIN_CHUNK_BYTES));
      chunks.push({
        part,
        partPath: `${stagedDir}/p${String(part).padStart(6, "0")}`,
        b64: Buffer.from(slice).toString("base64"),
      });
    }

    const prep = await this.execSingleCommand(
      sandboxId,
      `${key}-stdin-prep`,
      `rm -rf ${shellQuote(stagedDir)} ${shellQuote(remotePath)} && mkdir -p ${shellQuote(stagedDir)}`,
      30,
      signal,
      machineName,
    );
    if (prep.kind === "not_running") return prep;
    if (prep.exitCode !== 0) {
      throw new OutcomeUnknown(
        "exec",
        `failed to prepare stdin staging dir on ${machineName ?? sandboxId} (exit ${prep.exitCode}): ${prep.stderr.trim()}`,
      );
    }

    try {
      let next = 0;
      let notRunning: { kind: "not_running"; state: MachineState } | undefined;
      const workers = Array.from({ length: Math.min(STAGE_STDIN_CONCURRENCY, chunks.length) }, async () => {
        while (true) {
          if (notRunning) return;
          if (signal?.aborted) {
            throw new OutcomeUnknown("exec", `stdin staging aborted on ${machineName ?? sandboxId}`);
          }
          const cur = next++;
          if (cur >= chunks.length) return;
          const item = chunks[cur]!;
          const res = await this.execSingleCommand(
            sandboxId,
            `${key}-stdin-${item.part}`,
            `printf '%s' '${item.b64}' | base64 -d > ${shellQuote(item.partPath)}`,
            60,
            signal,
            machineName,
          );
          if (res.kind === "not_running") {
            notRunning = res;
            return;
          }
          if (res.exitCode !== 0) {
            throw new OutcomeUnknown(
              "exec",
              `failed to stage stdin chunk ${item.part} on ${machineName ?? sandboxId} (exit ${res.exitCode}): ${res.stderr.trim()}`,
            );
          }
        }
      });
      await Promise.all(workers);
      if (notRunning) return notRunning;

      const verifyCmd =
        `t=${shellQuote(remotePath)}; ` +
        `LC_ALL=C cat ${shellQuote(stagedDir)}/p* > "$t" || exit $?; ` +
        `sz=$(wc -c < "$t" | tr -d ' \\t\\r\\n'); ` +
        `if command -v sha256sum >/dev/null 2>&1; then sha=$(sha256sum "$t" | awk '{print $1}'); ` +
        `elif command -v shasum >/dev/null 2>&1; then sha=$(shasum -a 256 "$t" | awk '{print $1}'); ` +
        `else rm -rf ${shellQuote(stagedDir)} "$t"; echo "forge-boat: neither sha256sum nor shasum available" >&2; exit 127; fi; ` +
        `if [ "$sz" != '${stdin.byteLength}' ] || [ "$sha" != '${digest}' ]; then ` +
        `rm -rf ${shellQuote(stagedDir)} "$t"; ` +
        `echo "forge-boat: staged stdin integrity mismatch: bytes=$sz (expected ${stdin.byteLength}), sha256=$sha (expected ${digest})" >&2; ` +
        `exit 125; fi; ` +
        `rm -rf ${shellQuote(stagedDir)}; ` +
        `printf 'BYTES=%s\\nSHA=%s\\n' "$sz" "$sha"`;

      const joined = await this.execSingleCommand(
        sandboxId,
        `${key}-stdin-cat`,
        verifyCmd,
        60,
        signal,
        machineName,
      );
      if (joined.kind === "not_running") return joined;
      if (joined.exitCode !== 0) {
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `failed to assemble and verify staged stdin on ${machineName ?? sandboxId} (exit ${joined.exitCode}): ${joined.stderr.trim() || "unknown error"}`,
        )
          .withAction("exec")
          .withResource(machineName ?? sandboxId);
      }

      let gotBytes: number | undefined;
      let gotSha: string | undefined;
      for (const line of joined.stdout.split("\n")) {
        const trimmed = line.trim();
        if (trimmed.startsWith("BYTES=")) {
          const parsed = Number.parseInt(trimmed.slice(6).trim(), 10);
          if (Number.isFinite(parsed)) gotBytes = parsed;
        } else if (trimmed.startsWith("SHA=")) {
          gotSha = trimmed.slice(4).trim().toLowerCase();
        }
      }
      if (gotBytes !== stdin.byteLength || gotSha !== digest) {
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `staged stdin verification mismatch on ${machineName ?? sandboxId}: got ${gotBytes ?? "missing"} bytes / sha256=${gotSha ?? "missing"}, expected ${stdin.byteLength} bytes / sha256=${digest}`,
        )
          .withAction("exec")
          .withResource(machineName ?? sandboxId);
      }
    } catch (err) {
      await this.execSingleCommand(
        sandboxId,
        `${key}-stdin-clean`,
        `rm -rf ${shellQuote(stagedDir)} ${shellQuote(remotePath)}`,
        15,
        undefined,
        machineName,
      ).catch(() => {});
      throw err;
    }
    return { kind: "staged", remotePath, digest };
  }

  private async runDetachedWithStreaming(
    sandboxId: string,
    cx: EffectContext,
    command: string,
    timeoutMs: number,
    output: RunOutputWriter,
    machineName: string,
    stagedStdinPath?: string,
  ): Promise<RanResult> {
    const nonce = randomBytes(4).toString("hex");
    const keyHash = createHash("sha256").update(`${this.instanceId}\0${cx.key}\0${nonce}`).digest("hex").slice(0, 16);
    const qDir = shellQuote(`/tmp/forge-job-${keyHash}`);
    const cleanupExtra = stagedStdinPath ? ` rm -f ${shellQuote(stagedStdinPath)};` : "";
    const runnerScript = `printf '%s' "$$" >${qDir}/pid; set +e; (${command}) >${qDir}/out 2>${qDir}/err; rc=$?; printf '%s' "$rc" >${qDir}/rc.tmp && mv ${qDir}/rc.tmp ${qDir}/rc`;
    const startCmd =
      `set -e; rm -rf ${qDir}; mkdir -p ${qDir}; : >${qDir}/out; : >${qDir}/err; ` +
      `if command -v setsid >/dev/null 2>&1; then nohup setsid sh -c ${shellQuote(runnerScript)} </dev/null >/dev/null 2>&1 & ` +
      `else nohup sh -c ${shellQuote(runnerScript)} </dev/null >/dev/null 2>&1 & fi; echo $! >${qDir}/pid`;

    const started = await this.execSingleCommand(sandboxId, `${cx.key}-start`, startCmd, 30, cx.signal, machineName);
    if (started.kind === "not_running") return Ran.notRunning(started.state);
    if (started.exitCode !== 0) {
      throw new OutcomeUnknown("exec", `failed to launch detached command on ${machineName} (exit ${started.exitCode}): ${started.stderr.trim()}`);
    }

    let outOffset = 0;
    let errOffset = 0;
    let pollIdx = 0;
    const deadline = Date.now() + timeoutMs;

    const killDetached = async (tag: string): Promise<void> => {
      const stopCmd =
        `if [ -f ${qDir}/pid ]; then p=$(cat ${qDir}/pid); kill -TERM -- -"$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null || true; ` +
        `sleep 0.5; kill -KILL -- -"$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null || true; fi`;
      await this.execSingleCommand(sandboxId, `${cx.key}-${tag}`, stopCmd, 15, undefined, machineName).catch(() => {});
    };

    const cleanupDetached = async (tag: string): Promise<void> => {
      await this.execSingleCommand(sandboxId, `${cx.key}-${tag}`, `rm -rf ${qDir};${cleanupExtra}`, 15, undefined, machineName).catch(() => {});
    };

    const killAndCleanup = async (tag: string): Promise<void> => {
      const stopCmd =
        `if [ -f ${qDir}/pid ]; then p=$(cat ${qDir}/pid); kill -TERM -- -"$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null || true; ` +
        `sleep 0.5; kill -KILL -- -"$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null || true; fi; rm -rf ${qDir};${cleanupExtra}`;
      await this.execSingleCommand(sandboxId, `${cx.key}-${tag}`, stopCmd, 15, undefined, machineName).catch(() => {});
    };

    const pollOnce = async (opts?: { signal?: AbortSignal; tag?: string; timeoutSeconds?: number }) => {
      const pollCmd =
        `if [ -f ${qDir}/rc ]; then r=$(cat ${qDir}/rc); ` +
        `elif [ -f ${qDir}/pid ]; then p=$(cat ${qDir}/pid); if ! kill -0 "$p" 2>/dev/null; then if [ -f ${qDir}/rc ]; then r=$(cat ${qDir}/rc); else r="DIED"; fi; else r=""; fi; ` +
        `else r=""; fi; ` +
        `o=$(tail -c +${outOffset + 1} ${qDir}/out 2>/dev/null | head -c ${DETACHED_READ_SLICE_BYTES} | base64 2>/dev/null | tr -d '\\n' || true); ` +
        `e=$(tail -c +${errOffset + 1} ${qDir}/err 2>/dev/null | head -c ${DETACHED_READ_SLICE_BYTES} | base64 2>/dev/null | tr -d '\\n' || true); ` +
        `printf 'RC=%s\\nOUT=%s\\nERR=%s\\n' "$r" "$o" "$e"`;
      const pollKey = opts?.tag ? `${cx.key}-${opts.tag}` : `${cx.key}-poll-${pollIdx++}`;
      const pollSignal = opts && "signal" in opts ? opts.signal : cx.signal;
      const res = await this.execSingleCommand(sandboxId, pollKey, pollCmd, opts?.timeoutSeconds ?? 30, pollSignal, machineName);
      if (res.kind === "not_running") throw new OutcomeUnknown("exec", `${machineName} stopped while detached command was running`);
      if (res.exitCode !== 0) throw new OutcomeUnknown("exec", `detached command poll failed (exit ${res.exitCode}): ${res.stderr.trim()}`);
      let rcRaw = "";
      let outB64 = "";
      let errB64 = "";
      for (const line of res.stdout.split("\n")) {
        if (line.startsWith("RC=")) rcRaw = line.slice(3).trim();
        else if (line.startsWith("OUT=")) outB64 = line.slice(4).trim();
        else if (line.startsWith("ERR=")) errB64 = line.slice(4).trim();
      }
      const outBytes = outB64 ? Buffer.from(outB64, "base64") : new Uint8Array(0);
      const errBytes = errB64 ? Buffer.from(errB64, "base64") : new Uint8Array(0);
      const died = rcRaw === "DIED";
      const done = rcRaw !== "" && !died;
      const rc = done && /^-?\d+$/.test(rcRaw) ? Number.parseInt(rcRaw, 10) : undefined;
      return { done, died, rc, outBytes, errBytes };
    };

    try {
      while (true) {
        if (cx.signal?.aborted) {
          await killAndCleanup("abort");
          throw new OutcomeUnknown("exec", `command cancelled on ${machineName}`);
        }
        const snap = await pollOnce();
        if (snap.outBytes.byteLength > 0) {
          outOffset += snap.outBytes.byteLength;
          await output.stdout(snap.outBytes);
        }
        if (snap.errBytes.byteLength > 0) {
          errOffset += snap.errBytes.byteLength;
          await output.stderr(snap.errBytes);
        }
        if (snap.died) {
          await cleanupDetached("clean-died");
          throw new OutcomeUnknown("exec", `detached command on ${machineName} terminated unexpectedly without recording an exit status`);
        }
        if (snap.done) {
          for (let drain = 0; drain < DETACHED_MAX_DRAIN_POLLS; drain++) {
            const tail = await pollOnce();
            if (tail.outBytes.byteLength > 0) {
              outOffset += tail.outBytes.byteLength;
              await output.stdout(tail.outBytes);
            }
            if (tail.errBytes.byteLength > 0) {
              errOffset += tail.errBytes.byteLength;
              await output.stderr(tail.errBytes);
            }
            if (tail.outBytes.byteLength === 0 && tail.errBytes.byteLength === 0) {
              break;
            }
          }
          await cleanupDetached("clean");
          return Ran.exited(requireExitStatus(snap.rc, "boat detached exec"));
        }
        if (Date.now() >= deadline) {
          await killDetached("timeout-kill");
          try {
            const finalTail = await pollOnce({ signal: undefined, tag: "timeout-drain", timeoutSeconds: 15 });
            if (finalTail.outBytes.byteLength > 0) {
              outOffset += finalTail.outBytes.byteLength;
              await output.stdout(finalTail.outBytes);
            }
            if (finalTail.errBytes.byteLength > 0) {
              errOffset += finalTail.errBytes.byteLength;
              await output.stderr(finalTail.errBytes);
            }
          } catch {
            // Best-effort final drain before surfacing SW_PROVIDER_TIMEOUT.
          }
          await cleanupDetached("timeout-clean");
          throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${machineName} exceeded timeout of ${Math.ceil(timeoutMs / 1000)}s`)
            .withAction("exec")
            .withResource(machineName);
        }
        const remainingMs = deadline - Date.now();
        if (remainingMs > 0) {
          await sleepAbortable(Math.min(this.detachedPollIntervalMs, remainingMs), cx.signal);
        }
      }
    } catch (err) {
      if (cx.signal?.aborted) await killAndCleanup("abort");
      throw err;
    }
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const sandboxes = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === request.machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.machine}`)
        .withAction("exec")
        .withResource(request.machine);
    }
    const state = mapBoatState(found.state);
    if (state.kind !== "running") return Ran.notRunning(state);

    const envPrefix =
      request.env && Object.keys(request.env).length > 0
        ? `env ${Object.entries(request.env).map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ")} `
        : "";
    const baseCommand = `${envPrefix}${request.argv.map(shellQuote).join(" ")}`;
    let command = request.dir === "home" ? baseCommand : `cd "$HOME/"${shellQuote(request.dir.under_home)} && ${baseCommand}`;

    let stagedStdinPath: string | undefined;
    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        command = `printf '%s' '${Buffer.from(request.stdin).toString("base64")}' | base64 -d | { ${command}; }`;
      } else {
        const staged = await this.stageLargeStdin(found.id, cx.key, request.stdin, cx.signal, request.machine);
        if (staged.kind === "not_running") return Ran.notRunning(staged.state);
        stagedStdinPath = staged.remotePath;
        command =
          `t=${shellQuote(staged.remotePath)}; ` +
          `if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$t" | awk '{print $1}'); ` +
          `else got=$(shasum -a 256 "$t" | awk '{print $1}'); fi; ` +
          `if [ "$got" != '${staged.digest}' ]; then rm -f "$t"; echo "forge-boat: staged stdin checksum mismatch" >&2; exit 125; fi; ` +
          `{ ${command}; } < "$t"; rc=$?; rm -f "$t"; exit $rc`;
      }
    }

    if (request.timeoutMs > this.longExecThresholdMs) {
      return await this.runDetachedWithStreaming(found.id, cx, command, request.timeoutMs, output, request.machine, stagedStdinPath);
    }

    const ran = await this.execSingleCommand(found.id, cx.key, command, Math.min(600, Math.max(1, Math.ceil(request.timeoutMs / 1000))), cx.signal, request.machine);
    if (ran.kind === "not_running") return Ran.notRunning(ran.state);
    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    return Ran.exited(ran.exitCode);
  }

  private async resolveCaptureResource(targetName: string, fallbackId: string, fallbackGen: number, signal?: AbortSignal): Promise<Resource> {
    try {
      const match = (await this.listSandboxes(signal)).sandboxes.find((sb) => sb.name === targetName);
      if (match) return sandboxToResource(match, this.defaultMemMiB);
    } catch {
      // Best-effort enrichment.
    }
    return { id: fallbackId, name: targetName, generation: fallbackGen, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, memory_mib: this.defaultMemMiB, actions: ["start", "stop"] };
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const snapName = savedSnapshotNameFor(this.instanceId, cx.key);
    const replay = await orUnknown("checkpoint", async (): Promise<CaptureReceipt | undefined> => {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && (prev.operation.status === 200 || prev.operation.status === 201 || prev.operation.status === 202)) {
        if (prev.operation.method !== "POST" || prev.operation.path !== "/saved-snapshots") {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
            .withAction("checkpoint")
            .withResource(target.resource);
        }
        const prevSnap = unwrapSavedSnapshot(prev.operation.response);
        const settled = prevSnap ? await this.waitForSavedSnapshot(prevSnap.name, prevSnap, cx.signal) : undefined;
        return {
          action: "checkpoint",
          capture: settled?.name ?? snapName,
          resource: await this.resolveCaptureResource(target.resource, settled?.sourceSandboxId ?? settled?.sandbox_id ?? target.resource, target.generation ?? 1, cx.signal),
          repeated: true,
          native: sanitizeSandboxForReceipt(settled ?? prev.operation.response),
        };
      }
      const existingSnap = await this.getSavedSnapshot(snapName, cx.signal);
      if (existingSnap.found && existingSnap.snapshot.status !== "failed") {
        const settled = await this.waitForSavedSnapshot(snapName, existingSnap.snapshot, cx.signal);
        return {
          action: "checkpoint",
          capture: settled.name,
          resource: await this.resolveCaptureResource(target.resource, settled.sourceSandboxId ?? settled.sandbox_id ?? target.resource, target.generation ?? 1, cx.signal),
          repeated: true,
          native: sanitizeSandboxForReceipt(settled),
        };
      }
      return undefined;
    });
    if (replay) return replay;

    const sandboxes = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    admitVerb("capture", target.resource, found ? { kind: "listed", state: mapBoatState(found.state) } : { kind: "unlisted" });
    if (found && target.generation !== undefined && found.generation !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found.generation}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const res = await this.sendWrite("checkpoint", cx.key, "POST", "/saved-snapshots", { sandboxId: found!.id, name: snapName }, cx.signal);
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const rawSnap = parseUpstreamJson<unknown>(res, {
        provider: "boat",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snap = unwrapSavedSnapshot(rawSnap) ?? { name: snapName, status: "ready", sourceSandboxId: found!.id };
      const settled = await this.waitForSavedSnapshot(snap.name, snap, cx.signal);
      return {
        action: "checkpoint",
        capture: settled.name,
        resource: sandboxToResource(found!, this.defaultMemMiB),
        repeated: isReplayed(res),
        native: sanitizeSandboxForReceipt(settled),
      };
    }
    const errBody = parseError(res);
    if (res.status === 409 && errBody.error === "sandbox_running") admitVerb("capture", target.resource, { kind: "listed", state: State.running() });
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `the instance lists no sandbox ${target.resource}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `capture ${target.resource} failed with HTTP ${res.status}`)
      .withAction("checkpoint")
      .withResource(target.resource);
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const isNew = "new" in request.into;
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && (prev.operation.status === 200 || prev.operation.status === 201 || prev.operation.status === 202)) {
      const expectedPath = isNew ? "/sandboxes" : `/saved-snapshots/${encodeURIComponent(request.capture)}/restore`;
      if (prev.operation.method !== "POST" || prev.operation.path !== expectedPath) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`).withAction("restore");
      }
      const sb = unwrapSandbox(prev.operation.response);
      if (sb) {
        return {
          action: "restore",
          capture: request.capture,
          resource: sandboxToResource(sb, this.defaultMemMiB),
          repeated: true,
          native: sanitizeSandboxForReceipt(sb),
        };
      }
    }

    if (!this.ownsSnapshotName(request.capture)) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance holds no snapshot ${request.capture}`).withAction("restore").withResource(request.capture);
    }
    const [snapInfo, sandboxes] = await orUnknown("restore", async () => [
      await this.getSavedSnapshot(request.capture, cx.signal),
      (await this.listSandboxes(cx.signal)).sandboxes,
    ] as const);
    if (!snapInfo.found || snapInfo.snapshot.status === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance holds no snapshot ${request.capture}`).withAction("restore").withResource(request.capture);
    }
    if (snapInfo.snapshot.status === "saving") await this.waitForSavedSnapshot(request.capture, snapInfo.snapshot, cx.signal);

    if ("new" in request.into) {
      const targetName = request.into.new.name;
      const alreadyCreated = sandboxes.find((sb) => sb.name === targetName && readAttempt(sb.labels) === cx.key);
      if (alreadyCreated) {
        return {
          action: "restore",
          capture: request.capture,
          resource: sandboxToResource(alreadyCreated, this.defaultMemMiB),
          repeated: true,
          native: sanitizeSandboxForReceipt(alreadyCreated),
        };
      }
      const existing = sandboxes.find((sb) => sb.name === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapBoatState(existing.state) } : { kind: "unlisted" });
      const labels = this.resolveLabels(cx, request.into.new);
      const res = await this.sendWrite(
        "restore",
        cx.key,
        "POST",
        "/sandboxes",
        {
          name: targetName,
          from: request.capture,
          type: memoryMiBToBoatType(request.into.new.spec.memory_mib, this.config.size),
          ttlSeconds: this.resolveTtlSeconds(cx, request.into.new.lease_until),
          labels,
        },
        cx.signal,
      );
      if (res.status === 200 || res.status === 201 || res.status === 202) {
        const raw = parseUpstreamJson<unknown>(res, {
          provider: "boat",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
        const rawSb = unwrapSandbox(raw);
        if (!rawSb || typeof rawSb.state !== "string") {
          throw invalidUpstreamEnvelope(res, "sandbox object with string id, name, and state", {
            provider: "boat",
            action: "restore",
            resource: targetName,
            isWrite: true,
          });
        }
        const { resource, native } = await this.settleAndEnrich(rawSb, labels, cx.signal, undefined, cx.key, "restore");
        return { action: "restore", capture: request.capture, resource, repeated: isReplayed(res), native };
      }
      const errBody = parseError(res);
      if (res.status === 409 && (errBody.error === "name_taken" || errBody.code === "name_taken")) {
        throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, `${targetName} is already listed`)
          .withAction("restore")
          .withResource(targetName)
          .withConstraint(verbStartsFrom("restore"));
      }
      if (res.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `snapshot ${request.capture} absent`).withAction("restore").withResource(request.capture);
      }
      throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `restore ${request.capture} failed with HTTP ${res.status}`).withAction("restore");
    }

    const { resource: targetName, generation } = request.into.in_place;
    const existing = sandboxes.find((sb) => sb.name === targetName);
    admitRestoreInto(request.into, existing ? { kind: "listed", state: mapBoatState(existing.state) } : { kind: "unlisted" });
    if (existing && (existing.generation ?? 1) !== generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${existing.generation ?? 1}, not ${generation}`)
        .withAction("restore")
        .withResource(targetName);
    }

    const res = await this.sendWrite("restore", cx.key, "POST", `/saved-snapshots/${encodeURIComponent(request.capture)}/restore`, { name: targetName, in_place: true, generation }, cx.signal);
    if (res.status === 200 || res.status === 201) {
      const raw = parseUpstreamJson<unknown>(res, {
        provider: "boat",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      const unwrapped = unwrapSandbox(raw);
      const sb = unwrapped && typeof unwrapped.state === "string" ? unwrapped : existing!;
      return {
        action: "restore",
        capture: request.capture,
        resource: sandboxToResource(sb, this.defaultMemMiB),
        repeated: isReplayed(res),
        native: sanitizeSandboxForReceipt(sb),
      };
    }
    const errBody = parseError(res);
    if (res.status === 409 && errBody.error === "generation_changed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, errBody.message ?? `${targetName} changed`).withAction("restore").withResource(targetName);
    }
    if (res.status === 409 && errBody.error === "sandbox_running") admitRestoreInto(request.into, { kind: "listed", state: State.running() });
    if (res.status === 404 || res.status === 405) {
      if (errBody.error === "sandbox_absent" || errBody.error === "snapshot_absent") {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? "target absent").withAction("restore").withResource(targetName);
      }
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "boat.dev does not support in-place snapshot restore; restore into a new sandbox with `from` instead")
        .withAction("restore")
        .withResource(targetName);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `restore in place failed with HTTP ${res.status}`).withAction("restore");
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const prev = await orUnknown("retire", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status === 200) {
      const expectedPath = `/saved-snapshots/${encodeURIComponent(ref.capture)}`;
      if (prev.operation.method !== "DELETE" || prev.operation.path !== expectedPath) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction("retire")
          .withResource(ref.capture);
      }
      const snap = unwrapSavedSnapshot(prev.operation.response);
      return {
        action: "retire",
        capture: snap?.name ?? ref.capture,
        resource: await this.resolveCaptureResource(ref.resource, ref.resource, 0, cx.signal),
        repeated: true,
        native: sanitizeSandboxForReceipt(snap ?? prev.operation.response),
      };
    }

    if (!this.ownsSnapshotName(ref.capture)) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance holds no snapshot ${ref.capture}`).withAction("retire").withResource(ref.capture);
    }
    const snapInfo = await orUnknown("retire", () => this.getSavedSnapshot(ref.capture, cx.signal));
    if (!snapInfo.found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance holds no snapshot ${ref.capture}`).withAction("retire").withResource(ref.capture);
    }

    const res = await this.sendWrite("retire", cx.key, "DELETE", `/saved-snapshots/${encodeURIComponent(ref.capture)}`, undefined, cx.signal);
    if (res.status === 200 || res.status === 202) {
      const body = parseUpstreamJson<unknown>(res, {
        provider: "boat",
        action: "retire",
        resource: ref.capture,
        isWrite: true,
      });
      const snap = unwrapSavedSnapshot(body);
      return {
        action: "retire",
        capture: snap?.name ?? ref.capture,
        resource: await this.resolveCaptureResource(ref.resource, ref.resource, 0, cx.signal),
        repeated: isReplayed(res),
        native: sanitizeSandboxForReceipt(snap ?? body),
      };
    }
    const errBody = parseError(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `the instance holds no snapshot ${ref.capture}`).withAction("retire").withResource(ref.capture);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `retire ${ref.capture} failed with HTTP ${res.status}`).withAction("retire").withResource(ref.capture);
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    let result: Awaited<ReturnType<BoatInstance["fetchOperation"]>>;
    try {
      result = await this.fetchOperation(cx.key, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read boat.dev operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (!result.found || result.source !== "endpoint") {
      if (attempted.verb === "run") {
        return FoundResult.unknown(`boat.dev holds no command record under key ${cx.key}; a command is never re-run from lookup`);
      }
      if (!result.found && result.revision !== undefined) {
        return FoundResult.absent(`boat.dev at revision ${result.revision} holds no write under key ${cx.key}`);
      }
      if (attempted.verb === "capture") {
        const snapName = savedSnapshotNameFor(this.instanceId, cx.key);
        try {
          const got = await this.getSavedSnapshot(snapName, cx.signal);
          if (got.found && got.snapshot.status !== "failed") {
            const snap = got.snapshot;
            const resource = await this.resolveCaptureResource(
              attempted.request.resource,
              snap.sourceSandboxId ?? snap.sandbox_id ?? attempted.request.resource,
              attempted.request.generation ?? 1,
              cx.signal,
            );
            return FoundResult.completedCaptured({
              action: "checkpoint",
              capture: snap.name,
              resource,
              repeated: true,
              native: sanitizeSandboxForReceipt(snap),
            });
          }
          return FoundResult.absent(`boat.dev holds no saved snapshot ${snapName}`);
        } catch {
          return FoundResult.unknown(`could not inspect boat.dev saved snapshot ${snapName}`);
        }
      }
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }

    const op = result.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`boat.dev refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`boat.dev refused ${op.method} ${op.path} with HTTP ${op.status} under key ${cx.key}`);
    }

    switch (attempted.verb) {
      case "allocate":
      case "delete": {
        const sb = unwrapSandbox(op.response)!;
        return FoundResult.completedAllocated({
          action: attempted.verb === "allocate" ? "create" : "delete",
          resource: sandboxToResource(sb, this.defaultMemMiB),
          repeated: true,
          native: sanitizeSandboxForReceipt(sb),
        });
      }
      case "start":
      case "stop": {
        const payload = op.response as { sandbox: BoatSandbox; changed: boolean };
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: sandboxToResource(payload.sandbox, this.defaultMemMiB),
          changed: payload.changed,
          repeated: true,
          native: sanitizeSandboxForReceipt(payload),
        });
      }
      case "run": {
        const ran =
          op.response && typeof op.response === "object"
            ? (op.response as { exitCode?: unknown; exit_code?: unknown; status?: unknown; signal?: unknown })
            : undefined;
        const rawExit = ran?.exitCode !== undefined ? ran.exitCode : ran?.exit_code !== undefined ? ran.exit_code : ran?.status;
        let status: number;
        try {
          status = requireExitStatus(rawExit, "boat lookup exec", { signal: ran?.signal });
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        return FoundResult.completedReceipt({
          provider: this.instanceId,
          native: sanitizeSandboxForReceipt(ran),
          output: { status },
          summary: `exec ${attempted.request.machine} exited ${status}`,
        });
      }
      case "capture": {
        const snap = unwrapSavedSnapshot(op.response)!;
        const targetName = snap.sandbox_name ?? attempted.request.resource;
        const resource = await this.resolveCaptureResource(targetName, snap.sourceSandboxId ?? snap.sandbox_id ?? targetName, 0, cx.signal);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: snap.name,
          resource,
          repeated: true,
          native: sanitizeSandboxForReceipt(snap),
        });
      }
      case "restore": {
        const sb = unwrapSandbox(op.response)!;
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: sandboxToResource(sb, this.defaultMemMiB),
          repeated: true,
          native: sanitizeSandboxForReceipt(sb),
        });
      }
      case "retire": {
        const snap = unwrapSavedSnapshot(op.response);
        return FoundResult.completedCaptured({
          action: "retire",
          capture: snap?.name ?? attempted.request.capture,
          resource: { id: attempted.request.resource, name: attempted.request.resource, generation: 0, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, memory_mib: this.defaultMemMiB, actions: ["start", "stop"] },
          repeated: true,
          native: sanitizeSandboxForReceipt(snap ?? op.response),
        });
      }
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    const res = await this.net.http(DESTINATION, { method: "GET", path: "/limits", signal: cx.signal });
    if (res.status === 401) throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)");
    if (res.status !== 200) {
      const body = parseError(res);
      throw new Error(body.message ?? body.error ?? `GET /limits failed with HTTP ${res.status}`);
    }
    const lim = parseUpstreamJson<{
      overagePrices?: { vmHourDollars?: number; savedSnapshotDayDollars?: number };
      wallet?: { balanceDollars?: number };
      sandboxPlanDollars?: number;
      subscriptionRemainingSeconds?: number;
      creditSecondsPerDollar?: number;
      subscriptionCurrentPeriodEnd?: string | null;
      activeSandboxes?: number;
      maxActiveSandboxes?: number;
      canStart?: boolean;
      startBlockedReason?: string | null;
      starts?: {
        minute?: { used: number; limit: number; remaining?: number };
        hour?: { used: number; limit: number; remaining?: number };
        day?: { used: number; limit: number; remaining?: number };
      };
      machineTypes?: Array<{ type: string; available: boolean; reason?: string | null }>;
    }>(res, { provider: "boat", action: "inventory", isWrite: false });

    let savedSnapCount = 0;
    try {
      const snapsRes = await this.net.http(DESTINATION, { method: "GET", path: "/saved-snapshots", signal: cx.signal });
      if (snapsRes.status === 200) {
        const sj = parseUpstreamJson<{ snapshots?: unknown[] }>(snapsRes, {
          provider: "boat",
          action: "inventory",
          isWrite: false,
        });
        savedSnapCount = Array.isArray(sj.snapshots) ? sj.snapshots.length : 0;
      }
    } catch {
      // Best-effort snapshot count.
    }

    const baseRate = lim.overagePrices?.vmHourDollars ?? 0.036;
    const snapOverage = lim.overagePrices?.savedSnapshotDayDollars ?? 0.056;
    const secsPerDollar = lim.creditSecondsPerDollar && lim.creditSecondsPerDollar > 0 ? lim.creditSecondsPerDollar : 100_000;
    const remainingUsd = typeof lim.subscriptionRemainingSeconds === "number" ? Number((lim.subscriptionRemainingSeconds / secsPerDollar).toFixed(4)) : undefined;
    const planDollars = typeof lim.sandboxPlanDollars === "number" ? lim.sandboxPlanDollars : undefined;
    const includedSnapLimit = planDollars ? Math.max(10, Math.floor(planDollars / 20) * 10) : 10;

    const specs: Record<string, { vcpu: number; memory_mib: number; rate: number }> = {
      small: { vcpu: 2, memory_mib: 4096, rate: Number((baseRate * 0.5).toFixed(4)) },
      default: { vcpu: 4, memory_mib: 8192, rate: baseRate },
      large: { vcpu: 8, memory_mib: 16384, rate: Number((baseRate * 2).toFixed(4)) },
      xlarge: { vcpu: 16, memory_mib: 32768, rate: 0.2 },
    };
    const rawTypes =
      lim.machineTypes && lim.machineTypes.length > 0
        ? lim.machineTypes
        : Object.keys(specs).map((type) => ({ type, available: type !== "xlarge", reason: null }));

    const allTiers: PriceTier[] = rawTypes
      .filter((mt) => mt.type in specs)
      .map((mt) => {
        const s = specs[mt.type]!;
        return { size: mt.type, vcpu: s.vcpu, memory_mib: s.memory_mib, running_usd_per_hour: s.rate, available: mt.available, ...(mt.reason ? { unavailable_reason: mt.reason } : {}) };
      });
    const pinnedTier = this.config.size ? allTiers.find((t) => t.size === this.config.size) : undefined;
    const noteParts: string[] = [];
    if (this.config.from) noteParts.push(`from ${this.config.from}`);
    if (typeof this.config.ttl_seconds === "number" && this.config.ttl_seconds > 0) noteParts.push(`ttl ${formatCompactTtl(this.config.ttl_seconds)}`);
    const benchNote = readLatestBenchmarkNote(this.instanceId, this.config.benchmark_history_path);
    if (benchNote) noteParts.push(benchNote);
    noteParts.push("Live quotas and included allowance from boat.dev GET /limits");
    const region = this.config.region?.trim() || undefined;
    return {
      currency: "USD",
      billing_model: remainingUsd !== undefined && remainingUsd > 0 ? "included_pool" : "payg",
      source: "api",
      observed_at: cx.clock.now().toISOString(),
      tiers: pinnedTier ? [pinnedTier] : allTiers,
      data_locality: { ...(region ? { region } : {}), residency: inferResidencyFromRegion(region) ?? "us", jurisdiction: "us_entity" },
      allowance: {
        ...(remainingUsd !== undefined ? { included_remaining_usd: remainingUsd } : {}),
        ...(planDollars !== undefined ? { included_total_usd: planDollars } : {}),
        wallet_usd: lim.wallet?.balanceDollars ?? 0,
        ...(lim.subscriptionCurrentPeriodEnd ? { renews_at: lim.subscriptionCurrentPeriodEnd } : {}),
      },
      quotas: {
        ...(typeof lim.activeSandboxes === "number" && typeof lim.maxActiveSandboxes === "number"
          ? { active_sandboxes: { used: lim.activeSandboxes, limit: lim.maxActiveSandboxes, remaining: Math.max(0, lim.maxActiveSandboxes - lim.activeSandboxes) } }
          : {}),
        saved_snapshots: { used: savedSnapCount, limit: includedSnapLimit, remaining: Math.max(0, includedSnapLimit - savedSnapCount), overage_usd_per_unit: snapOverage },
        ...(lim.starts?.minute ? { starts_minute: lim.starts.minute } : {}),
        ...(lim.starts?.hour ? { starts_hour: lim.starts.hour } : {}),
        ...(lim.starts?.day ? { starts_day: lim.starts.day } : {}),
        ...(typeof lim.canStart === "boolean" ? { can_start: lim.canStart } : {}),
        ...(lim.startBlockedReason ? { start_blocked_reason: lim.startBlockedReason } : {}),
      },
      notes: noteParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { sandboxes } = await this.listSandboxes(cx.signal);
    const found = sandboxes.find((sb) => sb.name === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`).withAction("preview").withResource(machine);
    }
    const res = await this.net.http(DESTINATION, {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(found.id)}/host`,
      json: { port, title: `${found.name}:${port}` },
      headers: { "Idempotency-Key": `preview:${this.instanceId}:${found.id}:${port}` },
      signal: cx.signal,
    });
    if (res.status < 200 || res.status >= 300) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `boat.dev /host returned HTTP ${res.status}`).withAction("preview").withResource(machine);
    }
    const payload = parseUpstreamJson<{ url?: string; host?: { url?: string }; hostedUrl?: string }>(res, {
      provider: "boat",
      action: "preview",
      resource: machine,
      isWrite: true,
    });
    const rawUrl = payload.url ?? payload.host?.url ?? payload.hostedUrl;
    if (typeof rawUrl !== "string" || rawUrl.length === 0) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `boat.dev /host returned no preview URL`).withAction("preview").withResource(machine);
    }
    const { cleanUrl, tokenProtected } = stripHostedUrlToken(rawUrl);
    return { url: cleanUrl.replace(/\/+$/, ""), token_protected: tokenProtected, ...(tokenProtected ? { launch_url: rawUrl } : {}) };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `boat has no readiness step ${step}`);
    }
    try {
      const { revision } = await this.listSandboxes();
      return { holds: true, detail: `boat.dev API reachable (revision ${revision})` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof NetError || err instanceof Error ? err.message : String(err),
        fix: "Set BOAT_API_KEY in Forge accounts or the environment and grant the boat destination.",
      };
    }
  }
}

export function createBoatProvider(options?: BoatProviderOptions): ComputeProviderApp<BoatConfig, BoatInstance> {
  const base = (options?.base ?? DEFAULT_BOAT_BASE).replace(/\/+$/, "");
  const { base: _base, ...runtimeOptions } = options ?? {};
  return defineComputeProvider<BoatConfig, BoatInstance>({
    kind: "boat",
    package: { bundle: "sw-kind-boat", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        size: { type: "string", enum: ["small", "default", "large", "xlarge"] },
        ttl_seconds: { type: "integer", minimum: 60, maximum: 2592000 },
        region: { type: "string", minLength: 1 },
        max_memory_mib: { type: "integer", minimum: 512, maximum: 65536 },
        from: { type: "string", pattern: "^[a-z0-9][a-z0-9-]{0,62}$" },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 32768, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DESTINATION, base, account: "BOAT_API_KEY", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/name"], pattern: "^[a-z0-9][a-z0-9-]{0,62}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new BoatInstance(setup.instance, config ?? {}, setup.net, base, setup.clock, runtimeOptions);
    },
  });
}
