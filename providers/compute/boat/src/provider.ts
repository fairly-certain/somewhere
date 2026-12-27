/**
 * Forge compute provider for `boat.dev` isolated Linux VM sandboxes.
 *
 * All outbound traffic travels through the Forge broker Unix socket under the
 * declared `boat` HTTPS destination (`Authorization: Bearer <BOAT_API_KEY>` added
 * by `forge-broker`). Every mutating call passes `Idempotency-Key: cx.key` and
 * stamps canonical `forge.*` labels on sandboxes.
 */
import { createHash } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  AsyncSemaphore,
  buildForgeMetadata,
  buildGuestRunCommand,
  buildStagedStdinRunCommand,
  checkApiReadiness,
  createExecFallbackFileTransfer,
  DEFAULT_DETACHED_POLL_INTERVAL_MS,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  ExecConcurrencyGuard,
  buildStagedScriptRunCommand,
  defaultLookupByAttempt,
  defineComputeProvider,
  detachedLaunchCommandBytes,
  fetchOperationState,
  fetchWithEtag,
  shouldUseOperationsLedger,
  type FileTransfer,
  type OperationsLedgerOptions,
  cleanMetadata,
  SW_META_INSTANCE,
  formatBenchmarkNote,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  rateLimitedRefusal,
  readBenchmarkNote,
  readAttempt,
  Reason,
  Refusal,
  requireExitStatus,
  runDetachedWithDrain,
  serveInventoryPage,
  shellQuote,
  sleepAbortable,
  sha256Hex,
  stagedStdinPaths,
  stageStdinVerified,
  State,
  SW_PROVIDER_RATE_LIMITED,
  TransferReply,
  validateCloudBaseUrl,
  verbStartsFrom,
  waitForExecReady,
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
  type FileTransferReply,
  type Found,
  type GuestExec,
  type GuestExecResult,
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
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 2_592_000;

export const INLINE_STDIN_MAX_BYTES = 48 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 48 * 1024;
export const STAGE_STDIN_CONCURRENCY = 2;
export const LONG_EXEC_THRESHOLD_MS = 540_000;
/**
 * Largest command sent to boat.dev as it stands; a larger one is staged in the guest as a
 * script. Boat runs a command as one `bash -c` argument, and Linux refuses an exec argument
 * of 128 KiB (`MAX_ARG_STRLEN`). Measured live on 5 December 2026: a 120,000-byte argument
 * ran, and a 131,000-byte one came back as exit 126, `Argument list too long`. The ceiling
 * stays inside what was measured to run.
 */
export const COMMAND_INLINE_MAX_BYTES = 96 * 1024;
/** Room kept under the ceiling for the stdin wrapper that may still go around a command. */
const COMMAND_WRAPPER_RESERVE_BYTES = 2 * 1024;
/** Bytes a staged chunk's upload command adds around its base64 payload: a bound, not a measure. */
const STAGE_CHUNK_COMMAND_OVERHEAD_BYTES = 512;
/**
 * Raw bytes sent as one command's `stdin`, which boat.dev takes up to 5 MB of. Bytes that are
 * not plain text travel as base64, a third longer, so this is 4 MiB on the wire.
 */
export const COMMAND_STDIN_CHUNK_BYTES = 3 * 1024 * 1024;
const COMMAND_STDIN_MAX_BYTES = (COMMAND_STDIN_CHUNK_BYTES / 3) * 4;
/** What the one probe of a process sends to learn whether commands really get their `stdin`. */
const STDIN_PROBE_TEXT = "sw-stdin-probe";

/** The bytes as text boat.dev can carry unchanged, or undefined when they need base64. */
function plainText(bytes: Uint8Array): string | undefined {
  for (const b of bytes) if (b !== 0x0a && b !== 0x09 && (b < 0x20 || b > 0x7e)) return undefined;
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("latin1");
}
/** Longest a delete waits for a sandbox that is still moving (`archiving` after a stop) to settle. */
export const DELETE_SETTLE_TIMEOUT_MS = 90_000;
const DELETE_SETTLE_POLL_MS = 500;
/** Times a delete is sent again after boat.dev refused it for a sandbox that was still moving. */
const DELETE_CONFLICT_RETRIES = 2;
const STOP_SETTLE_TIMEOUT_MS = 30_000;
/**
 * Budget for a `force: true` stop to finish superseding an in-flight archive or stopping a
 * broken guest. Measured live on 25 December 2026: superseding a wedged `archiving` sandbox
 * took ~35 s before reading `stopped`.
 */
const FORCE_STOP_SETTLE_TIMEOUT_MS = 90_000;
const STOP_SETTLE_POLL_MS = 500;
/** Namespaced idempotency keys for stop / force-stop so they never collide with delete under the same attempt key. */
function transitionKey(key: string, action: LifecycleAction, force = false): string {
  if (action === "start") return key;
  return force ? `${key}:stop:force` : `${key}:stop`;
}
/** The idempotency key of a delete's `retry`-th send after a conflict; the first send uses the attempt's own key. */
function deleteRetryKey(key: string, retry: number): string {
  return `${key}-retry-${retry}`;
}
/**
 * The idempotency key of a command sent again to the sandbox a new listing named, after a 404
 * for the listed one. A new key, because boat.dev answers a repeated key with the refusal it
 * recorded for it.
 */
function relistedRunKey(key: string): string {
  return `${key}-relisted`;
}
/** Conflicts boat.dev names on a delete; neither is ever sent again. */
const NAMED_DELETE_CONFLICTS: readonly string[] = ["generation_changed", "sandbox_running"];

/**
 * Whether a boat.dev 400 or 422 body says the command was refused for its size. It must name
 * the command and its size both, and not a time: `timeoutSeconds exceeds maximum of 600`,
 * `quota exceeded` and `command timeout is too long` are other refusals.
 */
function saysCommandTooLarge(said: string): boolean {
  if (!/command|payload|body|argv|argument/i.test(said)) return false;
  // `command timeout is too long` is about time. A refusal this misses stays an unknown outcome.
  if (/time[ _-]?out|duration|seconds/i.test(said)) return false;
  if (/too[ _-]?(?:large|long|big)/i.test(said)) return true;
  return /exceed|max(?:imum)?|limit/i.test(said) && /bytes|size|length|char(?:acter)?s?\b|(?:\d|\b)[kmg]i?b\b/i.test(said);
}
/** Commands at once on one instance. Boat allows 100 running sandboxes, and its own 429 is the real bound. */
export const BOAT_MAX_CONCURRENT_EXEC_GLOBAL = 64;
/** Commands at once in one sandbox, which has at least two cores. */
export const BOAT_MAX_CONCURRENT_EXEC_PER_SANDBOX = 8;
/**
 * Longest a run trusts the last listing for a machine's sandbox id, which saves one request of
 * the two a short command costs. Boat never gives an id to a second sandbox, so an entry that
 * has gone stale gets a 404 or a 409 and nothing runs. After a 404 the run lists once more.
 */
const RECENT_LISTING_MS = 10_000;
const SAVED_SNAPSHOT_POLL_MS = 2_000;
const SAVED_SNAPSHOT_WAIT_MS = 300_000;

export interface BoatProviderOptions extends OperationsLedgerOptions {
  base?: string;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
  longExecThresholdMs?: number;
  detachedPollIntervalMs?: number;
  /** Largest command sent as it stands, in bytes. Default {@link COMMAND_INLINE_MAX_BYTES}. */
  commandInlineMaxBytes?: number;
  /** Whether commands get their `stdin` field. Default: asked once of the first sandbox that needs it. */
  commandStdin?: boolean;
  /** Budget of a delete's wait for a moving sandbox. Default {@link DELETE_SETTLE_TIMEOUT_MS}. */
  deleteSettleTimeoutMs?: number;
  deleteSettlePollMs?: number;
  /** Budget of a stop's wait for a sandbox to leave `running`. Default 30 s. */
  stopSettleTimeoutMs?: number;
  stopSettlePollMs?: number;
}

// The exec hardening primitives live in the provider SDK; re-export the names boat
// has always exported so existing importers keep working.
export {
  AsyncSemaphore,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  SW_PROVIDER_RATE_LIMITED,
};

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

/**
 * What boat.dev said about its start limit, without the paid ways round it that follow the
 * first blank line: whether to spend money is never this provider's suggestion to make.
 */
function startLimitMessage(said: string | undefined, name: string): string {
  const [facts = ""] = (said ?? "").split(/\n\s*\n/);
  return facts.trim().replace(/\s+/g, " ") || `boat.dev start rate limit reached (HTTP 429) while creating ${name}`;
}

function isReplayed(res: HttpResponse): boolean {
  return res.header("idempotent-replayed") === "true";
}

class BoatInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  readonly fileTransfer: FileTransfer;
  readonly supportsForceStop = true;
  private readonly defaultMemMiB: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly longExecThresholdMs: number;
  private readonly detachedPollIntervalMs: number;
  private readonly commandInlineMaxBytes: number;
  private readonly deleteSettleTimeoutMs: number;
  private readonly deleteSettlePollMs: number;
  private readonly stopSettleTimeoutMs: number;
  private readonly forceStopSettleTimeoutMs: number;
  private readonly stopSettlePollMs: number;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly operationsLedgerEnabled: boolean;
  private commandStdin: Promise<boolean> | undefined;
  /** Running sandboxes in the last listing, by name; emptied by every lifecycle write. */
  private recent: { sandboxes: Map<string, { id: string; generation: number }>; at: number; etag?: string } | undefined;
  private lifecycleWrites = 0;

  constructor(
    private readonly instanceId: string,
    private readonly config: BoatConfig,
    private readonly net: Net,
    private readonly baseUrl: string,
    private readonly clock?: Clock,
    runtimeOptions?: Omit<BoatProviderOptions, "base">,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(baseUrl, runtimeOptions);
    this.defaultMemMiB = sizeToMemoryMiB(config.size);
    this.defaultTtlSeconds = config.ttl_seconds ?? DEFAULT_TTL_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "boat.dev",
      instanceId,
      maxGlobal: runtimeOptions?.maxConcurrentExecGlobal ?? BOAT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtimeOptions?.maxConcurrentExecPerSandbox ?? BOAT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtimeOptions?.execSemaphoreWaitMs,
    });
    this.guestExecReadyTimeoutMs = runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.longExecThresholdMs = runtimeOptions?.longExecThresholdMs ?? LONG_EXEC_THRESHOLD_MS;
    this.detachedPollIntervalMs = runtimeOptions?.detachedPollIntervalMs ?? DEFAULT_DETACHED_POLL_INTERVAL_MS;
    this.commandInlineMaxBytes = runtimeOptions?.commandInlineMaxBytes ?? COMMAND_INLINE_MAX_BYTES;
    if (!Number.isInteger(this.commandInlineMaxBytes) || this.commandInlineMaxBytes < 2 * STAGE_CHUNK_COMMAND_OVERHEAD_BYTES) {
      throw new RangeError(`commandInlineMaxBytes must be an integer of at least ${2 * STAGE_CHUNK_COMMAND_OVERHEAD_BYTES}, got ${this.commandInlineMaxBytes}`);
    }
    if (runtimeOptions?.commandStdin !== undefined) this.commandStdin = Promise.resolve(runtimeOptions.commandStdin);
    this.deleteSettleTimeoutMs = runtimeOptions?.deleteSettleTimeoutMs ?? DELETE_SETTLE_TIMEOUT_MS;
    this.deleteSettlePollMs = runtimeOptions?.deleteSettlePollMs ?? DELETE_SETTLE_POLL_MS;
    this.stopSettleTimeoutMs = runtimeOptions?.stopSettleTimeoutMs ?? STOP_SETTLE_TIMEOUT_MS;
    this.forceStopSettleTimeoutMs = runtimeOptions?.stopSettleTimeoutMs ?? FORCE_STOP_SETTLE_TIMEOUT_MS;
    this.stopSettlePollMs = runtimeOptions?.stopSettlePollMs ?? STOP_SETTLE_POLL_MS;
    this.fileTransfer = createExecFallbackFileTransfer({
      instance: this,
      instanceId: this.instanceId,
      clock: this.clock ?? { now: () => new Date() },
      resolveGeneration: (signal, machine) => this.resolveTransferGeneration(signal, machine),
      // One command moves a whole chunk, so its size is what decides how many round trips a file takes.
      maxRequestBytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
      maxResponseBytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
      maxParallel: 4,
    });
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
    const clamp = (seconds: number): number => Math.min(MAX_TTL_SECONDS, Math.max(MIN_TTL_SECONDS, seconds));
    if (leaseUntil) {
      const parsed = Date.parse(leaseUntil);
      if (Number.isFinite(parsed)) {
        const nowMs = this.clock ? this.clock.now().getTime() : Date.now();
        return clamp(Math.ceil((parsed - nowMs) / 1000));
      }
    }
    const candidate =
      typeof cx.ttlSeconds === "number" && Number.isFinite(cx.ttlSeconds)
        ? cx.ttlSeconds
        : Number.isFinite(this.defaultTtlSeconds)
          ? this.defaultTtlSeconds
          : DEFAULT_TTL_SECONDS;
    return clamp(Math.round(candidate));
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ revision: number; sandboxes: BoatSandbox[]; etag?: string; notModified?: boolean }> {
    const askedAt = performance.now();
    const writes = this.lifecycleWrites;
    const res = await fetchWithEtag(this.net, DESTINATION, {
      method: "GET",
      path: `/sandboxes?label=${encodeURIComponent(`${SW_META_INSTANCE}=${this.instanceId}`)}`,
      ifNoneMatch,
      signal,
    });
    if (res.notModified && this.recent?.etag !== undefined && this.recent.etag === ifNoneMatch && writes === this.lifecycleWrites) {
      this.recent.at = askedAt;
    }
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
    // A listing asked for before a lifecycle write may describe the state from before it.
    if (writes === this.lifecycleWrites) {
      const sandboxes = new Map<string, { id: string; generation: number }>();
      for (const sb of owned) {
        if (mapBoatState(sb.state).kind === "running" && !sandboxes.has(sb.name)) {
          sandboxes.set(sb.name, { id: sb.id, generation: sb.generation ?? 1 });
        }
      }
      this.recent = { sandboxes, at: askedAt, etag: res.etag };
    }
    return { revision: payload.revision ?? 0, sandboxes: owned, etag: res.etag };
  }

  private ownsSnapshotName(name: string): boolean {
    return !name.startsWith("forge-") || name.startsWith(snapshotPrefixFor(this.instanceId));
  }

  private async getSavedSnapshot(
    name: string,
    signal?: AbortSignal,
    isWrite = false,
    action: Action = "checkpoint",
  ): Promise<{ found: true; snapshot: BoatSavedSnapshot } | { found: false }> {
    const res = await this.net.http(DESTINATION, { method: "GET", path: `/saved-snapshots/${encodeURIComponent(name)}`, signal });
    if (res.status === 401) throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)");
    if (res.status === 404) return { found: false };
    if (res.status !== 200) {
      const body = parseError(res);
      throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
    }
    const snap = unwrapSavedSnapshot(
      parseUpstreamJson<unknown>(res, { provider: "boat", action, resource: name, isWrite }),
    );
    return snap ? { found: true, snapshot: snap } : { found: false };
  }

  private async waitForSavedSnapshot(
    name: string,
    initial: BoatSavedSnapshot,
    signal?: AbortSignal,
    action: Action = "checkpoint",
  ): Promise<BoatSavedSnapshot> {
    let snap = initial;
    const deadline = Date.now() + SAVED_SNAPSHOT_WAIT_MS;
    while (snap.status === "saving") {
      if (Date.now() >= deadline) {
        throw new OutcomeUnknown(action, `saved snapshot ${name} is still saving after ${SAVED_SNAPSHOT_WAIT_MS / 1000}s`);
      }
      await sleepAbortable(SAVED_SNAPSHOT_POLL_MS, signal);
      const got = await this.getSavedSnapshot(name, signal, true, action);
      if (!got.found) throw new OutcomeUnknown(action, `saved snapshot ${name} disappeared while saving`);
      snap = got.snapshot;
    }
    if (snap.status === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, snap.error ?? `saved snapshot ${name} failed`).withAction(action).withResource(name);
    }
    return snap;
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<BoatOperation>(key, {
      http: {
        net: this.net,
        destination: DESTINATION,
        path: `/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        notFoundStatuses: [403],
        unauthorizedMessage: "boat.dev rejected the bearer token (401 unauthorized)",
        signal,
      },
    });
  }

  /**
   * The operation record that speaks for a delete: the attempt's own key, or, where boat.dev
   * refused that send with a conflict and the delete was sent again, the last retry on record.
   * With no retry on record this is exactly the record under `key`.
   */
  private async fetchDeleteOperation(key: string, signal?: AbortSignal) {
    let result = await this.fetchOperation(key, signal);
    for (let retry = 1; retry <= DELETE_CONFLICT_RETRIES; retry++) {
      // A retry follows only a sandbox DELETE refused with a conflict delete() sends again.
      if (!result.found || result.source !== "endpoint") break;
      const op = result.operation;
      if (op.status !== 409 || op.method !== "DELETE" || !op.path.startsWith("/sandboxes/")) break;
      const refusedAs = (op.response as BoatErrorBody | null | undefined)?.error;
      if (typeof refusedAs === "string" && NAMED_DELETE_CONFLICTS.includes(refusedAs)) break;
      const next = await this.fetchOperation(deleteRetryKey(key, retry), signal);
      // Anything else under that key is another write's record, not this delete's retry.
      if (!next.found || next.source !== "endpoint") break;
      if (next.operation.method !== "DELETE" || next.operation.path !== op.path) break;
      result = next;
    }
    return result;
  }

  /** The operation record that speaks for a run: the send to a sandbox listed again, when there was one. */
  private async fetchRunOperation(key: string, signal?: AbortSignal) {
    const first = await this.fetchOperation(key, signal);
    if (first.found && !(first.source === "endpoint" && first.operation.status === 404)) return first;
    const again = await this.fetchOperation(relistedRunKey(key), signal);
    return again.found ? again : first;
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
    // Counted on both sides of the send, so no listing that overlaps the write is kept.
    const countLifecycleWrite = () => {
      if (action === "exec") return;
      this.lifecycleWrites++;
      this.recent = undefined;
    };
    countLifecycleWrite();
    const res = await orUnknown(action, () =>
      this.net.http(DESTINATION, {
        method,
        path,
        headers: { "Idempotency-Key": key, ...(extraHeaders ?? {}) },
        json: body,
        signal,
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      }),
    ).finally(countLifecycleWrite);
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
    return serveInventoryPage({
      query,
      fetch: async () => {
        const { sandboxes, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
        return { items: sandboxes, etag, notModified };
      },
      matchesName: (sb, wanted) => wanted.has(sb.name),
      toResource: (sb) => sandboxToResource(sb, this.defaultMemMiB),
    });
  }

  private async waitForSandboxSettled(
    sb: BoatSandbox,
    signal?: AbortSignal,
    expectedKind?: "running" | "stopped",
    timeoutMsOverride?: number,
  ): Promise<BoatSandbox> {
    const settled = (candidate: BoatSandbox): boolean => {
      const kind = mapBoatState(candidate.state).kind;
      if (kind === "broken") return true;
      if (kind === "moving") return false;
      return !expectedKind || kind === expectedKind;
    };
    if (settled(sb)) return sb;
    let current = sb;
    const waitMs = timeoutMsOverride ?? (expectedKind === "stopped" ? this.stopSettleTimeoutMs : 90_000);
    const pollMs = expectedKind === "stopped" ? this.stopSettlePollMs : 500;
    const deadline = Date.now() + waitMs;
    while (Date.now() < deadline && !settled(current) && !signal?.aborted) {
      await sleepAbortable(Math.min(pollMs, Math.max(0, deadline - Date.now())), signal).catch(() => {});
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

  /**
   * Runs guest commands for the SDK exec primitives. Each step's idempotency key is
   * `${key}-${tag}`, the keys boat has always sent for these steps.
   */
  private guestExec(sandboxId: string, key: string, machineName?: string): GuestExec {
    return (command, options) =>
      this.execSingleCommand(
        sandboxId,
        `${key}-${options.tag}`,
        command,
        options.timeoutSeconds,
        options.signal,
        machineName,
        options.httpTimeoutMs,
        options.stdin,
      );
  }

  /**
   * Whether boat.dev hands a command the `stdin` sent with it. It is asked once per process with
   * a harmless command: a caller's own command cannot be the test, because one that ran with its
   * input missing cannot be run again. Only an answer is kept; a failed probe is asked again.
   */
  private takesCommandStdin(exec: GuestExec): Promise<boolean> {
    if (this.commandStdin) return this.commandStdin;
    const asked: Promise<boolean> = exec("cat", { tag: "stdin-probe", timeoutSeconds: 15, stdin: STDIN_PROBE_TEXT }).then(
      (res) => {
        if (res.kind === "ran" && res.exitCode === 0) return res.stdout === STDIN_PROBE_TEXT;
        this.commandStdin = undefined;
        return false;
      },
      (err: unknown) => {
        this.commandStdin = undefined;
        const fatal =
          err instanceof Refusal &&
          (err.reason === Reason.SW_PROVIDER_TARGET_ABSENT ||
            err.reason === SW_PROVIDER_RATE_LIMITED ||
            err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
        const aborted = err instanceof Error && err.name === "AbortError";
        if (fatal || aborted) throw err;
        return false;
      },
    );
    this.commandStdin = asked;
    return asked;
  }

  private async waitForGuestExecReady(
    sandboxId: string,
    key: string,
    signal?: AbortSignal,
    machineName?: string,
    action: Action = "start",
  ): Promise<void> {
    await waitForExecReady({
      exec: this.guestExec(sandboxId, key, machineName),
      resource: machineName ?? sandboxId,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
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
      throw rateLimitedRefusal(startLimitMessage(errBody.message, name), { action: "create", resource: name });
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
    const prev = await orUnknown("delete", () => this.fetchDeleteOperation(cx.key, cx.signal));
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
    const listed = sandboxes.find((sb) => sb.id === request.id);
    if (!listed) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox with ID ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    // One budget covers the wait before the first DELETE and the waits before any retry.
    const settleDeadline = Date.now() + this.deleteSettleTimeoutMs;
    let target = await this.settleBeforeDelete(listed, settleDeadline, cx.signal);
    admitVerb("delete", target.name, { kind: "listed", state: mapBoatState(target.state) });
    if ((target.generation ?? 1) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.name} is at generation ${target.generation ?? 1}, not ${request.generation}`)
        .withAction("delete")
        .withResource(target.name);
    }

    const sendDelete = (key: string): Promise<HttpResponse> =>
      this.sendWrite("delete", key, "DELETE", `/sandboxes/${encodeURIComponent(target.id)}`, undefined, cx.signal, {
        "X-Ascii-Confirm-Delete": target.id,
      });
    let res = await sendDelete(cx.key);
    for (let retry = 1; retry <= DELETE_CONFLICT_RETRIES && res.status === 409; retry++) {
      const conflict = parseError(res);
      if (typeof conflict.error === "string" && NAMED_DELETE_CONFLICTS.includes(conflict.error)) break;
      const settled = await this.settleForDeleteRetry(target, request.generation, settleDeadline, cx.signal);
      if (!settled) break;
      target = settled;
      // A new key: boat.dev answers a repeated key with the refusal it recorded for it. The
      // replay check above and lookup() read these keys back through fetchDeleteOperation.
      res = await sendDelete(deleteRetryKey(cx.key, retry));
    }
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

  /**
   * Reads one sandbox ahead of a delete, and never answers with the state it was handed: a
   * caller acts on the state and generation this returns. A sandbox that is gone refuses with
   * `SW_PROVIDER_TARGET_ABSENT`, a rejected token with `SW_PROVIDER_CREDENTIALS_EXPIRED`, and
   * any other answer that is not a sandbox is `OutcomeUnknown`.
   */
  private async readSandboxForDelete(sb: BoatSandbox, signal?: AbortSignal): Promise<BoatSandbox> {
    const res = await orUnknown("delete", () =>
      this.net.http(DESTINATION, { method: "GET", path: `/sandboxes/${encodeURIComponent(sb.id)}`, signal }),
    );
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `${sb.name} was removed before it could be deleted`)
        .withAction("delete")
        .withResource(sb.name);
    }
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "boat.dev rejected the bearer token (401 unauthorized)")
        .withAction("delete")
        .withResource(sb.name);
    }
    if (res.status !== 200) {
      throw new OutcomeUnknown("delete", `could not read ${sb.name} before deleting it: boat.dev answered HTTP ${res.status}`);
    }
    const got = unwrapSandbox(parseUpstreamJson<unknown>(res, { provider: "boat", action: "delete", resource: sb.name, isWrite: true }));
    if (!got || typeof got.state !== "string") {
      throw new OutcomeUnknown("delete", `could not read ${sb.name} before deleting it: boat.dev answered without a sandbox`);
    }
    return got;
  }

  /**
   * Waits, until `deadline`, for a sandbox in a moving state to settle before a delete. A
   * stop reports once its own wait runs out, which can leave the sandbox `archiving`; a
   * delete admitted against that state was refused, and the sandbox stayed until someone
   * tried again. Returns the last state read: the caller admits or refuses on it.
   */
  private async settleBeforeDelete(sb: BoatSandbox, deadline: number, signal?: AbortSignal): Promise<BoatSandbox> {
    let current = sb;
    while (mapBoatState(current.state).kind === "moving" && Date.now() < deadline) {
      await orUnknown("delete", () => sleepAbortable(Math.min(this.deleteSettlePollMs, Math.max(0, deadline - Date.now())), signal));
      try {
        current = await this.readSandboxForDelete(current, signal);
      } catch (err) {
        // A refusal (the sandbox is gone, the token was rejected) or an abort ends the wait;
        // any other failed read is tried again until the deadline.
        if (err instanceof Refusal || signal?.aborted) throw err;
      }
    }
    return current;
  }

  /**
   * After boat.dev refused a delete with a conflict it did not name. It can refuse one for a
   * sandbox that is still moving even when the list called it stopped, and the sandbox may
   * have settled again by the time it is read. So this waits one poll, waits out any moving
   * state, and returns the sandbox when a delete of the same generation may start from it.
   * It returns undefined when the delete should not be sent again: the budget is spent, the
   * sandbox did not settle or changed, or it could not be read. The refusal already in hand
   * is then reported as it came. A refusal of the read itself (the sandbox is gone, the token
   * was rejected) is thrown, and an abort is `OutcomeUnknown`, as it is before the first send.
   */
  private async settleForDeleteRetry(
    sb: BoatSandbox,
    generation: number,
    deadline: number,
    signal?: AbortSignal,
  ): Promise<BoatSandbox | undefined> {
    if (Date.now() >= deadline) return undefined;
    try {
      await sleepAbortable(Math.min(this.deleteSettlePollMs, Math.max(0, deadline - Date.now())), signal);
      const settled = await this.settleBeforeDelete(await this.readSandboxForDelete(sb, signal), deadline, signal);
      const kind = mapBoatState(settled.state).kind;
      if (kind !== "stopped" && kind !== "broken") return undefined;
      return (settled.generation ?? 1) === generation ? settled : undefined;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      if (signal?.aborted) {
        if (err instanceof OutcomeUnknown) throw err;
        throw new OutcomeUnknown("delete", err instanceof Error ? err.message : String(err));
      }
      return undefined;
    }
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const endpointAction = action === "start" ? "resume" : "stop";
    const isForceStop = action === "stop" && target.force === true;
    const writeKey = transitionKey(cx.key, action, isForceStop);
    const prev = await orUnknown(action, () => this.fetchOperation(writeKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status === 200) {
      if (prev.operation.method !== "POST" || !prev.operation.path.endsWith(`/${endpointAction}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${writeKey} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: BoatSandbox; changed: boolean };
      let sb = payload.sandbox;
      const prevKind = mapBoatState(sb.state).kind;
      if (action === "stop" && (prevKind === "running" || (isForceStop && prevKind === "moving"))) {
        sb = await this.waitForSandboxSettled(sb, cx.signal, "stopped", isForceStop ? this.forceStopSettleTimeoutMs : undefined);
        const settledKind = mapBoatState(sb.state).kind;
        if (settledKind === "running" || (isForceStop && settledKind === "moving")) {
          throw new Refusal(
            Reason.SW_PROVIDER_TIMEOUT,
            `${target.resource} is still ${sb.state} after ${isForceStop ? "force " : ""}stop did not stop it within the wait budget`,
          )
            .withAction(action)
            .withResource(target.resource);
        }
      }
      return {
        action,
        resource: sandboxToResource(sb, this.defaultMemMiB),
        changed: payload.changed,
        repeated: true,
        native: sanitizeSandboxForReceipt(payload),
      };
    }

    const sandboxes = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    const standing: Standing = found ? { kind: "listed", state: mapBoatState(found.state) } : { kind: "unlisted" };
    if (!(isForceStop && standing.kind === "listed" && standing.state.kind === "moving")) {
      admitVerb(action, target.resource, standing);
    }
    const foundGen = found ? (found.generation ?? 1) : undefined;
    if (found && target.generation !== undefined && foundGen !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${foundGen}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const wantKind = action === "start" ? "running" : "stopped";
    const body = isForceStop ? { force: true } : undefined;
    const res = await this.sendWrite(action, writeKey, "POST", `/sandboxes/${encodeURIComponent(found!.id)}/${endpointAction}`, body, cx.signal);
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
      sb = await this.waitForSandboxSettled(
        sb ?? { ...found!, state: action === "start" ? "running" : "archived" },
        cx.signal,
        wantKind,
        isForceStop ? this.forceStopSettleTimeoutMs : undefined,
      );
      const stoppedKind = mapBoatState(sb.state).kind;
      if (action === "stop" && (stoppedKind === "running" || (isForceStop && stoppedKind === "moving"))) {
        throw new Refusal(
          Reason.SW_PROVIDER_TIMEOUT,
          `${target.resource} is still ${sb.state} after ${isForceStop ? "force " : ""}stop did not stop it within the wait budget`,
        )
          .withAction(action)
          .withResource(target.resource);
      }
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
      if (mapBoatState(latest.state).kind === "moving") {
        latest = await this.waitForSandboxSettled(
          latest,
          cx.signal,
          wantKind,
          isForceStop ? this.forceStopSettleTimeoutMs : undefined,
        );
      }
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

  /**
   * Runs one guest command through `POST /sandboxes/{id}/commands`, holding the exec
   * concurrency permits only around that leaf upstream call.
   */
  private async execSingleCommand(
    sandboxId: string,
    key: string,
    command: string,
    timeoutSeconds: number,
    signal?: AbortSignal,
    machineName?: string,
    httpTimeoutMs?: number,
    stdin?: string,
  ): Promise<GuestExecResult> {
    const resourceLabel = machineName ?? sandboxId;
    return await this.execGuard.run(
      sandboxId,
      async () => {
        const res = await this.sendWrite(
          "exec",
          key,
          "POST",
          `/sandboxes/${encodeURIComponent(sandboxId)}/commands`,
          { command, timeoutSeconds, ...(stdin !== undefined ? { stdin } : {}) },
          signal,
          undefined,
          httpTimeoutMs ?? Math.max(30_000, timeoutSeconds * 1000 + 15_000),
        );
        if (res.status === 404 || res.status === 409) this.recent = undefined;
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
          throw rateLimitedRefusal(
            errBody.message ?? `boat.dev exec rate limit reached (HTTP 429) on ${resourceLabel}; retry after backing off`,
            { resource: resourceLabel },
          );
        }
        if (res.status === 413 || res.status === 400 || res.status === 422) {
          // boat.dev refused the request before running anything; say so when it was for size.
          const errBody = parseError(res);
          const said = [errBody.error, errBody.code, errBody.message].filter((part) => typeof part === "string").join(" ");
          if (res.status === 413 || saysCommandTooLarge(said)) {
            const cmdBytes = Buffer.byteLength(command);
            const sizeDesc =
              stdin !== undefined
                ? `${cmdBytes + Buffer.byteLength(stdin)} bytes (${cmdBytes}-byte command + ${Buffer.byteLength(stdin)}-byte stdin)`
                : `${cmdBytes}-byte command`;
            throw this.commandTooLarge(
              resourceLabel,
              `boat.dev refused the ${sizeDesc} on ${resourceLabel} as too large (HTTP ${res.status}${errBody.message ? `: ${errBody.message}` : ""})`,
            );
          }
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
      },
      { signal, resource: resourceLabel },
    );
  }

  /** The typed refusal of a command over the size boat.dev runs; nothing ran. */
  private commandTooLarge(resource: string, message: string): Refusal {
    return new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, message)
      .withAction("exec")
      .withResource(resource)
      .withConstraint(`exec: one command of at most ${this.commandInlineMaxBytes} bytes`);
  }

  /** Removes files staged for a command that will not run. Best effort, without the caller's signal. */
  private async removeStaged(exec: GuestExec, paths: readonly string[]): Promise<void> {
    if (paths.length === 0) return;
    await exec(`rm -f ${paths.map(shellQuote).join(" ")}`, { tag: "staged-clean", timeoutSeconds: 15 }).catch(() => {});
  }

  /** Resolves `<id>:<generation>` for `fileTransfer`, reusing `this.recent` within `RECENT_LISTING_MS`. */
  private async resolveTransferGeneration(
    signal: AbortSignal,
    machine: string,
  ): Promise<FileTransferReply<string>> {
    if (this.recent && performance.now() - this.recent.at < RECENT_LISTING_MS) {
      const hit = this.recent.sandboxes.get(machine);
      if (hit !== undefined) return TransferReply.ok(`${hit.id}:${hit.generation}`);
    }
    const { sandboxes } = await this.listSandboxes(signal);
    const found = sandboxes.find((sb) => sb.name === machine || sb.id === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `machine ${machine} not found`)
        .withAction("exec")
        .withResource(machine);
    }
    const state = mapBoatState(found.state);
    if (state.kind !== "running") {
      return TransferReply.notRunning(state);
    }
    return TransferReply.ok(`${found.id}:${found.generation ?? 1}`);
  }

  /** The sandbox a run goes to: from a listing seconds old when there is one, else from a new one. */
  private async runTarget(
    machine: string,
    signal?: AbortSignal,
  ): Promise<{ kind: "running"; id: string; fromRecent: boolean } | { kind: "not_running"; state: MachineState }> {
    if (this.recent && performance.now() - this.recent.at < RECENT_LISTING_MS) {
      const hit = this.recent.sandboxes.get(machine);
      if (hit !== undefined) return { kind: "running", id: hit.id, fromRecent: true };
    }
    const sandboxes = await orUnknown("exec", async () => (await this.listSandboxes(signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
        .withAction("exec")
        .withResource(machine);
    }
    const state = mapBoatState(found.state);
    return state.kind === "running" ? { kind: "running", id: found.id, fromRecent: false } : { kind: "not_running", state };
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const found = await this.runTarget(request.machine, cx.signal);
    if (found.kind === "not_running") return Ran.notRunning(found.state);
    const sent = { answered: false };
    try {
      return await this.runOn(found.id, cx.key, sent, cx, request, output);
    } catch (err) {
      // The sandbox was replaced since the listing: nothing ran on the old one.
      const stale = found.fromRecent && !sent.answered && err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT;
      if (!stale) throw err;
      this.recent = undefined;
      const listed = await this.runTarget(request.machine, cx.signal);
      if (listed.kind === "not_running") return Ran.notRunning(listed.state);
      if (listed.id === found.id) throw err;
      return await this.runOn(listed.id, relistedRunKey(cx.key), sent, cx, request, output);
    }
  }

  /** Runs `request` on one sandbox under `key`. `sent.answered` turns true once the sandbox answered any command. */
  private async runOn(
    sandboxId: string,
    key: string,
    sent: { answered: boolean },
    cx: EffectContext,
    request: RunRequest,
    output: RunOutputWriter,
  ): Promise<RanResult> {
    let command = buildGuestRunCommand(request, { home: "$HOME", cdHome: false });

    const send = this.guestExec(sandboxId, key, request.machine);
    const exec: GuestExec = async (c, options) => {
      const res = await send(c, options);
      sent.answered = true;
      return res;
    };
    const detached = request.timeoutMs > this.longExecThresholdMs;
    const maxBytes = this.commandInlineMaxBytes;
    // Bytes of the largest single command boat.dev is sent to run `c`.
    const wireBytes = (c: string): number => (detached ? detachedLaunchCommandBytes(c) : Buffer.byteLength(c));
    const stagedPaths: string[] = [];
    let commandStdin: string | undefined;
    const stage = async (bytes: Uint8Array, tagPrefix: string) => {
      const chunksOnStdin = await this.takesCommandStdin(exec);
      return await
      stageStdinVerified({
        // Each staged file has step tags of its own, so no two steps of one run share an idempotency key.
        exec: (c, options) => exec(c, { ...options, tag: `${tagPrefix}${options.tag}` }),
        stdin: bytes,
        instanceId: this.instanceId,
        key,
        resource: request.machine,
        label: "forge-boat",
        signal: cx.signal,
        chunksOnStdin,
        // A chunk inside the command, as base64, must itself stay under the command's ceiling.
        chunkBytes: chunksOnStdin
          ? COMMAND_STDIN_CHUNK_BYTES
          : Math.min(STAGE_STDIN_CHUNK_BYTES, Math.floor((maxBytes - STAGE_CHUNK_COMMAND_OVERHEAD_BYTES) / 4) * 3),
        concurrency: Math.min(STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
      });
    };

    try {
      // A command boat.dev cannot be sent as it stands is staged as a script and run by a short launcher.
      if (wireBytes(command) > maxBytes - COMMAND_WRAPPER_RESERVE_BYTES) {
        const staged = await stage(Buffer.from(command, "utf8"), "script-");
        if (staged.kind === "not_running") return Ran.notRunning(staged.state);
        stagedPaths.push(staged.remotePath);
        command = buildStagedScriptRunCommand({ remotePath: staged.remotePath, sha256: staged.digest, label: "forge-boat" });
      }

      if (request.stdin && request.stdin.byteLength > 0) {
        const inline =
          request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES
            ? `printf '%s' '${Buffer.from(request.stdin).toString("base64")}' | base64 -d | { ${command}; }`
            : undefined;
        const text = plainText(request.stdin);
        const oneRequest = !detached && request.stdin.byteLength <= (text === undefined ? COMMAND_STDIN_CHUNK_BYTES : COMMAND_STDIN_MAX_BYTES);
        if (inline !== undefined && wireBytes(inline) <= maxBytes) {
          command = inline;
        } else if (oneRequest && (await this.takesCommandStdin(exec))) {
          // One request carries the command and its input. The guest writes the input to a file of
          // its own and checks the digest before the command starts, as it does for staged input.
          const { remotePath } = stagedStdinPaths(this.instanceId, key);
          const file = shellQuote(remotePath);
          commandStdin = text ?? Buffer.from(request.stdin).toString("base64");
          command =
            `(umask 077; set -C; ${text === undefined ? "base64 -d" : "cat"} > ${file}) || ` +
            `{ rm -f ${file}; echo "forge-boat: could not store the command's stdin" >&2; exit 125; }; ` +
            buildStagedStdinRunCommand({ remotePath, sha256: sha256Hex(request.stdin), command, label: "forge-boat" });
        } else {
          const staged = await stage(request.stdin, "");
          // Nothing can be removed from a sandbox that is not running.
          if (staged.kind === "not_running") return Ran.notRunning(staged.state);
          stagedPaths.push(staged.remotePath);
          command = buildStagedStdinRunCommand({
            remotePath: staged.remotePath,
            sha256: staged.digest,
            command,
            label: "forge-boat",
          });
        }
      }

      // Staging keeps every command under the ceiling; this refuses, before anything runs, one that still is not.
      const bytes = wireBytes(command);
      if (bytes > maxBytes) {
        throw this.commandTooLarge(
          request.machine,
          `the command for ${request.machine} is ${bytes} bytes once wrapped, and boat.dev runs at most ${maxBytes} bytes as one command; pass large inputs on stdin or write them to a file first`,
        );
      }
    } catch (err) {
      // The command was never sent, so nothing will remove what was staged for it.
      await this.removeStaged(exec, stagedPaths);
      throw err;
    }

    if (detached) {
      return await runDetachedWithDrain({
        exec,
        command,
        instanceId: this.instanceId,
        key,
        resource: request.machine,
        timeoutMs: request.timeoutMs,
        output,
        signal: cx.signal,
        cleanupPaths: stagedPaths.length > 0 ? stagedPaths : undefined,
        pollIntervalMs: this.detachedPollIntervalMs,
        exitContext: "boat detached exec",
      });
    }

    let ran: GuestExecResult;
    try {
      ran = await this.execSingleCommand(sandboxId, key, command, Math.min(600, Math.max(1, Math.ceil(request.timeoutMs / 1000))), cx.signal, request.machine, undefined, commandStdin);
    } catch (err) {
      // A refusal means boat.dev ran nothing, so the command's own cleanup never happens. After
      // an unknown outcome the command may still be running and reading what was staged.
      if (err instanceof Refusal) await this.removeStaged(exec, stagedPaths);
      throw err;
    }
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
    const foundGen = found ? (found.generation ?? 1) : undefined;
    if (found && target.generation !== undefined && foundGen !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${foundGen}, not ${target.generation}`)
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
      await this.getSavedSnapshot(request.capture, cx.signal, false, "restore"),
      (await this.listSandboxes(cx.signal)).sandboxes,
    ] as const);
    if (!snapInfo.found || snapInfo.snapshot.status === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance holds no snapshot ${request.capture}`).withAction("restore").withResource(request.capture);
    }
    if (snapInfo.snapshot.status === "saving") await this.waitForSavedSnapshot(request.capture, snapInfo.snapshot, cx.signal, "restore");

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
      if (res.status === 429) {
        throw rateLimitedRefusal(startLimitMessage(errBody.message, targetName), { action: "restore", resource: targetName });
      }
      if (res.status === 402) {
        throw new Refusal(Reason.SW_PROVIDER_FAILED, errBody.message ?? `boat.dev credit/allowance required (HTTP 402) while restoring ${targetName}`)
          .withAction("restore")
          .withResource(targetName);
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
      result =
        attempted.verb === "delete"
          ? await this.fetchDeleteOperation(cx.key, cx.signal)
          : attempted.verb === "run"
            ? await this.fetchRunOperation(cx.key, cx.signal)
            : attempted.verb === "start" || attempted.verb === "stop"
              ? await this.fetchOperation(
                  transitionKey(cx.key, attempted.verb, attempted.verb === "stop" && attempted.request.force === true),
                  cx.signal,
                )
              : await this.fetchOperation(cx.key, cx.signal);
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
          if (got.found) {
            const st = (got.snapshot.status ?? "").toLowerCase();
            if (st === "saving" || st === "pending" || st === "creating") {
              return FoundResult.unknown(`boat.dev saved snapshot ${snapName} is still ${got.snapshot.status}`);
            }
            if (st !== "failed" && st !== "error") {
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
        const isForceStop = attempted.verb === "stop" && attempted.request.force === true;
        const kind = mapBoatState(payload.sandbox.state).kind;
        if (attempted.verb === "stop" && (kind === "running" || (isForceStop && kind === "moving"))) {
          return FoundResult.unknown(
            `boat.dev ${isForceStop ? "force " : ""}stop record under key ${cx.key} still shows ${payload.sandbox.name} ${payload.sandbox.state}`,
          );
        }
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
        const opSnap = unwrapSavedSnapshot(op.response);
        if (!opSnap) {
          return FoundResult.unknown(`boat.dev capture record under key ${cx.key} did not contain a saved snapshot`);
        }
        const opStatus = (opSnap.status ?? "").toLowerCase();
        if (opStatus === "failed" || opStatus === "error") {
          return FoundResult.absent(`boat.dev saved snapshot ${opSnap.name} failed: ${opSnap.error ?? opSnap.status}`);
        }
        let snap = opSnap;
        if (opStatus !== "ready") {
          let got: Awaited<ReturnType<BoatInstance["getSavedSnapshot"]>>;
          try {
            got = await this.getSavedSnapshot(opSnap.name, cx.signal, false, "checkpoint");
          } catch {
            return FoundResult.unknown(`could not inspect boat.dev saved snapshot ${opSnap.name}`);
          }
          if (!got.found) {
            return FoundResult.absent(`boat.dev holds no saved snapshot ${opSnap.name}`);
          }
          const st = (got.snapshot.status ?? "").toLowerCase();
          if (st === "saving" || st === "pending" || st === "creating") {
            return FoundResult.unknown(`boat.dev saved snapshot ${opSnap.name} is still ${got.snapshot.status}`);
          }
          if (st === "failed" || st === "error") {
            return FoundResult.absent(`boat.dev saved snapshot ${opSnap.name} failed: ${got.snapshot.error ?? got.snapshot.status}`);
          }
          if (st !== "ready") {
            return FoundResult.unknown(`boat.dev saved snapshot ${opSnap.name} has status ${got.snapshot.status ?? "missing"}`);
          }
          snap = got.snapshot;
        }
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
    return checkApiReadiness(
      "boat",
      step,
      async () => {
        const { revision } = await this.listSandboxes();
        return `boat.dev API reachable (revision ${revision})`;
      },
      "Set BOAT_API_KEY in Forge accounts or the environment and grant the boat destination.",
    );
  }
}

export function createBoatProvider(options?: BoatProviderOptions): ComputeProviderApp<BoatConfig, BoatInstance> {
  const base = validateCloudBaseUrl(options?.base ?? DEFAULT_BOAT_BASE, { provider: "boat.dev" });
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
        ttl_seconds: { type: "integer", minimum: MIN_TTL_SECONDS, maximum: MAX_TTL_SECONDS },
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
      fileTransfer: true,
      sealed: { pointers: ["/name"], pattern: "^[a-z0-9][a-z0-9-]{0,62}$" },
    },
    configure(config, setup) {
      return new BoatInstance(setup.instance, config ?? {}, setup.net, base, setup.clock, runtimeOptions);
    },
  });
}
