/**
 * Somewhere compute provider for Blaxel Sandboxes (`api.blaxel.ai/v0` control plane +
 * `run.blaxel.ai` data plane), matching `@blaxel/core@0.3.42` wire routes and headers.
 *
 * All outbound traffic travels through `sw-broker` over two fixed HTTPS destinations
 * (`blaxel-api` and `blaxel-run`), both authenticated with `Authorization: Bearer <BL_API_KEY>`
 * and scoped consistently with `X-Blaxel-Workspace: <workspace>`.
 */
import { createHash } from "node:crypto";
import { posix } from "node:path";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  buildStagedStdinRunCommand,
  cleanMetadata,
  constraintsRefuse,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  DEFAULT_STAGE_STDIN_CONCURRENCY,
  defaultLookupByAttempt,
  defineComputeProvider,
  EventualConsistencyCache,
  ExecConcurrencyGuard,
  fetchOperationState,
  fetchWithEtag,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isLoopbackUrl,
  isOwnedMachine,
  mapUpstreamHttpError,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  readAttempt,
  readBenchmarkNote,
  readForgeMeta,
  Reason,
  Refusal,
  requireExitStatus,
  resolveGuestWorkdir,
  scopeCapture,
  shouldUseOperationsLedger,
  sleepAbortable,
  stageStdinVerified,
  State,
  SW_META_INSTANCE,
  unscopeCaptureOrRefuse,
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
  type ComputeInstance,
  type ComputeProviderApp,
  type DeleteRequest,
  type EffectContext,
  type Found,
  type GuestExec,
  type HttpResponse,
  type InventoryPage,
  type InventoryQuery,
  type JsonValue,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type OperationsLedgerOptions,
  type PreviewAccess,
  type PriceTier,
  type ProviderEconomics,
  type RanResult,
  type ReadContext,
  type ReadinessReading,
  type Resource,
  type RestoreRequest,
  type RunOutputWriter,
  type RunRequest,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_BLAXEL_API_BASE = "https://api.blaxel.ai/v0";
export const DEFAULT_BLAXEL_RUN_BASE = "https://run.blaxel.ai";

export const DEST_BLAXEL_API = "blaxel-api";
export const DEST_BLAXEL_RUN = "blaxel-run";

export const BLAXEL_WORKSPACE_HEADER = "X-Blaxel-Workspace";
export const BLAXEL_PREVIEW_TOKEN_HEADER = "X-Blaxel-Preview-Token";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_RESTORE_ATTEMPT_META = "sw.restore_attempt";
const DEFAULT_IMAGE = "blaxel/base-image:latest";
const DEFAULT_MEMORY_MIB = 4096;
const MAX_MEMORY_MIB = 32768;
const GUEST_HOME = "/blaxel";
const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SANDBOX_NAME_MAX_LENGTH = 49;
const PREVIEW_TOKEN_MIN_VALIDITY_MS = 15 * 60_000;
const PREVIEW_TOKEN_TTL_MS = 24 * 60 * 60_000;
const PREVIEW_TOKEN_MAX_TTL_MS = PREVIEW_TOKEN_TTL_MS + 60_000;
const DEFAULT_MAX_LIST_PAGES = 50;

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;

export interface BlaxelConfig {
  workspace?: string;
  image?: string;
  memory_mib?: number;
  region?: string;
  plan?: "payg" | "free" | "included_pool";
  expose_ports?: number[];
  max_memory_mib?: number;
  max_sandboxes?: number;
  benchmark_history_path?: string;
}

export interface BlaxelProviderOptions extends OperationsLedgerOptions {
  apiBase?: string;
  runBase?: string;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
  lifecycleSettleTimeoutMs?: number;
  lifecyclePollMs?: number;
  maxListPages?: number;
}

export interface BlaxelSandbox {
  metadata: {
    name: string;
    workspace?: string;
    displayName?: string;
    labels?: Record<string, string>;
    url?: string;
    createdAt?: string;
    updatedAt?: string;
  };
  spec?: {
    region?: string;
    runtime?: {
      image?: string;
      memory?: number;
      ports?: Array<{ name?: string; target: number; protocol?: string }>;
      envs?: Array<{ name: string; value: string }>;
      generation?: string;
    };
  };
  status?: string;
  state?: "RUNNING" | "STANDBY";
}

export interface BlaxelSnapshot {
  id: string;
  name?: string;
  sandboxName?: string;
  source?: {
    name?: string;
    kind?: string;
    deleted?: boolean;
  };
  status?: string;
  workspace?: string;
  createdAt?: string;
}

export interface BlaxelPreview {
  metadata: {
    name: string;
    resourceName?: string;
    workspace?: string;
  };
  spec?: {
    port?: number;
    public?: boolean;
    url?: string;
  };
  status?: string;
}

export interface BlaxelPreviewToken {
  metadata?: {
    name?: string;
    previewName?: string;
    resourceName?: string;
  };
  spec?: {
    token?: string;
    expiresAt?: string;
    expired?: boolean;
  };
}

interface BlaxelOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface BlaxelProcessResponse {
  pid?: string;
  name?: string;
  status?: string;
  exitCode?: unknown;
  stdout?: string;
  stderr?: string;
  logs?: string;
  error?: string;
  signal?: unknown;
}

export const BLAXEL_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "1vcpu-2gb", vcpu: 1, memory_mib: 2048, rate: 0.05 },
  { size: "2vcpu-4gb", vcpu: 2, memory_mib: 4096, rate: 0.1 },
  { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: 0.2 },
  { size: "8vcpu-16gb", vcpu: 8, memory_mib: 16384, rate: 0.4 },
];

export function validateBlaxelBaseUrl(raw: string, label: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `invalid Blaxel ${label} URL: ${trimmed}`);
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && isLoopbackUrl(trimmed);
  if (!isHttps && !isLoopbackHttp) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Blaxel ${label} must use https:// (http:// is permitted only for loopback): ${trimmed}`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Blaxel ${label} URL must not include embedded credentials`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Blaxel ${label} URL must not include a query string or fragment`,
    );
  }
  return trimmed.replace(/\/+$/, "");
}

export function resolveBlaxelEndpoints(
  options?: { apiBase?: string; runBase?: string },
  env: Record<string, string | undefined> = process.env,
): { apiBase: string; runBase: string } {
  const apiBase = validateBlaxelBaseUrl(
    options?.apiBase?.trim() || env.SW_BLAXEL_API_BASE?.trim() || DEFAULT_BLAXEL_API_BASE,
    "apiBase",
  );
  const runBase = validateBlaxelBaseUrl(
    options?.runBase?.trim() || env.SW_BLAXEL_RUN_BASE?.trim() || DEFAULT_BLAXEL_RUN_BASE,
    "runBase",
  );
  return { apiBase, runBase };
}

export function mapBlaxelState(raw?: string): MachineState {
  const trimmed = raw?.trim();
  if (!trimmed) {
    return State.moving("unknown");
  }
  const upper = trimmed.toUpperCase();
  if (upper === "DEPLOYED") {
    return State.running();
  }
  if (upper === "ARCHIVED") {
    return State.stopped();
  }
  if (
    upper === "DEPLOYING" ||
    upper === "BUILDING" ||
    upper === "UPLOADING" ||
    upper === "ARCHIVING" ||
    upper === "UNARCHIVING" ||
    upper === "BUILT" ||
    upper === "DEACTIVATING"
  ) {
    return State.moving(trimmed);
  }
  if (upper === "FAILED" || upper === "TERMINATED" || upper === "DELETING" || upper === "DEACTIVATED") {
    return State.broken(trimmed);
  }
  return State.moving(trimmed);
}

/** Formats a valid Blaxel sandbox name (lowercase alphanumeric + single hyphens, 1-49 chars). */
export function blaxelSandboxName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned.length > 0 ? cleaned : "sbx";
  if (base.length <= SANDBOX_NAME_MAX_LENGTH) return base;
  const suffix = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  const prefixMax = SANDBOX_NAME_MAX_LENGTH - 9;
  return `${base.slice(0, prefixMax).replace(/-+$/, "")}-${suffix}`;
}

export function blaxelSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 24);
  return `sw-blaxel-${digest}`;
}

function validateGuestEnv(
  env: Record<string, string> | undefined,
  resource: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!env) return out;
  for (const [key, value] of Object.entries(env)) {
    if (!POSIX_ENV_KEY_RE.test(key) || typeof value !== "string" || value.includes("\0")) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `invalid environment variable name or value: ${JSON.stringify(key)}`,
      )
        .withAction("exec")
        .withResource(resource);
    }
    out[key] = value;
  }
  return out;
}

function validateNormalizedAbsoluteDir(dir: string, resource: string): string {
  if (!dir.startsWith("/") || dir.includes("\0") || posix.normalize(dir) !== dir) {
    throw new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `invalid normalized working directory: ${JSON.stringify(dir)}`,
    )
      .withAction("exec")
      .withResource(resource);
  }
  const root = GUEST_HOME;
  if (dir !== root && !dir.startsWith(`${root}/`)) {
    throw new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `working directory ${dir} escapes ${root}`,
    )
      .withAction("exec")
      .withResource(resource);
  }
  return dir;
}

function sandboxForgeName(sb: BlaxelSandbox): string {
  return sb.metadata.labels?.[NAME_META] || sb.metadata.name;
}

function sandboxResourceId(sb: BlaxelSandbox): string {
  return sb.metadata.labels?.[SW_RESOURCE_ID_META] || sb.metadata.name;
}

function sandboxGeneration(sb: BlaxelSandbox): number {
  const parsed = Number(sb.metadata.labels?.[SW_GENERATION_META] ?? 0);
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : 1;
}

function sandboxToResource(
  sb: BlaxelSandbox,
  defaultMemMiB = DEFAULT_MEMORY_MIB,
): Resource {
  const state = mapBlaxelState(sb.status);
  const meta = cleanMetadata(sb.metadata.labels);
  const cleanUrl = sb.metadata.url?.trim().replace(/\/+$/, "");
  return {
    id: sandboxResourceId(sb),
    name: sandboxForgeName(sb),
    external_id: sb.metadata.name,
    generation: sandboxGeneration(sb),
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: sb.spec?.runtime?.memory ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(cleanUrl && state.kind === "running" ? { address: cleanUrl } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function nativeSandbox(sb: BlaxelSandbox): JsonValue {
  return {
    name: sb.metadata.name,
    ...(sb.metadata.workspace ? { workspace: sb.metadata.workspace } : {}),
    ...(sb.status ? { status: sb.status } : {}),
    ...(sb.metadata.url ? { url: sb.metadata.url } : {}),
    generation: sandboxGeneration(sb),
    ...(sb.spec?.runtime?.memory !== undefined ? { memory: sb.spec.runtime.memory } : {}),
    ...(sb.spec?.runtime?.image ? { image: sb.spec.runtime.image } : {}),
  };
}

function extractListItems<T>(payload: unknown, keys: string[]): T[] | undefined {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    for (const key of keys) {
      if (Array.isArray(obj[key])) {
        return obj[key] as T[];
      }
    }
  }
  return undefined;
}

function extractNextCursor(payload: unknown): string | undefined {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return undefined;
  const obj = payload as Record<string, unknown>;
  const meta = obj.meta && typeof obj.meta === "object" ? (obj.meta as Record<string, unknown>) : undefined;
  const pagination =
    obj.pagination && typeof obj.pagination === "object"
      ? (obj.pagination as Record<string, unknown>)
      : undefined;
  const candidates: unknown[] = [
    meta?.nextCursor,
    meta?.next_cursor,
    pagination?.nextCursor,
    pagination?.next_cursor,
    obj.nextCursor,
    obj.next_cursor,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim().length > 0) return c.trim();
  }
  return undefined;
}

function classifyBlaxelSnapshotStatus(raw?: string): "ready" | "pending" | "failed" {
  const lower = (raw ?? "").trim().toLowerCase();
  if (lower === "ready" || lower === "completed" || lower === "available" || lower === "deployed") {
    return "ready";
  }
  if (lower === "failed" || lower === "error" || lower === "errored" || lower === "deleted") {
    return "failed";
  }
  return "pending";
}

class BlaxelInstance implements ComputeInstance {
  private readonly workspace: string;
  private readonly operationsLedgerEnabled: boolean;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly lifecycleSettleTimeoutMs: number;
  private readonly lifecyclePollMs: number;
  private readonly maxListPages: number;
  private readonly recentAllocations: EventualConsistencyCache<BlaxelSandbox, AbortSignal | undefined>;
  private readonly runningCache = new Map<string, string>();
  private lastGeneration = 0;

  constructor(
    private readonly instanceId: string,
    private readonly config: BlaxelConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    runtimeOptions?: Omit<BlaxelProviderOptions, "apiBase" | "runBase">,
    env: Record<string, string | undefined> = process.env,
  ) {
    const resolvedWorkspace = config.workspace?.trim() || env.BL_WORKSPACE?.trim() || "";
    if (!resolvedWorkspace) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        "Blaxel workspace is required; set `workspace` in provider configuration or `BL_WORKSPACE` in environment",
      );
    }
    this.workspace = resolvedWorkspace;
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtimeOptions);
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Blaxel",
      instanceId: this.instanceId,
      maxGlobal: runtimeOptions?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtimeOptions?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtimeOptions?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.guestExecReadyTimeoutMs =
      runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs =
      runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds =
      runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.lifecycleSettleTimeoutMs = runtimeOptions?.lifecycleSettleTimeoutMs ?? 60_000;
    this.lifecyclePollMs = runtimeOptions?.lifecyclePollMs ?? 250;
    this.maxListPages = Math.max(1, runtimeOptions?.maxListPages ?? DEFAULT_MAX_LIST_PAGES);

    this.recentAllocations = new EventualConsistencyCache<BlaxelSandbox, AbortSignal | undefined>({
      idOf: (sb) => sb.metadata.name,
      nameOf: (sb) => sandboxForgeName(sb),
      labelsOf: (sb) => sb.metadata.labels,
      withLabels: (sb, labels) => ({
        ...sb,
        metadata: { ...sb.metadata, labels },
      }),
      nameLabel: NAME_META,
      ttlMs: 30_000,
      accept: (sb) => {
        const metaInst = readForgeMeta(sb.metadata.labels, SW_META_INSTANCE);
        return !(metaInst && metaInst !== this.instanceId);
      },
      fetchById: async (sandboxName, signal) => {
        const res = await this.net.http(DEST_BLAXEL_API, {
          method: "GET",
          path: `/sandboxes/${encodeURIComponent(sandboxName)}`,
          headers: this.workspaceHeaders(),
          signal,
        });
        if (res.status === 404) return undefined;
        if (res.status !== 200) {
          throw mapUpstreamHttpError(res, {
            provider: "blaxel",
            action: "inventory",
            resource: sandboxName,
            isWrite: false,
          });
        }
        return this.parseSandbox(res, "inventory", sandboxName, false);
      },
    });
  }

  private workspaceHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      [BLAXEL_WORKSPACE_HEADER]: this.workspace,
      ...(extra ?? {}),
    };
  }

  private effectiveMaxMemoryMiB(): number {
    if (this.config.max_memory_mib !== undefined) {
      return Math.min(MAX_MEMORY_MIB, this.config.max_memory_mib);
    }
    return MAX_MEMORY_MIB;
  }

  private defaultMemoryMiB(): number {
    return Math.min(this.config.memory_mib ?? DEFAULT_MEMORY_MIB, this.effectiveMaxMemoryMiB());
  }

  private nextGeneration(minFloor = 0): number {
    const candidate = Math.max(this.lastGeneration + 1, minFloor + 1, Date.now());
    this.lastGeneration = candidate;
    return candidate;
  }

  private toResource(sb: BlaxelSandbox): Resource {
    return sandboxToResource(sb, this.defaultMemoryMiB());
  }

  private rememberAllocation(sb: BlaxelSandbox): void {
    this.recentAllocations.remember({
      ...sb,
      metadata: {
        ...sb.metadata,
        labels: { [SW_META_INSTANCE]: this.instanceId, ...(sb.metadata.labels ?? {}) },
      },
    });
  }

  private resolveLabels(
    cx: AllocateContext | EffectContext,
    name: string,
    request?: AllocateRequest,
  ): Record<string, string> {
    const base =
      cx.metadata && Object.keys(cx.metadata).length > 0
        ? { ...cx.metadata }
        : {
            ...buildForgeMetadata({
              attemptKey: cx.key,
              instanceId: this.instanceId,
              daemon: cx.daemon,
              leaseUntil: request?.lease_until,
              reapAction: request?.reap_action,
              requestMetadata: request?.metadata,
            }),
          };
    base[NAME_META] = name;
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private apiHttp(
    action: string,
    opts: {
      method: string;
      path: string;
      json?: unknown;
      headers?: Record<string, string>;
      timeoutMs?: number;
      signal?: AbortSignal;
    },
  ): Promise<HttpResponse> {
    const isWrite = opts.method.toUpperCase() !== "GET" && opts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_BLAXEL_API, {
        timeoutMs: 30_000,
        ...opts,
        headers: this.workspaceHeaders(opts.headers),
      });
      if (res.status === 401) {
        throw mapUpstreamHttpError(res, { provider: "blaxel", action, isWrite });
      }
      return res;
    });
  }

  private parseSandbox(
    res: HttpResponse,
    action: string,
    resource: string,
    isWrite: boolean,
  ): BlaxelSandbox {
    const sb = parseUpstreamJson<unknown>(res, {
      provider: "blaxel",
      action,
      resource,
      isWrite,
    });
    if (
      !sb ||
      typeof sb !== "object" ||
      Array.isArray(sb) ||
      typeof (sb as { metadata?: { name?: unknown } }).metadata?.name !== "string"
    ) {
      throw invalidUpstreamEnvelope(res, "sandbox object with metadata.name", {
        provider: "blaxel",
        action,
        resource,
        isWrite,
      });
    }
    return sb as BlaxelSandbox;
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<BlaxelOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_BLAXEL_API,
        path: `/operations/${encodeURIComponent(key)}`,
        headers: this.workspaceHeaders(),
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Blaxel rejected BL_API_KEY (HTTP 401)",
        signal,
      },
    });
  }

  private async getSandbox(
    sandboxName: string,
    action: string,
    resource: string,
    isWrite: boolean,
    signal?: AbortSignal,
  ): Promise<BlaxelSandbox | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/sandboxes/${encodeURIComponent(sandboxName)}`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "blaxel",
        action,
        resource,
        isWrite,
      });
    }
    return this.parseSandbox(res, action, resource, isWrite);
  }

  private async waitSettled(
    sandboxName: string,
    desired: "running" | "stopped",
    action: Action,
    resource: string,
    initial: BlaxelSandbox | undefined,
    signal?: AbortSignal,
  ): Promise<BlaxelSandbox> {
    let latest = initial;
    if (latest && mapBlaxelState(latest.status).kind === desired) {
      return latest;
    }
    const deadline = Date.now() + this.lifecycleSettleTimeoutMs;
    while (true) {
      const live = await this.getSandbox(sandboxName, action, resource, true, signal);
      if (live) {
        latest = {
          ...latest,
          ...live,
          metadata: {
            ...(latest?.metadata ?? { name: sandboxName }),
            ...live.metadata,
            labels: { ...(latest?.metadata?.labels ?? {}), ...(live.metadata.labels ?? {}) },
          },
        };
        const st = mapBlaxelState(latest.status);
        if (st.kind === desired) {
          return latest;
        }
        if (st.kind === "broken") {
          throw new OutcomeUnknown(
            action,
            `Blaxel sandbox ${resource} entered ${latest.status ?? "broken"} while waiting to become ${desired}`,
          );
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new OutcomeUnknown(
          action,
          `Blaxel sandbox ${resource} did not reach ${desired} (last status=${latest?.status ?? "unknown"}) within ${this.lifecycleSettleTimeoutMs}ms`,
        );
      }
      try {
        await sleepAbortable(Math.min(this.lifecyclePollMs, remaining), signal);
      } catch {
        throw new OutcomeUnknown(action, `aborted while waiting for Blaxel sandbox ${resource} to become ${desired}`);
      }
    }
  }

  private async updateSandboxLabels(
    sb: BlaxelSandbox,
    labels: Record<string, string>,
    action: Action,
    resource: string,
    signal?: AbortSignal,
  ): Promise<BlaxelSandbox> {
    const body: BlaxelSandbox = {
      metadata: {
        ...sb.metadata,
        name: sb.metadata.name,
        labels: { ...(sb.metadata.labels ?? {}), ...labels },
      },
      spec: sb.spec ?? {
        ...(this.config.region ? { region: this.config.region } : {}),
        runtime: {
          image: this.config.image ?? DEFAULT_IMAGE,
          memory: this.defaultMemoryMiB(),
        },
      },
    };
    const res = await this.apiHttp(action, {
      method: "PUT",
      path: `/sandboxes/${encodeURIComponent(sb.metadata.name)}`,
      json: body,
      timeoutMs: 60_000,
      signal,
    });
    if (res.status !== 200 && res.status !== 201) {
      throw mapUpstreamHttpError(res, {
        provider: "blaxel",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    const updated = this.parseSandbox(res, action, resource, true);
    updated.metadata = {
      ...updated.metadata,
      labels: { ...body.metadata.labels, ...(updated.metadata.labels ?? {}) },
    };
    return updated;
  }

  private async archiveSandboxToStopped(
    sb: BlaxelSandbox,
    action: Action,
    resource: string,
    idempotencyKey?: string,
    signal?: AbortSignal,
  ): Promise<{ sandbox: BlaxelSandbox; repeated: boolean }> {
    let current = sb;
    const initialState = mapBlaxelState(current.status);
    if (initialState.kind === "stopped") {
      return { sandbox: current, repeated: false };
    }
    if (initialState.kind === "broken") {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Blaxel sandbox ${resource} is broken (status=${current.status ?? "broken"})`,
      )
        .withAction(action)
        .withResource(resource);
    }
    if ((current.status ?? "").trim().toUpperCase() === "ARCHIVING") {
      const settled = await this.waitSettled(current.metadata.name, "stopped", action, resource, current, signal);
      return { sandbox: settled, repeated: false };
    }
    // Blaxel returns 409 on POST /archive unless the sandbox is DEPLOYED (running).
    if (initialState.kind !== "running") {
      current = await this.waitSettled(current.metadata.name, "running", action, resource, current, signal);
    }
    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(current.metadata.name)}/archive`,
      headers: idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined,
      timeoutMs: 60_000,
      signal,
    });
    if (res.status < 200 || res.status >= 300) {
      throw mapUpstreamHttpError(res, {
        provider: "blaxel",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    let initial: BlaxelSandbox = current;
    if (res.body.byteLength > 0) {
      const parsed = parseUpstreamJson<Partial<BlaxelSandbox>>(res, {
        provider: "blaxel",
        action,
        resource,
        isWrite: true,
      });
      initial = {
        ...current,
        ...parsed,
        metadata: {
          ...current.metadata,
          ...(parsed.metadata ?? {}),
          labels: { ...(current.metadata.labels ?? {}), ...(parsed.metadata?.labels ?? {}) },
        },
      };
    }
    const settled = await this.waitSettled(current.metadata.name, "stopped", action, resource, initial, signal);
    return { sandbox: settled, repeated: res.header("idempotent-replayed") === "true" };
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{
    owned: BlaxelSandbox[];
    all: BlaxelSandbox[];
    etag?: string;
    notModified?: boolean;
    complete: boolean;
  }> {
    const res = await fetchWithEtag(this.net, DEST_BLAXEL_API, {
      method: "GET",
      path: "/sandboxes",
      headers: this.workspaceHeaders(),
      ifNoneMatch,
      signal,
    });
    if (res.notModified) {
      return { owned: [], all: [], etag: res.etag, notModified: true, complete: true };
    }
    if (res.status === 401 || res.status === 403 || res.status !== 200) {
      throw mapUpstreamHttpError(res.response, {
        provider: "blaxel",
        action: "inventory",
        isWrite: false,
      });
    }
    const payload = parseUpstreamJson<unknown>(res.response, {
      provider: "blaxel",
      action: "inventory",
      isWrite: false,
    });
    const firstPage = extractListItems<BlaxelSandbox>(payload, ["data", "sandboxes", "items"]);
    if (!firstPage) {
      throw invalidUpstreamEnvelope(res.response, "JSON array of sandboxes or { data: [...] }", {
        provider: "blaxel",
        action: "inventory",
        isWrite: false,
      });
    }
    const byName = new Map<string, BlaxelSandbox>();
    for (const sb of firstPage) byName.set(sb.metadata.name, sb);

    let cursor = extractNextCursor(payload);
    const seenCursors = new Set<string>();
    let pages = 1;
    let complete = true;
    while (cursor) {
      if (pages >= this.maxListPages || seenCursors.has(cursor)) {
        complete = false;
        break;
      }
      seenCursors.add(cursor);
      pages += 1;
      const pageRes = await this.apiHttp("inventory", {
        method: "GET",
        path: `/sandboxes?cursor=${encodeURIComponent(cursor)}`,
        signal,
      });
      if (pageRes.status === 401 || pageRes.status === 403 || pageRes.status !== 200) {
        throw mapUpstreamHttpError(pageRes, {
          provider: "blaxel",
          action: "inventory",
          isWrite: false,
        });
      }
      const pagePayload = parseUpstreamJson<unknown>(pageRes, {
        provider: "blaxel",
        action: "inventory",
        isWrite: false,
      });
      const pageItems = extractListItems<BlaxelSandbox>(pagePayload, ["data", "sandboxes", "items"]);
      if (!pageItems) {
        throw invalidUpstreamEnvelope(pageRes, "JSON array of sandboxes or { data: [...] }", {
          provider: "blaxel",
          action: "inventory",
          isWrite: false,
        });
      }
      for (const sb of pageItems) byName.set(sb.metadata.name, sb);
      cursor = extractNextCursor(pagePayload);
    }

    const all = [...byName.values()];
    const owned = all.filter((sb) =>
      isOwnedMachine(
        {
          name: sandboxForgeName(sb),
          id: sandboxResourceId(sb),
          metadata: sb.metadata?.labels,
        },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    return { owned, all, etag: pages === 1 ? res.etag : undefined, complete };
  }

  private async listSnapshots(
    signal?: AbortSignal,
  ): Promise<{ snapshots: BlaxelSnapshot[]; complete: boolean }> {
    const byId = new Map<string, BlaxelSnapshot>();
    let cursor: string | undefined;
    const seenCursors = new Set<string>();
    let pages = 0;
    let complete = true;

    while (true) {
      pages += 1;
      const path = cursor ? `/snapshots?cursor=${encodeURIComponent(cursor)}` : "/snapshots";
      const res = await this.apiHttp("checkpoint", {
        method: "GET",
        path,
        signal,
      });
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res, {
          provider: "blaxel",
          action: "checkpoint",
          isWrite: false,
        });
      }
      const payload = parseUpstreamJson<unknown>(res, {
        provider: "blaxel",
        action: "checkpoint",
        isWrite: false,
      });
      const list = extractListItems<BlaxelSnapshot>(payload, ["data", "snapshots", "items"]);
      if (!list) {
        throw invalidUpstreamEnvelope(res, "JSON array of snapshots or { data: [...] }", {
          provider: "blaxel",
          action: "checkpoint",
          isWrite: false,
        });
      }
      for (const snap of list) byId.set(snap.id, snap);
      const next = extractNextCursor(payload);
      if (!next) break;
      if (pages >= this.maxListPages || seenCursors.has(next)) {
        complete = false;
        break;
      }
      seenCursors.add(next);
      cursor = next;
    }

    return { snapshots: [...byId.values()], complete };
  }

  private async getSnapshot(
    snapshotId: string,
    action: Action,
    resource: string,
    isWrite: boolean,
    signal?: AbortSignal,
  ): Promise<BlaxelSnapshot | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/snapshots/${encodeURIComponent(snapshotId)}`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "blaxel",
        action,
        resource,
        isWrite,
      });
    }
    const parsed = parseUpstreamJson<Partial<BlaxelSnapshot>>(res, {
      provider: "blaxel",
      action,
      resource,
      isWrite,
    });
    if (!parsed || typeof parsed !== "object" || typeof parsed.id !== "string") {
      throw invalidUpstreamEnvelope(res, "snapshot object with id", {
        provider: "blaxel",
        action,
        resource,
        isWrite,
      });
    }
    return parsed as BlaxelSnapshot;
  }

  private async waitSnapshotReady(
    initial: BlaxelSnapshot,
    resource: string,
    signal?: AbortSignal,
  ): Promise<BlaxelSnapshot> {
    let latest = initial;
    const initState = classifyBlaxelSnapshotStatus(latest.status);
    if (initState === "ready") return latest;
    if (initState === "failed") {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Blaxel snapshot ${latest.id} entered ${latest.status}`,
      )
        .withAction("checkpoint")
        .withResource(resource);
    }

    const deadline = Date.now() + this.lifecycleSettleTimeoutMs;
    while (true) {
      const polled = await this.getSnapshot(latest.id, "checkpoint", resource, true, signal);
      if (polled) {
        latest = polled;
        const polledState = classifyBlaxelSnapshotStatus(latest.status);
        if (polledState === "ready") return latest;
        if (polledState === "failed") {
          throw new Refusal(
            Reason.SW_PROVIDER_FAILED,
            `Blaxel snapshot ${latest.id} entered ${latest.status}`,
          )
            .withAction("checkpoint")
            .withResource(resource);
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new OutcomeUnknown(
          "checkpoint",
          `Blaxel snapshot ${latest.id} did not become ready (status=${latest.status ?? "unknown"}) within ${this.lifecycleSettleTimeoutMs}ms`,
        );
      }
      try {
        await sleepAbortable(Math.min(this.lifecyclePollMs, remaining), signal);
      } catch {
        throw new OutcomeUnknown("checkpoint", `aborted while waiting for Blaxel snapshot ${latest.id}`);
      }
    }
  }

  // ---- Identity & inventory ------------------------------------------------

  async accountIdentity(_cx: ReadContext): Promise<AccountIdentity | undefined> {
    return { kind: "blaxel", accountId: this.workspace };
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified, complete } = await this.listSandboxes(
        cx.signal,
        query.if_none_match,
      );
      if (notModified) {
        return {
          resources: [],
          coverage: [{ scope: "inventory", status: "checked", complete: true }],
          ...(etag ? { etag } : {}),
          not_modified: true,
        };
      }
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted
        ? owned.filter((sb) => wanted.has(sandboxForgeName(sb)) || wanted.has(sb.metadata.name))
        : owned;
      return {
        resources: filtered.map((sb) => this.toResource(sb)),
        coverage: [{ scope: "inventory", status: "checked", complete }],
        ...(etag ? { etag } : {}),
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
      return {
        resources: [],
        coverage: [
          {
            scope: "inventory",
            status: "unavailable",
            complete: false,
            detail: err instanceof Error ? err.message : String(err),
          },
        ],
      };
    }
  }

  // ---- Allocate / delete ---------------------------------------------------

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `blaxel-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    const broken = constraintsRefuse(
      {
        architectures: ["amd64"],
        isolation: "vm",
        persistence: "persistent",
        max_memory_mib: this.effectiveMaxMemoryMiB(),
        allocation: "allocate",
      },
      request.spec,
    );
    if (broken) {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `cannot allocate ${name}: ${broken}`)
        .withAction("create")
        .withResource(name)
        .withConstraint(broken);
    }

    let listed: BlaxelSandbox[] | undefined;
    try {
      listed = (await this.listSandboxes(cx.signal)).owned;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((sb) => readAttempt(sb.metadata.labels) === cx.key);
      if (byKey) {
        const existingName = sandboxForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`,
          )
            .withAction("create")
            .withResource(name);
        }
        const archived = await this.archiveSandboxToStopped(
          byKey,
          "create",
          name,
          `${cx.key}-archive`,
          cx.signal,
        );
        this.rememberAllocation(archived.sandbox);
        return {
          action: "create",
          resource: this.toResource(archived.sandbox),
          repeated: true,
          native: nativeSandbox(archived.sandbox),
        };
      }
      const existing = listed.find((sb) => sandboxForgeName(sb) === name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapBlaxelState(existing.status) });
    }

    const labels = this.resolveLabels(cx, name, request);
    labels[SW_GENERATION_META] = String(this.nextGeneration());
    const memory = request.spec?.memory_mib ?? this.defaultMemoryMiB();
    const sandboxName = blaxelSandboxName(name);
    const payload = {
      metadata: {
        name: sandboxName,
        labels,
      },
      spec: {
        ...(this.config.region ? { region: this.config.region } : {}),
        runtime: {
          memory,
          image: this.config.image ?? DEFAULT_IMAGE,
          generation: "mk3",
          ...(this.config.expose_ports?.length
            ? { ports: this.config.expose_ports.map((target) => ({ target, protocol: "HTTP" })) }
            : {}),
        },
      },
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/sandboxes",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      let sb = this.parseSandbox(res, "create", name, true);
      sb.metadata = {
        ...sb.metadata,
        labels: { ...labels, ...(sb.metadata.labels ?? {}) },
      };
      if (mapBlaxelState(sb.status).kind === "moving") {
        sb = await this.waitSettled(sb.metadata.name, "running", "create", name, sb, cx.signal);
      }
      const archived = await this.archiveSandboxToStopped(
        sb,
        "create",
        name,
        `${cx.key}-archive`,
        cx.signal,
      );
      this.rememberAllocation(archived.sandbox);
      return {
        action: "create",
        resource: this.toResource(archived.sandbox),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(archived.sandbox),
      };
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "blaxel",
      action: "create",
      resource: name,
      conflictKind: "resource",
      isWrite: true,
      bytesSent: true,
    });
    if (res.status === 409 && mapped instanceof Refusal) {
      mapped.withConstraint(verbStartsFrom("allocate"));
    }
    throw mapped;
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const prev = await orUnknown("delete", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (prev.operation.method !== "DELETE") {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          `idempotency key ${cx.key} was used for ${prev.operation.method}`,
        )
          .withAction("delete")
          .withResource(request.id);
      }
      const sb = prev.operation.response as BlaxelSandbox;
      const prevResId = sandboxResourceId(sb);
      if (prevResId !== request.id && sb.metadata.name !== request.id) {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          `idempotency key ${cx.key} deleted ${prevResId}, not ${request.id}`,
        )
          .withAction("delete")
          .withResource(request.id);
      }
      return {
        action: "delete",
        resource: this.toResource(sb),
        repeated: true,
        native: nativeSandbox(sb),
      };
    }

    const owned = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).owned);
    const target = owned.find(
      (sb) =>
        sandboxResourceId(sb) === request.id ||
        sb.metadata.name === request.id ||
        sandboxForgeName(sb) === request.id,
    );
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Blaxel sandbox ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = sandboxForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapBlaxelState(target.status) });
    if (sandboxGeneration(target) !== request.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${targetName} is at generation ${sandboxGeneration(target)}, not ${request.generation}`,
      )
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/sandboxes/${encodeURIComponent(target.metadata.name)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.recentAllocations.forget(targetName, target.metadata.name);
      this.runningCache.delete(targetName);
      return {
        action: "delete",
        resource: this.toResource(target),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(target),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "blaxel",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- Start / stop (unarchive / archive) ----------------------------------

  private async transition(
    action: LifecycleAction,
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    const endpoint = action === "stop" ? "archive" : "unarchive";
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (!prev.operation.path.endsWith(`/${endpoint}`)) {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          `idempotency key ${cx.key} was used for ${prev.operation.path}`,
        )
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: BlaxelSandbox; changed: boolean };
      return {
        action,
        resource: this.toResource(payload.sandbox),
        changed: payload.changed,
        repeated: true,
        native: nativeSandbox(payload.sandbox),
      };
    }

    const owned = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).owned);
    const found = await this.recentAllocations.findByName(owned, target.resource, cx.signal);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    const curState = mapBlaxelState(found!.status);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && sandboxGeneration(found!) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${sandboxGeneration(found!)}, not ${target.generation}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      if (action === "start") await this.probeIfRunning(found!, target.resource, cx.signal, "start");
      return {
        action,
        resource: this.toResource(found!),
        changed: false,
        repeated: false,
        native: nativeSandbox(found!),
      };
    }

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(found!.metadata.name)}/${endpoint}`,
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      if (action === "stop") this.runningCache.delete(target.resource);
      let initial: BlaxelSandbox = found!;
      if (res.body.byteLength > 0) {
        const parsed = parseUpstreamJson<Partial<BlaxelSandbox>>(res, {
          provider: "blaxel",
          action,
          resource: target.resource,
          isWrite: true,
        });
        initial = {
          ...found!,
          ...parsed,
          metadata: {
            ...found!.metadata,
            ...(parsed.metadata ?? {}),
            labels: { ...(found!.metadata.labels ?? {}), ...(parsed.metadata?.labels ?? {}) },
          },
        };
      }
      const settled = await this.waitSettled(
        found!.metadata.name,
        desired,
        action,
        target.resource,
        initial,
        cx.signal,
      );
      this.rememberAllocation(settled);
      if (action === "start") await this.probeIfRunning(settled, target.resource, cx.signal, "start");
      return {
        action,
        resource: this.toResource(settled),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(settled),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "blaxel",
      action,
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  // ---- Exec / run ----------------------------------------------------------

  private async execProcess(
    sandboxName: string,
    command: string,
    opts: {
      workingDir?: string;
      env?: Record<string, string>;
      timeoutSeconds: number;
      httpTimeoutMs?: number;
      signal?: AbortSignal;
      machineName?: string;
    },
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const resource = opts.machineName ?? sandboxName;
    if (opts.workingDir !== undefined) {
      validateNormalizedAbsoluteDir(opts.workingDir, resource);
    }
    const validatedEnv = validateGuestEnv(opts.env, resource);
    let release: () => void;
    try {
      release = await this.execGuard.acquire(sandboxName, {
        signal: opts.signal,
        resource,
        action: "exec",
      });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }

    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_BLAXEL_RUN, {
        method: "POST",
        path: `/${encodeURIComponent(this.workspace)}/sandboxes/${encodeURIComponent(sandboxName)}/process`,
        headers: this.workspaceHeaders(),
        json: {
          command,
          ...(opts.workingDir ? { workingDir: opts.workingDir } : {}),
          env: validatedEnv,
          waitForCompletion: true,
          timeout: opts.timeoutSeconds,
        },
        timeoutMs: opts.httpTimeoutMs ?? Math.max(30_000, opts.timeoutSeconds * 1000 + 15_000),
        signal: opts.signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out`)
          .withAction("exec")
          .withResource(resource);
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    } finally {
      release();
    }

    if (res.status === 401 || res.status === 403 || res.status === 429) {
      throw mapUpstreamHttpError(res, {
        provider: "blaxel",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Blaxel lists no sandbox ${resource}`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status !== 200 && res.status !== 201) {
      const mapped = mapUpstreamHttpError(res, {
        provider: "blaxel",
        action: "exec",
        resource,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) throw mapped;
      throw new OutcomeUnknown("exec", mapped.message);
    }

    const parsed = parseUpstreamJson<BlaxelProcessResponse>(res, {
      provider: "blaxel",
      action: "exec",
      resource,
      isWrite: true,
    });
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw invalidUpstreamEnvelope(res, "process response object", {
        provider: "blaxel",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    const procStatus = typeof parsed.status === "string" ? parsed.status.trim().toLowerCase() : "";
    if (procStatus === "timeout" || procStatus === "timed_out") {
      throw new Refusal(
        Reason.SW_PROVIDER_TIMEOUT,
        `command on ${resource} ran past ${opts.timeoutSeconds}s`,
      )
        .withAction("exec")
        .withResource(resource);
    }
    if (procStatus === "running" || procStatus === "pending" || procStatus === "starting") {
      throw new OutcomeUnknown(
        "exec",
        `Blaxel /process on ${resource} returned status=${parsed.status} without completing`,
      );
    }
    if (procStatus === "killed" || procStatus === "stopped") {
      if (typeof parsed.exitCode === "number" && Number.isInteger(parsed.exitCode)) {
        return {
          exitCode: parsed.exitCode,
          stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
          stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
        };
      }
      const exitCode =
        parsed.signal !== undefined && parsed.signal !== null
          ? requireExitStatus(undefined, "blaxel /process", {
              signal: parsed.signal,
              error: parsed.error,
            })
          : procStatus === "killed"
            ? 137
            : 143;
      return {
        exitCode,
        stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
        stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
      };
    }
    if (procStatus && procStatus !== "completed" && procStatus !== "failed") {
      throw new OutcomeUnknown(
        "exec",
        `Blaxel /process on ${resource} returned unexpected status=${parsed.status}`,
      );
    }
    const exitCode = requireExitStatus(parsed.exitCode, "blaxel /process", {
      signal: parsed.signal,
      error: parsed.error,
    });
    return {
      exitCode,
      stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
      stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
    };
  }

  private guestExec(sandboxName: string, machineName: string): GuestExec {
    return async (command, opts) => {
      const ran = await this.execProcess(sandboxName, command, {
        timeoutSeconds: opts.timeoutSeconds,
        httpTimeoutMs: opts.httpTimeoutMs,
        signal: opts.signal,
        machineName,
      });
      return { kind: "ran", exitCode: ran.exitCode, stdout: ran.stdout, stderr: ran.stderr };
    };
  }

  private async probeIfRunning(
    sb: BlaxelSandbox,
    machineName: string,
    signal: AbortSignal | undefined,
    action: Action,
  ): Promise<void> {
    if (mapBlaxelState(sb.status).kind !== "running") return;
    await waitForExecReady({
      exec: this.guestExec(sb.metadata.name, machineName),
      resource: machineName,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    // Validate working directory and POSIX env keys before contacting upstream.
    const validatedDir = resolveGuestWorkdir(request.dir, GUEST_HOME, {
      action: "exec",
      resource: request.machine,
    });
    validateNormalizedAbsoluteDir(validatedDir, request.machine);
    const validatedEnv = validateGuestEnv(request.env, request.machine);

    // Let buildGuestRunCommand handle `under_home` cd ONCE (using guest $HOME, falling back to /blaxel),
    // and pass validated env variables via Blaxel's `env` map while omitting `workingDir` to avoid double-prefixing.
    let cmd = buildGuestRunCommand(
      { ...request, env: {} },
      { home: "${HOME:-/blaxel}", cdHome: false },
    );

    const resolveTarget = async (
      allowCache: boolean,
    ): Promise<{ sandboxName: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cached = this.runningCache.get(request.machine);
        if (cached) return { sandboxName: cached, fromCache: true };
      }
      const owned = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).owned);
      const found = await this.recentAllocations.findByName(owned, request.machine, cx.signal);
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(
          Reason.SW_PROVIDER_TARGET_ABSENT,
          `the instance lists no Blaxel sandbox ${request.machine}`,
        )
          .withAction("exec")
          .withResource(request.machine);
      }
      const state = mapBlaxelState(found.status);
      if (state.kind !== "running") {
        this.runningCache.delete(request.machine);
        return Ran.notRunning(state);
      }
      this.runningCache.set(request.machine, found.metadata.name);
      return { sandboxName: found.metadata.name, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { sandboxName, fromCache } = resolved;

    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        cmd = `printf '%s' '${b64}' | base64 -d | { ${cmd}; }`;
      } else {
        const staged = await stageStdinVerified({
          exec: this.guestExec(sandboxName, request.machine),
          stdin: request.stdin,
          instanceId: this.instanceId,
          key: cx.key,
          resource: request.machine,
          label: "forge-blaxel",
          signal: cx.signal,
          chunkBytes: STAGE_STDIN_CHUNK_BYTES,
          concurrency: Math.min(DEFAULT_STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
        });
        if (staged.kind === "not_running") return Ran.notRunning(staged.state);
        cmd = buildStagedStdinRunCommand({
          remotePath: staged.remotePath,
          sha256: staged.digest,
          command: cmd,
          label: "forge-blaxel",
          mismatchText: "stdin checksum mismatch",
        });
      }
    }

    const timeoutSeconds = Math.max(1, Math.ceil(request.timeoutMs / 1000));
    let ran: { exitCode: number; stdout: string; stderr: string };
    try {
      ran = await this.execProcess(sandboxName, cmd, {
        env: validatedEnv,
        timeoutSeconds,
        signal: cx.signal,
        machineName: request.machine,
      });
    } catch (err) {
      // Never re-execute on OutcomeUnknown or transport errors; only invalidate stale cache on definite 404.
      if (fromCache && err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        if (refreshed.sandboxName === sandboxName) {
          throw err;
        }
        sandboxName = refreshed.sandboxName;
        ran = await this.execProcess(sandboxName, cmd, {
          env: validatedEnv,
          timeoutSeconds,
          signal: cx.signal,
          machineName: request.machine,
        });
      } else {
        throw err;
      }
    }

    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    return Ran.exited(ran.exitCode);
  }

  // ---- Capture / restore / retire ------------------------------------------

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; sandbox: BlaxelSandbox };
      const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(data.sandbox),
        repeated: true,
        native: { capture: scoped, sandbox: nativeSandbox(data.sandbox) },
      };
    }

    const owned = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).owned);
    const found = owned.find((sb) => sandboxForgeName(sb) === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapBlaxelState(found!.status) });
    if (target.generation !== undefined && sandboxGeneration(found!) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${sandboxGeneration(found!)}, not ${target.generation}`,
      )
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const snapName = blaxelSnapshotNameFor(this.instanceId, cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: "/snapshots",
      json: {
        name: snapName,
        source: { name: found!.metadata.name, kind: "sandbox" },
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const snap = parseUpstreamJson<Partial<BlaxelSnapshot>>(res, {
        provider: "blaxel",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snapId = snap.id || snap.name;
      if (!snapId) throw new OutcomeUnknown("checkpoint", "Blaxel returned no snapshot id");
      const settledSnap = await this.waitSnapshotReady(
        { ...(snap as BlaxelSnapshot), id: snapId },
        target.resource,
        cx.signal,
      );
      const scoped = scopeCapture(this.instanceId, settledSnap.id);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshotId: settledSnap.id, name: settledSnap.name ?? snapName },
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "blaxel",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const resp = prev.operation.response as Partial<BlaxelSandbox> | undefined;
      if (resp && typeof resp === "object" && resp.metadata?.name) {
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(resp as BlaxelSandbox),
          repeated: true,
          native: nativeSandbox(resp as BlaxelSandbox),
        };
      }
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).owned);

    if ("in_place" in request.into) {
      const targetName = request.into.in_place.resource;
      const byRestoreAttempt = owned.find(
        (sb) =>
          (sandboxForgeName(sb) === targetName || sandboxResourceId(sb) === targetName) &&
          sb.metadata.labels?.[SW_RESTORE_ATTEMPT_META] === cx.key,
      );
      if (byRestoreAttempt) {
        const archived = await this.archiveSandboxToStopped(
          byRestoreAttempt,
          "restore",
          targetName,
          `${cx.key}-archive`,
          cx.signal,
        );
        this.runningCache.delete(targetName);
        this.rememberAllocation(archived.sandbox);
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(archived.sandbox),
          repeated: true,
          native: nativeSandbox(archived.sandbox),
        };
      }

      const existing = owned.find(
        (sb) => sandboxForgeName(sb) === targetName || sandboxResourceId(sb) === targetName,
      );
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapBlaxelState(existing.status) } : { kind: "unlisted" },
      );
      const current = existing!;
      if (sandboxGeneration(current) !== request.into.in_place.generation) {
        throw new Refusal(
          Reason.SW_PROVIDER_TARGET_CHANGED,
          `${targetName} is at generation ${sandboxGeneration(current)}, not ${request.into.in_place.generation}`,
        )
          .withAction("restore")
          .withResource(targetName);
      }

      // Verify snapshot exists before touching the sandbox.
      const snap = await this.getSnapshot(rawSnapId, "restore", targetName, false, cx.signal);
      if (!snap) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Blaxel lists no snapshot ${rawSnapId}`)
          .withAction("restore")
          .withResource(request.capture);
      }

      // Native Blaxel in-place snapshot restore (keeps sandbox name, URLs, and previews).
      const restoreRes = await this.apiHttp("restore", {
        method: "POST",
        path: `/sandboxes/${encodeURIComponent(current.metadata.name)}/snapshots/${encodeURIComponent(rawSnapId)}/restore`,
        headers: { "Idempotency-Key": `${cx.key}-restore` },
        timeoutMs: 120_000,
        signal: cx.signal,
      });
      if (restoreRes.status < 200 || restoreRes.status >= 300) {
        throw mapUpstreamHttpError(restoreRes, {
          provider: "blaxel",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }

      // Wait for restored sandbox to reach DEPLOYED before updating labels and calling /archive.
      const deployed = await this.waitSettled(
        current.metadata.name,
        "running",
        "restore",
        targetName,
        undefined,
        cx.signal,
      );
      const logicalId = sandboxResourceId(current);
      const nextGeneration = request.into.in_place.generation + 1;
      this.lastGeneration = Math.max(this.lastGeneration, nextGeneration);
      const updatedLabels: Record<string, string> = {
        ...this.resolveLabels(cx, sandboxForgeName(current)),
        [SW_RESOURCE_ID_META]: logicalId,
        [SW_GENERATION_META]: String(nextGeneration),
        [SW_RESTORE_ATTEMPT_META]: cx.key,
      };
      const labeled = await this.updateSandboxLabels(
        deployed,
        updatedLabels,
        "restore",
        targetName,
        cx.signal,
      );

      // Archive so restored sandbox ends in stopped (ARCHIVED) state per Captures::restore contract.
      const archived = await this.archiveSandboxToStopped(
        labeled,
        "restore",
        targetName,
        `${cx.key}-archive`,
        cx.signal,
      );
      this.runningCache.delete(targetName);
      this.rememberAllocation(archived.sandbox);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(archived.sandbox),
        repeated: restoreRes.header("idempotent-replayed") === "true",
        native: nativeSandbox(archived.sandbox),
      };
    }

    // Restore into new sandbox via POST /snapshots/{snapshotId}/fork
    const targetName = request.into.new.name;
    const byKey = owned.find(
      (sb) =>
        readAttempt(sb.metadata.labels) === cx.key ||
        sb.metadata.labels?.[SW_RESTORE_ATTEMPT_META] === cx.key,
    );
    if (byKey) {
      const archived = await this.archiveSandboxToStopped(
        byKey,
        "restore",
        targetName,
        `${cx.key}-archive`,
        cx.signal,
      );
      this.rememberAllocation(archived.sandbox);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(archived.sandbox),
        repeated: true,
        native: nativeSandbox(archived.sandbox),
      };
    }

    const existing = owned.find((sb) => sandboxForgeName(sb) === targetName);
    admitRestoreInto(
      request.into,
      existing ? { kind: "listed", state: mapBlaxelState(existing.status) } : { kind: "unlisted" },
    );

    const snap = await this.getSnapshot(rawSnapId, "restore", targetName, false, cx.signal);
    if (!snap) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Blaxel lists no snapshot ${rawSnapId}`)
        .withAction("restore")
        .withResource(request.capture);
    }

    const sandboxName = blaxelSandboxName(targetName);
    const labels = this.resolveLabels(cx, targetName);
    labels[SW_META_INSTANCE] = this.instanceId;
    labels[SW_RESOURCE_ID_META] = sandboxName;
    labels[SW_GENERATION_META] = String(this.nextGeneration());
    labels[SW_RESTORE_ATTEMPT_META] = cx.key;

    const forkRes = await this.apiHttp("restore", {
      method: "POST",
      path: `/snapshots/${encodeURIComponent(rawSnapId)}/fork`,
      json: {
        targetName: sandboxName,
        targetType: "sandbox",
        metadata: {
          name: sandboxName,
          labels,
        },
      },
      headers: { "Idempotency-Key": `${cx.key}-fork` },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (forkRes.status < 200 || forkRes.status >= 300) {
      throw mapUpstreamHttpError(forkRes, {
        provider: "blaxel",
        action: "restore",
        resource: targetName,
        conflictKind: "resource",
        isWrite: true,
        bytesSent: true,
      });
    }
    const forkedMeta = parseUpstreamJson<{ name?: string; snapshotId?: string; type?: string }>(
      forkRes,
      {
        provider: "blaxel",
        action: "restore",
        resource: targetName,
        isWrite: true,
      },
    );
    const createdName = forkedMeta.name?.trim() || sandboxName;
    // Wait until DEPLOYED before PUT fallback (if fork ignored metadata.labels) and /archive.
    const deployed = await this.waitSettled(
      createdName,
      "running",
      "restore",
      targetName,
      undefined,
      cx.signal,
    );
    const hasAllLabels = Object.entries(labels).every(
      ([k, v]) => deployed.metadata.labels?.[k] === v,
    );
    const labeled = hasAllLabels
      ? deployed
      : await this.updateSandboxLabels(deployed, labels, "restore", targetName, cx.signal);
    const archived = await this.archiveSandboxToStopped(
      labeled,
      "restore",
      targetName,
      `${cx.key}-archive`,
      cx.signal,
    );
    this.rememberAllocation(archived.sandbox);
    return {
      action: "restore",
      capture: request.capture,
      resource: this.toResource(archived.sandbox),
      repeated: forkRes.header("idempotent-replayed") === "true",
      native: nativeSandbox(archived.sandbox),
    };
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const resource: Resource = {
      id: ref.resource,
      name: ref.resource,
      generation: 1,
      state: State.stopped(),
      platform: { os: "linux", arch: "amd64" },
      memory_mib: this.defaultMemoryMiB(),
      actions: ["start", "stop"],
    };

    const prev = await orUnknown("retire", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: true,
        native: { snapshotId: rawSnapId },
      };
    }

    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/snapshots/${encodeURIComponent(rawSnapId)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: res.header("idempotent-replayed") === "true",
        native: { snapshotId: rawSnapId },
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "blaxel",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- Crash-recovery lookup -----------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    switch (attempted.verb) {
      case "run":
        return FoundResult.unknown(
          `Blaxel process execution is not idempotent; command under key ${cx.key} cannot be confirmed`,
        );
      case "capture": {
        const op = await this.fetchOperation(cx.key, cx.signal).catch(() => undefined);
        if (op?.found && op.source === "endpoint" && op.operation.status >= 200 && op.operation.status < 300) {
          const data = op.operation.response as { capture: string; sandbox: BlaxelSandbox };
          const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture: scoped,
            resource: this.toResource(data.sandbox),
            repeated: true,
            native: { capture: scoped, sandbox: nativeSandbox(data.sandbox) },
          });
        }
        let listedSnaps: { snapshots: BlaxelSnapshot[]; complete: boolean };
        try {
          listedSnaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Blaxel snapshots: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const expectedName = blaxelSnapshotNameFor(this.instanceId, cx.key);
        const foundSnap = listedSnaps.snapshots.find((s) => s.name === expectedName);
        if (!foundSnap) {
          if (!listedSnaps.complete) {
            return FoundResult.unknown(
              `Blaxel snapshot listing was capped before locating capture key ${cx.key}`,
            );
          }
          return FoundResult.absent(`Blaxel lists no snapshot for capture key ${cx.key}`);
        }
        const detail = await this.getSnapshot(
          foundSnap.id,
          "checkpoint",
          attempted.request.resource,
          false,
          cx.signal,
        ).catch(() => undefined);
        const snap = detail ?? foundSnap;
        const snapState = classifyBlaxelSnapshotStatus(snap.status);
        if (snapState === "pending") return FoundResult.pending(1000);
        if (snapState === "failed") {
          return FoundResult.unknown(
            `Blaxel snapshot ${snap.id} failed (status=${snap.status ?? "failed"})`,
          );
        }
        const scoped = scopeCapture(this.instanceId, snap.id);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: scoped,
          resource: {
            id: snap.source?.name ?? snap.sandboxName ?? attempted.request.resource,
            name: attempted.request.resource,
            generation: 1,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            memory_mib: this.defaultMemoryMiB(),
            actions: ["start", "stop"],
          },
          repeated: true,
          native: { capture: scoped, snapshotId: snap.id },
        });
      }
      case "retire": {
        let rawSnapId: string;
        try {
          rawSnapId = unscopeCaptureOrRefuse(this.instanceId, attempted.request.capture, "retire");
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        let listedSnaps: { snapshots: BlaxelSnapshot[]; complete: boolean };
        try {
          listedSnaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Blaxel snapshots: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if (listedSnaps.snapshots.some((s) => s.id === rawSnapId)) {
          return FoundResult.absent(`Blaxel snapshot ${rawSnapId} still exists`);
        }
        if (!listedSnaps.complete) {
          try {
            const direct = await this.getSnapshot(
              rawSnapId,
              "retire",
              attempted.request.capture,
              false,
              cx.signal,
            );
            if (direct) {
              return FoundResult.absent(`Blaxel snapshot ${rawSnapId} still exists`);
            }
          } catch (err) {
            return FoundResult.unknown(
              `could not confirm Blaxel snapshot ${rawSnapId} retirement: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        return FoundResult.completedCaptured({
          action: "retire",
          capture: attempted.request.capture,
          resource: {
            id: attempted.request.resource,
            name: attempted.request.resource,
            generation: 1,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            actions: [],
          },
          repeated: true,
          native: { snapshotId: rawSnapId },
        });
      }
      case "restore": {
        const op = await this.fetchOperation(cx.key, cx.signal).catch(() => undefined);
        if (op?.found && op.source === "endpoint" && op.operation.status >= 200 && op.operation.status < 300) {
          const resp = op.operation.response as Partial<BlaxelSandbox>;
          if (resp.metadata?.name) {
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
              resource: this.toResource(resp as BlaxelSandbox),
              repeated: true,
              native: nativeSandbox(resp as BlaxelSandbox),
            });
          }
        }
        let listed: { owned: BlaxelSandbox[]; complete: boolean };
        try {
          listed = await this.listSandboxes(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Blaxel sandboxes during restore lookup: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const { owned, complete } = listed;
        if ("in_place" in attempted.request.into) {
          const targetName = attempted.request.into.in_place.resource;
          const matched = owned.find(
            (sb) =>
              (sandboxForgeName(sb) === targetName || sandboxResourceId(sb) === targetName) &&
              sb.metadata.labels?.[SW_RESTORE_ATTEMPT_META] === cx.key,
          );
          if (!matched) {
            if (!complete) {
              return FoundResult.unknown(
                `Blaxel sandbox listing was capped while looking up restore ${cx.key}`,
              );
            }
            return FoundResult.absent(`Blaxel sandbox ${targetName} does not carry restore attempt ${cx.key}`);
          }
          const st = mapBlaxelState(matched.status);
          if (st.kind === "broken") {
            return FoundResult.unknown(
              `Blaxel sandbox ${matched.metadata.name} failed during restore (status=${matched.status ?? "broken"})`,
            );
          }
          if (st.kind === "moving") return FoundResult.pending(1000);
          if (st.kind !== "stopped") {
            return FoundResult.absentFromState(
              `Blaxel sandbox ${matched.metadata.name} is ${matched.status ?? st.kind}, not yet ARCHIVED`,
            );
          }
          return FoundResult.completedCaptured({
            action: "restore",
            capture: attempted.request.capture,
            resource: this.toResource(matched),
            repeated: true,
            native: nativeSandbox(matched),
          });
        }
        const targetName = attempted.request.into.new.name;
        const matched = owned.find(
          (sb) =>
            readAttempt(sb.metadata.labels) === cx.key ||
            sb.metadata.labels?.[SW_RESTORE_ATTEMPT_META] === cx.key,
        );
        if (!matched) {
          if (!complete) {
            return FoundResult.unknown(
              `Blaxel sandbox listing was capped while looking up forked sandbox ${targetName}`,
            );
          }
          return FoundResult.absent(`Blaxel lists no forked sandbox ${targetName} for attempt ${cx.key}`);
        }
        const st = mapBlaxelState(matched.status);
        if (st.kind === "broken") {
          return FoundResult.unknown(
            `Blaxel forked sandbox ${matched.metadata.name} failed during restore (status=${matched.status ?? "broken"})`,
          );
        }
        if (st.kind === "moving") return FoundResult.pending(1000);
        if (st.kind !== "stopped") {
          return FoundResult.absentFromState(
            `Blaxel forked sandbox ${matched.metadata.name} is ${matched.status ?? st.kind}, not yet ARCHIVED`,
          );
        }
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: this.toResource(matched),
          repeated: true,
          native: nativeSandbox(matched),
        });
      }
      default: {
        const opKey =
          attempted.verb === "start" || attempted.verb === "stop"
            ? `${cx.key}:${attempted.verb}`
            : cx.key;
        const op = await this.fetchOperation(opKey, cx.signal).catch(() => undefined);
        if (op?.found && op.source === "endpoint" && op.operation.status >= 200 && op.operation.status < 300) {
          if (attempted.verb === "start" || attempted.verb === "stop") {
            const payload = op.operation.response as { sandbox: BlaxelSandbox; changed: boolean };
            return FoundResult.completedMoved({
              action: attempted.verb,
              resource: this.toResource(payload.sandbox),
              changed: payload.changed,
              repeated: true,
              native: nativeSandbox(payload.sandbox),
            });
          }
          if (attempted.verb === "delete") {
            const sb = op.operation.response as BlaxelSandbox;
            return FoundResult.completedAllocated({
              action: "delete",
              resource: this.toResource(sb),
              repeated: true,
              native: nativeSandbox(sb),
            });
          }
        }
        return defaultLookupByAttempt(this, cx, attempted, {
          instanceId: this.instanceId,
          matchAttempt: (r, key) => readAttempt(r.metadata) === key,
        });
      }
    }
  }

  // ---- Preview, economics, readiness ---------------------------------------

  private async ensurePreview(
    sandboxName: string,
    machine: string,
    port: number,
    signal?: AbortSignal,
  ): Promise<BlaxelPreview> {
    const previewName = `preview-${port}`;
    const listRes = await this.apiHttp("preview", {
      method: "GET",
      path: `/sandboxes/${encodeURIComponent(sandboxName)}/previews`,
      signal,
    });
    if (listRes.status === 200) {
      const payload = parseUpstreamJson<unknown>(listRes, {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: false,
      });
      const previews = extractListItems<BlaxelPreview>(payload, ["data", "previews", "items"]) ?? [];
      const existing = previews.find(
        (p) => p.metadata?.name === previewName || p.spec?.port === port,
      );
      if (existing && existing.spec?.url) {
        return existing;
      }
    } else if (listRes.status !== 404) {
      throw mapUpstreamHttpError(listRes, {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: false,
      });
    }

    const createRes = await this.apiHttp("preview", {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(sandboxName)}/previews`,
      json: {
        metadata: { name: previewName },
        spec: { port, public: false },
      },
      signal,
    });
    if (createRes.status === 200 || createRes.status === 201) {
      return parseUpstreamJson<BlaxelPreview>(createRes, {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: true,
      });
    }
    if (createRes.status === 409) {
      const getRes = await this.apiHttp("preview", {
        method: "GET",
        path: `/sandboxes/${encodeURIComponent(sandboxName)}/previews/${encodeURIComponent(previewName)}`,
        signal,
      });
      if (getRes.status === 200) {
        return parseUpstreamJson<BlaxelPreview>(getRes, {
          provider: "blaxel",
          action: "preview",
          resource: machine,
          isWrite: false,
        });
      }
    }
    throw mapUpstreamHttpError(createRes, {
      provider: "blaxel",
      action: "preview",
      resource: machine,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async ensurePreviewToken(
    sandboxName: string,
    previewName: string,
    machine: string,
    nowMs: number,
    signal?: AbortSignal,
  ): Promise<string> {
    const listRes = await this.apiHttp("preview", {
      method: "GET",
      path: `/sandboxes/${encodeURIComponent(sandboxName)}/previews/${encodeURIComponent(previewName)}/tokens`,
      signal,
    });
    if (listRes.status === 200) {
      const payload = parseUpstreamJson<unknown>(listRes, {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: false,
      });
      const tokens = extractListItems<BlaxelPreviewToken>(payload, ["data", "tokens", "items"]) ?? [];
      let bestToken: string | undefined;
      let bestExpiry = -Infinity;
      for (const tok of tokens) {
        const val = tok.spec?.token;
        if (!val || tok.spec?.expired === true) continue;
        if (!tok.spec?.expiresAt) continue;
        const exp = Date.parse(tok.spec.expiresAt);
        if (
          !Number.isFinite(exp) ||
          exp <= nowMs + PREVIEW_TOKEN_MIN_VALIDITY_MS ||
          exp > nowMs + PREVIEW_TOKEN_MAX_TTL_MS
        ) {
          continue;
        }
        if (exp > bestExpiry) {
          bestExpiry = exp;
          bestToken = val;
        }
      }
      if (bestToken) return bestToken;
    }

    const expiresAt = new Date(nowMs + PREVIEW_TOKEN_TTL_MS).toISOString();
    const createRes = await this.apiHttp("preview", {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(sandboxName)}/previews/${encodeURIComponent(previewName)}/tokens`,
      json: {
        metadata: { name: `token-${nowMs}` },
        spec: { expiresAt },
      },
      signal,
    });
    if (createRes.status !== 200 && createRes.status !== 201) {
      throw mapUpstreamHttpError(createRes, {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: true,
        bytesSent: true,
      });
    }
    const created = parseUpstreamJson<BlaxelPreviewToken>(createRes, {
      provider: "blaxel",
      action: "preview",
      resource: machine,
      isWrite: true,
    });
    const tokenVal = created.spec?.token?.trim();
    if (!tokenVal) {
      throw invalidUpstreamEnvelope(createRes, "preview token with spec.token", {
        provider: "blaxel",
        action: "preview",
        resource: machine,
        isWrite: true,
      });
    }
    return tokenVal;
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listSandboxes(cx.signal);
    const found = owned.find(
      (sb) => sandboxForgeName(sb) === machine || sb.metadata.name === machine,
    );
    if (!found) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no Blaxel sandbox ${machine}`,
      )
        .withAction("preview")
        .withResource(machine);
    }

    const preview = await this.ensurePreview(found.metadata.name, machine, port, cx.signal);
    const url = preview.spec?.url?.trim().replace(/\/+$/, "");
    if (!url || (!url.startsWith("https://") && !url.startsWith("http://"))) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `Blaxel preview for ${machine}:${port} returned no valid URL`,
      )
        .withAction("preview")
        .withResource(machine);
    }

    if (preview.spec?.public === true) {
      return { url, token_protected: false };
    }

    const tokenValue = await this.ensurePreviewToken(
      found.metadata.name,
      preview.metadata.name,
      machine,
      cx.clock.now().getTime(),
      cx.signal,
    );
    return {
      url,
      token_protected: true,
      headers: { [BLAXEL_PREVIEW_TOKEN_HEADER]: tokenValue },
    };
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let used = 0;
    try {
      const { all } = await this.listSandboxes(cx.signal);
      used = all.filter((sb) => mapBlaxelState(sb.status).kind === "running").length;
    } catch {
      // Static rate card fallback.
    }
    const maxMem = this.effectiveMaxMemoryMiB();
    const tiers: PriceTier[] = BLAXEL_TIERS.filter((t) => t.memory_mib <= maxMem).map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: t.rate,
      stopped_usd_per_day: 0,
      available: true,
    }));
    const cap = this.config.max_sandboxes ?? 50;
    const billingModel =
      this.config.plan === "free" || this.config.plan === "included_pool"
        ? "included_pool"
        : "payg";
    const notes: string[] = [
      "Blaxel Sandboxes (pay-as-you-go unless plan=free/included_pool; archive/unarchive stop/start)",
    ];
    const bench = readBenchmarkNote(this.instanceId, {
      overridePath: this.config.benchmark_history_path,
      kind: "blaxel",
    });
    if (bench) notes.push(bench);

    const inferred = this.config.region ? inferResidencyFromRegion(this.config.region) : undefined;
    return {
      currency: "USD",
      billing_model: billingModel,
      source: "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers: tiers.length > 0 ? tiers : [{
        size: "2vcpu-4gb",
        vcpu: 2,
        memory_mib: 4096,
        running_usd_per_hour: 0.1,
        stopped_usd_per_day: 0,
        available: true,
      }],
      data_locality: {
        residency: inferred ?? "us",
        ...(this.config.region ? { region: this.config.region } : {}),
        jurisdiction: "us_entity",
      },
      quotas: {
        active_sandboxes: { used, limit: cap, remaining: Math.max(0, cap - used) },
        can_start: used < cap,
        ...(used >= cap
          ? { start_blocked_reason: `Blaxel workspace holds ${used} of ${cap} active sandboxes` }
          : {}),
      },
      notes: notes.join(" · "),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `blaxel has no readiness step ${step}`,
      );
    }
    try {
      const { all } = await this.listSandboxes();
      return {
        holds: true,
        detail: `Blaxel API reachable (${all.length} sandbox(es) in workspace ${this.workspace})`,
      };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set BL_API_KEY in ~/.config/somewhere/secrets.env, configure `workspace` (or BL_WORKSPACE), and verify https://api.blaxel.ai/v0 reachability.",
      };
    }
  }
}

export function createBlaxelProvider(
  options?: BlaxelProviderOptions,
): ComputeProviderApp<BlaxelConfig, BlaxelInstance> {
  const { apiBase, runBase } = resolveBlaxelEndpoints(options);
  return defineComputeProvider<BlaxelConfig, BlaxelInstance>({
    kind: "blaxel",
    package: { bundle: "sw-kind-blaxel", version: "0.1.0", publisher: "somewhere" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        workspace: { type: "string", minLength: 1 },
        image: { type: "string", minLength: 1 },
        memory_mib: { type: "integer", minimum: 512, maximum: MAX_MEMORY_MIB },
        region: { type: "string", minLength: 1 },
        plan: { type: "string", enum: ["payg", "free", "included_pool"] },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 512, maximum: MAX_MEMORY_MIB },
        max_sandboxes: { type: "integer", minimum: 1, maximum: 1000 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: {
        architectures: ["amd64"],
        isolation: "vm",
        persistence: "persistent",
        max_memory_mib: MAX_MEMORY_MIB,
        allocation: "allocate",
      },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [
        {
          kind: "https",
          name: DEST_BLAXEL_API,
          base: apiBase,
          account: "BL_API_KEY",
          credential: { kind: "bearer" },
        },
        {
          kind: "https",
          name: DEST_BLAXEL_RUN,
          base: runBase,
          account: "BL_API_KEY",
          credential: { kind: "bearer" },
        },
      ],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new BlaxelInstance(setup.instance, config ?? {}, setup.net, apiBase, options);
    },
  });
}
