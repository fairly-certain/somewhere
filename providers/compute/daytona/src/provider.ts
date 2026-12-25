/**
 * Forge compute provider for Daytona (`app.daytona.io`) isolated Linux sandboxes.
 *
 * All outbound traffic travels through `forge-broker` over declared HTTPS
 * destinations (`Authorization: Bearer <DAYTONA_API_KEY>` injected by the broker).
 * Supports both EU (`proxy.app-eu.daytona.io/toolbox`) and US
 * (`proxy.app.daytona.io/toolbox`) toolbox data planes automatically based on
 * the sandbox's `toolboxProxyUrl` / `target` region.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  checkApiReadiness,
  createBrokerStreamFileTransfer,
  createExecFallbackFileTransfer,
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
  shouldUseOperationsLedger,
  type FileTransfer,
  type OperationsLedgerOptions,
  TransferReply,
  cleanMetadata,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  mapUpstreamHttpError,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseCloudError,
  parseUpstreamJson,
  Ran,
  readBenchmarkNote,
  readAttempt,
  Reason,
  Refusal,
  requireExitStatus,
  serveInventoryPage,
  sleepAbortable,
  State,
  uploadToEndpoint,
  validateCloudBaseUrl,
  verbStartsFrom,
  waitForExecReady,
  wrapCommandWithStdin,
  type AccountIdentity,
  type Action,
  type AllocateContext,
  type AllocateRequest,
  type AllocationReceipt,
  type Attempted,
  type CaptureReceipt,
  type CaptureRef,
  type BrokerFileEndpoint,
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

export const DEFAULT_DAYTONA_API_BASE = "https://app.daytona.io/api";
export const DEFAULT_DAYTONA_TOOLBOX_EU_BASE = "https://proxy.app-eu.daytona.io/toolbox";
export const DEFAULT_DAYTONA_TOOLBOX_US_BASE = "https://proxy.app.daytona.io/toolbox";

const DEST_API = "daytona-api";
const DEST_TOOLBOX_EU = "daytona-toolbox-eu";
const DEST_TOOLBOX_US = "daytona-toolbox-us";

const NAME_LABEL = "sw.name";
const DEFAULT_AUTO_STOP_MINUTES = 15;
const DEFAULT_TTL_SECONDS = DEFAULT_AUTO_STOP_MINUTES * 60;

const DEFAULT_POLL_INTERVAL_MS = 350;
const DEFAULT_DELETE_WAIT_TIMEOUT_MS = 60_000;
const DEFAULT_DELETE_RETRY_AFTER_POLLS = 10;

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;
const STDIN_STAGE_LABEL = "forge-daytona";

/** Guest path prefix of one exec's private stdout/stderr capture directory. */
export const SPLIT_STREAM_DIR_PREFIX = "/tmp/sw-run-";
const SPLIT_STREAM_NONCE = /^[0-9a-f]{8,64}$/;

/**
 * Wraps `command` so the toolbox's merged `result` carries stdout and stderr apart, as
 * base64 behind the `__SW_OUT__=` and `__SW_ERR__=` markers.
 *
 * Every call captures into a directory of its own: `nonce` names it, and a plain `mkdir`
 * makes it, so a path that already exists is refused (exit 125) and never shared. The
 * capture files were once named from the attempt key alone. Every exec of one Operation
 * carries that same key, so concurrent execs (a batched read, an outline) redirected into
 * one pair of files and each answered with whichever bytes were written last. Build a new
 * command for every send, a retry included: a nonce is never reused.
 */
export function buildSplitStreamCommand(command: string, nonce: string = randomBytes(12).toString("hex")): string {
  if (!SPLIT_STREAM_NONCE.test(nonce)) {
    throw new RangeError(`nonce must match ${SPLIT_STREAM_NONCE.source}, got ${JSON.stringify(nonce)}`);
  }
  const dir = `${SPLIT_STREAM_DIR_PREFIX}${nonce}`;
  const refused = Buffer.from(`${STDIN_STAGE_LABEL}: cannot create the private capture directory ${dir}\n`).toString("base64");
  return (
    `if ! mkdir -m 700 ${dir} 2>/dev/null; then printf '__SW_OUT__=\\n__SW_ERR__=%s\\n' '${refused}'; exit 125; fi; ` +
    // No trap: one would change how the shell answers the signal that ends a timed-out
    // command. A shell killed mid-command leaves its directory, as it always left its files.
    // `( command` and a newline before `)`: a command that starts with `(` must not make `((`,
    // which bash reads as arithmetic, and one that ends in a comment must not swallow `)`.
    `( ${command}\n) >${dir}/out 2>${dir}/err; __sw_rc=$?; ` +
    `printf '__SW_OUT__=%s\\n__SW_ERR__=%s\\n' "$(base64 < ${dir}/out | tr -d '\\n')" "$(base64 < ${dir}/err | tr -d '\\n')"; ` +
    `rm -rf ${dir}; exit $__sw_rc`
  );
}

export type DaytonaSize = "small" | "medium" | "large";

export interface DaytonaConfig {
  size?: DaytonaSize;
  snapshot?: string;
  region?: "eu" | "us";
  cpu?: number;
  memory_gib?: number;
  disk_gib?: number;
  auto_stop_minutes?: number;
  expose_ports?: number[];
  max_memory_mib?: number;
  benchmark_history_path?: string;
  /** Optional user-declared prepaid Daytona credit balance in USD (Daytona's billing wallet is not exposed to API keys). */
  prepaid_credit_usd?: number;
}

interface DaytonaRegionUsage {
  regionId?: string;
  sandboxClass?: string;
  totalCpuQuota?: number;
  totalMemoryQuota?: number;
  totalDiskQuota?: number;
  currentCpuUsage?: number;
  currentMemoryUsage?: number;
  currentDiskUsage?: number;
}

interface DaytonaOrgUsage {
  regionUsage?: DaytonaRegionUsage[];
  totalSnapshotQuota?: number;
  currentSnapshotUsage?: number;
  totalVolumeQuota?: number;
  currentVolumeUsage?: number;
}

export interface DaytonaHostedPort {
  port: number;
  url: string;
  token_protected: boolean;
}

interface DaytonaSandbox {
  id: string;
  name?: string;
  state: string;
  target?: string;
  snapshot?: string;
  cpu?: number;
  memory?: number; // GiB
  disk?: number; // GiB
  labels?: Record<string, string>;
  toolboxProxyUrl?: string;
  generation?: number;
  errorReason?: string | null;
  createdAt?: string;
  updatedAt?: string;
}

interface DaytonaSnapshot {
  id: string;
  name: string;
  state?: string;
  cpu?: number;
  mem?: number;
  disk?: number;
  general?: boolean;
  errorReason?: string | null;
  createdAt?: string;
}

interface DaytonaOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export const DAYTONA_TIERS: Record<DaytonaSize, { snapshot: string; vcpu: number; memory_gib: number; disk_gib: number; rate: number; stopped_day: number }> = {
  small: { snapshot: "daytona-small", vcpu: 1, memory_gib: 1, disk_gib: 3, rate: Number((1 * 0.0504 + 1 * 0.0162).toFixed(4)), stopped_day: 0 },
  medium: { snapshot: "daytona-medium", vcpu: 2, memory_gib: 4, disk_gib: 8, rate: Number((2 * 0.0504 + 4 * 0.0162 + 3 * 0.000108).toFixed(4)), stopped_day: Number((3 * 0.000108 * 24).toFixed(4)) },
  large: { snapshot: "daytona-large", vcpu: 4, memory_gib: 8, disk_gib: 10, rate: Number((4 * 0.0504 + 8 * 0.0162 + 5 * 0.000108).toFixed(4)), stopped_day: Number((5 * 0.000108 * 24).toFixed(4)) },
};

export function selectDaytonaSize(requestedMemoryMiB?: number, fallback: DaytonaSize = "small"): DaytonaSize {
  if (requestedMemoryMiB === undefined || !Number.isFinite(requestedMemoryMiB) || requestedMemoryMiB <= 0) {
    return fallback;
  }
  if (requestedMemoryMiB <= 1024) return "small";
  if (requestedMemoryMiB <= 4096) return "medium";
  return "large";
}

function slugifyInstance(instanceId: string): string {
  return (instanceId.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "daytona").slice(0, 20);
}

export function daytonaSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 20);
  return `forge-${slugifyInstance(instanceId)}-${digest}`;
}

export function selectToolboxDestination(sb: DaytonaSandbox, defaultRegion?: "eu" | "us"): string {
  const url = (sb.toolboxProxyUrl ?? "").toLowerCase();
  if (url.includes("app-eu.daytona.io")) return DEST_TOOLBOX_EU;
  if (url.includes("proxy.app.daytona.io")) return DEST_TOOLBOX_US;
  const target = (sb.target ?? defaultRegion ?? "eu").toLowerCase();
  return target === "us" || target.startsWith("us-") ? DEST_TOOLBOX_US : DEST_TOOLBOX_EU;
}

function isDestroyedState(raw?: string): boolean {
  return (raw ?? "").toLowerCase() === "destroyed";
}

function mapDaytonaState(raw: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "started" || s === "running") return State.running();
  if (s === "stopped" || s === "archived" || s === "paused") return State.stopped();
  if (s === "error" || s === "build_failed" || s === "destroyed") return State.broken(raw);
  return State.moving(raw || "pending");
}

const SW_RESOURCE_ID_LABEL = "sw.resource_id";
const SW_GENERATION_LABEL = "sw.generation";

function sandboxForgeName(sb: DaytonaSandbox): string {
  return sb.labels?.[NAME_LABEL] ?? sb.name ?? sb.id;
}

function sandboxResourceId(sb: DaytonaSandbox): string {
  return sb.labels?.[SW_RESOURCE_ID_LABEL] || sb.id;
}

function sandboxGeneration(sb: DaytonaSandbox): number {
  return Math.max(sb.generation ?? 1, Number(sb.labels?.[SW_GENERATION_LABEL] ?? 0) || 1);
}

function sandboxToResource(sb: DaytonaSandbox, defaultMemMiB: number, address?: string): Resource {
  const meta = cleanMetadata(sb.labels);
  return {
    id: sandboxResourceId(sb),
    name: sandboxForgeName(sb),
    external_id: sb.id,
    generation: sandboxGeneration(sb),
    state: mapDaytonaState(sb.state),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: typeof sb.memory === "number" && sb.memory > 0 ? Math.round(sb.memory * 1024) : defaultMemMiB,
    actions: ["start", "stop"],
    ...(address ? { address } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

/** Runtime tuning for one provider process; tests pass small values. */
export interface DaytonaRuntimeOptions extends OperationsLedgerOptions {
  pollIntervalMs?: number;
  deleteWaitTimeoutMs?: number;
  deleteRetryAfterPolls?: number;
  /** In-flight toolbox execs allowed across the instance. */
  maxConcurrentExecGlobal?: number;
  /** In-flight toolbox execs allowed against one sandbox. */
  maxConcurrentExecPerSandbox?: number;
  /** Longest time one exec queues for its permits before `SW_PROVIDER_RATE_LIMITED`. */
  execSemaphoreWaitMs?: number;
  /** Budget of the `/bin/true` readiness probe loop before reporting `running`. */
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
}

interface ToolboxExecResult {
  exitCode: number;
  result: string;
  stdout?: string;
  stderr?: string;
}

interface SandboxLookupContext {
  signal: AbortSignal | undefined;
  isWrite: boolean;
  action: string;
}

/** Toolbox answers that mean the sandbox's exec channel is not up yet. */
const TOOLBOX_NOT_RUNNING = /\bnot\s+(?:running|started|ready)\b|\bis\s+(?:stopped|starting|pending|creating)\b/i;

class DaytonaInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  readonly fileTransfer: FileTransfer;
  private readonly defaultMemMiB: number;
  private readonly defaultSize: DaytonaSize;
  private readonly pollIntervalMs: number;
  private readonly deleteWaitTimeoutMs: number;
  private readonly deleteRetryAfterPolls: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly operationsLedgerEnabled: boolean;
  /** Name -> {id, toolbox destination} for sandboxes last seen running; a subset of `sandboxCache`. */
  private readonly runningCache = new Map<string, { id: string; dest: string }>();
  private readonly sandboxCache: EventualConsistencyCache<DaytonaSandbox, SandboxLookupContext>;
  private cachedOrgId?: string;

  constructor(
    private readonly instanceId: string,
    private readonly config: DaytonaConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    runtime?: DaytonaRuntimeOptions,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtime);
    this.defaultSize = config.size ?? "small";
    this.defaultMemMiB = Math.round((config.memory_gib ?? DAYTONA_TIERS[this.defaultSize].memory_gib) * 1024);
    this.defaultTtlSeconds = (config.auto_stop_minutes ?? DEFAULT_AUTO_STOP_MINUTES) * 60;
    this.pollIntervalMs = runtime?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.deleteWaitTimeoutMs = runtime?.deleteWaitTimeoutMs ?? DEFAULT_DELETE_WAIT_TIMEOUT_MS;
    this.deleteRetryAfterPolls = runtime?.deleteRetryAfterPolls ?? DEFAULT_DELETE_RETRY_AFTER_POLLS;
    this.guestExecReadyTimeoutMs = runtime?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtime?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtime?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Daytona",
      instanceId,
      maxGlobal: runtime?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtime?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtime?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.sandboxCache = new EventualConsistencyCache<DaytonaSandbox, SandboxLookupContext>({
      idOf: (sb) => sb.id,
      nameOf: sandboxForgeName,
      labelsOf: (sb) => sb.labels,
      withLabels: (sb, labels) => {
        sb.labels = labels;
        return sb;
      },
      fetchById: (id, lookup) =>
        lookup.isWrite
          ? orUnknown(lookup.action, () => this.getSandbox(id, lookup.signal, lookup))
          : this.getSandbox(id, lookup.signal, lookup),
      isGone: (sb) => isDestroyedState(sb.state),
      accept: (sb) => this.isOwnedSandbox(sb),
      nameLabel: NAME_LABEL,
    });
    const clock = { now: () => new Date() };
    const execFallback = createExecFallbackFileTransfer({
      instance: this,
      instanceId: this.instanceId,
      clock,
    });
    this.fileTransfer = createBrokerStreamFileTransfer({
      provider: "daytona",
      net: this.net,
      fallback: execFallback,
      clock,
      resolveEndpoint: async (cx, machine, cleanPath) => {
        const sandboxes = (await this.listSandboxes(cx.signal)).sandboxes;
        const found = sandboxes.find((sb) => sandboxForgeName(sb) === machine || sb.id === machine);
        if (!found) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
            .withAction("exec")
            .withResource(machine);
        }
        const state = mapDaytonaState(found.state);
        if (state.kind !== "running") return TransferReply.notRunning(state);
        return TransferReply.ok({
          ...this.fileEndpoint(selectToolboxDestination(found, this.config.region), found.id, cleanPath),
          generation: `${found.id}:${sandboxToResource(found, this.defaultMemMiB).generation}`,
        });
      },
    });
  }

  /** Where the toolbox reads and writes one guest file. */
  private fileEndpoint(destination: string, sandboxId: string, guestPath: string): Omit<BrokerFileEndpoint, "generation"> {
    const files = `/${encodeURIComponent(sandboxId)}/files`;
    const query = `path=${encodeURIComponent(guestPath)}`;
    return {
      destination,
      downloadPath: `${files}/download?${query}`,
      uploadPath: `${files}/upload?${query}`,
      uploadMethod: "POST",
      multipartField: "file",
    };
  }

  private async resolveOrganizationId(signal?: AbortSignal): Promise<string | undefined> {
    if (this.cachedOrgId) return this.cachedOrgId;
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: "/api-keys/current", timeoutMs: 10_000, signal });
      if (res.status === 200) {
        const raw = parseUpstreamJson<{ organizationId?: string }>(res, {
          provider: "daytona",
          action: "inventory",
          isWrite: false,
        });
        const orgId = raw.organizationId?.trim();
        if (orgId) {
          this.cachedOrgId = orgId;
          return orgId;
        }
      }
    } catch {
      // Fall back to /organizations below.
    }
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: "/organizations", timeoutMs: 10_000, signal });
      if (res.status === 200) {
        const raw = parseUpstreamJson<Array<{ id?: string }> | { id?: string; items?: Array<{ id?: string }>; organizations?: Array<{ id?: string }> }>(res, {
          provider: "daytona",
          action: "inventory",
          isWrite: false,
        });
        const first = Array.isArray(raw) ? raw[0] : Array.isArray(raw.items) ? raw.items[0] : Array.isArray(raw.organizations) ? raw.organizations[0] : raw;
        const orgId = first?.id?.trim();
        if (orgId) {
          this.cachedOrgId = orgId;
          return orgId;
        }
      }
    } catch {
      // Fall back to non-secret endpoint + region identifier in accountIdentity().
    }
    return undefined;
  }

  private async fetchOrgUsage(orgId: string, signal?: AbortSignal): Promise<DaytonaOrgUsage | undefined> {
    try {
      const res = await this.net.http(DEST_API, {
        method: "GET",
        path: `/organizations/${encodeURIComponent(orgId)}/usage`,
        headers: { "X-Daytona-Organization-ID": orgId },
        timeoutMs: 10_000,
        signal,
      });
      if (res.status !== 200) return undefined;
      return parseUpstreamJson<DaytonaOrgUsage>(res, {
        provider: "daytona",
        action: "inventory",
        isWrite: false,
      });
    } catch {
      return undefined;
    }
  }

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    const orgId = await this.resolveOrganizationId(cx.signal);
    if (orgId) return { kind: "daytona", accountId: orgId };
    try {
      const host = new URL(this.apiBase).host;
      if (host) return { kind: "daytona", accountId: `${host}:${this.config.region ?? "eu"}` };
    } catch {
      // Ignore malformed URL.
    }
    return undefined;
  }

  private fallbackResource(name: string): Resource {
    return { id: name, name, generation: 0, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, memory_mib: this.defaultMemMiB, actions: ["start", "stop"] };
  }

  private resolveLabels(cx: AllocateContext | EffectContext, name: string, request?: AllocateRequest): Record<string, string> {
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
    base[NAME_LABEL] = name;
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private isOwnedSandbox(sb: DaytonaSandbox): boolean {
    return isOwnedMachine(
      { name: sandboxForgeName(sb), id: sb.id, metadata: sb.labels },
      { instanceId: this.instanceId, requireManagedLabel: false },
    );
  }

  private cacheSandbox(sb: DaytonaSandbox): void {
    const name = sandboxForgeName(sb);
    this.sandboxCache.remember(sb);
    if (!isDestroyedState(sb.state) && mapDaytonaState(sb.state).kind === "running") {
      this.runningCache.set(name, { id: sb.id, dest: selectToolboxDestination(sb, this.config.region) });
    } else {
      this.runningCache.delete(name);
      this.pruneRunningCache();
    }
  }

  private forgetSandbox(name?: string, id?: string): void {
    this.sandboxCache.forget(name, id);
    this.pruneRunningCache();
  }

  /** Drops running entries whose name the cache no longer maps to the same id. */
  private pruneRunningCache(): void {
    for (const [name, entry] of this.runningCache) {
      if (this.sandboxCache.idForName(name) !== entry.id) this.runningCache.delete(name);
    }
  }

  private hydrateSandbox(sb: DaytonaSandbox, fallbackName?: string): DaytonaSandbox {
    return this.sandboxCache.hydrate(sb, fallbackName);
  }

  private async lookupCachedSandboxByName(
    name: string,
    signal: AbortSignal | undefined,
    opts: { isWrite: boolean; action: string },
  ): Promise<DaytonaSandbox | undefined> {
    const direct = await this.sandboxCache.resolveByName(name, { signal, ...opts });
    if (!direct) this.pruneRunningCache();
    return direct;
  }

  private apiHttp(
    action: string,
    reqOpts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    const isWrite = reqOpts.method.toUpperCase() !== "GET" && reqOpts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_API, reqOpts);
      if (res.status === 401) {
        throw mapUpstreamHttpError(res, { provider: "daytona", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<DaytonaOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_API,
        path: `/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Daytona rejected DAYTONA_API_KEY (HTTP 401 unauthorized)",
        signal,
      },
    });
  }

  private parseSandboxListEnvelope(res: HttpResponse): DaytonaSandbox[] {
    const payload = parseUpstreamJson<unknown>(res, { provider: "daytona", action: "inventory", isWrite: false });
    if (Array.isArray(payload)) return payload as DaytonaSandbox[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { items?: unknown }).items)) {
      return (payload as { items: DaytonaSandbox[] }).items;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { items: [...] }", {
      provider: "daytona",
      action: "inventory",
      isWrite: false,
    });
  }

  private parseSnapshotListEnvelope(res: HttpResponse, action: string): DaytonaSnapshot[] {
    const payload = parseUpstreamJson<unknown>(res, { provider: "daytona", action, isWrite: false });
    if (Array.isArray(payload)) return payload as DaytonaSnapshot[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { items?: unknown }).items)) {
      return (payload as { items: DaytonaSnapshot[] }).items;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { items: [...] }", {
      provider: "daytona",
      action,
      isWrite: false,
    });
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ sandboxes: DaytonaSandbox[]; allCount: number; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DEST_API, { method: "GET", path: "/sandbox", ifNoneMatch, signal });
    if (res.notModified) return { sandboxes: [], allCount: 0, etag: res.etag, notModified: true };
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res.response, { provider: "daytona", action: "inventory", isWrite: false });
    }
    const all = this.parseSandboxListEnvelope(res.response).filter((sb) => !isDestroyedState(sb.state));
    const owned = all.filter((sb) => this.isOwnedSandbox(sb));
    return { sandboxes: owned, allCount: all.length, etag: res.etag };
  }

  private async probeSandbox(
    id: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<{ kind: "absent" } | { kind: "present"; sandbox: DaytonaSandbox } | { kind: "transient"; status: number }> {
    const res = await this.net.http(DEST_API, { method: "GET", path: `/sandbox/${encodeURIComponent(id)}`, signal });
    if (res.status === 401) throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "Daytona rejected DAYTONA_API_KEY (401)");
    if (res.status === 404) return { kind: "absent" };
    if (res.status === 200) {
      const sandbox = parseUpstreamJson<DaytonaSandbox>(res, {
        provider: "daytona",
        action: opts?.action ?? "inventory",
        resource: id,
        isWrite: opts?.isWrite ?? false,
      });
      if (!sandbox || typeof sandbox !== "object" || typeof sandbox.id !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id", {
          provider: "daytona",
          action: opts?.action ?? "inventory",
          resource: id,
          isWrite: opts?.isWrite ?? false,
        });
      }
      return { kind: "present", sandbox };
    }
    return { kind: "transient", status: res.status };
  }

  private async getSandbox(
    id: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<DaytonaSandbox | undefined> {
    const probe = await this.probeSandbox(id, signal, opts);
    return probe.kind === "present" ? probe.sandbox : undefined;
  }

  private async waitSettled(sb: DaytonaSandbox, signal?: AbortSignal, action = "create"): Promise<DaytonaSandbox> {
    let current = sb;
    const deadline = Date.now() + 120_000;
    while (mapDaytonaState(current.state).kind === "moving" && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const refreshed = await this.getSandbox(current.id, signal, { isWrite: true, action });
      if (refreshed) current = refreshed;
    }
    return current;
  }

  private async waitState(
    sb: DaytonaSandbox,
    want: "running" | "stopped",
    signal?: AbortSignal,
    action: LifecycleAction = want === "running" ? "start" : "stop",
  ): Promise<DaytonaSandbox> {
    let current = sb;
    const deadline = Date.now() + 120_000;
    while (mapDaytonaState(current.state).kind !== want && Date.now() < deadline) {
      if (mapDaytonaState(current.state).kind === "broken") break;
      await sleepAbortable(this.pollIntervalMs, signal);
      const refreshed = await this.getSandbox(current.id, signal, { isWrite: true, action });
      if (refreshed) current = refreshed;
    }
    return current;
  }

  /**
   * Waits until Daytona finishes asynchronous sandbox teardown: both
   * `GET /sandbox/{id}` returns 404 (or `destroyed`) and `GET /sandbox` no
   * longer lists the sandbox.
   */
  private async waitDeleted(id: string, key: string, signal?: AbortSignal): Promise<void> {
    const deadline = Date.now() + this.deleteWaitTimeoutMs;
    let poll = 0;
    while (true) {
      let goneFromGet = false;
      let presentState: string | undefined;
      try {
        const probe = await this.probeSandbox(id, signal, { isWrite: true, action: "delete" });
        if (probe.kind === "absent") goneFromGet = true;
        else if (probe.kind === "present") {
          presentState = (probe.sandbox.state ?? "").toLowerCase();
          if (isDestroyedState(presentState)) goneFromGet = true;
        }
      } catch (err) {
        if (err instanceof Refusal) throw err;
      }

      if (goneFromGet) {
        try {
          if (!(await this.listSandboxes(signal)).sandboxes.some((sb) => sb.id === id)) return;
        } catch (err) {
          if (err instanceof Refusal) throw err;
        }
      }

      if (Date.now() >= deadline) {
        const detail = presentState
          ? `Daytona sandbox ${id} remained in state ${presentState} after DELETE`
          : `Daytona sandbox ${id} remained listed after DELETE`;
        throw new OutcomeUnknown("delete", `${detail} (timed out after ${this.deleteWaitTimeoutMs}ms)`);
      }

      poll++;
      if (
        !goneFromGet &&
        this.deleteRetryAfterPolls > 0 &&
        poll % this.deleteRetryAfterPolls === 0 &&
        (presentState === "stopped" || presentState === "archived" || presentState === "error" || presentState === "build_failed")
      ) {
        try {
          await this.net.http(DEST_API, {
            method: "DELETE",
            path: `/sandbox/${encodeURIComponent(id)}`,
            headers: { "Idempotency-Key": key },
            timeoutMs: 30_000,
            signal,
          });
        } catch (err) {
          if (err instanceof Refusal) throw err;
        }
      }

      await sleepAbortable(this.pollIntervalMs, signal);
    }
  }

  private async exposeConfiguredPorts(sb: DaytonaSandbox, signal?: AbortSignal): Promise<DaytonaHostedPort[]> {
    const ports = this.config.expose_ports;
    if (!ports || ports.length === 0 || mapDaytonaState(sb.state).kind !== "running") return [];
    const out: DaytonaHostedPort[] = [];
    for (const port of ports) {
      try {
        const res = await this.net.http(DEST_API, { method: "GET", path: `/sandbox/${encodeURIComponent(sb.id)}/ports/${port}/preview-url`, signal });
        if (res.status === 200) {
          const data = parseUpstreamJson<{ url?: string; token?: string }>(res, {
            provider: "daytona",
            action: "preview",
            isWrite: false,
          });
          if (typeof data.url === "string" && data.url.length > 0) {
            out.push({ port, url: data.url.replace(/\/+$/, ""), token_protected: Boolean(data.token) });
          }
        }
      } catch {
        // Best-effort port preview resolution.
      }
    }
    return out;
  }

  private enrich(sb: DaytonaSandbox, hosted: DaytonaHostedPort[]): { resource: Resource; native: JsonValue } {
    const resource = sandboxToResource(sb, this.defaultMemMiB, hosted[0]?.url);
    const native: Record<string, JsonValue> = { ...(sb as unknown as Record<string, JsonValue>) };
    if (hosted.length > 0) native.hosted_ports = hosted as unknown as JsonValue;
    return { resource, native };
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    return serveInventoryPage({
      query,
      fetch: async () => {
        const { sandboxes, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
        return { items: sandboxes, etag, notModified };
      },
      matchesName: (sb, wanted) => wanted.has(sandboxForgeName(sb)),
      toResource: (sb) => sandboxToResource(sb, this.defaultMemMiB),
    });
  }

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `daytona-${cx.key.slice(0, 12)}`;
    // Only a failed pre-create list read is tolerated (the create below is idempotent by key).
    // Everything after the read runs outside this catch: a sandbox this key already created must
    // never fall through to a second POST /sandbox because settling or probing it failed.
    let listed: DaytonaSandbox[] | undefined;
    try {
      listed = (await this.listSandboxes(cx.signal)).sandboxes;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((sb) => readAttempt(sb.labels) === cx.key);
      if (byKey) {
        const existingName = sandboxForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        const settled = await this.waitSettled(byKey, cx.signal);
        this.cacheSandbox(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        const { resource, native } = this.enrich(settled, await this.exposeConfiguredPorts(settled, cx.signal));
        return { action: "create", resource, repeated: true, native };
      }
      const existing = listed.find((sb) => sandboxForgeName(sb) === name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapDaytonaState(existing.state) });
    }

    const requestedMemoryMiB =
      request.spec.memory_mib ??
      (this.config.memory_gib !== undefined ? this.config.memory_gib * 1024 : undefined);
    const tier = DAYTONA_TIERS[selectDaytonaSize(requestedMemoryMiB, this.defaultSize)];
    const snapshot = this.config.snapshot ?? tier.snapshot;
    const labels = this.resolveLabels(cx, name, request);
    const autoStopMinutes =
      cx.ttlSeconds !== undefined
        ? Math.max(1, Math.ceil(cx.ttlSeconds / 60))
        : (this.config.auto_stop_minutes ?? DEFAULT_AUTO_STOP_MINUTES);

    // Daytona's POST /sandbox rejects `cpu`, `memory`, and `disk` whenever
    // `snapshot` is specified ("Cannot specify Sandbox resources when using a
    // snapshot."), so sizing is selected via the snapshot tier alone.
    const payload: Record<string, unknown> = {
      name,
      snapshot,
      labels,
      autoStopInterval: autoStopMinutes,
      ...(this.config.region ? { target: this.config.region } : {}),
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/sandbox",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const created = parseUpstreamJson<DaytonaSandbox>(res, {
        provider: "daytona",
        action: "create",
        resource: name,
        isWrite: true,
      });
      if (!created || typeof created !== "object" || typeof created.id !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id", {
          provider: "daytona",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      created.labels = { ...labels, ...(created.labels ?? {}) };
      const settled = await this.waitSettled(created, cx.signal);
      settled.labels = { ...labels, ...(settled.labels ?? {}) };
      this.cacheSandbox(settled);
      await this.ensureExecReady(settled, "create", cx.signal);
      const { resource, native } = this.enrich(settled, await this.exposeConfiguredPorts(settled, cx.signal));
      return { action: "create", resource, repeated: res.header("idempotent-replayed") === "true", native };
    }
    if (res.status === 422) {
      const parsed = parseCloudError(res);
      throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, parsed.message || `idempotency key conflict on ${name}`)
        .withAction("create")
        .withResource(name)
        .withUpstream({ status: res.status, ...(parsed.requestId ? { requestId: parsed.requestId } : {}), ...(parsed.rawBody ? { body: parsed.rawBody } : {}) });
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "daytona",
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
      if (prev.operation.method !== "DELETE" || !prev.operation.path.startsWith("/sandbox/")) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const sb = prev.operation.response as DaytonaSandbox;
      if (sb.id !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${sb.id}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      this.forgetSandbox(sandboxForgeName(sb), sb.id);
      await this.waitDeleted(sb.id, cx.key, cx.signal);
      return { action: "delete", resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue };
    }

    const sandboxes = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    let target = sandboxes.find((sb) => sb.id === request.id || sandboxResourceId(sb) === request.id);
    let fromDirectGet = false;
    if (!target) {
      const direct = await orUnknown("delete", () =>
        this.getSandbox(request.id, cx.signal, { isWrite: true, action: "delete" }),
      );
      if (direct && !isDestroyedState(direct.state)) {
        this.hydrateSandbox(direct);
        if (this.isOwnedSandbox(direct)) {
          target = direct;
          fromDirectGet = true;
        }
      } else {
        this.forgetSandbox(undefined, request.id);
      }
    }
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox with ID ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    if (!fromDirectGet && mapDaytonaState(target.state).kind !== "stopped" && mapDaytonaState(target.state).kind !== "broken") {
      const fresh = await this.getSandbox(target.id, cx.signal, { isWrite: true, action: "delete" });
      if (fresh) target = this.hydrateSandbox(fresh, sandboxForgeName(target));
    }
    const targetName = sandboxForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapDaytonaState(target.state) });
    if (sandboxGeneration(target) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${sandboxGeneration(target)}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/sandbox/${encodeURIComponent(target.id)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.forgetSandbox(targetName, target.id);
      let body: DaytonaSandbox = target;
      if (res.body.byteLength > 0) {
        const parsed = parseUpstreamJson<DaytonaSandbox>(res, {
          provider: "daytona",
          action: "delete",
          resource: targetName,
          isWrite: true,
        });
        if (parsed && typeof parsed === "object") body = parsed;
      }
      await this.waitDeleted(target.id, cx.key, cx.signal);
      return {
        action: "delete",
        resource: sandboxToResource(body?.id ? body : target, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: (body ?? target) as unknown as JsonValue,
      };
    }
    if (res.status === 404) {
      this.forgetSandbox(targetName, target.id);
    }
    throw mapUpstreamHttpError(res, {
      provider: "daytona",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (prev.operation.method !== "POST" || !prev.operation.path.endsWith(`/${action}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: DaytonaSandbox; changed: boolean };
      this.cacheSandbox(payload.sandbox);
      return { action, resource: sandboxToResource(payload.sandbox, this.defaultMemMiB), changed: payload.changed, repeated: true, native: payload as unknown as JsonValue };
    }

    const sandboxes = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).sandboxes);
    let found = sandboxes.find((sb) => sandboxForgeName(sb) === target.resource);
    if (!found) {
      found = await this.lookupCachedSandboxByName(target.resource, cx.signal, { isWrite: true, action });
    }
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    if (mapDaytonaState(found!.state).kind === "moving") {
      found = this.hydrateSandbox(await this.waitSettled(found!, cx.signal), target.resource);
    }
    const curState = mapDaytonaState(found!.state);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      this.cacheSandbox(found!);
      if (desired === "running") await this.ensureExecReady(found!, action, cx.signal);
      const { resource, native } = this.enrich(found!, desired === "running" ? await this.exposeConfiguredPorts(found!, cx.signal) : []);
      return { action, resource, changed: false, repeated: false, native };
    }

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/sandbox/${encodeURIComponent(found!.id)}/${action}`,
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202 || res.status === 204) {
      const raw: ({ sandbox?: DaytonaSandbox } & Partial<DaytonaSandbox>) =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ sandbox?: DaytonaSandbox } & Partial<DaytonaSandbox>>(res, {
              provider: "daytona",
              action,
              resource: target.resource,
              isWrite: true,
            })
          : found!;
      const settled = await this.waitState(raw.sandbox ?? (raw.id ? (raw as DaytonaSandbox) : found!), desired, cx.signal);
      this.hydrateSandbox(settled, target.resource);
      this.cacheSandbox(settled);
      if (desired === "running") await this.ensureExecReady(settled, action, cx.signal);
      const { resource, native } = this.enrich(settled, desired === "running" ? await this.exposeConfiguredPorts(settled, cx.signal) : []);
      return { action, resource, changed: true, repeated: res.header("idempotent-replayed") === "true", native };
    }
    throw mapUpstreamHttpError(res, {
      provider: "daytona",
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

  private async execToolbox(
    dest: string,
    sandboxId: string,
    command: string,
    timeoutSec: number,
    signal?: AbortSignal,
    machineName?: string,
    httpTimeoutMs?: number,
  ): Promise<ToolboxExecResult> {
    const resource = machineName ?? sandboxId;
    let release: () => void;
    try {
      // The permit covers only the leaf toolbox call; callers never hold one across another exec.
      release = await this.execGuard.acquire(sandboxId, { signal, resource, action: "exec" });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    let res: HttpResponse;
    try {
      res = await this.net.http(dest, {
        method: "POST",
        path: `/${encodeURIComponent(sandboxId)}/process/execute`,
        json: { command, timeout: timeoutSec },
        timeoutMs: httpTimeoutMs ?? Math.max(30_000, (timeoutSec + 15) * 1000),
        signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${machineName ?? sandboxId} timed out`)
          .withAction("exec")
          .withResource(machineName ?? sandboxId);
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    } finally {
      release();
    }
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, {
        provider: "daytona",
        action: "exec",
        resource: machineName ?? sandboxId,
        isWrite: true,
      });
    }
    if (res.status === 408) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${machineName ?? sandboxId} timed out (HTTP 408)`)
        .withAction("exec")
        .withResource(machineName ?? sandboxId);
    }
    if (res.status !== 200 && res.status !== 201) {
      const parsed = parseCloudError(res);
      if (/timeout|timed out/i.test(parsed.message)) {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, parsed.message).withAction("exec").withResource(machineName ?? sandboxId);
      }
      if (res.status === 429) {
        throw mapUpstreamHttpError(res, {
          provider: "daytona",
          action: "exec",
          resource: machineName ?? sandboxId,
          isWrite: true,
        });
      }
      const mapped = mapUpstreamHttpError(res, {
        provider: "daytona",
        action: "exec",
        resource: machineName ?? sandboxId,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) {
        const outErr = mapped as OutcomeUnknown & { httpStatus?: number };
        outErr.httpStatus = res.status;
        throw outErr;
      }
      const outErr = new OutcomeUnknown("exec", mapped.message) as OutcomeUnknown & { httpStatus?: number };
      outErr.httpStatus = res.status;
      throw outErr;
    }
    const body = parseUpstreamJson<{ exitCode?: unknown; signal?: unknown; result?: string; stdout?: string; stderr?: string }>(res, {
      provider: "daytona",
      action: "exec",
      resource: machineName ?? sandboxId,
      isWrite: true,
    });
    const exitCode = requireExitStatus(body.exitCode, "daytona toolbox exec", { signal: body.signal });
    return { exitCode, result: body.result ?? "", stdout: body.stdout, stderr: body.stderr };
  }

  /**
   * Adapts {@link execToolbox} to the SDK's {@link GuestExec}. Daytona's toolbox may
   * merge both streams into `result`; it stands in for stdout, and for stderr on a
   * non-zero exit so diagnostics survive. With `mapNotRunning`, a toolbox HTTP error
   * saying the sandbox is not running or not ready answers `not_running`.
   */
  private guestExec(
    dest: string,
    sandboxId: string,
    machineName: string,
    opts?: { mapNotRunning?: boolean },
  ): GuestExec {
    return async (command, options) => {
      let ran: ToolboxExecResult;
      try {
        ran = await this.execToolbox(
          dest,
          sandboxId,
          command,
          options.timeoutSeconds,
          options.signal,
          machineName,
          options.httpTimeoutMs,
        );
      } catch (err) {
        if (
          opts?.mapNotRunning &&
          err instanceof OutcomeUnknown &&
          (err as OutcomeUnknown & { httpStatus?: number }).httpStatus !== undefined &&
          TOOLBOX_NOT_RUNNING.test(err.message)
        ) {
          return { kind: "not_running", state: State.moving("toolbox not ready") };
        }
        throw err;
      }
      return {
        kind: "ran",
        exitCode: ran.exitCode,
        stdout: ran.stdout ?? ran.result,
        stderr: ran.stderr ?? (ran.exitCode !== 0 ? ran.result : ""),
      };
    };
  }

  /**
   * Proves the toolbox exec channel answers before a verb reports `running`. A no-op
   * for any other state. Budget exhaustion throws `OutcomeUnknown(action, ...)`.
   */
  private async ensureExecReady(sb: DaytonaSandbox, action: Action, signal?: AbortSignal): Promise<void> {
    if (isDestroyedState(sb.state) || mapDaytonaState(sb.state).kind !== "running") return;
    const name = sandboxForgeName(sb);
    await waitForExecReady({
      exec: this.guestExec(selectToolboxDestination(sb, this.config.region), sb.id, name, { mapNotRunning: true }),
      resource: name,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const resolveTarget = async (allowCache: boolean): Promise<{ id: string; dest: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cached = this.runningCache.get(request.machine);
        if (cached) return { ...cached, fromCache: true };
      }
      const sandboxes = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).sandboxes);
      let found = sandboxes.find((sb) => sandboxForgeName(sb) === request.machine);
      if (!found) {
        found = await this.lookupCachedSandboxByName(request.machine, cx.signal, { isWrite: true, action: "exec" });
      }
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      this.cacheSandbox(found);
      const state = mapDaytonaState(found.state);
      if (state.kind !== "running") return Ran.notRunning(state);
      return { id: found.id, dest: selectToolboxDestination(found, this.config.region), fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { id: sandboxId, dest, fromCache } = resolved;

    let cmd = buildGuestRunCommand(request);

    const wrapped = await wrapCommandWithStdin({
      command: cmd,
      stdin: request.stdin,
      inlineMaxBytes: INLINE_STDIN_MAX_BYTES,
      exec: this.guestExec(dest, sandboxId, request.machine),
      instanceId: this.instanceId,
      key: cx.key,
      resource: request.machine,
      label: STDIN_STAGE_LABEL,
      signal: cx.signal,
      chunkBytes: STAGE_STDIN_CHUNK_BYTES,
      concurrency: Math.min(DEFAULT_STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
      upload: (path, bytes, signal) => uploadToEndpoint(this.net, "daytona", this.fileEndpoint(dest, sandboxId, path), path, bytes, signal),
    });
    if (wrapped.kind === "not_running") return Ran.notRunning(wrapped.state);
    cmd = wrapped.command;

    const timeoutSec = Math.max(1, Math.ceil(request.timeoutMs / 1000));
    let ran: ToolboxExecResult;
    try {
      ran = await this.execToolbox(dest, sandboxId, buildSplitStreamCommand(cmd), timeoutSec, cx.signal, request.machine);
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        sandboxId = refreshed.id;
        dest = refreshed.dest;
        ran = await this.execToolbox(dest, sandboxId, buildSplitStreamCommand(cmd), timeoutSec, cx.signal, request.machine);
      } else {
        throw err;
      }
    }
    if (ran.stdout !== undefined || ran.stderr !== undefined) {
      if (ran.stdout) await output.stdout(ran.stdout);
      if (ran.stderr) await output.stderr(ran.stderr);
      return Ran.exited(ran.exitCode);
    }

    const outMatch = ran.result.match(/__SW_OUT__=([A-Za-z0-9+/=]*)/);
    const errMatch = ran.result.match(/__SW_ERR__=([A-Za-z0-9+/=]*)/);
    if (outMatch || errMatch) {
      if (outMatch?.[1]) await output.stdout(Buffer.from(outMatch[1], "base64"));
      if (errMatch?.[1]) await output.stderr(Buffer.from(errMatch[1], "base64"));
      return Ran.exited(ran.exitCode);
    }
    if (ran.result) await output.stdout(ran.result);
    return Ran.exited(ran.exitCode);
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; sandbox: DaytonaSandbox };
      return { action: "checkpoint", capture: data.capture, resource: sandboxToResource(data.sandbox, this.defaultMemMiB), repeated: true, native: data as unknown as JsonValue };
    }

    const sandboxes = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    let found = sandboxes.find((sb) => sandboxForgeName(sb) === target.resource);
    if (!found) {
      found = await this.lookupCachedSandboxByName(target.resource, cx.signal, { isWrite: true, action: "checkpoint" });
    }
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapDaytonaState(found!.state) });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const snapName = daytonaSnapshotNameFor(this.instanceId, cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/sandbox/${encodeURIComponent(found!.id)}/snapshot`,
      json: { name: snapName },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const snapBody = parseUpstreamJson<unknown>(res, {
        provider: "daytona",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      return {
        action: "checkpoint",
        capture: snapName,
        resource: sandboxToResource(found!, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: snapName, snapshot: snapBody, sandbox: found } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "daytona",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  private ownsSnapshot(name: string): boolean {
    const slug = slugifyInstance(this.instanceId);
    if (name.startsWith("forge-")) return name.startsWith(`forge-${slug}-`);
    if (name.startsWith("sw-")) return name.startsWith(`sw-${slug}-`);
    return true;
  }

  private isRetirableSnapshot(name: string): boolean {
    const slug = slugifyInstance(this.instanceId);
    return name.startsWith(`forge-${slug}-`) || name.startsWith(`sw-${slug}-`);
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const sb = prev.operation.response as DaytonaSandbox;
      this.cacheSandbox(sb);
      return { action: "restore", capture: request.capture, resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue };
    }

    if (!this.ownsSnapshot(request.capture)) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Daytona instance ${this.instanceId} holds no snapshot ${request.capture}`)
        .withAction("restore")
        .withResource(request.capture);
    }

    const sandboxes = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    let targetName: string;
    let preserveId: string | undefined;

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      let existing = sandboxes.find((sb) => sandboxForgeName(sb) === targetName);
      if (!existing) {
        existing = await this.lookupCachedSandboxByName(targetName, cx.signal, { isWrite: true, action: "restore" });
      }
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapDaytonaState(existing.state) } : { kind: "unlisted" });
      if (existing && sandboxGeneration(existing) !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${sandboxGeneration(existing)}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }
      const snapListRes = await this.apiHttp("restore", { method: "GET", path: "/snapshots", signal: cx.signal });
      if (snapListRes.status === 200) {
        const items = this.parseSnapshotListEnvelope(snapListRes, "restore");
        if (!items.some((s) => s.name === request.capture || s.id === request.capture)) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `snapshot ${request.capture} absent`).withAction("restore").withResource(request.capture);
        }
      }
      const delRes = await this.apiHttp("restore", {
        method: "DELETE",
        path: `/sandbox/${encodeURIComponent(existing!.id)}`,
        headers: { "Idempotency-Key": `${cx.key}-del` },
        timeoutMs: 60_000,
        signal: cx.signal,
      });
      if (delRes.status === 200 || delRes.status === 202 || delRes.status === 204 || delRes.status === 404) {
        this.forgetSandbox(targetName, existing!.id);
        await this.waitDeleted(existing!.id, `${cx.key}-del`, cx.signal);
      } else {
        throw mapUpstreamHttpError(delRes, {
          provider: "daytona",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }
      preserveId = sandboxResourceId(existing!);
    } else {
      targetName = request.into.new.name;
      const byKey = sandboxes.find((sb) => readAttempt(sb.labels) === cx.key);
      if (byKey) {
        this.cacheSandbox(byKey);
        await this.ensureExecReady(byKey, "restore", cx.signal);
        return { action: "restore", capture: request.capture, resource: sandboxToResource(byKey, this.defaultMemMiB), repeated: true, native: byKey as unknown as JsonValue };
      }
      const existing = sandboxes.find((sb) => sandboxForgeName(sb) === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapDaytonaState(existing.state) } : { kind: "unlisted" });
    }

    const labels = this.resolveLabels(cx, targetName);
    if (preserveId && "in_place" in request.into) {
      labels[SW_RESOURCE_ID_LABEL] = preserveId;
      labels[SW_GENERATION_LABEL] = String(request.into.in_place.generation + 1);
    }
    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/sandbox",
      json: {
        name: targetName,
        snapshot: request.capture,
        ...(preserveId && this.operationsLedgerEnabled ? { preserveId } : {}),
        labels,
        autoStopInterval: this.config.auto_stop_minutes ?? DEFAULT_AUTO_STOP_MINUTES,
        ...(this.config.region ? { target: this.config.region } : {}),
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const created = parseUpstreamJson<DaytonaSandbox>(res, {
        provider: "daytona",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      if (!created || typeof created !== "object" || typeof created.id !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id", {
          provider: "daytona",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      created.labels = { ...labels, ...(created.labels ?? {}) };
      const settled = await this.waitSettled(created, cx.signal);
      settled.labels = { ...labels, ...(settled.labels ?? {}) };
      this.cacheSandbox(settled);
      await this.ensureExecReady(settled, "restore", cx.signal);
      const { resource, native } = this.enrich(settled, await this.exposeConfiguredPorts(settled, cx.signal));
      return { action: "restore", capture: request.capture, resource, repeated: res.header("idempotent-replayed") === "true", native };
    }
    throw mapUpstreamHttpError(res, {
      provider: "daytona",
      action: "restore",
      resource: res.status === 404 ? request.capture : targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const resource = this.fallbackResource(ref.resource);
    const prev = await orUnknown("retire", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      return { action: "retire", capture: ref.capture, resource, repeated: true, native: prev.operation.response as JsonValue };
    }
    if (!this.isRetirableSnapshot(ref.capture)) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `Daytona instance ${this.instanceId} refuses to retire non-Somewhere-owned snapshot ${ref.capture}`,
      )
        .withAction("retire")
        .withResource(ref.capture);
    }

    const listRes = await this.apiHttp("retire", { method: "GET", path: "/snapshots", signal: cx.signal });
    if (listRes.status !== 200) {
      throw mapUpstreamHttpError(listRes, {
        provider: "daytona",
        action: "retire",
        resource: ref.capture,
        isWrite: false,
      });
    }
    const items = this.parseSnapshotListEnvelope(listRes, "retire");
    const snap = items.find((s) => s.name === ref.capture || s.id === ref.capture);
    if (!snap || !this.isRetirableSnapshot(snap.name)) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Daytona instance ${this.instanceId} holds no owned snapshot ${ref.capture}`)
        .withAction("retire")
        .withResource(ref.capture);
    }

    const delRes = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/snapshots/${encodeURIComponent(snap.id)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (delRes.status === 200 || delRes.status === 202 || delRes.status === 204) {
      return { action: "retire", capture: ref.capture, resource, repeated: delRes.header("idempotent-replayed") === "true", native: snap as unknown as JsonValue };
    }
    throw mapUpstreamHttpError(delRes, {
      provider: "daytona",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<DaytonaInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Daytona operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Daytona holds no command ledger for key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) return FoundResult.absent(`Daytona at revision ${opRes.revision} holds no write under key ${cx.key}`);
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`Daytona refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Daytona refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }
    switch (attempted.verb) {
      case "allocate": {
        const sb = op.response as DaytonaSandbox;
        return FoundResult.completedAllocated({ action: "create", resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue });
      }
      case "delete": {
        const sb = op.response as DaytonaSandbox;
        const targetId = sb?.id ?? attempted.request.id;
        try {
          const probe = await this.probeSandbox(targetId, cx.signal, { isWrite: false, action: "delete" });
          if (probe.kind === "present" && !isDestroyedState(probe.sandbox.state)) {
            return FoundResult.unknown(
              `Daytona sandbox ${targetId} is still present in state ${probe.sandbox.state} after DELETE`,
            );
          }
          if (probe.kind === "transient") {
            return FoundResult.unknown(
              `could not confirm Daytona sandbox ${targetId} deletion (GET /sandbox/${targetId} returned HTTP ${probe.status})`,
            );
          }
          const stillListed = (await this.listSandboxes(cx.signal)).sandboxes.some((s) => s.id === targetId);
          if (stillListed) {
            return FoundResult.unknown(`Daytona sandbox ${targetId} is still listed in inventory after DELETE`);
          }
        } catch (err) {
          return FoundResult.unknown(
            `could not confirm Daytona sandbox ${targetId} deletion: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        return FoundResult.completedAllocated({ action: "delete", resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue });
      }
      case "start":
      case "stop": {
        const payload = op.response as { sandbox: DaytonaSandbox; changed: boolean };
        return FoundResult.completedMoved({ action: attempted.verb, resource: sandboxToResource(payload.sandbox, this.defaultMemMiB), changed: payload.changed, repeated: true, native: payload as unknown as JsonValue });
      }
      case "capture": {
        const payload = op.response as { capture: string; sandbox: DaytonaSandbox };
        return FoundResult.completedCaptured({ action: "checkpoint", capture: payload.capture, resource: sandboxToResource(payload.sandbox, this.defaultMemMiB), repeated: true, native: payload as unknown as JsonValue });
      }
      case "restore": {
        const sb = op.response as DaytonaSandbox;
        return FoundResult.completedCaptured({ action: "restore", capture: attempted.request.capture, resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue });
      }
      case "retire":
        return FoundResult.completedCaptured({ action: "retire", capture: attempted.request.capture, resource: this.fallbackResource(attempted.request.resource), repeated: true, native: op.response as JsonValue });
      case "run":
        return FoundResult.unknown(`Daytona command under key ${cx.key} is not replayed from lookup`);
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let activeCount = 0;
    try {
      activeCount = (await this.listSandboxes(cx.signal)).allCount;
    } catch {
      // Static rate card fallback.
    }
    const region = this.config.region ?? "eu";
    const orgId = await this.resolveOrganizationId(cx.signal);
    const orgUsage = orgId ? await this.fetchOrgUsage(orgId, cx.signal) : undefined;
    const regionEntries = orgUsage?.regionUsage ?? [];
    const regionUsage =
      regionEntries.find((r) => r.regionId === region && r.sandboxClass === "container") ??
      regionEntries.find((r) => r.regionId === region);

    const cpuQuota = typeof regionUsage?.totalCpuQuota === "number" ? regionUsage.totalCpuQuota : undefined;
    const cpuUsed = typeof regionUsage?.currentCpuUsage === "number" ? regionUsage.currentCpuUsage : 0;
    const memQuota = typeof regionUsage?.totalMemoryQuota === "number" ? regionUsage.totalMemoryQuota : undefined;
    const memUsed = typeof regionUsage?.currentMemoryUsage === "number" ? regionUsage.currentMemoryUsage : 0;
    const diskQuota = typeof regionUsage?.totalDiskQuota === "number" ? regionUsage.totalDiskQuota : undefined;
    const diskUsed = typeof regionUsage?.currentDiskUsage === "number" ? regionUsage.currentDiskUsage : 0;

    const allTiers: PriceTier[] = (Object.entries(DAYTONA_TIERS) as Array<[DaytonaSize, (typeof DAYTONA_TIERS)[DaytonaSize]]>).map(
      ([size, spec]) => {
        let unavailableReason: string | undefined;
        if (cpuQuota !== undefined && cpuQuota > 0 && spec.vcpu > cpuQuota) {
          unavailableReason = `requires ${spec.vcpu} vCPU (org ${region} quota ${cpuQuota} vCPU)`;
        } else if (memQuota !== undefined && memQuota > 0 && spec.memory_gib > memQuota) {
          unavailableReason = `requires ${spec.memory_gib} GiB RAM (org ${region} quota ${memQuota} GiB)`;
        }
        return {
          size,
          vcpu: spec.vcpu,
          memory_mib: spec.memory_gib * 1024,
          running_usd_per_hour: spec.rate,
          stopped_usd_per_day: spec.stopped_day,
          available: !unavailableReason,
          ...(unavailableReason ? { unavailable_reason: unavailableReason } : {}),
        };
      },
    );
    const pinned = this.config.size ? allTiers.filter((t) => t.size === this.config.size) : allTiers;
    const activeTiers = pinned.length > 0 ? pinned : allTiers;

    let canStart = true;
    let startBlockedReason: string | undefined;
    if (regionUsage) {
      const smallest = activeTiers.reduce((a, b) => (a.vcpu <= b.vcpu ? a : b));
      const minMemGiB = smallest.memory_mib / 1024;
      if (cpuQuota !== undefined && cpuQuota - cpuUsed < smallest.vcpu) {
        canStart = false;
        startBlockedReason = `${region} CPU quota exhausted (${cpuUsed}/${cpuQuota} vCPU)`;
      } else if (memQuota !== undefined && memQuota - memUsed < minMemGiB) {
        canStart = false;
        startBlockedReason = `${region} memory quota exhausted (${memUsed}/${memQuota} GiB)`;
      } else if (diskQuota !== undefined && diskQuota > 0 && diskQuota - diskUsed <= 0) {
        canStart = false;
        startBlockedReason = `${region} disk quota exhausted (${diskUsed}/${diskQuota} GiB)`;
      }
    }

    const prepaidCredit =
      typeof this.config.prepaid_credit_usd === "number" && Number.isFinite(this.config.prepaid_credit_usd) && this.config.prepaid_credit_usd > 0
        ? Number(this.config.prepaid_credit_usd.toFixed(2))
        : undefined;

    const notesParts: string[] = [];
    if (this.config.snapshot) notesParts.push(`from ${this.config.snapshot}`);
    if (this.config.auto_stop_minutes) notesParts.push(`ttl ${this.config.auto_stop_minutes}m`);
    if (regionUsage && cpuQuota !== undefined && memQuota !== undefined && diskQuota !== undefined) {
      notesParts.push(`${region} quota ${cpuUsed}/${cpuQuota} vCPU, ${memUsed}/${memQuota} GiB RAM, ${diskUsed}/${diskQuota} GiB disk`);
    }
    if (prepaidCredit !== undefined) {
      notesParts.push(`prepaid credit configured ($${prepaidCredit.toFixed(2)})`);
    }
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "daytona" });
    if (bench) notesParts.push(bench);
    notesParts.push(
      orgUsage
        ? "Live quotas from Daytona GET /organizations/{id}/usage ($0.0504/vCPU-h + $0.0162/GiB-h)"
        : "Daytona PAYG ($0.0504/vCPU-h + $0.0162/GiB-h; first 5 GiB disk free)",
    );

    const hasSnapshotQuota = typeof orgUsage?.totalSnapshotQuota === "number" && orgUsage.totalSnapshotQuota > 0;
    const snapUsed = typeof orgUsage?.currentSnapshotUsage === "number" ? orgUsage.currentSnapshotUsage : 0;

    return {
      currency: "USD",
      billing_model: prepaidCredit !== undefined ? "included_pool" : "payg",
      source: orgUsage ? "api" : prepaidCredit !== undefined ? "config_override" : "provider_default",
      as_of: "2026-11-25",
      observed_at: cx.clock.now().toISOString(),
      tiers: activeTiers,
      ...(prepaidCredit !== undefined ? { allowance: { included_remaining_usd: prepaidCredit } } : {}),
      data_locality: { region, residency: inferResidencyFromRegion(region) ?? "eu", jurisdiction: "us_entity" },
      quotas: {
        active_sandboxes: { used: activeCount, limit: 100, remaining: Math.max(0, 100 - activeCount) },
        ...(hasSnapshotQuota
          ? {
              saved_snapshots: {
                used: snapUsed,
                limit: orgUsage!.totalSnapshotQuota!,
                remaining: Math.max(0, orgUsage!.totalSnapshotQuota! - snapUsed),
              },
            }
          : {}),
        can_start: canStart,
        ...(startBlockedReason ? { start_blocked_reason: startBlockedReason } : {}),
      },
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { sandboxes } = await this.listSandboxes(cx.signal);
    let found = sandboxes.find((sb) => sandboxForgeName(sb) === machine);
    if (!found) {
      found = await this.lookupCachedSandboxByName(machine, cx.signal, { isWrite: false, action: "preview" });
    }
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    const res = await this.apiHttp("preview", { method: "GET", path: `/sandbox/${encodeURIComponent(found.id)}/ports/${port}/preview-url`, signal: cx.signal });
    if (res.status < 200 || res.status >= 300) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Daytona preview-url returned HTTP ${res.status}`).withAction("preview").withResource(machine);
    }
    const parsed = parseUpstreamJson<{ url?: string; token?: string }>(res, {
      provider: "daytona",
      action: "preview",
      resource: machine,
      isWrite: false,
    });
    if (!parsed.url) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Daytona preview-url returned no url`).withAction("preview").withResource(machine);
    }
    return {
      url: parsed.url.replace(/\/+$/, ""),
      token_protected: Boolean(parsed.token),
      headers: parsed.token ? { "X-Daytona-Preview-Token": parsed.token } : {},
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    return checkApiReadiness(
      "daytona",
      step,
      async () => {
        const { allCount } = await this.listSandboxes();
        return `Daytona API reachable (${allCount} sandboxes visible)`;
      },
      "Set DAYTONA_API_KEY in ~/.config/somewhere/secrets.env and verify Daytona API reachability.",
    );
  }
}

export function createDaytonaProvider(
  options?: {
    apiBase?: string;
    toolboxEuBase?: string;
    toolboxUsBase?: string;
  } & DaytonaRuntimeOptions,
): ComputeProviderApp<DaytonaConfig, DaytonaInstance> {
  const apiBase = validateCloudBaseUrl(options?.apiBase ?? DEFAULT_DAYTONA_API_BASE, {
    provider: "Daytona",
    label: "apiBase",
  });
  const toolboxEuBase = validateCloudBaseUrl(options?.toolboxEuBase ?? DEFAULT_DAYTONA_TOOLBOX_EU_BASE, {
    provider: "Daytona",
    label: "toolboxEuBase",
  });
  const toolboxUsBase = validateCloudBaseUrl(options?.toolboxUsBase ?? DEFAULT_DAYTONA_TOOLBOX_US_BASE, {
    provider: "Daytona",
    label: "toolboxUsBase",
  });
  const runtime: DaytonaRuntimeOptions = {
    pollIntervalMs: options?.pollIntervalMs,
    deleteWaitTimeoutMs: options?.deleteWaitTimeoutMs,
    deleteRetryAfterPolls: options?.deleteRetryAfterPolls,
    maxConcurrentExecGlobal: options?.maxConcurrentExecGlobal,
    maxConcurrentExecPerSandbox: options?.maxConcurrentExecPerSandbox,
    execSemaphoreWaitMs: options?.execSemaphoreWaitMs,
    guestExecReadyTimeoutMs: options?.guestExecReadyTimeoutMs,
    guestExecReadyPollMs: options?.guestExecReadyPollMs,
    guestExecProbeTimeoutSeconds: options?.guestExecProbeTimeoutSeconds,
    enableOperationsLedger: options?.enableOperationsLedger,
    disableOperationsLedger: options?.disableOperationsLedger,
  };

  return defineComputeProvider<DaytonaConfig, DaytonaInstance>({
    kind: "daytona",
    package: { bundle: "sw-kind-daytona", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        size: { type: "string", enum: ["small", "medium", "large"] },
        snapshot: { type: "string", minLength: 1 },
        region: { type: "string", enum: ["eu", "us"] },
        cpu: { type: "integer", minimum: 1, maximum: 16 },
        memory_gib: { type: "integer", minimum: 1, maximum: 64 },
        disk_gib: { type: "integer", minimum: 1, maximum: 100 },
        auto_stop_minutes: { type: "integer", minimum: 1, maximum: 1440 },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 512, maximum: 65536 },
        benchmark_history_path: { type: "string", minLength: 1 },
        prepaid_credit_usd: { type: "number", minimum: 0 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "container", persistence: "persistent", max_memory_mib: 65536, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [
        { kind: "https", name: DEST_API, base: apiBase, account: "DAYTONA_API_KEY", credential: { kind: "bearer" } },
        { kind: "https", name: DEST_TOOLBOX_EU, base: toolboxEuBase, account: "DAYTONA_API_KEY", credential: { kind: "bearer" } },
        { kind: "https", name: DEST_TOOLBOX_US, base: toolboxUsBase, account: "DAYTONA_API_KEY", credential: { kind: "bearer" } },
      ],
      ready: ["api"],
      economics: true,
      fileTransfer: true,
      sealed: { pointers: ["/capture"], pattern: "^[a-z0-9][a-z0-9-]{0,62}$" },
    },
    configure(config, setup) {
      return new DaytonaInstance(setup.instance, config ?? {}, setup.net, apiBase, runtime);
    },
  });
}
