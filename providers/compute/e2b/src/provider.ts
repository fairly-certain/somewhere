/**
 * Forge compute provider for E2B (`api.e2b.app` + `sandbox.e2b.app`) Firecracker
 * microVM sandboxes with true RAM + disk pause/resume hibernation.
 *
 * All outbound traffic travels through `forge-broker` over two static HTTPS
 * destinations (`X-API-Key: <E2B_API_KEY>` added by the broker).
 */
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  checkApiReadiness,
  constraintsRefuse,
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
  SW_META_INSTANCE,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  mapUpstreamHttpError,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  readBenchmarkNote,
  readAttempt,
  readForgeMeta,
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  serveInventoryPage,
  sleepAbortable,
  State,
  unscopeCaptureOrRefuse,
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

export const DEFAULT_E2B_API_BASE = "https://api.e2b.app";
export const DEFAULT_E2B_ENVD_BASE = "https://sandbox.e2b.app";

const DEST_API = "e2b-api";
const DEST_ENVD = "e2b-envd";
const ENVD_PORT = "49983";
const DEFAULT_TTL_SECONDS = 300;
const NAME_META = "sw.name";

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;

/** Normalizes a bare domain or URL (e.g. `"https://sandbox.novita.ai/"`) to its lowercase hostname. */
export function normalizeE2bDomain(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    return parsed.hostname.toLowerCase() || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Resolves E2B-compatible API and `envd` base URLs from explicit options, `SW_E2B_API_BASE` /
 * `SW_E2B_ENVD_BASE` environment overrides (e.g. Novita Sandbox), or E2B defaults.
 */
export function resolveE2bEndpoints(
  options?: { apiBase?: string; envdBase?: string },
  env: Record<string, string | undefined> = process.env,
): { apiBase: string; envdBase: string; defaultDomain: string } {
  const apiBase = validateCloudBaseUrl(
    options?.apiBase?.trim() || env.SW_E2B_API_BASE?.trim() || DEFAULT_E2B_API_BASE,
    { provider: "e2b", label: "apiBase" },
  );
  const envdBase = validateCloudBaseUrl(
    options?.envdBase?.trim() || env.SW_E2B_ENVD_BASE?.trim() || DEFAULT_E2B_ENVD_BASE,
    { provider: "e2b", label: "envdBase" },
  );
  const defaultDomain =
    envdBase === DEFAULT_E2B_ENVD_BASE ? "e2b.app" : (normalizeE2bDomain(envdBase) ?? "e2b.app");
  return { apiBase, envdBase, defaultDomain };
}

export interface E2bConfig {
  template?: string;
  region?: string;
  timeout_seconds?: number;
  allow_public_traffic?: boolean;
  expose_ports?: number[];
  max_memory_mib?: number;
  max_concurrent_sandboxes?: number;
  benchmark_history_path?: string;
  /** Optional custom E2B-compatible control-plane base URL (e.g. `https://api.novita.ai/v1`). */
  api_base?: string;
  /** Optional custom `envd` / preview domain (e.g. `sandbox.novita.ai`). */
  envd_domain?: string;
  /** Optional shorthand base domain for E2B-compatible sandboxes (e.g. `novita.ai` or `sandbox.novita.ai`). */
  domain?: string;
}

export interface E2bProviderOptions extends OperationsLedgerOptions {
  apiBase?: string;
  envdBase?: string;
  /** In-flight guest execs allowed across the whole instance. */
  maxConcurrentExecGlobal?: number;
  /** In-flight guest execs allowed against one sandbox. */
  maxConcurrentExecPerSandbox?: number;
  /** Longest time one exec queues for a permit before `SW_PROVIDER_RATE_LIMITED`. */
  execSemaphoreWaitMs?: number;
  /** Budget for the guest exec readiness probe loop. */
  guestExecReadyTimeoutMs?: number;
  /** Delay before the second readiness probe. */
  guestExecReadyPollMs?: number;
  /** Guest-side timeout of a single readiness probe. */
  guestExecProbeTimeoutSeconds?: number;
}

interface E2bSandbox {
  sandboxID: string;
  templateID?: string;
  alias?: string;
  clientID?: string;
  cpuCount?: number;
  memoryMB?: number;
  state?: string;
  domain?: string | null;
  envdVersion?: string;
  envdAccessToken?: string;
  trafficAccessToken?: string;
  metadata?: Record<string, string>;
  generation?: number;
  startedAt?: string;
  endAt?: string;
}

interface E2bOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export const E2B_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "base", vcpu: 2, memory_mib: 512, rate: Number((2 * 0.0504 + 0.5 * 0.0162).toFixed(4)) },
  { size: "2vcpu-2gb", vcpu: 2, memory_mib: 2048, rate: Number((2 * 0.0504 + 2 * 0.0162).toFixed(4)) },
  { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: Number((4 * 0.0504 + 8 * 0.0162).toFixed(4)) },
  { size: "8vcpu-8gb", vcpu: 8, memory_mib: 8192, rate: Number((8 * 0.0504 + 8 * 0.0162).toFixed(4)) },
];

/** Encodes one ConnectRPC streaming envelope: 1-byte flags + 4-byte BE length + JSON bytes. */
export function encodeConnectFrame(payload: unknown, flags = 0): Uint8Array {
  const jsonBytes = Buffer.from(JSON.stringify(payload), "utf8");
  const out = Buffer.alloc(5 + jsonBytes.byteLength);
  out.writeUInt8(flags, 0);
  out.writeUInt32BE(jsonBytes.byteLength, 1);
  jsonBytes.copy(out, 5);
  return out;
}

/** Parses ConnectRPC server-stream response frames from `process.Process/Start`. */
export function parseConnectProcessFrames(raw: Uint8Array): {
  exitCode: number | undefined;
  rawExitCode: unknown;
  stdout: Buffer;
  stderr: Buffer;
  error?: string;
  ended: boolean;
  truncated: boolean;
} {
  const buf = Buffer.from(raw);
  const stdoutParts: Buffer[] = [];
  const stderrParts: Buffer[] = [];
  let exitCode: number | undefined = undefined;
  let rawExitCode: unknown = undefined;
  let error: string | undefined;
  let ended = false;
  let truncated = false;
  let pos = 0;
  while (pos + 5 <= buf.byteLength) {
    const flags = buf.readUInt8(pos);
    const len = buf.readUInt32BE(pos + 1);
    pos += 5;
    if (pos + len > buf.byteLength) {
      truncated = true;
      break;
    }
    const chunk = buf.subarray(pos, pos + len).toString("utf8");
    pos += len;
    try {
      const msg = JSON.parse(chunk) as {
        error?: { code?: string; message?: string };
        event?: { data?: { stdout?: string; stderr?: string }; end?: { exitCode?: unknown; error?: string } };
      };
      if ((flags & 0x02) !== 0) {
        if (msg.error) {
          error = msg.error.message || msg.error.code || JSON.stringify(msg.error);
        }
        continue;
      }
      if (msg.event?.data?.stdout) stdoutParts.push(Buffer.from(msg.event.data.stdout, "base64"));
      if (msg.event?.data?.stderr) stderrParts.push(Buffer.from(msg.event.data.stderr, "base64"));
      if (msg.event?.end) {
        ended = true;
        rawExitCode = msg.event.end.exitCode;
        if (typeof msg.event.end.exitCode === "number" && Number.isInteger(msg.event.end.exitCode)) {
          exitCode = msg.event.end.exitCode;
        }
        if (msg.event.end.error) error = msg.event.end.error;
      }
    } catch {
      truncated = true;
    }
  }
  if (pos < buf.byteLength) {
    truncated = true;
  }
  return { exitCode, rawExitCode, stdout: Buffer.concat(stdoutParts), stderr: Buffer.concat(stderrParts), error, ended, truncated };
}

/** Strips sensitive per-sandbox tokens before storing native payloads in receipts. */
export function sanitizeSandboxForReceipt(sb: E2bSandbox): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(sb)) {
    if (k === "envdAccessToken" || k === "trafficAccessToken" || v === undefined) continue;
    out[k] = v as unknown as JsonValue;
  }
  return out;
}

function mapE2bState(raw?: string): MachineState {
  const s = (raw ?? "running").toLowerCase();
  if (s === "running") return State.running();
  if (s === "paused" || s === "stopped") return State.stopped();
  if (s === "failed" || s === "error") return State.broken(raw ?? "failed");
  return State.moving(raw ?? "starting");
}

const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";

function sandboxForgeName(sb: E2bSandbox): string {
  return sb.metadata?.[NAME_META] ?? sb.alias ?? sb.sandboxID;
}

function sandboxResourceId(sb: E2bSandbox): string {
  return sb.metadata?.[SW_RESOURCE_ID_META] || sb.sandboxID;
}

function sandboxGeneration(sb: E2bSandbox): number {
  return Math.max(sb.generation ?? 1, Number(sb.metadata?.[SW_GENERATION_META] ?? 0) || 1);
}

function sandboxToResource(
  sb: E2bSandbox,
  exposePorts?: number[],
  defaultMemMiB = 512,
  defaultDomain = "e2b.app",
): Resource {
  const state = mapE2bState(sb.state);
  const meta = cleanMetadata(sb.metadata);
  return {
    id: sandboxResourceId(sb),
    name: sandboxForgeName(sb),
    external_id: sb.sandboxID,
    generation: sandboxGeneration(sb),
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: sb.memoryMB ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(exposePorts?.length && state.kind === "running"
      ? { address: `https://${exposePorts[0]}-${sb.sandboxID}.${sb.domain || defaultDomain}` }
      : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

class E2bInstance implements ComputeInstance {
  readonly fileTransfer: FileTransfer;
  readonly defaultTtlSeconds: number;
  private readonly envdTokens = new Map<string, string>();
  private readonly trafficTokens = new Map<string, string>();
  private readonly recentAllocations: EventualConsistencyCache<E2bSandbox, AbortSignal | undefined>;
  private readonly runningCache = new Map<string, string>();
  private readonly inPlaceRestoreDeletes = new Map<string, { targetName: string; sandboxID: string }>();
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly operationsLedgerEnabled: boolean;
  private readonly effectiveApiBase: string;
  private readonly effectiveDomain: string;
  private readonly apiPathPrefix: string;

  constructor(
    private readonly instanceId: string,
    private readonly config: E2bConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    runtimeOptions?: Omit<E2bProviderOptions, "apiBase" | "envdBase">,
    envdBase: string = DEFAULT_E2B_ENVD_BASE,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtimeOptions);
    this.effectiveApiBase = (config.api_base?.trim() || apiBase).replace(/\/+$/, "");
    const configuredDomain = normalizeE2bDomain(config.envd_domain) ?? normalizeE2bDomain(config.domain);
    const manifestDomain =
      (envdBase !== DEFAULT_E2B_ENVD_BASE ? normalizeE2bDomain(envdBase) : undefined) ?? "e2b.app";
    if (configuredDomain && configuredDomain !== manifestDomain && !configuredDomain.endsWith(`.${manifestDomain}`)) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `e2b domain '${configuredDomain}' does not match broker destination '${envdBase}'; set SW_E2B_ENVD_BASE=https://${configuredDomain} so brokered envd traffic routes to the configured domain`,
      );
    }
    this.effectiveDomain = configuredDomain ?? manifestDomain;
    let prefix = "";
    if (config.api_base?.trim()) {
      const validatedCfgBase = validateCloudBaseUrl(config.api_base, {
        provider: "e2b",
        label: "api_base",
      });
      const manifestUrl = new URL(apiBase);
      const cfgUrl = new URL(validatedCfgBase);
      const manifestPath = manifestUrl.pathname.replace(/\/+$/, "");
      const cfgPath = cfgUrl.pathname.replace(/\/+$/, "");
      if (cfgUrl.origin !== manifestUrl.origin || (manifestPath !== "" && cfgPath !== manifestPath && !cfgPath.startsWith(`${manifestPath}/`))) {
        throw new Refusal(
          Reason.SW_PROVIDER_CONFIGURATION,
          `e2b api_base '${config.api_base.trim()}' does not match broker destination '${apiBase}'; set SW_E2B_API_BASE=${cfgUrl.origin}${cfgPath} so brokered API calls target the same origin`,
        );
      }
      prefix = cfgPath.slice(manifestPath.length);
    }
    this.apiPathPrefix = prefix;
    this.defaultTtlSeconds = config.timeout_seconds ?? DEFAULT_TTL_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "E2B",
      instanceId: this.instanceId,
      maxGlobal: runtimeOptions?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtimeOptions?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtimeOptions?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.guestExecReadyTimeoutMs = runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds =
      runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.recentAllocations = new EventualConsistencyCache<E2bSandbox, AbortSignal | undefined>({
      idOf: (sb) => sb.sandboxID,
      nameOf: (sb) => sandboxForgeName(sb),
      labelsOf: (sb) => sb.metadata,
      withLabels: (sb, labels) => {
        sb.metadata = labels;
        return sb;
      },
      nameLabel: NAME_META,
      ttlMs: 30_000,
      accept: (sb) => {
        const metaInst = readForgeMeta(sb.metadata, SW_META_INSTANCE);
        return !(metaInst && metaInst !== this.instanceId);
      },
      fetchById: async (id, signal) => {
        const res = await this.net.http(DEST_API, { method: "GET", path: this.apiPath(`/sandboxes/${encodeURIComponent(id)}`), signal });
        if (res.status === 404) return undefined;
        if (res.status !== 200) {
          // Only a 404 proves the sandbox is gone. Any other answer is a failed read: surface it
          // rather than report a just-created sandbox as absent and drop it from the cache.
          throw mapUpstreamHttpError(res, { provider: "e2b", action: "inventory", resource: id, isWrite: false });
        }
        const sb = parseUpstreamJson<E2bSandbox>(res, {
          provider: "e2b",
          action: "inventory",
          resource: id,
          isWrite: false,
        });
        this.rememberToken(sb);
        return sb;
      },
    });
    const clock = { now: () => new Date() };
    const execFallback = createExecFallbackFileTransfer({
      instance: this,
      instanceId: this.instanceId,
      clock,
    });
    this.fileTransfer = createBrokerStreamFileTransfer({
      provider: "e2b",
      net: this.net,
      fallback: execFallback,
      clock,
      resolveEndpoint: async (cx, machine, cleanPath) => {
        const listed = await this.listSandboxes(cx.signal);
        const found = listed.owned.find((sb) => sandboxForgeName(sb) === machine || sb.sandboxID === machine);
        if (!found) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
            .withAction("exec")
            .withResource(machine);
        }
        const state = mapE2bState(found.state);
        if (state.kind !== "running") return TransferReply.notRunning(state);
        this.rememberToken(found);
        const token = found.envdAccessToken ?? this.envdTokens.get(found.sandboxID);
        return TransferReply.ok({
          ...this.fileEndpoint(found.sandboxID, token, cleanPath),
          generation: `${found.sandboxID}:${this.toResource(found).generation}`,
        });
      },
    });
  }

  /** Where envd reads and writes one guest file. */
  private fileEndpoint(sandboxID: string, token: string | undefined, guestPath: string): Omit<BrokerFileEndpoint, "generation"> {
    const path = `/files?path=${encodeURIComponent(guestPath)}`;
    return {
      destination: DEST_ENVD,
      downloadPath: path,
      uploadPath: path,
      uploadMethod: "POST",
      multipartField: "file",
      headers: {
        "E2b-Sandbox-Id": sandboxID,
        "E2b-Sandbox-Port": ENVD_PORT,
        ...(token ? { "X-Access-Token": token } : {}),
      },
    };
  }

  private apiPath(path: string): string {
    return this.apiPathPrefix ? `${this.apiPathPrefix}${path}` : path;
  }

  private toResource(sb: E2bSandbox, memMiB = this.defaultMemoryMiB()): Resource {
    return sandboxToResource(sb, this.config.expose_ports, memMiB, this.effectiveDomain);
  }

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: this.apiPath("/teams"), timeoutMs: 10_000, signal: cx.signal });
      if (res.status === 200) {
        const raw = res.json<Array<{ teamID?: string; id?: string }> | { teamID?: string; id?: string; teams?: Array<{ teamID?: string; id?: string }> }>();
        const first = Array.isArray(raw) ? raw[0] : Array.isArray(raw.teams) ? raw.teams[0] : raw;
        const teamId = first?.teamID?.trim() || first?.id?.trim();
        if (teamId) return { kind: "e2b", accountId: teamId };
      }
    } catch {
      // Leave accountIdentity undefined when /teams cannot identify the account so
      // distinct API keys on the same host are never merged into one spend scope.
    }
    return undefined;
  }

  private effectiveMaxMemoryMiB(): number {
    const knownTier = E2B_TIERS.find((t) => t.size === (this.config.template ?? "base"));
    const baseMax = knownTier?.memory_mib ?? 8192;
    if (this.config.max_memory_mib !== undefined) {
      return Math.min(8192, this.config.max_memory_mib);
    }
    return baseMax;
  }

  private defaultMemoryMiB(): number {
    const knownTier = E2B_TIERS.find((t) => t.size === (this.config.template ?? "base"));
    return knownTier?.memory_mib ?? Math.min(this.config.max_memory_mib ?? 512, 8192);
  }

  private fallbackResource(name: string): Resource {
    return { id: name, name, generation: 0, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, memory_mib: this.defaultMemoryMiB(), actions: ["start", "stop"] };
  }

  private resolveMetadata(cx: AllocateContext | EffectContext, name: string, request?: AllocateRequest): Record<string, string> {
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

  private rememberToken(sb: E2bSandbox): void {
    if (sb.sandboxID && sb.envdAccessToken) this.envdTokens.set(sb.sandboxID, sb.envdAccessToken);
    if (sb.sandboxID && sb.trafficAccessToken) this.trafficTokens.set(sb.sandboxID, sb.trafficAccessToken);
  }

  /**
   * Remembers a sandbox this instance just wrote, so a list that has not caught up can be
   * bridged by a direct read. The cached labels always carry this instance's id, which the
   * direct read re-applies when the upstream answers without metadata.
   */
  private rememberAllocation(sb: E2bSandbox): void {
    this.recentAllocations.remember({
      ...sb,
      metadata: { [SW_META_INSTANCE]: this.instanceId, ...(sb.metadata ?? {}) },
    });
  }

  private apiHttp(
    action: string,
    opts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    const isWrite = opts.method.toUpperCase() !== "GET" && opts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_API, { ...opts, path: this.apiPath(opts.path) });
      if (res.status === 401) {
        throw mapUpstreamHttpError(res, { provider: "e2b", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<E2bOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_API,
        path: this.apiPath(`/operations/${encodeURIComponent(key)}`),
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "E2B rejected E2B_API_KEY (HTTP 401)",
        signal,
      },
    });
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ owned: E2bSandbox[]; total: number; runningCount: number; etag?: string; notModified?: boolean }> {
    let res = await fetchWithEtag(this.net, DEST_API, { method: "GET", path: this.apiPath("/v2/sandboxes?state=running,paused"), ifNoneMatch, signal });
    if (res.notModified) return { owned: [], total: 0, runningCount: 0, etag: res.etag, notModified: true };
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res.response, { provider: "e2b", action: "inventory", isWrite: false });
    }
    if (res.status !== 200) {
      res = await fetchWithEtag(this.net, DEST_API, { method: "GET", path: this.apiPath("/sandboxes"), ifNoneMatch, signal });
      if (res.notModified) return { owned: [], total: 0, runningCount: 0, etag: res.etag, notModified: true };
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res.response, { provider: "e2b", action: "inventory", isWrite: false });
      }
    }
    const payload = parseUpstreamJson<unknown>(res.response, {
      provider: "e2b",
      action: "inventory",
      isWrite: false,
    });
    if (!Array.isArray(payload)) {
      throw invalidUpstreamEnvelope(res.response, "JSON array of sandboxes", {
        provider: "e2b",
        action: "inventory",
        isWrite: false,
      });
    }
    const all = payload as E2bSandbox[];
    for (const sb of all) this.rememberToken(sb);
    const owned = all.filter((sb) =>
      isOwnedMachine(
        { name: sandboxForgeName(sb), id: sb.sandboxID, metadata: sb.metadata },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    const runningCount = all.filter((sb) => mapE2bState(sb.state).kind === "running").length;
    return { owned, total: all.length, runningCount, etag: res.etag };
  }

  private async getEnvdToken(sandboxID: string, signal?: AbortSignal): Promise<string | undefined> {
    const cached = this.envdTokens.get(sandboxID);
    if (cached) return cached;
    const res = await this.net.http(DEST_API, { method: "GET", path: this.apiPath(`/sandboxes/${encodeURIComponent(sandboxID)}`), signal });
    if (res.status === 200) {
      const sb = parseUpstreamJson<E2bSandbox>(res, {
        provider: "e2b",
        action: "exec",
        resource: sandboxID,
        isWrite: false,
      });
      this.rememberToken(sb);
      return sb.envdAccessToken;
    }
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    return serveInventoryPage({
      query,
      fetch: async () => {
        const { owned, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
        return { items: owned, etag, notModified };
      },
      matchesName: (sb, wanted) => wanted.has(sandboxForgeName(sb)),
      toResource: (sb) => this.toResource(sb),
    });
  }

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `e2b-${cx.key.slice(0, 12)}`;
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

    // Only a failed pre-create list read is tolerated. Everything after the read runs outside
    // this catch: a sandbox this key already created must never fall through to a second
    // POST /sandboxes because probing it failed.
    let listed: E2bSandbox[] | undefined;
    try {
      listed = (await this.listSandboxes(cx.signal)).owned;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((sb) => readAttempt(sb.metadata) === cx.key);
      if (byKey) {
        const existingName = sandboxForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        await this.probeIfRunning(byKey, name, cx.signal, "create");
        return { action: "create", resource: this.toResource(byKey), repeated: true, native: sanitizeSandboxForReceipt(byKey) };
      }
      const existing = listed.find((sb) => sandboxForgeName(sb) === name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapE2bState(existing.state) });
    }

    const metadata = this.resolveMetadata(cx, name, request);
    const payload: Record<string, unknown> = {
      templateID: this.config.template ?? "base",
      timeout: Math.max(30, Math.round(cx.ttlSeconds ?? this.defaultTtlSeconds)),
      metadata,
      ...(this.config.allow_public_traffic !== undefined ? { network: { allowPublicTraffic: this.config.allow_public_traffic } } : {}),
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
      const sb = parseUpstreamJson<E2bSandbox>(res, {
        provider: "e2b",
        action: "create",
        resource: name,
        isWrite: true,
      });
      if (!sb || typeof sb !== "object" || typeof sb.sandboxID !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string sandboxID", {
          provider: "e2b",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      sb.metadata = { ...metadata, ...(sb.metadata ?? {}) };
      sb.state = sb.state ?? "running";
      this.rememberToken(sb);
      this.rememberAllocation(sb);
      await this.probeIfRunning(sb, name, cx.signal, "create");
      return {
        action: "create",
        resource: this.toResource(sb),
        repeated: res.header("idempotent-replayed") === "true",
        native: sanitizeSandboxForReceipt(sb),
      };
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "e2b",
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
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const sb = prev.operation.response as E2bSandbox;
      if (sb.sandboxID !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${sb.sandboxID}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      return { action: "delete", resource: this.toResource(sb), repeated: true, native: sanitizeSandboxForReceipt(sb) };
    }

    const owned = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).owned);
    let target = owned.find((sb) => sb.sandboxID === request.id || sandboxResourceId(sb) === request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox with ID ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    if (mapE2bState(target.state).kind === "running") {
      const fresh = await this.net.http(DEST_API, { method: "GET", path: this.apiPath(`/sandboxes/${encodeURIComponent(target.sandboxID)}`), signal: cx.signal });
      if (fresh.status === 200) {
        const live = parseUpstreamJson<E2bSandbox>(fresh, {
          provider: "e2b",
          action: "delete",
          resource: target.sandboxID,
          isWrite: false,
        });
        target = { ...target, ...live, metadata: { ...(target.metadata ?? {}), ...(live.metadata ?? {}) } };
      }
    }
    const targetName = sandboxForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapE2bState(target.state) });
    if (sandboxGeneration(target) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${sandboxGeneration(target)}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/sandboxes/${encodeURIComponent(target.sandboxID)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.envdTokens.delete(target.sandboxID);
      this.recentAllocations.forget(targetName, target.sandboxID);
      this.runningCache.delete(targetName);
      return { action: "delete", resource: this.toResource(target), repeated: res.header("idempotent-replayed") === "true", native: sanitizeSandboxForReceipt(target) };
    }
    throw mapUpstreamHttpError(res, {
      provider: "e2b",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const endpoint = action === "stop" ? "pause" : "resume";
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (!prev.operation.path.endsWith(`/${endpoint}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: E2bSandbox; changed: boolean };
      return { action, resource: this.toResource(payload.sandbox), changed: payload.changed, repeated: true, native: sanitizeSandboxForReceipt(payload.sandbox) };
    }

    const owned = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).owned);
    const found = await this.recentAllocations.findByName(owned, target.resource, cx.signal);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    const curState = mapE2bState(found!.state);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      if (action === "start") await this.probeIfRunning(found!, target.resource, cx.signal, "start");
      return { action, resource: this.toResource(found!), changed: false, repeated: false, native: sanitizeSandboxForReceipt(found!) };
    }

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(found!.sandboxID)}/${endpoint}`,
      json: action === "stop" ? { memory: true } : { timeout: this.defaultTtlSeconds },
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      if (action === "stop") this.runningCache.delete(target.resource);
      const wantState = action === "stop" ? "paused" : "running";
      let updated: E2bSandbox =
        res.body.byteLength > 0
          ? {
              ...found!,
              ...parseUpstreamJson<Partial<E2bSandbox>>(res, {
                provider: "e2b",
                action,
                resource: target.resource,
                isWrite: true,
              }),
              state: wantState,
            }
          : { ...found!, state: wantState, generation: (found!.generation ?? 1) + 1 };
      for (let attempt = 0; attempt < 15; attempt++) {
        const chk = await this.net.http(DEST_API, { method: "GET", path: this.apiPath(`/sandboxes/${encodeURIComponent(found!.sandboxID)}`), signal: cx.signal });
        if (chk.status === 200) {
          const live = parseUpstreamJson<E2bSandbox>(chk, {
            provider: "e2b",
            action,
            resource: target.resource,
            isWrite: true,
          });
          if ((live.state ?? "").toLowerCase() === wantState) {
            updated = { ...updated, ...live, metadata: { ...(updated.metadata ?? {}), ...(live.metadata ?? {}) } };
            break;
          }
        }
        await sleepAbortable(300, cx.signal);
      }
      this.rememberToken(updated);
      if (action === "start") await this.probeIfRunning(updated, target.resource, cx.signal, "start");
      return {
        action,
        resource: this.toResource(updated),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: sanitizeSandboxForReceipt(updated),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "e2b",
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

  private async execEnvd(
    sandboxID: string,
    accessToken: string | undefined,
    shellCmd: string,
    timeoutMs: number,
    signal?: AbortSignal,
    machineName?: string,
  ): Promise<{ exitCode: number; stdout: Buffer; stderr: Buffer }> {
    return this.execEnvdTransport(sandboxID, accessToken, shellCmd, Math.max(30_000, timeoutMs + 15_000), signal, machineName);
  }

  private async execEnvdTransport(
    sandboxID: string,
    accessToken: string | undefined,
    shellCmd: string,
    transportTimeoutMs: number,
    signal?: AbortSignal,
    machineName?: string,
  ): Promise<{ exitCode: number; stdout: Buffer; stderr: Buffer }> {
    const framed = encodeConnectFrame({ process: { cmd: "/bin/sh", args: ["-c", shellCmd], envs: {} }, stdin: false });
    const headers: Record<string, string> = {
      "Content-Type": "application/connect+json",
      "Connect-Protocol-Version": "1",
      "E2b-Sandbox-Id": sandboxID,
      "E2b-Sandbox-Port": ENVD_PORT,
      ...(accessToken ? { "X-Access-Token": accessToken } : {}),
    };
    const resource = machineName ?? sandboxID;
    let release: () => void;
    try {
      // The permit covers only the leaf envd call; callers never hold one across another exec.
      release = await this.execGuard.acquire(sandboxID, { signal, resource, action: "exec" });
    } catch (err) {
      // Saturation is a refusal; an abort while queued maps like any other transport error.
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_ENVD, {
        method: "POST",
        path: "/process.Process/Start",
        headers,
        body: framed,
        timeoutMs: transportTimeoutMs,
        signal,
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
        provider: "e2b",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (res.status !== 200) {
      const mapped = mapUpstreamHttpError(res, {
        provider: "e2b",
        action: "exec",
        resource,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) throw mapped;
      throw new OutcomeUnknown("exec", mapped.message);
    }
    const parsed = parseConnectProcessFrames(res.body);
    if (parsed.error) {
      throw new OutcomeUnknown("exec", `E2B envd stream error: ${parsed.error}`);
    }
    if (!parsed.ended || parsed.truncated) {
      throw new OutcomeUnknown(
        "exec",
        `E2B envd stream ended without a valid process end event (ended=${parsed.ended}, truncated=${parsed.truncated})`,
      );
    }
    const exitCode = requireExitStatus(parsed.rawExitCode, "e2b envd exec", { error: parsed.error });
    return { exitCode, stdout: parsed.stdout, stderr: parsed.stderr };
  }

  /** `GuestExec` over the envd ConnectRPC data plane: runs one `/bin/sh -c` command. */
  private guestExec(
    sandboxID: string,
    machineName: string,
    resolveToken: (signal?: AbortSignal) => Promise<string | undefined>,
  ): GuestExec {
    return async (command, opts) => {
      const ran = await this.execEnvdTransport(
        sandboxID,
        await resolveToken(opts.signal),
        command,
        opts.httpTimeoutMs ?? Math.max(30_000, opts.timeoutSeconds * 1000 + 15_000),
        opts.signal,
        machineName,
      );
      return { kind: "ran", exitCode: ran.exitCode, stdout: ran.stdout.toString("utf8"), stderr: ran.stderr.toString("utf8") };
    };
  }

  /**
   * Re-reads a sandbox's envd access token from the control plane, bypassing the cache.
   * A control-plane 401 or 403 is a real credential failure and is thrown as such. Any
   * other failed read (a transport error included) reports `answered: false`, or with
   * `strict` is thrown as retryable. An answered read with no token is an unsecured sandbox.
   */
  private async refreshEnvdToken(
    sandboxID: string,
    action: Action,
    signal: AbortSignal | undefined,
    strict: boolean,
  ): Promise<{ answered: boolean; token: string | undefined }> {
    this.envdTokens.delete(sandboxID);
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, { method: "GET", path: this.apiPath(`/sandboxes/${encodeURIComponent(sandboxID)}`), signal });
    } catch (err) {
      if (!strict) return { answered: false, token: undefined };
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, { provider: "e2b", action, resource: sandboxID, isWrite: false });
    }
    if (res.status !== 200) {
      if (!strict) return { answered: false, token: undefined };
      throw new OutcomeUnknown(action, `E2B GET /sandboxes/${sandboxID} returned HTTP ${res.status} while reading the envd access token`);
    }
    const sb = parseUpstreamJson<E2bSandbox>(res, { provider: "e2b", action, resource: sandboxID, isWrite: false });
    this.rememberToken(sb);
    return { answered: true, token: sb.envdAccessToken };
  }

  /**
   * Bounded `/bin/true` readiness probe before a verb reports `state=running`; a no-op for
   * any other state.
   *
   * A write answer can omit the envd token and a resume can rotate it, so the token is not
   * fixed up front. A missing token is read from the control plane before a probe, until the
   * control plane has answered once (an unsecured sandbox has none, and must not cost a read
   * per probe). An envd 401 then triggers one strict re-read: a new token is retried, while
   * an unchanged one, or a control-plane 401/403, is a real credential failure and ends the
   * wait at once.
   */
  private async probeIfRunning(
    sb: E2bSandbox,
    machineName: string,
    signal: AbortSignal | undefined,
    action: Action,
  ): Promise<void> {
    if (mapE2bState(sb.state).kind !== "running") return;
    const sandboxID = sb.sandboxID;
    let token = sb.envdAccessToken ?? this.envdTokens.get(sandboxID);
    let tokenRead = token !== undefined;
    const exec = this.guestExec(sandboxID, machineName, async () => token);
    await waitForExecReady({
      exec: async (command, opts) => {
        // Outside the envd-401 handling below: a credential refusal from this control-plane
        // read is final, and must not be mistaken for an envd 401 and read a second time.
        if (!tokenRead) {
          const read = await this.refreshEnvdToken(sandboxID, action, opts.signal, false);
          tokenRead = read.answered;
          token = read.token;
        }
        try {
          return await exec(command, opts);
        } catch (err) {
          if (!(err instanceof Refusal) || err.reason !== Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
          const fresh = (await this.refreshEnvdToken(sandboxID, action, opts.signal, true)).token;
          tokenRead = true;
          if (!fresh || fresh === token) throw err;
          token = fresh;
          throw new OutcomeUnknown(action, `envd access token for ${machineName} was refreshed; retrying the readiness probe`);
        }
      },
      resource: machineName,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    let cmd = buildGuestRunCommand(request);

    const resolveTarget = async (allowCache: boolean): Promise<{ sandboxID: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cachedId = this.runningCache.get(request.machine);
        if (cachedId) return { sandboxID: cachedId, fromCache: true };
      }
      const owned = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).owned);
      const found = await this.recentAllocations.findByName(owned, request.machine, cx.signal);
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      const state = mapE2bState(found.state);
      if (state.kind !== "running") {
        this.runningCache.delete(request.machine);
        return Ran.notRunning(state);
      }
      this.runningCache.set(request.machine, found.sandboxID);
      return { sandboxID: found.sandboxID, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { sandboxID, fromCache } = resolved;
    let token = await this.getEnvdToken(sandboxID, cx.signal);

    const wrapped = await wrapCommandWithStdin({
      command: cmd,
      stdin: request.stdin,
      inlineMaxBytes: INLINE_STDIN_MAX_BYTES,
      exec: this.guestExec(sandboxID, request.machine, async () => token),
      instanceId: this.instanceId,
      key: cx.key,
      resource: request.machine,
      label: "forge-e2b",
      signal: cx.signal,
      chunkBytes: STAGE_STDIN_CHUNK_BYTES,
      concurrency: Math.min(DEFAULT_STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
      upload: (path, bytes, signal) => uploadToEndpoint(this.net, "e2b", this.fileEndpoint(sandboxID, token, path), path, bytes, signal),
    });
    if (wrapped.kind === "not_running") return Ran.notRunning(wrapped.state);
    cmd = wrapped.command;

    let ran: { exitCode: number; stdout: Buffer; stderr: Buffer };
    try {
      ran = await this.execEnvd(sandboxID, token, cmd, request.timeoutMs, cx.signal, request.machine);
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        sandboxID = refreshed.sandboxID;
        token = await this.getEnvdToken(sandboxID, cx.signal);
        ran = await this.execEnvd(sandboxID, token, cmd, request.timeoutMs, cx.signal, request.machine);
      } else {
        throw err;
      }
    }
    if (ran.stdout.byteLength > 0) await output.stdout(ran.stdout);
    if (ran.stderr.byteLength > 0) await output.stderr(ran.stderr);
    return Ran.exited(ran.exitCode);
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; sandbox: E2bSandbox };
      const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(data.sandbox),
        repeated: true,
        native: { capture: scoped, sandbox: sanitizeSandboxForReceipt(data.sandbox) } as unknown as JsonValue,
      };
    }

    const owned = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).owned);
    const found = owned.find((sb) => sandboxForgeName(sb) === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapE2bState(found!.state) });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    let res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/sandboxes/${encodeURIComponent(found!.sandboxID)}/snapshots`,
      json: {},
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 400 || res.status === 409) {
      await this.apiHttp("checkpoint", { method: "POST", path: `/sandboxes/${encodeURIComponent(found!.sandboxID)}/resume`, json: { timeout: this.defaultTtlSeconds }, signal: cx.signal });
      res = await this.apiHttp("checkpoint", {
        method: "POST",
        path: `/sandboxes/${encodeURIComponent(found!.sandboxID)}/snapshots`,
        json: {},
        headers: { "Idempotency-Key": cx.key },
        timeoutMs: 120_000,
        signal: cx.signal,
      });
      await this.apiHttp("checkpoint", { method: "POST", path: `/sandboxes/${encodeURIComponent(found!.sandboxID)}/pause`, json: { memory: true }, signal: cx.signal }).catch(() => {});
    }

    if (res.status === 200 || res.status === 201) {
      const snapBody = parseUpstreamJson<{ snapshotID?: string }>(res, {
        provider: "e2b",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snapId = snapBody.snapshotID;
      if (!snapId) throw new OutcomeUnknown("checkpoint", "E2B returned no snapshotID");
      const scoped = scopeCapture(this.instanceId, snapId);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshotID: snapId } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "e2b",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const sb = prev.operation.response as E2bSandbox;
      return { action: "restore", capture: request.capture, resource: this.toResource(sb), repeated: true, native: sanitizeSandboxForReceipt(sb) };
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).owned);

    let targetName: string;
    let preserveId: string | undefined;

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const byKey = owned.find((sb) => readAttempt(sb.metadata) === cx.key);
      if (byKey) {
        this.inPlaceRestoreDeletes.delete(cx.key);
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(byKey),
          repeated: true,
          native: sanitizeSandboxForReceipt(byKey),
        };
      }
      const existing = owned.find((sb) => sandboxForgeName(sb) === targetName);
      if (!existing) {
        // Recover from a prior attempt that already deleted the target before POST /sandboxes failed.
        let priorDeletedId: string | undefined;
        const delOp = await orUnknown("restore", () => this.fetchOperation(`${cx.key}-del`, cx.signal));
        if (
          delOp.found &&
          delOp.source === "endpoint" &&
          delOp.operation.method === "DELETE" &&
          delOp.operation.status >= 200 &&
          delOp.operation.status < 300
        ) {
          const delSb =
            delOp.operation.response && typeof delOp.operation.response === "object"
              ? (delOp.operation.response as Partial<E2bSandbox>)
              : undefined;
          const pathMatch = /^\/sandboxes\/([^/?#]+)/.exec(delOp.operation.path);
          const candidateId =
            (typeof delSb?.sandboxID === "string" && delSb.sandboxID) ||
            (pathMatch?.[1] ? decodeURIComponent(pathMatch[1]) : undefined);
          if (candidateId && (!delSb?.metadata || sandboxForgeName(delSb as E2bSandbox) === targetName)) {
            priorDeletedId = candidateId;
          }
        }
        if (!priorDeletedId) {
          const memDel = this.inPlaceRestoreDeletes.get(cx.key);
          if (memDel && memDel.targetName === targetName) {
            priorDeletedId = memDel.sandboxID;
          }
        }
        if (!priorDeletedId) {
          admitRestoreInto(request.into, { kind: "unlisted" });
        }
        preserveId = priorDeletedId;
      } else {
        admitRestoreInto(request.into, { kind: "listed", state: mapE2bState(existing.state) });
        if (sandboxGeneration(existing) !== request.into.in_place.generation) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${sandboxGeneration(existing)}, not ${request.into.in_place.generation}`)
            .withAction("restore")
            .withResource(targetName);
        }
        const delRes = await this.apiHttp("restore", {
          method: "DELETE",
          path: `/sandboxes/${encodeURIComponent(existing.sandboxID)}`,
          headers: { "Idempotency-Key": `${cx.key}-del` },
          timeoutMs: 60_000,
          signal: cx.signal,
        });
        if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204 && delRes.status !== 404) {
          throw mapUpstreamHttpError(delRes, {
            provider: "e2b",
            action: "restore",
            resource: targetName,
            isWrite: true,
            bytesSent: true,
          });
        }
        const logicalId = sandboxResourceId(existing);
        this.envdTokens.delete(existing.sandboxID);
        this.inPlaceRestoreDeletes.set(cx.key, { targetName, sandboxID: logicalId });
        preserveId = logicalId;
      }
    } else {
      targetName = request.into.new.name;
      const byKey = owned.find((sb) => readAttempt(sb.metadata) === cx.key);
      if (byKey) {
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return { action: "restore", capture: request.capture, resource: this.toResource(byKey), repeated: true, native: sanitizeSandboxForReceipt(byKey) };
      }
      const existing = owned.find((sb) => sandboxForgeName(sb) === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapE2bState(existing.state) } : { kind: "unlisted" });
    }

    const metadata = this.resolveMetadata(cx, targetName);
    if (preserveId && "in_place" in request.into) {
      metadata[SW_RESOURCE_ID_META] = preserveId;
      metadata[SW_GENERATION_META] = String(request.into.in_place.generation + 1);
    }
    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/sandboxes",
      json: {
        templateID: rawSnapId,
        ...(preserveId && this.operationsLedgerEnabled ? { preserveId } : {}),
        timeout: Math.max(60, Math.round(cx.ttlSeconds ?? this.defaultTtlSeconds)),
        metadata,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const sb = parseUpstreamJson<E2bSandbox>(res, {
        provider: "e2b",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      if (!sb || typeof sb !== "object" || typeof sb.sandboxID !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string sandboxID", {
          provider: "e2b",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      sb.metadata = { ...metadata, ...(sb.metadata ?? {}) };
      if (!preserveId) sb.state = sb.state ?? "running";
      this.rememberToken(sb);
      this.inPlaceRestoreDeletes.delete(cx.key);
      if (!preserveId) this.rememberAllocation(sb);
      // An in-place restore reports running too, so it is probed like a restore into a new name.
      await this.probeIfRunning(sb, targetName, cx.signal, "restore");
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(sb),
        repeated: res.header("idempotent-replayed") === "true",
        native: sanitizeSandboxForReceipt(sb),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "e2b",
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
    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/templates/${encodeURIComponent(rawSnapId.split(":")[0]!)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      return { action: "retire", capture: ref.capture, resource, repeated: res.header("idempotent-replayed") === "true", native: { snapshotID: ref.capture } };
    }
    throw mapUpstreamHttpError(res, {
      provider: "e2b",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<E2bInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read E2B operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`E2B holds no command replay record for key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) return FoundResult.absent(`E2B at revision ${opRes.revision} holds no write under key ${cx.key}`);
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`E2B refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`E2B refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }
    switch (attempted.verb) {
      case "allocate":
      case "delete": {
        const sb = op.response as E2bSandbox;
        return FoundResult.completedAllocated({ action: attempted.verb === "allocate" ? "create" : "delete", resource: this.toResource(sb), repeated: true, native: sanitizeSandboxForReceipt(sb) });
      }
      case "start":
      case "stop": {
        const d = op.response as { sandbox: E2bSandbox; changed: boolean };
        return FoundResult.completedMoved({ action: attempted.verb, resource: this.toResource(d.sandbox), changed: d.changed, repeated: true, native: sanitizeSandboxForReceipt(d.sandbox) });
      }
      case "capture": {
        const d = op.response as { capture: string; sandbox: E2bSandbox };
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: d.capture.includes("::") ? d.capture : scopeCapture(this.instanceId, d.capture),
          resource: this.toResource(d.sandbox),
          repeated: true,
          native: sanitizeSandboxForReceipt(d.sandbox),
        });
      }
      case "restore": {
        const sb = op.response as E2bSandbox;
        return FoundResult.completedCaptured({ action: "restore", capture: attempted.request.capture, resource: this.toResource(sb), repeated: true, native: sanitizeSandboxForReceipt(sb) });
      }
      case "retire":
        return FoundResult.completedCaptured({ action: "retire", capture: attempted.request.capture, resource: this.fallbackResource(attempted.request.resource), repeated: true, native: op.response as JsonValue });
      case "run":
        return FoundResult.unknown(`E2B command under key ${cx.key} is not replayed from lookup`);
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let runningCount = 0;
    try {
      runningCount = (await this.listSandboxes(cx.signal)).runningCount;
    } catch {
      // Static rate card fallback.
    }
    const concurrencyLimit = this.config.max_concurrent_sandboxes ?? 20;
    const allTiers: PriceTier[] = E2B_TIERS.map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: t.rate,
      stopped_usd_per_day: 0,
      available: true,
    }));
    const pinned = allTiers.filter((t) => t.size === (this.config.template ?? "base"));
    const notesParts: string[] = [];
    if (this.config.template) notesParts.push(`from ${this.config.template}`);
    if (this.config.timeout_seconds) notesParts.push(`ttl ${Math.round(this.config.timeout_seconds / 60)}m`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "e2b" });
    if (bench) notesParts.push(bench);
    notesParts.push("E2B PAYG ($0.0504/vCPU-h + $0.0162/GiB-h; $0/h paused RAM+disk hibernation; Hobby $100 credit)");

    const region = this.config.region?.trim() || undefined;
    return {
      currency: "USD",
      billing_model: "payg",
      source: "provider_default",
      as_of: "2026-11-25",
      observed_at: cx.clock.now().toISOString(),
      tiers: pinned.length > 0 ? pinned : allTiers,
      data_locality: { ...(region ? { region } : {}), residency: inferResidencyFromRegion(region) ?? "us", jurisdiction: "us_entity" },
      quotas: {
        active_sandboxes: {
          used: runningCount,
          limit: concurrencyLimit,
          remaining: Math.max(0, concurrencyLimit - runningCount),
        },
        can_start: runningCount < concurrencyLimit,
      },
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listSandboxes(cx.signal);
    const found = await this.recentAllocations.findByName(owned, machine, cx.signal);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    const tok = found.trafficAccessToken ?? this.trafficTokens.get(found.sandboxID);
    return {
      url: `https://${port}-${found.sandboxID}.${found.domain || this.effectiveDomain}`,
      token_protected: Boolean(tok),
      headers: tok ? { "e2b-traffic-access-token": tok } : {},
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    const apiHost = (() => {
      try {
        return new URL(this.effectiveApiBase).host;
      } catch {
        return this.effectiveApiBase;
      }
    })();
    const customHint =
      this.config.api_base?.trim() && this.effectiveApiBase !== this.apiBase
        ? ` Also ensure SW_E2B_API_BASE=${this.effectiveApiBase} is set for sw-broker.`
        : "";
    return checkApiReadiness(
      "e2b",
      step,
      async () => {
        const { total } = await this.listSandboxes();
        return `E2B API (${apiHost}) reachable (${total} sandboxes visible)`;
      },
      `Set E2B_API_KEY in ~/.config/somewhere/secrets.env and verify ${apiHost} reachability.${customHint}`,
    );
  }
}

export function createE2bProvider(options?: E2bProviderOptions): ComputeProviderApp<E2bConfig, E2bInstance> {
  const { apiBase, envdBase } = resolveE2bEndpoints(options);
  const { apiBase: _apiBase, envdBase: _envdBase, ...runtimeOptions } = options ?? {};

  return defineComputeProvider<E2bConfig, E2bInstance>({
    kind: "e2b",
    package: { bundle: "sw-kind-e2b", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        template: { type: "string", minLength: 1 },
        region: { type: "string", minLength: 1 },
        timeout_seconds: { type: "integer", minimum: 30, maximum: 86400 },
        allow_public_traffic: { type: "boolean" },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 512, maximum: 8192 },
        max_concurrent_sandboxes: { type: "integer", minimum: 1, maximum: 10000 },
        benchmark_history_path: { type: "string", minLength: 1 },
        api_base: { type: "string", minLength: 1 },
        envd_domain: { type: "string", minLength: 1 },
        domain: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 8192, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [
        { kind: "https", name: DEST_API, base: apiBase, account: "E2B_API_KEY", credential: { kind: "header", name: "X-API-Key" } },
        { kind: "https", name: DEST_ENVD, base: envdBase, account: "E2B_API_KEY", credential: { kind: "header", name: "X-API-Key" } },
      ],
      ready: ["api"],
      economics: true,
      fileTransfer: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
    },
    configure(config, setup) {
      return new E2bInstance(setup.instance, config ?? {}, setup.net, apiBase, runtimeOptions, envdBase);
    },
  });
}
