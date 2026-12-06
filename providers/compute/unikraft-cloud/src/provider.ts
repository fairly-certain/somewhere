/**
 * Somewhere compute provider for Unikraft Cloud microVMs (`api.<metro>.unikraft.cloud`),
 * matching `@unikraft/cloud@0.3.0` and `@unikraft/cloud-plugin-sandbox-api`.
 *
 * All outbound traffic travels through `sw-broker` over a single static HTTPS destination
 * (`unikraft-api`) authenticated with `Authorization: Bearer <UKC_TOKEN>`.
 */
import { createHash } from "node:crypto";
import { posix } from "node:path";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  cleanMetadata,
  constraintsRefuse,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  defaultLookupByAttempt,
  defineComputeProvider,
  EventualConsistencyCache,
  ExecConcurrencyGuard,
  fetchOperationState,
  fetchWithEtag,
  FoundResult,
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
  State,
  SW_META_INSTANCE,
  unscopeCaptureOrRefuse,
  verbStartsFrom,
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
  type DataResidency,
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

export const DEFAULT_UNIKRAFT_METRO = "fra";
export const DEFAULT_UNIKRAFT_API_BASE = "https://api.fra.unikraft.cloud";
export const DEST_UNIKRAFT_API = "unikraft-api";

export const DEFAULT_UNIKRAFT_IMAGE = "debian-slim:latest";
export const DEFAULT_UNIKRAFT_PLUGIN_NAME = "sandbox";
export const DEFAULT_UNIKRAFT_PLUGIN_IMAGE = "plugins/sandbox:latest";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_RESTORE_ATTEMPT_META = "sw.restore_attempt";
const SW_FORGE_META_ENV = "SW_FORGE_META";
const DEFAULT_MEMORY_MIB = 2048;
const DEFAULT_VCPUS = 1;
const MAX_MEMORY_MIB = 16384;
const GUEST_HOME = "/root";
const MAX_WAIT_SLICE_S = 55;
const STDIN_CHUNK_BYTES = 128 * 1024;
const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Platform per-item error code for "no such resource" (from `@unikraft/cloud` response.js). */
const UKC_ERR_NO_SUCH_RESOURCE = 8;

export interface UnikraftCloudConfig {
  /** Unikraft Cloud metro (e.g. `fra`, `dal`, `sin`, `was`, `sfo`, `lon`, or legacy `fra0`). */
  metro?: string;
  from?: string;
  image?: string;
  plugin_image?: string;
  plugin_name?: string;
  memory_mib?: number;
  vcpus?: number;
  plan?: "payg" | "included_pool";
  scale_to_zero?: boolean;
  expose_ports?: number[];
  max_memory_mib?: number;
  max_instances?: number;
  benchmark_history_path?: string;
}

export interface UnikraftCloudProviderOptions extends OperationsLedgerOptions {
  base?: string;
  apiBase?: string;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  lifecycleSettleTimeoutMs?: number;
  lifecyclePollMs?: number;
}

export interface UnikraftDomain {
  fqdn?: string;
}

export interface UnikraftServiceGroup {
  uuid?: string;
  name?: string;
  domains?: UnikraftDomain[];
}

export interface UnikraftPluginAttachment {
  name: string;
  image?: string;
}

export interface UnikraftInstanceRecord {
  status?: string;
  message?: string;
  error?: number;
  uuid: string;
  name: string;
  state?: string;
  image?: string;
  memory_mb?: number;
  vcpus?: number;
  env?: Record<string, string>;
  annotations?: Record<string, string>;
  tags?: string[];
  plugins?: UnikraftPluginAttachment[];
  scale_to_zero?: { policy?: string; cooldown_time_ms?: number };
  service_group?: UnikraftServiceGroup;
  created_at?: string;
}

export interface UnikraftCheckpointRecord {
  status?: string;
  message?: string;
  error?: number;
  uuid: string;
  name?: string;
  state?: string;
  created_at?: string;
}

export interface UnikraftEnvelope<TData> {
  status?: string;
  message?: string;
  data?: TData;
  errors?: Array<{ status?: number; message?: string }>;
  op_time_us?: number;
}

interface UnikraftOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface UnikraftPluginCommandLogsData {
  stdout: string;
  stderr: string;
  stdout_avail?: number;
  stderr_avail?: number;
  stdout_available?: number;
  stderr_available?: number;
  stdout_first?: number;
  stderr_first?: number;
}

export interface UnikraftPluginRunCommandData {
  uuid: string;
  cmdline?: string | string[];
  cwd?: string | null;
  env?: Record<string, string> | null;
  pty?: boolean;
  duration_ms?: number | null;
  exitcode?: number | null;
  capped?: boolean;
  logs?: UnikraftPluginCommandLogsData;
}

export const UNIKRAFT_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "1vcpu-256mb", vcpu: 1, memory_mib: 256, rate: 0.008 },
  { size: "1vcpu-512mb", vcpu: 1, memory_mib: 512, rate: 0.015 },
  { size: "2vcpu-1gb", vcpu: 2, memory_mib: 1024, rate: 0.03 },
  { size: "2vcpu-2gb", vcpu: 2, memory_mib: 2048, rate: 0.06 },
  { size: "4vcpu-4gb", vcpu: 4, memory_mib: 4096, rate: 0.12 },
];

export function validateUnikraftBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `invalid Unikraft Cloud base URL: ${trimmed}`);
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && isLoopbackUrl(trimmed);
  if (!isHttps && !isLoopbackHttp) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Unikraft Cloud base URL must use https:// (http:// is allowed only for loopback): ${trimmed}`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      "Unikraft Cloud base URL must not contain embedded credentials",
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      "Unikraft Cloud base URL must not contain a query string or fragment",
    );
  }
  // Drop trailing slashes and any trailing `/v1` segment so `/v1/...` routes never become `/v1/v1/...`.
  const noTrail = trimmed.replace(/\/+$/, "");
  return noTrail.endsWith("/v1") ? noTrail.slice(0, -3) : noTrail;
}

export function extractUnikraftMetro(rawUrl: string | undefined): string | undefined {
  if (!rawUrl) return undefined;
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    const match = /^api\.([a-z]{3}[0-9]*)\.unikraft\.cloud$/.exec(host);
    return match?.[1];
  } catch {
    return undefined;
  }
}

export function resolveUnikraftEndpoint(
  options?: { base?: string; apiBase?: string },
  env: Record<string, string | undefined> = process.env,
): { base: string; manifestMetro: string | undefined } {
  const raw =
    options?.base?.trim() ||
    options?.apiBase?.trim() ||
    env.SW_UNIKRAFT_API_BASE?.trim() ||
    DEFAULT_UNIKRAFT_API_BASE;
  const base = validateUnikraftBaseUrl(raw);
  return { base, manifestMetro: extractUnikraftMetro(base) };
}

export function inferUnikraftResidency(metro: string): DataResidency {
  const m = metro.toLowerCase();
  if (m.startsWith("fra") || m.startsWith("lon") || m.startsWith("ams") || m.startsWith("cdg")) {
    return "eu";
  }
  if (m.startsWith("sin") || m.startsWith("nrt") || m.startsWith("syd") || m.startsWith("hnd")) {
    return "ap";
  }
  return "us";
}

export function mapUnikraftState(raw?: string): MachineState {
  const trimmed = raw?.trim();
  if (!trimmed) return State.moving("unknown");
  const s = trimmed.toLowerCase();
  if (s === "running") return State.running();
  if (s === "stopped" || s === "standby") return State.stopped();
  if (s === "starting" || s === "draining" || s === "stopping" || s === "suspending") {
    return State.moving(trimmed);
  }
  if (s === "error" || s === "failed" || s === "crashed" || s === "deleted") {
    return State.broken(trimmed);
  }
  return State.moving(trimmed);
}

export function unikraftInstanceName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned.length > 0 ? cleaned : "ukc";
  if (base.length <= 63) return base;
  const suffix = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `${base.slice(0, 54).replace(/-+$/, "")}-${suffix}`;
}

export function unikraftCheckpointNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 24);
  return `sw-ukc-${digest}`;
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
  if (dir !== GUEST_HOME && !dir.startsWith(`${GUEST_HOME}/`)) {
    throw new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `working directory ${dir} escapes ${GUEST_HOME}`,
    )
      .withAction("exec")
      .withResource(resource);
  }
  return dir;
}

/** Extracts Forge metadata from `inst.annotations` and/or `inst.env` (`SW_FORGE_META`, `SW_META_*`). */
export function extractUnikraftMetadata(inst: UnikraftInstanceRecord): Record<string, string> {
  const merged: Record<string, string> = {};
  const rawEnvMeta = inst.env?.[SW_FORGE_META_ENV];
  if (typeof rawEnvMeta === "string" && rawEnvMeta.length > 0) {
    try {
      const parsed = JSON.parse(rawEnvMeta) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          if (typeof v === "string") merged[k] = v;
        }
      }
    } catch {
      // Ignore malformed env metadata blob.
    }
  }
  const envMap: Array<[string, string]> = [
    ["SW_META_NAME", NAME_META],
    ["SW_META_INSTANCE", SW_META_INSTANCE],
    ["SW_META_ATTEMPT", "sw.attempt"],
    ["SW_META_RESOURCE_ID", SW_RESOURCE_ID_META],
    ["SW_META_GENERATION", SW_GENERATION_META],
    ["SW_META_RESTORE_ATTEMPT", SW_RESTORE_ATTEMPT_META],
  ];
  for (const [envKey, metaKey] of envMap) {
    const val = inst.env?.[envKey];
    if (typeof val === "string" && val.length > 0 && !merged[metaKey]) {
      merged[metaKey] = val;
    }
  }
  if (inst.annotations) {
    for (const [k, v] of Object.entries(inst.annotations)) {
      if (typeof v === "string") merged[k] = v;
    }
  }
  return merged;
}

function buildMetaEnv(metadata: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {
    [SW_FORGE_META_ENV]: JSON.stringify(metadata),
  };
  if (metadata[NAME_META]) env.SW_META_NAME = metadata[NAME_META];
  if (metadata[SW_META_INSTANCE]) env.SW_META_INSTANCE = metadata[SW_META_INSTANCE];
  if (metadata["sw.attempt"]) env.SW_META_ATTEMPT = metadata["sw.attempt"];
  if (metadata[SW_RESOURCE_ID_META]) env.SW_META_RESOURCE_ID = metadata[SW_RESOURCE_ID_META];
  if (metadata[SW_GENERATION_META]) env.SW_META_GENERATION = metadata[SW_GENERATION_META];
  if (metadata[SW_RESTORE_ATTEMPT_META]) env.SW_META_RESTORE_ATTEMPT = metadata[SW_RESTORE_ATTEMPT_META];
  return env;
}

function instanceForgeName(inst: UnikraftInstanceRecord): string {
  return extractUnikraftMetadata(inst)[NAME_META] || inst.name || inst.uuid;
}

function instanceResourceId(inst: UnikraftInstanceRecord): string {
  return extractUnikraftMetadata(inst)[SW_RESOURCE_ID_META] || inst.uuid;
}

function instanceGeneration(inst: UnikraftInstanceRecord): number {
  const parsed = Number(extractUnikraftMetadata(inst)[SW_GENERATION_META] ?? 0);
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : 1;
}

export function instancePreviewUrl(inst: UnikraftInstanceRecord): string | undefined {
  const fqdn = inst.service_group?.domains?.[0]?.fqdn?.trim();
  if (!fqdn) return undefined;
  return fqdn.includes("://") ? fqdn.replace(/\/+$/, "") : `https://${fqdn.replace(/\/+$/, "")}`;
}

function instanceToResource(
  inst: UnikraftInstanceRecord,
  defaultMemMiB = DEFAULT_MEMORY_MIB,
): Resource {
  const state = mapUnikraftState(inst.state);
  const meta = cleanMetadata(extractUnikraftMetadata(inst));
  const previewUrl = instancePreviewUrl(inst);
  return {
    id: instanceResourceId(inst),
    name: instanceForgeName(inst),
    external_id: inst.uuid,
    generation: instanceGeneration(inst),
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: inst.memory_mb ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(previewUrl && state.kind === "running" ? { address: previewUrl } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function nativeInstance(inst: UnikraftInstanceRecord): JsonValue {
  return {
    uuid: inst.uuid,
    name: inst.name,
    ...(inst.state ? { state: inst.state } : {}),
    ...(inst.image ? { image: inst.image } : {}),
    ...(inst.memory_mb !== undefined ? { memory_mb: inst.memory_mb } : {}),
    ...(inst.vcpus !== undefined ? { vcpus: inst.vcpus } : {}),
    generation: instanceGeneration(inst),
    ...(inst.service_group?.domains?.[0]?.fqdn
      ? { fqdn: inst.service_group.domains[0].fqdn }
      : {}),
  };
}

function decodeBase64Bytes(b64: unknown): Uint8Array {
  if (typeof b64 !== "string" || b64.length === 0) return new Uint8Array(0);
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function classifyCheckpointState(raw?: string): "ready" | "pending" | "failed" {
  const lower = (raw ?? "").trim().toLowerCase();
  if (lower === "checkpoint" || lower === "ready" || lower === "stopped" || lower === "available") {
    return "ready";
  }
  if (
    lower === "error" ||
    lower === "errored" ||
    lower === "failed" ||
    lower === "broken" ||
    lower === "deleted"
  ) {
    return "failed";
  }
  return "pending";
}

function unikraftForkResourceId(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0fork\0${key}`).digest("hex").slice(0, 24);
  return `ukc-res-${digest}`;
}

function firstEntryFailure(data: unknown): { message?: string; error?: number } | undefined {
  if (!data || typeof data !== "object") return undefined;
  for (const val of Object.values(data as Record<string, unknown>)) {
    if (!Array.isArray(val)) continue;
    for (const item of val) {
      if (item && typeof item === "object") {
        const rec = item as { status?: unknown; error?: unknown; message?: unknown };
        if (rec.status === "error" || (typeof rec.error === "number" && rec.error !== 0)) {
          return {
            message: typeof rec.message === "string" ? rec.message : undefined,
            error: typeof rec.error === "number" ? rec.error : undefined,
          };
        }
      }
    }
  }
  return undefined;
}

class UnikraftCloudInstance implements ComputeInstance {
  private readonly metro: string;
  private readonly pluginName: string;
  private readonly pluginImage: string;
  private readonly operationsLedgerEnabled: boolean;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly lifecycleSettleTimeoutMs: number;
  private readonly lifecyclePollMs: number;
  private readonly recentAllocations: EventualConsistencyCache<
    UnikraftInstanceRecord,
    AbortSignal | undefined
  >;
  private readonly runningCache = new Map<string, string>();
  private lastGeneration = 0;

  constructor(
    private readonly instanceId: string,
    private readonly config: UnikraftCloudConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    manifestMetro: string | undefined,
    runtimeOptions?: Omit<UnikraftCloudProviderOptions, "base" | "apiBase">,
  ) {
    const configuredMetro = config.metro?.trim().toLowerCase();
    if (configuredMetro && !/^[a-z]{3}[0-9]*$/.test(configuredMetro)) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `invalid Unikraft Cloud metro '${configuredMetro}' (expected e.g. fra, dal, sin, was, sfo, lon, or fra0)`,
      );
    }
    if (configuredMetro && manifestMetro && configuredMetro !== manifestMetro) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `unikraft-cloud metro '${configuredMetro}' does not match broker destination '${apiBase}'; set SW_UNIKRAFT_API_BASE=https://api.${configuredMetro}.unikraft.cloud so brokered API traffic routes to the configured metro`,
      );
    }
    this.metro = configuredMetro ?? manifestMetro ?? DEFAULT_UNIKRAFT_METRO;
    this.pluginName = config.plugin_name?.trim() || DEFAULT_UNIKRAFT_PLUGIN_NAME;
    this.pluginImage = config.plugin_image?.trim() || DEFAULT_UNIKRAFT_PLUGIN_IMAGE;
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtimeOptions);
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Unikraft Cloud",
      instanceId: this.instanceId,
      maxGlobal: runtimeOptions?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox:
        runtimeOptions?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtimeOptions?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.guestExecReadyTimeoutMs =
      runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs =
      runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.lifecycleSettleTimeoutMs = runtimeOptions?.lifecycleSettleTimeoutMs ?? 60_000;
    this.lifecyclePollMs = runtimeOptions?.lifecyclePollMs ?? 200;

    this.recentAllocations = new EventualConsistencyCache<
      UnikraftInstanceRecord,
      AbortSignal | undefined
    >({
      idOf: (inst) => inst.uuid,
      nameOf: (inst) => instanceForgeName(inst),
      labelsOf: (inst) => extractUnikraftMetadata(inst),
      withLabels: (inst, labels) => ({
        ...inst,
        annotations: labels,
        env: { ...(inst.env ?? {}), ...buildMetaEnv(labels) },
      }),
      nameLabel: NAME_META,
      ttlMs: 30_000,
      accept: (inst) => {
        const metaInst = readForgeMeta(extractUnikraftMetadata(inst), SW_META_INSTANCE);
        return !(metaInst && metaInst !== this.instanceId);
      },
      fetchById: async (uuid, signal) => {
        const res = await this.net.http(DEST_UNIKRAFT_API, {
          method: "GET",
          path: `/v1/instances/${encodeURIComponent(uuid)}?details=true`,
          signal,
        });
        if (res.status === 404) return undefined;
        if (res.status !== 200) {
          throw mapUpstreamHttpError(res, {
            provider: "unikraft-cloud",
            action: "inventory",
            resource: uuid,
            isWrite: false,
          });
        }
        try {
          const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
            res,
            "inventory",
            uuid,
            false,
          );
          return env.data?.instances?.[0];
        } catch (err) {
          if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
            return undefined;
          }
          throw err;
        }
      },
    });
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

  private toResource(inst: UnikraftInstanceRecord): Resource {
    return instanceToResource(inst, this.defaultMemoryMiB());
  }

  private rememberAllocation(inst: UnikraftInstanceRecord): void {
    const meta = { [SW_META_INSTANCE]: this.instanceId, ...extractUnikraftMetadata(inst) };
    this.recentAllocations.remember({
      ...inst,
      annotations: meta,
      env: { ...(inst.env ?? {}), ...buildMetaEnv(meta) },
    });
  }

  private resolveMetadata(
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
      const res = await this.net.http(DEST_UNIKRAFT_API, { timeoutMs: 30_000, ...opts });
      if (res.status === 401) {
        throw mapUpstreamHttpError(res, { provider: "unikraft-cloud", action, isWrite });
      }
      return res;
    });
  }

  private parseEnvelope<TData>(
    res: HttpResponse,
    action: string,
    resource: string | undefined,
    isWrite: boolean,
  ): UnikraftEnvelope<TData> {
    const parsed = parseUpstreamJson<unknown>(res, {
      provider: "unikraft-cloud",
      action,
      resource,
      isWrite,
    });
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw invalidUpstreamEnvelope(res, "{ status: 'success', data } envelope", {
        provider: "unikraft-cloud",
        action,
        resource,
        isWrite,
      });
    }
    const env = parsed as UnikraftEnvelope<TData>;
    const topErr = env.errors?.[0];
    const itemErr = firstEntryFailure(env.data);

    if (env.status !== "success" || topErr !== undefined || itemErr !== undefined) {
      const errCode = itemErr?.error;
      const errMsg = itemErr?.message ?? topErr?.message ?? env.message ?? `unexpected status=${String(env.status)}`;
      if (errCode === UKC_ERR_NO_SUCH_RESOURCE || topErr?.status === 404) {
        const ref = new Refusal(
          Reason.SW_PROVIDER_TARGET_ABSENT,
          `Unikraft Cloud ${action}: ${errMsg}`,
        ).withAction(action);
        throw resource ? ref.withResource(resource) : ref;
      }
      if (env.status !== "success" && env.status !== "error" && env.status !== "partial_success") {
        throw invalidUpstreamEnvelope(res, "{ status: 'success', data } envelope", {
          provider: "unikraft-cloud",
          action,
          resource,
          isWrite,
        });
      }
      const ref = new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Unikraft Cloud ${action} failed: ${errMsg}`,
      ).withAction(action);
      throw resource ? ref.withResource(resource) : ref;
    }
    return env;
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<UnikraftOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_UNIKRAFT_API,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Unikraft Cloud rejected UKC_TOKEN (HTTP 401)",
        signal,
      },
    });
  }

  private async getInstance(
    uuid: string,
    action: string,
    resource: string,
    isWrite: boolean,
    signal?: AbortSignal,
  ): Promise<UnikraftInstanceRecord | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v1/instances/${encodeURIComponent(uuid)}?details=true`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "unikraft-cloud",
        action,
        resource,
        isWrite,
      });
    }
    try {
      const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
        res,
        action,
        resource,
        isWrite,
      );
      return env.data?.instances?.[0];
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
        return undefined;
      }
      throw err;
    }
  }

  private async waitInstanceState(
    uuid: string,
    desired: "running" | "stopped",
    action: Action,
    resource: string,
    initial: UnikraftInstanceRecord | undefined,
    signal?: AbortSignal,
  ): Promise<UnikraftInstanceRecord> {
    let latest = initial;
    if (latest && mapUnikraftState(latest.state).kind === desired) {
      return latest;
    }
    const deadline = Date.now() + this.lifecycleSettleTimeoutMs;
    while (true) {
      const live = await this.getInstance(uuid, action, resource, true, signal);
      if (live) {
        latest = {
          ...latest,
          ...live,
          annotations: { ...(latest ? extractUnikraftMetadata(latest) : {}), ...extractUnikraftMetadata(live) },
        };
        const st = mapUnikraftState(latest.state);
        if (st.kind === desired) return latest;
        if (st.kind === "broken") {
          throw new OutcomeUnknown(
            action,
            `Unikraft Cloud instance ${resource} entered ${latest.state ?? "broken"} while waiting for ${desired}`,
          );
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new OutcomeUnknown(
          action,
          `Unikraft Cloud instance ${resource} did not reach ${desired} (state=${latest?.state ?? "unknown"}) within ${this.lifecycleSettleTimeoutMs}ms`,
        );
      }
      try {
        await sleepAbortable(Math.min(this.lifecyclePollMs, remaining), signal);
      } catch {
        throw new OutcomeUnknown(action, `aborted waiting for Unikraft Cloud instance ${resource}`);
      }
    }
  }

  private async listInstances(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{
    owned: UnikraftInstanceRecord[];
    all: UnikraftInstanceRecord[];
    etag?: string;
    notModified?: boolean;
  }> {
    const res = await fetchWithEtag(this.net, DEST_UNIKRAFT_API, {
      method: "GET",
      path: "/v1/instances?details=true",
      ifNoneMatch,
      signal,
    });
    if (res.notModified) {
      return { owned: [], all: [], etag: res.etag, notModified: true };
    }
    if (res.status === 401 || res.status === 403 || res.status !== 200) {
      throw mapUpstreamHttpError(res.response, {
        provider: "unikraft-cloud",
        action: "inventory",
        isWrite: false,
      });
    }
    const env = this.parseEnvelope<{ instances?: unknown }>(res.response, "inventory", undefined, false);
    if (!env.data || !Array.isArray(env.data.instances)) {
      throw invalidUpstreamEnvelope(res.response, "{ status: 'success', data: { instances: [...] } }", {
        provider: "unikraft-cloud",
        action: "inventory",
        isWrite: false,
      });
    }
    const all = env.data.instances as UnikraftInstanceRecord[];
    const owned = all.filter((inst) =>
      isOwnedMachine(
        {
          name: instanceForgeName(inst),
          id: instanceResourceId(inst),
          metadata: extractUnikraftMetadata(inst),
        },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    return { owned, all, etag: res.etag };
  }

  private async listCheckpoints(signal?: AbortSignal): Promise<UnikraftCheckpointRecord[]> {
    const res = await this.apiHttp("checkpoint", {
      method: "GET",
      path: "/v1/instances/checkpoints?details=true",
      signal,
    });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "unikraft-cloud",
        action: "checkpoint",
        isWrite: false,
      });
    }
    const env = this.parseEnvelope<{ instances?: UnikraftCheckpointRecord[] }>(
      res,
      "checkpoint",
      undefined,
      false,
    );
    return env.data?.instances ?? [];
  }

  private async getCheckpoint(
    checkpointUuid: string,
    action: Action,
    resource: string,
    isWrite: boolean,
    signal?: AbortSignal,
  ): Promise<UnikraftCheckpointRecord | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v1/instances/checkpoints/${encodeURIComponent(checkpointUuid)}?details=true`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "unikraft-cloud",
        action,
        resource,
        isWrite,
      });
    }
    try {
      const env = this.parseEnvelope<{ instances?: UnikraftCheckpointRecord[] }>(
        res,
        action,
        resource,
        isWrite,
      );
      return env.data?.instances?.[0];
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
        return undefined;
      }
      throw err;
    }
  }

  private async waitCheckpointReady(
    initial: UnikraftCheckpointRecord,
    resource: string,
    signal?: AbortSignal,
  ): Promise<UnikraftCheckpointRecord> {
    let latest = initial;
    const initialStatus = classifyCheckpointState(latest.state);
    if (initialStatus === "ready") return latest;
    if (initialStatus === "failed") {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Unikraft Cloud checkpoint ${latest.uuid} entered ${latest.state}`,
      )
        .withAction("checkpoint")
        .withResource(resource);
    }

    const deadline = Date.now() + this.lifecycleSettleTimeoutMs;
    while (true) {
      const live = await this.getCheckpoint(latest.uuid, "checkpoint", resource, true, signal);
      if (live) {
        latest = live;
        const liveStatus = classifyCheckpointState(latest.state);
        if (liveStatus === "ready") return latest;
        if (liveStatus === "failed") {
          throw new Refusal(
            Reason.SW_PROVIDER_FAILED,
            `Unikraft Cloud checkpoint ${latest.uuid} entered ${latest.state}`,
          )
            .withAction("checkpoint")
            .withResource(resource);
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new OutcomeUnknown(
          "checkpoint",
          `Unikraft Cloud checkpoint ${latest.uuid} did not settle (state=${latest.state ?? "unknown"}) within ${this.lifecycleSettleTimeoutMs}ms`,
        );
      }
      try {
        await sleepAbortable(Math.min(this.lifecyclePollMs, remaining), signal);
      } catch {
        throw new OutcomeUnknown("checkpoint", `aborted waiting for Unikraft Cloud checkpoint ${latest.uuid}`);
      }
    }
  }

  // ---- Identity & inventory ------------------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DEST_UNIKRAFT_API, {
        method: "GET",
        path: "/v1/users/quotas",
        timeoutMs: 10_000,
        signal: cx.signal,
      });
      if (res.status === 200) {
        const env = this.parseEnvelope<{ quotas?: Array<{ uuid?: string; account_id?: string }> }>(
          res,
          "inventory",
          undefined,
          false,
        );
        const first = env.data?.quotas?.[0];
        const id = first?.account_id?.trim() || first?.uuid?.trim();
        if (id) return { kind: "unikraft-cloud", accountId: `${id}@${this.metro}` };
      }
    } catch {
      // Optional endpoint.
    }
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified } = await this.listInstances(cx.signal, query.if_none_match);
      if (notModified) {
        return {
          resources: [],
          coverage: [{ scope: "inventory", status: "checked", complete: true }],
          ...(etag ? { etag } : {}),
          not_modified: true,
        };
      }
      // Deduplicate by logical resource ID in case an interrupted in-place restore temporarily left an older copy.
      const deduped = new Map<string, UnikraftInstanceRecord>();
      for (const inst of owned) {
        const resId = instanceResourceId(inst);
        const prev = deduped.get(resId);
        if (!prev || instanceGeneration(inst) > instanceGeneration(prev)) {
          deduped.set(resId, inst);
        }
      }
      const uniqueOwned = [...deduped.values()];
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted
        ? uniqueOwned.filter((inst) => wanted.has(instanceForgeName(inst)) || wanted.has(inst.name))
        : uniqueOwned;
      return {
        resources: filtered.map((inst) => this.toResource(inst)),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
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
    const name =
      request.name ?? `ukc-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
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

    let listed: UnikraftInstanceRecord[] | undefined;
    try {
      listed = (await this.listInstances(cx.signal)).owned;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((inst) => readAttempt(extractUnikraftMetadata(inst)) === cx.key);
      if (byKey) {
        const existingName = instanceForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`,
          )
            .withAction("create")
            .withResource(name);
        }
        return {
          action: "create",
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeInstance(byKey),
        };
      }
      const existing = listed.find((inst) => instanceForgeName(inst) === name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapUnikraftState(existing.state) });
    }

    const metadata = this.resolveMetadata(cx, name, request);
    metadata[SW_GENERATION_META] = String(this.nextGeneration());
    const memoryMb = request.spec?.memory_mib ?? this.defaultMemoryMiB();
    const vcpus = request.spec?.cpus ?? this.config.vcpus ?? DEFAULT_VCPUS;
    const reqFrom = (request as { from?: string }).from;
    const image = reqFrom ?? this.config.from ?? this.config.image ?? DEFAULT_UNIKRAFT_IMAGE;

    const payload: Record<string, unknown> = {
      name: unikraftInstanceName(name),
      image,
      memory_mb: memoryMb,
      vcpus,
      autostart: false,
      plugins: [{ name: this.pluginName, image: this.pluginImage }],
      env: buildMetaEnv(metadata),
      annotations: metadata,
      scale_to_zero:
        this.config.scale_to_zero === true
          ? { policy: "on", cooldown_time_ms: 300_000 }
          : { policy: "off" },
    };
    if (this.config.expose_ports?.length) {
      payload.service_group = {
        services: this.config.expose_ports.map((destPort) => ({
          port: 443,
          destination_port: destPort,
          handlers: ["tls", "http"],
        })),
      };
    }

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/v1/instances",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(res, "create", name, true);
      const inst = env.data?.instances?.[0];
      if (!inst || typeof inst.uuid !== "string") {
        throw invalidUpstreamEnvelope(res, "data.instances[0] with string uuid", {
          provider: "unikraft-cloud",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      const mergedMeta = { ...extractUnikraftMetadata(inst), ...metadata };
      inst.annotations = mergedMeta;
      inst.env = { ...(inst.env ?? {}), ...buildMetaEnv(mergedMeta) };
      const settled = await this.waitInstanceState(inst.uuid, "stopped", "create", name, inst, cx.signal);
      this.rememberAllocation(settled);
      return {
        action: "create",
        resource: this.toResource(settled),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(settled),
      };
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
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
      const inst = prev.operation.response as UnikraftInstanceRecord;
      const prevResId = instanceResourceId(inst);
      if (prevResId !== request.id && inst.uuid !== request.id) {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          `idempotency key ${cx.key} deleted ${prevResId}, not ${request.id}`,
        )
          .withAction("delete")
          .withResource(request.id);
      }
      return {
        action: "delete",
        resource: this.toResource(inst),
        repeated: true,
        native: nativeInstance(inst),
      };
    }

    const owned = await orUnknown("delete", async () => (await this.listInstances(cx.signal)).owned);
    const target = owned.find(
      (inst) =>
        instanceResourceId(inst) === request.id ||
        inst.uuid === request.id ||
        instanceForgeName(inst) === request.id,
    );
    if (!target) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no Unikraft Cloud microVM ${request.id}`,
      )
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = instanceForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapUnikraftState(target.state) });
    if (instanceGeneration(target) !== request.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${targetName} is at generation ${instanceGeneration(target)}, not ${request.generation}`,
      )
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v1/instances/${encodeURIComponent(target.uuid)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      if (res.body.byteLength > 0) {
        this.parseEnvelope(res, "delete", targetName, true);
      }
      this.recentAllocations.forget(targetName, target.uuid);
      this.runningCache.delete(targetName);
      return {
        action: "delete",
        resource: this.toResource(target),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(target),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- Start / stop (PUT /v1/instances/{uuid}/start & /stop) ---------------

  private async transition(
    action: LifecycleAction,
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (!prev.operation.path.endsWith(`/${action}`)) {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          `idempotency key ${cx.key} was used for ${prev.operation.path}`,
        )
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { instance: UnikraftInstanceRecord; changed: boolean };
      return {
        action,
        resource: this.toResource(payload.instance),
        changed: payload.changed,
        repeated: true,
        native: nativeInstance(payload.instance),
      };
    }

    const owned = await orUnknown(action, async () => (await this.listInstances(cx.signal)).owned);
    const found = await this.recentAllocations.findByName(owned, target.resource, cx.signal);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    const curState = mapUnikraftState(found!.state);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && instanceGeneration(found!) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${instanceGeneration(found!)}, not ${target.generation}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      if (action === "start") {
        await this.waitPluginReady(found!.uuid, target.resource, "start", cx.signal);
      }
      return {
        action,
        resource: this.toResource(found!),
        changed: false,
        repeated: false,
        native: nativeInstance(found!),
      };
    }

    const res = await this.apiHttp(action, {
      method: "PUT",
      path: `/v1/instances/${encodeURIComponent(found!.uuid)}/${action}`,
      json: action === "start" ? { timeout_s: 30 } : {},
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      if (action === "stop") this.runningCache.delete(target.resource);
      let initial: UnikraftInstanceRecord = found!;
      if (res.body.byteLength > 0) {
        const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
          res,
          action,
          target.resource,
          true,
        );
        const returned = env.data?.instances?.[0];
        if (returned) {
          initial = {
            ...found!,
            ...returned,
            annotations: { ...extractUnikraftMetadata(found!), ...extractUnikraftMetadata(returned) },
          };
        }
      }
      const settled = await this.waitInstanceState(
        found!.uuid,
        desired,
        action,
        target.resource,
        initial,
        cx.signal,
      );
      this.rememberAllocation(settled);
      if (action === "start") {
        await this.waitPluginReady(settled.uuid, target.resource, "start", cx.signal);
      }
      return {
        action,
        resource: this.toResource(settled),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(settled),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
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

  // ---- Sandbox Plugin Exec (`/v1/instances/{uuid}/plugins/sandbox/...`) ----

  private pluginPath(uuid: string, suffix: string): string {
    return `/v1/instances/${encodeURIComponent(uuid)}/plugins/${encodeURIComponent(this.pluginName)}${suffix}`;
  }

  /**
   * Readiness probe per `@unikraft/cloud` `Sandbox.ready()`:
   * polls `GET /v1/instances/{uuid}/plugins/sandbox/commands`, retrying 404/502/503 while booting.
   */
  private async waitPluginReady(
    uuid: string,
    resource: string,
    action: Action,
    signal?: AbortSignal,
  ): Promise<void> {
    const deadline = Date.now() + this.guestExecReadyTimeoutMs;
    let lastErr = "sandbox plugin did not answer";
    while (true) {
      if (signal?.aborted) {
        throw new OutcomeUnknown(action, `sandbox plugin readiness probe aborted on ${resource}`);
      }
      try {
        const res = await this.net.http(DEST_UNIKRAFT_API, {
          method: "GET",
          path: this.pluginPath(uuid, "/commands"),
          timeoutMs: 10_000,
          signal,
        });
        if (res.status === 200) {
          this.parseEnvelope<{ commands?: unknown }>(res, action, resource, false);
          return;
        }
        if (res.status === 401 || res.status === 403) {
          throw mapUpstreamHttpError(res, {
            provider: "unikraft-cloud",
            action,
            resource,
            isWrite: false,
          });
        }
        if (res.status === 404 || res.status === 502 || res.status === 503 || res.status === 504) {
          lastErr = `sandbox plugin returned HTTP ${res.status}`;
        } else {
          lastErr = `sandbox plugin returned HTTP ${res.status}: ${res.text().slice(0, 200)}`;
        }
      } catch (err) {
        if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) {
          throw err;
        }
        lastErr = err instanceof Error ? err.message : String(err);
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new OutcomeUnknown(
          action,
          `Unikraft Cloud sandbox plugin on ${resource} did not become ready within ${this.guestExecReadyTimeoutMs}ms: ${lastErr}`,
        );
      }
      try {
        await sleepAbortable(Math.min(this.guestExecReadyPollMs, remaining), signal);
      } catch {
        throw new OutcomeUnknown(action, `sandbox plugin readiness probe aborted on ${resource}`);
      }
    }
  }

  private async waitCommandSlice(
    uuid: string,
    cmdUuid: string,
    timeoutS: number,
    resource: string,
    signal?: AbortSignal,
  ): Promise<boolean> {
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_UNIKRAFT_API, {
        method: "POST",
        path: this.pluginPath(uuid, `/commands/${encodeURIComponent(cmdUuid)}/wait_timeout`),
        json: { timeout_s: Math.max(0.1, Math.min(MAX_WAIT_SLICE_S, timeoutS)) },
        timeoutMs: Math.max(15_000, Math.ceil(timeoutS * 1000) + 10_000),
        signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        return false;
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    if (res.status === 408) {
      return false;
    }
    if (res.status === 200) {
      this.parseEnvelope(res, "exec", resource, true);
      return true;
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
      action: "exec",
      resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async bestEffortCleanupCommand(
    uuid: string,
    cmdUuid: string,
    killFirst: boolean,
  ): Promise<void> {
    const encodedCmd = encodeURIComponent(cmdUuid);
    if (killFirst) {
      await this.net
        .http(DEST_UNIKRAFT_API, {
          method: "POST",
          path: this.pluginPath(uuid, `/commands/${encodedCmd}/signal`),
          json: { signal: 9 },
          timeoutMs: 5_000,
        })
        .catch(() => {});
    }
    await this.net
      .http(DEST_UNIKRAFT_API, {
        method: "DELETE",
        path: this.pluginPath(uuid, `/commands/${encodedCmd}`),
        timeoutMs: 10_000,
      })
      .catch(() => {});
  }

  private async execViaPlugin(
    uuid: string,
    command: string,
    opts: {
      env: Record<string, string>;
      stdin?: Uint8Array;
      timeoutMs: number;
      signal?: AbortSignal;
      machineName: string;
    },
  ): Promise<{ exitCode: number; stdout: Uint8Array; stderr: Uint8Array }> {
    const resource = opts.machineName;
    let release: () => void;
    try {
      release = await this.execGuard.acquire(uuid, {
        signal: opts.signal,
        resource,
        action: "exec",
      });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }

    try {
      const hasStdin = Boolean(opts.stdin && opts.stdin.byteLength > 0);
      const deadline = Date.now() + opts.timeoutMs;
      const totalTimeoutS = Math.max(1, Math.ceil(opts.timeoutMs / 1000));

      const startBody: Record<string, unknown> = {
        cmd: command,
        ...(Object.keys(opts.env).length > 0 ? { env: opts.env } : {}),
        stdin_eof: !hasStdin,
        ...(!hasStdin
          ? {
              req_timeout_s: Math.min(MAX_WAIT_SLICE_S, totalTimeoutS),
            }
          : {}),
      };

      let startRes: HttpResponse;
      try {
        startRes = await this.net.http(DEST_UNIKRAFT_API, {
          method: "POST",
          path: this.pluginPath(uuid, "/commands"),
          json: startBody,
          timeoutMs: Math.max(30_000, Math.min(MAX_WAIT_SLICE_S, totalTimeoutS) * 1000 + 15_000),
          signal: opts.signal,
        });
      } catch (err) {
        if (err instanceof NetError && err.kind === "timeout") {
          throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out`)
            .withAction("exec")
            .withResource(resource);
        }
        throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
      }

      if (startRes.status === 401 || startRes.status === 403 || startRes.status === 429) {
        throw mapUpstreamHttpError(startRes, {
          provider: "unikraft-cloud",
          action: "exec",
          resource,
          isWrite: true,
        });
      }
      if (startRes.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Unikraft Cloud lists no sandbox ${resource}`)
          .withAction("exec")
          .withResource(resource);
      }
      if (startRes.status !== 200 && startRes.status !== 201) {
        const mapped = mapUpstreamHttpError(startRes, {
          provider: "unikraft-cloud",
          action: "exec",
          resource,
          isWrite: true,
          bytesSent: true,
        });
        if (mapped instanceof OutcomeUnknown) throw mapped;
        throw new OutcomeUnknown("exec", mapped.message);
      }

      const startEnv = this.parseEnvelope<UnikraftPluginRunCommandData>(
        startRes,
        "exec",
        resource,
        true,
      );
      const started = startEnv.data;
      if (!started || typeof started !== "object" || typeof started.uuid !== "string") {
        throw invalidUpstreamEnvelope(startRes, "{ status: 'success', data: { uuid, ... } }", {
          provider: "unikraft-cloud",
          action: "exec",
          resource,
          isWrite: true,
        });
      }

      const cmdUuid = started.uuid;

      // One-request fast path when command exited within `req_timeout_s` and returned inline logs.
      if (!hasStdin && started.logs !== undefined && started.exitcode !== null && started.exitcode !== undefined) {
        const exitCode = requireExitStatus(started.exitcode, "unikraft-cloud plugin /commands");
        let stdout = decodeBase64Bytes(started.logs.stdout);
        let stderr = decodeBase64Bytes(started.logs.stderr);
        const stdoutAvail =
          started.logs.stdout_avail ?? started.logs.stdout_available ?? stdout.byteLength;
        const stderrAvail =
          started.logs.stderr_avail ?? started.logs.stderr_available ?? stderr.byteLength;
        if (stdoutAvail > stdout.byteLength || stderrAvail > stderr.byteLength) {
          const logsRes = await this.apiHttp("exec", {
            method: "GET",
            path: this.pluginPath(uuid, `/commands/${encodeURIComponent(cmdUuid)}/logs`),
            signal: opts.signal,
          });
          if (logsRes.status !== 200) {
            throw mapUpstreamHttpError(logsRes, {
              provider: "unikraft-cloud",
              action: "exec",
              resource,
              isWrite: false,
            });
          }
          const logsEnv = this.parseEnvelope<UnikraftPluginCommandLogsData>(
            logsRes,
            "exec",
            resource,
            false,
          );
          stdout = decodeBase64Bytes(logsEnv.data?.stdout);
          stderr = decodeBase64Bytes(logsEnv.data?.stderr);
        }
        await this.bestEffortCleanupCommand(uuid, cmdUuid, false);
        return { exitCode, stdout, stderr };
      }

      // Feed stdin chunks via POST .../commands/{cmdUuid}/stdin with eof: true on final chunk.
      if (hasStdin && opts.stdin) {
        const total = opts.stdin.byteLength;
        for (let offset = 0; offset < total; offset += STDIN_CHUNK_BYTES) {
          const end = Math.min(total, offset + STDIN_CHUNK_BYTES);
          const chunk = opts.stdin.subarray(offset, end);
          const isLast = end >= total;
          const stdinRes = await this.apiHttp("exec", {
            method: "POST",
            path: this.pluginPath(uuid, `/commands/${encodeURIComponent(cmdUuid)}/stdin`),
            json: {
              data: Buffer.from(chunk).toString("base64"),
              eof: isLast,
            },
            timeoutMs: 30_000,
            signal: opts.signal,
          });
          if (stdinRes.status !== 200) {
            throw mapUpstreamHttpError(stdinRes, {
              provider: "unikraft-cloud",
              action: "exec",
              resource,
              isWrite: true,
              bytesSent: true,
            });
          }
          this.parseEnvelope(stdinRes, "exec", resource, true);
        }
      }

      // Wait loop using POST .../commands/{cmdUuid}/wait_timeout (408 = slice elapsed).
      while (true) {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) {
          await this.bestEffortCleanupCommand(uuid, cmdUuid, true);
          throw new Refusal(
            Reason.SW_PROVIDER_TIMEOUT,
            `command on ${resource} exceeded ${totalTimeoutS}s`,
          )
            .withAction("exec")
            .withResource(resource);
        }
        const sliceS = Math.min(MAX_WAIT_SLICE_S, remainingMs / 1000);
        const exited = await this.waitCommandSlice(uuid, cmdUuid, sliceS, resource, opts.signal);
        if (exited) break;
      }

      // Inspect command for exitcode and fetch base64 logs in parallel, then delete command record.
      const [inspectRes, logsRes] = await Promise.all([
        this.apiHttp("exec", {
          method: "GET",
          path: this.pluginPath(uuid, `/commands/${encodeURIComponent(cmdUuid)}`),
          signal: opts.signal,
        }),
        this.apiHttp("exec", {
          method: "GET",
          path: this.pluginPath(uuid, `/commands/${encodeURIComponent(cmdUuid)}/logs`),
          signal: opts.signal,
        }),
      ]);

      if (inspectRes.status !== 200) {
        throw mapUpstreamHttpError(inspectRes, {
          provider: "unikraft-cloud",
          action: "exec",
          resource,
          isWrite: false,
        });
      }
      if (logsRes.status !== 200) {
        throw mapUpstreamHttpError(logsRes, {
          provider: "unikraft-cloud",
          action: "exec",
          resource,
          isWrite: false,
        });
      }

      const inspectEnv = this.parseEnvelope<UnikraftPluginRunCommandData>(
        inspectRes,
        "exec",
        resource,
        false,
      );
      const logsEnv = this.parseEnvelope<UnikraftPluginCommandLogsData>(
        logsRes,
        "exec",
        resource,
        false,
      );

      await this.bestEffortCleanupCommand(uuid, cmdUuid, false);

      const exitCode = requireExitStatus(inspectEnv.data?.exitcode, "unikraft-cloud plugin /commands/{uuid}");
      return {
        exitCode,
        stdout: decodeBase64Bytes(logsEnv.data?.stdout),
        stderr: decodeBase64Bytes(logsEnv.data?.stderr),
      };
    } finally {
      release();
    }
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const validatedDir = resolveGuestWorkdir(request.dir, GUEST_HOME, {
      action: "exec",
      resource: request.machine,
    });
    validateNormalizedAbsoluteDir(validatedDir, request.machine);
    const validatedEnv = validateGuestEnv(request.env, request.machine);

    const cmd = buildGuestRunCommand(
      { ...request, env: {} },
      { home: "${HOME:-/root}", cdHome: false },
    );

    const resolveTarget = async (
      allowCache: boolean,
    ): Promise<{ uuid: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cached = this.runningCache.get(request.machine);
        if (cached) return { uuid: cached, fromCache: true };
      }
      const owned = await orUnknown("exec", async () => (await this.listInstances(cx.signal)).owned);
      const found = await this.recentAllocations.findByName(owned, request.machine, cx.signal);
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(
          Reason.SW_PROVIDER_TARGET_ABSENT,
          `the instance lists no Unikraft Cloud microVM ${request.machine}`,
        )
          .withAction("exec")
          .withResource(request.machine);
      }
      const state = mapUnikraftState(found.state);
      if (state.kind !== "running") {
        this.runningCache.delete(request.machine);
        return Ran.notRunning(state);
      }
      this.runningCache.set(request.machine, found.uuid);
      return { uuid: found.uuid, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { uuid, fromCache } = resolved;

    let ran: { exitCode: number; stdout: Uint8Array; stderr: Uint8Array };
    try {
      ran = await this.execViaPlugin(uuid, cmd, {
        env: validatedEnv,
        stdin: request.stdin,
        timeoutMs: request.timeoutMs,
        signal: cx.signal,
        machineName: request.machine,
      });
    } catch (err) {
      // Never re-run exec after OutcomeUnknown; only invalidate runningCache on definite 404 target-absent.
      if (fromCache && err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        if (refreshed.uuid === uuid) {
          throw err;
        }
        uuid = refreshed.uuid;
        ran = await this.execViaPlugin(uuid, cmd, {
          env: validatedEnv,
          stdin: request.stdin,
          timeoutMs: request.timeoutMs,
          signal: cx.signal,
          machineName: request.machine,
        });
      } else {
        throw err;
      }
    }

    if (ran.stdout.byteLength > 0) await output.stdout(ran.stdout);
    if (ran.stderr.byteLength > 0) await output.stderr(ran.stderr);
    return Ran.exited(ran.exitCode);
  }

  // ---- Capture / restore / retire (Checkpoints API) ------------------------

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; instance: UnikraftInstanceRecord };
      const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(data.instance),
        repeated: true,
        native: { capture: scoped, instance: nativeInstance(data.instance) },
      };
    }

    const owned = await orUnknown("checkpoint", async () => (await this.listInstances(cx.signal)).owned);
    const found = owned.find((inst) => instanceForgeName(inst) === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapUnikraftState(found!.state) });
    if (target.generation !== undefined && instanceGeneration(found!) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${instanceGeneration(found!)}, not ${target.generation}`,
      )
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const checkpointName = unikraftCheckpointNameFor(this.instanceId, cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: "/v1/instances/checkpoints",
      json: [{ from: { uuid: found!.uuid }, name: checkpointName }],
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const env = this.parseEnvelope<{ instances?: UnikraftCheckpointRecord[] }>(
        res,
        "checkpoint",
        target.resource,
        true,
      );
      const cp = env.data?.instances?.[0];
      if (!cp || typeof cp.uuid !== "string" || !cp.uuid) {
        throw new OutcomeUnknown("checkpoint", "Unikraft Cloud returned no checkpoint uuid");
      }
      const settled = await this.waitCheckpointReady(cp, target.resource, cx.signal);
      const scoped = scopeCapture(this.instanceId, settled.uuid);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, checkpointUuid: settled.uuid, name: settled.name ?? checkpointName },
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async deleteInstanceStrict(
    uuid: string,
    action: Action,
    resource: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<void> {
    const delRes = await this.apiHttp(action, {
      method: "DELETE",
      path: `/v1/instances/${encodeURIComponent(uuid)}`,
      headers: { "Idempotency-Key": idempotencyKey },
      timeoutMs: 60_000,
      signal,
    });
    if (delRes.status === 404) return;
    if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204) {
      throw mapUpstreamHttpError(delRes, {
        provider: "unikraft-cloud",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    if (delRes.body.byteLength > 0) {
      try {
        this.parseEnvelope(delRes, action, resource, true);
      } catch (err) {
        // Per-item error code 8 ("no such resource") means the old instance is already gone.
        if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
          return;
        }
        throw err;
      }
    }
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const resp = prev.operation.response as Partial<UnikraftInstanceRecord> | undefined;
      if (resp && typeof resp === "object" && typeof resp.uuid === "string") {
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(resp as UnikraftInstanceRecord),
          repeated: true,
          native: nativeInstance(resp as UnikraftInstanceRecord),
        };
      }
    }

    const rawCheckpointUuid = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listInstances(cx.signal)).owned);

    if ("in_place" in request.into) {
      const targetName = request.into.in_place.resource;
      const byRestoreAttempt = owned.find(
        (inst) => extractUnikraftMetadata(inst)[SW_RESTORE_ATTEMPT_META] === cx.key,
      );
      if (byRestoreAttempt) {
        // Verify replacement is settled (never delete original VM or succeed if broken!).
        const initialState = mapUnikraftState(byRestoreAttempt.state);
        if (initialState.kind === "broken") {
          throw new Refusal(
            Reason.SW_PROVIDER_FAILED,
            `Unikraft Cloud replacement instance ${byRestoreAttempt.uuid} for ${targetName} is broken (state=${byRestoreAttempt.state ?? "broken"})`,
          )
            .withAction("restore")
            .withResource(targetName);
        }
        if (initialState.kind === "running") {
          const stopRes = await this.apiHttp("restore", {
            method: "PUT",
            path: `/v1/instances/${encodeURIComponent(byRestoreAttempt.uuid)}/stop`,
            json: {},
            headers: { "Idempotency-Key": `${cx.key}-stop-new` },
            signal: cx.signal,
          });
          if (stopRes.status >= 200 && stopRes.status < 300 && stopRes.body.byteLength > 0) {
            this.parseEnvelope(stopRes, "restore", targetName, true);
          } else if (stopRes.status < 200 || stopRes.status >= 300) {
            throw mapUpstreamHttpError(stopRes, {
              provider: "unikraft-cloud",
              action: "restore",
              resource: targetName,
              isWrite: true,
              bytesSent: true,
            });
          }
        }
        const settledReplacement = await this.waitInstanceState(
          byRestoreAttempt.uuid,
          "stopped",
          "restore",
          targetName,
          byRestoreAttempt,
          cx.signal,
        );
        // Clean up all superseded older instances only after replacement is verified stopped.
        const logicalId = instanceResourceId(settledReplacement);
        const staleOld = owned.filter(
          (inst) =>
            inst.uuid !== settledReplacement.uuid &&
            (instanceResourceId(inst) === logicalId || instanceForgeName(inst) === targetName),
        );
        for (const old of staleOld) {
          await this.deleteInstanceStrict(
            old.uuid,
            "restore",
            targetName,
            `${cx.key}-del-${old.uuid}`,
            cx.signal,
          );
          this.recentAllocations.forget(targetName, old.uuid);
        }
        this.runningCache.delete(targetName);
        this.rememberAllocation(settledReplacement);
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(settledReplacement),
          repeated: true,
          native: nativeInstance(settledReplacement),
        };
      }

      const existing = owned.find(
        (inst) => instanceForgeName(inst) === targetName || instanceResourceId(inst) === targetName,
      );
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapUnikraftState(existing.state) } : { kind: "unlisted" },
      );
      const current = existing!;
      if (instanceGeneration(current) !== request.into.in_place.generation) {
        throw new Refusal(
          Reason.SW_PROVIDER_TARGET_CHANGED,
          `${targetName} is at generation ${instanceGeneration(current)}, not ${request.into.in_place.generation}`,
        )
          .withAction("restore")
          .withResource(targetName);
      }

      // Verify checkpoint exists BEFORE touching the existing instance.
      const checkpoint = await this.getCheckpoint(
        rawCheckpointUuid,
        "restore",
        targetName,
        false,
        cx.signal,
      );
      if (!checkpoint) {
        throw new Refusal(
          Reason.SW_PROVIDER_TARGET_ABSENT,
          `Unikraft Cloud lists no checkpoint ${rawCheckpointUuid}`,
        )
          .withAction("restore")
          .withResource(request.capture);
      }

      const logicalId = instanceResourceId(current);
      const nextGeneration = request.into.in_place.generation + 1;
      this.lastGeneration = Math.max(this.lastGeneration, nextGeneration);
      const metadata = this.resolveMetadata(cx, instanceForgeName(current));
      metadata[SW_RESOURCE_ID_META] = logicalId;
      metadata[SW_GENERATION_META] = String(nextGeneration);
      metadata[SW_RESTORE_ATTEMPT_META] = cx.key;

      // Create replacement instance FIRST from checkpoint (autostart: false, no duplicate plugins/image/memory_mb).
      const replacementName = unikraftInstanceName(
        `${instanceForgeName(current)}-r-${createHash("sha256").update(cx.key).digest("hex").slice(0, 8)}`,
      );
      const createPayload: Record<string, unknown> = {
        name: replacementName,
        checkpoint: { uuid: rawCheckpointUuid },
        autostart: false,
        env: buildMetaEnv(metadata),
        annotations: metadata,
      };
      if (this.config.expose_ports?.length) {
        createPayload.service_group = {
          services: this.config.expose_ports.map((destPort) => ({
            port: 443,
            destination_port: destPort,
            handlers: ["tls", "http"],
          })),
        };
      }

      const createRes = await this.apiHttp("restore", {
        method: "POST",
        path: "/v1/instances",
        json: createPayload,
        headers: { "Idempotency-Key": `${cx.key}-create` },
        timeoutMs: 60_000,
        signal: cx.signal,
      });
      if (createRes.status !== 200 && createRes.status !== 201) {
        throw mapUpstreamHttpError(createRes, {
          provider: "unikraft-cloud",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }
      const createEnv = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
        createRes,
        "restore",
        targetName,
        true,
      );
      const replacement = createEnv.data?.instances?.[0];
      if (!replacement || typeof replacement.uuid !== "string") {
        throw invalidUpstreamEnvelope(createRes, "data.instances[0] with string uuid", {
          provider: "unikraft-cloud",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      const mergedMeta = { ...extractUnikraftMetadata(replacement), ...metadata };
      replacement.annotations = mergedMeta;
      replacement.env = { ...(replacement.env ?? {}), ...buildMetaEnv(mergedMeta) };

      // Ensure replacement is verified stopped BEFORE deleting the old instance.
      let settledReplacement = replacement;
      if (mapUnikraftState(settledReplacement.state).kind === "broken") {
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `Unikraft Cloud replacement instance ${replacement.uuid} for ${targetName} is broken (state=${settledReplacement.state ?? "broken"})`,
        )
          .withAction("restore")
          .withResource(targetName);
      }
      if (mapUnikraftState(settledReplacement.state).kind === "running") {
        const stopRes = await this.apiHttp("restore", {
          method: "PUT",
          path: `/v1/instances/${encodeURIComponent(replacement.uuid)}/stop`,
          json: {},
          headers: { "Idempotency-Key": `${cx.key}-stop-new` },
          signal: cx.signal,
        });
        if (stopRes.status >= 200 && stopRes.status < 300 && stopRes.body.byteLength > 0) {
          this.parseEnvelope(stopRes, "restore", targetName, true);
        } else if (stopRes.status < 200 || stopRes.status >= 300) {
          throw mapUpstreamHttpError(stopRes, {
            provider: "unikraft-cloud",
            action: "restore",
            resource: targetName,
            isWrite: true,
            bytesSent: true,
          });
        }
      }
      settledReplacement = await this.waitInstanceState(
        replacement.uuid,
        "stopped",
        "restore",
        targetName,
        settledReplacement,
        cx.signal,
      );

      // Now delete the old instance only after replacement is created and verified stopped.
      await this.deleteInstanceStrict(
        current.uuid,
        "restore",
        targetName,
        `${cx.key}-del-old`,
        cx.signal,
      );

      this.recentAllocations.forget(targetName, current.uuid);
      this.runningCache.delete(targetName);
      this.rememberAllocation(settledReplacement);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(settledReplacement),
        repeated: createRes.header("idempotent-replayed") === "true",
        native: nativeInstance(settledReplacement),
      };
    }

    // Restore into new instance
    const targetName = request.into.new.name;
    const byKey = owned.find((inst) => readAttempt(extractUnikraftMetadata(inst)) === cx.key);
    if (byKey) {
      const settled = await this.waitInstanceState(byKey.uuid, "stopped", "restore", targetName, byKey, cx.signal);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(settled),
        repeated: true,
        native: nativeInstance(settled),
      };
    }
    const existing = owned.find((inst) => instanceForgeName(inst) === targetName);
    admitRestoreInto(
      request.into,
      existing ? { kind: "listed", state: mapUnikraftState(existing.state) } : { kind: "unlisted" },
    );

    const checkpoint = await this.getCheckpoint(
      rawCheckpointUuid,
      "restore",
      targetName,
      false,
      cx.signal,
    );
    if (!checkpoint) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `Unikraft Cloud lists no checkpoint ${rawCheckpointUuid}`,
      )
        .withAction("restore")
        .withResource(request.capture);
    }

    // Unikraft merges checkpoint annotations into the restored instance; always explicitly override
    // logical identity, generation, and restore attempt so forks never inherit the source's ID.
    const metadata = this.resolveMetadata(cx, targetName);
    metadata[SW_META_INSTANCE] = this.instanceId;
    metadata[SW_RESOURCE_ID_META] = unikraftForkResourceId(this.instanceId, cx.key);
    metadata[SW_GENERATION_META] = "1";
    metadata[SW_RESTORE_ATTEMPT_META] = cx.key;
    const createPayload: Record<string, unknown> = {
      name: unikraftInstanceName(targetName),
      checkpoint: { uuid: rawCheckpointUuid },
      autostart: false,
      env: buildMetaEnv(metadata),
      annotations: metadata,
    };
    if (this.config.expose_ports?.length) {
      createPayload.service_group = {
        services: this.config.expose_ports.map((destPort) => ({
          port: 443,
          destination_port: destPort,
          handlers: ["tls", "http"],
        })),
      };
    }

    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/v1/instances",
      json: createPayload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
        res,
        "restore",
        targetName,
        true,
      );
      const inst = env.data?.instances?.[0];
      if (!inst || typeof inst.uuid !== "string") {
        throw invalidUpstreamEnvelope(res, "data.instances[0] with string uuid", {
          provider: "unikraft-cloud",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      const mergedMeta = { ...extractUnikraftMetadata(inst), ...metadata };
      inst.annotations = mergedMeta;
      inst.env = { ...(inst.env ?? {}), ...buildMetaEnv(mergedMeta) };
      const settled = await this.waitInstanceState(inst.uuid, "stopped", "restore", targetName, inst, cx.signal);
      this.rememberAllocation(settled);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(settled),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(settled),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
      action: "restore",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const rawCheckpointUuid = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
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
        native: { checkpointUuid: rawCheckpointUuid },
      };
    }

    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/v1/instances/checkpoints/${encodeURIComponent(rawCheckpointUuid)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      if (res.body.byteLength > 0) {
        this.parseEnvelope(res, "retire", ref.capture, true);
      }
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: res.header("idempotent-replayed") === "true",
        native: { checkpointUuid: rawCheckpointUuid },
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "unikraft-cloud",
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
          `Unikraft Cloud sandbox command execution is not idempotent; command under key ${cx.key} cannot be confirmed`,
        );
      case "capture": {
        const op = await this.fetchOperation(cx.key, cx.signal).catch(() => undefined);
        if (op?.found && op.source === "endpoint" && op.operation.status >= 200 && op.operation.status < 300) {
          const data = op.operation.response as { capture: string; instance: UnikraftInstanceRecord };
          const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture: scoped,
            resource: this.toResource(data.instance),
            repeated: true,
            native: { capture: scoped, instance: nativeInstance(data.instance) },
          });
        }
        let checkpoints: UnikraftCheckpointRecord[];
        try {
          checkpoints = await this.listCheckpoints(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Unikraft Cloud checkpoints: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const expected = unikraftCheckpointNameFor(this.instanceId, cx.key);
        let cp = checkpoints.find((c) => c.name === expected);
        if (!cp) return FoundResult.absent(`Unikraft Cloud lists no checkpoint for key ${cx.key}`);
        if (!cp.state) {
          const detail = await this.getCheckpoint(
            cp.uuid,
            "checkpoint",
            attempted.request.resource,
            false,
            cx.signal,
          ).catch(() => undefined);
          if (detail) cp = detail;
        }
        const cpStatus = classifyCheckpointState(cp.state);
        if (cpStatus === "pending") return FoundResult.pending(1000);
        if (cpStatus === "failed") {
          return FoundResult.unknown(
            `Unikraft Cloud checkpoint ${cp.uuid} failed (state=${cp.state ?? "failed"})`,
          );
        }
        const scoped = scopeCapture(this.instanceId, cp.uuid);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: scoped,
          resource: {
            id: attempted.request.resource,
            name: attempted.request.resource,
            generation: 1,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            memory_mib: this.defaultMemoryMiB(),
            actions: ["start", "stop"],
          },
          repeated: true,
          native: { capture: scoped, checkpointUuid: cp.uuid },
        });
      }
      case "retire": {
        let rawCheckpointUuid: string;
        try {
          rawCheckpointUuid = unscopeCaptureOrRefuse(this.instanceId, attempted.request.capture, "retire");
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        let checkpoints: UnikraftCheckpointRecord[];
        try {
          checkpoints = await this.listCheckpoints(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Unikraft Cloud checkpoints: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if (checkpoints.some((c) => c.uuid === rawCheckpointUuid)) {
          return FoundResult.absent(`Unikraft Cloud checkpoint ${rawCheckpointUuid} still exists`);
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
          native: { checkpointUuid: rawCheckpointUuid },
        });
      }
      case "restore": {
        const op = await this.fetchOperation(cx.key, cx.signal).catch(() => undefined);
        if (op?.found && op.source === "endpoint" && op.operation.status >= 200 && op.operation.status < 300) {
          const resp = op.operation.response as Partial<UnikraftInstanceRecord> | undefined;
          if (resp && typeof resp === "object" && typeof resp.uuid === "string") {
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
              resource: this.toResource(resp as UnikraftInstanceRecord),
              repeated: true,
              native: nativeInstance(resp as UnikraftInstanceRecord),
            });
          }
        }
        let owned: UnikraftInstanceRecord[];
        try {
          owned = (await this.listInstances(cx.signal)).owned;
        } catch (err) {
          return FoundResult.unknown(
            `could not list Unikraft Cloud instances during restore lookup: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if ("in_place" in attempted.request.into) {
          const targetName = attempted.request.into.in_place.resource;
          const matched = owned.find(
            (inst) => extractUnikraftMetadata(inst)[SW_RESTORE_ATTEMPT_META] === cx.key,
          );
          if (!matched) {
            return FoundResult.absent(`Unikraft Cloud lists no in-place restore for ${targetName} under ${cx.key}`);
          }
          const st = mapUnikraftState(matched.state);
          if (st.kind === "broken") {
            return FoundResult.unknown(
              `Unikraft Cloud in-place restore replacement ${matched.uuid} failed (state=${matched.state ?? "broken"})`,
            );
          }
          if (st.kind !== "stopped") return FoundResult.pending(1000);
          const logicalId = instanceResourceId(matched);
          const staleOld = owned.filter(
            (inst) =>
              inst.uuid !== matched.uuid &&
              (instanceResourceId(inst) === logicalId || instanceForgeName(inst) === targetName),
          );
          if (staleOld.length > 0) return FoundResult.pending(1000);
          return FoundResult.completedCaptured({
            action: "restore",
            capture: attempted.request.capture,
            resource: this.toResource(matched),
            repeated: true,
            native: nativeInstance(matched),
          });
        }
        const matched = owned.find((inst) => readAttempt(extractUnikraftMetadata(inst)) === cx.key);
        if (!matched) {
          return FoundResult.absent(`Unikraft Cloud lists no restored instance for attempt ${cx.key}`);
        }
        const st = mapUnikraftState(matched.state);
        if (st.kind === "broken") {
          return FoundResult.unknown(
            `Unikraft Cloud restored instance ${matched.uuid} failed (state=${matched.state ?? "broken"})`,
          );
        }
        if (st.kind !== "stopped") return FoundResult.pending(1000);
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: this.toResource(matched),
          repeated: true,
          native: nativeInstance(matched),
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
            const payload = op.operation.response as { instance: UnikraftInstanceRecord; changed: boolean };
            return FoundResult.completedMoved({
              action: attempted.verb,
              resource: this.toResource(payload.instance),
              changed: payload.changed,
              repeated: true,
              native: nativeInstance(payload.instance),
            });
          }
          if (attempted.verb === "delete") {
            const inst = op.operation.response as UnikraftInstanceRecord;
            return FoundResult.completedAllocated({
              action: "delete",
              resource: this.toResource(inst),
              repeated: true,
              native: nativeInstance(inst),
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

  async preview(cx: ReadContext, machine: string, _port: number): Promise<PreviewAccess> {
    const { owned } = await this.listInstances(cx.signal);
    const found = owned.find(
      (inst) => instanceForgeName(inst) === machine || inst.name === machine || inst.uuid === machine,
    );
    if (!found) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no Unikraft Cloud microVM ${machine}`,
      )
        .withAction("preview")
        .withResource(machine);
    }
    const url = instancePreviewUrl(found);
    if (!url) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `Unikraft Cloud microVM ${machine} has no service_group domain attached; configure expose_ports to publish an HTTPS domain`,
      )
        .withAction("preview")
        .withResource(machine);
    }
    return {
      url,
      token_protected: false,
    };
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let used = 0;
    try {
      const { all } = await this.listInstances(cx.signal);
      used = all.filter((inst) => mapUnikraftState(inst.state).kind === "running").length;
    } catch {
      // Static fallback.
    }
    const maxMem = this.effectiveMaxMemoryMiB();
    const tiers: PriceTier[] = UNIKRAFT_TIERS.filter((t) => t.memory_mib <= maxMem).map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: t.rate,
      stopped_usd_per_day: 0,
      available: true,
    }));
    const cap = this.config.max_instances ?? 20;
    const billingModel = this.config.plan === "included_pool" ? "included_pool" : "payg";
    const residency = inferUnikraftResidency(this.metro);
    const jurisdiction = residency === "eu" ? "eu_sovereign" : "us_entity";
    const notes: string[] = [
      "Unikraft Cloud microVMs (pay-as-you-go unless plan=included_pool; sandbox plugin exec)",
      `metro ${this.metro}`,
    ];
    const bench = readBenchmarkNote(this.instanceId, {
      overridePath: this.config.benchmark_history_path,
      kind: "unikraft-cloud",
    });
    if (bench) notes.push(bench);

    return {
      currency: "USD",
      billing_model: billingModel,
      source: "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers: tiers.length > 0 ? tiers : [{
        size: "2vcpu-2gb",
        vcpu: 2,
        memory_mib: 2048,
        running_usd_per_hour: 0.06,
        stopped_usd_per_day: 0,
        available: true,
      }],
      data_locality: {
        residency,
        region: this.metro,
        jurisdiction,
      },
      quotas: {
        active_sandboxes: { used, limit: cap, remaining: Math.max(0, cap - used) },
        can_start: used < cap,
        ...(used >= cap
          ? { start_blocked_reason: `Unikraft Cloud metro ${this.metro} holds ${used} of ${cap} active microVMs` }
          : {}),
      },
      notes: notes.join(" · "),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `unikraft-cloud has no readiness step ${step}`,
      );
    }
    try {
      const { all } = await this.listInstances();
      return {
        holds: true,
        detail: `Unikraft Cloud API reachable on metro ${this.metro} (${all.length} instance(s))`,
      };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: `Set UKC_TOKEN in ~/.config/somewhere/secrets.env and verify ${this.apiBase} reachability.`,
      };
    }
  }
}

export function createUnikraftCloudProvider(
  options?: UnikraftCloudProviderOptions,
): ComputeProviderApp<UnikraftCloudConfig, UnikraftCloudInstance> {
  const { base, manifestMetro } = resolveUnikraftEndpoint(options);
  return defineComputeProvider<UnikraftCloudConfig, UnikraftCloudInstance>({
    kind: "unikraft-cloud",
    package: { bundle: "sw-kind-unikraft-cloud", version: "0.1.0", publisher: "somewhere" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        metro: { type: "string", pattern: "^[a-z]{3}[0-9]*$" },
        from: { type: "string", minLength: 1 },
        image: { type: "string", minLength: 1 },
        plugin_image: { type: "string", minLength: 1 },
        plugin_name: { type: "string", minLength: 1 },
        memory_mib: { type: "integer", minimum: 64, maximum: MAX_MEMORY_MIB },
        vcpus: { type: "integer", minimum: 1, maximum: 16 },
        plan: { type: "string", enum: ["payg", "included_pool"] },
        scale_to_zero: { type: "boolean" },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 64, maximum: MAX_MEMORY_MIB },
        max_instances: { type: "integer", minimum: 1, maximum: 1000 },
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
          name: DEST_UNIKRAFT_API,
          base,
          account: "UKC_TOKEN",
          credential: { kind: "bearer" },
        },
      ],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new UnikraftCloudInstance(
        setup.instance,
        config ?? {},
        setup.net,
        base,
        manifestMetro,
        options,
      );
    },
  });
}
