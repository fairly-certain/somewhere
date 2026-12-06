/**
 * Forge compute provider for Freestyle Cloud VMs (`api.freestyle.sh` `/v5`).
 *
 * All outbound traffic travels through `sw-broker` over a single declared
 * HTTPS destination (`Authorization: Bearer <FREESTYLE_API_KEY>` added by the broker).
 */
import { createHash } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  buildStagedStdinRunCommand,
  cleanMetadata,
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
  parseCloudError,
  parseUpstreamJson,
  Ran,
  readAttempt,
  readBenchmarkNote,
  readForgeMeta,
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  shouldUseOperationsLedger,
  sleepAbortable,
  stageStdinVerified,
  State,
  SW_META_ATTEMPT,
  SW_META_LEASE_UNTIL,
  SW_META_REAP_ACTION,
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
  type Clock,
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
  type ReapAction,
  type Resource,
  type RestoreRequest,
  type RunOutputWriter,
  type RunRequest,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_FREESTYLE_BASE = "https://api.freestyle.sh";
const DEST_API = "freestyle-api";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_REPLACES_VM_META = "sw.replaces_vm";
const SW_ALLOC_OP_META = "sw.alloc_op";
const SW_RESTORE_OP_META = "sw.restore_op";

const DEFAULT_MAX_CONCURRENT_VMS = 10;
const DEFAULT_VCPUS = 2;
const DEFAULT_MEMORY_MIB = 4096;
const DEFAULT_TTL_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 250;
const DEFAULT_STATE_WAIT_TIMEOUT_MS = 90_000;

const PAGE_LIMIT = 100;
const MAX_PAGES = 100;

/** Freestyle `/v5/vms/{id}/exec-await` supports up to 1 MiB decoded base64 `stdin` inline. */
export const INLINE_STDIN_MAX_BYTES = 1024 * 1024;
/** Freestyle `/v5/vms/{id}/exec-await` inline wall-clock limit (ms). */
export const EXEC_INLINE_MAX_TIMEOUT_MS = 300_000;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;
const STDIN_STAGE_LABEL = "forge-freestyle";

const MAX_META_ENTRIES = 64;
const MAX_META_LEN = 63;
const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Freestyle PAYG compute rates ($0.04032/vCPU-h + $0.0129/GiB-h). */
export const FREESTYLE_RATE_PER_VCPU_HOUR = 0.04032;
export const FREESTYLE_RATE_PER_GIB_HOUR = 0.0129;

export const FREESTYLE_FREE_POOL_NOTE =
  "Freestyle Free tier hard-stop pool (200 vCPU-h, 400 GiB-h RAM, 10 concurrent VMs/mo)";

export const FREESTYLE_PAYG_TIERS: Array<{
  size: string;
  vcpu: number;
  memory_mib: number;
  rate: number;
  stopped_day: number;
}> = [
  {
    size: "1vcpu-2gb",
    vcpu: 1,
    memory_mib: 2048,
    rate: Number((1 * FREESTYLE_RATE_PER_VCPU_HOUR + 2 * FREESTYLE_RATE_PER_GIB_HOUR).toFixed(5)),
    stopped_day: 0.002,
  },
  {
    size: "2vcpu-4gb",
    vcpu: 2,
    memory_mib: 4096,
    rate: Number((2 * FREESTYLE_RATE_PER_VCPU_HOUR + 4 * FREESTYLE_RATE_PER_GIB_HOUR).toFixed(5)),
    stopped_day: 0.004,
  },
  {
    size: "4vcpu-8gb",
    vcpu: 4,
    memory_mib: 8192,
    rate: Number((4 * FREESTYLE_RATE_PER_VCPU_HOUR + 8 * FREESTYLE_RATE_PER_GIB_HOUR).toFixed(5)),
    stopped_day: 0.008,
  },
];

export interface FreestyleConfig {
  plan?: "free" | "payg";
  from?: string;
  vcpus?: number;
  memory_mib?: number;
  disk_gib?: number;
  idle_timeout_seconds?: number;
  max_concurrent_vms?: number;
  expose_ports?: number[];
  max_memory_mib?: number;
  region?: string;
  benchmark_history_path?: string;
}

export interface FreestyleRuntimeOptions extends OperationsLedgerOptions {
  pollIntervalMs?: number;
  stateWaitTimeoutMs?: number;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
}

export interface FreestyleProviderOptions extends FreestyleRuntimeOptions {
  base?: string;
}

/** Exact Freestyle `/v5` `VmResources` schema (`memory` and `storage` in MiB). */
export interface FreestyleVmResources {
  cpu: number;
  memory: number;
  storage: number;
}

/** Exact Freestyle `/v5` `Vm` schema. */
export interface FreestyleVm {
  id: string;
  slug?: string | null;
  displayName?: string | null;
  state: "starting" | "running" | "pausing" | "paused" | "stopped" | string;
  resources: FreestyleVmResources;
  snapshotId?: string | null;
  idleTimeoutSeconds?: number | null;
  autoDeleteSeconds?: number | null;
  ttlSeconds?: number | null;
  publicIpv6?: string | null;
  metadata?: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

/** Exact Freestyle `/v5` `ListVmsResponse` schema. */
export interface ListVmsResponse {
  vms: FreestyleVm[];
  totalCount: number;
  runningCount: number;
  startingCount: number;
  pausedCount: number;
  pausingCount?: number;
  stoppedCount: number;
}

/** Exact Freestyle `/v5` `Snapshot` schema. */
export interface FreestyleSnapshot {
  id: string;
  slug?: string | null;
  displayName?: string | null;
  sourceVmId?: string | null;
  public?: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Exact Freestyle `/v5` `SnapshotCreated` schema. */
export interface SnapshotCreatedResponse {
  snapshotId: string;
  snapshot: FreestyleSnapshot;
  sourceVmId?: string | null;
}

/** Exact Freestyle `/v5` `ListSnapshotsResponse` schema. */
export interface ListSnapshotsResponse {
  snapshots: FreestyleSnapshot[];
  totalCount: number;
}

/** Exact Freestyle `/v5` `CreateFirewallRuleRequest` schema (`additionalProperties: false`). */
export interface FreestyleFirewallEndpoint {
  cidr?: string | null;
  port?: number | null;
  protocol?: "tcp" | "udp" | "icmp" | null;
  public?: boolean | null;
  tunnelId?: string | null;
  vmId?: string | null;
  vpcId?: string | null;
}

export interface FreestyleFirewallRuleRequest {
  action: "allow";
  source: FreestyleFirewallEndpoint;
  destination: FreestyleFirewallEndpoint;
  description?: string | null;
}

/** Exact Freestyle `/v5` `TlsEndpoint` & `TlsRule` schemas. */
export interface FreestyleTlsEndpoint {
  host?: string | null;
  port?: number | null;
  public?: boolean | null;
  vmId?: string | null;
  vpcId?: string | null;
}

export interface FreestyleTlsRule {
  id: string;
  action: string;
  domain: string;
  protocol: string;
  description?: string | null;
  source: FreestyleTlsEndpoint;
  destination: FreestyleTlsEndpoint;
  forwardAuth?: { id: string } | null;
  freestyleAuth?: Record<string, unknown> | null;
  match?: Record<string, unknown> | null;
  redacted?: boolean;
  transform?: unknown[];
}

/** Exact Freestyle `/v5` `CreateTlsRuleRequest` schema (`additionalProperties: false`). */
export interface FreestyleCreateTlsRuleRequest {
  action: "allow";
  domain: string;
  protocol?: string | null;
  description?: string | null;
  source?: FreestyleTlsEndpoint;
  destination?: FreestyleTlsEndpoint;
  forwardAuth?: { id: string } | null;
  freestyleAuth?: Record<string, unknown> | null;
  match?: Record<string, unknown> | null;
  transform?: unknown[];
}

export interface ListTlsRulesResponse {
  rules: FreestyleTlsRule[];
  totalCount: number;
}

interface FreestylePublicErrorBody {
  code?: string;
  message?: string;
}

interface FreestyleOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

interface VmLookupContext {
  signal: AbortSignal | undefined;
  isWrite: boolean;
  action: string;
}

interface VmListCounts {
  totalCount: number;
  runningCount: number;
  startingCount: number;
  pausedCount: number;
  pausingCount: number;
  stoppedCount: number;
}

/** Validates the configured Freestyle API base URL. */
export function validateFreestyleBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `invalid Freestyle API base URL ${JSON.stringify(raw)}`,
    );
  }
  const protocolOk = parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopbackUrl(trimmed));
  if (!protocolOk) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Freestyle API base URL must use https:// (or http:// on loopback), got ${JSON.stringify(raw)}`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Freestyle API base URL must not contain credentials: ${JSON.stringify(raw)}`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Freestyle API base URL must not contain query parameters or fragments: ${JSON.stringify(raw)}`,
    );
  }
  return trimmed.replace(/\/+$/, "");
}

/** Maps exact Freestyle `/v5` `VmState` values to Somewhere `MachineState`. */
export function mapFreestyleState(raw?: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "running") return State.running();
  if (s === "paused" || s === "stopped") return State.stopped();
  if (s === "starting" || s === "pausing") return State.moving(s);
  return State.moving(raw || "starting");
}

/**
 * Encodes Forge metadata to strictly obey Freestyle `/v5` metadata limits:
 * up to 64 entries, keys <= 63 chars, values <= 63 chars.
 * Values longer than 63 chars (such as 64-char SHA-256 `sw.account_scope` or long
 * attempt keys) are losslessly split across `<key>.p0`, `<key>.p1`, ... chunks.
 */
export function encodeFreestyleMetadata(meta: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  // Prioritize sw.* / forge.* keys first so canonical keys are never evicted by user tags.
  const entries = Object.entries(meta)
    .filter(([k, v]) => k.length > 0 && typeof v === "string" && v.length > 0)
    .sort(([a], [b]) => {
      const aCanon = a.startsWith("sw.") || a.startsWith("forge.") ? 0 : 1;
      const bCanon = b.startsWith("sw.") || b.startsWith("forge.") ? 0 : 1;
      if (aCanon !== bCanon) return aCanon - bCanon;
      return a.localeCompare(b);
    });

  for (const [key, val] of entries) {
    if (key.length > MAX_META_LEN) continue;
    if (val.length <= MAX_META_LEN) {
      if (count >= MAX_META_ENTRIES) break;
      out[key] = val;
      count++;
      continue;
    }
    const chunks: string[] = [];
    for (let i = 0; i < val.length; i += MAX_META_LEN) {
      chunks.push(val.slice(i, i + MAX_META_LEN));
    }
    const partKeys = chunks.map((_, idx) => `${key}.p${idx}`);
    if (partKeys.some((pk) => pk.length > MAX_META_LEN)) continue;
    if (count + partKeys.length > MAX_META_ENTRIES) continue;
    for (let idx = 0; idx < chunks.length; idx++) {
      out[partKeys[idx]!] = chunks[idx]!;
      count++;
    }
  }
  return out;
}

/** Decodes Freestyle `/v5` metadata, reassembling any `<key>.p0`, `<key>.p1`, ... chunks. */
export function decodeFreestyleMetadata(raw?: Record<string, string>): Record<string, string> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, string> = {};
  const chunkGroups = new Map<string, Map<number, string>>();

  for (const [key, val] of Object.entries(raw)) {
    if (typeof val !== "string" || val.length === 0) continue;
    const match = key.match(/^(.+)\.p(\d+)$/);
    if (match) {
      const base = match[1]!;
      const idx = Number(match[2]!);
      let grp = chunkGroups.get(base);
      if (!grp) {
        grp = new Map<number, string>();
        chunkGroups.set(base, grp);
      }
      grp.set(idx, val);
    } else {
      out[key] = val;
    }
  }

  for (const [base, grp] of chunkGroups) {
    let assembled = "";
    let contiguous = true;
    for (let i = 0; i < grp.size; i++) {
      const piece = grp.get(i);
      if (piece === undefined) {
        contiguous = false;
        break;
      }
      assembled += piece;
    }
    if (contiguous && assembled.length > 0) {
      out[base] = assembled;
    }
  }

  return cleanMetadata(out);
}

function vmMeta(vm: FreestyleVm): Record<string, string> | undefined {
  return decodeFreestyleMetadata(vm.metadata);
}

function vmForgeName(vm: FreestyleVm): string {
  return vmMeta(vm)?.[NAME_META] ?? vm.displayName ?? vm.slug ?? vm.id;
}

function vmResourceId(vm: FreestyleVm): string {
  return vmMeta(vm)?.[SW_RESOURCE_ID_META] || vm.id;
}

function parseCreatedAtGeneration(createdAt?: string | null): number {
  if (!createdAt) return 1;
  const ms = Date.parse(createdAt);
  return Number.isFinite(ms) && ms > 0 ? Math.floor(ms) : 1;
}

function vmGeneration(vm: FreestyleVm): number {
  const rawMetaGen = vmMeta(vm)?.[SW_GENERATION_META];
  if (rawMetaGen !== undefined) {
    const parsed = Number(rawMetaGen);
    if (Number.isInteger(parsed) && parsed > 0) return parsed;
  }
  return parseCreatedAtGeneration(vm.createdAt);
}

function vmToResource(vm: FreestyleVm, defaultMemMiB: number): Resource {
  const meta = vmMeta(vm);
  const mem = typeof vm.resources?.memory === "number" && vm.resources.memory > 0 ? vm.resources.memory : defaultMemMiB;
  return {
    id: vmResourceId(vm),
    name: vmForgeName(vm),
    external_id: vm.id,
    generation: vmGeneration(vm),
    state: mapFreestyleState(vm.state),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: mem,
    actions: ["start", "stop"],
    ...(meta ? { metadata: meta } : {}),
  };
}

/** Builds a valid Freestyle `/v5` slug (`1-63` chars of `[a-z0-9-]`, no leading/trailing/repeated hyphens). */
export function toFreestyleSlug(instanceId: string, name: string): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48)
    .replace(/-+$/g, "");
  const suffix = createHash("sha256").update(`${instanceId}\0${name}`).digest("hex").slice(0, 12);
  const prefix = clean.length > 0 ? `${clean}-` : "vm-";
  return `${prefix}${suffix}`.slice(0, 63).replace(/-+$/g, "");
}

/** Builds a valid Freestyle `/v5` snapshot slug for idempotent capture reconciliation. */
export function snapshotSlugForKey(instanceId: string, key: string): string {
  return `forge-${createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 32)}`;
}

/** Builds a schema-valid Freestyle `/v5` `FirewallSpec` (`CreateFirewallRuleRequest` requires `action`, `source`, `destination`). */
export function buildFreestyleFirewall(exposePorts?: readonly number[]): { rules: FreestyleFirewallRuleRequest[] } {
  const rules: FreestyleFirewallRuleRequest[] = [
    {
      action: "allow",
      source: {},
      destination: { public: true },
    },
  ];
  const seen = new Set<number>();
  for (const port of exposePorts ?? []) {
    if (!Number.isInteger(port) || port < 1 || port > 65535 || seen.has(port)) continue;
    seen.add(port);
    rules.push({
      action: "allow",
      source: { public: true },
      destination: { port, protocol: "tcp" },
    });
  }
  return { rules };
}

export interface FreestyleVmTimeoutInputs {
  plan: "free" | "payg";
  reapAction?: ReapAction;
  ttlSeconds?: number;
  leaseUntil?: string;
  configIdleTimeoutSeconds?: number;
  defaultTtlSeconds: number;
  nowMs: number;
  fallbackTtlSeconds?: number | null;
  fallbackIdleTimeoutSeconds?: number | null;
}

/**
 * Computes `ttlSeconds` vs `idleTimeoutSeconds` for Freestyle `POST /v5/vms`:
 * - `reap_action === "delete"` -> `ttlSeconds` (hard delete deadline)
 * - `reap_action === "stop"` -> `idleTimeoutSeconds` (pause on idle)
 * - Unspecified `reap_action` on PAYG -> `ttlSeconds` safety ceiling from `lease_until`/TTL/default
 * - Unspecified `reap_action` on Free pool -> `idleTimeoutSeconds` when configured/specified
 */
export function buildFreestyleVmTimeouts(
  opts: FreestyleVmTimeoutInputs,
): { ttlSeconds?: number; idleTimeoutSeconds?: number } {
  const leaseRemaining =
    opts.leaseUntil !== undefined
      ? (() => {
          const parsed = Date.parse(opts.leaseUntil);
          if (!Number.isFinite(parsed)) return undefined;
          return Math.max(60, Math.ceil((parsed - opts.nowMs) / 1000));
        })()
      : undefined;

  const explicitSeconds =
    opts.ttlSeconds !== undefined
      ? Math.max(60, Math.round(opts.ttlSeconds))
      : leaseRemaining;

  if (opts.reapAction === "delete") {
    const ttl =
      explicitSeconds ??
      (typeof opts.fallbackTtlSeconds === "number" && opts.fallbackTtlSeconds > 0
        ? Math.max(60, Math.round(opts.fallbackTtlSeconds))
        : Math.max(60, Math.round(opts.defaultTtlSeconds)));
    return { ttlSeconds: ttl };
  }

  if (opts.reapAction === "stop") {
    const idle =
      explicitSeconds ??
      (opts.configIdleTimeoutSeconds !== undefined
        ? Math.max(60, Math.round(opts.configIdleTimeoutSeconds))
        : typeof opts.fallbackIdleTimeoutSeconds === "number" && opts.fallbackIdleTimeoutSeconds > 0
          ? Math.max(60, Math.round(opts.fallbackIdleTimeoutSeconds))
          : undefined);
    const out: { ttlSeconds?: number; idleTimeoutSeconds?: number } = {};
    if (idle !== undefined) out.idleTimeoutSeconds = idle;
    // Preserve an existing PAYG hard TTL ceiling if the replaced VM had one set.
    if (
      opts.plan !== "free" &&
      typeof opts.fallbackTtlSeconds === "number" &&
      opts.fallbackTtlSeconds > 0
    ) {
      out.ttlSeconds = leaseRemaining ?? Math.max(60, Math.round(opts.fallbackTtlSeconds));
    }
    return out;
  }

  if (opts.plan !== "free") {
    const ttl =
      explicitSeconds ??
      (typeof opts.fallbackTtlSeconds === "number" && opts.fallbackTtlSeconds > 0
        ? Math.max(60, Math.round(opts.fallbackTtlSeconds))
        : Math.max(60, Math.round(opts.defaultTtlSeconds)));
    return {
      ttlSeconds: ttl,
      ...(opts.configIdleTimeoutSeconds !== undefined
        ? { idleTimeoutSeconds: Math.max(60, Math.round(opts.configIdleTimeoutSeconds)) }
        : {}),
    };
  }

  const idle =
    explicitSeconds ??
    (opts.configIdleTimeoutSeconds !== undefined
      ? Math.max(60, Math.round(opts.configIdleTimeoutSeconds))
      : typeof opts.fallbackIdleTimeoutSeconds === "number" && opts.fallbackIdleTimeoutSeconds > 0
        ? Math.max(60, Math.round(opts.fallbackIdleTimeoutSeconds))
        : undefined);
  return idle !== undefined ? { idleTimeoutSeconds: idle } : {};
}

function stripReplacedVmId(ep: FreestyleTlsEndpoint | undefined, replacedVmId: string): FreestyleTlsEndpoint {
  if (!ep) return {};
  const out: FreestyleTlsEndpoint = {};
  if (ep.host !== undefined && ep.host !== null) out.host = ep.host;
  if (ep.port !== undefined && ep.port !== null) out.port = ep.port;
  if (ep.public !== undefined && ep.public !== null) out.public = ep.public;
  if (ep.vpcId !== undefined && ep.vpcId !== null) out.vpcId = ep.vpcId;
  if (ep.vmId !== undefined && ep.vmId !== null && ep.vmId !== replacedVmId) {
    out.vmId = ep.vmId;
  }
  return out;
}

/**
 * Converts existing `GET /v5/tls?vmId={replacedVmId}` rules into `CreateTlsRuleRequest`
 * entries suitable for `POST /v5/vms` `tls.rules` (stripping read-only fields and clearing
 * `vmId === replacedVmId` so endpoints bind to the newly created replacement VM).
 */
export function toCreateTlsRulesForReplacement(
  rules: readonly FreestyleTlsRule[],
  replacedVmId: string,
): FreestyleCreateTlsRuleRequest[] {
  const out: FreestyleCreateTlsRuleRequest[] = [];
  for (const rule of rules) {
    if (rule.action !== "allow" || typeof rule.domain !== "string" || !rule.domain.trim()) {
      continue;
    }
    const req: FreestyleCreateTlsRuleRequest = {
      action: "allow",
      domain: rule.domain,
      source: stripReplacedVmId(rule.source, replacedVmId),
      destination: stripReplacedVmId(rule.destination, replacedVmId),
    };
    if (rule.protocol) req.protocol = rule.protocol;
    if (rule.description) req.description = rule.description;
    if (rule.forwardAuth) req.forwardAuth = { id: rule.forwardAuth.id };
    else if (rule.freestyleAuth) req.freestyleAuth = rule.freestyleAuth;
    if (rule.match) req.match = rule.match;
    if (!rule.redacted && Array.isArray(rule.transform) && rule.transform.length > 0) {
      req.transform = rule.transform;
    }
    out.push(req);
  }
  return out;
}

function validatePosixEnv(env: Record<string, string> | undefined, resource: string): Record<string, string> | undefined {
  if (!env) return undefined;
  const entries = Object.entries(env);
  if (entries.length === 0) return undefined;
  const validated: Record<string, string> = {};
  for (const [key, val] of entries) {
    if (!POSIX_ENV_KEY_RE.test(key)) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `invalid POSIX environment variable name ${JSON.stringify(key)}`,
      )
        .withAction("exec")
        .withResource(resource);
    }
    validated[key] = val;
  }
  return validated;
}

function parsePublicErrorBody(res: HttpResponse): FreestylePublicErrorBody {
  try {
    const body = res.json<unknown>();
    if (body && typeof body === "object" && !Array.isArray(body)) {
      const obj = body as Record<string, unknown>;
      return {
        code: typeof obj.code === "string" ? obj.code : undefined,
        message: typeof obj.message === "string" ? obj.message : undefined,
      };
    }
  } catch {
    // Non-JSON error body.
  }
  return {};
}

function isValidVmObject(raw: unknown): raw is FreestyleVm {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.id === "string" &&
    typeof obj.state === "string" &&
    obj.resources !== null &&
    typeof obj.resources === "object" &&
    !Array.isArray(obj.resources)
  );
}

class FreestyleInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  private readonly defaultVcpus: number;
  private readonly defaultMemMiB: number;
  private readonly pollIntervalMs: number;
  private readonly stateWaitTimeoutMs: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly operationsLedgerEnabled: boolean;
  private readonly runningCache = new Map<string, string>();
  private readonly vmCache: EventualConsistencyCache<FreestyleVm, VmLookupContext>;

  constructor(
    private readonly instanceId: string,
    private readonly config: FreestyleConfig,
    private readonly clock: Clock,
    private readonly net: Net,
    apiBase: string,
    runtime?: FreestyleRuntimeOptions,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtime);
    this.defaultVcpus = config.vcpus ?? DEFAULT_VCPUS;
    this.defaultMemMiB = config.memory_mib ?? DEFAULT_MEMORY_MIB;
    this.defaultTtlSeconds = config.idle_timeout_seconds ?? DEFAULT_TTL_SECONDS;
    this.pollIntervalMs = runtime?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.stateWaitTimeoutMs = runtime?.stateWaitTimeoutMs ?? DEFAULT_STATE_WAIT_TIMEOUT_MS;
    this.guestExecReadyTimeoutMs = runtime?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtime?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtime?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Freestyle",
      instanceId,
      maxGlobal: runtime?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtime?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtime?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.vmCache = new EventualConsistencyCache<FreestyleVm, VmLookupContext>({
      idOf: (vm) => vm.id,
      nameOf: vmForgeName,
      labelsOf: vmMeta,
      withLabels: (vm, labels) => {
        vm.metadata = encodeFreestyleMetadata(labels);
        return vm;
      },
      fetchById: (id, lookup) =>
        lookup.isWrite
          ? orUnknown(lookup.action, () => this.getVm(id, lookup.signal, lookup))
          : this.getVm(id, lookup.signal, lookup),
      isGone: () => false,
      accept: (vm) => this.isOwnedVm(vm),
      nameLabel: NAME_META,
    });
  }

  private isOwnedVm(vm: FreestyleVm): boolean {
    return isOwnedMachine(
      { name: vmForgeName(vm), id: vm.id, metadata: vmMeta(vm) },
      { instanceId: this.instanceId, requireManagedLabel: false },
    );
  }

  private cacheVm(vm: FreestyleVm): void {
    const name = vmForgeName(vm);
    this.vmCache.remember(vm);
    if (mapFreestyleState(vm.state).kind === "running") {
      this.runningCache.set(name, vm.id);
    } else {
      this.runningCache.delete(name);
      this.pruneRunningCache();
    }
  }

  private forgetVm(name?: string, id?: string): void {
    this.vmCache.forget(name, id);
    this.pruneRunningCache();
  }

  private pruneRunningCache(): void {
    for (const [name, id] of this.runningCache) {
      if (this.vmCache.idForName(name) !== id) this.runningCache.delete(name);
    }
  }

  private hydrateVm(vm: FreestyleVm, fallbackName?: string): FreestyleVm {
    return this.vmCache.hydrate(vm, fallbackName);
  }

  private fallbackResource(name: string): Resource {
    return {
      id: name,
      name,
      generation: 0,
      state: State.stopped(),
      platform: { os: "linux", arch: "amd64" },
      memory_mib: this.defaultMemMiB,
      actions: ["start", "stop"],
    };
  }

  private resolveMetadata(cx: AllocateContext | EffectContext, name: string, request?: AllocateRequest): Record<string, string> {
    const base: Record<string, string> =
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

  private async apiHttp(
    action: string,
    opts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    const isWrite = opts.method.toUpperCase() !== "GET" && opts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_API, { timeoutMs: 30_000, ...opts });
      if (res.status === 401 || res.status === 403) {
        throw mapUpstreamHttpError(res, { provider: "freestyle", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<FreestyleOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_API,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Freestyle rejected FREESTYLE_API_KEY (HTTP 401)",
        parseOperation: (res) =>
          parseUpstreamJson<FreestyleOperation>(res, {
            provider: "freestyle",
            action: "inventory",
            isWrite: false,
          }),
        signal,
      },
    });
  }

  private parseListVmsResponse(res: HttpResponse): ListVmsResponse {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "freestyle",
      action: "inventory",
      isWrite: false,
    });
    if (
      payload &&
      typeof payload === "object" &&
      !Array.isArray(payload) &&
      Array.isArray((payload as { vms?: unknown }).vms)
    ) {
      const p = payload as Partial<ListVmsResponse> & { vms: FreestyleVm[] };
      return {
        vms: p.vms,
        totalCount: typeof p.totalCount === "number" ? p.totalCount : p.vms.length,
        runningCount: typeof p.runningCount === "number" ? p.runningCount : p.vms.filter((v) => v.state === "running").length,
        startingCount: typeof p.startingCount === "number" ? p.startingCount : p.vms.filter((v) => v.state === "starting").length,
        pausedCount: typeof p.pausedCount === "number" ? p.pausedCount : p.vms.filter((v) => v.state === "paused").length,
        pausingCount: typeof p.pausingCount === "number" ? p.pausingCount : p.vms.filter((v) => v.state === "pausing").length,
        stoppedCount: typeof p.stoppedCount === "number" ? p.stoppedCount : p.vms.filter((v) => v.state === "stopped").length,
      };
    }
    throw invalidUpstreamEnvelope(res, "ListVmsResponse { vms: [...], totalCount, ... }", {
      provider: "freestyle",
      action: "inventory",
      isWrite: false,
    });
  }

  private async listVms(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ owned: FreestyleVm[]; all: FreestyleVm[]; counts: VmListCounts; etag?: string; notModified?: boolean }> {
    const all: FreestyleVm[] = [];
    let offset = 0;
    let firstEtag: string | undefined;
    let counts: VmListCounts = {
      totalCount: 0,
      runningCount: 0,
      startingCount: 0,
      pausedCount: 0,
      pausingCount: 0,
      stoppedCount: 0,
    };

    for (let pageIdx = 0; pageIdx < MAX_PAGES; pageIdx++) {
      const path = `/v5/vms?limit=${PAGE_LIMIT}&offset=${offset}`;
      const res = await fetchWithEtag(this.net, DEST_API, {
        method: "GET",
        path,
        ifNoneMatch: pageIdx === 0 ? ifNoneMatch : undefined,
        signal,
      });
      if (pageIdx === 0 && res.notModified) {
        return { owned: [], all: [], counts, etag: res.etag, notModified: true };
      }
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res.response, { provider: "freestyle", action: "inventory", isWrite: false });
      }
      if (pageIdx === 0) firstEtag = res.etag;
      const page = this.parseListVmsResponse(res.response);
      if (pageIdx === 0) {
        counts = {
          totalCount: page.totalCount,
          runningCount: page.runningCount,
          startingCount: page.startingCount,
          pausedCount: page.pausedCount,
          pausingCount: page.pausingCount ?? 0,
          stoppedCount: page.stoppedCount,
        };
      }
      all.push(...page.vms);
      offset += page.vms.length;
      if (page.vms.length === 0 || all.length >= page.totalCount || page.vms.length < PAGE_LIMIT) {
        break;
      }
    }

    const owned = all.filter((vm) => this.isOwnedVm(vm));
    return { owned, all, counts, etag: firstEtag };
  }

  private async probeVm(
    idOrSlug: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<{ kind: "absent" } | { kind: "present"; vm: FreestyleVm } | { kind: "transient"; status: number }> {
    const res = await this.net.http(DEST_API, { method: "GET", path: `/v5/vms/${encodeURIComponent(idOrSlug)}`, signal });
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, {
        provider: "freestyle",
        action: opts?.action ?? "inventory",
        resource: idOrSlug,
        isWrite: opts?.isWrite ?? false,
      });
    }
    if (res.status === 404) return { kind: "absent" };
    if (res.status === 200) {
      const raw = parseUpstreamJson<unknown>(res, {
        provider: "freestyle",
        action: opts?.action ?? "inventory",
        resource: idOrSlug,
        isWrite: opts?.isWrite ?? false,
      });
      if (!isValidVmObject(raw)) {
        throw invalidUpstreamEnvelope(res, "Freestyle Vm object with string id, state, and resources", {
          provider: "freestyle",
          action: opts?.action ?? "inventory",
          resource: idOrSlug,
          isWrite: opts?.isWrite ?? false,
        });
      }
      return { kind: "present", vm: raw };
    }
    return { kind: "transient", status: res.status };
  }

  private async getVm(
    idOrSlug: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<FreestyleVm | undefined> {
    const probe = await this.probeVm(idOrSlug, signal, opts);
    return probe.kind === "present" ? probe.vm : undefined;
  }

  private async waitSettled(vm: FreestyleVm, signal?: AbortSignal, action: Action = "create"): Promise<FreestyleVm> {
    let cur = vm;
    const deadline = Date.now() + this.stateWaitTimeoutMs;
    while (mapFreestyleState(cur.state).kind === "moving" && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getVm(cur.id, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateVm(fresh, vmForgeName(cur));
    }
    if (mapFreestyleState(cur.state).kind === "moving") {
      throw new OutcomeUnknown(action, `Freestyle VM ${cur.id} remained in moving state ${cur.state} after deadline`);
    }
    return cur;
  }

  private async waitState(
    vm: FreestyleVm,
    want: "running" | "stopped",
    signal?: AbortSignal,
    action: Action = want === "running" ? "start" : "stop",
  ): Promise<FreestyleVm> {
    let cur = vm;
    const deadline = Date.now() + this.stateWaitTimeoutMs;
    while (mapFreestyleState(cur.state).kind !== want && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getVm(cur.id, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateVm(fresh, vmForgeName(cur));
    }
    if (mapFreestyleState(cur.state).kind !== want) {
      throw new OutcomeUnknown(action, `Freestyle VM ${cur.id} did not reach ${want} (state=${cur.state})`);
    }
    return cur;
  }

  private async resizeVmIfNeeded(
    vm: FreestyleVm,
    desired: { cpu?: number; memory?: number; storage?: number },
    action: Action,
    resource: string,
    signal?: AbortSignal,
  ): Promise<FreestyleVm> {
    const req: Record<string, number> = {};
    if (desired.cpu !== undefined && desired.cpu > (vm.resources?.cpu ?? 0)) {
      req.cpu = desired.cpu;
    }
    if (desired.memory !== undefined && desired.memory > (vm.resources?.memory ?? 0)) {
      req.memory = desired.memory;
    }
    // Freestyle `/v5/vms/{id}/resize` only grows storage (and only while running).
    if (
      desired.storage !== undefined &&
      desired.storage > (vm.resources?.storage ?? 0) &&
      mapFreestyleState(vm.state).kind === "running"
    ) {
      req.storage = desired.storage;
    }
    if (Object.keys(req).length === 0) return vm;

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/v5/vms/${encodeURIComponent(vm.id)}/resize`,
      json: req,
      timeoutMs: 60_000,
      signal,
    });
    if (res.status === 200) {
      const resized = parseUpstreamJson<unknown>(res, {
        provider: "freestyle",
        action,
        resource,
        isWrite: true,
      });
      if (!isValidVmObject(resized)) {
        throw invalidUpstreamEnvelope(res, "Freestyle Vm object from /resize", {
          provider: "freestyle",
          action,
          resource,
          isWrite: true,
        });
      }
      return resized;
    }
    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
      action,
      resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async pauseVmAndWait(
    vm: FreestyleVm,
    key: string,
    action: Action,
    resource: string,
    signal?: AbortSignal,
  ): Promise<FreestyleVm> {
    let cur = await this.waitSettled(vm, signal, action);
    if (mapFreestyleState(cur.state).kind === "stopped") return cur;

    const pauseRes = await this.apiHttp(action, {
      method: "POST",
      path: `/v5/vms/${encodeURIComponent(cur.id)}/pause`,
      headers: { "Idempotency-Key": `${key}-pause` },
      timeoutMs: 60_000,
      signal,
    });
    if (pauseRes.status === 200) {
      const parsed = parseUpstreamJson<unknown>(pauseRes, {
        provider: "freestyle",
        action,
        resource,
        isWrite: true,
      });
      if (!isValidVmObject(parsed)) {
        throw invalidUpstreamEnvelope(pauseRes, "Freestyle Vm object from /pause", {
          provider: "freestyle",
          action,
          resource,
          isWrite: true,
        });
      }
      cur = parsed;
    } else if (pauseRes.status === 409) {
      // VM may have already transitioned to paused/stopped concurrently; verify via GET.
      const fresh = await orUnknown(action, () => this.getVm(cur.id, signal, { isWrite: true, action }));
      if (!fresh) {
        throw new OutcomeUnknown(action, `Freestyle VM ${cur.id} disappeared during pause`);
      }
      cur = fresh;
    } else {
      throw new OutcomeUnknown(
        action,
        `Freestyle /v5/vms/${cur.id}/pause returned HTTP ${pauseRes.status}: ${parseCloudError(pauseRes).message}`,
      );
    }

    return await this.waitState(cur, "stopped", signal, action);
  }

  private maxConcurrentVms(): number {
    return this.config.max_concurrent_vms ?? DEFAULT_MAX_CONCURRENT_VMS;
  }

  private admitCapacity(action: Action, name: string, activeCount: number): void {
    const cap = this.maxConcurrentVms();
    if (activeCount >= cap) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Freestyle pool holds ${activeCount} of ${cap} allowed concurrent VMs; delete or pause one before creating ${name}`,
      )
        .withAction(action)
        .withResource(name);
    }
  }

  private findOwned(owned: FreestyleVm[], nameOrId: string): FreestyleVm | undefined {
    return owned.find((vm) => vmForgeName(vm) === nameOrId || vmResourceId(vm) === nameOrId || vm.id === nameOrId);
  }

  // ---- accountIdentity & inventory ----------------------------------------

  async accountIdentity(_cx: ReadContext): Promise<AccountIdentity | undefined> {
    // Freestyle /v5 exposes no account identity endpoint; leave undefined so distinct
    // API keys on the same host are never merged into one spend scope.
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified } = await this.listVms(cx.signal, query.if_none_match);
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
        ? owned.filter((vm) => wanted.has(vmForgeName(vm)) || wanted.has(vm.id) || wanted.has(vmResourceId(vm)))
        : owned;
      return {
        resources: filtered.map((vm) => vmToResource(vm, this.defaultMemMiB)),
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

  // ---- allocate / delete --------------------------------------------------

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `fs-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    const desiredCpu = request.spec.cpus ?? this.config.vcpus;
    const desiredMemMiB = request.spec.memory_mib ?? this.config.memory_mib;
    const desiredStorageMiB = this.config.disk_gib !== undefined ? this.config.disk_gib * 1024 : undefined;
    const desiredResources = { cpu: desiredCpu, memory: desiredMemMiB, storage: desiredStorageMiB };

    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        let vm = prev.operation.response as FreestyleVm;
        if (vmForgeName(vm) !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${vmForgeName(vm)}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        const fresh = await this.getVm(vm.id, cx.signal, { isWrite: true, action: "create" }).catch(() => undefined);
        if (fresh) {
          fresh.metadata = { ...(vm.metadata ?? {}), ...(fresh.metadata ?? {}) };
          vm = fresh;
        }
        let settled = await this.waitSettled(vm, cx.signal, "create");
        settled = await this.resizeVmIfNeeded(settled, desiredResources, "create", name, cx.signal);
        settled.metadata = { ...(vm.metadata ?? {}), ...(settled.metadata ?? {}) };
        this.cacheVm(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        return { action: "create", resource: vmToResource(settled, this.defaultMemMiB), repeated: true, native: settled as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    let listed: { owned: FreestyleVm[]; all: FreestyleVm[]; counts: VmListCounts } | undefined;
    try {
      listed = await this.listVms(cx.signal);
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.owned.find(
        (vm) => readAttempt(vmMeta(vm)) === cx.key || readForgeMeta(vmMeta(vm), SW_ALLOC_OP_META) === cx.key,
      );
      if (byKey) {
        const existingName = vmForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        let settled = await this.waitSettled(byKey, cx.signal, "create");
        settled = await this.resizeVmIfNeeded(settled, desiredResources, "create", name, cx.signal);
        settled.metadata = { ...(byKey.metadata ?? {}), ...(settled.metadata ?? {}) };
        this.cacheVm(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        return { action: "create", resource: vmToResource(settled, this.defaultMemMiB), repeated: true, native: settled as unknown as JsonValue };
      }
      const existing = this.findOwned(listed.owned, name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapFreestyleState(existing.state) });
      this.admitCapacity("create", name, listed.counts.runningCount + listed.counts.startingCount);
    }

    const metadata = this.resolveMetadata(cx, name, request);
    const wireMeta = encodeFreestyleMetadata(metadata);
    const snapshotId = request.spec.source ?? this.config.from;
    const timeouts = buildFreestyleVmTimeouts({
      plan: this.config.plan === "free" ? "free" : "payg",
      reapAction: request.reap_action,
      ttlSeconds: request.ttl_seconds ?? cx.ttlSeconds,
      leaseUntil: request.lease_until ?? readForgeMeta(metadata, SW_META_LEASE_UNTIL),
      configIdleTimeoutSeconds: this.config.idle_timeout_seconds,
      defaultTtlSeconds: this.defaultTtlSeconds,
      nowMs: this.clock.now().getTime(),
    });

    const payload: Record<string, unknown> = {
      displayName: name,
      slug: toFreestyleSlug(this.instanceId, name),
      firewall: buildFreestyleFirewall(this.config.expose_ports),
      ...(snapshotId ? { snapshotId } : {}),
      ...(timeouts.ttlSeconds !== undefined ? { ttlSeconds: timeouts.ttlSeconds } : {}),
      ...(timeouts.idleTimeoutSeconds !== undefined ? { idleTimeoutSeconds: timeouts.idleTimeoutSeconds } : {}),
      metadata: wireMeta,
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/v5/vms",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const created = parseUpstreamJson<unknown>(res, {
        provider: "freestyle",
        action: "create",
        resource: name,
        isWrite: true,
      });
      if (!isValidVmObject(created)) {
        throw invalidUpstreamEnvelope(res, "Freestyle Vm object", {
          provider: "freestyle",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      created.metadata = { ...wireMeta, ...(created.metadata ?? {}) };
      let settled = await this.waitSettled(created, cx.signal, "create");
      settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
      settled = await this.resizeVmIfNeeded(
        settled,
        { cpu: desiredCpu, memory: desiredMemMiB, storage: desiredStorageMiB },
        "create",
        name,
        cx.signal,
      );
      settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
      this.cacheVm(settled);
      await this.ensureExecReady(settled, "create", cx.signal);
      return {
        action: "create",
        resource: vmToResource(settled, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }

    const mapped = mapUpstreamHttpError(res, {
      provider: "freestyle",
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
      const vm = prev.operation.response as FreestyleVm;
      if (vm.id !== request.id && vmResourceId(vm) !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${vmResourceId(vm)}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      this.forgetVm(vmForgeName(vm), vm.id);
      return { action: "delete", resource: vmToResource(vm, this.defaultMemMiB), repeated: true, native: vm as unknown as JsonValue };
    }

    const owned = await orUnknown("delete", async () => (await this.listVms(cx.signal)).owned);
    let target = owned.find((vm) => vm.id === request.id || vmResourceId(vm) === request.id || vmForgeName(vm) === request.id);
    if (!target) {
      const direct = await orUnknown("delete", () => this.getVm(request.id, cx.signal, { isWrite: true, action: "delete" }));
      if (direct) {
        this.hydrateVm(direct);
        if (this.isOwnedVm(direct)) target = direct;
      } else {
        this.forgetVm(undefined, request.id);
      }
    }
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Freestyle VM ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = vmForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapFreestyleState(target.state) });
    if (vmGeneration(target) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${vmGeneration(target)}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v5/vms/${encodeURIComponent(target.id)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 204 || res.status === 200 || res.status === 202) {
      if (res.status !== 204 && res.body.byteLength > 0) {
        parseUpstreamJson<unknown>(res, {
          provider: "freestyle",
          action: "delete",
          resource: targetName,
          isWrite: true,
        });
      }
      this.forgetVm(targetName, target.id);
      return {
        action: "delete",
        resource: vmToResource(target, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: target as unknown as JsonValue,
      };
    }
    if (res.status === 404) this.forgetVm(targetName, target.id);
    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- start / stop -------------------------------------------------------

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const expectedSuffix = action === "start" ? "/start" : "/pause";
      if (prev.operation.method !== "POST" || !prev.operation.path.endsWith(expectedSuffix)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { vm: FreestyleVm; changed: boolean };
      this.cacheVm(payload.vm);
      return {
        action,
        resource: vmToResource(payload.vm, this.defaultMemMiB),
        changed: payload.changed,
        repeated: true,
        native: payload as unknown as JsonValue,
      };
    }

    const owned = await orUnknown(action, async () => (await this.listVms(cx.signal)).owned);
    let found = this.findOwned(owned, target.resource);
    if (!found) {
      found = await this.vmCache.resolveByName(target.resource, { signal: cx.signal, isWrite: true, action });
    }
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    if (mapFreestyleState(found!.state).kind === "moving") {
      found = this.hydrateVm(await this.waitSettled(found!, cx.signal, action), target.resource);
    }
    const curState = mapFreestyleState(found!.state);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && vmGeneration(found!) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${vmGeneration(found!)}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      this.cacheVm(found!);
      if (desired === "running") await this.ensureExecReady(found!, action, cx.signal);
      return { action, resource: vmToResource(found!, this.defaultMemMiB), changed: false, repeated: false, native: found as unknown as JsonValue };
    }

    const endpoint = action === "start" ? "start" : "pause";
    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/v5/vms/${encodeURIComponent(found!.id)}/${endpoint}`,
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200) {
      const parsed = parseUpstreamJson<unknown>(res, {
        provider: "freestyle",
        action,
        resource: target.resource,
        isWrite: true,
      });
      if (!isValidVmObject(parsed)) {
        throw invalidUpstreamEnvelope(res, "Freestyle Vm object", {
          provider: "freestyle",
          action,
          resource: target.resource,
          isWrite: true,
        });
      }
      parsed.metadata = { ...(found!.metadata ?? {}), ...(parsed.metadata ?? {}) };
      const settled = await this.waitState(parsed, desired, cx.signal, action);
      settled.metadata = { ...(found!.metadata ?? {}), ...(settled.metadata ?? {}) };
      this.hydrateVm(settled, target.resource);
      this.cacheVm(settled);
      if (desired === "running") await this.ensureExecReady(settled, action, cx.signal);
      return {
        action,
        resource: vmToResource(settled, this.defaultMemMiB),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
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

  // ---- run & exec hardening -----------------------------------------------

  private async execVm(
    vmId: string,
    command: string,
    opts: {
      env?: Record<string, string>;
      stdinBase64?: string;
      timeoutMs: number;
      signal?: AbortSignal;
      machineName?: string;
      httpTimeoutMs?: number;
    },
  ): Promise<{ kind: "ran"; exitCode: number; stdout: string; stderr: string } | { kind: "not_running"; state: MachineState }> {
    const resource = opts.machineName ?? vmId;
    let release: () => void;
    try {
      release = await this.execGuard.acquire(vmId, { signal: opts.signal, resource, action: "exec" });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    const clampedTimeoutMs = Math.min(EXEC_INLINE_MAX_TIMEOUT_MS, Math.max(1, Math.round(opts.timeoutMs)));
    const payload: Record<string, unknown> = {
      command,
      ...(opts.env && Object.keys(opts.env).length > 0 ? { env: opts.env } : {}),
      ...(opts.stdinBase64 !== undefined ? { stdin: opts.stdinBase64 } : {}),
      timeoutMs: clampedTimeoutMs,
    };

    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, {
        method: "POST",
        path: `/v5/vms/${encodeURIComponent(vmId)}/exec-await`,
        json: payload,
        timeoutMs: opts.httpTimeoutMs ?? Math.max(30_000, clampedTimeoutMs + 15_000),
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

    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, { provider: "freestyle", action: "exec", resource, isWrite: true });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Freestyle VM ${resource} not found`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status === 400) {
      const errBody = parsePublicErrorBody(res);
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, errBody.message || `invalid exec request for ${resource}`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status === 408) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out (HTTP 408)`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status === 409) {
      const errBody = parsePublicErrorBody(res);
      if (errBody.code === "VM_NON_RESPONSIVE") {
        throw new OutcomeUnknown(
          "exec",
          errBody.message || `Freestyle VM ${resource} stopped responding mid-command (VM_NON_RESPONSIVE)`,
        );
      }
      return { kind: "not_running", state: State.stopped() };
    }
    if (res.status !== 200) {
      const parsed = parseCloudError(res);
      throw new OutcomeUnknown("exec", parsed.message || `Freestyle /exec-await returned HTTP ${res.status}`);
    }

    const body = parseUpstreamJson<{
      statusCode?: number | null;
      stdout?: string | null;
      stderr?: string | null;
    }>(res, {
      provider: "freestyle",
      action: "exec",
      resource,
      isWrite: true,
    });
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw invalidUpstreamEnvelope(res, "ExecResponse object", {
        provider: "freestyle",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (body.statusCode === null || body.statusCode === undefined) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} was killed by timeout`)
        .withAction("exec")
        .withResource(resource);
    }
    const exitCode = requireExitStatus(body.statusCode, "freestyle /v5/vms/{id}/exec-await");
    return {
      kind: "ran",
      exitCode,
      stdout: typeof body.stdout === "string" ? body.stdout : "",
      stderr: typeof body.stderr === "string" ? body.stderr : "",
    };
  }

  private guestExec(vmId: string, machineName: string): GuestExec {
    return async (command, options) => {
      const res = await this.execVm(vmId, command, {
        timeoutMs: Math.max(1, Math.round(options.timeoutSeconds * 1000)),
        signal: options.signal,
        machineName,
        httpTimeoutMs: options.httpTimeoutMs,
      });
      if (res.kind === "not_running") {
        return { kind: "not_running", state: res.state };
      }
      return { kind: "ran", exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
    };
  }

  private async ensureExecReady(vm: FreestyleVm, action: Action, signal?: AbortSignal): Promise<void> {
    if (mapFreestyleState(vm.state).kind !== "running") return;
    const name = vmForgeName(vm);
    await waitForExecReady({
      exec: this.guestExec(vm.id, name),
      resource: name,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const env = validatePosixEnv(request.env, request.machine);
    let cmd = buildGuestRunCommand({ ...request, env: undefined });

    const resolveTarget = async (allowCache: boolean): Promise<{ id: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cachedId = this.runningCache.get(request.machine);
        if (cachedId) return { id: cachedId, fromCache: true };
      }
      const owned = await orUnknown("exec", async () => (await this.listVms(cx.signal)).owned);
      let found = this.findOwned(owned, request.machine);
      if (!found) {
        found = await this.vmCache.resolveByName(request.machine, { signal: cx.signal, isWrite: true, action: "exec" });
      }
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Freestyle VM ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      this.cacheVm(found);
      const state = mapFreestyleState(found.state);
      if (state.kind !== "running") return Ran.notRunning(state);
      return { id: found.id, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { id: vmId, fromCache } = resolved;

    let stdinBase64: string | undefined;
    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        stdinBase64 = Buffer.from(request.stdin).toString("base64");
      } else {
        const staged = await stageStdinVerified({
          exec: this.guestExec(vmId, request.machine),
          stdin: request.stdin,
          instanceId: this.instanceId,
          key: cx.key,
          resource: request.machine,
          label: STDIN_STAGE_LABEL,
          signal: cx.signal,
          chunkBytes: STAGE_STDIN_CHUNK_BYTES,
          concurrency: Math.min(DEFAULT_STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
        });
        if (staged.kind === "not_running") return Ran.notRunning(staged.state);
        cmd = buildStagedStdinRunCommand({
          remotePath: staged.remotePath,
          sha256: staged.digest,
          command: cmd,
          label: STDIN_STAGE_LABEL,
          mismatchText: "stdin checksum mismatch",
        });
      }
    }

    let execRes: Awaited<ReturnType<FreestyleInstance["execVm"]>>;
    try {
      execRes = await this.execVm(vmId, cmd, {
        env,
        stdinBase64,
        timeoutMs: request.timeoutMs,
        signal: cx.signal,
        machineName: request.machine,
      });
    } catch (err) {
      // NEVER retry exec after OutcomeUnknown; only re-resolve on definite 404 (target absent) from stale runningCache.
      if (fromCache && err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        if (refreshed.id === vmId) throw err;
        vmId = refreshed.id;
        execRes = await this.execVm(vmId, cmd, {
          env,
          stdinBase64,
          timeoutMs: request.timeoutMs,
          signal: cx.signal,
          machineName: request.machine,
        });
      } else {
        throw err;
      }
    }

    if (execRes.kind === "not_running") {
      this.runningCache.delete(request.machine);
      return Ran.notRunning(execRes.state);
    }
    if (execRes.stdout) await output.stdout(execRes.stdout);
    if (execRes.stderr) await output.stderr(execRes.stderr);
    return Ran.exited(execRes.exitCode);
  }

  // ---- capture / restore / retire -----------------------------------------

  private parseListSnapshotsResponse(res: HttpResponse, action: Action): ListSnapshotsResponse {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "freestyle",
      action,
      isWrite: false,
    });
    if (
      payload &&
      typeof payload === "object" &&
      !Array.isArray(payload) &&
      Array.isArray((payload as { snapshots?: unknown }).snapshots)
    ) {
      const p = payload as Partial<ListSnapshotsResponse> & { snapshots: FreestyleSnapshot[] };
      return {
        snapshots: p.snapshots,
        totalCount: typeof p.totalCount === "number" ? p.totalCount : p.snapshots.length,
      };
    }
    throw invalidUpstreamEnvelope(res, "ListSnapshotsResponse { snapshots: [...], totalCount }", {
      provider: "freestyle",
      action,
      isWrite: false,
    });
  }

  private async listSnapshots(signal?: AbortSignal, action: Action = "checkpoint"): Promise<{ snapshots: FreestyleSnapshot[]; totalCount: number }> {
    const snapshots: FreestyleSnapshot[] = [];
    let offset = 0;
    let totalCount = 0;

    for (let pageIdx = 0; pageIdx < MAX_PAGES; pageIdx++) {
      const res = await this.apiHttp(action, {
        method: "GET",
        path: `/v5/snapshots?limit=${PAGE_LIMIT}&offset=${offset}`,
        signal,
      });
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res, { provider: "freestyle", action, isWrite: false });
      }
      const page = this.parseListSnapshotsResponse(res, action);
      if (pageIdx === 0) totalCount = page.totalCount;
      snapshots.push(...page.snapshots);
      offset += page.snapshots.length;
      if (page.snapshots.length === 0 || snapshots.length >= page.totalCount || page.snapshots.length < PAGE_LIMIT) {
        break;
      }
    }
    return { snapshots, totalCount };
  }

  private async getSnapshot(
    idOrSlug: string,
    signal?: AbortSignal,
    action: Action = "restore",
  ): Promise<FreestyleSnapshot | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v5/snapshots/${encodeURIComponent(idOrSlug)}`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status === 200) {
      const snap = parseUpstreamJson<unknown>(res, {
        provider: "freestyle",
        action,
        resource: idOrSlug,
        isWrite: false,
      });
      if (!snap || typeof snap !== "object" || Array.isArray(snap) || typeof (snap as { id?: unknown }).id !== "string") {
        throw invalidUpstreamEnvelope(res, "Freestyle Snapshot object with string id", {
          provider: "freestyle",
          action,
          resource: idOrSlug,
          isWrite: false,
        });
      }
      return snap as FreestyleSnapshot;
    }
    throw mapUpstreamHttpError(res, { provider: "freestyle", action, resource: idOrSlug, isWrite: false });
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; vm: FreestyleVm };
      const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: vmToResource(data.vm, this.defaultMemMiB),
        repeated: true,
        native: data as unknown as JsonValue,
      };
    }

    const owned = await orUnknown("checkpoint", async () => (await this.listVms(cx.signal)).owned);
    let found = this.findOwned(owned, target.resource);
    if (!found) {
      found = await this.vmCache.resolveByName(target.resource, { signal: cx.signal, isWrite: true, action: "checkpoint" });
    }
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapFreestyleState(found!.state) });
    if (target.generation !== undefined && vmGeneration(found!) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${vmGeneration(found!)}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const slug = snapshotSlugForKey(this.instanceId, cx.key);
    const existingSnap = await this.getSnapshot(slug, cx.signal, "checkpoint");
    if (existingSnap) {
      const capture = scopeCapture(this.instanceId, existingSnap.id);
      return {
        action: "checkpoint",
        capture,
        resource: vmToResource(found!, this.defaultMemMiB),
        repeated: true,
        native: { capture, snapshot: existingSnap, vm: found } as unknown as JsonValue,
      };
    }

    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/v5/vms/${encodeURIComponent(found!.id)}/snapshot`,
      json: { slug, displayName: `forge capture of ${target.resource}` },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const raw = parseUpstreamJson<Partial<SnapshotCreatedResponse>>(res, {
        provider: "freestyle",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snapId = typeof raw.snapshotId === "string" ? raw.snapshotId : raw.snapshot?.id;
      const snap = raw.snapshot;
      if (!snapId || !snap || typeof snap.id !== "string") {
        throw invalidUpstreamEnvelope(res, "SnapshotCreated { snapshotId, snapshot }", {
          provider: "freestyle",
          action: "checkpoint",
          resource: target.resource,
          isWrite: true,
        });
      }
      const capture = scopeCapture(this.instanceId, snapId);
      return {
        action: "checkpoint",
        capture,
        resource: vmToResource(found!, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture, snapshot: snap, vm: found } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async deleteOldReplacedVm(oldVmId: string, key: string, targetName: string, signal?: AbortSignal): Promise<void> {
    const delRes = await this.apiHttp("restore", {
      method: "DELETE",
      path: `/v5/vms/${encodeURIComponent(oldVmId)}`,
      headers: { "Idempotency-Key": `${key}-del-old` },
      timeoutMs: 60_000,
      signal,
    });
    if (delRes.status === 204 || delRes.status === 200 || delRes.status === 202 || delRes.status === 404) {
      this.forgetVm(undefined, oldVmId);
      return;
    }
    throw new OutcomeUnknown(
      "restore",
      `replacement VM for ${targetName} created, but deleting replaced VM ${oldVmId} returned HTTP ${delRes.status}`,
    );
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const matchesRestoreKey = (vm: FreestyleVm): boolean =>
      readAttempt(vmMeta(vm)) === cx.key || readForgeMeta(vmMeta(vm), SW_RESTORE_OP_META) === cx.key;

    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      let vm = prev.operation.response as FreestyleVm;
      const fresh = await this.getVm(vm.id, cx.signal, { isWrite: true, action: "restore" }).catch(() => undefined);
      if (fresh) {
        fresh.metadata = { ...(vm.metadata ?? {}), ...(fresh.metadata ?? {}) };
        vm = fresh;
      }
      const targetName = "in_place" in request.into ? request.into.in_place.resource : request.into.new.name;
      const replacedId = "in_place" in request.into ? vmMeta(vm)?.[SW_REPLACES_VM_META] : undefined;
      const oldVm =
        replacedId && replacedId !== vm.id
          ? await this.getVm(replacedId, cx.signal, { isWrite: true, action: "restore" }).catch(() => undefined)
          : undefined;
      const desired =
        "in_place" in request.into
          ? {
              cpu: oldVm?.resources?.cpu ?? this.config.vcpus,
              memory: oldVm?.resources?.memory ?? this.config.memory_mib,
              storage:
                oldVm?.resources?.storage ??
                (this.config.disk_gib !== undefined ? this.config.disk_gib * 1024 : undefined),
            }
          : {
              cpu: request.into.new.spec.cpus ?? this.config.vcpus,
              memory: request.into.new.spec.memory_mib ?? this.config.memory_mib,
              storage: this.config.disk_gib !== undefined ? this.config.disk_gib * 1024 : undefined,
            };
      let settled = await this.waitSettled(vm, cx.signal, "restore");
      settled = await this.resizeVmIfNeeded(settled, desired, "restore", targetName, cx.signal);
      settled.metadata = { ...(vm.metadata ?? {}), ...(settled.metadata ?? {}) };
      settled = await this.pauseVmAndWait(settled, cx.key, "restore", targetName, cx.signal);
      settled.metadata = { ...(vm.metadata ?? {}), ...(settled.metadata ?? {}) };
      if (replacedId && replacedId !== settled.id) {
        await this.deleteOldReplacedVm(replacedId, cx.key, targetName, cx.signal);
      }
      this.cacheVm(settled);
      return {
        action: "restore",
        capture: request.capture,
        resource: vmToResource(settled, this.defaultMemMiB),
        repeated: true,
        native: settled as unknown as JsonValue,
      };
    }

    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const { owned, counts } = await orUnknown("restore", () => this.listVms(cx.signal));

    if ("in_place" in request.into) {
      const targetName = request.into.in_place.resource;
      // Idempotent / crash-recovery retry: if replacement VM for cx.key already exists,
      // finish any interrupted resize, pause it, and delete the replaced VM before returning.
      const replacement = owned.find((vm) => matchesRestoreKey(vm) && vmForgeName(vm) === targetName);
      if (replacement) {
        const replacedId = vmMeta(replacement)?.[SW_REPLACES_VM_META];
        const oldVm =
          replacedId && replacedId !== replacement.id
            ? (owned.find((v) => v.id === replacedId) ??
              (await this.getVm(replacedId, cx.signal, { isWrite: true, action: "restore" }).catch(() => undefined)))
            : undefined;
        let settled = await this.waitSettled(replacement, cx.signal, "restore");
        settled = await this.resizeVmIfNeeded(
          settled,
          {
            cpu: oldVm?.resources?.cpu ?? this.config.vcpus,
            memory: oldVm?.resources?.memory ?? this.config.memory_mib,
            storage:
              oldVm?.resources?.storage ??
              (this.config.disk_gib !== undefined ? this.config.disk_gib * 1024 : undefined),
          },
          "restore",
          targetName,
          cx.signal,
        );
        settled.metadata = { ...(replacement.metadata ?? {}), ...(settled.metadata ?? {}) };
        const paused = await this.pauseVmAndWait(settled, cx.key, "restore", targetName, cx.signal);
        paused.metadata = { ...(replacement.metadata ?? {}), ...(paused.metadata ?? {}) };
        if (replacedId && replacedId !== paused.id) {
          await this.deleteOldReplacedVm(replacedId, cx.key, targetName, cx.signal);
        }
        this.cacheVm(paused);
        return {
          action: "restore",
          capture: request.capture,
          resource: vmToResource(paused, this.defaultMemMiB),
          repeated: true,
          native: paused as unknown as JsonValue,
        };
      }

      let existing = this.findOwned(owned, targetName);
      if (!existing) {
        existing = await this.vmCache.resolveByName(targetName, { signal: cx.signal, isWrite: true, action: "restore" });
      }
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapFreestyleState(existing.state) } : { kind: "unlisted" });
      if (vmGeneration(existing!) !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${vmGeneration(existing!)}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }

      // Verify snapshot exists BEFORE creating replacement or touching the existing VM!
      const snap = await this.getSnapshot(snapshotId, cx.signal, "restore");
      if (!snap) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `snapshot ${request.capture} absent`)
          .withAction("restore")
          .withResource(request.capture);
      }

      const existingMeta = vmMeta(existing!);
      const existingLeaseUntil = readForgeMeta(existingMeta, SW_META_LEASE_UNTIL);
      const existingReapActionRaw = readForgeMeta(existingMeta, SW_META_REAP_ACTION);
      const existingReapAction: ReapAction | undefined =
        existingReapActionRaw === "delete" || existingReapActionRaw === "stop"
          ? existingReapActionRaw
          : undefined;

      const preservedResourceId = vmResourceId(existing!);
      const nextGen = vmGeneration(existing!) + 1;
      const metadata = this.resolveMetadata(cx, targetName);
      metadata[SW_RESOURCE_ID_META] = preservedResourceId;
      metadata[SW_GENERATION_META] = String(nextGen);
      metadata[SW_REPLACES_VM_META] = existing!.id;
      if (existingLeaseUntil) metadata[SW_META_LEASE_UNTIL] = existingLeaseUntil;
      if (existingReapAction) metadata[SW_META_REAP_ACTION] = existingReapAction;
      const wireMeta = encodeFreestyleMetadata(metadata);

      const timeouts = buildFreestyleVmTimeouts({
        plan: this.config.plan === "free" ? "free" : "payg",
        reapAction: existingReapAction,
        leaseUntil: existingLeaseUntil,
        configIdleTimeoutSeconds: this.config.idle_timeout_seconds,
        defaultTtlSeconds: this.defaultTtlSeconds,
        nowMs: this.clock.now().getTime(),
        fallbackTtlSeconds: existing!.ttlSeconds,
        fallbackIdleTimeoutSeconds: existing!.idleTimeoutSeconds,
      });

      const existingTlsRules = await orUnknown("restore", () =>
        this.listTlsRulesForVm(existing!.id, cx.signal, "restore"),
      );
      const preservedTlsRules = toCreateTlsRulesForReplacement(existingTlsRules, existing!.id);

      // Step 1: Create the replacement VM FIRST (never delete existing VM before replacement succeeds!).
      const createRes = await this.apiHttp("restore", {
        method: "POST",
        path: "/v5/vms",
        json: {
          displayName: targetName,
          snapshotId: snap.id,
          firewall: buildFreestyleFirewall(this.config.expose_ports),
          ...(preservedTlsRules.length > 0 ? { tls: { rules: preservedTlsRules } } : {}),
          ...(timeouts.ttlSeconds !== undefined ? { ttlSeconds: timeouts.ttlSeconds } : {}),
          ...(timeouts.idleTimeoutSeconds !== undefined ? { idleTimeoutSeconds: timeouts.idleTimeoutSeconds } : {}),
          metadata: wireMeta,
        },
        headers: { "Idempotency-Key": cx.key },
        timeoutMs: 90_000,
        signal: cx.signal,
      });
      if (createRes.status !== 200 && createRes.status !== 201) {
        throw mapUpstreamHttpError(createRes, {
          provider: "freestyle",
          action: "restore",
          resource: createRes.status === 404 ? request.capture : targetName,
          isWrite: true,
          bytesSent: true,
        });
      }
      const created = parseUpstreamJson<unknown>(createRes, {
        provider: "freestyle",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      if (!isValidVmObject(created)) {
        throw invalidUpstreamEnvelope(createRes, "Freestyle Vm object", {
          provider: "freestyle",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      created.metadata = { ...wireMeta, ...(created.metadata ?? {}) };

      let settled = await this.waitSettled(created, cx.signal, "restore");
      settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
      settled = await this.resizeVmIfNeeded(
        settled,
        {
          cpu: existing!.resources?.cpu,
          memory: existing!.resources?.memory,
          storage: existing!.resources?.storage,
        },
        "restore",
        targetName,
        cx.signal,
      );
      settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };

      // Step 2: Pause replacement VM and verify it settles to paused/stopped.
      settled = await this.pauseVmAndWait(settled, cx.key, "restore", targetName, cx.signal);
      settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };

      // Step 3: Delete the old VM ONLY after replacement is created & paused.
      await this.deleteOldReplacedVm(existing!.id, cx.key, targetName, cx.signal);

      // Reassign slug cleanly if needed (best-effort; replacement is already authoritative by id + metadata).
      this.cacheVm(settled);
      return {
        action: "restore",
        capture: request.capture,
        resource: vmToResource(settled, this.defaultMemMiB),
        repeated: createRes.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }

    // restore into.new
    const targetName = request.into.new.name;
    const desiredCpu = request.into.new.spec.cpus ?? this.config.vcpus;
    const desiredMemMiB = request.into.new.spec.memory_mib ?? this.config.memory_mib;
    const desiredStorageMiB = this.config.disk_gib !== undefined ? this.config.disk_gib * 1024 : undefined;
    const byKey = owned.find((vm) => matchesRestoreKey(vm));
    if (byKey) {
      let settled = await this.waitSettled(byKey, cx.signal, "restore");
      settled = await this.resizeVmIfNeeded(
        settled,
        { cpu: desiredCpu, memory: desiredMemMiB, storage: desiredStorageMiB },
        "restore",
        targetName,
        cx.signal,
      );
      settled.metadata = { ...(byKey.metadata ?? {}), ...(settled.metadata ?? {}) };
      const paused = await this.pauseVmAndWait(settled, cx.key, "restore", targetName, cx.signal);
      paused.metadata = { ...(byKey.metadata ?? {}), ...(paused.metadata ?? {}) };
      this.cacheVm(paused);
      return {
        action: "restore",
        capture: request.capture,
        resource: vmToResource(paused, this.defaultMemMiB),
        repeated: true,
        native: paused as unknown as JsonValue,
      };
    }
    const existing = this.findOwned(owned, targetName);
    admitRestoreInto(request.into, existing ? { kind: "listed", state: mapFreestyleState(existing.state) } : { kind: "unlisted" });
    this.admitCapacity("restore", targetName, counts.runningCount + counts.startingCount);

    // Verify snapshot exists BEFORE creating new VM!
    const snap = await this.getSnapshot(snapshotId, cx.signal, "restore");
    if (!snap) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `snapshot ${request.capture} absent`)
        .withAction("restore")
        .withResource(request.capture);
    }

    const metadata = this.resolveMetadata(cx, targetName);
    metadata[SW_GENERATION_META] = "1";
    const wireMeta = encodeFreestyleMetadata(metadata);
    const timeouts = buildFreestyleVmTimeouts({
      plan: this.config.plan === "free" ? "free" : "payg",
      reapAction: request.into.new.reap_action,
      ttlSeconds: cx.ttlSeconds,
      leaseUntil: request.into.new.lease_until ?? readForgeMeta(metadata, SW_META_LEASE_UNTIL),
      configIdleTimeoutSeconds: this.config.idle_timeout_seconds,
      defaultTtlSeconds: this.defaultTtlSeconds,
      nowMs: this.clock.now().getTime(),
    });

    const createRes = await this.apiHttp("restore", {
      method: "POST",
      path: "/v5/vms",
      json: {
        displayName: targetName,
        slug: toFreestyleSlug(this.instanceId, targetName),
        snapshotId: snap.id,
        firewall: buildFreestyleFirewall(this.config.expose_ports),
        ...(timeouts.ttlSeconds !== undefined ? { ttlSeconds: timeouts.ttlSeconds } : {}),
        ...(timeouts.idleTimeoutSeconds !== undefined ? { idleTimeoutSeconds: timeouts.idleTimeoutSeconds } : {}),
        metadata: wireMeta,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (createRes.status !== 200 && createRes.status !== 201) {
      throw mapUpstreamHttpError(createRes, {
        provider: "freestyle",
        action: "restore",
        resource: createRes.status === 404 ? request.capture : targetName,
        isWrite: true,
        bytesSent: true,
      });
    }
    const created = parseUpstreamJson<unknown>(createRes, {
      provider: "freestyle",
      action: "restore",
      resource: targetName,
      isWrite: true,
    });
    if (!isValidVmObject(created)) {
      throw invalidUpstreamEnvelope(createRes, "Freestyle Vm object", {
        provider: "freestyle",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
    }
    created.metadata = { ...wireMeta, ...(created.metadata ?? {}) };
    let settled = await this.waitSettled(created, cx.signal, "restore");
    settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
    settled = await this.resizeVmIfNeeded(
      settled,
      { cpu: desiredCpu, memory: desiredMemMiB, storage: desiredStorageMiB },
      "restore",
      targetName,
      cx.signal,
    );
    settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
    settled = await this.pauseVmAndWait(settled, cx.key, "restore", targetName, cx.signal);
    settled.metadata = { ...wireMeta, ...(settled.metadata ?? {}) };
    this.cacheVm(settled);
    return {
      action: "restore",
      capture: request.capture,
      resource: vmToResource(settled, this.defaultMemMiB),
      repeated: createRes.header("idempotent-replayed") === "true",
      native: settled as unknown as JsonValue,
    };
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const resource = this.fallbackResource(ref.resource);
    const prev = await orUnknown("retire", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      return { action: "retire", capture: ref.capture, resource, repeated: true, native: prev.operation.response as JsonValue };
    }

    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/v5/snapshots/${encodeURIComponent(snapshotId)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 204 || res.status === 200 || res.status === 202) {
      if (res.status !== 204 && res.body.byteLength > 0) {
        parseUpstreamJson<unknown>(res, {
          provider: "freestyle",
          action: "retire",
          resource: ref.capture,
          isWrite: true,
        });
      }
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: res.header("idempotent-replayed") === "true",
        native: { id: snapshotId },
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- crash-recovery lookup ----------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<FreestyleInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Freestyle operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Freestyle holds no command ledger for key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) {
        return FoundResult.absent(`Freestyle at revision ${opRes.revision} holds no write under key ${cx.key}`);
      }
      if (attempted.verb === "capture") {
        try {
          const expectedSlug = snapshotSlugForKey(this.instanceId, cx.key);
          const snap = await this.getSnapshot(expectedSlug, cx.signal, "checkpoint");
          if (!snap) return FoundResult.absent(`Freestyle lists no snapshot for capture key ${cx.key}`);
          const capture = scopeCapture(this.instanceId, snap.id);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture,
            resource: {
              id: snap.sourceVmId ?? attempted.request.resource,
              name: attempted.request.resource,
              generation: 1,
              state: State.stopped(),
              platform: { os: "linux", arch: "amd64" },
              actions: ["start", "stop"],
            },
            repeated: true,
            native: { capture, snapshot: snap } as unknown as JsonValue,
          });
        } catch (err) {
          return FoundResult.unknown(`could not inspect Freestyle snapshots: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (attempted.verb === "retire") {
        let snapshotId: string;
        try {
          snapshotId = unscopeCaptureOrRefuse(this.instanceId, attempted.request.capture, "retire");
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        try {
          const snap = await this.getSnapshot(snapshotId, cx.signal, "retire");
          if (snap) {
            return FoundResult.absent(`Freestyle snapshot ${snapshotId} still exists`);
          }
          return FoundResult.completedCaptured({
            action: "retire",
            capture: attempted.request.capture,
            resource: this.fallbackResource(attempted.request.resource),
            repeated: true,
            native: { id: snapshotId },
          });
        } catch (err) {
          return FoundResult.unknown(`could not confirm Freestyle snapshot ${snapshotId} deletion: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (attempted.verb === "restore") {
        try {
          const { owned, all } = await this.listVms(cx.signal);
          const matched = owned.find((vm) => readAttempt(vmMeta(vm)) === cx.key);
          if (!matched) {
            return FoundResult.absent(`Freestyle lists no VM restored under key ${cx.key}`);
          }
          const state = mapFreestyleState(matched.state);
          const replacedId = vmMeta(matched)?.[SW_REPLACES_VM_META];
          const oldStillPresent = replacedId ? all.some((v) => v.id === replacedId) : false;
          if (state.kind !== "stopped" || oldStillPresent) {
            return FoundResult.unknown(
              `Freestyle restore ${cx.key} is mid-flight (state=${matched.state}, oldPresent=${oldStillPresent})`,
            );
          }
          return FoundResult.completedCaptured({
            action: "restore",
            capture: attempted.request.capture,
            resource: vmToResource(matched, this.defaultMemMiB),
            repeated: true,
            native: matched as unknown as JsonValue,
          });
        } catch (err) {
          return FoundResult.unknown(`could not inspect Freestyle VMs for restore lookup: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`Freestyle refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Freestyle refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }

    switch (attempted.verb) {
      case "allocate": {
        const vm = op.response as FreestyleVm;
        this.cacheVm(vm);
        return FoundResult.completedAllocated({
          action: "create",
          resource: vmToResource(vm, this.defaultMemMiB),
          repeated: true,
          native: vm as unknown as JsonValue,
        });
      }
      case "delete": {
        const vm = op.response as FreestyleVm;
        const targetId = vm?.id ?? attempted.request.id;
        try {
          const probe = await this.probeVm(targetId, cx.signal, { isWrite: false, action: "delete" });
          if (probe.kind === "present") {
            return FoundResult.unknown(`Freestyle VM ${targetId} is still present in state ${probe.vm.state} after DELETE`);
          }
          if (probe.kind === "transient") {
            return FoundResult.unknown(`could not confirm Freestyle VM ${targetId} deletion (HTTP ${probe.status})`);
          }
          const stillListed = (await this.listVms(cx.signal)).owned.some((v) => v.id === targetId || vmResourceId(v) === targetId);
          if (stillListed) {
            return FoundResult.unknown(`Freestyle VM ${targetId} is still listed in inventory after DELETE`);
          }
        } catch (err) {
          return FoundResult.unknown(`could not confirm Freestyle VM ${targetId} deletion: ${err instanceof Error ? err.message : String(err)}`);
        }
        return FoundResult.completedAllocated({
          action: "delete",
          resource: vmToResource(vm, this.defaultMemMiB),
          repeated: true,
          native: vm as unknown as JsonValue,
        });
      }
      case "start":
      case "stop": {
        const payload = op.response as { vm: FreestyleVm; changed: boolean };
        this.cacheVm(payload.vm);
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: vmToResource(payload.vm, this.defaultMemMiB),
          changed: payload.changed,
          repeated: true,
          native: payload as unknown as JsonValue,
        });
      }
      case "capture": {
        const payload = op.response as { capture: string; vm: FreestyleVm };
        const scoped = payload.capture.includes("::") ? payload.capture : scopeCapture(this.instanceId, payload.capture);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: scoped,
          resource: vmToResource(payload.vm, this.defaultMemMiB),
          repeated: true,
          native: payload as unknown as JsonValue,
        });
      }
      case "restore": {
        const vm = op.response as FreestyleVm;
        this.cacheVm(vm);
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: vmToResource(vm, this.defaultMemMiB),
          repeated: true,
          native: vm as unknown as JsonValue,
        });
      }
      case "retire":
        return FoundResult.completedCaptured({
          action: "retire",
          capture: attempted.request.capture,
          resource: this.fallbackResource(attempted.request.resource),
          repeated: true,
          native: op.response as JsonValue,
        });
      case "run":
        return FoundResult.unknown(`Freestyle command under key ${cx.key} is not replayed from lookup`);
    }
  }

  // ---- economics, preview, readiness --------------------------------------

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let activeUsed = 0;
    let snapCount = 0;
    try {
      const [{ counts }, snaps] = await Promise.all([
        this.listVms(cx.signal),
        this.listSnapshots(cx.signal, "inventory").catch(() => ({ snapshots: [], totalCount: 0 })),
      ]);
      activeUsed = counts.runningCount + counts.startingCount;
      snapCount = snaps.totalCount;
    } catch {
      // Static rate card fallback.
    }

    // Default to "payg" unless config.plan === "free" is explicitly set to prevent silent paid spend.
    const plan = this.config.plan === "free" ? "free" : "payg";
    const isFree = plan === "free";
    const limit = this.maxConcurrentVms();

    const tiers: PriceTier[] = isFree
      ? [
          { size: "2vcpu-4gb", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0, stopped_usd_per_day: 0, available: true },
          { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, running_usd_per_hour: 0, stopped_usd_per_day: 0, available: true },
        ]
      : FREESTYLE_PAYG_TIERS.map((t) => ({
          size: t.size,
          vcpu: t.vcpu,
          memory_mib: t.memory_mib,
          running_usd_per_hour: t.rate,
          stopped_usd_per_day: t.stopped_day,
          available: true,
        }));

    const notesParts: string[] = [];
    if (this.config.from) notesParts.push(`from ${this.config.from}`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "freestyle" });
    if (bench) notesParts.push(bench);
    notesParts.push(
      isFree
        ? FREESTYLE_FREE_POOL_NOTE
        : "Freestyle PAYG VM compute ($0.04032/vCPU-h + $0.0129/GiB-h RAM; paused VMs retain disk snapshot)",
    );

    const region = this.config.region?.trim();
    return {
      currency: "USD",
      billing_model: isFree ? "included_pool" : "payg",
      source: this.config.plan ? "config_override" : "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers,
      data_locality: {
        ...(region ? { region } : {}),
        residency: inferResidencyFromRegion(region) ?? "us",
        jurisdiction: "us_entity",
      },
      quotas: {
        active_sandboxes: { used: activeUsed, limit, remaining: Math.max(0, limit - activeUsed) },
        saved_snapshots: { used: snapCount, limit: 100, remaining: Math.max(0, 100 - snapCount) },
        can_start: activeUsed < limit,
        ...(activeUsed >= limit ? { start_blocked_reason: `Freestyle pool holds ${activeUsed} of ${limit} active concurrent VMs` } : {}),
      },
      ...(isFree ? { server_ttl_exempt: true } : {}),
      notes: notesParts.join(" · "),
    };
  }

  private async listTlsRulesForVm(vmId: string, signal?: AbortSignal, action: Action = "preview"): Promise<FreestyleTlsRule[]> {
    const rules: FreestyleTlsRule[] = [];
    let offset = 0;
    for (let pageIdx = 0; pageIdx < MAX_PAGES; pageIdx++) {
      const res = await this.net.http(DEST_API, {
        method: "GET",
        path: `/v5/tls?vmId=${encodeURIComponent(vmId)}&limit=${PAGE_LIMIT}&offset=${offset}`,
        signal,
      });
      if (res.status === 401 || res.status === 403) {
        throw mapUpstreamHttpError(res, { provider: "freestyle", action, resource: vmId, isWrite: false });
      }
      if (res.status === 404) return [];
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res, { provider: "freestyle", action, resource: vmId, isWrite: false });
      }
      const payload = parseUpstreamJson<Partial<ListTlsRulesResponse>>(res, {
        provider: "freestyle",
        action,
        resource: vmId,
        isWrite: false,
      });
      if (!payload || !Array.isArray(payload.rules)) {
        throw invalidUpstreamEnvelope(res, "ListTlsRulesResponse { rules: [...], totalCount }", {
          provider: "freestyle",
          action,
          resource: vmId,
          isWrite: false,
        });
      }
      rules.push(...payload.rules);
      offset += payload.rules.length;
      const total = typeof payload.totalCount === "number" ? payload.totalCount : rules.length;
      if (payload.rules.length === 0 || rules.length >= total || payload.rules.length < PAGE_LIMIT) {
        break;
      }
    }
    return rules;
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listVms(cx.signal);
    let found = this.findOwned(owned, machine);
    if (!found) {
      found = await this.vmCache.resolveByName(machine, { signal: cx.signal, isWrite: false, action: "preview" });
    }
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Freestyle VM ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }

    const rules = await this.listTlsRulesForVm(found.id, cx.signal);
    const matched = rules.find(
      (rule) =>
        rule.action === "allow" &&
        (rule.protocol === "http" || rule.protocol === "tcp") &&
        rule.source?.public === true &&
        rule.destination?.port === port &&
        (!rule.destination?.vmId || rule.destination.vmId === found!.id) &&
        typeof rule.domain === "string" &&
        rule.domain.trim().length > 0 &&
        !rule.domain.includes("*"),
    );

    if (!matched) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `no Freestyle TLS ingress rule exposes port ${port} on ${machine}`,
      )
        .withAction("preview")
        .withResource(machine);
    }

    const domain = matched.domain.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    return {
      url: `https://${domain}`,
      token_protected: Boolean(matched.forwardAuth || matched.freestyleAuth),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `freestyle has no readiness step ${step}`);
    }
    try {
      const { counts } = await this.listVms();
      const active = counts.runningCount + counts.startingCount;
      return { holds: true, detail: `Freestyle API reachable (${active} active / ${counts.totalCount} total VMs)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set FREESTYLE_API_KEY in ~/.config/somewhere/secrets.env and verify https://api.freestyle.sh reachability.",
      };
    }
  }
}

export function createFreestyleProvider(options?: FreestyleProviderOptions): ComputeProviderApp<FreestyleConfig, FreestyleInstance> {
  const rawBase = options?.base ?? (process.env.SW_FREESTYLE_API_BASE?.trim() || DEFAULT_FREESTYLE_BASE);
  const base = validateFreestyleBaseUrl(rawBase);
  const runtime: FreestyleRuntimeOptions = {
    pollIntervalMs: options?.pollIntervalMs,
    stateWaitTimeoutMs: options?.stateWaitTimeoutMs,
    maxConcurrentExecGlobal: options?.maxConcurrentExecGlobal,
    maxConcurrentExecPerSandbox: options?.maxConcurrentExecPerSandbox,
    execSemaphoreWaitMs: options?.execSemaphoreWaitMs,
    guestExecReadyTimeoutMs: options?.guestExecReadyTimeoutMs,
    guestExecReadyPollMs: options?.guestExecReadyPollMs,
    guestExecProbeTimeoutSeconds: options?.guestExecProbeTimeoutSeconds,
    enableOperationsLedger: options?.enableOperationsLedger,
    disableOperationsLedger: options?.disableOperationsLedger,
  };

  return defineComputeProvider<FreestyleConfig, FreestyleInstance>({
    kind: "freestyle",
    package: { bundle: "sw-kind-freestyle", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        plan: { type: "string", enum: ["free", "payg"] },
        from: { type: "string", minLength: 1 },
        vcpus: { type: "integer", minimum: 1, maximum: 32 },
        memory_mib: { type: "integer", minimum: 256, maximum: 65536 },
        disk_gib: { type: "integer", minimum: 1, maximum: 1024 },
        idle_timeout_seconds: { type: "integer", minimum: 0, maximum: 86400 },
        max_concurrent_vms: { type: "integer", minimum: 1, maximum: 1000 },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 256, maximum: 65536 },
        region: { type: "string", minLength: 1 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 65536, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DEST_API, base, account: "FREESTYLE_API_KEY", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new FreestyleInstance(setup.instance, config ?? {}, setup.clock, setup.net, base, runtime);
    },
  });
}
