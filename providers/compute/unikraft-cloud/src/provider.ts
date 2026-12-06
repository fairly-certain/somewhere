/**
 * Somewhere compute provider for Unikraft Cloud microVMs (`api.<metro>.unikraft.cloud/v1`)
 * with `<10ms` cold/wake start and stateful scale-to-zero.
 *
 * All outbound traffic travels through `sw-broker` over a single static HTTPS destination
 * (`unikraft-api`) authenticated with `Authorization: Bearer <UKC_TOKEN>`.
 */
import { createHash } from "node:crypto";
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
  invalidUpstreamEnvelope,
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
  type DataResidency,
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

export const DEFAULT_UNIKRAFT_METRO = "fra0";
export const DEFAULT_UNIKRAFT_API_BASE = "https://api.fra0.unikraft.cloud/v1";
export const DEST_UNIKRAFT_API = "unikraft-api";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_FORGE_META_ENV = "SW_FORGE_META";
const DEFAULT_IMAGE = "official/base:latest";
const DEFAULT_MEMORY_MIB = 512;
const DEFAULT_VCPUS = 1;
const MAX_MEMORY_MIB = 16384;
const GUEST_HOME = "/root";

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;

export interface UnikraftCloudConfig {
  /** Unikraft Cloud metro (e.g. `fra0`, `iad0`, `sjc0`, `dal0`, `sin0`). */
  metro?: string;
  image?: string;
  memory_mib?: number;
  vcpus?: number;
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
  guestExecProbeTimeoutSeconds?: number;
}

export interface UnikraftDomain {
  fqdn?: string;
}

export interface UnikraftServiceGroup {
  uuid?: string;
  name?: string;
  domains?: UnikraftDomain[];
}

export interface UnikraftInstanceRecord {
  uuid: string;
  name: string;
  state?: string;
  image?: string;
  memory_mb?: number;
  vcpus?: number;
  env?: Record<string, string>;
  metadata?: Record<string, string>;
  generation?: number;
  scale_to_zero?: { policy?: string; cooldown_time_ms?: number } | boolean;
  service_group?: UnikraftServiceGroup;
  created_at?: string;
}

export interface UnikraftSnapshotRecord {
  id: string;
  name?: string;
  image?: string;
  instance_uuid?: string;
  status?: string;
  created_at?: string;
}

export interface UnikraftEnvelope<TData> {
  status?: string;
  message?: string;
  data?: TData;
}

interface UnikraftOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface UnikraftExecData {
  exit_code?: unknown;
  exitCode?: unknown;
  stdout?: string;
  stderr?: string;
  signal?: unknown;
  error?: string;
  timed_out?: boolean;
}

export const UNIKRAFT_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "1vcpu-256mb", vcpu: 1, memory_mib: 256, rate: 0.008 },
  { size: "1vcpu-512mb", vcpu: 1, memory_mib: 512, rate: 0.015 },
  { size: "2vcpu-1gb", vcpu: 2, memory_mib: 1024, rate: 0.03 },
  { size: "4vcpu-4gb", vcpu: 4, memory_mib: 4096, rate: 0.12 },
];

export function extractUnikraftMetro(rawUrl: string | undefined): string | undefined {
  if (!rawUrl) return undefined;
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    const match = /^api\.([a-z0-9-]+)\.unikraft\.cloud$/.exec(host);
    return match?.[1];
  } catch {
    return undefined;
  }
}

export function resolveUnikraftEndpoint(
  options?: { base?: string; apiBase?: string },
  env: Record<string, string | undefined> = process.env,
): { base: string; manifestMetro: string | undefined } {
  const base = (
    options?.base?.trim() ||
    options?.apiBase?.trim() ||
    env.SW_UNIKRAFT_API_BASE?.trim() ||
    DEFAULT_UNIKRAFT_API_BASE
  ).replace(/\/+$/, "");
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
  const s = (raw ?? "running").toLowerCase();
  if (s === "running") return State.running();
  if (s === "stopped" || s === "standby" || s === "paused" || s === "draining") {
    return State.stopped();
  }
  if (s === "error" || s === "failed" || s === "crashed") {
    return State.broken(raw ?? "error");
  }
  return State.moving(raw ?? "starting");
}

export function unikraftInstanceName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned.length > 0 ? cleaned : "ukc";
  if (base.length <= 63) return base;
  const suffix = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `${base.slice(0, 54).replace(/-+$/, "")}-${suffix}`;
}

export function unikraftSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 24);
  return `sw-ukc-${digest}`;
}

/** Extracts Forge metadata from `inst.metadata` and/or `inst.env.SW_FORGE_META`. */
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
  if (inst.metadata) {
    for (const [k, v] of Object.entries(inst.metadata)) {
      if (typeof v === "string") merged[k] = v;
    }
  }
  return merged;
}

function instanceForgeName(inst: UnikraftInstanceRecord): string {
  return extractUnikraftMetadata(inst)[NAME_META] || inst.name || inst.uuid;
}

function instanceResourceId(inst: UnikraftInstanceRecord): string {
  return extractUnikraftMetadata(inst)[SW_RESOURCE_ID_META] || inst.uuid;
}

function instanceGeneration(inst: UnikraftInstanceRecord): number {
  const metaGen = Number(extractUnikraftMetadata(inst)[SW_GENERATION_META] ?? 0) || 1;
  return Math.max(inst.generation ?? 1, metaGen);
}

export function instancePreviewUrl(inst: UnikraftInstanceRecord, metro: string): string {
  const fqdn = inst.service_group?.domains?.[0]?.fqdn?.trim();
  if (fqdn) {
    return fqdn.includes("://") ? fqdn.replace(/\/+$/, "") : `https://${fqdn.replace(/\/+$/, "")}`;
  }
  return `https://${inst.name}.${metro}.kraft.host`;
}

function instanceToResource(
  inst: UnikraftInstanceRecord,
  metro: string,
  exposePorts?: number[],
  defaultMemMiB = DEFAULT_MEMORY_MIB,
): Resource {
  const state = mapUnikraftState(inst.state);
  const meta = cleanMetadata(extractUnikraftMetadata(inst));
  return {
    id: instanceResourceId(inst),
    name: instanceForgeName(inst),
    external_id: inst.uuid,
    generation: instanceGeneration(inst),
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: inst.memory_mb ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(exposePorts?.length && state.kind === "running"
      ? { address: instancePreviewUrl(inst, metro) }
      : {}),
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

class UnikraftCloudInstance implements ComputeInstance {
  private readonly metro: string;
  private readonly operationsLedgerEnabled: boolean;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly recentAllocations: EventualConsistencyCache<
    UnikraftInstanceRecord,
    AbortSignal | undefined
  >;
  private readonly runningCache = new Map<string, string>();
  private readonly inPlaceRestoreDeletes = new Map<string, { targetName: string; resourceId: string }>();

  constructor(
    private readonly instanceId: string,
    private readonly config: UnikraftCloudConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    manifestMetro: string | undefined,
    runtimeOptions?: Omit<UnikraftCloudProviderOptions, "base" | "apiBase">,
  ) {
    const configuredMetro = config.metro?.trim().toLowerCase();
    if (configuredMetro && manifestMetro && configuredMetro !== manifestMetro) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `unikraft-cloud metro '${configuredMetro}' does not match broker destination '${apiBase}'; set SW_UNIKRAFT_API_BASE=https://api.${configuredMetro}.unikraft.cloud/v1 so brokered API traffic routes to the configured metro`,
      );
    }
    this.metro = configuredMetro ?? manifestMetro ?? DEFAULT_UNIKRAFT_METRO;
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
    this.guestExecProbeTimeoutSeconds =
      runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;

    this.recentAllocations = new EventualConsistencyCache<
      UnikraftInstanceRecord,
      AbortSignal | undefined
    >({
      idOf: (inst) => inst.uuid,
      nameOf: (inst) => instanceForgeName(inst),
      labelsOf: (inst) => extractUnikraftMetadata(inst),
      withLabels: (inst, labels) => ({
        ...inst,
        metadata: labels,
        env: { ...(inst.env ?? {}), [SW_FORGE_META_ENV]: JSON.stringify(labels) },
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
          path: `/instances/${encodeURIComponent(uuid)}`,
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
        const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[]; instance?: UnikraftInstanceRecord }>(
          res,
          "inventory",
          uuid,
          false,
        );
        return env.data?.instances?.[0] ?? env.data?.instance;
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

  private toResource(inst: UnikraftInstanceRecord): Resource {
    return instanceToResource(inst, this.metro, this.config.expose_ports, this.defaultMemoryMiB());
  }

  private rememberAllocation(inst: UnikraftInstanceRecord): void {
    const meta = { [SW_META_INSTANCE]: this.instanceId, ...extractUnikraftMetadata(inst) };
    this.recentAllocations.remember({
      ...inst,
      metadata: meta,
      env: { ...(inst.env ?? {}), [SW_FORGE_META_ENV]: JSON.stringify(meta) },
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
      throw invalidUpstreamEnvelope(res, "{ status, data } envelope", {
        provider: "unikraft-cloud",
        action,
        resource,
        isWrite,
      });
    }
    const env = parsed as UnikraftEnvelope<TData>;
    if (env.status === "error") {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Unikraft Cloud ${action} failed: ${env.message ?? "upstream error"}`,
      )
        .withAction(action)
        .withResource(resource ?? "");
    }
    return env;
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<UnikraftOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_UNIKRAFT_API,
        path: `/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Unikraft Cloud rejected UKC_TOKEN (HTTP 401)",
        signal,
      },
    });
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
      path: "/instances",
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

  private async listSnapshots(signal?: AbortSignal): Promise<UnikraftSnapshotRecord[]> {
    const res = await this.apiHttp("checkpoint", {
      method: "GET",
      path: "/images",
      signal,
    });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "unikraft-cloud",
        action: "checkpoint",
        isWrite: false,
      });
    }
    const env = this.parseEnvelope<{
      images?: UnikraftSnapshotRecord[];
      snapshots?: UnikraftSnapshotRecord[];
    }>(res, "checkpoint", undefined, false);
    return env.data?.snapshots ?? env.data?.images ?? [];
  }

  // ---- Identity & inventory ------------------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DEST_UNIKRAFT_API, {
        method: "GET",
        path: "/users/quotas",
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
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted
        ? owned.filter((inst) => wanted.has(instanceForgeName(inst)) || wanted.has(inst.name))
        : owned;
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
        await this.probeIfRunning(byKey, name, cx.signal, "create");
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
    const memoryMb = request.spec?.memory_mib ?? this.defaultMemoryMiB();
    const vcpus = request.spec?.cpus ?? this.config.vcpus ?? DEFAULT_VCPUS;
    const payload = {
      name: unikraftInstanceName(name),
      image: this.config.image ?? DEFAULT_IMAGE,
      memory_mb: memoryMb,
      vcpus,
      autostart: true,
      env: { [SW_FORGE_META_ENV]: JSON.stringify(metadata) },
      scale_to_zero:
        this.config.scale_to_zero === false
          ? { policy: "off" }
          : { policy: "on", cooldown_time_ms: 1000 },
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/instances",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const env = this.parseEnvelope<{
        instances?: UnikraftInstanceRecord[];
        instance?: UnikraftInstanceRecord;
      }>(res, "create", name, true);
      const inst = env.data?.instances?.[0] ?? env.data?.instance;
      if (!inst || typeof inst.uuid !== "string") {
        throw invalidUpstreamEnvelope(res, "data.instances[0] with string uuid", {
          provider: "unikraft-cloud",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      inst.metadata = { ...metadata, ...extractUnikraftMetadata(inst) };
      inst.state = inst.state ?? "running";
      this.rememberAllocation(inst);
      await this.probeIfRunning(inst, name, cx.signal, "create");
      return {
        action: "create",
        resource: this.toResource(inst),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(inst),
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
      path: `/instances/${encodeURIComponent(target.uuid)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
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

  // ---- Start / stop (PUT /instances/start & PUT /instances/stop) -----------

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
      if (action === "start") await this.probeIfRunning(found!, target.resource, cx.signal, "start");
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
      path: `/instances/${action}`,
      json: [{ uuid: found!.uuid }],
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      if (action === "stop") this.runningCache.delete(target.resource);
      const wantState = action === "stop" ? "stopped" : "running";
      let updated: UnikraftInstanceRecord = {
        ...found!,
        state: wantState,
        generation: instanceGeneration(found!) + 1,
      };
      if (res.body.byteLength > 0) {
        const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
          res,
          action,
          target.resource,
          true,
        );
        const returned = env.data?.instances?.[0];
        if (returned) {
          updated = {
            ...found!,
            ...returned,
            metadata: { ...extractUnikraftMetadata(found!), ...extractUnikraftMetadata(returned) },
          };
        }
      }
      if (mapUnikraftState(updated.state).kind !== desired) {
        for (let attempt = 0; attempt < 15; attempt++) {
          const chk = await this.net.http(DEST_UNIKRAFT_API, {
            method: "GET",
            path: `/instances/${encodeURIComponent(found!.uuid)}`,
            signal: cx.signal,
          });
          if (chk.status === 200) {
            const env = this.parseEnvelope<{ instances?: UnikraftInstanceRecord[] }>(
              chk,
              action,
              target.resource,
              true,
            );
            const live = env.data?.instances?.[0];
            if (live && mapUnikraftState(live.state).kind === desired) {
              updated = {
                ...updated,
                ...live,
                metadata: { ...extractUnikraftMetadata(updated), ...extractUnikraftMetadata(live) },
              };
              break;
            }
          }
          await sleepAbortable(200, cx.signal);
        }
      }
      this.rememberAllocation(updated);
      if (action === "start") await this.probeIfRunning(updated, target.resource, cx.signal, "start");
      return {
        action,
        resource: this.toResource(updated),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(updated),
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

  // ---- Exec / run ----------------------------------------------------------

  private async execInstance(
    uuid: string,
    command: string,
    opts: {
      workingDir?: string;
      env?: Record<string, string>;
      timeoutMs: number;
      httpTimeoutMs?: number;
      signal?: AbortSignal;
      machineName?: string;
    },
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const resource = opts.machineName ?? uuid;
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

    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_UNIKRAFT_API, {
        method: "POST",
        path: `/instances/${encodeURIComponent(uuid)}/exec`,
        json: {
          command,
          ...(opts.workingDir ? { working_dir: opts.workingDir } : {}),
          env: opts.env ?? {},
          timeout_ms: opts.timeoutMs,
        },
        timeoutMs: opts.httpTimeoutMs ?? Math.max(30_000, opts.timeoutMs + 15_000),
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
        provider: "unikraft-cloud",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Unikraft Cloud lists no microVM ${resource}`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status !== 200) {
      const mapped = mapUpstreamHttpError(res, {
        provider: "unikraft-cloud",
        action: "exec",
        resource,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) throw mapped;
      throw new OutcomeUnknown("exec", mapped.message);
    }

    const env = this.parseEnvelope<UnikraftExecData>(res, "exec", resource, true);
    const data = env.data;
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw invalidUpstreamEnvelope(res, "{ status: 'success', data: { exit_code, stdout, stderr } }", {
        provider: "unikraft-cloud",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (data.timed_out) {
      throw new Refusal(
        Reason.SW_PROVIDER_TIMEOUT,
        `command on ${resource} exceeded ${Math.ceil(opts.timeoutMs / 1000)}s`,
      )
        .withAction("exec")
        .withResource(resource);
    }
    const rawCode = data.exit_code !== undefined ? data.exit_code : data.exitCode;
    const exitCode = requireExitStatus(rawCode, "unikraft-cloud /exec", {
      signal: data.signal,
      error: data.error,
    });
    return {
      exitCode,
      stdout: typeof data.stdout === "string" ? data.stdout : "",
      stderr: typeof data.stderr === "string" ? data.stderr : "",
    };
  }

  private guestExec(uuid: string, machineName: string): GuestExec {
    return async (command, opts) => {
      const ran = await this.execInstance(uuid, command, {
        timeoutMs: opts.timeoutSeconds * 1000,
        httpTimeoutMs: opts.httpTimeoutMs,
        signal: opts.signal,
        machineName,
      });
      return { kind: "ran", exitCode: ran.exitCode, stdout: ran.stdout, stderr: ran.stderr };
    };
  }

  private async probeIfRunning(
    inst: UnikraftInstanceRecord,
    machineName: string,
    signal: AbortSignal | undefined,
    action: Action,
  ): Promise<void> {
    if (mapUnikraftState(inst.state).kind !== "running") return;
    await waitForExecReady({
      exec: this.guestExec(inst.uuid, machineName),
      resource: machineName,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const workingDir = resolveGuestWorkdir(request.dir, GUEST_HOME, {
      action: "exec",
      resource: request.machine,
    });
    let cmd = buildGuestRunCommand(request);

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

    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        cmd = `printf '%s' '${b64}' | base64 -d | { ${cmd}; }`;
      } else {
        const staged = await stageStdinVerified({
          exec: this.guestExec(uuid, request.machine),
          stdin: request.stdin,
          instanceId: this.instanceId,
          key: cx.key,
          resource: request.machine,
          label: "forge-unikraft",
          signal: cx.signal,
          chunkBytes: STAGE_STDIN_CHUNK_BYTES,
          concurrency: Math.min(DEFAULT_STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox),
        });
        if (staged.kind === "not_running") return Ran.notRunning(staged.state);
        cmd = buildStagedStdinRunCommand({
          remotePath: staged.remotePath,
          sha256: staged.digest,
          command: cmd,
          label: "forge-unikraft",
          mismatchText: "stdin checksum mismatch",
        });
      }
    }

    let ran: { exitCode: number; stdout: string; stderr: string };
    try {
      ran = await this.execInstance(uuid, cmd, {
        workingDir,
        env: {},
        timeoutMs: request.timeoutMs,
        signal: cx.signal,
        machineName: request.machine,
      });
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        uuid = refreshed.uuid;
        ran = await this.execInstance(uuid, cmd, {
          workingDir,
          env: {},
          timeoutMs: request.timeoutMs,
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

    const snapName = unikraftSnapshotNameFor(this.instanceId, cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/instances/${encodeURIComponent(found!.uuid)}/snapshots`,
      json: { name: snapName },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const env = this.parseEnvelope<{
        snapshots?: UnikraftSnapshotRecord[];
        snapshot?: UnikraftSnapshotRecord;
        id?: string;
        image?: string;
      }>(res, "checkpoint", target.resource, true);
      const snap = env.data?.snapshots?.[0] ?? env.data?.snapshot;
      const snapId = snap?.id ?? env.data?.id ?? snap?.image ?? env.data?.image;
      if (!snapId) throw new OutcomeUnknown("checkpoint", "Unikraft Cloud returned no snapshot id");
      const scoped = scopeCapture(this.instanceId, snapId);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshotId: snapId, name: snap?.name ?? snapName },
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

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const inst = prev.operation.response as UnikraftInstanceRecord;
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(inst),
        repeated: true,
        native: nativeInstance(inst),
      };
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listInstances(cx.signal)).owned);

    let targetName: string;
    let preserveId: string | undefined;
    let memoryMb = this.defaultMemoryMiB();
    let vcpus = this.config.vcpus ?? DEFAULT_VCPUS;

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const byKey = owned.find((inst) => readAttempt(extractUnikraftMetadata(inst)) === cx.key);
      if (byKey) {
        this.inPlaceRestoreDeletes.delete(cx.key);
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeInstance(byKey),
        };
      }
      const existing = owned.find((inst) => instanceForgeName(inst) === targetName);
      if (!existing) {
        let priorDeletedId: string | undefined;
        const delOp = await orUnknown("restore", () => this.fetchOperation(`${cx.key}-del`, cx.signal));
        if (
          delOp.found &&
          delOp.source === "endpoint" &&
          delOp.operation.method === "DELETE" &&
          delOp.operation.status >= 200 &&
          delOp.operation.status < 300
        ) {
          const delInst =
            delOp.operation.response && typeof delOp.operation.response === "object"
              ? (delOp.operation.response as Partial<UnikraftInstanceRecord>)
              : undefined;
          if (delInst?.uuid && instanceForgeName(delInst as UnikraftInstanceRecord) === targetName) {
            priorDeletedId = instanceResourceId(delInst as UnikraftInstanceRecord);
          }
        }
        if (!priorDeletedId) {
          const memDel = this.inPlaceRestoreDeletes.get(cx.key);
          if (memDel && memDel.targetName === targetName) {
            priorDeletedId = memDel.resourceId;
          }
        }
        if (!priorDeletedId) {
          admitRestoreInto(request.into, { kind: "unlisted" });
        }
        preserveId = priorDeletedId;
      } else {
        admitRestoreInto(request.into, { kind: "listed", state: mapUnikraftState(existing.state) });
        if (instanceGeneration(existing) !== request.into.in_place.generation) {
          throw new Refusal(
            Reason.SW_PROVIDER_TARGET_CHANGED,
            `${targetName} is at generation ${instanceGeneration(existing)}, not ${request.into.in_place.generation}`,
          )
            .withAction("restore")
            .withResource(targetName);
        }
        memoryMb = existing.memory_mb ?? memoryMb;
        vcpus = existing.vcpus ?? vcpus;
        const delRes = await this.apiHttp("restore", {
          method: "DELETE",
          path: `/instances/${encodeURIComponent(existing.uuid)}`,
          headers: { "Idempotency-Key": `${cx.key}-del` },
          timeoutMs: 60_000,
          signal: cx.signal,
        });
        if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204 && delRes.status !== 404) {
          throw mapUpstreamHttpError(delRes, {
            provider: "unikraft-cloud",
            action: "restore",
            resource: targetName,
            isWrite: true,
            bytesSent: true,
          });
        }
        const logicalId = instanceResourceId(existing);
        this.recentAllocations.forget(targetName, existing.uuid);
        this.runningCache.delete(targetName);
        this.inPlaceRestoreDeletes.set(cx.key, { targetName, resourceId: logicalId });
        preserveId = logicalId;
      }
    } else {
      targetName = request.into.new.name;
      const byKey = owned.find((inst) => readAttempt(extractUnikraftMetadata(inst)) === cx.key);
      if (byKey) {
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeInstance(byKey),
        };
      }
      const existing = owned.find((inst) => instanceForgeName(inst) === targetName);
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapUnikraftState(existing.state) } : { kind: "unlisted" },
      );
    }

    const metadata = this.resolveMetadata(cx, targetName);
    if (preserveId && "in_place" in request.into) {
      metadata[SW_RESOURCE_ID_META] = preserveId;
      metadata[SW_GENERATION_META] = String(request.into.in_place.generation + 1);
    }

    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/instances",
      json: {
        name: unikraftInstanceName(targetName),
        image: rawSnapId,
        memory_mb: memoryMb,
        vcpus,
        autostart: true,
        env: { [SW_FORGE_META_ENV]: JSON.stringify(metadata) },
        scale_to_zero:
          this.config.scale_to_zero === false
            ? { policy: "off" }
            : { policy: "on", cooldown_time_ms: 1000 },
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const env = this.parseEnvelope<{
        instances?: UnikraftInstanceRecord[];
        instance?: UnikraftInstanceRecord;
      }>(res, "restore", targetName, true);
      const inst = env.data?.instances?.[0] ?? env.data?.instance;
      if (!inst || typeof inst.uuid !== "string") {
        throw invalidUpstreamEnvelope(res, "data.instances[0] with string uuid", {
          provider: "unikraft-cloud",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      inst.metadata = { ...metadata, ...extractUnikraftMetadata(inst) };
      inst.state = inst.state ?? "running";
      this.inPlaceRestoreDeletes.delete(cx.key);
      this.rememberAllocation(inst);
      await this.probeIfRunning(inst, targetName, cx.signal, "restore");
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(inst),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeInstance(inst),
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
    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/images/${encodeURIComponent(rawSnapId)}`,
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
          `Unikraft Cloud exec is not idempotent; command under key ${cx.key} cannot be confirmed`,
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
        let snaps: UnikraftSnapshotRecord[];
        try {
          snaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Unikraft Cloud images: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const expected = unikraftSnapshotNameFor(this.instanceId, cx.key);
        const snap = snaps.find((s) => s.name === expected);
        if (!snap) return FoundResult.absent(`Unikraft Cloud lists no snapshot for key ${cx.key}`);
        const scoped = scopeCapture(this.instanceId, snap.id);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: scoped,
          resource: {
            id: snap.instance_uuid ?? attempted.request.resource,
            name: attempted.request.resource,
            generation: 1,
            state: State.running(),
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
        let snaps: UnikraftSnapshotRecord[];
        try {
          snaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Unikraft Cloud images: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if (snaps.some((s) => s.id === rawSnapId)) {
          return FoundResult.absent(`Unikraft Cloud snapshot ${rawSnapId} still exists`);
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
          if (attempted.verb === "restore") {
            const inst = op.operation.response as UnikraftInstanceRecord;
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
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
    return {
      url: instancePreviewUrl(found, this.metro),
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
    const notes: string[] = [
      "Unikraft Cloud microVMs (<10ms cold/wake start, scale-to-zero)",
      `metro ${this.metro}`,
    ];
    const bench = readBenchmarkNote(this.instanceId, {
      overridePath: this.config.benchmark_history_path,
      kind: "unikraft-cloud",
    });
    if (bench) notes.push(bench);

    return {
      currency: "USD",
      billing_model: "included_pool",
      source: "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers: tiers.length > 0 ? tiers : [{
        size: "1vcpu-512mb",
        vcpu: 1,
        memory_mib: 512,
        running_usd_per_hour: 0.015,
        stopped_usd_per_day: 0,
        available: true,
      }],
      data_locality: {
        residency: inferUnikraftResidency(this.metro),
        region: this.metro,
        jurisdiction: "eu_sovereign",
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
        metro: { type: "string", pattern: "^[a-z]{3}[0-9]$" },
        image: { type: "string", minLength: 1 },
        memory_mib: { type: "integer", minimum: 64, maximum: MAX_MEMORY_MIB },
        vcpus: { type: "integer", minimum: 1, maximum: 16 },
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
