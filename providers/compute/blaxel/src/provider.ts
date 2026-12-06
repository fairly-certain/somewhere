/**
 * Somewhere compute provider for Blaxel Sandboxes (`api.blaxel.ai/v0` control plane +
 * `run.blaxel.ai` data plane) with `<25ms` standby pause/resume preserving memory.
 *
 * All outbound traffic travels through `sw-broker` over two fixed HTTPS destinations
 * (`blaxel-api` and `blaxel-run`), both authenticated with `Authorization: Bearer <BL_API_KEY>`.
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
  inferResidencyFromRegion,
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

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const DEFAULT_WORKSPACE = "default";
const DEFAULT_IMAGE = "blaxel/base-image:latest";
const DEFAULT_MEMORY_MIB = 4096;
const MAX_MEMORY_MIB = 32768;
const GUEST_HOME = "/blaxel";

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;

export interface BlaxelConfig {
  workspace?: string;
  image?: string;
  memory_mib?: number;
  region?: string;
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
      snapshotId?: string;
      ports?: Array<{ target: number; protocol?: string }>;
      envs?: Array<{ name: string; value: string }>;
    };
  };
  status?: string;
  generation?: number;
}

export interface BlaxelSnapshot {
  id: string;
  name?: string;
  sandboxName?: string;
  status?: string;
  createdAt?: string;
}

interface BlaxelOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface BlaxelProcessResponse {
  status?: string;
  exitCode?: unknown;
  stdout?: string;
  stderr?: string;
  error?: string;
  signal?: unknown;
}

export const BLAXEL_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "1vcpu-2gb", vcpu: 1, memory_mib: 2048, rate: 0.05 },
  { size: "2vcpu-4gb", vcpu: 2, memory_mib: 4096, rate: 0.1 },
  { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: 0.2 },
  { size: "8vcpu-16gb", vcpu: 8, memory_mib: 16384, rate: 0.4 },
];

export function resolveBlaxelEndpoints(
  options?: { apiBase?: string; runBase?: string },
  env: Record<string, string | undefined> = process.env,
): { apiBase: string; runBase: string } {
  const apiBase = (
    options?.apiBase?.trim() ||
    env.SW_BLAXEL_API_BASE?.trim() ||
    DEFAULT_BLAXEL_API_BASE
  ).replace(/\/+$/, "");
  const runBase = (
    options?.runBase?.trim() ||
    env.SW_BLAXEL_RUN_BASE?.trim() ||
    DEFAULT_BLAXEL_RUN_BASE
  ).replace(/\/+$/, "");
  return { apiBase, runBase };
}

export function mapBlaxelState(raw?: string): MachineState {
  const s = (raw ?? "running").toLowerCase();
  if (s === "running" || s === "deployed" || s === "ready" || s === "active") {
    return State.running();
  }
  if (s === "paused" || s === "standby" || s === "stopped" || s === "hibernated") {
    return State.stopped();
  }
  if (s === "failed" || s === "error" || s === "terminated") {
    return State.broken(raw ?? "failed");
  }
  return State.moving(raw ?? "creating");
}

/** Formats a valid Blaxel sandbox name (lowercase alphanumeric + hyphens, 1-63 chars). */
export function blaxelSandboxName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned.length > 0 ? cleaned : "sbx";
  if (base.length <= 63) return base;
  const suffix = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `${base.slice(0, 54).replace(/-+$/, "")}-${suffix}`;
}

export function blaxelSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 24);
  return `sw-blaxel-${digest}`;
}

function sandboxForgeName(sb: BlaxelSandbox): string {
  return sb.metadata.labels?.[NAME_META] || sb.metadata.name;
}

function sandboxResourceId(sb: BlaxelSandbox): string {
  return sb.metadata.labels?.[SW_RESOURCE_ID_META] || sb.metadata.name;
}

function sandboxGeneration(sb: BlaxelSandbox): number {
  return Math.max(sb.generation ?? 1, Number(sb.metadata.labels?.[SW_GENERATION_META] ?? 0) || 1);
}

function sandboxPreviewUrl(sb: BlaxelSandbox, workspace: string, port?: number): string {
  if (sb.metadata.url) {
    const trimmed = sb.metadata.url.replace(/\/+$/, "");
    return port ? `${trimmed}:${port}` : trimmed;
  }
  const host = `${sb.metadata.name}-${workspace}.blaxel.run`;
  return port ? `https://${port}-${host}` : `https://${host}`;
}

function sandboxToResource(
  sb: BlaxelSandbox,
  workspace: string,
  exposePorts?: number[],
  defaultMemMiB = DEFAULT_MEMORY_MIB,
): Resource {
  const state = mapBlaxelState(sb.status);
  const meta = cleanMetadata(sb.metadata.labels);
  return {
    id: sandboxResourceId(sb),
    name: sandboxForgeName(sb),
    external_id: sb.metadata.name,
    generation: sandboxGeneration(sb),
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: sb.spec?.runtime?.memory ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(exposePorts?.length && state.kind === "running"
      ? { address: sandboxPreviewUrl(sb, workspace, exposePorts[0]) }
      : {}),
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

class BlaxelInstance implements ComputeInstance {
  private readonly workspace: string;
  private readonly operationsLedgerEnabled: boolean;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly recentAllocations: EventualConsistencyCache<BlaxelSandbox, AbortSignal | undefined>;
  private readonly runningCache = new Map<string, string>();
  private readonly inPlaceRestoreDeletes = new Map<string, { targetName: string; resourceId: string }>();

  constructor(
    private readonly instanceId: string,
    private readonly config: BlaxelConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    runtimeOptions?: Omit<BlaxelProviderOptions, "apiBase" | "runBase">,
  ) {
    this.workspace = config.workspace?.trim() || DEFAULT_WORKSPACE;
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

  private effectiveMaxMemoryMiB(): number {
    if (this.config.max_memory_mib !== undefined) {
      return Math.min(MAX_MEMORY_MIB, this.config.max_memory_mib);
    }
    return MAX_MEMORY_MIB;
  }

  private defaultMemoryMiB(): number {
    return Math.min(this.config.memory_mib ?? DEFAULT_MEMORY_MIB, this.effectiveMaxMemoryMiB());
  }

  private toResource(sb: BlaxelSandbox): Resource {
    return sandboxToResource(sb, this.workspace, this.config.expose_ports, this.defaultMemoryMiB());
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
      const res = await this.net.http(DEST_BLAXEL_API, { timeoutMs: 30_000, ...opts });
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
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Blaxel rejected BL_API_KEY (HTTP 401)",
        signal,
      },
    });
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{
    owned: BlaxelSandbox[];
    all: BlaxelSandbox[];
    etag?: string;
    notModified?: boolean;
  }> {
    const res = await fetchWithEtag(this.net, DEST_BLAXEL_API, {
      method: "GET",
      path: "/sandboxes",
      ifNoneMatch,
      signal,
    });
    if (res.notModified) {
      return { owned: [], all: [], etag: res.etag, notModified: true };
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
    let list: BlaxelSandbox[];
    if (Array.isArray(payload)) {
      list = payload as BlaxelSandbox[];
    } else if (
      payload &&
      typeof payload === "object" &&
      Array.isArray((payload as { sandboxes?: unknown }).sandboxes)
    ) {
      list = (payload as { sandboxes: BlaxelSandbox[] }).sandboxes;
    } else if (
      payload &&
      typeof payload === "object" &&
      Array.isArray((payload as { items?: unknown }).items)
    ) {
      list = (payload as { items: BlaxelSandbox[] }).items;
    } else {
      throw invalidUpstreamEnvelope(res.response, "JSON array of sandboxes or { sandboxes: [...] }", {
        provider: "blaxel",
        action: "inventory",
        isWrite: false,
      });
    }
    const owned = list.filter((sb) =>
      isOwnedMachine(
        {
          name: sandboxForgeName(sb),
          id: sandboxResourceId(sb),
          metadata: sb.metadata?.labels,
        },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    return { owned, all: list, etag: res.etag };
  }

  private async listSnapshots(signal?: AbortSignal): Promise<BlaxelSnapshot[]> {
    const res = await this.apiHttp("checkpoint", {
      method: "GET",
      path: "/snapshots",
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
    if (Array.isArray(payload)) return payload as BlaxelSnapshot[];
    if (
      payload &&
      typeof payload === "object" &&
      Array.isArray((payload as { snapshots?: unknown }).snapshots)
    ) {
      return (payload as { snapshots: BlaxelSnapshot[] }).snapshots;
    }
    throw invalidUpstreamEnvelope(res, "JSON array of snapshots or { snapshots: [...] }", {
      provider: "blaxel",
      action: "checkpoint",
      isWrite: false,
    });
  }

  // ---- Identity & inventory ------------------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    if (this.workspace && this.workspace !== DEFAULT_WORKSPACE) {
      return { kind: "blaxel", accountId: this.workspace };
    }
    try {
      const res = await this.net.http(DEST_BLAXEL_API, {
        method: "GET",
        path: "/workspaces",
        timeoutMs: 10_000,
        signal: cx.signal,
      });
      if (res.status === 200) {
        const parsed = parseUpstreamJson<unknown>(res, {
          provider: "blaxel",
          action: "inventory",
          isWrite: false,
        });
        const list = Array.isArray(parsed)
          ? parsed
          : parsed && typeof parsed === "object" && Array.isArray((parsed as { workspaces?: unknown }).workspaces)
            ? (parsed as { workspaces: unknown[] }).workspaces
            : [];
        const first = list[0] as { name?: string; id?: string } | undefined;
        const id = first?.name?.trim() || first?.id?.trim();
        if (id) return { kind: "blaxel", accountId: id };
      }
    } catch {
      // Fall back to workspace config if provided.
    }
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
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
        await this.probeIfRunning(byKey, name, cx.signal, "create");
        return {
          action: "create",
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeSandbox(byKey),
        };
      }
      const existing = listed.find((sb) => sandboxForgeName(sb) === name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapBlaxelState(existing.status) });
    }

    const labels = this.resolveLabels(cx, name, request);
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
      const sb = this.parseSandbox(res, "create", name, true);
      sb.metadata = {
        ...sb.metadata,
        labels: { ...labels, ...(sb.metadata.labels ?? {}) },
      };
      sb.status = sb.status ?? "running";
      this.rememberAllocation(sb);
      await this.probeIfRunning(sb, name, cx.signal, "create");
      return {
        action: "create",
        resource: this.toResource(sb),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(sb),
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

  // ---- Start / stop (resume / pause) ---------------------------------------

  private async transition(
    action: LifecycleAction,
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    const endpoint = action === "stop" ? "pause" : "resume";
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
      json: {},
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      if (action === "stop") this.runningCache.delete(target.resource);
      const wantStatus = action === "stop" ? "paused" : "running";
      let updated: BlaxelSandbox =
        res.body.byteLength > 0
          ? {
              ...found!,
              ...parseUpstreamJson<Partial<BlaxelSandbox>>(res, {
                provider: "blaxel",
                action,
                resource: target.resource,
                isWrite: true,
              }),
            }
          : { ...found!, status: wantStatus, generation: sandboxGeneration(found!) + 1 };
      updated.metadata = {
        ...found!.metadata,
        ...(updated.metadata ?? {}),
        labels: { ...(found!.metadata.labels ?? {}), ...(updated.metadata?.labels ?? {}) },
      };
      if (!updated.status || mapBlaxelState(updated.status).kind !== desired) {
        for (let attempt = 0; attempt < 15; attempt++) {
          const chk = await this.net.http(DEST_BLAXEL_API, {
            method: "GET",
            path: `/sandboxes/${encodeURIComponent(found!.metadata.name)}`,
            signal: cx.signal,
          });
          if (chk.status === 200) {
            const live = this.parseSandbox(chk, action, target.resource, true);
            if (mapBlaxelState(live.status).kind === desired) {
              updated = {
                ...updated,
                ...live,
                metadata: {
                  ...updated.metadata,
                  ...live.metadata,
                  labels: { ...(updated.metadata.labels ?? {}), ...(live.metadata.labels ?? {}) },
                },
              };
              break;
            }
          }
          await sleepAbortable(250, cx.signal);
        }
      }
      if (!updated.status) updated.status = wantStatus;
      this.rememberAllocation(updated);
      if (action === "start") await this.probeIfRunning(updated, target.resource, cx.signal, "start");
      return {
        action,
        resource: this.toResource(updated),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(updated),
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
        json: {
          command,
          ...(opts.workingDir ? { workingDir: opts.workingDir } : {}),
          env: opts.env ?? {},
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
    if (parsed.status === "timeout" || parsed.status === "timed_out") {
      throw new Refusal(
        Reason.SW_PROVIDER_TIMEOUT,
        `command on ${resource} ran past ${opts.timeoutSeconds}s`,
      )
        .withAction("exec")
        .withResource(resource);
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
    const workingDir = resolveGuestWorkdir(request.dir, GUEST_HOME, {
      action: "exec",
      resource: request.machine,
    });
    let cmd = buildGuestRunCommand(request);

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
        workingDir,
        env: {},
        timeoutSeconds,
        signal: cx.signal,
        machineName: request.machine,
      });
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        sandboxName = refreshed.sandboxName;
        ran = await this.execProcess(sandboxName, cmd, {
          workingDir,
          env: {},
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
      path: `/sandboxes/${encodeURIComponent(found!.metadata.name)}/snapshots`,
      json: { name: snapName },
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
      const scoped = scopeCapture(this.instanceId, snapId);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshotId: snapId, name: snap.name ?? snapName },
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
      const sb = prev.operation.response as BlaxelSandbox;
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(sb),
        repeated: true,
        native: nativeSandbox(sb),
      };
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).owned);

    let targetName: string;
    let preserveId: string | undefined;
    let memoryMib = this.defaultMemoryMiB();

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const byKey = owned.find((sb) => readAttempt(sb.metadata.labels) === cx.key);
      if (byKey) {
        this.inPlaceRestoreDeletes.delete(cx.key);
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeSandbox(byKey),
        };
      }
      const existing = owned.find((sb) => sandboxForgeName(sb) === targetName);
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
          const delSb =
            delOp.operation.response && typeof delOp.operation.response === "object"
              ? (delOp.operation.response as Partial<BlaxelSandbox>)
              : undefined;
          const candidateId = delSb?.metadata
            ? sandboxResourceId(delSb as BlaxelSandbox)
            : undefined;
          if (candidateId && (!delSb?.metadata || sandboxForgeName(delSb as BlaxelSandbox) === targetName)) {
            priorDeletedId = candidateId;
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
        admitRestoreInto(request.into, { kind: "listed", state: mapBlaxelState(existing.status) });
        if (sandboxGeneration(existing) !== request.into.in_place.generation) {
          throw new Refusal(
            Reason.SW_PROVIDER_TARGET_CHANGED,
            `${targetName} is at generation ${sandboxGeneration(existing)}, not ${request.into.in_place.generation}`,
          )
            .withAction("restore")
            .withResource(targetName);
        }
        memoryMib = existing.spec?.runtime?.memory ?? memoryMib;
        const delRes = await this.apiHttp("restore", {
          method: "DELETE",
          path: `/sandboxes/${encodeURIComponent(existing.metadata.name)}`,
          headers: { "Idempotency-Key": `${cx.key}-del` },
          timeoutMs: 60_000,
          signal: cx.signal,
        });
        if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204 && delRes.status !== 404) {
          throw mapUpstreamHttpError(delRes, {
            provider: "blaxel",
            action: "restore",
            resource: targetName,
            isWrite: true,
            bytesSent: true,
          });
        }
        const logicalId = sandboxResourceId(existing);
        this.recentAllocations.forget(targetName, existing.metadata.name);
        this.runningCache.delete(targetName);
        this.inPlaceRestoreDeletes.set(cx.key, { targetName, resourceId: logicalId });
        preserveId = logicalId;
      }
    } else {
      targetName = request.into.new.name;
      const byKey = owned.find((sb) => readAttempt(sb.metadata.labels) === cx.key);
      if (byKey) {
        await this.probeIfRunning(byKey, targetName, cx.signal, "restore");
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(byKey),
          repeated: true,
          native: nativeSandbox(byKey),
        };
      }
      const existing = owned.find((sb) => sandboxForgeName(sb) === targetName);
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapBlaxelState(existing.status) } : { kind: "unlisted" },
      );
    }

    const labels = this.resolveLabels(cx, targetName);
    if (preserveId && "in_place" in request.into) {
      labels[SW_RESOURCE_ID_META] = preserveId;
      labels[SW_GENERATION_META] = String(request.into.in_place.generation + 1);
    }

    const sandboxName = blaxelSandboxName(targetName);
    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/sandboxes",
      json: {
        metadata: { name: sandboxName, labels },
        spec: {
          ...(this.config.region ? { region: this.config.region } : {}),
          runtime: {
            memory: memoryMib,
            image: this.config.image ?? DEFAULT_IMAGE,
            snapshotId: rawSnapId,
          },
        },
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const sb = this.parseSandbox(res, "restore", targetName, true);
      sb.metadata = {
        ...sb.metadata,
        labels: { ...labels, ...(sb.metadata.labels ?? {}) },
      };
      sb.status = sb.status ?? "running";
      this.inPlaceRestoreDeletes.delete(cx.key);
      this.rememberAllocation(sb);
      await this.probeIfRunning(sb, targetName, cx.signal, "restore");
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(sb),
        repeated: res.header("idempotent-replayed") === "true",
        native: nativeSandbox(sb),
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "blaxel",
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
        let snaps: BlaxelSnapshot[];
        try {
          snaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Blaxel snapshots: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const expectedName = blaxelSnapshotNameFor(this.instanceId, cx.key);
        const snap = snaps.find((s) => s.name === expectedName);
        if (!snap) return FoundResult.absent(`Blaxel lists no snapshot for capture key ${cx.key}`);
        const scoped = scopeCapture(this.instanceId, snap.id);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: scoped,
          resource: {
            id: snap.sandboxName ?? attempted.request.resource,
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
        let snaps: BlaxelSnapshot[];
        try {
          snaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(
            `could not list Blaxel snapshots: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if (snaps.some((s) => s.id === rawSnapId)) {
          return FoundResult.absent(`Blaxel snapshot ${rawSnapId} still exists`);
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
          if (attempted.verb === "restore") {
            const sb = op.operation.response as BlaxelSandbox;
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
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
    return {
      url: sandboxPreviewUrl(found, this.workspace, port),
      token_protected: false,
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
    const notes: string[] = [
      "Blaxel Sandbox ($200 free sign-up credit with no card; <25ms standby resume)",
    ];
    const bench = readBenchmarkNote(this.instanceId, {
      overridePath: this.config.benchmark_history_path,
      kind: "blaxel",
    });
    if (bench) notes.push(bench);

    const inferred = this.config.region ? inferResidencyFromRegion(this.config.region) : undefined;
    return {
      currency: "USD",
      billing_model: "included_pool",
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
        fix: "Set BL_API_KEY in ~/.config/somewhere/secrets.env and verify https://api.blaxel.ai/v0 reachability.",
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
