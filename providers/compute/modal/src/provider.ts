/**
 * Forge compute provider for Modal Sandboxes via the zero-idle-cost Modal HTTPS
 * REST bridge (`providers/compute/modal/bridge/app.py`).
 *
 * All outbound traffic travels through `forge-broker` over a single declared
 * HTTPS destination (`Authorization: Bearer <MODAL_BRIDGE_TOKEN>` added by the broker).
 */
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  createExecFallbackFileTransfer,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  defaultLookupByAttempt,
  defineComputeProvider,
  ExecConcurrencyGuard,
  fetchOperationState,
  fetchWithEtag,
  shouldUseOperationsLedger,
  type FileTransfer,
  type OperationsLedgerOptions,
  cleanMetadata,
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
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  serveInventoryPage,
  State,
  unscopeCaptureOrRefuse,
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

export const DEFAULT_MODAL_BRIDGE_BASE = "https://forge-modal-bridge.modal.run";
export const MIN_BRIDGE_VERSION = 2;
export const EXPECTED_PROTOCOL_VERSION = 1;
const DESTINATION = "modal";
const DEFAULT_TTL_SECONDS = 300;

export type ModalSize = "small" | "default" | "large" | "builder";

export interface ModalConfig {
  size?: ModalSize;
  image?: string;
  region?: string;
  cpu?: number;
  memory_mib?: number;
  gpu?: string;
  timeout_seconds?: number;
  expose_ports?: number[];
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

export interface ModalProviderOptions extends OperationsLedgerOptions {
  base?: string;
  /** In-flight guest execs allowed across the whole bridge instance. */
  maxConcurrentExecGlobal?: number;
  /** In-flight guest execs allowed against one sandbox. */
  maxConcurrentExecPerSandbox?: number;
  /** Longest time one exec queues for a permit before `SW_PROVIDER_RATE_LIMITED`. */
  execSemaphoreWaitMs?: number;
  /** Total budget for the guest exec readiness probe loop. */
  guestExecReadyTimeoutMs?: number;
  /** Delay between failed exec readiness probes. */
  guestExecReadyPollMs?: number;
  /** Guest-side timeout of one readiness probe. */
  guestExecProbeTimeoutSeconds?: number;
}

interface ModalSandboxRecord {
  id: string;
  modal_id?: string;
  name: string;
  state: string;
  cpu?: number;
  memory_mib?: number;
  generation?: number;
  labels?: Record<string, string>;
  snapshot_image_id?: string | null;
  tunnels?: Record<string, string>;
  tunnel_error?: string | null;
}

interface ModalOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export const MODAL_TIERS: Record<ModalSize, { cpu: number; vcpu: number; memory_mib: number; rate: number }> = {
  small: { cpu: 1.0, vcpu: 2, memory_mib: 1024, rate: Number((1.0 * 0.1419 + 1 * 0.024).toFixed(4)) },
  default: { cpu: 2.0, vcpu: 4, memory_mib: 4096, rate: Number((2.0 * 0.1419 + 4 * 0.024).toFixed(4)) },
  large: { cpu: 4.0, vcpu: 8, memory_mib: 8192, rate: Number((4.0 * 0.1419 + 8 * 0.024).toFixed(4)) },
  builder: { cpu: 8.0, vcpu: 16, memory_mib: 16384, rate: Number((8.0 * 0.1419 + 16 * 0.024).toFixed(4)) },
};

/**
 * Official Modal per-GPU hourly rates (per-second price * 3600 from modal.com/pricing)
 * and documented per-container max GPU counts (modal.com/docs/guide/gpu).
 * Billed in addition to container CPU and memory meters.
 */
export const MODAL_GPU_RATES_USD_PER_HOUR: Record<string, number> = {
  T4: 0.54,
  L4: 0.7416,
  A10: 0.99,
  A10G: 0.99,
  L40S: 1.9908,
  A100: 2.1888,
  "A100-40GB": 2.1888,
  "A100-80GB": 2.6892,
  H100: 4.2912,
  H200: 4.9896,
  B200: 7.4916,
};

const MODAL_GPU_MAX_COUNT: Record<string, number> = {
  T4: 8,
  L4: 8,
  A10: 4,
  A10G: 4,
  L40S: 8,
  A100: 8,
  "A100-40GB": 8,
  "A100-80GB": 8,
  H100: 8,
  H200: 8,
  B200: 8,
};

/**
 * Validates and prices a single Modal `gpu` config string supported by the Modal bridge
 * (e.g. `"T4"`, `"H100!"`, `"A100-80GB:2"`). Rejects comma fallback lists, counts above Modal's
 * documented per-GPU limits, and unrecognized models so callers fail closed.
 */
export function estimateModalGpuHourlyRate(gpuSpec: string): { rate: number; normalized: string } | undefined {
  const trimmed = gpuSpec.trim();
  if (!trimmed || trimmed.includes(",")) return undefined;
  const match = /^([A-Za-z0-9-]+)(!?)(?::([1-9]\d*))?$/.exec(trimmed);
  if (!match) return undefined;
  const modelKey = match[1]!.toUpperCase();
  const pin = match[2] ?? "";
  const count = match[3] ? Number.parseInt(match[3], 10) : 1;
  const unitRate = MODAL_GPU_RATES_USD_PER_HOUR[modelKey];
  const maxCount = MODAL_GPU_MAX_COUNT[modelKey];
  if (unitRate === undefined || maxCount === undefined) return undefined;
  if (!Number.isInteger(count) || count < 1 || count > maxCount) return undefined;
  const rate = Number((unitRate * count).toFixed(4));
  const normalized = count > 1 ? `${modelKey}${pin}:${count}` : `${modelKey}${pin}`;
  return { rate, normalized };
}

function mapModalState(raw: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "running") return State.running();
  if (s === "stopped") return State.stopped();
  if (s === "failed" || s === "error") return State.broken(raw);
  return State.moving(raw || "pending");
}

function sandboxToResource(sb: ModalSandboxRecord, defaultMemMiB: number, exposePorts?: number[]): Resource {
  const firstTunnel = exposePorts?.length ? sb.tunnels?.[String(exposePorts[0])] : undefined;
  const meta = cleanMetadata(sb.labels);
  return {
    id: sb.id,
    name: sb.name,
    external_id: sb.modal_id ?? sb.id,
    generation: sb.generation ?? 1,
    state: mapModalState(sb.state),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: sb.memory_mib ?? defaultMemMiB,
    actions: ["start", "stop"],
    ...(firstTunnel ? { address: firstTunnel.replace(/\/+$/, "") } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function extractModalWorkspaceId(baseUrl: string): string | undefined {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.origin === new URL(DEFAULT_MODAL_BRIDGE_BASE).origin) {
      return undefined;
    }
    const host = parsed.hostname.toLowerCase();
    const sep = host.indexOf("--");
    if (sep > 0 && host.endsWith(".modal.run")) return host.slice(0, sep);
    return parsed.host || undefined;
  } catch {
    return undefined;
  }
}

class ModalInstance implements ComputeInstance {
  readonly fileTransfer: FileTransfer;
  readonly defaultTtlSeconds: number;
  private readonly defaultSize: ModalSize;
  private readonly defaultMemMiB: number;
  private readonly runningCache = new Map<string, string>();
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly operationsLedgerEnabled: boolean;

  constructor(
    private readonly instanceId: string,
    private readonly config: ModalConfig,
    private readonly net: Net,
    private readonly baseUrl: string,
    runtimeOptions?: Omit<ModalProviderOptions, "base">,
  ) {
    // Shipped Modal bridge (`providers/compute/modal/bridge/app.py`) implements `/v1/operations/{key}`
    // and `preserve_id` in production, so keep ledger recovery enabled unless explicitly disabled in tests.
    this.operationsLedgerEnabled = runtimeOptions?.disableOperationsLedger !== true;
    this.defaultSize = config.size ?? "small";
    this.defaultMemMiB = config.memory_mib ?? MODAL_TIERS[this.defaultSize].memory_mib;
    this.defaultTtlSeconds = config.timeout_seconds ?? DEFAULT_TTL_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Modal",
      instanceId,
      maxGlobal: runtimeOptions?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtimeOptions?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtimeOptions?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.guestExecReadyTimeoutMs = runtimeOptions?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtimeOptions?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds =
      runtimeOptions?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.fileTransfer = createExecFallbackFileTransfer({
      instance: this,
      instanceId: this.instanceId,
      clock: { now: () => new Date() },
    });
  }

  async accountIdentity(_cx?: ReadContext): Promise<AccountIdentity | undefined> {
    const workspace = extractModalWorkspaceId(this.baseUrl);
    return workspace ? { kind: "modal", accountId: workspace } : undefined;
  }

  private validatedGpu(action: Action, resource: string): string | undefined {
    const raw = this.config.gpu?.trim();
    if (!raw) return undefined;
    const est = estimateModalGpuHourlyRate(raw);
    if (!est) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `unsupported or unpriced Modal gpu specification ${JSON.stringify(raw)} (supported: A10/A10G up to :4; T4/L4/L40S/A100/A100-40GB/A100-80GB/H100/H200/B200 up to :8; comma fallback lists are not supported by the bridge)`,
      )
        .withAction(action)
        .withResource(resource);
    }
    return est.normalized;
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

  private resolveLabels(cx: AllocateContext | EffectContext, request?: AllocateRequest): Record<string, string> {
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
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private apiHttp(
    action: string,
    opts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    const isWrite = opts.method.toUpperCase() !== "GET" && opts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DESTINATION, opts);
      if (res.status === 401) {
        throw mapUpstreamHttpError(res, { provider: "modal", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<ModalOperation>(key, {
      http: {
        net: this.net,
        destination: DESTINATION,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Modal bridge rejected MODAL_BRIDGE_TOKEN (401)",
        signal,
      },
    });
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ sandboxes: ModalSandboxRecord[]; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DESTINATION, {
      method: "GET",
      path: `/v1/sandboxes?instance=${encodeURIComponent(this.instanceId)}`,
      ifNoneMatch,
      signal,
    });
    if (res.notModified) return { sandboxes: [], etag: res.etag, notModified: true };
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res.response, { provider: "modal", action: "inventory", isWrite: false });
    }
    const payload = parseUpstreamJson<unknown>(res.response, {
      provider: "modal",
      action: "inventory",
      isWrite: false,
    });
    if (!payload || typeof payload !== "object" || !Array.isArray((payload as { sandboxes?: unknown }).sandboxes)) {
      throw invalidUpstreamEnvelope(res.response, "{ sandboxes: [...] }", {
        provider: "modal",
        action: "inventory",
        isWrite: false,
      });
    }
    const owned = (payload as { sandboxes: ModalSandboxRecord[] }).sandboxes.filter((sb) =>
      isOwnedMachine(
        { name: sb.name, id: sb.id, metadata: sb.labels },
        { instanceId: this.instanceId, requireManagedLabel: false },
      ),
    );
    return { sandboxes: owned, etag: res.etag };
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    return serveInventoryPage({
      query,
      fetch: async () => {
        const { sandboxes, etag, notModified } = await this.listSandboxes(cx.signal, query.if_none_match);
        return { items: sandboxes, etag, notModified };
      },
      matchesName: (sb, wanted) => wanted.has(sb.name),
      toResource: (sb) => sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports),
    });
  }

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `modal-${cx.key.slice(0, 12)}`;
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const sb = prev.operation.response as ModalSandboxRecord;
        if (sb.name !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${sb.name}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        return { action: "create", resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports), repeated: true, native: sb as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { sandboxes: existingList } = await this.listSandboxes(cx.signal);
    const byAttempt = existingList.find((sb) => readAttempt(sb.labels) === cx.key);
    if (byAttempt) {
      if (byAttempt.name !== name) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${byAttempt.name}, not ${name}`)
          .withAction("create")
          .withResource(name);
      }
      // A fresh list read says this key's sandbox exists. Prove its exec channel before
      // reporting running: the first attempt may have failed exactly on this probe.
      const resource = sandboxToResource(byAttempt, this.defaultMemMiB, this.config.expose_ports);
      if (resource.state.kind === "running") {
        await this.awaitExecReady(byAttempt.id, resource.name, "create", cx.signal);
      }
      return { action: "create", resource, repeated: true, native: byAttempt as unknown as JsonValue };
    }
    const existing = existingList.find((sb) => sb.name === name);
    if (existing) admitVerb("allocate", name, { kind: "listed", state: mapModalState(existing.state) });

    const tier = MODAL_TIERS[this.defaultSize];
    const resolvedGpu = this.validatedGpu("create", name);
    const labels = this.resolveLabels(cx, request);
    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/v1/sandboxes",
      json: {
        name,
        image: this.config.image ?? "debian-slim",
        cpu: this.config.cpu ?? tier.cpu,
        memory_mib: request.spec.memory_mib ?? this.defaultMemMiB,
        timeout_seconds: Math.max(30, Math.round(cx.ttlSeconds ?? this.defaultTtlSeconds)),
        encrypted_ports: this.config.expose_ports ?? [],
        ...(this.config.region ? { region: this.config.region } : {}),
        ...(resolvedGpu ? { gpu: resolvedGpu } : {}),
        labels,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const sb = parseUpstreamJson<ModalSandboxRecord>(res, {
        provider: "modal",
        action: "create",
        resource: name,
        isWrite: true,
      });
      if (!sb || typeof sb !== "object" || typeof sb.id !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id", {
          provider: "modal",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      sb.labels = { ...labels, ...(sb.labels ?? {}) };
      const resource = sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports);
      const repeated = res.header("idempotent-replayed") === "true";
      // Probe whenever a live upstream answer says running, an `Idempotent-Replayed` one
      // included. Only a receipt re-read from the operations ledger is reported as stored.
      if (resource.state.kind === "running") {
        await this.awaitExecReady(sb.id, resource.name, "create", cx.signal);
      }
      return {
        action: "create",
        resource,
        repeated,
        native: sb as unknown as JsonValue,
      };
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "modal",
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
      const sb = prev.operation.response as ModalSandboxRecord;
      if (sb.id !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${sb.id}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      return { action: "delete", resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports), repeated: true, native: sb as unknown as JsonValue };
    }

    const sandboxes = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const target = sandboxes.find((sb) => sb.id === request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox with ID ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    admitVerb("delete", target.name, { kind: "listed", state: mapModalState(target.state) });
    if ((target.generation ?? 1) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.name} is at generation ${target.generation ?? 1}, not ${request.generation}`)
        .withAction("delete")
        .withResource(target.name);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v1/sandboxes/${encodeURIComponent(target.id)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.runningCache.delete(target.name);
      const sb =
        res.body.byteLength > 0
          ? parseUpstreamJson<ModalSandboxRecord>(res, {
              provider: "modal",
              action: "delete",
              resource: target.name,
              isWrite: true,
            })
          : target;
      return {
        action: "delete",
        resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports),
        repeated: res.header("idempotent-replayed") === "true",
        native: sb as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "modal",
      action: "delete",
      resource: target.name,
      isWrite: true,
      bytesSent: true,
    });
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:${action}`;
    const prev = await orUnknown(action, () => this.fetchOperation(opKey, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (!prev.operation.path.endsWith(`/${action}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: ModalSandboxRecord; changed: boolean };
      return { action, resource: sandboxToResource(payload.sandbox, this.defaultMemMiB, this.config.expose_ports), changed: payload.changed, repeated: true, native: payload as unknown as JsonValue };
    }

    const sandboxes = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    admitVerb(action, target.resource, { kind: "listed", state: mapModalState(found!.state) });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/v1/sandboxes/${encodeURIComponent(found!.id)}/${action}`,
      json:
        action === "start"
          ? {
              encrypted_ports: this.config.expose_ports ?? [],
              timeout_seconds: this.defaultTtlSeconds,
            }
          : {},
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      const payload = parseUpstreamJson<{ sandbox?: ModalSandboxRecord; changed?: boolean }>(res, {
        provider: "modal",
        action,
        resource: target.resource,
        isWrite: true,
      });
      if (!payload || typeof payload !== "object" || !payload.sandbox || typeof payload.sandbox.id !== "string") {
        throw invalidUpstreamEnvelope(res, "{ sandbox: {...}, changed: boolean }", {
          provider: "modal",
          action,
          resource: target.resource,
          isWrite: true,
        });
      }
      if (action === "stop") this.runningCache.delete(found!.name);
      const resource = sandboxToResource(payload.sandbox, this.defaultMemMiB, this.config.expose_ports);
      const repeated = res.header("idempotent-replayed") === "true";
      if (action === "start" && resource.state.kind === "running") {
        await this.awaitExecReady(payload.sandbox.id, resource.name, action, cx.signal);
      }
      return {
        action,
        resource,
        changed: Boolean(payload.changed),
        repeated,
        native: payload as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "modal",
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

  /**
   * The leaf `POST /v1/sandboxes/{id}/exec` call, wrapped by the instance exec guard.
   * It takes the per-sandbox permit before the global one and never holds a permit
   * while acquiring another for the same sandbox.
   */
  private async postExec(
    sandboxId: string,
    body: { argv: string[]; stdin_b64?: string },
    opts: { timeoutMs: number; signal?: AbortSignal; resource: string; action: Action },
  ): Promise<HttpResponse> {
    let release: () => void;
    try {
      release = await this.execGuard.acquire(sandboxId, {
        resource: opts.resource,
        action: opts.action,
        signal: opts.signal,
      });
    } catch (err) {
      // Saturation is a refusal; an abort while queued maps like any other transport error.
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(opts.action, err instanceof Error ? err.message : String(err));
    }
    try {
      return await this.net.http(DESTINATION, {
        method: "POST",
        path: `/v1/sandboxes/${encodeURIComponent(sandboxId)}/exec`,
        json: body,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${opts.resource} timed out`)
          .withAction(opts.action)
          .withResource(opts.resource);
      }
      throw new OutcomeUnknown(opts.action, err instanceof Error ? err.message : String(err));
    } finally {
      release();
    }
  }

  /** Runs one `/bin/sh` command in the guest, for the guest exec readiness probe. */
  private guestExecFor(sandboxId: string, resource: string, action: Action): GuestExec {
    return async (command, options) => {
      const res = await this.postExec(
        sandboxId,
        { argv: ["sh", "-c", command] },
        {
          timeoutMs: options.httpTimeoutMs ?? Math.max(30_000, options.timeoutSeconds * 1000 + 15_000),
          signal: options.signal,
          resource,
          action,
        },
      );
      if (res.status === 409) return { kind: "not_running", state: State.stopped() };
      if (res.status === 401 || res.status === 403 || res.status === 429) {
        throw mapUpstreamHttpError(res, { provider: "modal", action, resource, isWrite: true });
      }
      if (res.status !== 200) {
        throw new OutcomeUnknown(action, `Modal exec readiness probe failed with HTTP ${res.status}`);
      }
      const ran = parseUpstreamJson<{ exitCode?: unknown; signal?: unknown; stdout_b64?: string; stderr_b64?: string }>(
        res,
        { provider: "modal", action, resource, isWrite: true },
      );
      return {
        kind: "ran",
        exitCode: requireExitStatus(ran.exitCode, "modal /exec", { signal: ran.signal }),
        stdout: ran.stdout_b64 ? Buffer.from(ran.stdout_b64, "base64").toString("utf8") : "",
        stderr: ran.stderr_b64 ? Buffer.from(ran.stderr_b64, "base64").toString("utf8") : "",
      };
    };
  }

  /** Probes the guest exec channel before a verb reports `state=running`. */
  private async awaitExecReady(
    sandboxId: string,
    resource: string,
    action: Action,
    signal?: AbortSignal,
  ): Promise<void> {
    await waitForExecReady({
      exec: this.guestExecFor(sandboxId, resource, action),
      resource,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const resolveTarget = async (allowCache: boolean): Promise<{ id: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cachedId = this.runningCache.get(request.machine);
        if (cachedId) return { id: cachedId, fromCache: true };
      }
      const sandboxes = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).sandboxes);
      const found = sandboxes.find((sb) => sb.name === request.machine);
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      const state = mapModalState(found.state);
      if (state.kind !== "running") {
        this.runningCache.delete(request.machine);
        return Ran.notRunning(state);
      }
      this.runningCache.set(request.machine, found.id);
      return { id: found.id, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { id: sandboxId, fromCache } = resolved;

    const cmd = buildGuestRunCommand(request);

    const doExec = async (id: string): Promise<HttpResponse> =>
      this.postExec(
        id,
        {
          argv: ["sh", "-c", cmd],
          ...(request.stdin && request.stdin.byteLength > 0
            ? { stdin_b64: Buffer.from(request.stdin).toString("base64") }
            : {}),
        },
        {
          timeoutMs: Math.max(30_000, request.timeoutMs + 15_000),
          signal: cx.signal,
          resource: request.machine,
          action: "exec",
        },
      );

    let res = await doExec(sandboxId);
    if (res.status !== 200 && res.status !== 401 && fromCache) {
      this.runningCache.delete(request.machine);
      const refreshed = await resolveTarget(false);
      if ("kind" in refreshed) return refreshed;
      sandboxId = refreshed.id;
      res = await doExec(sandboxId);
    }
    if (res.status === 401 || res.status === 403 || res.status === 429) {
      throw mapUpstreamHttpError(res, {
        provider: "modal",
        action: "exec",
        resource: request.machine,
        isWrite: true,
      });
    }
    if (res.status !== 200) {
      const mapped = mapUpstreamHttpError(res, {
        provider: "modal",
        action: "exec",
        resource: request.machine,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) throw mapped;
      throw new OutcomeUnknown("exec", mapped.message);
    }
    const ran = parseUpstreamJson<{ exitCode?: unknown; signal?: unknown; stdout_b64?: string; stderr_b64?: string }>(res, {
      provider: "modal",
      action: "exec",
      resource: request.machine,
      isWrite: true,
    });
    if (ran.stdout_b64) await output.stdout(Buffer.from(ran.stdout_b64, "base64"));
    if (ran.stderr_b64) await output.stderr(Buffer.from(ran.stderr_b64, "base64"));
    return Ran.exited(requireExitStatus(ran.exitCode, "modal /exec", { signal: ran.signal }));
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const d = prev.operation.response as { snapshot_id: string; sandbox: ModalSandboxRecord };
      const scoped = d.snapshot_id.includes("::") ? d.snapshot_id : scopeCapture(this.instanceId, d.snapshot_id);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: sandboxToResource(d.sandbox, this.defaultMemMiB, this.config.expose_ports),
        repeated: true,
        native: { capture: scoped, snapshot_id: d.snapshot_id, sandbox: d.sandbox } as unknown as JsonValue,
      };
    }

    const sandboxes = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapModalState(found!.state) });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/v1/sandboxes/${encodeURIComponent(found!.id)}/snapshot`,
      json: {},
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const body = parseUpstreamJson<{ snapshot_id?: string; sandbox?: ModalSandboxRecord }>(res, {
        provider: "modal",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      if (!body || typeof body !== "object" || typeof body.snapshot_id !== "string" || !body.snapshot_id) {
        throw invalidUpstreamEnvelope(res, "{ snapshot_id: string }", {
          provider: "modal",
          action: "checkpoint",
          resource: target.resource,
          isWrite: true,
        });
      }
      const scoped = scopeCapture(this.instanceId, body.snapshot_id);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: sandboxToResource(body.sandbox ?? found!, this.defaultMemMiB, this.config.expose_ports),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshot_id: body.snapshot_id, sandbox: body.sandbox ?? found! } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "modal",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const sb = prev.operation.response as ModalSandboxRecord;
      return { action: "restore", capture: request.capture, resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports), repeated: true, native: sb as unknown as JsonValue };
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const targetNameHint = "in_place" in request.into ? request.into.in_place.resource : request.into.new.name;
    // Validate GPU before any destructive DELETE on in-place restore.
    const resolvedGpu = this.validatedGpu("restore", targetNameHint);
    const sandboxes = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).sandboxes);
    const tier = MODAL_TIERS[this.defaultSize];
    const labels = this.resolveLabels(cx);

    let targetName: string;
    let memoryMib = this.defaultMemMiB;
    let preserveId: string | undefined;

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const existing = sandboxes.find((sb) => sb.name === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapModalState(existing.state) } : { kind: "unlisted" });
      if (existing && (existing.generation ?? 1) !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${existing.generation ?? 1}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }
      const delRes = await this.apiHttp("restore", {
        method: "DELETE",
        path: `/v1/sandboxes/${encodeURIComponent(existing!.id)}`,
        headers: { "Idempotency-Key": `${cx.key}-del` },
        signal: cx.signal,
      });
      if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204 && delRes.status !== 404) {
        throw mapUpstreamHttpError(delRes, {
          provider: "modal",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }
      memoryMib = existing?.memory_mib ?? this.defaultMemMiB;
      preserveId = existing!.id;
    } else {
      targetName = request.into.new.name;
      const existing = sandboxes.find((sb) => sb.name === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapModalState(existing.state) } : { kind: "unlisted" });
      memoryMib = request.into.new.spec.memory_mib ?? this.defaultMemMiB;
    }

    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/v1/sandboxes",
      json: {
        name: targetName,
        from_snapshot_id: rawSnapId,
        ...(preserveId ? { preserve_id: preserveId } : {}),
        cpu: this.config.cpu ?? tier.cpu,
        memory_mib: memoryMib,
        timeout_seconds: Math.max(60, Math.round(cx.ttlSeconds ?? this.defaultTtlSeconds)),
        encrypted_ports: this.config.expose_ports ?? [],
        ...(this.config.region ? { region: this.config.region } : {}),
        ...(resolvedGpu ? { gpu: resolvedGpu } : {}),
        labels,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const sb = parseUpstreamJson<ModalSandboxRecord>(res, {
        provider: "modal",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      if (!sb || typeof sb !== "object" || typeof sb.id !== "string") {
        throw invalidUpstreamEnvelope(res, "sandbox object with string id", {
          provider: "modal",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      sb.labels = { ...labels, ...(sb.labels ?? {}) };
      const resource = sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports);
      const repeated = res.header("idempotent-replayed") === "true";
      if (resource.state.kind === "running") {
        await this.awaitExecReady(sb.id, resource.name, "restore", cx.signal);
      }
      return {
        action: "restore",
        capture: request.capture,
        resource,
        repeated,
        native: sb as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "modal",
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
      path: `/v1/snapshots/${encodeURIComponent(rawSnapId)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 204) {
      return { action: "retire", capture: ref.capture, resource, repeated: res.header("idempotent-replayed") === "true", native: { snapshot_id: rawSnapId } };
    }
    throw mapUpstreamHttpError(res, {
      provider: "modal",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<ModalInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Modal operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Modal holds no command replay record for key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) return FoundResult.absent(`Modal bridge at revision ${opRes.revision} holds no write under key ${cx.key}`);
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }
    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`Modal refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Modal refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }
    switch (attempted.verb) {
      case "allocate":
      case "delete": {
        const sb = op.response as ModalSandboxRecord;
        return FoundResult.completedAllocated({ action: attempted.verb === "allocate" ? "create" : "delete", resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports), repeated: true, native: sb as unknown as JsonValue });
      }
      case "start":
      case "stop": {
        const d = op.response as { sandbox: ModalSandboxRecord; changed: boolean };
        return FoundResult.completedMoved({ action: attempted.verb, resource: sandboxToResource(d.sandbox, this.defaultMemMiB, this.config.expose_ports), changed: d.changed, repeated: true, native: d as unknown as JsonValue });
      }
      case "capture": {
        const d = op.response as { snapshot_id: string; sandbox: ModalSandboxRecord };
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: d.snapshot_id.includes("::") ? d.snapshot_id : scopeCapture(this.instanceId, d.snapshot_id),
          resource: sandboxToResource(d.sandbox, this.defaultMemMiB, this.config.expose_ports),
          repeated: true,
          native: d as unknown as JsonValue,
        });
      }
      case "restore": {
        const sb = op.response as ModalSandboxRecord;
        return FoundResult.completedCaptured({ action: "restore", capture: attempted.request.capture, resource: sandboxToResource(sb, this.defaultMemMiB, this.config.expose_ports), repeated: true, native: sb as unknown as JsonValue });
      }
      case "retire":
        return FoundResult.completedCaptured({ action: "retire", capture: attempted.request.capture, resource: this.fallbackResource(attempted.request.resource), repeated: true, native: op.response as JsonValue });
      case "run":
        return FoundResult.unknown(`Modal command under key ${cx.key} is not replayed from lookup`);
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let running = 0;
    try {
      const { sandboxes } = await this.listSandboxes(cx.signal);
      running = sandboxes.filter((s) => mapModalState(s.state).kind === "running").length;
    } catch {
      // Static rate card fallback.
    }
    const gpuSpec = this.config.gpu?.trim();
    const gpuEstimate = gpuSpec ? estimateModalGpuHourlyRate(gpuSpec) : undefined;
    const unpricedGpu = Boolean(gpuSpec && !gpuEstimate);
    const gpuHourlyAdd = gpuEstimate?.rate ?? 0;

    const allTiers: PriceTier[] = (Object.entries(MODAL_TIERS) as Array<[ModalSize, (typeof MODAL_TIERS)[ModalSize]]>).map(
      ([size, spec]) => {
        const effectiveCpu = this.config.cpu ?? spec.cpu;
        const effectiveMemMiB = this.config.memory_mib ?? spec.memory_mib;
        const baseRate =
          this.config.cpu !== undefined || this.config.memory_mib !== undefined
            ? Number((effectiveCpu * 0.1419 + (effectiveMemMiB / 1024) * 0.024).toFixed(4))
            : spec.rate;
        return {
          size,
          vcpu: this.config.cpu !== undefined ? Math.max(1, Math.round(effectiveCpu * 2)) : spec.vcpu,
          memory_mib: effectiveMemMiB,
          running_usd_per_hour: Number((baseRate + gpuHourlyAdd).toFixed(4)),
          stopped_usd_per_day: 0,
          available: !unpricedGpu,
        };
      },
    );
    const pinned = this.config.size ? allTiers.filter((t) => t.size === this.config.size) : allTiers;
    const notesParts: string[] = [];
    if (gpuEstimate) {
      notesParts.push(`gpu ${gpuEstimate.normalized} (+$${gpuEstimate.rate.toFixed(2)}/h)`);
    } else if (unpricedGpu) {
      notesParts.push(`unpriced gpu ${gpuSpec} (refusing CPU-only cost estimate)`);
    }
    if (this.config.image) notesParts.push(`from ${this.config.image}`);
    if (this.config.timeout_seconds) notesParts.push(`ttl ${Math.round(this.config.timeout_seconds / 60)}m`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "modal" });
    if (bench) notesParts.push(bench);
    notesParts.push("Modal PAYG ($0.1419/core-h + $0.024/GiB-h + GPU meter; $30/mo Starter credit; $0 idle bridge)");

    const region = this.config.region?.trim() || undefined;
    return {
      currency: "USD",
      billing_model: "payg",
      source: "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers: pinned.length > 0 ? pinned : allTiers,
      data_locality: { ...(region ? { region } : {}), residency: inferResidencyFromRegion(region) ?? "us", jurisdiction: "us_entity" },
      quotas: { active_sandboxes: { used: running, limit: 100, remaining: Math.max(0, 100 - running) }, can_start: !unpricedGpu },
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { sandboxes } = await this.listSandboxes(cx.signal);
    const found = sandboxes.find((sb) => sb.name === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    const tunnels = found.tunnels ?? {};
    const url = tunnels[String(port)] ?? Object.values(tunnels)[0];
    if (!url) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Modal sandbox ${machine} has no exposed tunnel for port ${port} (configure expose_ports in forge.yaml)`)
        .withAction("preview")
        .withResource(machine);
    }
    return { url: url.replace(/\/+$/, ""), token_protected: false };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `modal has no readiness step ${step}`);
    }
    try {
      const res = await this.net.http(DESTINATION, { method: "GET", path: "/v1/health" });
      if (res.status === 401) {
        return {
          holds: false,
          detail: "Modal bridge rejected MODAL_BRIDGE_TOKEN (401)",
          fix: "Ensure MODAL_BRIDGE_TOKEN in ~/.config/somewhere/secrets.env matches the Modal forge-modal-bridge secret.",
        };
      }
      if (res.status === 404) {
        return {
          holds: false,
          detail: "Modal bridge /v1/health returned HTTP 404",
          fix: "Check [destinations.modal].base in ~/.config/somewhere/config.toml and deploy providers/compute/modal/bridge/app.py.",
        };
      }
      if (res.status !== 200) return { holds: false, detail: `Modal bridge /v1/health returned HTTP ${res.status}` };
      let payload: unknown;
      try {
        payload = res.json<unknown>();
      } catch {
        return {
          holds: false,
          detail: "Modal bridge /v1/health returned invalid JSON",
          fix: "Check [destinations.modal].base in ~/.config/somewhere/config.toml and run `modal deploy providers/compute/modal/bridge/app.py`.",
        };
      }
      const parsed =
        payload && typeof payload === "object" && !Array.isArray(payload)
          ? (payload as { ok?: unknown; bridge_version?: unknown; protocol_version?: unknown })
          : undefined;
      if (!parsed || parsed.ok !== true) {
        return {
          holds: false,
          detail: "Modal bridge /v1/health reported ok=false.",
          fix: "Inspect Modal app logs for forge-modal-bridge and redeploy with `modal deploy providers/compute/modal/bridge/app.py`.",
        };
      }
      const rawVersion = parsed.bridge_version;
      const isValidVersion =
        typeof rawVersion === "number" && Number.isFinite(rawVersion) && Number.isInteger(rawVersion);
      const gotVersion = isValidVersion ? rawVersion : 1;
      if (!isValidVersion || rawVersion < MIN_BRIDGE_VERSION) {
        return {
          holds: false,
          detail: `SW_BRIDGE_OUTDATED: Modal bridge is v${gotVersion}, provider expects v${MIN_BRIDGE_VERSION}.`,
          fix: "Run `modal deploy providers/compute/modal/bridge/app.py` to upgrade your Modal bridge.",
        };
      }
      const rawProto = parsed.protocol_version;
      const isValidProto =
        typeof rawProto === "number" && Number.isFinite(rawProto) && Number.isInteger(rawProto);
      if (!isValidProto || rawProto !== EXPECTED_PROTOCOL_VERSION) {
        const gotProto = rawProto === undefined ? "missing" : String(rawProto);
        return {
          holds: false,
          detail: `SW_BRIDGE_OUTDATED: Modal bridge protocol_version ${gotProto} is incompatible (provider expects ${EXPECTED_PROTOCOL_VERSION}).`,
          fix: "Run `modal deploy providers/compute/modal/bridge/app.py` to align your Modal bridge version.",
        };
      }
      return { holds: true, detail: `Modal bridge v${gotVersion} reachable and authenticated` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Deploy providers/compute/modal/bridge/app.py, set [destinations.modal].base in ~/.config/somewhere/config.toml, and set MODAL_BRIDGE_TOKEN in ~/.config/somewhere/secrets.env.",
      };
    }
  }
}

export function createModalProvider(options?: ModalProviderOptions): ComputeProviderApp<ModalConfig, ModalInstance> {
  const base = validateCloudBaseUrl(options?.base ?? DEFAULT_MODAL_BRIDGE_BASE, {
    provider: "Modal",
    label: "bridge base URL",
  });
  const { base: _base, ...runtimeOptions } = options ?? {};
  return defineComputeProvider<ModalConfig, ModalInstance>({
    kind: "modal",
    package: { bundle: "sw-kind-modal", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        size: { type: "string", enum: ["small", "default", "large", "builder"] },
        image: { type: "string", minLength: 1 },
        region: { type: "string", minLength: 1 },
        cpu: { type: "number", minimum: 0.125, maximum: 64 },
        memory_mib: { type: "integer", minimum: 128, maximum: 262144 },
        gpu: { type: "string", minLength: 1 },
        timeout_seconds: { type: "integer", minimum: 30, maximum: 86400 },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 128, maximum: 262144 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "container", persistence: "persistent", max_memory_mib: 65536, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [
        {
          kind: "https",
          name: DESTINATION,
          base,
          allowedHosts: ["*.modal.run"],
          configurableBase: true,
          account: "MODAL_BRIDGE_TOKEN",
          credential: { kind: "bearer" },
        },
      ],
      ready: ["api"],
      economics: true,
      fileTransfer: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
    },
    configure(config, setup) {
      return new ModalInstance(setup.instance, config ?? {}, setup.net, base, runtimeOptions);
    },
  });
}
