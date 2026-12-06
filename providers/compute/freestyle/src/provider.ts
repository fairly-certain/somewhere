/**
 * Forge compute provider for Freestyle Cloud VMs (`api.freestyle.sh`).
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
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  shouldUseOperationsLedger,
  sleepAbortable,
  stageStdinVerified,
  State,
  SW_META_ATTEMPT,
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

export const DEFAULT_FREESTYLE_BASE = "https://api.freestyle.sh";
const DEST_API = "freestyle-api";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";

const DEFAULT_MAX_CONCURRENT_VMS = 10;
const DEFAULT_VCPUS = 2;
const DEFAULT_MEMORY_MIB = 4096;
const DEFAULT_TTL_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 250;

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;
const STDIN_STAGE_LABEL = "forge-freestyle";

export const FREESTYLE_FREE_POOL_NOTE =
  "Freestyle Free tier hard-stop pool (200 vCPU-h, 400 GiB-h RAM, 10 concurrent VMs/mo)";

export const FREESTYLE_PAYG_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number; stopped_day: number }> = [
  { size: "1vcpu-2gb", vcpu: 1, memory_mib: 2048, rate: 0.04, stopped_day: 0.002 },
  { size: "2vcpu-4gb", vcpu: 2, memory_mib: 4096, rate: 0.08, stopped_day: 0.004 },
  { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: 0.16, stopped_day: 0.008 },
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

export interface FreestyleVm {
  id: string;
  name?: string;
  state: string;
  vcpus?: number;
  memory_mb?: number;
  disk_gb?: number;
  region?: string;
  preview_url?: string;
  domain?: string;
  snapshot_id?: string;
  generation?: number;
  metadata?: Record<string, string>;
  labels?: Record<string, string>;
  last_error?: string;
  created_at?: string;
}

export interface FreestyleSnapshot {
  id: string;
  name?: string;
  status?: string;
  source_vm_id?: string;
  error?: string;
  created_at?: string;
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

const EXEC_NOT_RUNNING = /\bnot\s+(?:running|started|ready)\b|\bis\s+(?:stopped|paused|suspended|starting|pending|creating)\b/i;

export function mapFreestyleState(raw?: string, lastError?: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "running" || s === "started" || s === "active") return State.running();
  if (s === "stopped" || s === "paused" || s === "suspended" || s === "hibernated") return State.stopped();
  if (s === "error" || s === "failed" || s === "deleted" || s === "destroyed" || s === "terminated") {
    return State.broken(lastError || raw || "error");
  }
  return State.moving(raw || "creating");
}

function isDestroyedState(raw?: string): boolean {
  const s = (raw ?? "").toLowerCase();
  return s === "deleted" || s === "destroyed" || s === "terminated";
}

function vmMeta(vm: FreestyleVm): Record<string, string> | undefined {
  return cleanMetadata({ ...(vm.labels ?? {}), ...(vm.metadata ?? {}) });
}

function vmForgeName(vm: FreestyleVm): string {
  return vmMeta(vm)?.[NAME_META] ?? vm.name ?? vm.id;
}

function vmResourceId(vm: FreestyleVm): string {
  return vmMeta(vm)?.[SW_RESOURCE_ID_META] || vm.id;
}

function vmGeneration(vm: FreestyleVm): number {
  return Math.max(vm.generation ?? 1, Number(vmMeta(vm)?.[SW_GENERATION_META] ?? 0) || 1);
}

function vmAddress(vm: FreestyleVm): string | undefined {
  if (vm.preview_url) return vm.preview_url.replace(/\/+$/, "");
  if (vm.domain) {
    const raw = vm.domain.includes("://") ? vm.domain : `https://${vm.domain}`;
    return raw.replace(/\/+$/, "");
  }
  return undefined;
}

function vmToResource(vm: FreestyleVm, defaultMemMiB: number): Resource {
  const meta = vmMeta(vm);
  const address = vmAddress(vm);
  return {
    id: vmResourceId(vm),
    name: vmForgeName(vm),
    external_id: vm.id,
    generation: vmGeneration(vm),
    state: mapFreestyleState(vm.state, vm.last_error),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: typeof vm.memory_mb === "number" && vm.memory_mb > 0 ? vm.memory_mb : defaultMemMiB,
    actions: ["start", "stop"],
    ...(address ? { address } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

export function snapshotNameForKey(instanceId: string, key: string): string {
  return `forge-${createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 32)}`;
}

class FreestyleInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  private readonly defaultVcpus: number;
  private readonly defaultMemMiB: number;
  private readonly pollIntervalMs: number;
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
    private readonly net: Net,
    apiBase: string,
    runtime?: FreestyleRuntimeOptions,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtime);
    this.defaultVcpus = config.vcpus ?? DEFAULT_VCPUS;
    this.defaultMemMiB = config.memory_mib ?? DEFAULT_MEMORY_MIB;
    this.defaultTtlSeconds = config.idle_timeout_seconds ?? DEFAULT_TTL_SECONDS;
    this.pollIntervalMs = runtime?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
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
        vm.metadata = { ...labels };
        return vm;
      },
      fetchById: (id, lookup) =>
        lookup.isWrite
          ? orUnknown(lookup.action, () => this.getVm(id, lookup.signal, lookup))
          : this.getVm(id, lookup.signal, lookup),
      isGone: (vm) => isDestroyedState(vm.state),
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
    if (!isDestroyedState(vm.state) && mapFreestyleState(vm.state, vm.last_error).kind === "running") {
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

  private parseVmListEnvelope(res: HttpResponse): FreestyleVm[] {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "freestyle",
      action: "inventory",
      isWrite: false,
    });
    if (Array.isArray(payload)) return payload as FreestyleVm[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { vms?: unknown }).vms)) {
      return (payload as { vms: FreestyleVm[] }).vms;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { vms: [...] }", {
      provider: "freestyle",
      action: "inventory",
      isWrite: false,
    });
  }

  private async listVms(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ owned: FreestyleVm[]; all: FreestyleVm[]; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DEST_API, {
      method: "GET",
      path: "/vms/v1",
      ifNoneMatch,
      signal,
    });
    if (res.notModified) return { owned: [], all: [], etag: res.etag, notModified: true };
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res.response, { provider: "freestyle", action: "inventory", isWrite: false });
    }
    const all = this.parseVmListEnvelope(res.response).filter((vm) => !isDestroyedState(vm.state));
    const owned = all.filter((vm) => this.isOwnedVm(vm));
    return { owned, all, etag: res.etag };
  }

  private async probeVm(
    id: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<{ kind: "absent" } | { kind: "present"; vm: FreestyleVm } | { kind: "transient"; status: number }> {
    const res = await this.net.http(DEST_API, { method: "GET", path: `/vms/v1/${encodeURIComponent(id)}`, signal });
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, {
        provider: "freestyle",
        action: opts?.action ?? "inventory",
        resource: id,
        isWrite: opts?.isWrite ?? false,
      });
    }
    if (res.status === 404) return { kind: "absent" };
    if (res.status === 200) {
      const raw = parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(res, {
        provider: "freestyle",
        action: opts?.action ?? "inventory",
        resource: id,
        isWrite: opts?.isWrite ?? false,
      });
      const vm = raw.vm ?? (typeof raw.id === "string" ? (raw as FreestyleVm) : undefined);
      if (!vm || typeof vm.id !== "string") {
        throw invalidUpstreamEnvelope(res, "VM object with string id", {
          provider: "freestyle",
          action: opts?.action ?? "inventory",
          resource: id,
          isWrite: opts?.isWrite ?? false,
        });
      }
      return { kind: "present", vm };
    }
    return { kind: "transient", status: res.status };
  }

  private async getVm(
    id: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<FreestyleVm | undefined> {
    const probe = await this.probeVm(id, signal, opts);
    return probe.kind === "present" ? probe.vm : undefined;
  }

  private async waitSettled(vm: FreestyleVm, signal?: AbortSignal, action: Action = "create"): Promise<FreestyleVm> {
    let cur = vm;
    const deadline = Date.now() + 90_000;
    while (mapFreestyleState(cur.state, cur.last_error).kind === "moving" && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getVm(cur.id, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateVm(fresh, vmForgeName(cur));
    }
    return cur;
  }

  private async waitState(
    vm: FreestyleVm,
    want: "running" | "stopped",
    signal?: AbortSignal,
    action: LifecycleAction = want === "running" ? "start" : "stop",
  ): Promise<FreestyleVm> {
    let cur = vm;
    const deadline = Date.now() + 90_000;
    while (mapFreestyleState(cur.state, cur.last_error).kind !== want && Date.now() < deadline) {
      if (mapFreestyleState(cur.state, cur.last_error).kind === "broken") break;
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getVm(cur.id, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateVm(fresh, vmForgeName(cur));
    }
    return cur;
  }

  private async waitDeleted(id: string, signal?: AbortSignal): Promise<void> {
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
      const probe = await this.probeVm(id, signal, { isWrite: true, action: "delete" }).catch((err) => {
        if (err instanceof Refusal) throw err;
        return { kind: "transient" as const, status: 500 };
      });
      if (probe.kind === "absent" || (probe.kind === "present" && isDestroyedState(probe.vm.state))) {
        return;
      }
      await sleepAbortable(this.pollIntervalMs, signal);
    }
    throw new OutcomeUnknown("delete", `Freestyle VM ${id} remained present after DELETE`);
  }

  private maxConcurrentVms(): number {
    return this.config.max_concurrent_vms ?? DEFAULT_MAX_CONCURRENT_VMS;
  }

  private admitCapacity(action: Action, name: string, allCount: number): void {
    const cap = this.maxConcurrentVms();
    if (allCount >= cap) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Freestyle pool holds ${allCount} of ${cap} allowed concurrent VMs; delete one before creating ${name}`,
      )
        .withAction(action)
        .withResource(name);
    }
  }

  private findOwned(owned: FreestyleVm[], nameOrId: string): FreestyleVm | undefined {
    return owned.find((vm) => vmForgeName(vm) === nameOrId || vmResourceId(vm) === nameOrId || vm.id === nameOrId);
  }

  // ---- accountIdentity & inventory ----------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: "/account/v1", timeoutMs: 10_000, signal: cx.signal });
      if (res.status === 200) {
        const body = parseUpstreamJson<{ accountId?: string; account_id?: string; org_id?: string; id?: string }>(res, {
          provider: "freestyle",
          action: "inventory",
          isWrite: false,
        });
        const accountId = (body.accountId ?? body.account_id ?? body.org_id ?? body.id)?.trim();
        if (accountId) return { kind: "freestyle", accountId };
      }
    } catch {
      // Leave accountIdentity undefined when /account/v1 cannot identify the account so
      // distinct API keys on the same host are never merged into one spend scope.
    }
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
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const vm = prev.operation.response as FreestyleVm;
        if (vmForgeName(vm) !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${vmForgeName(vm)}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        this.cacheVm(vm);
        await this.ensureExecReady(vm, "create", cx.signal);
        return { action: "create", resource: vmToResource(vm, this.defaultMemMiB), repeated: true, native: vm as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    let listed: { owned: FreestyleVm[]; all: FreestyleVm[] } | undefined;
    try {
      listed = await this.listVms(cx.signal);
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.owned.find((vm) => readAttempt(vmMeta(vm)) === cx.key);
      if (byKey) {
        const existingName = vmForgeName(byKey);
        if (existingName !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        const settled = await this.waitSettled(byKey, cx.signal, "create");
        this.cacheVm(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        return { action: "create", resource: vmToResource(settled, this.defaultMemMiB), repeated: true, native: settled as unknown as JsonValue };
      }
      const existing = this.findOwned(listed.owned, name);
      if (existing) admitVerb("allocate", name, { kind: "listed", state: mapFreestyleState(existing.state, existing.last_error) });
      this.admitCapacity("create", name, listed.all.length);
    }

    const memoryMb = request.spec.memory_mib ?? this.defaultMemMiB;
    const vcpus = request.spec.cpus ?? this.defaultVcpus;
    const metadata = this.resolveMetadata(cx, name, request);
    const snapshotId = this.config.from;
    const idleTimeout =
      cx.ttlSeconds !== undefined ? Math.max(60, Math.round(cx.ttlSeconds)) : this.config.idle_timeout_seconds;

    const payload: Record<string, unknown> = {
      name,
      vcpus,
      memory_mb: memoryMb,
      ...(snapshotId ? { snapshot_id: snapshotId } : {}),
      ...(this.config.disk_gib !== undefined ? { disk_gb: this.config.disk_gib } : {}),
      ...(idleTimeout !== undefined ? { idle_timeout_seconds: idleTimeout } : {}),
      ...(this.config.region ? { region: this.config.region } : {}),
      ...(this.config.expose_ports?.length ? { ports: this.config.expose_ports } : {}),
      metadata,
      labels: metadata,
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/vms/v1",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const body = parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(res, {
        provider: "freestyle",
        action: "create",
        resource: name,
        isWrite: true,
      });
      const created = body.vm ?? (typeof body.id === "string" ? (body as FreestyleVm) : undefined);
      if (!created || typeof created.id !== "string") {
        throw invalidUpstreamEnvelope(res, "VM object with string id", {
          provider: "freestyle",
          action: "create",
          resource: name,
          isWrite: true,
        });
      }
      created.metadata = { ...metadata, ...(vmMeta(created) ?? {}) };
      const settled = await this.waitSettled(created, cx.signal, "create");
      settled.metadata = { ...metadata, ...(vmMeta(settled) ?? {}) };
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
      if (direct && !isDestroyedState(direct.state)) {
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
    admitVerb("delete", targetName, { kind: "listed", state: mapFreestyleState(target.state, target.last_error) });
    if (vmGeneration(target) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${vmGeneration(target)}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/vms/v1/${encodeURIComponent(target.id)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.forgetVm(targetName, target.id);
      if (res.status === 202) await this.waitDeleted(target.id, cx.signal);
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(res, {
              provider: "freestyle",
              action: "delete",
              resource: targetName,
              isWrite: true,
            })
          : { vm: target };
      const deletedVm = body.vm ?? (typeof body.id === "string" ? (body as FreestyleVm) : target);
      return {
        action: "delete",
        resource: vmToResource({ ...target, ...deletedVm, metadata: { ...(vmMeta(target) ?? {}), ...(vmMeta(deletedVm) ?? {}) } }, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: deletedVm as unknown as JsonValue,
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
    if (mapFreestyleState(found!.state, found!.last_error).kind === "moving") {
      found = this.hydrateVm(await this.waitSettled(found!, cx.signal, action), target.resource);
    }
    const curState = mapFreestyleState(found!.state, found!.last_error);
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
      path: `/vms/v1/${encodeURIComponent(found!.id)}/${endpoint}`,
      json: {},
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202 || res.status === 204) {
      const parsed =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(res, {
              provider: "freestyle",
              action,
              resource: target.resource,
              isWrite: true,
            })
          : { ...found!, state: desired };
      const nextVm = parsed.vm ?? (typeof parsed.id === "string" ? (parsed as FreestyleVm) : { ...found!, state: desired });
      nextVm.metadata = { ...(vmMeta(found!) ?? {}), ...(vmMeta(nextVm) ?? {}) };
      const settled = await this.waitState(nextVm, desired, cx.signal, action);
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
    timeoutSec: number,
    signal?: AbortSignal,
    machineName?: string,
    httpTimeoutMs?: number,
  ): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
    const resource = machineName ?? vmId;
    let release: () => void;
    try {
      release = await this.execGuard.acquire(vmId, { signal, resource, action: "exec" });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, {
        method: "POST",
        path: `/vms/v1/${encodeURIComponent(vmId)}/exec`,
        json: { command, timeout_seconds: timeoutSec },
        timeoutMs: httpTimeoutMs ?? Math.max(30_000, (timeoutSec + 15) * 1000),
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

    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, { provider: "freestyle", action: "exec", resource, isWrite: true });
    }
    if (res.status === 408) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out (HTTP 408)`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status !== 200 && res.status !== 201) {
      const parsed = parseCloudError(res);
      if (/timeout|timed out/i.test(parsed.message)) {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, parsed.message).withAction("exec").withResource(resource);
      }
      const mapped = mapUpstreamHttpError(res, {
        provider: "freestyle",
        action: "exec",
        resource,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown) {
        (mapped as OutcomeUnknown & { httpStatus?: number }).httpStatus = res.status;
        throw mapped;
      }
      const outErr = new OutcomeUnknown("exec", mapped.message) as OutcomeUnknown & { httpStatus?: number };
      outErr.httpStatus = res.status;
      throw outErr;
    }

    const body = parseUpstreamJson<{
      exit_code?: unknown;
      exitCode?: unknown;
      signal?: unknown;
      stdout?: string;
      stderr?: string;
      timed_out?: boolean;
      truncated?: boolean;
    }>(res, {
      provider: "freestyle",
      action: "exec",
      resource,
      isWrite: true,
    });
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw invalidUpstreamEnvelope(res, "exec result object", {
        provider: "freestyle",
        action: "exec",
        resource,
        isWrite: true,
      });
    }
    if (body.timed_out) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out`)
        .withAction("exec")
        .withResource(resource);
    }
    const rawExit = body.exit_code !== undefined ? body.exit_code : body.exitCode;
    const exitCode = requireExitStatus(rawExit, "freestyle /exec", { signal: body.signal });
    return {
      exitCode,
      stdout: typeof body.stdout === "string" ? body.stdout : "",
      stderr: typeof body.stderr === "string" ? body.stderr : "",
      truncated: Boolean(body.truncated),
    };
  }

  private guestExec(vmId: string, machineName: string, opts?: { mapNotRunning?: boolean }): GuestExec {
    return async (command, options) => {
      try {
        const ran = await this.execVm(
          vmId,
          command,
          options.timeoutSeconds,
          options.signal,
          machineName,
          options.httpTimeoutMs,
        );
        return { kind: "ran", exitCode: ran.exitCode, stdout: ran.stdout, stderr: ran.stderr };
      } catch (err) {
        if (
          opts?.mapNotRunning &&
          err instanceof OutcomeUnknown &&
          (err as OutcomeUnknown & { httpStatus?: number }).httpStatus !== undefined &&
          EXEC_NOT_RUNNING.test(err.message)
        ) {
          return { kind: "not_running", state: State.moving("vm exec not ready") };
        }
        throw err;
      }
    };
  }

  private async ensureExecReady(vm: FreestyleVm, action: Action, signal?: AbortSignal): Promise<void> {
    if (isDestroyedState(vm.state) || mapFreestyleState(vm.state, vm.last_error).kind !== "running") return;
    const name = vmForgeName(vm);
    await waitForExecReady({
      exec: this.guestExec(vm.id, name, { mapNotRunning: true }),
      resource: name,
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
      const state = mapFreestyleState(found.state, found.last_error);
      if (state.kind !== "running") return Ran.notRunning(state);
      return { id: found.id, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { id: vmId, fromCache } = resolved;

    let cmd = buildGuestRunCommand(request);

    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        cmd = `printf '%s' '${b64}' | base64 -d | { ${cmd}; }`;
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

    const timeoutSec = Math.max(1, Math.ceil(request.timeoutMs / 1000));
    let ran: { exitCode: number; stdout: string; stderr: string; truncated: boolean };
    try {
      ran = await this.execVm(vmId, cmd, timeoutSec, cx.signal, request.machine);
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        vmId = refreshed.id;
        ran = await this.execVm(vmId, cmd, timeoutSec, cx.signal, request.machine);
      } else {
        throw err;
      }
    }

    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    if (ran.truncated) output.truncated();
    return Ran.exited(ran.exitCode);
  }

  // ---- capture / restore / retire -----------------------------------------

  private parseSnapshotListEnvelope(res: HttpResponse, action: Action): FreestyleSnapshot[] {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "freestyle",
      action,
      isWrite: false,
    });
    if (Array.isArray(payload)) return payload as FreestyleSnapshot[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { snapshots?: unknown }).snapshots)) {
      return (payload as { snapshots: FreestyleSnapshot[] }).snapshots;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { snapshots: [...] }", {
      provider: "freestyle",
      action,
      isWrite: false,
    });
  }

  private async listSnapshots(signal?: AbortSignal, action: Action = "checkpoint"): Promise<FreestyleSnapshot[]> {
    const res = await this.apiHttp(action, { method: "GET", path: "/vms/v1/snapshots", signal });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, { provider: "freestyle", action, isWrite: false });
    }
    return this.parseSnapshotListEnvelope(res, action);
  }

  private async waitSnapshotReady(name: string, snap: FreestyleSnapshot, signal?: AbortSignal): Promise<FreestyleSnapshot> {
    let cur = snap;
    const deadline = Date.now() + 120_000;
    while (cur.status && ["pending", "creating", "saving"].includes(cur.status.toLowerCase())) {
      if (Date.now() > deadline) {
        throw new OutcomeUnknown("checkpoint", `Freestyle snapshot ${cur.id} still ${cur.status}`);
      }
      await sleepAbortable(this.pollIntervalMs, signal);
      const snaps = await this.listSnapshots(signal, "checkpoint");
      const fresh = snaps.find((s) => s.id === cur.id || (cur.name && s.name === cur.name));
      if (fresh) cur = fresh;
    }
    if (cur.status && cur.status.toLowerCase() === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Freestyle snapshot of ${name} failed: ${cur.error ?? cur.status}`)
        .withAction("checkpoint")
        .withResource(name);
    }
    return cur;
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
    admitVerb("capture", target.resource, { kind: "listed", state: mapFreestyleState(found!.state, found!.last_error) });
    if (target.generation !== undefined && vmGeneration(found!) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${vmGeneration(found!)}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const snapName = snapshotNameForKey(this.instanceId, cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/vms/v1/${encodeURIComponent(found!.id)}/snapshots`,
      json: { name: snapName, description: `forge capture of ${target.resource}` },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const raw = parseUpstreamJson<{ snapshot?: FreestyleSnapshot } & Partial<FreestyleSnapshot>>(res, {
        provider: "freestyle",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snap = raw.snapshot ?? (typeof raw.id === "string" ? (raw as FreestyleSnapshot) : undefined);
      if (!snap || typeof snap.id !== "string") {
        throw invalidUpstreamEnvelope(res, "snapshot object with string id", {
          provider: "freestyle",
          action: "checkpoint",
          resource: target.resource,
          isWrite: true,
        });
      }
      const readySnap = await this.waitSnapshotReady(target.resource, snap, cx.signal);
      const capture = scopeCapture(this.instanceId, readySnap.id);
      return {
        action: "checkpoint",
        capture,
        resource: vmToResource(found!, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture, snapshot: readySnap, vm: found } as unknown as JsonValue,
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

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const vm = prev.operation.response as FreestyleVm;
      this.cacheVm(vm);
      return {
        action: "restore",
        capture: request.capture,
        resource: vmToResource(vm, this.defaultMemMiB),
        repeated: true,
        native: vm as unknown as JsonValue,
      };
    }

    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const { owned, all } = await orUnknown("restore", () => this.listVms(cx.signal));

    let targetName: string;
    let preserveId: string | undefined;
    let nextGeneration: number | undefined;
    let memoryMb = this.defaultMemMiB;
    let vcpus = this.defaultVcpus;

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const byKey = owned.find((vm) => readAttempt(vmMeta(vm)) === cx.key && vmForgeName(vm) === targetName);
      if (byKey) {
        this.cacheVm(byKey);
        return {
          action: "restore",
          capture: request.capture,
          resource: vmToResource(byKey, this.defaultMemMiB),
          repeated: true,
          native: byKey as unknown as JsonValue,
        };
      }
      let existing = this.findOwned(owned, targetName);
      if (!existing) {
        existing = await this.vmCache.resolveByName(targetName, { signal: cx.signal, isWrite: true, action: "restore" });
      }
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapFreestyleState(existing.state, existing.last_error) } : { kind: "unlisted" });
      if (existing && vmGeneration(existing) !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${vmGeneration(existing)}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }

      const snaps = await this.listSnapshots(cx.signal, "restore");
      if (!snaps.some((s) => (s.id === snapshotId || s.name === snapshotId) && s.status !== "deleted")) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `snapshot ${request.capture} absent`)
          .withAction("restore")
          .withResource(request.capture);
      }

      const delRes = await this.apiHttp("restore", {
        method: "DELETE",
        path: `/vms/v1/${encodeURIComponent(existing!.id)}`,
        headers: { "Idempotency-Key": `${cx.key}-del` },
        timeoutMs: 60_000,
        signal: cx.signal,
      });
      if (delRes.status === 200 || delRes.status === 202 || delRes.status === 204 || delRes.status === 404) {
        this.forgetVm(targetName, existing!.id);
        if (delRes.status === 202) await this.waitDeleted(existing!.id, cx.signal);
      } else {
        throw mapUpstreamHttpError(delRes, {
          provider: "freestyle",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }

      preserveId = vmResourceId(existing!);
      nextGeneration = request.into.in_place.generation + 1;
      memoryMb = existing!.memory_mb ?? this.defaultMemMiB;
      vcpus = existing!.vcpus ?? this.defaultVcpus;
    } else {
      targetName = request.into.new.name;
      const byKey = owned.find((vm) => readAttempt(vmMeta(vm)) === cx.key);
      if (byKey) {
        this.cacheVm(byKey);
        await this.ensureExecReady(byKey, "restore", cx.signal);
        return {
          action: "restore",
          capture: request.capture,
          resource: vmToResource(byKey, this.defaultMemMiB),
          repeated: true,
          native: byKey as unknown as JsonValue,
        };
      }
      const existing = this.findOwned(owned, targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapFreestyleState(existing.state, existing.last_error) } : { kind: "unlisted" });
      this.admitCapacity("restore", targetName, all.length);
      if (request.into.new.spec.memory_mib !== undefined) memoryMb = request.into.new.spec.memory_mib;
      if (request.into.new.spec.cpus !== undefined) vcpus = request.into.new.spec.cpus;
    }

    const metadata = this.resolveMetadata(cx, targetName);
    if (preserveId && nextGeneration !== undefined) {
      metadata[SW_RESOURCE_ID_META] = preserveId;
      metadata[SW_GENERATION_META] = String(nextGeneration);
    }

    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/vms/v1",
      json: {
        name: targetName,
        snapshot_id: snapshotId,
        vcpus,
        memory_mb: memoryMb,
        ...("in_place" in request.into ? { desired_state: "stopped" } : {}),
        ...(this.config.disk_gib !== undefined ? { disk_gb: this.config.disk_gib } : {}),
        ...(this.config.region ? { region: this.config.region } : {}),
        ...(preserveId && this.operationsLedgerEnabled ? { preserve_id: preserveId } : {}),
        metadata,
        labels: metadata,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const raw = parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(res, {
        provider: "freestyle",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
      const created = raw.vm ?? (typeof raw.id === "string" ? (raw as FreestyleVm) : undefined);
      if (!created || typeof created.id !== "string") {
        throw invalidUpstreamEnvelope(res, "VM object with string id", {
          provider: "freestyle",
          action: "restore",
          resource: targetName,
          isWrite: true,
        });
      }
      created.metadata = { ...metadata, ...(vmMeta(created) ?? {}) };
      let settled = await this.waitSettled(created, cx.signal, "restore");
      settled.metadata = { ...metadata, ...(vmMeta(settled) ?? {}) };
      if ("in_place" in request.into && mapFreestyleState(settled.state, settled.last_error).kind === "running") {
        const pauseRes = await this.apiHttp("restore", {
          method: "POST",
          path: `/vms/v1/${encodeURIComponent(settled.id)}/pause`,
          json: {},
          headers: { "Idempotency-Key": `${cx.key}-pause` },
          timeoutMs: 60_000,
          signal: cx.signal,
        });
        if (pauseRes.status >= 200 && pauseRes.status < 300) {
          const pausedRaw =
            pauseRes.body.byteLength > 0
              ? parseUpstreamJson<{ vm?: FreestyleVm } & Partial<FreestyleVm>>(pauseRes, {
                  provider: "freestyle",
                  action: "restore",
                  resource: targetName,
                  isWrite: true,
                })
              : { ...settled, state: "stopped" };
          const paused = pausedRaw.vm ?? (typeof pausedRaw.id === "string" ? (pausedRaw as FreestyleVm) : { ...settled, state: "stopped" });
          paused.metadata = { ...metadata, ...(vmMeta(paused) ?? {}) };
          settled = await this.waitState(paused, "stopped", cx.signal, "stop");
          settled.metadata = { ...metadata, ...(vmMeta(settled) ?? {}) };
        }
      }
      this.cacheVm(settled);
      await this.ensureExecReady(settled, "restore", cx.signal);
      return {
        action: "restore",
        capture: request.capture,
        resource: vmToResource(settled, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }

    throw mapUpstreamHttpError(res, {
      provider: "freestyle",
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

    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/vms/v1/snapshots/${encodeURIComponent(snapshotId)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<unknown>(res, {
              provider: "freestyle",
              action: "retire",
              resource: ref.capture,
              isWrite: true,
            })
          : { id: snapshotId };
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: res.header("idempotent-replayed") === "true",
        native: body as JsonValue,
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
          const snaps = await this.listSnapshots(cx.signal, "checkpoint");
          const expectedName = snapshotNameForKey(this.instanceId, cx.key);
          const snap = snaps.find((s) => s.name === expectedName);
          if (!snap) return FoundResult.absent(`Freestyle lists no snapshot for capture key ${cx.key}`);
          if (snap.status && ["pending", "creating", "saving"].includes(snap.status.toLowerCase())) {
            return FoundResult.pending(1000);
          }
          if (snap.status && snap.status.toLowerCase() === "failed") {
            return FoundResult.absent(`Freestyle snapshot ${snap.id} failed`);
          }
          const capture = scopeCapture(this.instanceId, snap.id);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture,
            resource: {
              id: snap.source_vm_id ?? attempted.request.resource,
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
          const snaps = await this.listSnapshots(cx.signal, "retire");
          if (snaps.some((s) => (s.id === snapshotId || s.name === snapshotId) && s.status !== "deleted")) {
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
          if (probe.kind === "present" && !isDestroyedState(probe.vm.state)) {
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
    let used = 0;
    let snapCount = 0;
    try {
      const [{ all }, snaps] = await Promise.all([
        this.listVms(cx.signal),
        this.listSnapshots(cx.signal, "inventory").catch(() => []),
      ]);
      used = all.length;
      snapCount = snaps.filter((s) => s.status !== "deleted").length;
    } catch {
      // Static rate card fallback.
    }

    const plan = this.config.plan ?? "free";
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
        : "Freestyle PAYG VM compute ($0.04/vCPU-h + $0.004/GiB-h RAM; paused VMs retain disk snapshot)",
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
        active_sandboxes: { used, limit, remaining: Math.max(0, limit - used) },
        saved_snapshots: { used: snapCount, limit: 100, remaining: Math.max(0, 100 - snapCount) },
        can_start: used < limit,
        ...(used >= limit ? { start_blocked_reason: `Freestyle pool holds ${used} of ${limit} concurrent VMs` } : {}),
      },
      ...(isFree ? { server_ttl_exempt: true } : {}),
      notes: notesParts.join(" · "),
    };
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
    const fresh = (await this.getVm(found.id, cx.signal, { isWrite: false, action: "preview" }).catch(() => undefined)) ?? found;
    const baseAddr = vmAddress(fresh);
    const hostSlug = fresh.id.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "vm";
    const url = baseAddr
      ? baseAddr
      : `https://${port}-${hostSlug}.vm.freestyle.sh`;
    return {
      url: url.replace(/\/+$/, ""),
      token_protected: false,
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `freestyle has no readiness step ${step}`);
    }
    try {
      const { all } = await this.listVms();
      return { holds: true, detail: `Freestyle API reachable (${all.length} of ${this.maxConcurrentVms()} VMs active)` };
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
  const base = (options?.base ?? (process.env.SW_FREESTYLE_API_BASE?.trim() || DEFAULT_FREESTYLE_BASE)).replace(/\/+$/, "");
  const runtime: FreestyleRuntimeOptions = {
    pollIntervalMs: options?.pollIntervalMs,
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
      return new FreestyleInstance(setup.instance, config ?? {}, setup.net, base, runtime);
    },
  });
}
