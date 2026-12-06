/**
 * Forge compute provider for Fly.io Stateful Sprites (`api.sprites.dev`).
 *
 * All outbound traffic travels through `sw-broker` over a single declared
 * HTTPS destination (`Authorization: Bearer <SPRITES_TOKEN>` added by the broker).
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

export const DEFAULT_SPRITES_BASE = "https://api.sprites.dev";
const DEST_API = "sprites-api";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_RESTORE_ATTEMPT_META = "sw.restore_attempt";

const DEFAULT_CPUS = 2;
const DEFAULT_MEMORY_MB = 2048;
const DEFAULT_TTL_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 200;

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;
const STDIN_STAGE_LABEL = "forge-sprites";

export const SPRITES_NOTES = "$0 while asleep; 100-500ms wake; stateful ext4 checkpoints";

export const SPRITES_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "standard-1vcpu-512mb", vcpu: 1, memory_mib: 512, rate: 0.04 },
  { size: "standard-2vcpu-2gb", vcpu: 2, memory_mib: 2048, rate: 0.09 },
  { size: "performance-4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: 0.22 },
  { size: "performance-8vcpu-16gb", vcpu: 8, memory_mib: 16384, rate: 0.44 },
];

export interface FlySpritesConfig {
  plan?: "included_pool" | "payg";
  cpus?: number;
  memory_mb?: number;
  storage_gb?: number;
  region?: string;
  org?: string;
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

export interface FlySpritesRuntimeOptions extends OperationsLedgerOptions {
  pollIntervalMs?: number;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
}

export interface FlySpritesProviderOptions extends FlySpritesRuntimeOptions {
  base?: string;
}

export interface SpriteRecord {
  id?: string;
  name: string;
  status: string;
  url?: string;
  config?: {
    cpus?: number;
    memory_mb?: number;
    storage_gb?: number;
    region?: string;
  };
  metadata?: Record<string, string>;
  labels?: Record<string, string>;
  generation?: number;
  last_error?: string;
  created_at?: string;
}

export interface SpriteCheckpoint {
  id: string;
  name?: string;
  status?: string;
  comment?: string;
  sprite?: string;
  created_at?: string;
  error?: string;
}

interface SpriteOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

interface SpriteLookupContext {
  signal: AbortSignal | undefined;
  isWrite: boolean;
  action: string;
}

const SPRITE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const EXEC_NOT_RUNNING = /\bnot\s+(?:running|started|ready|warm)\b|\bis\s+(?:cold|stopped|sleeping|hibernated|starting|waking|pending)\b/i;

export function mapSpriteState(raw?: string, lastError?: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "running" || s === "warm" || s === "started" || s === "active") return State.running();
  if (s === "cold" || s === "stopped" || s === "sleeping" || s === "hibernated" || s === "suspended") {
    return State.stopped();
  }
  if (s === "error" || s === "failed" || s === "destroyed" || s === "deleted") {
    return State.broken(lastError || raw || "error");
  }
  return State.moving(raw || "creating");
}

function isDestroyedState(raw?: string): boolean {
  const s = (raw ?? "").toLowerCase();
  return s === "destroyed" || s === "deleted";
}

function spriteMeta(s: SpriteRecord): Record<string, string> | undefined {
  return cleanMetadata({ ...(s.labels ?? {}), ...(s.metadata ?? {}) });
}

function spriteForgeName(s: SpriteRecord): string {
  return spriteMeta(s)?.[NAME_META] ?? s.name;
}

function spriteResourceId(s: SpriteRecord): string {
  return spriteMeta(s)?.[SW_RESOURCE_ID_META] || s.id || s.name;
}

function spriteGeneration(s: SpriteRecord, override?: number): number {
  return Math.max(s.generation ?? 1, Number(spriteMeta(s)?.[SW_GENERATION_META] ?? 0) || 1, override ?? 1);
}

export function spritePreviewUrl(name: string, explicitUrl?: string): string {
  if (explicitUrl && /^https?:\/\//i.test(explicitUrl)) {
    return explicitUrl.replace(/\/+$/, "");
  }
  return `https://${name}.sprites.app`;
}

function spriteToResource(s: SpriteRecord, defaultMemMiB: number, genOverride?: number): Resource {
  const meta = spriteMeta(s);
  const mem = typeof s.config?.memory_mb === "number" && s.config.memory_mb > 0 ? s.config.memory_mb : defaultMemMiB;
  return {
    id: spriteResourceId(s),
    name: spriteForgeName(s),
    external_id: s.id ?? s.name,
    generation: spriteGeneration(s, genOverride),
    state: mapSpriteState(s.status, s.last_error),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: mem,
    actions: ["start", "stop"],
    address: spritePreviewUrl(s.name, s.url),
    ...(meta ? { metadata: meta } : {}),
  };
}

export function toNativeSpriteName(forgeName: string, key: string): string {
  if (SPRITE_NAME_RE.test(forgeName)) return forgeName;
  const slug = forgeName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 44) || "sprite";
  const hash = createHash("sha256").update(`${forgeName}\0${key}`).digest("hex").slice(0, 12);
  return `${slug}-${hash}`;
}

export function encodeSpriteCapture(instanceId: string, spriteName: string, checkpointId: string): string {
  return scopeCapture(instanceId, `${spriteName}:${checkpointId}`);
}

export function decodeSpriteCapture(
  instanceId: string,
  rawCapture: string,
  action: "restore" | "retire",
): { spriteName?: string; checkpointId: string } {
  const inner = unscopeCaptureOrRefuse(instanceId, rawCapture, action);
  const idx = inner.indexOf(":");
  if (idx > 0 && idx < inner.length - 1) {
    return { spriteName: inner.slice(0, idx), checkpointId: inner.slice(idx + 1) };
  }
  return { checkpointId: inner };
}

class FlySpritesInstance implements ComputeInstance {
  readonly defaultTtlSeconds = DEFAULT_TTL_SECONDS;
  private readonly defaultCpus: number;
  private readonly defaultMemMiB: number;
  private readonly pollIntervalMs: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly operationsLedgerEnabled: boolean;
  private readonly runningCache = new Map<string, string>();
  private readonly generationOverrides = new Map<string, number>();
  private readonly spriteCache: EventualConsistencyCache<SpriteRecord, SpriteLookupContext>;

  constructor(
    private readonly instanceId: string,
    private readonly config: FlySpritesConfig,
    private readonly net: Net,
    apiBase: string,
    runtime?: FlySpritesRuntimeOptions,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtime);
    this.defaultCpus = config.cpus ?? DEFAULT_CPUS;
    this.defaultMemMiB = config.memory_mb ?? DEFAULT_MEMORY_MB;
    this.pollIntervalMs = runtime?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.guestExecReadyTimeoutMs = runtime?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtime?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtime?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Fly Sprites",
      instanceId,
      maxGlobal: runtime?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtime?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtime?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.spriteCache = new EventualConsistencyCache<SpriteRecord, SpriteLookupContext>({
      idOf: (s) => s.name,
      nameOf: spriteForgeName,
      labelsOf: spriteMeta,
      withLabels: (s, labels) => {
        s.metadata = { ...labels };
        return s;
      },
      fetchById: (name, lookup) =>
        lookup.isWrite
          ? orUnknown(lookup.action, () => this.getSprite(name, lookup.signal, lookup))
          : this.getSprite(name, lookup.signal, lookup),
      isGone: (s) => isDestroyedState(s.status),
      accept: (s) => this.isOwnedSprite(s),
      nameLabel: NAME_META,
    });
  }

  private isOwnedSprite(s: SpriteRecord): boolean {
    return isOwnedMachine(
      { name: spriteForgeName(s), id: s.id ?? s.name, metadata: spriteMeta(s) },
      { instanceId: this.instanceId, requireManagedLabel: false },
    );
  }

  private cacheSprite(s: SpriteRecord): void {
    const forgeName = spriteForgeName(s);
    const metaGen = Number(spriteMeta(s)?.[SW_GENERATION_META] ?? 0) || 1;
    const prevGen = this.generationOverrides.get(s.name) ?? 1;
    const effectiveGen = Math.max(s.generation ?? 1, metaGen, prevGen);
    if (effectiveGen > 1) this.generationOverrides.set(s.name, effectiveGen);
    this.spriteCache.remember(s);
    if (!isDestroyedState(s.status) && mapSpriteState(s.status, s.last_error).kind === "running") {
      this.runningCache.set(forgeName, s.name);
    } else {
      this.runningCache.delete(forgeName);
      this.pruneRunningCache();
    }
  }

  private forgetSprite(forgeName?: string, nativeName?: string): void {
    this.spriteCache.forget(forgeName, nativeName);
    if (nativeName) this.generationOverrides.delete(nativeName);
    this.pruneRunningCache();
  }

  private pruneRunningCache(): void {
    for (const [forgeName, nativeName] of this.runningCache) {
      if (this.spriteCache.idForName(forgeName) !== nativeName) this.runningCache.delete(forgeName);
    }
  }

  private hydrateSprite(s: SpriteRecord, fallbackName?: string): SpriteRecord {
    return this.spriteCache.hydrate(s, fallbackName);
  }

  private toResource(s: SpriteRecord): Resource {
    return spriteToResource(s, this.defaultMemMiB, this.generationOverrides.get(s.name));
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
        throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<SpriteOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_API,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Fly Sprites rejected SPRITES_TOKEN (HTTP 401)",
        parseOperation: (res) =>
          parseUpstreamJson<SpriteOperation>(res, {
            provider: "fly-sprites",
            action: "inventory",
            isWrite: false,
          }),
        signal,
      },
    });
  }

  private parseSpritesListEnvelope(res: HttpResponse): SpriteRecord[] {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "fly-sprites",
      action: "inventory",
      isWrite: false,
    });
    if (Array.isArray(payload)) return payload as SpriteRecord[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { sprites?: unknown }).sprites)) {
      return (payload as { sprites: SpriteRecord[] }).sprites;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { sprites: [...] }", {
      provider: "fly-sprites",
      action: "inventory",
      isWrite: false,
    });
  }

  private async listSprites(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ owned: SpriteRecord[]; all: SpriteRecord[]; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DEST_API, {
      method: "GET",
      path: "/v1/sprites",
      ifNoneMatch,
      signal,
    });
    if (res.notModified) return { owned: [], all: [], etag: res.etag, notModified: true };
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res.response, { provider: "fly-sprites", action: "inventory", isWrite: false });
    }
    const all = this.parseSpritesListEnvelope(res.response).filter((s) => !isDestroyedState(s.status));
    const owned = all.filter((s) => this.isOwnedSprite(s));
    return { owned, all, etag: res.etag };
  }

  private async probeSprite(
    name: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<{ kind: "absent" } | { kind: "present"; sprite: SpriteRecord } | { kind: "transient"; status: number }> {
    const res = await this.net.http(DEST_API, { method: "GET", path: `/v1/sprites/${encodeURIComponent(name)}`, signal });
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action: opts?.action ?? "inventory",
        resource: name,
        isWrite: opts?.isWrite ?? false,
      });
    }
    if (res.status === 404) return { kind: "absent" };
    if (res.status === 200) {
      const raw = parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
        provider: "fly-sprites",
        action: opts?.action ?? "inventory",
        resource: name,
        isWrite: opts?.isWrite ?? false,
      });
      const sprite = raw.sprite ?? (typeof raw.name === "string" ? (raw as SpriteRecord) : undefined);
      if (!sprite || typeof sprite.name !== "string") {
        throw invalidUpstreamEnvelope(res, "sprite object with string name", {
          provider: "fly-sprites",
          action: opts?.action ?? "inventory",
          resource: name,
          isWrite: opts?.isWrite ?? false,
        });
      }
      return { kind: "present", sprite };
    }
    return { kind: "transient", status: res.status };
  }

  private async getSprite(
    name: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<SpriteRecord | undefined> {
    const probe = await this.probeSprite(name, signal, opts);
    return probe.kind === "present" ? probe.sprite : undefined;
  }

  private async waitSettled(sprite: SpriteRecord, signal?: AbortSignal, action: Action = "create"): Promise<SpriteRecord> {
    let cur = sprite;
    const deadline = Date.now() + 90_000;
    while (mapSpriteState(cur.status, cur.last_error).kind === "moving" && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getSprite(cur.name, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateSprite(fresh, spriteForgeName(cur));
    }
    return cur;
  }

  private async waitState(
    sprite: SpriteRecord,
    want: "running" | "stopped",
    signal?: AbortSignal,
    action: LifecycleAction = want === "running" ? "start" : "stop",
  ): Promise<SpriteRecord> {
    let cur = sprite;
    const deadline = Date.now() + 90_000;
    while (mapSpriteState(cur.status, cur.last_error).kind !== want && Date.now() < deadline) {
      if (mapSpriteState(cur.status, cur.last_error).kind === "broken") break;
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getSprite(cur.name, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateSprite(fresh, spriteForgeName(cur));
    }
    return cur;
  }

  private async waitDeleted(name: string, signal?: AbortSignal): Promise<void> {
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
      const probe = await this.probeSprite(name, signal, { isWrite: true, action: "delete" }).catch((err) => {
        if (err instanceof Refusal) throw err;
        return { kind: "transient" as const, status: 500 };
      });
      if (probe.kind === "absent" || (probe.kind === "present" && isDestroyedState(probe.sprite.status))) {
        return;
      }
      await sleepAbortable(this.pollIntervalMs, signal);
    }
    throw new OutcomeUnknown("delete", `Fly Sprite ${name} remained present after DELETE`);
  }

  private findOwned(owned: SpriteRecord[], target: string): SpriteRecord | undefined {
    return owned.find((s) => spriteForgeName(s) === target || spriteResourceId(s) === target || s.name === target || s.id === target);
  }

  // ---- accountIdentity & inventory ----------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    const cfgOrg = this.config.org?.trim();
    if (cfgOrg) return { kind: "fly-sprites", accountId: cfgOrg };
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: "/v1/account", timeoutMs: 10_000, signal: cx.signal });
      if (res.status === 200) {
        const body = parseUpstreamJson<{ accountId?: string; account_id?: string; org?: string; org_slug?: string; id?: string }>(res, {
          provider: "fly-sprites",
          action: "inventory",
          isWrite: false,
        });
        const accountId = (body.accountId ?? body.account_id ?? body.org_slug ?? body.org ?? body.id)?.trim();
        if (accountId) return { kind: "fly-sprites", accountId };
      }
    } catch {
      // Leave accountIdentity undefined when /v1/account cannot identify the account so
      // distinct tokens on api.sprites.dev are never merged into one spend scope.
    }
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified } = await this.listSprites(cx.signal, query.if_none_match);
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
        ? owned.filter(
            (s) =>
              wanted.has(spriteForgeName(s)) ||
              wanted.has(s.name) ||
              wanted.has(spriteResourceId(s)) ||
              (s.id !== undefined && wanted.has(s.id)),
          )
        : owned;
      return {
        resources: filtered.map((s) => this.toResource(s)),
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
    const forgeName = request.name ?? `sprite-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const sprite = prev.operation.response as SpriteRecord;
        if (spriteForgeName(sprite) !== forgeName) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${spriteForgeName(sprite)}, not ${forgeName}`)
            .withAction("create")
            .withResource(forgeName);
        }
        this.cacheSprite(sprite);
        await this.ensureExecReady(sprite, "create", cx.signal);
        return { action: "create", resource: this.toResource(sprite), repeated: true, native: sprite as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    let listed: SpriteRecord[] | undefined;
    try {
      listed = (await this.listSprites(cx.signal)).owned;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((s) => readAttempt(spriteMeta(s)) === cx.key);
      if (byKey) {
        const existingName = spriteForgeName(byKey);
        if (existingName !== forgeName) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${forgeName}`)
            .withAction("create")
            .withResource(forgeName);
        }
        const settled = await this.waitSettled(byKey, cx.signal, "create");
        this.cacheSprite(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        return { action: "create", resource: this.toResource(settled), repeated: true, native: settled as unknown as JsonValue };
      }
      const existing = this.findOwned(listed, forgeName);
      if (existing) admitVerb("allocate", forgeName, { kind: "listed", state: mapSpriteState(existing.status, existing.last_error) });
    }

    const nativeName = toNativeSpriteName(forgeName, cx.key);
    const memoryMb = request.spec.memory_mib ?? this.defaultMemMiB;
    const cpus = request.spec.cpus ?? this.defaultCpus;
    const metadata = this.resolveMetadata(cx, forgeName, request);

    const payload: Record<string, unknown> = {
      name: nativeName,
      config: {
        cpus,
        memory_mb: memoryMb,
        ...(this.config.storage_gb !== undefined ? { storage_gb: this.config.storage_gb } : {}),
        ...(this.config.region ? { region: this.config.region } : {}),
      },
      metadata,
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/v1/sprites",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const body = parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
        provider: "fly-sprites",
        action: "create",
        resource: forgeName,
        isWrite: true,
      });
      const created = body.sprite ?? (typeof body.name === "string" ? (body as SpriteRecord) : undefined);
      if (!created || typeof created.name !== "string") {
        throw invalidUpstreamEnvelope(res, "sprite object with string name", {
          provider: "fly-sprites",
          action: "create",
          resource: forgeName,
          isWrite: true,
        });
      }
      created.metadata = { ...metadata, ...(spriteMeta(created) ?? {}) };
      const settled = await this.waitSettled(created, cx.signal, "create");
      settled.metadata = { ...metadata, ...(spriteMeta(settled) ?? {}) };
      this.cacheSprite(settled);
      await this.ensureExecReady(settled, "create", cx.signal);
      return {
        action: "create",
        resource: this.toResource(settled),
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }

    const mapped = mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "create",
      resource: forgeName,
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
      const sprite = prev.operation.response as SpriteRecord;
      if (sprite.name !== request.id && sprite.id !== request.id && spriteResourceId(sprite) !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${spriteResourceId(sprite)}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      this.forgetSprite(spriteForgeName(sprite), sprite.name);
      return { action: "delete", resource: this.toResource(sprite), repeated: true, native: sprite as unknown as JsonValue };
    }

    const owned = await orUnknown("delete", async () => (await this.listSprites(cx.signal)).owned);
    let target = owned.find(
      (s) => s.name === request.id || s.id === request.id || spriteResourceId(s) === request.id || spriteForgeName(s) === request.id,
    );
    if (!target) {
      const direct = await orUnknown("delete", () => this.getSprite(request.id, cx.signal, { isWrite: true, action: "delete" }));
      if (direct && !isDestroyedState(direct.status)) {
        this.hydrateSprite(direct);
        if (this.isOwnedSprite(direct)) target = direct;
      } else {
        this.forgetSprite(request.id, request.id);
      }
    }
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = spriteForgeName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapSpriteState(target.status, target.last_error) });
    const curGen = spriteGeneration(target, this.generationOverrides.get(target.name));
    if (curGen !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${curGen}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v1/sprites/${encodeURIComponent(target.name)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      const receiptRes = this.toResource(target);
      this.forgetSprite(targetName, target.name);
      if (res.status === 202) await this.waitDeleted(target.name, cx.signal);
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
              provider: "fly-sprites",
              action: "delete",
              resource: targetName,
              isWrite: true,
            })
          : { sprite: target };
      const deletedSprite = body.sprite ?? (typeof body.name === "string" ? (body as SpriteRecord) : target);
      return {
        action: "delete",
        resource: receiptRes,
        repeated: res.header("idempotent-replayed") === "true",
        native: deletedSprite as unknown as JsonValue,
      };
    }
    if (res.status === 404) this.forgetSprite(targetName, target.name);
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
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
      if (prev.operation.method !== "POST" || !prev.operation.path.endsWith(`/${action}`)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method} ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sprite: SpriteRecord; changed: boolean };
      this.cacheSprite(payload.sprite);
      return {
        action,
        resource: this.toResource(payload.sprite),
        changed: payload.changed,
        repeated: true,
        native: payload as unknown as JsonValue,
      };
    }

    const owned = await orUnknown(action, async () => (await this.listSprites(cx.signal)).owned);
    let found = this.findOwned(owned, target.resource);
    if (!found) {
      found = await this.spriteCache.resolveByName(target.resource, { signal: cx.signal, isWrite: true, action });
    }
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    if (mapSpriteState(found!.status, found!.last_error).kind === "moving") {
      found = this.hydrateSprite(await this.waitSettled(found!, cx.signal, action), target.resource);
    }
    const curState = mapSpriteState(found!.status, found!.last_error);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    const curGen = spriteGeneration(found!, this.generationOverrides.get(found!.name));
    if (target.generation !== undefined && curGen !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${curGen}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      this.cacheSprite(found!);
      if (desired === "running") await this.ensureExecReady(found!, action, cx.signal);
      return { action, resource: this.toResource(found!), changed: false, repeated: false, native: found as unknown as JsonValue };
    }

    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/v1/sprites/${encodeURIComponent(found!.name)}/${action}`,
      json: {},
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202 || res.status === 204) {
      const parsed =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
              provider: "fly-sprites",
              action,
              resource: target.resource,
              isWrite: true,
            })
          : { ...found!, status: desired };
      const nextSprite = parsed.sprite ?? (typeof parsed.name === "string" ? (parsed as SpriteRecord) : { ...found!, status: desired });
      nextSprite.metadata = { ...(spriteMeta(found!) ?? {}), ...(spriteMeta(nextSprite) ?? {}) };
      const settled = await this.waitState(nextSprite, desired, cx.signal, action);
      this.hydrateSprite(settled, target.resource);
      this.cacheSprite(settled);
      if (desired === "running") await this.ensureExecReady(settled, action, cx.signal);
      return {
        action,
        resource: this.toResource(settled),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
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

  private async execSprite(
    spriteName: string,
    command: string,
    timeoutSec: number,
    signal?: AbortSignal,
    machineName?: string,
    httpTimeoutMs?: number,
  ): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
    const resource = machineName ?? spriteName;
    let release: () => void;
    try {
      release = await this.execGuard.acquire(spriteName, { signal, resource, action: "exec" });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, {
        method: "POST",
        path: `/v1/sprites/${encodeURIComponent(spriteName)}/exec`,
        json: { cmd: ["sh", "-c", command], timeout_seconds: timeoutSec },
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
      throw mapUpstreamHttpError(res, { provider: "fly-sprites", action: "exec", resource, isWrite: true });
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
        provider: "fly-sprites",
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
      provider: "fly-sprites",
      action: "exec",
      resource,
      isWrite: true,
    });
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw invalidUpstreamEnvelope(res, "exec result object", {
        provider: "fly-sprites",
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
    const exitCode = requireExitStatus(rawExit, "fly-sprites /exec", { signal: body.signal });
    return {
      exitCode,
      stdout: typeof body.stdout === "string" ? body.stdout : "",
      stderr: typeof body.stderr === "string" ? body.stderr : "",
      truncated: Boolean(body.truncated),
    };
  }

  private guestExec(spriteName: string, machineName: string, opts?: { mapNotRunning?: boolean }): GuestExec {
    return async (command, options) => {
      try {
        const ran = await this.execSprite(
          spriteName,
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
          return { kind: "not_running", state: State.moving("sprite waking up") };
        }
        throw err;
      }
    };
  }

  private async ensureExecReady(sprite: SpriteRecord, action: Action, signal?: AbortSignal): Promise<void> {
    if (isDestroyedState(sprite.status) || mapSpriteState(sprite.status, sprite.last_error).kind !== "running") return;
    const name = spriteForgeName(sprite);
    await waitForExecReady({
      exec: this.guestExec(sprite.name, name, { mapNotRunning: true }),
      resource: name,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const resolveTarget = async (allowCache: boolean): Promise<{ spriteName: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cached = this.runningCache.get(request.machine);
        if (cached) return { spriteName: cached, fromCache: true };
      }
      const owned = await orUnknown("exec", async () => (await this.listSprites(cx.signal)).owned);
      let found = this.findOwned(owned, request.machine);
      if (!found) {
        found = await this.spriteCache.resolveByName(request.machine, { signal: cx.signal, isWrite: true, action: "exec" });
      }
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      this.cacheSprite(found);
      const state = mapSpriteState(found.status, found.last_error);
      if (state.kind !== "running") return Ran.notRunning(state);
      return { spriteName: found.name, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { spriteName, fromCache } = resolved;

    let cmd = buildGuestRunCommand(request);

    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        cmd = `printf '%s' '${b64}' | base64 -d | { ${cmd}; }`;
      } else {
        const staged = await stageStdinVerified({
          exec: this.guestExec(spriteName, request.machine),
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
      ran = await this.execSprite(spriteName, cmd, timeoutSec, cx.signal, request.machine);
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        spriteName = refreshed.spriteName;
        ran = await this.execSprite(spriteName, cmd, timeoutSec, cx.signal, request.machine);
      } else {
        throw err;
      }
    }

    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    if (ran.truncated) output.truncated();
    return Ran.exited(ran.exitCode);
  }

  // ---- capture / restore / retire (stateful ext4 checkpoints) -------------

  private parseCheckpointsEnvelope(res: HttpResponse, action: Action): SpriteCheckpoint[] {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "fly-sprites",
      action,
      isWrite: false,
    });
    if (Array.isArray(payload)) return payload as SpriteCheckpoint[];
    if (payload && typeof payload === "object" && Array.isArray((payload as { checkpoints?: unknown }).checkpoints)) {
      return (payload as { checkpoints: SpriteCheckpoint[] }).checkpoints;
    }
    throw invalidUpstreamEnvelope(res, "JSON array or { checkpoints: [...] }", {
      provider: "fly-sprites",
      action,
      isWrite: false,
    });
  }

  private async listCheckpoints(spriteName: string, signal?: AbortSignal, action: Action = "checkpoint"): Promise<SpriteCheckpoint[]> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v1/sprites/${encodeURIComponent(spriteName)}/checkpoints`,
      signal,
    });
    if (res.status === 404) return [];
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, resource: spriteName, isWrite: false });
    }
    return this.parseCheckpointsEnvelope(res, action);
  }

  private async resolveCheckpointOwner(
    owned: SpriteRecord[],
    decoded: { spriteName?: string; checkpointId: string },
    signal?: AbortSignal,
    action: Action = "restore",
  ): Promise<{ spriteName: string; checkpoint: SpriteCheckpoint } | undefined> {
    if (decoded.spriteName) {
      const ckpts = await this.listCheckpoints(decoded.spriteName, signal, action);
      const hit = ckpts.find((c) => c.id === decoded.checkpointId || c.name === decoded.checkpointId);
      return hit ? { spriteName: decoded.spriteName, checkpoint: hit } : undefined;
    }
    for (const s of owned) {
      const ckpts = await this.listCheckpoints(s.name, signal, action);
      const hit = ckpts.find((c) => c.id === decoded.checkpointId || c.name === decoded.checkpointId);
      if (hit) return { spriteName: s.name, checkpoint: hit };
    }
    return undefined;
  }

  private checkpointCommentForKey(key: string): string {
    return `forge:${createHash("sha256").update(`${this.instanceId}\0${key}`).digest("hex").slice(0, 24)}`;
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; sprite: SpriteRecord };
      const capture = data.capture.includes("::")
        ? data.capture
        : encodeSpriteCapture(this.instanceId, data.sprite.name, data.capture);
      return {
        action: "checkpoint",
        capture,
        resource: this.toResource(data.sprite),
        repeated: true,
        native: data as unknown as JsonValue,
      };
    }

    const owned = await orUnknown("checkpoint", async () => (await this.listSprites(cx.signal)).owned);
    let found = this.findOwned(owned, target.resource);
    if (!found) {
      found = await this.spriteCache.resolveByName(target.resource, { signal: cx.signal, isWrite: true, action: "checkpoint" });
    }
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapSpriteState(found!.status, found!.last_error) });
    const curGen = spriteGeneration(found!, this.generationOverrides.get(found!.name));
    if (target.generation !== undefined && curGen !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${curGen}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const comment = this.checkpointCommentForKey(cx.key);
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/v1/sprites/${encodeURIComponent(found!.name)}/checkpoints`,
      json: { comment },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const raw = parseUpstreamJson<{ checkpoint?: SpriteCheckpoint } & Partial<SpriteCheckpoint>>(res, {
        provider: "fly-sprites",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const ckpt = raw.checkpoint ?? (typeof raw.id === "string" ? (raw as SpriteCheckpoint) : undefined);
      if (!ckpt || typeof ckpt.id !== "string") {
        throw invalidUpstreamEnvelope(res, "checkpoint object with string id", {
          provider: "fly-sprites",
          action: "checkpoint",
          resource: target.resource,
          isWrite: true,
        });
      }
      const capture = encodeSpriteCapture(this.instanceId, found!.name, ckpt.id);
      return {
        action: "checkpoint",
        capture,
        resource: this.toResource(found!),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture, checkpoint: ckpt, sprite: found } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const sprite = prev.operation.response as SpriteRecord;
      this.cacheSprite(sprite);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(sprite),
        repeated: true,
        native: sprite as unknown as JsonValue,
      };
    }

    const decoded = decodeSpriteCapture(this.instanceId, request.capture, "restore");
    const owned = await orUnknown("restore", async () => (await this.listSprites(cx.signal)).owned);

    if ("in_place" in request.into) {
      const targetName = request.into.in_place.resource;
      let existing = this.findOwned(owned, targetName);
      if (!existing) {
        existing = await this.spriteCache.resolveByName(targetName, { signal: cx.signal, isWrite: true, action: "restore" });
      }
      if (existing && readForgeMeta(spriteMeta(existing), SW_RESTORE_ATTEMPT_META) === cx.key) {
        this.cacheSprite(existing);
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(existing),
          repeated: true,
          native: existing as unknown as JsonValue,
        };
      }
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapSpriteState(existing.status, existing.last_error) } : { kind: "unlisted" });
      const curGen = spriteGeneration(existing!, this.generationOverrides.get(existing!.name));
      if (curGen !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${curGen}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }

      const ownerHit = await this.resolveCheckpointOwner(owned, { spriteName: decoded.spriteName ?? existing!.name, checkpointId: decoded.checkpointId }, cx.signal, "restore");
      if (!ownerHit) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `checkpoint ${request.capture} absent`)
          .withAction("restore")
          .withResource(request.capture);
      }

      const nextGen = request.into.in_place.generation + 1;
      const mergedMeta: Record<string, string> = {
        ...(spriteMeta(existing!) ?? {}),
        [SW_RESOURCE_ID_META]: spriteResourceId(existing!),
        [SW_GENERATION_META]: String(nextGen),
        [SW_RESTORE_ATTEMPT_META]: cx.key,
      };
      const res = await this.apiHttp("restore", {
        method: "POST",
        path: `/v1/sprites/${encodeURIComponent(existing!.name)}/checkpoints/${encodeURIComponent(ownerHit.checkpoint.id)}/restore`,
        json: {
          desired_state: "stopped",
          ...(ownerHit.spriteName !== existing!.name ? { source_sprite: ownerHit.spriteName } : {}),
          metadata: mergedMeta,
        },
        headers: { "Idempotency-Key": cx.key },
        timeoutMs: 90_000,
        signal: cx.signal,
      });
      if (res.status === 200 || res.status === 201 || res.status === 202 || res.status === 204) {
        const raw =
          res.body.byteLength > 0
            ? parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
                provider: "fly-sprites",
                action: "restore",
                resource: targetName,
                isWrite: true,
              })
            : { ...existing!, status: "stopped" };
        let restored = raw.sprite ?? (typeof raw.name === "string" ? (raw as SpriteRecord) : { ...existing!, status: "stopped" });
        restored.metadata = { ...mergedMeta, ...(spriteMeta(restored) ?? {}) };
        restored = await this.waitSettled(restored, cx.signal, "restore");
        if (mapSpriteState(restored.status, restored.last_error).kind === "running") {
          const stopRes = await this.apiHttp("restore", {
            method: "POST",
            path: `/v1/sprites/${encodeURIComponent(restored.name)}/stop`,
            json: {},
            headers: { "Idempotency-Key": `${cx.key}-stop` },
            timeoutMs: 60_000,
            signal: cx.signal,
          });
          if (stopRes.status >= 200 && stopRes.status < 300) {
            restored = await this.waitState({ ...restored, status: "stopped" }, "stopped", cx.signal, "stop");
          }
        }
        restored.metadata = { ...mergedMeta, ...(spriteMeta(restored) ?? {}) };
        this.generationOverrides.set(restored.name, Math.max(nextGen, restored.generation ?? 1));
        this.cacheSprite(restored);
        return {
          action: "restore",
          capture: request.capture,
          resource: this.toResource(restored),
          repeated: res.header("idempotent-replayed") === "true",
          native: restored as unknown as JsonValue,
        };
      }
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action: "restore",
        resource: res.status === 404 ? request.capture : targetName,
        isWrite: true,
        bytesSent: true,
      });
    }

    // restore into.new: create a new sprite from the checkpoint
    const newName = request.into.new.name;
    const byKey = owned.find((s) => readAttempt(spriteMeta(s)) === cx.key);
    if (byKey) {
      this.cacheSprite(byKey);
      await this.ensureExecReady(byKey, "restore", cx.signal);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(byKey),
        repeated: true,
        native: byKey as unknown as JsonValue,
      };
    }
    const existing = this.findOwned(owned, newName);
    admitRestoreInto(request.into, existing ? { kind: "listed", state: mapSpriteState(existing.status, existing.last_error) } : { kind: "unlisted" });

    let sourceSprite = decoded.spriteName;
    let checkpointId = decoded.checkpointId;
    if (sourceSprite) {
      const ckptRes = await this.apiHttp("restore", {
        method: "GET",
        path: `/v1/sprites/${encodeURIComponent(sourceSprite)}/checkpoints`,
        signal: cx.signal,
      });
      if (ckptRes.status === 200) {
        const ckpts = this.parseCheckpointsEnvelope(ckptRes, "restore");
        const hit = ckpts.find((c) => c.id === checkpointId || c.name === checkpointId);
        if (!hit) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `checkpoint ${request.capture} absent`)
            .withAction("restore")
            .withResource(request.capture);
        }
        checkpointId = hit.id;
      } else if (ckptRes.status !== 404) {
        throw mapUpstreamHttpError(ckptRes, {
          provider: "fly-sprites",
          action: "restore",
          resource: request.capture,
          isWrite: false,
        });
      }
    } else {
      const ownerHit = await this.resolveCheckpointOwner(owned, decoded, cx.signal, "restore");
      if (!ownerHit) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `checkpoint ${request.capture} absent`)
          .withAction("restore")
          .withResource(request.capture);
      }
      sourceSprite = ownerHit.spriteName;
      checkpointId = ownerHit.checkpoint.id;
    }

    const nativeName = toNativeSpriteName(newName, cx.key);
    const memoryMb = request.into.new.spec.memory_mib ?? this.defaultMemMiB;
    const cpus = request.into.new.spec.cpus ?? this.defaultCpus;
    const metadata = this.resolveMetadata(cx, newName);

    const res = await this.apiHttp("restore", {
      method: "POST",
      path: "/v1/sprites",
      json: {
        name: nativeName,
        checkpoint_id: checkpointId,
        source: { sprite: sourceSprite, checkpoint_id: checkpointId },
        config: {
          cpus,
          memory_mb: memoryMb,
          ...(this.config.storage_gb !== undefined ? { storage_gb: this.config.storage_gb } : {}),
          ...(this.config.region ? { region: this.config.region } : {}),
        },
        metadata,
      },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 202) {
      const raw = parseUpstreamJson<{ sprite?: SpriteRecord } & Partial<SpriteRecord>>(res, {
        provider: "fly-sprites",
        action: "restore",
        resource: newName,
        isWrite: true,
      });
      const created = raw.sprite ?? (typeof raw.name === "string" ? (raw as SpriteRecord) : undefined);
      if (!created || typeof created.name !== "string") {
        throw invalidUpstreamEnvelope(res, "sprite object with string name", {
          provider: "fly-sprites",
          action: "restore",
          resource: newName,
          isWrite: true,
        });
      }
      created.metadata = { ...metadata, ...(spriteMeta(created) ?? {}) };
      const settled = await this.waitSettled(created, cx.signal, "restore");
      settled.metadata = { ...metadata, ...(spriteMeta(settled) ?? {}) };
      this.cacheSprite(settled);
      await this.ensureExecReady(settled, "restore", cx.signal);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(settled),
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "restore",
      resource: res.status === 404 ? request.capture : newName,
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

    const decoded = decodeSpriteCapture(this.instanceId, ref.capture, "retire");
    let spriteName = decoded.spriteName;
    if (!spriteName) {
      const owned = await orUnknown("retire", async () => (await this.listSprites(cx.signal)).owned);
      const hit = await this.resolveCheckpointOwner(owned, decoded, cx.signal, "retire");
      if (!hit) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `checkpoint ${ref.capture} absent`)
          .withAction("retire")
          .withResource(ref.capture);
      }
      spriteName = hit.spriteName;
    }

    const res = await this.apiHttp("retire", {
      method: "DELETE",
      path: `/v1/sprites/${encodeURIComponent(spriteName)}/checkpoints/${encodeURIComponent(decoded.checkpointId)}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<unknown>(res, {
              provider: "fly-sprites",
              action: "retire",
              resource: ref.capture,
              isWrite: true,
            })
          : { id: decoded.checkpointId, sprite: spriteName };
      return {
        action: "retire",
        capture: ref.capture,
        resource,
        repeated: res.header("idempotent-replayed") === "true",
        native: body as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- crash-recovery lookup ----------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<FlySpritesInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Fly Sprites operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Fly Sprites holds no command ledger for key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) {
        return FoundResult.absent(`Fly Sprites at revision ${opRes.revision} holds no write under key ${cx.key}`);
      }
      if (attempted.verb === "capture") {
        try {
          const owned = (await this.listSprites(cx.signal)).owned;
          const sprite = this.findOwned(owned, attempted.request.resource);
          if (!sprite) return FoundResult.absent(`Fly Sprites lists no sprite ${attempted.request.resource}`);
          const ckpts = await this.listCheckpoints(sprite.name, cx.signal, "checkpoint");
          const comment = this.checkpointCommentForKey(cx.key);
          const ckpt = ckpts.find((c) => c.comment === comment || c.name === comment);
          if (!ckpt) return FoundResult.absent(`Fly Sprites lists no checkpoint for capture key ${cx.key}`);
          const capture = encodeSpriteCapture(this.instanceId, sprite.name, ckpt.id);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture,
            resource: this.toResource(sprite),
            repeated: true,
            native: { capture, checkpoint: ckpt, sprite } as unknown as JsonValue,
          });
        } catch (err) {
          return FoundResult.unknown(`could not inspect Fly Sprites checkpoints: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (attempted.verb === "retire") {
        let decoded: { spriteName?: string; checkpointId: string };
        try {
          decoded = decodeSpriteCapture(this.instanceId, attempted.request.capture, "retire");
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        try {
          const owned = (await this.listSprites(cx.signal)).owned;
          const hit = await this.resolveCheckpointOwner(owned, decoded, cx.signal, "retire");
          if (hit) return FoundResult.absent(`Fly Sprites checkpoint ${decoded.checkpointId} still exists`);
          return FoundResult.completedCaptured({
            action: "retire",
            capture: attempted.request.capture,
            resource: this.fallbackResource(attempted.request.resource),
            repeated: true,
            native: { id: decoded.checkpointId },
          });
        } catch (err) {
          return FoundResult.unknown(`could not confirm checkpoint deletion: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (attempted.verb === "restore" && "in_place" in attempted.request.into) {
        try {
          const owned = (await this.listSprites(cx.signal)).owned;
          const matched = owned.find((s) => readForgeMeta(spriteMeta(s), SW_RESTORE_ATTEMPT_META) === cx.key);
          if (matched) {
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
              resource: this.toResource(matched),
              repeated: true,
              native: matched as unknown as JsonValue,
            });
          }
          return FoundResult.absent(`no sprite carries restore attempt ${cx.key}`);
        } catch (err) {
          return FoundResult.unknown(`could not inspect sprites for restore lookup: ${err instanceof Error ? err.message : String(err)}`);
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
        ? FoundResult.unknown(`Fly Sprites refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Fly Sprites refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }

    switch (attempted.verb) {
      case "allocate": {
        const sprite = op.response as SpriteRecord;
        this.cacheSprite(sprite);
        return FoundResult.completedAllocated({
          action: "create",
          resource: this.toResource(sprite),
          repeated: true,
          native: sprite as unknown as JsonValue,
        });
      }
      case "delete": {
        const sprite = op.response as SpriteRecord;
        const targetName = sprite?.name ?? attempted.request.id;
        try {
          const probe = await this.probeSprite(targetName, cx.signal, { isWrite: false, action: "delete" });
          if (probe.kind === "present" && !isDestroyedState(probe.sprite.status)) {
            return FoundResult.unknown(`Fly Sprite ${targetName} is still present in status ${probe.sprite.status} after DELETE`);
          }
          if (probe.kind === "transient") {
            return FoundResult.unknown(`could not confirm Fly Sprite ${targetName} deletion (HTTP ${probe.status})`);
          }
          const stillListed = (await this.listSprites(cx.signal)).owned.some((s) => s.name === targetName);
          if (stillListed) {
            return FoundResult.unknown(`Fly Sprite ${targetName} is still listed in inventory after DELETE`);
          }
        } catch (err) {
          return FoundResult.unknown(`could not confirm Fly Sprite ${targetName} deletion: ${err instanceof Error ? err.message : String(err)}`);
        }
        return FoundResult.completedAllocated({
          action: "delete",
          resource: this.toResource(sprite),
          repeated: true,
          native: sprite as unknown as JsonValue,
        });
      }
      case "start":
      case "stop": {
        const payload = op.response as { sprite: SpriteRecord; changed: boolean };
        this.cacheSprite(payload.sprite);
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: this.toResource(payload.sprite),
          changed: payload.changed,
          repeated: true,
          native: payload as unknown as JsonValue,
        });
      }
      case "capture": {
        const payload = op.response as { capture: string; sprite: SpriteRecord };
        const capture = payload.capture.includes("::")
          ? payload.capture
          : encodeSpriteCapture(this.instanceId, payload.sprite.name, payload.capture);
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture,
          resource: this.toResource(payload.sprite),
          repeated: true,
          native: payload as unknown as JsonValue,
        });
      }
      case "restore": {
        const sprite = op.response as SpriteRecord;
        this.cacheSprite(sprite);
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: this.toResource(sprite),
          repeated: true,
          native: sprite as unknown as JsonValue,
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
        return FoundResult.unknown(`Fly Sprites command under key ${cx.key} is not replayed from lookup`);
    }
  }

  // ---- economics, preview, readiness --------------------------------------

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let runningCount = 0;
    let totalCount = 0;
    try {
      const { all } = await this.listSprites(cx.signal);
      totalCount = all.length;
      runningCount = all.filter((s) => mapSpriteState(s.status, s.last_error).kind === "running").length;
    } catch {
      // Static rate card fallback.
    }

    const plan = this.config.plan ?? "payg";
    const isPool = plan === "included_pool";
    const tiers: PriceTier[] = SPRITES_TIERS.map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: isPool ? 0 : t.rate,
      stopped_usd_per_day: 0,
      available: true,
    }));

    const notesParts: string[] = [];
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "fly-sprites" });
    if (bench) notesParts.push(bench);
    notesParts.push(SPRITES_NOTES);

    const region = this.config.region?.trim() ?? "ord";
    return {
      currency: "USD",
      billing_model: isPool ? "included_pool" : "payg",
      source: this.config.plan ? "config_override" : "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers,
      data_locality: {
        region,
        residency: inferResidencyFromRegion(region) ?? "us",
        jurisdiction: "us_entity",
      },
      quotas: {
        active_sandboxes: { used: runningCount, limit: 100, remaining: Math.max(0, 100 - runningCount) },
        saved_snapshots: { used: totalCount, limit: 100, remaining: Math.max(0, 100 - totalCount) },
        can_start: true,
      },
      ...(isPool ? { server_ttl_exempt: true } : {}),
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, _port: number): Promise<PreviewAccess> {
    const owned = (await this.listSprites(cx.signal)).owned;
    let found = this.findOwned(owned, machine);
    if (!found) {
      found = await this.spriteCache.resolveByName(machine, { signal: cx.signal, isWrite: false, action: "preview" });
    }
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    return {
      url: spritePreviewUrl(found.name, found.url),
      token_protected: false,
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `fly-sprites has no readiness step ${step}`);
    }
    try {
      const { all } = await this.listSprites();
      return { holds: true, detail: `Fly Sprites API reachable (${all.length} sprites visible)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set SPRITES_TOKEN in ~/.config/somewhere/secrets.env and verify https://api.sprites.dev reachability.",
      };
    }
  }
}

export function createFlySpritesProvider(options?: FlySpritesProviderOptions): ComputeProviderApp<FlySpritesConfig, FlySpritesInstance> {
  const base = (options?.base ?? (process.env.SW_SPRITES_API_BASE?.trim() || DEFAULT_SPRITES_BASE)).replace(/\/+$/, "");
  const runtime: FlySpritesRuntimeOptions = {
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

  return defineComputeProvider<FlySpritesConfig, FlySpritesInstance>({
    kind: "fly-sprites",
    package: { bundle: "sw-kind-fly-sprites", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        plan: { type: "string", enum: ["included_pool", "payg"] },
        cpus: { type: "integer", minimum: 1, maximum: 16 },
        memory_mb: { type: "integer", minimum: 256, maximum: 65536 },
        storage_gb: { type: "integer", minimum: 1, maximum: 500 },
        region: { type: "string", minLength: 1 },
        org: { type: "string", minLength: 1 },
        max_memory_mib: { type: "integer", minimum: 256, maximum: 65536 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 65536, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DEST_API, base, account: "SPRITES_TOKEN", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new FlySpritesInstance(setup.instance, config ?? {}, setup.net, base, runtime);
    },
  });
}
