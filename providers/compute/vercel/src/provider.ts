/**
 * Forge compute provider for Vercel Sandbox (`api.vercel.com/v2/sandboxes`)
 * Firecracker microVMs.
 *
 * All outbound traffic travels through `forge-broker` over a single declared
 * HTTPS destination (`Authorization: Bearer <VERCEL_TOKEN>` added by the broker).
 */
import { createHash } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  defaultLookupByAttempt,
  defineComputeProvider,
  fetchOperationState,
  fetchWithEtag,
  SW_META_ATTEMPT,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  mapUpstreamHttpError,
  NetError,
  OutcomeUnknown,
  parseUpstreamJson,
  ProviderFailure,
  Ran,
  readBenchmarkNote,
  readForgeMeta,
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  shellQuote,
  sleepAbortable,
  State,
  unscopeCaptureOrRefuse,
  verbStartsFrom,
  type AccountIdentity,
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

export const DEFAULT_VERCEL_BASE = "https://api.vercel.com";
const DESTINATION = "vercel";
const DEFAULT_TTL_SECONDS = 300;

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
export const STAGE_STDIN_CHUNK_BYTES = 32 * 1024;

export interface VercelConfig {
  team_id: string;
  project_id: string;
  runtime?: string;
  region?: string;
  vcpus?: 1 | 2 | 4 | 8;
  timeout_ms?: number;
  expose_ports?: number[];
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

interface VercelRoute {
  url: string;
  subdomain?: string;
  port: number;
}

interface VercelSession {
  id: string;
  status: string;
  vcpus?: number;
  memory?: number;
  runtime?: string;
  region?: string;
  sourceSandboxName?: string;
  routes?: VercelRoute[];
}

interface VercelSandboxRecord {
  name: string;
  status: string;
  currentSessionId?: string | null;
  currentSnapshotId?: string | null;
  vcpus?: number;
  memory?: number;
  runtime?: string;
  region?: string;
  generation?: number;
  routes?: VercelRoute[];
  metadata?: Record<string, string>;
}

interface VercelSnapshotRecord {
  id: string;
  status?: string;
  sourceSessionId?: string;
  sizeBytes?: number;
  creationMethod?: string;
}

interface VercelOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

/**
 * Vercel Sandbox published pricing (November 2026):
 * - Active CPU: $0.128 / active vCPU-hour (idle CPU = $0)
 * - Provisioned Memory: $0.0212 / GiB-hour (fixed 2 GiB per vCPU)
 * - Snapshot storage: ~$0.08 / GB-month (~$0.0027 / GB-day)
 */
export const VERCEL_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; active_rate: number; idle_rate: number }> = [
  { size: "1vcpu-2gb", vcpu: 1, memory_mib: 2048, active_rate: Number((1 * 0.128 + 2 * 0.0212).toFixed(4)), idle_rate: Number((2 * 0.0212).toFixed(4)) },
  { size: "2vcpu-4gb", vcpu: 2, memory_mib: 4096, active_rate: Number((2 * 0.128 + 4 * 0.0212).toFixed(4)), idle_rate: Number((4 * 0.0212).toFixed(4)) },
  { size: "4vcpu-8gb", vcpu: 4, memory_mib: 8192, active_rate: Number((4 * 0.128 + 8 * 0.0212).toFixed(4)), idle_rate: Number((8 * 0.0212).toFixed(4)) },
  { size: "8vcpu-16gb", vcpu: 8, memory_mib: 16384, active_rate: Number((8 * 0.128 + 16 * 0.0212).toFixed(4)), idle_rate: Number((16 * 0.0212).toFixed(4)) },
];

function mapVercelState(raw: string): MachineState {
  const s = (raw ?? "").toLowerCase();
  if (s === "running") return State.running();
  if (s === "stopped") return State.stopped();
  if (s === "failed" || s === "aborted") return State.broken(raw);
  return State.moving(raw || "pending");
}

function cleanMetadata(raw?: Record<string, string>): Record<string, string> | undefined {
  if (!raw) return undefined;
  const entries = Object.entries(raw).filter(([k, v]) => k.length > 0 && typeof v === "string" && v.length > 0);
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

function sandboxToResource(sb: VercelSandboxRecord, defaultMemMiB: number, address?: string): Resource {
  const addr = address ?? sb.routes?.[0]?.url;
  const meta = cleanMetadata(sb.metadata);
  return {
    id: sb.name,
    name: sb.name,
    external_id: sb.currentSessionId ?? sb.name,
    generation: sb.generation ?? 1,
    state: mapVercelState(sb.status),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: typeof sb.memory === "number" && sb.memory > 0 ? sb.memory : defaultMemMiB,
    actions: ["start", "stop"],
    ...(addr ? { address: addr.replace(/\/+$/, "") } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function parseError(res: HttpResponse): { code?: string; message: string } {
  try {
    const b = JSON.parse(res.text()) as { error?: { code?: string; message?: string }; message?: string };
    return { code: b.error?.code, message: b.error?.message ?? b.message ?? `HTTP ${res.status}` };
  } catch {
    return { message: res.text() || `HTTP ${res.status}` };
  }
}

async function orUnknown<T>(action: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof Refusal || err instanceof OutcomeUnknown || err instanceof ProviderFailure) throw err;
    throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
  }
}

class VercelInstance implements ComputeInstance {
  readonly defaultTtlSeconds: number;
  private readonly defaultVcpus: number;
  private readonly defaultMemMiB: number;
  private readonly routesByName = new Map<string, VercelRoute[]>();
  private readonly metadataByName = new Map<string, Record<string, string>>();
  private readonly knownOwnedNames = new Set<string>();
  private readonly runningCache = new Map<string, string>();

  constructor(
    private readonly instanceId: string,
    private readonly config: VercelConfig,
    private readonly net: Net,
  ) {
    this.defaultVcpus = config.vcpus ?? 2;
    this.defaultMemMiB = this.defaultVcpus * 2048;
    this.defaultTtlSeconds = Math.max(10, Math.round((config.timeout_ms ?? DEFAULT_TTL_SECONDS * 1000) / 1000));
  }

  async accountIdentity(_cx?: ReadContext): Promise<AccountIdentity | undefined> {
    const teamId = this.config.team_id?.trim();
    return teamId ? { kind: "vercel", accountId: teamId } : undefined;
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

  private resolveMetadata(cx: AllocateContext | EffectContext, request?: AllocateRequest): Record<string, string> {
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

  private isOwned(sb: VercelSandboxRecord): boolean {
    const observed = cleanMetadata(sb.metadata);
    return isOwnedMachine(
      { name: sb.name, id: sb.currentSessionId ?? undefined, metadata: observed ?? this.metadataByName.get(sb.name) },
      { instanceId: this.instanceId, knownOwnedIds: observed ? undefined : this.knownOwnedNames },
    );
  }

  private qs(extra: Record<string, string | undefined> = {}): string {
    const params = new URLSearchParams();
    if (this.config.team_id) params.set("teamId", this.config.team_id);
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined && v !== "") params.set(k, v);
    }
    const encoded = params.toString();
    return encoded ? `?${encoded}` : "";
  }

  private async apiHttp(
    action: string,
    opts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    return await orUnknown(action, async () => {
      const res = await this.net.http(DESTINATION, opts);
      if (res.status === 401 || res.status === 403) {
        const err = parseError(res);
        if (res.status === 401 || /token|unauthorized|invalid_token/i.test(err.message)) {
          throw new Refusal(
            Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
            `Vercel rejected VERCEL_TOKEN (HTTP ${res.status}: ${err.message})`,
          ).withAction(action);
        }
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<VercelOperation>(key, {
      http: {
        net: this.net,
        destination: DESTINATION,
        path: `/v2/sandboxes/operations/${encodeURIComponent(key)}${this.qs()}`,
        unauthorizedMessage: "Vercel rejected VERCEL_TOKEN (HTTP 401)",
        signal,
      },
    });
  }

  private async listSandboxes(
    signal?: AbortSignal,
    ifNoneMatch?: string,
  ): Promise<{ owned: VercelSandboxRecord[]; all: VercelSandboxRecord[]; etag?: string; notModified?: boolean }> {
    const res = await fetchWithEtag(this.net, DESTINATION, {
      method: "GET",
      path: `/v2/sandboxes${this.qs({ project: this.config.project_id })}`,
      ifNoneMatch,
      signal,
    });
    if (res.notModified) return { owned: [], all: [], etag: res.etag, notModified: true };
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res.response, { provider: "vercel", action: "inventory", isWrite: false });
    }
    const payload = parseUpstreamJson<unknown>(res.response, {
      provider: "vercel",
      action: "inventory",
      isWrite: false,
    });
    if (!payload || typeof payload !== "object" || !Array.isArray((payload as { sandboxes?: unknown }).sandboxes)) {
      throw invalidUpstreamEnvelope(res.response, "{ sandboxes: [...] }", {
        provider: "vercel",
        action: "inventory",
        isWrite: false,
      });
    }
    const all = (payload as { sandboxes: VercelSandboxRecord[] }).sandboxes.map((sb) => {
      const cachedRoutes = this.routesByName.get(sb.name);
      const cachedMeta = !sb.metadata ? this.metadataByName.get(sb.name) : undefined;
      return {
        ...sb,
        ...(cachedRoutes && !sb.routes ? { routes: cachedRoutes } : {}),
        ...(cachedMeta ? { metadata: cachedMeta } : {}),
      };
    });
    return { owned: all.filter((sb) => this.isOwned(sb)), all, etag: res.etag };
  }

  private async getSandbox(
    name: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<VercelSandboxRecord | undefined> {
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `/v2/sandboxes/${encodeURIComponent(name)}${this.qs({ projectId: this.config.project_id })}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "Vercel rejected VERCEL_TOKEN (HTTP 401)");
    }
    if (res.status !== 200) return undefined;
    const data = parseUpstreamJson<{ sandbox?: VercelSandboxRecord } & Partial<VercelSandboxRecord>>(res, {
      provider: "vercel",
      action: opts?.action ?? "inventory",
      resource: name,
      isWrite: opts?.isWrite ?? false,
    });
    const sb = data.sandbox ?? (data.name ? (data as VercelSandboxRecord) : undefined);
    if (!sb) return undefined;
    const cachedMeta = !sb.metadata ? this.metadataByName.get(sb.name) : undefined;
    return cachedMeta ? { ...sb, metadata: cachedMeta } : sb;
  }

  private async waitSessionRunning(sessionId: string, signal?: AbortSignal, action = "create"): Promise<VercelSession | undefined> {
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      const res = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(sessionId)}${this.qs()}`,
        signal,
      });
      if (res.status === 200) {
        const data = parseUpstreamJson<{ session?: VercelSession } & Partial<VercelSession>>(res, {
          provider: "vercel",
          action,
          resource: sessionId,
          isWrite: true,
        });
        const sess = data.session ?? (data.id ? (data as VercelSession) : undefined);
        const st = (sess?.status ?? "").toLowerCase();
        if (sess && (st === "running" || st === "failed" || st === "aborted" || st === "stopped")) return sess;
      }
      await sleepAbortable(250, signal);
    }
    return undefined;
  }

  private async waitSandboxStatus(
    name: string,
    want: "running" | "stopped",
    signal?: AbortSignal,
    action: LifecycleAction = want === "running" ? "start" : "stop",
  ): Promise<VercelSandboxRecord | undefined> {
    const deadline = Date.now() + 90_000;
    let last: VercelSandboxRecord | undefined;
    while (Date.now() < deadline) {
      const sb = await this.getSandbox(name, signal, { isWrite: true, action });
      if (sb) {
        last = sb;
        const st = mapVercelState(sb.status);
        if (st.kind === want || st.kind === "broken") return sb;
      }
      await sleepAbortable(300, signal);
    }
    return last;
  }

  private async createSandboxRecord(
    action: "create" | "restore",
    name: string,
    payload: Record<string, unknown>,
    metadata: Record<string, string>,
    key: string,
    defaultStatus: string,
    signal?: AbortSignal,
  ): Promise<{ sb: VercelSandboxRecord; body: Record<string, unknown>; routes: VercelRoute[]; repeated: boolean }> {
    const res = await this.apiHttp(action, {
      method: "POST",
      path: `/v2/sandboxes${this.qs()}`,
      json: payload,
      headers: { "Idempotency-Key": key },
      timeoutMs: 90_000,
      signal,
    });
    if (res.status === 200 || res.status === 201) {
      const body = parseUpstreamJson<{ sandbox?: VercelSandboxRecord; session?: VercelSession; routes?: VercelRoute[] }>(res, {
        provider: "vercel",
        action,
        resource: name,
        isWrite: true,
      });
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw invalidUpstreamEnvelope(res, "JSON object describing created sandbox", {
          provider: "vercel",
          action,
          resource: name,
          isWrite: true,
        });
      }
      const routes = body.routes ?? [];
      if (routes.length > 0) this.routesByName.set(name, routes);
      this.metadataByName.set(name, metadata);
      this.knownOwnedNames.add(name);
      const sess = body.session?.id ? await this.waitSessionRunning(body.session.id, signal, action) : undefined;
      const vcpus = (payload.resources as { vcpus?: number } | undefined)?.vcpus ?? this.defaultVcpus;
      const sb: VercelSandboxRecord = {
        ...(body.sandbox ?? { name, status: sess?.status ?? defaultStatus }),
        status: sess?.status ?? body.sandbox?.status ?? defaultStatus,
        currentSessionId: body.session?.id ?? body.sandbox?.currentSessionId,
        vcpus: sess?.vcpus ?? body.sandbox?.vcpus ?? vcpus,
        memory: sess?.memory ?? body.sandbox?.memory ?? vcpus * 2048,
        routes,
        metadata: { ...metadata, ...(body.sandbox?.metadata ?? {}) },
      };
      return { sb, body: { ...body, sandbox: sb }, routes, repeated: res.header("idempotent-replayed") === "true" };
    }
    const mapped = mapUpstreamHttpError(res, {
      provider: "vercel",
      action,
      resource: name,
      conflictKind: "resource",
      isWrite: true,
      bytesSent: true,
    });
    if (res.status === 409 && mapped instanceof Refusal) {
      mapped.withConstraint(verbStartsFrom(action === "create" ? "allocate" : "restore"));
    }
    throw mapped;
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
      const filtered = wanted ? owned.filter((sb) => wanted.has(sb.name)) : owned;
      return {
        resources: filtered.map((sb) => sandboxToResource(sb, this.defaultMemMiB)),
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

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `vercel-${cx.key.slice(0, 12)}`;
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const data = prev.operation.response as { sandbox: VercelSandboxRecord; routes?: VercelRoute[] };
        if (data.sandbox.name !== name) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${data.sandbox.name}, not ${name}`)
            .withAction("create")
            .withResource(name);
        }
        return {
          action: "create",
          resource: sandboxToResource(data.sandbox, this.defaultMemMiB, data.routes?.[0]?.url),
          repeated: true,
          native: data as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { owned, all } = await this.listSandboxes(cx.signal);
    const byAttempt = owned.find((sb) => readForgeMeta(sb.metadata, SW_META_ATTEMPT) === cx.key);
    if (byAttempt) {
      if (byAttempt.name !== name) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${byAttempt.name}, not ${name}`)
          .withAction("create")
          .withResource(name);
      }
      return { action: "create", resource: sandboxToResource(byAttempt, this.defaultMemMiB), repeated: true, native: byAttempt as unknown as JsonValue };
    }
    const existing = owned.find((sb) => sb.name === name) ?? all.find((sb) => sb.name === name);
    if (existing) admitVerb("allocate", name, { kind: "listed", state: mapVercelState(existing.status) });

    const vcpus =
      request.spec.memory_mib !== undefined
        ? Math.min(8, Math.max(1, Math.ceil(request.spec.memory_mib / 2048)))
        : this.defaultVcpus;
    const metadata = this.resolveMetadata(cx, request);
    const timeoutMs =
      cx.ttlSeconds !== undefined
        ? Math.max(10_000, Math.round(cx.ttlSeconds * 1000))
        : (this.config.timeout_ms ?? DEFAULT_TTL_SECONDS * 1000);

    const payload: Record<string, unknown> = {
      projectId: this.config.project_id,
      name,
      runtime: this.config.runtime ?? "node24",
      resources: { vcpus },
      timeout: timeoutMs,
      metadata,
      ...(this.config.region ? { region: this.config.region } : {}),
      ...(this.config.expose_ports?.length ? { ports: this.config.expose_ports } : {}),
    };
    const { sb, body, routes, repeated } = await this.createSandboxRecord("create", name, payload, metadata, cx.key, "running", cx.signal);
    return {
      action: "create",
      resource: sandboxToResource(sb, this.defaultMemMiB, routes[0]?.url),
      repeated,
      native: body as unknown as JsonValue,
    };
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const prev = await orUnknown("delete", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (prev.operation.method !== "DELETE") {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const sb = prev.operation.response as VercelSandboxRecord;
      if (sb.name !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${sb.name}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      return { action: "delete", resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue };
    }

    const sandboxes = await orUnknown("delete", async () => (await this.listSandboxes(cx.signal)).owned);
    const target = sandboxes.find((sb) => sb.name === request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    admitVerb("delete", target.name, { kind: "listed", state: mapVercelState(target.status) });
    if ((target.generation ?? 1) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.name} is at generation ${target.generation ?? 1}, not ${request.generation}`)
        .withAction("delete")
        .withResource(target.name);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v2/sandboxes/${encodeURIComponent(target.name)}${this.qs({ projectId: this.config.project_id })}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      this.routesByName.delete(target.name);
      this.metadataByName.delete(target.name);
      this.knownOwnedNames.delete(target.name);
      this.runningCache.delete(target.name);
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<{ sandbox?: VercelSandboxRecord }>(res, {
              provider: "vercel",
              action: "delete",
              resource: target.name,
              isWrite: true,
            })
          : { sandbox: target };
      return {
        action: "delete",
        resource: sandboxToResource(body.sandbox ?? target, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: body as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "vercel",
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
      const expectedTag = action === "stop" ? "/stop" : "resume=true";
      if (!prev.operation.path.includes(expectedTag)) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.path}`)
          .withAction(action)
          .withResource(target.resource);
      }
      const payload = prev.operation.response as { sandbox: VercelSandboxRecord; changed: boolean };
      return {
        action,
        resource: sandboxToResource(payload.sandbox, this.defaultMemMiB),
        changed: payload.changed,
        repeated: true,
        native: payload as unknown as JsonValue,
      };
    }

    const sandboxes = await orUnknown(action, async () => (await this.listSandboxes(cx.signal)).owned);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    const curState = mapVercelState(found!.status);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired) {
      return { action, resource: sandboxToResource(found!, this.defaultMemMiB), changed: false, repeated: false, native: found as unknown as JsonValue };
    }

    if (action === "stop") {
      if (!found!.currentSessionId) {
        return {
          action: "stop",
          resource: sandboxToResource({ ...found!, status: "stopped" }, this.defaultMemMiB),
          changed: false,
          repeated: false,
          native: found as unknown as JsonValue,
        };
      }
      const res = await this.apiHttp("stop", {
        method: "POST",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(found!.currentSessionId)}/stop${this.qs()}`,
        json: {},
        headers: { "Idempotency-Key": opKey },
        timeoutMs: 90_000,
        signal: cx.signal,
      });
      if (res.status >= 200 && res.status < 300) {
        this.runningCache.delete(found!.name);
        const settled = (await this.waitSandboxStatus(found!.name, "stopped", cx.signal, "stop")) ?? { ...found!, status: "stopped" };
        return {
          action: "stop",
          resource: sandboxToResource(settled, this.defaultMemMiB),
          changed: true,
          repeated: res.header("idempotent-replayed") === "true",
          native: settled as unknown as JsonValue,
        };
      }
      throw mapUpstreamHttpError(res, {
        provider: "vercel",
        action: "stop",
        resource: target.resource,
        isWrite: true,
        bytesSent: true,
      });
    }

    const res = await this.apiHttp("start", {
      method: "GET",
      path: `/v2/sandboxes/${encodeURIComponent(found!.name)}${this.qs({ projectId: this.config.project_id, resume: "true" })}`,
      headers: { "Idempotency-Key": opKey },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      const body = parseUpstreamJson<{ sandbox?: VercelSandboxRecord; session?: VercelSession; routes?: VercelRoute[] }>(res, {
        provider: "vercel",
        action: "start",
        resource: target.resource,
        isWrite: true,
      });
      const routes = body.routes ?? this.routesByName.get(found!.name) ?? [];
      if (routes.length > 0) this.routesByName.set(found!.name, routes);
      const sessId = body.session?.id ?? body.sandbox?.currentSessionId;
      if (sessId) await this.waitSessionRunning(sessId, cx.signal, "start");
      const settled = (await this.waitSandboxStatus(found!.name, "running", cx.signal, "start")) ?? {
        ...(body.sandbox ?? found!),
        status: "running",
        currentSessionId: sessId,
        routes,
      };
      return {
        action: "start",
        resource: sandboxToResource(settled, this.defaultMemMiB, routes[0]?.url),
        changed: true,
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "vercel",
      action: "start",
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

  private async execShell(
    sessionId: string,
    shellCmd: string,
    timeoutMs: number,
    signal?: AbortSignal,
    machineName?: string,
  ): Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }> {
    let startRes: HttpResponse;
    try {
      startRes = await this.net.http(DESTINATION, {
        method: "POST",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(sessionId)}/cmd${this.qs()}`,
        json: { command: "sh", args: ["-c", shellCmd] },
        timeoutMs: Math.max(30_000, timeoutMs + 15_000),
        signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${machineName ?? sessionId} timed out`).withAction("exec");
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    if (startRes.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "Vercel rejected VERCEL_TOKEN (401)").withAction("exec");
    }
    if (startRes.status !== 200 && startRes.status !== 201) {
      throw new OutcomeUnknown("exec", `POST /cmd failed (${startRes.status}): ${parseError(startRes).message}`);
    }
    const startPayload = parseUpstreamJson<{ command?: { id?: string } }>(startRes, {
      provider: "vercel",
      action: "exec",
      resource: machineName ?? sessionId,
      isWrite: true,
    });
    const cid = startPayload.command?.id;
    if (!cid) throw new OutcomeUnknown("exec", "Vercel /cmd returned no command ID");

    let waitRes: HttpResponse;
    try {
      waitRes = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(sessionId)}/cmd/${encodeURIComponent(cid)}${this.qs({ wait: "true" })}`,
        timeoutMs: Math.max(30_000, timeoutMs + 15_000),
        signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        await this.net
          .http(DESTINATION, {
            method: "POST",
            path: `/v2/sandboxes/sessions/${encodeURIComponent(sessionId)}/cmd/${encodeURIComponent(cid)}/kill${this.qs()}`,
            json: { signal: 9 },
          })
          .catch(() => {});
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${machineName ?? sessionId} exceeded timeout`).withAction("exec");
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    if (waitRes.status !== 200) {
      const mapped = mapUpstreamHttpError(waitRes, {
        provider: "vercel",
        action: "exec",
        resource: machineName ?? sessionId,
        isWrite: true,
        bytesSent: true,
      });
      if (mapped instanceof OutcomeUnknown || mapped instanceof Refusal) throw mapped;
      throw new OutcomeUnknown("exec", mapped.message);
    }
    const waitPayload = parseUpstreamJson<{
      command?: { exitCode?: unknown; signal?: unknown; status?: string };
    }>(waitRes, {
      provider: "vercel",
      action: "exec",
      resource: machineName ?? sessionId,
      isWrite: true,
    });
    const cmdInfo = waitPayload.command;
    const exitCode = requireExitStatus(cmdInfo?.exitCode, "vercel /cmd wait", { signal: cmdInfo?.signal });
    let stdout = "";
    let stderr = "";
    let truncated = false;
    try {
      const logRes = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(sessionId)}/cmd/${encodeURIComponent(cid)}/logs${this.qs()}`,
        timeoutMs: 30_000,
        signal,
      });
      if (logRes.status === 200) {
        for (const line of logRes.text().split("\n")) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const entry = JSON.parse(trimmed) as { data?: string; stream?: string };
            if (entry.stream === "stderr") stderr += entry.data ?? "";
            else stdout += entry.data ?? "";
          } catch {
            stdout += trimmed + "\n";
          }
        }
      } else {
        truncated = true;
      }
    } catch {
      truncated = true;
    }
    return { exitCode, stdout, stderr, truncated };
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const resolveTarget = async (allowCache: boolean): Promise<{ sessionId: string; fromCache: boolean } | RanResult> => {
      if (allowCache) {
        const cached = this.runningCache.get(request.machine);
        if (cached) return { sessionId: cached, fromCache: true };
      }
      const sandboxes = await orUnknown("exec", async () => (await this.listSandboxes(cx.signal)).owned);
      const found = sandboxes.find((sb) => sb.name === request.machine);
      if (!found) {
        this.runningCache.delete(request.machine);
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${request.machine}`)
          .withAction("exec")
          .withResource(request.machine);
      }
      const state = mapVercelState(found.status);
      if (state.kind !== "running" || !found.currentSessionId) {
        this.runningCache.delete(request.machine);
        return Ran.notRunning(state);
      }
      this.runningCache.set(request.machine, found.currentSessionId);
      return { sessionId: found.currentSessionId, fromCache: false };
    };

    const resolved = await resolveTarget(true);
    if ("kind" in resolved) return resolved;
    let { sessionId, fromCache } = resolved;

    const envPrefix =
      request.env && Object.keys(request.env).length > 0
        ? `env ${Object.entries(request.env).map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ")} `
        : "";
    const joined = `${envPrefix}${request.argv.map(shellQuote).join(" ")}`;
    let cmd =
      request.dir === "home"
        ? `cd "\${HOME:-.}" && ${joined}`
        : `cd "\${HOME:-.}/"${shellQuote(request.dir.under_home)} && ${joined}`;

    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        cmd = `printf '%s' '${b64}' | base64 -d | { ${cmd}; }`;
      } else {
        const keyHash = createHash("sha256").update(`${this.instanceId}\0${cx.key}`).digest("hex").slice(0, 16);
        const tmpPath = `/tmp/forge-stdin-${keyHash}`;
        const wantSha = createHash("sha256").update(request.stdin).digest("hex");
        for (let off = 0, part = 0; off < request.stdin.byteLength; off += STAGE_STDIN_CHUNK_BYTES, part++) {
          const slice = request.stdin.subarray(off, Math.min(request.stdin.byteLength, off + STAGE_STDIN_CHUNK_BYTES));
          const b64 = Buffer.from(slice).toString("base64");
          const stRes = await this.execShell(
            sessionId,
            `printf '%s' '${b64}' | base64 -d ${part === 0 ? ">" : ">>"} ${shellQuote(tmpPath)}`,
            60_000,
            cx.signal,
            request.machine,
          );
          if (stRes.exitCode !== 0) throw new OutcomeUnknown("exec", `stdin chunk ${part} failed (exit ${stRes.exitCode})`);
        }
        cmd = `t=${shellQuote(tmpPath)}; got=$(sha256sum "$t" | awk '{print $1}'); if [ "$got" != '${wantSha}' ]; then rm -f "$t"; echo "forge-vercel: stdin checksum mismatch" >&2; exit 125; fi; { ${cmd}; } < "$t"; rc=$?; rm -f "$t"; exit $rc`;
      }
    }

    let ran: { exitCode: number; stdout: string; stderr: string; truncated: boolean };
    try {
      ran = await this.execShell(sessionId, cmd, request.timeoutMs, cx.signal, request.machine);
    } catch (err) {
      if (fromCache && !(err instanceof Refusal)) {
        this.runningCache.delete(request.machine);
        const refreshed = await resolveTarget(false);
        if ("kind" in refreshed) return refreshed;
        sessionId = refreshed.sessionId;
        ran = await this.execShell(sessionId, cmd, request.timeoutMs, cx.signal, request.machine);
      } else {
        throw err;
      }
    }
    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    if (ran.truncated) output.truncated();
    return Ran.exited(ran.exitCode);
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const prev = await orUnknown("checkpoint", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const data = prev.operation.response as { capture: string; sandbox: VercelSandboxRecord };
      const scoped = data.capture.includes("::") ? data.capture : scopeCapture(this.instanceId, data.capture);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: sandboxToResource(data.sandbox, this.defaultMemMiB),
        repeated: true,
        native: { capture: scoped, sandbox: data.sandbox } as unknown as JsonValue,
      };
    }

    const sandboxes = await orUnknown("checkpoint", async () => (await this.listSandboxes(cx.signal)).owned);
    const found = sandboxes.find((sb) => sb.name === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: mapVercelState(found!.status) });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    if (found!.currentSnapshotId) {
      const scoped = scopeCapture(this.instanceId, found!.currentSnapshotId);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: sandboxToResource(found!, this.defaultMemMiB),
        repeated: false,
        native: { capture: scoped, snapshot_id: found!.currentSnapshotId, sandbox: found } as unknown as JsonValue,
      };
    }

    const sid = found!.currentSessionId ?? found!.name;
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/v2/sandboxes/sessions/${encodeURIComponent(sid)}/snapshot${this.qs()}`,
      json: {},
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status >= 200 && res.status < 300) {
      const body = parseUpstreamJson<{ snapshot?: VercelSnapshotRecord; id?: string }>(res, {
        provider: "vercel",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
      const snapId = body.snapshot?.id ?? body.id;
      if (!snapId) throw new OutcomeUnknown("checkpoint", "Vercel returned no snapshot ID");
      const scoped = scopeCapture(this.instanceId, snapId);
      return {
        action: "checkpoint",
        capture: scoped,
        resource: sandboxToResource(found!, this.defaultMemMiB),
        repeated: res.header("idempotent-replayed") === "true",
        native: { capture: scoped, snapshot_id: snapId, response: body } as unknown as JsonValue,
      };
    }
    throw mapUpstreamHttpError(res, {
      provider: "vercel",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
      bytesSent: true,
    });
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const prev = await orUnknown("restore", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      const d = prev.operation.response as { sandbox: VercelSandboxRecord; routes?: VercelRoute[] };
      return {
        action: "restore",
        capture: request.capture,
        resource: sandboxToResource(d.sandbox, this.defaultMemMiB, d.routes?.[0]?.url),
        repeated: true,
        native: d as unknown as JsonValue,
      };
    }

    const rawSnapId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const sandboxes = await orUnknown("restore", async () => (await this.listSandboxes(cx.signal)).owned);
    const metadata = this.resolveMetadata(cx);

    let targetName: string;
    let vcpus = this.defaultVcpus;
    let defaultStatus = "running";

    if ("in_place" in request.into) {
      targetName = request.into.in_place.resource;
      const existing = sandboxes.find((sb) => sb.name === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapVercelState(existing.status) } : { kind: "unlisted" });
      if (existing && (existing.generation ?? 1) !== request.into.in_place.generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${existing.generation ?? 1}, not ${request.into.in_place.generation}`)
          .withAction("restore")
          .withResource(targetName);
      }
      const snapsRes = await this.apiHttp("restore", {
        method: "GET",
        path: `/v2/sandboxes/snapshots${this.qs({ project: this.config.project_id })}`,
        signal: cx.signal,
      });
      if (snapsRes.status === 200) {
        const snaps =
          parseUpstreamJson<{ snapshots?: VercelSnapshotRecord[] }>(snapsRes, {
            provider: "vercel",
            action: "restore",
            isWrite: false,
          }).snapshots ?? [];
        if (!snaps.some((s) => s.id === rawSnapId && s.status !== "deleted")) {
          throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `snapshot ${request.capture} absent`)
            .withAction("restore")
            .withResource(request.capture);
        }
      }
      const delRes = await this.apiHttp("restore", {
        method: "DELETE",
        path: `/v2/sandboxes/${encodeURIComponent(targetName)}${this.qs({ projectId: this.config.project_id })}`,
        headers: { "Idempotency-Key": `${cx.key}-del` },
        timeoutMs: 60_000,
        signal: cx.signal,
      });
      if (delRes.status !== 200 && delRes.status !== 202 && delRes.status !== 204 && delRes.status !== 404) {
        throw mapUpstreamHttpError(delRes, {
          provider: "vercel",
          action: "restore",
          resource: targetName,
          isWrite: true,
          bytesSent: true,
        });
      }
      vcpus = existing?.vcpus ?? this.defaultVcpus;
      defaultStatus = "stopped";
    } else {
      targetName = request.into.new.name;
      const existing = sandboxes.find((sb) => sb.name === targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapVercelState(existing.status) } : { kind: "unlisted" });
      if (request.into.new.spec.memory_mib !== undefined) {
        vcpus = Math.min(8, Math.max(1, Math.ceil(request.into.new.spec.memory_mib / 2048)));
      }
    }

    const payload: Record<string, unknown> = {
      projectId: this.config.project_id,
      name: targetName,
      source: { type: "snapshot", snapshotId: rawSnapId },
      resources: { vcpus },
      timeout: cx.ttlSeconds !== undefined ? Math.max(60_000, Math.round(cx.ttlSeconds * 1000)) : (this.config.timeout_ms ?? DEFAULT_TTL_SECONDS * 1000),
      metadata,
      ...(this.config.expose_ports?.length ? { ports: this.config.expose_ports } : {}),
    };
    const { sb, body, routes, repeated } = await this.createSandboxRecord("restore", targetName, payload, metadata, cx.key, defaultStatus, cx.signal);
    return {
      action: "restore",
      capture: request.capture,
      resource: sandboxToResource(sb, this.defaultMemMiB, routes[0]?.url),
      repeated,
      native: body as unknown as JsonValue,
    };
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
      path: `/v2/sandboxes/snapshots/${encodeURIComponent(rawSnapId)}${this.qs()}`,
      headers: { "Idempotency-Key": cx.key },
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      const body =
        res.body.byteLength > 0
          ? parseUpstreamJson<unknown>(res, {
              provider: "vercel",
              action: "retire",
              resource: ref.capture,
              isWrite: true,
            })
          : { id: ref.capture };
      return { action: "retire", capture: ref.capture, resource, repeated: res.header("idempotent-replayed") === "true", native: body as JsonValue };
    }
    throw mapUpstreamHttpError(res, {
      provider: "vercel",
      action: "retire",
      resource: ref.capture,
      isWrite: true,
      bytesSent: true,
    });
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const opKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<VercelInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(opKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Vercel operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Vercel holds no command replay record under key ${cx.key}`);
      if (!opRes.found && opRes.revision !== undefined) return FoundResult.absent(`Vercel at revision ${opRes.revision} holds no write under key ${cx.key}`);
      return await defaultLookupByAttempt(this, cx, attempted, { instanceId: this.instanceId });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`Vercel refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Vercel refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }
    switch (attempted.verb) {
      case "allocate": {
        const d = op.response as { sandbox: VercelSandboxRecord; routes?: VercelRoute[] };
        return FoundResult.completedAllocated({ action: "create", resource: sandboxToResource(d.sandbox, this.defaultMemMiB, d.routes?.[0]?.url), repeated: true, native: d as unknown as JsonValue });
      }
      case "delete": {
        const sb = op.response as VercelSandboxRecord;
        return FoundResult.completedAllocated({ action: "delete", resource: sandboxToResource(sb, this.defaultMemMiB), repeated: true, native: sb as unknown as JsonValue });
      }
      case "start":
      case "stop": {
        const d = op.response as { sandbox: VercelSandboxRecord; changed: boolean };
        return FoundResult.completedMoved({ action: attempted.verb, resource: sandboxToResource(d.sandbox, this.defaultMemMiB), changed: d.changed, repeated: true, native: d as unknown as JsonValue });
      }
      case "capture": {
        const d = op.response as { capture: string; sandbox: VercelSandboxRecord };
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: d.capture.includes("::") ? d.capture : scopeCapture(this.instanceId, d.capture),
          resource: sandboxToResource(d.sandbox, this.defaultMemMiB),
          repeated: true,
          native: d as unknown as JsonValue,
        });
      }
      case "restore": {
        const d = op.response as { sandbox: VercelSandboxRecord; routes?: VercelRoute[] };
        return FoundResult.completedCaptured({ action: "restore", capture: attempted.request.capture, resource: sandboxToResource(d.sandbox, this.defaultMemMiB, d.routes?.[0]?.url), repeated: true, native: d as unknown as JsonValue });
      }
      case "retire":
        return FoundResult.completedCaptured({ action: "retire", capture: attempted.request.capture, resource: this.fallbackResource(attempted.request.resource), repeated: true, native: op.response as JsonValue });
      case "run":
        return FoundResult.unknown(`Vercel command under key ${cx.key} is not replayed from lookup`);
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let runningCount = 0;
    let snapCount = 0;
    let observedRegion: string | undefined;
    try {
      const { all } = await this.listSandboxes(cx.signal);
      runningCount = all.filter((s) => mapVercelState(s.status).kind === "running").length;
      observedRegion = all.find((s) => s.region)?.region;
      const snapRes = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/v2/sandboxes/snapshots${this.qs({ project: this.config.project_id })}`,
        signal: cx.signal,
      });
      if (snapRes.status === 200) {
        const snaps =
          parseUpstreamJson<{ snapshots?: VercelSnapshotRecord[] }>(snapRes, {
            provider: "vercel",
            action: "inventory",
            isWrite: false,
          }).snapshots ?? [];
        snapCount = snaps.filter((s) => s.status !== "deleted").length;
      }
    } catch {
      // Static rate card fallback.
    }

    const allTiers: PriceTier[] = VERCEL_TIERS.map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: t.active_rate,
      stopped_usd_per_day: 0.0027,
      available: true,
    }));
    const pinned = this.config.vcpus ? allTiers.filter((t) => t.vcpu === this.config.vcpus) : allTiers;
    const notesParts: string[] = [];
    if (this.config.runtime) notesParts.push(`from ${this.config.runtime}`);
    if (this.config.timeout_ms) notesParts.push(`ttl ${Math.round(this.config.timeout_ms / 60_000)}m`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "vercel" });
    if (bench) notesParts.push(bench);
    notesParts.push("Vercel active-CPU billing ($0.128/active vCPU-h, idle CPU $0; $0.0212/GiB-h RAM; $0.08/GB-mo snapshots)");

    const region = this.config.region?.trim() || observedRegion || "iad1";
    return {
      currency: "USD",
      billing_model: "payg",
      source: "provider_default",
      as_of: "2026-11-25",
      observed_at: cx.clock.now().toISOString(),
      tiers: pinned.length > 0 ? pinned : allTiers,
      data_locality: { region, residency: inferResidencyFromRegion(region) ?? "us", jurisdiction: "us_entity" },
      quotas: {
        active_sandboxes: { used: runningCount, limit: 100, remaining: Math.max(0, 100 - runningCount) },
        saved_snapshots: { used: snapCount, limit: 100, remaining: Math.max(0, 100 - snapCount) },
        can_start: true,
      },
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listSandboxes(cx.signal);
    const found = owned.find((sb) => sb.name === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no sandbox ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    let routes: VercelRoute[] = found.routes ?? this.routesByName.get(found.name) ?? [];
    if (routes.length === 0 && found.currentSessionId) {
      const sessRes = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/v2/sandboxes/sessions/${encodeURIComponent(found.currentSessionId)}${this.qs()}`,
        signal: cx.signal,
      });
      if (sessRes.status === 200) {
        const data = parseUpstreamJson<{ session?: VercelSession; routes?: VercelRoute[] } & Partial<VercelSession>>(sessRes, {
          provider: "vercel",
          action: "preview",
          resource: machine,
          isWrite: false,
        });
        routes = data.routes ?? data.session?.routes ?? [];
        if (routes.length > 0) this.routesByName.set(found.name, routes);
      }
    }
    const match = routes.find((r) => r.port === port) ?? routes[0];
    if (!match?.url) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Vercel sandbox ${machine} has no exposed route for port ${port} (configure expose_ports in forge.yaml)`)
        .withAction("preview")
        .withResource(machine);
    }
    return { url: match.url.replace(/\/+$/, ""), token_protected: false };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `vercel has no readiness step ${step}`);
    }
    try {
      const { all } = await this.listSandboxes();
      return { holds: true, detail: `Vercel Sandbox API reachable (${all.length} sandboxes in project)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set VERCEL_TOKEN in ~/.config/somewhere/secrets.env and verify team_id/project_id in forge.yaml.",
      };
    }
  }
}

export function createVercelProvider(options?: { base?: string }): ComputeProviderApp<VercelConfig, VercelInstance> {
  const base = (options?.base ?? DEFAULT_VERCEL_BASE).replace(/\/+$/, "");
  return defineComputeProvider<VercelConfig, VercelInstance>({
    kind: "vercel",
    package: { bundle: "sw-kind-vercel", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      required: ["team_id", "project_id"],
      properties: {
        team_id: { type: "string", minLength: 1 },
        project_id: { type: "string", minLength: 1 },
        runtime: { type: "string", minLength: 1 },
        region: { type: "string", minLength: 1 },
        vcpus: { type: "integer", enum: [1, 2, 4, 8] },
        timeout_ms: { type: "integer", minimum: 10000, maximum: 86400000 },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 } },
        max_memory_mib: { type: "integer", minimum: 1024, maximum: 65536 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 16384, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DESTINATION, base, account: "VERCEL_TOKEN", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new VercelInstance(setup.instance, config, setup.net);
    },
  });
}
