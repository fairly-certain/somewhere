/**
 * Forge compute provider for InstaBox (`api.instabox.sh`) Linux sandboxes.
 *
 * All outbound traffic travels through `forge-broker` over one static HTTPS
 * destination (`X-API-Key: <INSTABOX_API_KEY>` added by the broker).
 *
 * InstaBox changes (create, start, stop, suspend, resume, delete, restore) are
 * asynchronous: each answers `202` with an Operation that this provider polls
 * with `GET /v1/operations/{id}?wait=25s` until it is `succeeded` or `failed`.
 * Every mutating call carries `Idempotency-Key` (kept 7 days by InstaBox), and
 * deletes carry `X-Confirm-Delete` set to the exact machine or snapshot ID.
 *
 * The account's machine cap comes from `GET /v1/usage` (`limits.maxMachines`):
 * a Free workspace may hold exactly one machine in any state, so `allocate`
 * refuses before calling InstaBox when the cap is already reached.
 */
import { createHash } from "node:crypto";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  defaultLookupByAttempt,
  defineComputeProvider,
  SW_META_ATTEMPT,
  FoundResult,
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

export const DEFAULT_INSTABOX_API_BASE = "https://api.instabox.sh";

const DEST_API = "instabox-api";
const NAME_META = "sw.name";
/** InstaBox runs exec as the guest user with HOME at `/data/home`. */
const GUEST_HOME = "/data/home";
/** `POST /v1/machines/{id}/exec` accepts `timeoutSeconds` 1-600. */
export const EXEC_MAX_SECONDS = 600;
/** `ExecRequest.stdin` carries at most 1 MiB of UTF-8. */
export const STDIN_MAX_BYTES = 1024 * 1024;
/** Raw bytes per staged chunk: base64 of 512 KiB is 683 KiB, under the 1 MiB stdin cap. */
export const STAGE_STDIN_CHUNK_BYTES = 512 * 1024;
const OPERATION_WAIT = "25s";
const DEFAULT_OPERATION_DEADLINE_MS = 10 * 60_000;
const SNAPSHOT_DEADLINE_MS = 15 * 60_000;
/** InstaBox machine names: 1-63 lowercase letters, digits or `-`, starting with a letter or digit. */
const NATIVE_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** USD unit prices from https://instabox.sh/docs/account/pricing (billed per second while running). */
export const INSTABOX_VCPU_HOUR_USD = 0.004;
export const INSTABOX_GIB_HOUR_USD = 0.00225;
export const INSTABOX_DISK_GIB_HOUR_USD = 0.00011;

export interface InstaboxConfig {
  /** Template to create from (`agent-browser` default; Free creates from agent-browser, android or omarchy only). */
  template?: string;
  /** Snapshot (`sn_...`) to create from instead of a template. */
  from?: string;
  vcpus?: number;
  memory_mib?: number;
  disk_gib?: number;
  /** Idle seconds before InstaBox pauses a running machine (Free is fixed at 1800). */
  auto_suspend_seconds?: number;
  /** Ports the preview publishes; the first one is the default preview port. */
  expose_ports?: number[];
  /** `private` (default) protects the preview URL with a bearer token Forge injects; `public` does not. */
  preview_access?: "private" | "public";
  /** Upper bound on machines this instance may hold; the account limit from `/v1/usage` still applies. */
  max_machines?: number;
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

export interface InstaboxError {
  code?: string;
  message?: string;
  reason?: string;
  retryable?: boolean;
  operationId?: string | null;
  retryAfterSeconds?: number;
}

export interface InstaboxMachine {
  id: string;
  name: string;
  state: string;
  desiredState?: string;
  revision?: number;
  operationId?: string | null;
  spec?: { vcpus?: number; memMiB?: number; persistentDiskGiB?: number };
  template?: { id?: string; version?: string };
  snapshot?: { id?: string };
  metadata?: Record<string, string>;
  free?: boolean;
  createdAt?: string;
  updatedAt?: string;
  autoSuspendedAt?: string;
  lastError?: InstaboxError | null;
  runtime?: { ready?: boolean; hostUnreachable?: boolean };
}

export interface InstaboxOperation {
  id: string;
  machineId: string;
  type: string;
  state: "queued" | "running" | "succeeded" | "failed";
  phase?: string;
  error: InstaboxError | null;
  machine?: InstaboxMachine;
}

export interface InstaboxSnapshot {
  id: string;
  name: string;
  status: "pending" | "ready" | "failed" | string;
  sourceMachineId?: string;
  error?: string;
}

export interface InstaboxExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  signal?: string;
  timedOut: boolean;
  truncated: boolean;
}

interface InstaboxUsage {
  machines?: number;
  snapshots?: number;
  limits?: {
    maxMachines?: number;
    maxSnapshots?: number;
    machineSpec?: { vcpus?: number; memMiB?: number; persistentDiskGiB?: number };
    machineSpecs?: Array<{ vcpus?: number; memMiB?: number; persistentDiskGiB?: number }>;
  };
  org?: { id?: string; tier?: string };
}

interface PublicPort {
  port: number;
  url: string;
  access: "public" | "private";
  token?: string;
}

/** Maps an InstaBox machine state to a Forge machine state. */
export function mapInstaboxState(raw?: string, lastError?: InstaboxError | null): MachineState {
  switch ((raw ?? "").toLowerCase()) {
    case "running":
      return State.running();
    case "stopped":
    case "suspended":
      return State.stopped();
    case "error":
      return State.broken(lastError?.message ?? "error");
    case "deleted":
      return State.broken("deleted");
    default:
      return State.moving(raw || "creating");
  }
}

/** Deterministic snapshot name for a capture attempt key (unique, 1-128 chars, starts with a letter). */
export function snapshotNameForKey(instanceId: string, key: string): string {
  return `forge-${createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 32)}`;
}

/** Returns the InstaBox-native name for a Forge name, or undefined when InstaBox must generate one. */
export function nativeName(forgeName: string): string | undefined {
  return NATIVE_NAME.test(forgeName) ? forgeName : undefined;
}

function machineForgeName(m: InstaboxMachine): string {
  return m.metadata?.[NAME_META] ?? m.name ?? m.id;
}

function machineToResource(m: InstaboxMachine): Resource {
  const meta = m.metadata && Object.keys(m.metadata).length > 0 ? { ...m.metadata } : undefined;
  return {
    id: m.id,
    name: machineForgeName(m),
    external_id: m.id,
    generation: 1,
    state: mapInstaboxState(m.state, m.lastError),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: m.spec?.memMiB ?? 8192,
    actions: ["start", "stop"],
    ...(m.autoSuspendedAt ? { idle_since: m.autoSuspendedAt } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

function nativeMachine(m: InstaboxMachine): JsonValue {
  return {
    id: m.id,
    name: m.name,
    state: m.state,
    ...(m.revision !== undefined ? { revision: m.revision } : {}),
    ...(m.spec ? { spec: m.spec as unknown as JsonValue } : {}),
    ...(m.template?.id ? { template: m.template.id } : {}),
    ...(m.free !== undefined ? { free: m.free } : {}),
  };
}

function errorBody(res: HttpResponse): InstaboxError {
  try {
    const b = JSON.parse(res.text()) as { error?: InstaboxError };
    if (b?.error) return b.error;
  } catch {
    // Non-JSON body.
  }
  return { message: res.text() || `HTTP ${res.status}` };
}

function describeError(res: HttpResponse): string {
  const e = errorBody(res);
  const code = e.code ? `${e.code}: ` : "";
  const reason = e.reason ? ` (${e.reason})` : "";
  return `${code}${e.message ?? `HTTP ${res.status}`}${reason}`;
}

async function orUnknown<T>(action: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof Refusal || err instanceof OutcomeUnknown || err instanceof ProviderFailure) throw err;
    throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
  }
}

function isUtf8(bytes: Uint8Array): boolean {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return true;
  } catch {
    return false;
  }
}

class InstaboxInstance implements ComputeInstance {
  private readonly portTokens = new Map<string, string>();

  constructor(
    private readonly instanceId: string,
    private readonly config: InstaboxConfig,
    private readonly net: Net,
    private readonly apiBase: string,
    private readonly operationPollMs: number,
  ) {}

  // ---- HTTP plumbing -------------------------------------------------------

  private async api(
    action: string,
    opts: { method: string; path: string; json?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_API, { timeoutMs: 30_000, ...opts });
      if (res.status === 401) {
        throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, `InstaBox rejected INSTABOX_API_KEY: ${describeError(res)}`).withAction(action);
      }
      return res;
    });
  }

  /** Maps non-2xx responses on mutating writes to typed Refusal / OutcomeUnknown / ProviderFailure. */
  private refuse(action: string, resource: string, res: HttpResponse): never {
    const e = errorBody(res);
    const detail = `${action} ${resource} failed (${res.status}): ${describeError(res)}`;
    if (res.status >= 500) {
      throw mapUpstreamHttpError(res, {
        provider: "instabox",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    if (res.status === 404) throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, detail).withAction(action).withResource(resource);
    if (res.status === 409 && e.code === "idempotency_conflict") {
      throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, detail).withAction(action).withResource(resource);
    }
    if (res.status === 403 && e.code === "missing_scope") {
      throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `${detail}; give the API key machines:write, machines:delete and images:write`)
        .withAction(action)
        .withResource(resource);
    }
    if (res.status === 400 || res.status === 403) {
      throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, detail).withAction(action).withResource(resource);
    }
    if (res.status === 429) {
      throw mapUpstreamHttpError(res, {
        provider: "instabox",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, detail).withAction(action).withResource(resource);
  }

  private parseOperationBody(res: HttpResponse, action: string, resource: string): InstaboxOperation {
    const op = parseUpstreamJson<InstaboxOperation>(res, {
      provider: "instabox",
      action,
      resource,
      isWrite: true,
    });
    if (!op || typeof op !== "object" || typeof op.id !== "string" || typeof op.state !== "string") {
      throw invalidUpstreamEnvelope(res, "operation object with string id and state", {
        provider: "instabox",
        action,
        resource,
        isWrite: true,
      });
    }
    return op;
  }

  /** Polls an accepted Operation until it succeeds or fails. */
  private async waitOperation(action: string, resource: string, op: InstaboxOperation, signal?: AbortSignal, deadlineMs = DEFAULT_OPERATION_DEADLINE_MS): Promise<InstaboxOperation> {
    const until = Date.now() + deadlineMs;
    let cur = op;
    while (cur.state !== "succeeded" && cur.state !== "failed") {
      if (Date.now() > until) {
        throw new OutcomeUnknown(action, `InstaBox operation ${cur.id} still ${cur.state} (${cur.phase ?? "no phase"}) after ${Math.round(deadlineMs / 1000)}s`);
      }
      const res = await this.api(action, {
        method: "GET",
        path: `/v1/operations/${encodeURIComponent(cur.id)}?wait=${OPERATION_WAIT}`,
        timeoutMs: 40_000,
        signal,
      });
      if (res.status !== 200) throw new OutcomeUnknown(action, `reading operation ${cur.id}: ${describeError(res)}`);
      cur = this.parseOperationBody(res, action, resource);
      if (cur.state !== "succeeded" && cur.state !== "failed" && this.operationPollMs > 0) {
        await sleepAbortable(this.operationPollMs, signal);
      }
    }
    if (cur.state === "failed") {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `InstaBox ${cur.type} of ${resource} failed: ${cur.error?.code ?? ""} ${cur.error?.message ?? "no detail"}`.trim())
        .withAction(action)
        .withResource(resource);
    }
    return cur;
  }

  private async getMachine(
    id: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<InstaboxMachine | undefined> {
    const res = await this.api(opts?.action ?? "inventory", { method: "GET", path: `/v1/machines/${encodeURIComponent(id)}`, signal });
    if (res.status === 404) return undefined;
    if (res.status !== 200) throw new Error(`GET machine ${id}: ${describeError(res)}`);
    return parseUpstreamJson<InstaboxMachine>(res, {
      provider: "instabox",
      action: opts?.action ?? "inventory",
      resource: id,
      isWrite: opts?.isWrite ?? false,
    });
  }

  /** Lists every machine of the workspace (all pages) and the ones this instance owns. */
  private async listMachines(signal?: AbortSignal): Promise<{ all: InstaboxMachine[]; owned: InstaboxMachine[] }> {
    const all: InstaboxMachine[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < 100; page++) {
      const q: string = cursor ? `?limit=100&cursor=${encodeURIComponent(cursor)}` : "?limit=100";
      const res = await this.api("inventory", { method: "GET", path: `/v1/machines${q}`, signal });
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res, { provider: "instabox", action: "inventory", isWrite: false });
      }
      const parsed = parseUpstreamJson<unknown>(res, {
        provider: "instabox",
        action: "inventory",
        isWrite: false,
      });
      if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as { machines?: unknown }).machines)) {
        throw invalidUpstreamEnvelope(res, "{ machines: [...] }", {
          provider: "instabox",
          action: "inventory",
          isWrite: false,
        });
      }
      const body = parsed as { machines: InstaboxMachine[]; nextCursor?: string | null };
      all.push(...body.machines.filter((m) => m.state !== "deleted"));
      cursor = body.nextCursor ?? null;
      if (!cursor) break;
    }
    const owned = all.filter((m) =>
      isOwnedMachine({ name: machineForgeName(m), id: m.id, metadata: m.metadata }, { instanceId: this.instanceId, requireManagedLabel: false }),
    );
    return { all, owned };
  }

  private async usage(signal?: AbortSignal): Promise<InstaboxUsage | undefined> {
    const res = await this.api("economics", { method: "GET", path: "/v1/usage", signal });
    return res.status === 200
      ? parseUpstreamJson<InstaboxUsage>(res, { provider: "instabox", action: "inventory", isWrite: false })
      : undefined;
  }

  private machineCap(usage?: InstaboxUsage): number | undefined {
    const account = usage?.limits?.maxMachines;
    const local = this.config.max_machines;
    const accountCap = account !== undefined && account > 0 ? account : undefined;
    if (accountCap !== undefined && local !== undefined) return Math.min(accountCap, local);
    return accountCap ?? local;
  }

  private findOwned(owned: InstaboxMachine[], name: string): InstaboxMachine | undefined {
    return owned.find((m) => machineForgeName(m) === name || m.id === name);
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

  private createBody(name: string, metadata: Record<string, string>, opts: { snapshotId?: string; ttlSeconds?: number; memoryMib?: number }): Record<string, unknown> {
    const native = nativeName(name);
    const snapshotId = opts.snapshotId ?? this.config.from;
    const memMiB = this.config.memory_mib ?? opts.memoryMib;
    return {
      ...(native ? { name: native } : {}),
      ...(snapshotId ? { snapshotId } : this.config.template ? { templateId: this.config.template } : {}),
      ...(this.config.vcpus !== undefined ? { vcpus: this.config.vcpus } : {}),
      ...(memMiB !== undefined && this.config.vcpus !== undefined ? { memMiB } : {}),
      ...(this.config.disk_gib !== undefined ? { persistentDiskGiB: this.config.disk_gib } : {}),
      ...(this.config.auto_suspend_seconds !== undefined ? { autoSuspendAfterSeconds: this.config.auto_suspend_seconds } : {}),
      ...(opts.ttlSeconds ? { archiveSeconds: Math.min(86_400, Math.max(60, Math.round(opts.ttlSeconds))) } : {}),
      metadata,
    };
  }

  /** Refuses before a create when the workspace already holds as many machines as its cap allows. */
  private async admitCapacity(action: string, name: string, all: InstaboxMachine[], signal?: AbortSignal): Promise<void> {
    const cap = this.machineCap(await this.usage(signal).catch(() => undefined));
    if (cap !== undefined && all.length >= cap) {
      const held = all.map((m) => `${m.name} (${m.state})`).join(", ");
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `InstaBox workspace holds ${all.length} of ${cap} allowed machines (${held}); delete one before creating ${name}`,
      )
        .withAction(action)
        .withResource(name);
    }
  }

  // ---- identity and inventory ----------------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const res = await this.net.http(DEST_API, { method: "GET", path: "/v1/me", timeoutMs: 10_000, signal: cx.signal });
      if (res.status === 200) {
        const orgId = parseUpstreamJson<{ orgId?: string; org?: { id?: string } }>(res, {
          provider: "instabox",
          action: "inventory",
          isWrite: false,
        });
        const id = orgId.org?.id ?? orgId.orgId;
        if (id) return { kind: "instabox", accountId: id };
      }
    } catch {
      // Fall back to the endpoint host.
    }
    try {
      return { kind: "instabox", accountId: new URL(this.apiBase).host };
    } catch {
      return undefined;
    }
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned } = await this.listMachines(cx.signal);
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted ? owned.filter((m) => wanted.has(machineForgeName(m)) || wanted.has(m.id)) : owned;
      return { resources: filtered.map(machineToResource), coverage: [{ scope: "inventory", status: "checked", complete: true }] };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
      return {
        resources: [],
        coverage: [{ scope: "inventory", status: "unavailable", complete: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    }
  }

  // ---- allocate / delete ---------------------------------------------------

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `ib-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    const { all, owned } = await orUnknown("create", () => this.listMachines(cx.signal));
    const byKey = owned.find((m) => readForgeMeta(m.metadata, SW_META_ATTEMPT) === cx.key);
    if (byKey) {
      const existingName = machineForgeName(byKey);
      if (existingName !== name) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${name}`)
          .withAction("create")
          .withResource(name);
      }
      return { action: "create", resource: machineToResource(byKey), repeated: true, native: nativeMachine(byKey) };
    }
    const existing = this.findOwned(owned, name);
    if (existing) admitVerb("allocate", name, { kind: "listed", state: mapInstaboxState(existing.state) });
    await this.admitCapacity("create", name, all, cx.signal);

    const metadata = this.resolveMetadata(cx, name, request);
    const res = await this.api("create", {
      method: "POST",
      path: "/v1/machines",
      json: this.createBody(name, metadata, { ttlSeconds: cx.ttlSeconds, memoryMib: request.spec?.memory_mib }),
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 409 && errorBody(res).code !== "idempotency_conflict") {
      throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, describeError(res))
        .withAction("create")
        .withResource(name)
        .withConstraint(verbStartsFrom("allocate"));
    }
    if (res.status !== 202 && res.status !== 200 && res.status !== 201) this.refuse("create", name, res);
    const done = await this.waitOperation("create", name, this.parseOperationBody(res, "create", name), cx.signal);
    const machine = done.machine ?? (await this.getMachine(done.machineId, cx.signal, { isWrite: true, action: "create" }));
    if (!machine) throw new OutcomeUnknown("create", `InstaBox reported ${done.machineId} created but it is not readable`);
    machine.metadata = { ...metadata, ...(machine.metadata ?? {}) };
    return { action: "create", resource: machineToResource(machine), repeated: res.header("idempotent-replayed") === "true", native: nativeMachine(machine) };
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const { owned } = await orUnknown("delete", () => this.listMachines(cx.signal));
    const target = owned.find((m) => m.id === request.id || machineForgeName(m) === request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no InstaBox machine ${request.id}`).withAction("delete").withResource(request.id);
    }
    const name = machineForgeName(target);
    admitVerb("delete", name, { kind: "listed", state: mapInstaboxState(target.state) });
    if (request.generation !== 1) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${name} is at generation 1, not ${request.generation}`).withAction("delete").withResource(name);
    }
    const res = await this.api("delete", {
      method: "DELETE",
      path: `/v1/machines/${encodeURIComponent(target.id)}`,
      headers: { "Idempotency-Key": cx.key, "X-Confirm-Delete": target.id },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 204 || res.status === 200) {
      return { action: "delete", resource: machineToResource(target), repeated: false, native: nativeMachine(target) };
    }
    if (res.status !== 202) this.refuse("delete", name, res);
    await this.waitOperation("delete", name, this.parseOperationBody(res, "delete", name), cx.signal);
    this.forgetPorts(target.id);
    return {
      action: "delete",
      resource: machineToResource({ ...target, state: "deleted" }),
      repeated: res.header("idempotent-replayed") === "true",
      native: nativeMachine(target),
    };
  }

  // ---- lifecycle -----------------------------------------------------------

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const { owned } = await orUnknown(action, () => this.listMachines(cx.signal));
    const found = this.findOwned(owned, target.resource);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    const machine = found!;
    const cur = mapInstaboxState(machine.state, machine.lastError);
    admitVerb(action, target.resource, { kind: "listed", state: cur });
    if (target.generation !== undefined && target.generation !== 1) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation 1, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }
    const desired = action === "start" ? "running" : "stopped";
    if (cur.kind === desired) {
      return { action, resource: machineToResource(machine), changed: false, repeated: false, native: nativeMachine(machine) };
    }
    // Stop pauses (keeps memory and processes); start resumes a paused machine or boots a stopped one.
    const endpoint = action === "stop" ? "suspend" : machine.state === "suspended" ? "resume" : "start";
    const res = await this.api(action, {
      method: "POST",
      path: `/v1/machines/${encodeURIComponent(machine.id)}/${endpoint}`,
      json: {},
      headers: { "Idempotency-Key": `${cx.key}:${action}` },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status !== 202 && res.status !== 200) this.refuse(action, target.resource, res);
    const done = await this.waitOperation(action, target.resource, this.parseOperationBody(res, action, target.resource), cx.signal);
    const live =
      done.machine ??
      (await this.getMachine(machine.id, cx.signal, { isWrite: true, action })) ??
      { ...machine, state: action === "stop" ? "suspended" : "running" };
    live.metadata = { ...(machine.metadata ?? {}), ...(live.metadata ?? {}) };
    return { action, resource: machineToResource(live), changed: true, repeated: res.header("idempotent-replayed") === "true", native: nativeMachine(live) };
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  // ---- run -----------------------------------------------------------------

  private async exec(
    machine: InstaboxMachine,
    label: string,
    body: { cmd: string; stdin?: string; timeoutSeconds: number },
    signal?: AbortSignal,
  ): Promise<InstaboxExecResult | { notRunning: MachineState }> {
    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, {
        method: "POST",
        path: `/v1/machines/${encodeURIComponent(machine.id)}/exec`,
        json: { ...body, noHistory: false },
        headers: { "X-Instabox-Exec-Keepalive": "1" },
        timeoutMs: (body.timeoutSeconds + 30) * 1000,
        signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${label} timed out`).withAction("exec").withResource(label);
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, `InstaBox rejected INSTABOX_API_KEY: ${describeError(res)}`).withAction("exec");
    }
    if (res.status === 409 && errorBody(res).code === "machine_not_running") {
      const fresh = await this.getMachine(machine.id, signal).catch(() => undefined);
      return { notRunning: mapInstaboxState(fresh?.state ?? "stopped", fresh?.lastError) };
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `InstaBox lists no machine ${label}`).withAction("exec").withResource(label);
    }
    if (res.status !== 200) throw new OutcomeUnknown("exec", `InstaBox exec returned ${res.status}: ${describeError(res)}`);
    const parsed = parseUpstreamJson<Partial<InstaboxExecResult> & { exitCode?: unknown; signal?: unknown }>(res, {
      provider: "instabox",
      action: "exec",
      resource: label,
      isWrite: true,
    });
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw invalidUpstreamEnvelope(res, "exec result object", {
        provider: "instabox",
        action: "exec",
        resource: label,
        isWrite: true,
      });
    }
    const timedOut = Boolean(parsed.timedOut);
    const exitCode = timedOut
      ? -1
      : requireExitStatus(parsed.exitCode, "instabox /exec", { signal: parsed.signal });
    return {
      stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
      stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
      exitCode,
      ...(typeof parsed.signal === "string" ? { signal: parsed.signal } : {}),
      timedOut,
      truncated: Boolean(parsed.truncated),
    };
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const { owned } = await orUnknown("exec", () => this.listMachines(cx.signal));
    const machine = this.findOwned(owned, request.machine);
    if (!machine) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no InstaBox machine ${request.machine}`)
        .withAction("exec")
        .withResource(request.machine);
    }
    const state = mapInstaboxState(machine.state, machine.lastError);
    // An idle-paused machine wakes on exec; a machine paused or stopped by request does not.
    if (state.kind !== "running" && !(machine.state === "suspended" && machine.autoSuspendedAt)) return Ran.notRunning(state);

    const timeoutSeconds = Math.min(EXEC_MAX_SECONDS, Math.max(1, Math.ceil(request.timeoutMs / 1000)));
    const envPrefix =
      request.env && Object.keys(request.env).length > 0
        ? `env ${Object.entries(request.env).map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ")} `
        : "";
    const joined = `${envPrefix}${request.argv.map(shellQuote).join(" ")}`;
    let cmd = request.dir === "home" ? `cd "\${HOME:-${GUEST_HOME}}" && ${joined}` : `cd "\${HOME:-${GUEST_HOME}}/"${shellQuote(request.dir.under_home)} && ${joined}`;
    let stdin: string | undefined;

    const raw = request.stdin;
    if (raw && raw.byteLength > 0) {
      if (raw.byteLength <= STDIN_MAX_BYTES && isUtf8(raw)) {
        stdin = Buffer.from(raw).toString("utf8");
      } else if (Math.ceil(raw.byteLength / 3) * 4 <= STDIN_MAX_BYTES) {
        stdin = Buffer.from(raw).toString("base64");
        cmd = `base64 -d | { ${cmd}; }`;
      } else {
        const keyHash = createHash("sha256").update(`${this.instanceId}\0${cx.key}`).digest("hex").slice(0, 16);
        const tmpPath = `/data/tmp/forge-stdin-${keyHash}`;
        const wantSha = createHash("sha256").update(raw).digest("hex");
        for (let off = 0, part = 0; off < raw.byteLength; off += STAGE_STDIN_CHUNK_BYTES, part++) {
          const slice = raw.subarray(off, Math.min(raw.byteLength, off + STAGE_STDIN_CHUNK_BYTES));
          const staged = await this.exec(
            machine,
            request.machine,
            {
              cmd: `mkdir -p /data/tmp && base64 -d ${part === 0 ? ">" : ">>"} ${shellQuote(tmpPath)}`,
              stdin: Buffer.from(slice).toString("base64"),
              timeoutSeconds: 120,
            },
            cx.signal,
          );
          if ("notRunning" in staged) return Ran.notRunning(staged.notRunning);
          if (staged.exitCode !== 0) throw new OutcomeUnknown("exec", `staging stdin chunk ${part} failed (exit ${staged.exitCode}): ${staged.stderr}`);
        }
        cmd = `t=${shellQuote(tmpPath)}; got=$(sha256sum "$t" | awk '{print $1}'); if [ "$got" != '${wantSha}' ]; then rm -f "$t"; echo "forge-instabox: stdin checksum mismatch" >&2; exit 125; fi; { ${cmd}; } < "$t"; rc=$?; rm -f "$t"; exit $rc`;
      }
    }

    const ran = await this.exec(machine, request.machine, { cmd, ...(stdin !== undefined ? { stdin } : {}), timeoutSeconds }, cx.signal);
    if ("notRunning" in ran) return Ran.notRunning(ran.notRunning);
    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    if (ran.truncated) {
      output.truncated();
      await output.stderr("forge-instabox: InstaBox kept only the first 1 MiB of stdout and stderr\n");
    }
    if (ran.timedOut) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${request.machine} ran past ${timeoutSeconds}s`).withAction("exec").withResource(request.machine);
    }
    return Ran.exited(ran.exitCode);
  }

  // ---- capture / restore / retire -----------------------------------------

  private async listSnapshots(signal?: AbortSignal): Promise<InstaboxSnapshot[]> {
    const res = await this.api("checkpoint", { method: "GET", path: "/v1/snapshots", signal });
    if (res.status !== 200) throw new Error(`list snapshots: ${describeError(res)}`);
    const body = parseUpstreamJson<{ snapshots?: InstaboxSnapshot[] } | InstaboxSnapshot[]>(res, {
      provider: "instabox",
      action: "checkpoint",
      isWrite: false,
    });
    return Array.isArray(body) ? body : (body.snapshots ?? []);
  }

  private async waitSnapshot(name: string, snap: InstaboxSnapshot, signal?: AbortSignal): Promise<InstaboxSnapshot> {
    const until = Date.now() + SNAPSHOT_DEADLINE_MS;
    let cur = snap;
    while (cur.status === "pending") {
      if (Date.now() > until) throw new OutcomeUnknown("checkpoint", `InstaBox snapshot ${cur.id} still pending`);
      await sleepAbortable(Math.max(this.operationPollMs, 1), signal);
      const res = await this.api("checkpoint", { method: "GET", path: `/v1/snapshots/${encodeURIComponent(cur.id)}`, signal });
      if (res.status !== 200) throw new OutcomeUnknown("checkpoint", `reading snapshot ${cur.id}: ${describeError(res)}`);
      cur = parseUpstreamJson<InstaboxSnapshot>(res, {
        provider: "instabox",
        action: "checkpoint",
        resource: name,
        isWrite: true,
      });
    }
    if (cur.status !== "ready") {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `InstaBox snapshot of ${name} failed: ${cur.error ?? cur.status}`).withAction("checkpoint").withResource(name);
    }
    return cur;
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const { owned } = await orUnknown("checkpoint", () => this.listMachines(cx.signal));
    const found = this.findOwned(owned, target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    let machine = found!;
    admitVerb("capture", target.resource, { kind: "listed", state: mapInstaboxState(machine.state) });
    if (machine.state === "suspended") {
      // InstaBox cannot save or stop a paused machine: resume it, shut it down cleanly, then save.
      // The machine ends stopped (memory dropped), which is still Forge's `stopped`. The resume counts as a start.
      for (const [step, endpoint] of [["resume", "resume"], ["halt", "stop"]] as const) {
        const moved = await this.api("checkpoint", {
          method: "POST",
          path: `/v1/machines/${encodeURIComponent(machine.id)}/${endpoint}`,
          json: {},
          headers: { "Idempotency-Key": `${cx.key}:${step}` },
          timeoutMs: 60_000,
          signal: cx.signal,
        });
        if (moved.status !== 202 && moved.status !== 200) this.refuse("checkpoint", target.resource, moved);
        const done = await this.waitOperation("checkpoint", target.resource, this.parseOperationBody(moved, "checkpoint", target.resource), cx.signal);
        machine = { ...machine, ...(done.machine ?? {}), metadata: machine.metadata, state: endpoint === "stop" ? "stopped" : "running" };
      }
    }
    const res = await this.api("checkpoint", {
      method: "POST",
      path: `/v1/machines/${encodeURIComponent(machine.id)}/snapshots`,
      json: { name: snapshotNameForKey(this.instanceId, cx.key), description: `forge capture of ${target.resource}` },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status !== 200 && res.status !== 201 && res.status !== 202) this.refuse("checkpoint", target.resource, res);
    const snapBody = parseUpstreamJson<InstaboxSnapshot>(res, {
      provider: "instabox",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
    });
    const snap = await this.waitSnapshot(target.resource, snapBody, cx.signal);
    const capture = scopeCapture(this.instanceId, snap.id);
    return {
      action: "checkpoint",
      capture,
      resource: machineToResource(machine),
      repeated: res.header("idempotent-replayed") === "true",
      native: { capture, snapshot: snap.id, name: snap.name },
    };
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const { all, owned } = await orUnknown("restore", () => this.listMachines(cx.signal));

    if ("in_place" in request.into) {
      const name = request.into.in_place.resource;
      const existing = this.findOwned(owned, name);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapInstaboxState(existing.state) } : { kind: "unlisted" });
      if (request.into.in_place.generation !== 1) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${name} is at generation 1, not ${request.into.in_place.generation}`).withAction("restore").withResource(name);
      }
      const machine = existing!;
      const res = await this.api("restore", {
        method: "POST",
        path: `/v1/machines/${encodeURIComponent(machine.id)}/restore`,
        // Keep the machine in the state it had: a stopped machine stays stopped with the restored disks.
        json: { snapshotId, desiredState: mapInstaboxState(machine.state).kind === "running" ? "running" : "stopped" },
        headers: { "Idempotency-Key": cx.key },
        timeoutMs: 60_000,
        signal: cx.signal,
      });
      if (res.status !== 202 && res.status !== 200) this.refuse("restore", name, res);
      const done = await this.waitOperation("restore", name, this.parseOperationBody(res, "restore", name), cx.signal);
      const live = done.machine ?? (await this.getMachine(machine.id, cx.signal, { isWrite: true, action: "restore" })) ?? machine;
      live.metadata = { ...(machine.metadata ?? {}), ...(live.metadata ?? {}) };
      return { action: "restore", capture: request.capture, resource: machineToResource(live), repeated: res.header("idempotent-replayed") === "true", native: nativeMachine(live) };
    }

    const name = request.into.new.name;
    const byKey = owned.find((m) => readForgeMeta(m.metadata, SW_META_ATTEMPT) === cx.key);
    if (byKey) return { action: "restore", capture: request.capture, resource: machineToResource(byKey), repeated: true, native: nativeMachine(byKey) };
    const existing = this.findOwned(owned, name);
    admitRestoreInto(request.into, existing ? { kind: "listed", state: mapInstaboxState(existing.state) } : { kind: "unlisted" });
    await this.admitCapacity("restore", name, all, cx.signal);
    const metadata = this.resolveMetadata(cx, name);
    const res = await this.api("restore", {
      method: "POST",
      path: "/v1/machines",
      json: this.createBody(name, metadata, { snapshotId }),
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status !== 202 && res.status !== 200 && res.status !== 201) this.refuse("restore", name, res);
    const done = await this.waitOperation("restore", name, this.parseOperationBody(res, "restore", name), cx.signal);
    const machine = done.machine ?? (await this.getMachine(done.machineId, cx.signal, { isWrite: true, action: "restore" }));
    if (!machine) throw new OutcomeUnknown("restore", `InstaBox reported ${done.machineId} created but it is not readable`);
    machine.metadata = { ...metadata, ...(machine.metadata ?? {}) };
    return { action: "restore", capture: request.capture, resource: machineToResource(machine), repeated: res.header("idempotent-replayed") === "true", native: nativeMachine(machine) };
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const snapshotId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const resource: Resource = { id: ref.resource, name: ref.resource, generation: 1, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, actions: ["start", "stop"] };
    const res = await this.api("retire", {
      method: "DELETE",
      path: `/v1/snapshots/${encodeURIComponent(snapshotId)}`,
      headers: { "Idempotency-Key": cx.key, "X-Confirm-Delete": snapshotId },
      signal: cx.signal,
    });
    if (res.status === 204 || res.status === 200 || res.status === 202) {
      return { action: "retire", capture: ref.capture, resource, repeated: res.header("idempotent-replayed") === "true", native: { snapshot: snapshotId } };
    }
    this.refuse("retire", ref.capture, res);
  }

  // ---- crash-recovery lookup ----------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    switch (attempted.verb) {
      case "run":
        return FoundResult.unknown(`InstaBox exec is not idempotent; command under key ${cx.key} cannot be confirmed`);
      case "capture": {
        let snaps: InstaboxSnapshot[];
        try {
          snaps = await this.listSnapshots(cx.signal);
        } catch (err) {
          return FoundResult.unknown(`could not list InstaBox snapshots: ${err instanceof Error ? err.message : String(err)}`);
        }
        const snap = snaps.find((s) => s.name === snapshotNameForKey(this.instanceId, cx.key));
        if (!snap) return FoundResult.absent(`InstaBox lists no snapshot for capture key ${cx.key}`);
        if (snap.status === "pending") return FoundResult.pending(2000);
        if (snap.status !== "ready") return FoundResult.absent(`InstaBox snapshot ${snap.id} ended ${snap.status}`);
        const capture = scopeCapture(this.instanceId, snap.id);
        const name = attempted.request.resource;
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture,
          resource: { id: snap.sourceMachineId ?? name, name, generation: 1, state: State.running(), platform: { os: "linux", arch: "amd64" }, actions: ["start", "stop"] },
          repeated: true,
          native: { capture, snapshot: snap.id },
        });
      }
      case "retire": {
        let snapshotId: string;
        try {
          snapshotId = unscopeCaptureOrRefuse(this.instanceId, attempted.request.capture, "retire");
        } catch (err) {
          return FoundResult.unknown(err instanceof Error ? err.message : String(err));
        }
        const res = await this.net.http(DEST_API, { method: "GET", path: `/v1/snapshots/${encodeURIComponent(snapshotId)}`, signal: cx.signal }).catch(() => undefined);
        if (!res || (res.status !== 404 && res.status !== 200)) return FoundResult.unknown(`could not read InstaBox snapshot ${snapshotId}`);
        if (res.status === 200) return FoundResult.absent(`InstaBox snapshot ${snapshotId} still exists`);
        return FoundResult.completedCaptured({
          action: "retire",
          capture: attempted.request.capture,
          resource: { id: attempted.request.resource, name: attempted.request.resource, generation: 1, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, actions: [] },
          repeated: true,
          native: { snapshot: snapshotId },
        });
      }
      default:
        return defaultLookupByAttempt(this, cx, attempted, {
          instanceId: this.instanceId,
          matchAttempt: (r, key) => readForgeMeta(r.metadata, SW_META_ATTEMPT) === key,
        });
    }
  }

  // ---- economics, preview, readiness --------------------------------------

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let usage: InstaboxUsage | undefined;
    let all: InstaboxMachine[] = [];
    try {
      [usage, { all }] = await Promise.all([this.usage(cx.signal), this.listMachines(cx.signal)]);
    } catch {
      // Static rate card fallback.
    }
    const tier = usage?.org?.tier;
    const free = tier === "free";
    const specs = usage?.limits?.machineSpecs?.length ? usage.limits.machineSpecs : [{ vcpus: 4, memMiB: 8192 }];
    const tiers: PriceTier[] = specs.map((s) => {
      const vcpu = s.vcpus ?? 4;
      const mem = s.memMiB ?? 8192;
      const rate = free ? 0 : Number((vcpu * INSTABOX_VCPU_HOUR_USD + (mem / 1024) * INSTABOX_GIB_HOUR_USD).toFixed(4));
      const disk = s.persistentDiskGiB ?? 20;
      return {
        size: `${vcpu}vcpu-${Math.round(mem / 1024)}gb`,
        vcpu,
        memory_mib: mem,
        running_usd_per_hour: rate,
        stopped_usd_per_day: free ? 0 : Number((disk * INSTABOX_DISK_GIB_HOUR_USD * 24).toFixed(4)),
        available: true,
      };
    });
    const cap = this.machineCap(usage) ?? (free ? 1 : 500);
    const used = all.length || usage?.machines || 0;
    const notes: string[] = [];
    if (this.config.from) notes.push(`from ${this.config.from}`);
    else if (this.config.template) notes.push(`template ${this.config.template}`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "instabox" });
    if (bench) notes.push(bench);
    notes.push(
      free
        ? `InstaBox Free: ${cap} machine in any state, 4 vCPU / 8 GiB, never billed; pauses after 30 idle minutes`
        : `InstaBox ${tier ?? "paid"} ($${INSTABOX_VCPU_HOUR_USD}/vCPU-h + $${INSTABOX_GIB_HOUR_USD}/GiB-h; paused pays disk only)`,
    );
    return {
      currency: "USD",
      billing_model: free ? "included_pool" : "payg",
      source: usage ? "api" : "provider_default",
      as_of: "2026-11-28",
      observed_at: cx.clock.now().toISOString(),
      tiers,
      data_locality: { residency: "us", jurisdiction: "us_entity" },
      quotas: {
        active_sandboxes: { used, limit: cap, remaining: Math.max(0, cap - used) },
        ...(usage?.limits?.maxSnapshots ? { saved_snapshots: { used: usage.snapshots ?? 0, limit: usage.limits.maxSnapshots, remaining: Math.max(0, usage.limits.maxSnapshots - (usage.snapshots ?? 0)) } } : {}),
        can_start: used < cap,
        ...(used >= cap ? { start_blocked_reason: `InstaBox workspace holds ${used} of ${cap} allowed machines` } : {}),
      },
      ...(free ? { server_ttl_exempt: true } : {}),
      notes: notes.join(" · "),
    };
  }

  private forgetPorts(machineId: string): void {
    for (const k of [...this.portTokens.keys()]) if (k.startsWith(`${machineId}:`)) this.portTokens.delete(k);
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listMachines(cx.signal);
    const found = this.findOwned(owned, machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no InstaBox machine ${machine}`).withAction("preview").withResource(machine);
    }
    const access = this.config.preview_access ?? "private";
    const key = `${found.id}:${port}`;
    const listed = await this.api("preview", { method: "GET", path: `/v1/machines/${encodeURIComponent(found.id)}/ports`, signal: cx.signal });
    const current =
      listed.status === 200
        ? parseUpstreamJson<{ ports?: PublicPort[] }>(listed, {
            provider: "instabox",
            action: "preview",
            resource: machine,
            isWrite: false,
          }).ports?.find((p) => p.port === port)
        : undefined;
    let pub: PublicPort | undefined = current;
    const cached = this.portTokens.get(key);
    const needsPublish = !current || current.access !== access || (access === "private" && !cached);
    if (needsPublish) {
      const res = await this.api("preview", {
        method: "POST",
        path: `/v1/machines/${encodeURIComponent(found.id)}/ports`,
        json: { port, access, name: `forge-${port}`, ...(access === "private" && current?.access === "private" ? { rotateToken: true } : {}) },
        signal: cx.signal,
      });
      if (res.status !== 200 && res.status !== 201) this.refuse("preview", machine, res);
      pub = parseUpstreamJson<PublicPort>(res, {
        provider: "instabox",
        action: "preview",
        resource: machine,
        isWrite: true,
      });
      if (pub.token) this.portTokens.set(key, pub.token);
    }
    const token = access === "private" ? this.portTokens.get(key) : undefined;
    if (!pub?.url) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `InstaBox returned no URL for port ${port} of ${machine}`).withAction("preview").withResource(machine);
    }
    return {
      url: pub.url.replace(/\/+$/, ""),
      token_protected: Boolean(token),
      ...(token ? { headers: { Authorization: `Bearer ${token}` } } : {}),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `instabox has no readiness step ${step}`);
    try {
      const { all } = await this.listMachines();
      const cap = this.machineCap(await this.usage().catch(() => undefined));
      return { holds: true, detail: `InstaBox API reachable (${all.length}${cap !== undefined ? ` of ${cap}` : ""} machines held)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set INSTABOX_API_KEY in ~/.config/somewhere/secrets.env and verify https://api.instabox.sh reachability.",
      };
    }
  }
}

export function createInstaboxProvider(options?: { apiBase?: string; operationPollMs?: number }): ComputeProviderApp<InstaboxConfig, InstaboxInstance> {
  const apiBase = (options?.apiBase ?? DEFAULT_INSTABOX_API_BASE).replace(/\/+$/, "");
  const operationPollMs = options?.operationPollMs ?? 1000;
  return defineComputeProvider<InstaboxConfig, InstaboxInstance>({
    kind: "instabox",
    package: { bundle: "sw-kind-instabox", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        template: { type: "string", minLength: 1 },
        from: { type: "string", pattern: "^(sn|im)_[A-Za-z0-9]+$" },
        vcpus: { type: "integer", minimum: 1, maximum: 32 },
        memory_mib: { type: "integer", minimum: 1024, maximum: 65536 },
        disk_gib: { type: "integer", minimum: 1, maximum: 1024 },
        auto_suspend_seconds: { type: "integer", minimum: 0, maximum: 1800 },
        expose_ports: { type: "array", items: { type: "integer", minimum: 1024, maximum: 65535 } },
        preview_access: { type: "string", enum: ["private", "public"] },
        max_machines: { type: "integer", minimum: 1, maximum: 1000 },
        max_memory_mib: { type: "integer", minimum: 1024, maximum: 65536 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 8192, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DEST_API, base: apiBase, account: "INSTABOX_API_KEY", credential: { kind: "header", name: "X-API-Key" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new InstaboxInstance(setup.instance, config ?? {}, setup.net, apiBase, operationPollMs);
    },
  });
}
