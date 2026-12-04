/**
 * Forge compute provider for Google Compute Engine (GCE) using `@somewhere/provider-sdk`,
 * `gcp_bearer` broker authentication, deterministic UUIDv4 `requestId` idempotency,
 * and `ForgeAlchemyStateStore` for per-machine sub-resource tracking (VM + boot disk + snapshots).
 *
 * Truth for `lookup()` always lives in GCE's own zone/global operations and labeled
 * resources — never in local memory or state files.
 */
import {
  admitRestoreInto,
  admitVerb,
  defineComputeProvider,
  ForgeAlchemyStateStore,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  NetError,
  OutcomeUnknown,
  parseUpstreamJson,
  Reason,
  Refusal,
  State,
  verbStartsFrom,
  type Action,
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
  type PriceTier,
  type ProviderEconomics,
  type ReadContext,
  type ReadinessReading,
  type Resource,
  type RestoreRequest,
  type Standing,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_GCP_BASE = "https://compute.googleapis.com";
const DESTINATION = "gcp-compute";
const DEFAULT_MACHINE_TYPE = "e2-standard-4";
const DEFAULT_SOURCE_IMAGE = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64";
const DEFAULT_DISK_SIZE_GB = 50;
const DEFAULT_NETWORK = "global/networks/default";

const LABEL_MANAGED_BY = "managed-by";
const LABEL_INSTANCE = "forge-instance";
const LABEL_ATTEMPT = "forge-attempt-key";
const LABEL_GENERATION = "forge-generation";

export interface GcpConfig {
  project: string;
  zone: string;
  machine_type?: string;
  source_image?: string;
  disk_size_gb?: number;
  network?: string;
  subnetwork?: string;
  max_memory_mib?: number;
  state_dir?: string;
}

interface GceDisk {
  source?: string;
  deviceName?: string;
  boot?: boolean;
  autoDelete?: boolean;
}

interface GceNetworkInterface {
  networkIP?: string;
  accessConfigs?: Array<{ natIP?: string }>;
}

interface GceInstance {
  id: string;
  name: string;
  status: string;
  zone?: string;
  machineType?: string;
  labels?: Record<string, string>;
  labelFingerprint?: string;
  disks?: GceDisk[];
  networkInterfaces?: GceNetworkInterface[];
  metadata?: { items?: Array<{ key: string; value?: string }> };
  creationTimestamp?: string;
  lastStartTimestamp?: string;
  lastStopTimestamp?: string;
  /** Optional synthetic monotonic revision returned by GCE/mock servers. */
  generation?: number;
}

interface GceSnapshot {
  id: string;
  name: string;
  status?: string;
  sourceDisk?: string;
  labels?: Record<string, string>;
  creationTimestamp?: string;
}

interface GceOperation {
  id?: string;
  name: string;
  operationType: string;
  status: "PENDING" | "RUNNING" | "DONE";
  clientOperationId?: string;
  targetLink?: string;
  targetId?: string;
  httpErrorStatusCode?: number;
  httpErrorMessage?: string;
  error?: { errors?: Array<{ code?: string; message?: string }> };
  /** Extended metadata kept by GCE operation record when returning deleted/moved state. */
  forgeSnapshot?: Record<string, unknown>;
}

interface GceErrorBody {
  error?: {
    code?: number;
    message?: string;
    errors?: Array<{ reason?: string; message?: string }>;
  };
  reason?: string;
  message?: string;
}

/** Converts Forge's 32-hex AttemptKey into a deterministic RFC 4122 UUIDv4 for GCE `?requestId=`. */
export function attemptKeyToRequestId(key: string): string {
  const hex = key.toLowerCase().replace(/[^0-9a-f]/g, "").padEnd(32, "0").slice(0, 32);
  const p1 = hex.slice(0, 8);
  const p2 = hex.slice(8, 12);
  const p3 = "4" + hex.slice(13, 16);
  const variantNibble = (parseInt(hex.slice(16, 17), 16) & 0x3) | 0x8;
  const p4 = variantNibble.toString(16) + hex.slice(17, 20);
  const p5 = hex.slice(20, 32);
  return `${p1}-${p2}-${p3}-${p4}-${p5}`;
}

/** Sanitizes a string for GCE label values (`[a-z0-9_-]`, max 63 chars). */
export function sanitizeGceLabel(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "-")
    .slice(0, 63);
}

/** Sanitizes a machine name to a valid RFC 1035 GCE resource name. */
function normalizeGceName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/^-+/, "")
    .replace(/-+$/, "");
  const prefixed = /^[a-z]/.test(cleaned) ? cleaned : `m-${cleaned}`;
  return prefixed.slice(0, 63).replace(/-+$/, "") || "m-forge";
}

function mapGceStatus(status: string): MachineState {
  switch (status.toUpperCase()) {
    case "RUNNING":
      return State.running();
    case "TERMINATED":
    case "STOPPED":
      return State.stopped();
    case "SUSPENDED":
      return State.paused(status.toLowerCase());
    case "PROVISIONING":
    case "STAGING":
    case "STOPPING":
    case "SUSPENDING":
    case "REPAIRING":
      return State.moving(status.toLowerCase());
    default:
      return State.broken(status.toLowerCase());
  }
}

function instanceGeneration(inst: GceInstance): number {
  if (typeof inst.generation === "number" && Number.isFinite(inst.generation)) {
    return inst.generation;
  }
  const labelGen = inst.labels?.[LABEL_GENERATION];
  if (labelGen && /^\d+$/.test(labelGen)) {
    return Number(labelGen);
  }
  const ts = inst.lastStartTimestamp ?? inst.lastStopTimestamp ?? inst.creationTimestamp;
  if (ts) {
    const ms = Date.parse(ts);
    if (!Number.isNaN(ms)) return Math.floor(ms / 1000);
  }
  return 1;
}

function estimateMemoryMiB(machineType?: string): number {
  const short = machineType?.split("/").pop() ?? DEFAULT_MACHINE_TYPE;
  if (short.endsWith("-micro")) return 1024;
  if (short.endsWith("-small")) return 2048;
  if (short.endsWith("-medium")) return 4096;
  const match = /-standard-(\d+)$/.exec(short);
  if (match) return Number(match[1]) * 4096;
  return 16384;
}

function gceLogicalName(inst: GceInstance): string {
  const metaName = inst.metadata?.items?.find((item) => item.key === "forge-machine-name")?.value;
  return metaName || inst.name;
}

function gceInstanceToResource(inst: GceInstance): Resource {
  const res: Resource = {
    id: inst.id,
    name: gceLogicalName(inst),
    external_id: inst.id,
    generation: instanceGeneration(inst),
    state: mapGceStatus(inst.status),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: estimateMemoryMiB(inst.machineType),
    actions: ["start", "stop"],
  };
  const ip = inst.networkInterfaces?.[0]?.networkIP;
  if (ip) res.address = ip;
  return res;
}

function parseGceError(res: HttpResponse): { reason?: string; message: string } {
  try {
    const body = JSON.parse(res.text()) as GceErrorBody;
    const reason = body.error?.errors?.[0]?.reason ?? body.reason;
    const message = body.error?.message ?? body.message ?? `HTTP ${res.status}`;
    return { reason, message };
  } catch {
    return { message: res.text() || `HTTP ${res.status}` };
  }
}

function parseGceOperation(res: HttpResponse, action: Action, resource?: string): GceOperation {
  const op = parseUpstreamJson<GceOperation>(res, {
    provider: "gcp",
    action,
    resource,
    isWrite: true,
  });
  if (!op || typeof op !== "object" || typeof op.name !== "string" || typeof op.status !== "string") {
    throw invalidUpstreamEnvelope(res, "GCE operation object with string name and status", {
      provider: "gcp",
      action,
      resource,
      isWrite: true,
    });
  }
  return op;
}

function isReplayed(res: HttpResponse): boolean {
  return res.header("idempotent-replayed") === "true";
}

function resourceNameFromLink(link?: string): string {
  if (!link) return "";
  return link.split("/").pop() ?? "";
}

class GcpComputeInstance implements ComputeInstance {
  private readonly project: string;
  private readonly zone: string;
  private readonly machineType: string;
  private readonly configuredMachineType?: string;
  private readonly sourceImage: string;
  private readonly configuredSourceImage?: string;
  private readonly diskSizeGb: number;
  private readonly network: string;
  private readonly subnetwork?: string;
  private readonly instanceLabel: string;
  private readonly stateStore: ForgeAlchemyStateStore;

  constructor(
    private readonly instanceId: string,
    config: GcpConfig,
    private readonly net: Net,
  ) {
    this.project = config.project;
    this.zone = config.zone;
    this.configuredMachineType = config.machine_type;
    this.machineType = config.machine_type ?? DEFAULT_MACHINE_TYPE;
    this.configuredSourceImage = config.source_image;
    this.sourceImage = config.source_image ?? DEFAULT_SOURCE_IMAGE;
    this.diskSizeGb = config.disk_size_gb ?? DEFAULT_DISK_SIZE_GB;
    this.network = config.network ?? DEFAULT_NETWORK;
    this.subnetwork = config.subnetwork;
    this.instanceLabel = sanitizeGceLabel(instanceId);
    this.stateStore = new ForgeAlchemyStateStore({
      rootDir: config.state_dir ?? "./state",
      scope: `gcp/${this.instanceLabel}`,
    });
  }

  private zoneBase(): string {
    return `/compute/v1/projects/${encodeURIComponent(this.project)}/zones/${encodeURIComponent(this.zone)}`;
  }

  private globalBase(): string {
    return `/compute/v1/projects/${encodeURIComponent(this.project)}/global`;
  }

  private async listInstances(signal?: AbortSignal): Promise<{ revision: number; instances: GceInstance[] }> {
    const filter = encodeURIComponent(`labels.${LABEL_INSTANCE}=${this.instanceLabel}`);
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `${this.zoneBase()}/instances?filter=${filter}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "Google Compute Engine rejected the OAuth bearer token (401 unauthorized)",
      ).withAction("inventory");
    }
    if (res.status !== 200) {
      const err = parseGceError(res);
      throw new Error(err.message);
    }
    const payload = parseUpstreamJson<{ items?: GceInstance[]; etag?: string; revision?: number }>(res, {
      provider: "gcp",
      action: "inventory",
      isWrite: false,
    });
    const items = (payload.items ?? []).filter(
      (i) => i.labels?.[LABEL_INSTANCE] === this.instanceLabel,
    );
    return { revision: payload.revision ?? 0, instances: items };
  }

  private async listSnapshots(signal?: AbortSignal): Promise<{ revision: number; snapshots: GceSnapshot[] }> {
    const filter = encodeURIComponent(`labels.${LABEL_INSTANCE}=${this.instanceLabel}`);
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `${this.globalBase()}/snapshots?filter=${filter}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "Google Compute Engine rejected the OAuth bearer token (401 unauthorized)",
      );
    }
    if (res.status !== 200) {
      const err = parseGceError(res);
      throw new Error(err.message);
    }
    const payload = parseUpstreamJson<{ items?: GceSnapshot[]; revision?: number }>(res, {
      provider: "gcp",
      action: "inventory",
      isWrite: false,
    });
    const items = (payload.items ?? []).filter(
      (s) => s.labels?.[LABEL_INSTANCE] === this.instanceLabel,
    );
    return { revision: payload.revision ?? 0, snapshots: items };
  }

  private async findOperationByKey(
    key: string,
    scope: "zone" | "global",
    signal?: AbortSignal,
  ): Promise<{ found: true; op: GceOperation } | { found: false; revision?: number }> {
    const reqId = attemptKeyToRequestId(key);
    const filter = encodeURIComponent(`clientOperationId=${reqId}`);
    const base = scope === "zone" ? this.zoneBase() : this.globalBase();
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `${base}/operations?filter=${filter}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "Google Compute Engine rejected the OAuth bearer token (401 unauthorized)",
      );
    }
    if (res.status !== 200) {
      const err = parseGceError(res);
      throw new Error(err.message);
    }
    const payload = parseUpstreamJson<{ items?: GceOperation[]; revision?: number }>(res, {
      provider: "gcp",
      action: "inventory",
      isWrite: false,
    });
    const op = payload.items?.find((item) => item.clientOperationId === reqId);
    if (op) {
      return { found: true, op };
    }
    return { found: false, revision: payload.revision };
  }

  private async sendMutate(
    action: Action,
    key: string,
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<HttpResponse> {
    const reqId = attemptKeyToRequestId(key);
    const sep = path.includes("?") ? "&" : "?";
    const fullPath = `${path}${sep}requestId=${encodeURIComponent(reqId)}`;
    let res: HttpResponse;
    try {
      res = await this.net.http(DESTINATION, {
        method,
        path: fullPath,
        headers: { "Idempotency-Key": key },
        json: body,
        signal,
      });
    } catch (err) {
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "Google Compute Engine rejected the OAuth bearer token (401 unauthorized)",
      ).withAction(action);
    }
    if (res.status === 403) {
      const err = parseGceError(res);
      const reason =
        err.reason === "SW_ACCESS_NOT_GRANTED" || err.reason === "SW_ACCESS_EXPIRED"
          ? Reason.SW_PROVIDER_CREDENTIALS_EXPIRED
          : Reason.SW_PROVIDER_FAILED;
      throw new Refusal(reason, err.message).withAction(action);
    }
    if (res.status === 422 || (res.status === 400 && parseGceError(res).reason === "key_conflict")) {
      const err = parseGceError(res);
      throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, err.message).withAction(action);
    }
    if (res.status >= 500) {
      const err = parseGceError(res);
      throw new OutcomeUnknown(action, err.message);
    }
    return res;
  }

  private async waitOperation(
    action: Action,
    op: GceOperation,
    scope: "zone" | "global",
    signal?: AbortSignal,
  ): Promise<GceOperation> {
    let current = op;
    const base = scope === "zone" ? this.zoneBase() : this.globalBase();
    for (let attempt = 0; attempt < 60 && current.status !== "DONE"; attempt++) {
      let res: HttpResponse;
      try {
        res = await this.net.http(DESTINATION, {
          method: "POST",
          path: `${base}/operations/${encodeURIComponent(current.name)}/wait`,
          signal,
        });
      } catch (err) {
        throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
      }
      if (res.status !== 200) {
        const err = parseGceError(res);
        throw new OutcomeUnknown(action, `waiting for GCE operation ${current.name}: ${err.message}`);
      }
      current = parseGceOperation(res, action, current.name);
    }
    if (current.status !== "DONE") {
      throw new OutcomeUnknown(action, `GCE operation ${current.name} did not finish in time`);
    }
    if (current.error?.errors && current.error.errors.length > 0) {
      const first = current.error.errors[0]!;
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        first.message ?? `GCE operation ${current.name} failed (${first.code ?? "error"})`,
      ).withAction(action);
    }
    return current;
  }

  private async recordState(name: string, record: Record<string, unknown>): Promise<void> {
    try {
      await this.stateStore.set(name, { id: name, ...record });
    } catch {
      // StateStore is an index for sub-resource bookkeeping; never fail a committed GCE op.
    }
  }

  private async deleteState(name: string): Promise<void> {
    try {
      await this.stateStore.delete(name);
    } catch {
      // Best-effort local index cleanup.
    }
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { instances } = await this.listInstances(cx.signal);
      const filtered =
        query.names.length > 0
          ? instances.filter((i) => query.names.includes(gceLogicalName(i)))
          : instances;
      return {
        resources: filtered.map(gceInstanceToResource),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) {
        throw err;
      }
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

  async allocate(cx: EffectContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const logicalName = request.name ?? `forge-${cx.key.slice(0, 12)}`;
    const name = normalizeGceName(logicalName);
    const labels: Record<string, string> = {
      [LABEL_MANAGED_BY]: "forge",
      [LABEL_INSTANCE]: this.instanceLabel,
      [LABEL_ATTEMPT]: cx.key,
    };
    if (request.purpose) {
      labels["forge-purpose"] = sanitizeGceLabel(request.purpose);
    }

    const diskParams: Record<string, unknown> = {
      diskName: name,
      diskSizeGb: String(this.diskSizeGb),
      sourceImage: request.spec.source ?? this.sourceImage,
      labels,
    };
    const networkInterface: Record<string, unknown> = { network: this.network };
    if (this.subnetwork) networkInterface.subnetwork = this.subnetwork;

    const body = {
      name,
      machineType: `zones/${this.zone}/machineTypes/${this.machineType}`,
      labels,
      startOnCreate: false,
      disks: [
        {
          boot: true,
          autoDelete: true,
          deviceName: name,
          initializeParams: diskParams,
        },
      ],
      networkInterfaces: [networkInterface],
      metadata: {
        items: [
          { key: "forge-instance", value: this.instanceId },
          { key: "forge-machine-name", value: logicalName },
          { key: "forge-attempt-key", value: cx.key },
        ],
      },
    };

    const res = await this.sendMutate(
      "create",
      cx.key,
      "POST",
      `${this.zoneBase()}/instances`,
      body,
      cx.signal,
    );
    if (res.status === 200 || res.status === 201) {
      const op = await this.waitOperation("create", parseGceOperation(res, "create", name), "zone", cx.signal);
      const replayed = isReplayed(res);
      let inst = op.forgeSnapshot?.instance as GceInstance | undefined;
      if (!inst) {
        const getRes = await this.net.http(DESTINATION, {
          method: "GET",
          path: `${this.zoneBase()}/instances/${encodeURIComponent(name)}`,
          signal: cx.signal,
        });
        if (getRes.status === 200) {
          inst = parseUpstreamJson<GceInstance>(getRes, {
            provider: "gcp",
            action: "create",
            resource: name,
            isWrite: true,
          });
        }
      }
      if (!inst) {
        throw new OutcomeUnknown("create", `instance ${name} not visible after GCE insert`);
      }
      await this.recordState(name, {
        status: "created",
        data: { id: inst.id, bootDisk: name, zone: this.zone, project: this.project },
      });
      return {
        action: "create",
        resource: gceInstanceToResource(inst),
        repeated: replayed,
        native: inst as unknown as JsonValue,
      };
    }

    const err = parseGceError(res);
    if (res.status === 409) {
      throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, err.message)
        .withAction("create")
        .withResource(name)
        .withConstraint(verbStartsFrom("allocate"));
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message)
      .withAction("create")
      .withResource(name);
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    try {
      const prev = await this.findOperationByKey(cx.key, "zone", cx.signal);
      if (prev.found && prev.op.status === "DONE" && !prev.op.httpErrorStatusCode) {
        if (prev.op.operationType !== "delete") {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `requestId for key ${cx.key} ran ${prev.op.operationType}, not delete`,
          )
            .withAction("delete")
            .withResource(request.id);
        }
        const inst = prev.op.forgeSnapshot?.instance as GceInstance | undefined;
        if (inst) {
          if (inst.id !== request.id) {
            throw new Refusal(
              Reason.SW_PROVIDER_KEY_CONFLICT,
              `key ${cx.key} deleted ${inst.id}, not ${request.id}`,
            )
              .withAction("delete")
              .withResource(request.id);
          }
          return {
            action: "delete",
            resource: gceInstanceToResource(inst),
            repeated: true,
            native: inst as unknown as JsonValue,
          };
        }
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("delete", err instanceof Error ? err.message : String(err));
    }

    let instances: GceInstance[];
    try {
      instances = (await this.listInstances(cx.signal)).instances;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("delete", err instanceof Error ? err.message : String(err));
    }
    const target = instances.find((i) => i.id === request.id);
    if (!target) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no GCE VM with ID ${request.id}`,
      )
        .withAction("delete")
        .withResource(request.id);
    }
    admitVerb("delete", target.name, { kind: "listed", state: mapGceStatus(target.status) });
    const currentGen = instanceGeneration(target);
    if (currentGen !== request.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.name} is at generation ${currentGen}, not ${request.generation}`,
      )
        .withAction("delete")
        .withResource(target.name);
    }

    const res = await this.sendMutate(
      "delete",
      cx.key,
      "DELETE",
      `${this.zoneBase()}/instances/${encodeURIComponent(target.name)}?generation=${request.generation}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const op = await this.waitOperation("delete", parseGceOperation(res, "delete", target.name), "zone", cx.signal);
      const deleted = (op.forgeSnapshot?.instance as GceInstance | undefined) ?? target;
      await this.deleteState(target.name);
      return {
        action: "delete",
        resource: gceInstanceToResource(deleted),
        repeated: isReplayed(res),
        native: deleted as unknown as JsonValue,
      };
    }
    const err = parseGceError(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
        .withAction("delete")
        .withResource(target.name);
    }
    if (res.status === 409 && err.reason === "generation_changed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, err.message)
        .withAction("delete")
        .withResource(target.name);
    }
    if (res.status === 409 && err.reason === "instance_running") {
      admitVerb("delete", target.name, { kind: "listed", state: State.running() });
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message)
      .withAction("delete")
      .withResource(target.name);
  }

  private async transition(
    action: LifecycleAction,
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    try {
      const prev = await this.findOperationByKey(cx.key, "zone", cx.signal);
      if (prev.found && prev.op.status === "DONE" && !prev.op.httpErrorStatusCode) {
        if (prev.op.operationType !== action) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `key ${cx.key} ran ${prev.op.operationType}, not ${action}`,
          )
            .withAction(action)
            .withResource(target.resource);
        }
        const snap = prev.op.forgeSnapshot as { instance?: GceInstance; changed?: boolean } | undefined;
        if (snap?.instance) {
          return {
            action,
            resource: gceInstanceToResource(snap.instance),
            changed: Boolean(snap.changed),
            repeated: true,
            native: snap as unknown as JsonValue,
          };
        }
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }

    let instances: GceInstance[];
    try {
      instances = (await this.listInstances(cx.signal)).instances;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }
    const found = instances.find(
      (i) => gceLogicalName(i) === target.resource || i.name === target.resource,
    );
    const standing: Standing = found
      ? { kind: "listed", state: mapGceStatus(found.status) }
      : { kind: "unlisted" };
    admitVerb(action, target.resource, standing);
    if (found && target.generation !== undefined && instanceGeneration(found) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${instanceGeneration(found)}, not ${target.generation}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }

    const res = await this.sendMutate(
      action,
      cx.key,
      "POST",
      `${this.zoneBase()}/instances/${encodeURIComponent(found!.name)}/${action}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const op = await this.waitOperation(action, parseGceOperation(res, action, target.resource), "zone", cx.signal);
      const snap = op.forgeSnapshot as { instance?: GceInstance; changed?: boolean } | undefined;
      let inst = snap?.instance;
      if (!inst) {
        const getRes = await this.net.http(DESTINATION, {
          method: "GET",
          path: `${this.zoneBase()}/instances/${encodeURIComponent(found!.name)}`,
          signal: cx.signal,
        });
        if (getRes.status === 200) {
          inst = parseUpstreamJson<GceInstance>(getRes, {
            provider: "gcp",
            action,
            resource: target.resource,
            isWrite: true,
          });
        }
      }
      if (!inst) {
        throw new OutcomeUnknown(action, `instance ${target.resource} not visible after ${action}`);
      }
      const prevRunning = mapGceStatus(found!.status).kind === "running";
      const changed = snap?.changed ?? (action === "start" ? !prevRunning : prevRunning);
      return {
        action,
        resource: gceInstanceToResource(inst),
        changed,
        repeated: isReplayed(res),
        native: (snap ?? { instance: inst, changed }) as unknown as JsonValue,
      };
    }
    const err = parseGceError(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
        .withAction(action)
        .withResource(target.resource);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message)
      .withAction(action)
      .withResource(target.resource);
  }

  async start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return await this.transition("start", cx, target);
  }

  async stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return await this.transition("stop", cx, target);
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    let instances: GceInstance[];
    try {
      instances = (await this.listInstances(cx.signal)).instances;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("checkpoint", err instanceof Error ? err.message : String(err));
    }
    const found = instances.find(
      (i) => gceLogicalName(i) === target.resource || i.name === target.resource,
    );
    const standing: Standing = found
      ? { kind: "listed", state: mapGceStatus(found.status) }
      : { kind: "unlisted" };
    admitVerb("capture", target.resource, standing);
    if (found && target.generation !== undefined && instanceGeneration(found) !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${instanceGeneration(found)}, not ${target.generation}`,
      )
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const bootDisk =
      resourceNameFromLink(found!.disks?.find((d) => d.boot)?.source) || found!.name;
    const snapName = `snap-${cx.key.slice(0, 16)}`;
    const res = await this.sendMutate(
      "checkpoint",
      cx.key,
      "POST",
      `${this.zoneBase()}/disks/${encodeURIComponent(bootDisk)}/createSnapshot`,
      {
        name: snapName,
        labels: {
          [LABEL_MANAGED_BY]: "forge",
          [LABEL_INSTANCE]: this.instanceLabel,
          [LABEL_ATTEMPT]: cx.key,
          "forge-source": sanitizeGceLabel(found!.name),
        },
      },
      cx.signal,
    );
    if (res.status === 200 || res.status === 201) {
      const op = await this.waitOperation("checkpoint", parseGceOperation(res, "checkpoint", target.resource), "zone", cx.signal);
      const snap = (op.forgeSnapshot?.snapshot as GceSnapshot | undefined) ?? {
        id: snapName,
        name: snapName,
        sourceDisk: bootDisk,
        labels: { [LABEL_INSTANCE]: this.instanceLabel, "forge-source": found!.name },
      };
      return {
        action: "checkpoint",
        capture: snap.name,
        resource: gceInstanceToResource(found!),
        repeated: isReplayed(res),
        native: snap as unknown as JsonValue,
      };
    }
    const err = parseGceError(res);
    if (res.status === 409 && err.reason === "instance_running") {
      admitVerb("capture", target.resource, { kind: "listed", state: State.running() });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
        .withAction("checkpoint")
        .withResource(target.resource);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message)
      .withAction("checkpoint")
      .withResource(target.resource);
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    try {
      const prev = await this.findOperationByKey(cx.key, "zone", cx.signal);
      if (prev.found && prev.op.status === "DONE" && !prev.op.httpErrorStatusCode) {
        if (prev.op.operationType !== "restore" && prev.op.operationType !== "insert") {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `key ${cx.key} ran ${prev.op.operationType}, not restore`,
          ).withAction("restore");
        }
        const inst = prev.op.forgeSnapshot?.instance as GceInstance | undefined;
        if (inst) {
          return {
            action: "restore",
            capture: request.capture,
            resource: gceInstanceToResource(inst),
            repeated: true,
            native: inst as unknown as JsonValue,
          };
        }
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("restore", err instanceof Error ? err.message : String(err));
    }

    let snapshots: GceSnapshot[];
    let instances: GceInstance[];
    try {
      snapshots = (await this.listSnapshots(cx.signal)).snapshots;
      instances = (await this.listInstances(cx.signal)).instances;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("restore", err instanceof Error ? err.message : String(err));
    }
    if (!snapshots.some((s) => s.name === request.capture)) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance holds no GCE snapshot ${request.capture}`,
      )
        .withAction("restore")
        .withResource(request.capture);
    }

    const sourceSnapshot = `projects/${this.project}/global/snapshots/${request.capture}`;

    if ("new" in request.into) {
      const logicalTarget = request.into.new.name;
      const targetName = normalizeGceName(logicalTarget);
      const existing = instances.find(
        (i) => gceLogicalName(i) === logicalTarget || i.name === targetName,
      );
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapGceStatus(existing.status) } : { kind: "unlisted" },
      );
      const labels: Record<string, string> = {
        [LABEL_MANAGED_BY]: "forge",
        [LABEL_INSTANCE]: this.instanceLabel,
        [LABEL_ATTEMPT]: cx.key,
      };
      const res = await this.sendMutate(
        "restore",
        cx.key,
        "POST",
        `${this.zoneBase()}/instances`,
        {
          name: targetName,
          machineType: `zones/${this.zone}/machineTypes/${this.machineType}`,
          labels,
          startOnCreate: false,
          disks: [
            {
              boot: true,
              autoDelete: true,
              deviceName: targetName,
              initializeParams: {
                diskName: targetName,
                diskSizeGb: String(this.diskSizeGb),
                sourceSnapshot,
                labels,
              },
            },
          ],
          networkInterfaces: [{ network: this.network }],
          metadata: {
            items: [
              { key: "forge-instance", value: this.instanceId },
              { key: "forge-machine-name", value: logicalTarget },
              { key: "forge-attempt-key", value: cx.key },
            ],
          },
        },
        cx.signal,
      );
      if (res.status === 200 || res.status === 201) {
        const op = await this.waitOperation("restore", parseGceOperation(res, "restore", targetName), "zone", cx.signal);
        let inst = op.forgeSnapshot?.instance as GceInstance | undefined;
        if (!inst) {
          const getRes = await this.net.http(DESTINATION, {
            method: "GET",
            path: `${this.zoneBase()}/instances/${encodeURIComponent(targetName)}`,
            signal: cx.signal,
          });
          if (getRes.status === 200) {
            inst = parseUpstreamJson<GceInstance>(getRes, {
              provider: "gcp",
              action: "restore",
              resource: targetName,
              isWrite: true,
            });
          }
        }
        if (!inst) {
          throw new OutcomeUnknown("restore", `restored instance ${targetName} not visible`);
        }
        await this.recordState(targetName, {
          status: "restored",
          data: { id: inst.id, bootDisk: targetName, fromSnapshot: request.capture },
        });
        return {
          action: "restore",
          capture: request.capture,
          resource: gceInstanceToResource(inst),
          repeated: isReplayed(res),
          native: inst as unknown as JsonValue,
        };
      }
      const err = parseGceError(res);
      if (res.status === 409) {
        throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, err.message)
          .withAction("restore")
          .withResource(targetName)
          .withConstraint(verbStartsFrom("restore"));
      }
      if (res.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
          .withAction("restore")
          .withResource(request.capture);
      }
      throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message).withAction("restore");
    }

    // Restore in place (swap boot disk from snapshot while preserving instance ID).
    const { resource: targetName, generation } = request.into.in_place;
    const existing = instances.find(
      (i) => gceLogicalName(i) === targetName || i.name === targetName,
    );
    admitRestoreInto(
      request.into,
      existing ? { kind: "listed", state: mapGceStatus(existing.status) } : { kind: "unlisted" },
    );
    if (existing && instanceGeneration(existing) !== generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${targetName} is at generation ${instanceGeneration(existing)}, not ${generation}`,
      )
        .withAction("restore")
        .withResource(targetName);
    }

    const res = await this.sendMutate(
      "restore",
      cx.key,
      "POST",
      `${this.zoneBase()}/instances/${encodeURIComponent(existing!.name)}/updateDisk`,
      {
        sourceSnapshot,
        generation,
        labels: { [LABEL_INSTANCE]: this.instanceLabel, [LABEL_ATTEMPT]: cx.key },
      },
      cx.signal,
    );
    if (res.status === 200 || res.status === 201) {
      const op = await this.waitOperation("restore", parseGceOperation(res, "restore", targetName), "zone", cx.signal);
      let inst = op.forgeSnapshot?.instance as GceInstance | undefined;
      if (!inst) {
        const getRes = await this.net.http(DESTINATION, {
          method: "GET",
          path: `${this.zoneBase()}/instances/${encodeURIComponent(existing!.name)}`,
          signal: cx.signal,
        });
        if (getRes.status === 200) {
          inst = parseUpstreamJson<GceInstance>(getRes, {
            provider: "gcp",
            action: "restore",
            resource: targetName,
            isWrite: true,
          });
        }
      }
      if (!inst) {
        throw new OutcomeUnknown("restore", `instance ${targetName} not visible after restore`);
      }
      await this.recordState(targetName, {
        status: "restored_in_place",
        data: { id: inst.id, fromSnapshot: request.capture, generation: instanceGeneration(inst) },
      });
      return {
        action: "restore",
        capture: request.capture,
        resource: gceInstanceToResource(inst),
        repeated: isReplayed(res),
        native: inst as unknown as JsonValue,
      };
    }
    const err = parseGceError(res);
    if (res.status === 409 && err.reason === "generation_changed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, err.message)
        .withAction("restore")
        .withResource(targetName);
    }
    if (res.status === 409 && err.reason === "instance_running") {
      admitRestoreInto(request.into, { kind: "listed", state: State.running() });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
        .withAction("restore")
        .withResource(targetName);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message).withAction("restore");
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const fallbackResource = async (): Promise<Resource> => {
      try {
        const { instances } = await this.listInstances(cx.signal);
        const found = instances.find((i) => i.name === ref.resource);
        if (found) return gceInstanceToResource(found);
      } catch {
        // Best-effort lookup if VM was already deleted.
      }
      return {
        id: ref.resource,
        name: ref.resource,
        generation: 0,
        state: State.stopped(),
        platform: { os: "linux", arch: "amd64" },
        memory_mib: estimateMemoryMiB(this.machineType),
        actions: ["start", "stop"],
      };
    };

    try {
      const prev = await this.findOperationByKey(cx.key, "global", cx.signal);
      if (prev.found && prev.op.status === "DONE" && !prev.op.httpErrorStatusCode) {
        if (prev.op.operationType !== "delete") {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `key ${cx.key} ran ${prev.op.operationType}, not delete`,
          )
            .withAction("retire")
            .withResource(ref.capture);
        }
        const snap = (prev.op.forgeSnapshot?.snapshot as GceSnapshot | undefined) ?? {
          id: ref.capture,
          name: ref.capture,
        };
        return {
          action: "retire",
          capture: snap.name,
          resource: await fallbackResource(),
          repeated: true,
          native: snap as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("retire", err instanceof Error ? err.message : String(err));
    }

    let snapshots: GceSnapshot[];
    try {
      snapshots = (await this.listSnapshots(cx.signal)).snapshots;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("retire", err instanceof Error ? err.message : String(err));
    }
    if (!snapshots.some((s) => s.name === ref.capture)) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance holds no GCE snapshot ${ref.capture}`,
      )
        .withAction("retire")
        .withResource(ref.capture);
    }

    const res = await this.sendMutate(
      "retire",
      cx.key,
      "DELETE",
      `${this.globalBase()}/snapshots/${encodeURIComponent(ref.capture)}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const op = await this.waitOperation("retire", parseGceOperation(res, "retire", ref.capture), "global", cx.signal);
      const snap = (op.forgeSnapshot?.snapshot as GceSnapshot | undefined) ?? {
        id: ref.capture,
        name: ref.capture,
      };
      return {
        action: "retire",
        capture: snap.name,
        resource: await fallbackResource(),
        repeated: isReplayed(res),
        native: snap as unknown as JsonValue,
      };
    }
    const err = parseGceError(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, err.message)
        .withAction("retire")
        .withResource(ref.capture);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, err.message)
      .withAction("retire")
      .withResource(ref.capture);
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const scope = attempted.verb === "retire" ? "global" : "zone";
    let result: { found: true; op: GceOperation } | { found: false; revision?: number };
    try {
      result = await this.findOperationByKey(cx.key, scope, cx.signal);
    } catch (err) {
      return FoundResult.unknown(
        `could not read GCE ${scope} operations for key ${cx.key}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (!result.found) {
      return FoundResult.absent(
        `GCE ${this.project}/${this.zone} at revision ${result.revision ?? 0} holds no operation for clientOperationId ${attemptKeyToRequestId(cx.key)}`,
      );
    }

    const op = result.op;
    if (op.status !== "DONE") {
      return FoundResult.pending(2000);
    }
    if ((op.httpErrorStatusCode && op.httpErrorStatusCode >= 400) || (op.error?.errors && op.error.errors.length > 0)) {
      return FoundResult.absent(
        `GCE operation ${op.name} (${op.operationType}) failed with HTTP ${op.httpErrorStatusCode ?? 400} under key ${cx.key}`,
      );
    }

    switch (attempted.verb) {
      case "allocate": {
        const inst = op.forgeSnapshot?.instance as GceInstance | undefined;
        if (!inst) return FoundResult.unknown(`GCE insert operation ${op.name} lacks instance details`);
        return FoundResult.completedAllocated({
          action: "create",
          resource: gceInstanceToResource(inst),
          repeated: true,
          native: inst as unknown as JsonValue,
        });
      }
      case "delete": {
        const inst = op.forgeSnapshot?.instance as GceInstance | undefined;
        if (!inst) return FoundResult.unknown(`GCE delete operation ${op.name} lacks instance details`);
        return FoundResult.completedAllocated({
          action: "delete",
          resource: gceInstanceToResource(inst),
          repeated: true,
          native: inst as unknown as JsonValue,
        });
      }
      case "start":
      case "stop": {
        const snap = op.forgeSnapshot as { instance?: GceInstance; changed?: boolean } | undefined;
        if (!snap?.instance) return FoundResult.unknown(`GCE ${attempted.verb} operation ${op.name} lacks instance`);
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: gceInstanceToResource(snap.instance),
          changed: Boolean(snap.changed),
          repeated: true,
          native: snap as unknown as JsonValue,
        });
      }
      case "capture": {
        const snap = op.forgeSnapshot?.snapshot as GceSnapshot | undefined;
        if (!snap) return FoundResult.unknown(`GCE createSnapshot operation ${op.name} lacks snapshot`);
        const sourceName = snap.labels?.["forge-source"] ?? attempted.request.resource;
        let resource: Resource = {
          id: sourceName,
          name: sourceName,
          generation: 0,
          state: State.stopped(),
          platform: { os: "linux", arch: "amd64" },
          memory_mib: estimateMemoryMiB(this.machineType),
          actions: ["start", "stop"],
        };
        try {
          const { instances } = await this.listInstances(cx.signal);
          const found = instances.find((i) => i.name === sourceName);
          if (found) resource = gceInstanceToResource(found);
        } catch {
          // Best-effort enrichment.
        }
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: snap.name,
          resource,
          repeated: true,
          native: snap as unknown as JsonValue,
        });
      }
      case "restore": {
        const inst = op.forgeSnapshot?.instance as GceInstance | undefined;
        if (!inst) return FoundResult.unknown(`GCE restore operation ${op.name} lacks instance`);
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: gceInstanceToResource(inst),
          repeated: true,
          native: inst as unknown as JsonValue,
        });
      }
      case "retire": {
        const snap = (op.forgeSnapshot?.snapshot as GceSnapshot | undefined) ?? {
          id: attempted.request.capture,
          name: attempted.request.capture,
        };
        return FoundResult.completedCaptured({
          action: "retire",
          capture: snap.name,
          resource: {
            id: attempted.request.resource,
            name: attempted.request.resource,
            generation: 0,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            memory_mib: estimateMemoryMiB(this.machineType),
            actions: ["start", "stop"],
          },
          repeated: true,
          native: snap as unknown as JsonValue,
        });
      }
      case "run":
        return FoundResult.unknown("provider-gcp does not execute commands over GCE REST API");
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    // Standard on-demand europe-west1/us-central1 reference rates (as_of stamped so staleness is visible).
    const allTiers: PriceTier[] = [
      { size: "e2-micro", vcpu: 2, memory_mib: 1024, running_usd_per_hour: 0.0092, available: true },
      { size: "e2-small", vcpu: 2, memory_mib: 2048, running_usd_per_hour: 0.0185, available: true },
      { size: "e2-medium", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.0369, available: true },
      { size: "e2-standard-2", vcpu: 2, memory_mib: 8192, running_usd_per_hour: 0.0738, available: true },
      { size: "e2-standard-4", vcpu: 4, memory_mib: 16384, running_usd_per_hour: 0.1476, available: true },
      { size: "e2-standard-8", vcpu: 8, memory_mib: 32768, running_usd_per_hour: 0.2952, available: true },
    ];
    const pinnedTier = this.configuredMachineType
      ? allTiers.find((t) => t.size === this.configuredMachineType)
      : undefined;
    const tiers: PriceTier[] = pinnedTier ? [pinnedTier] : allTiers;
    // Best-effort live regional CPU quota query from Compute Engine API.
    const region = this.zone.replace(/-[a-z]$/, "");
    let source: "api" | "provider_default" = "provider_default";
    let activeSandboxes: { used: number; limit: number; remaining: number } | undefined;
    try {
      const res = await this.net.http(DESTINATION, {
        method: "GET",
        path: `/compute/v1/projects/${encodeURIComponent(this.project)}/regions/${encodeURIComponent(region)}`,
        signal: cx.signal,
      });
      if (res.status === 200) {
        const reg = res.json<{ quotas?: Array<{ metric: string; limit: number; usage: number }> }>();
        const cpus = reg.quotas?.find((q) => q.metric === "CPUS");
        if (cpus && typeof cpus.limit === "number" && typeof cpus.usage === "number") {
          source = "api";
          const used = Math.round(cpus.usage);
          const limit = Math.round(cpus.limit);
          activeSandboxes = { used, limit, remaining: Math.max(0, limit - used) };
        }
      }
    } catch {
      // Keep fallback tier rates if regional quota API is unreachable.
    }
    const noteParts: string[] = [];
    if (this.configuredSourceImage) {
      noteParts.push(`from ${resourceNameFromLink(this.configuredSourceImage)}`);
    }
    noteParts.push(`GCE pay-as-you-go rates for ${this.project}/${this.zone} (pd-standard disk ~$0.0013/GB/day extra)`);
    const residency = inferResidencyFromRegion(region);
    return {
      currency: "USD",
      billing_model: "payg",
      source,
      as_of: "2026-11-23",
      observed_at: cx.clock.now().toISOString(),
      tiers,
      data_locality: {
        region,
        ...(residency ? { residency } : {}),
        jurisdiction: "us_entity",
      },
      ...(activeSandboxes ? { quotas: { active_sandboxes: activeSandboxes, can_start: activeSandboxes.remaining > 0 } } : {}),
      notes: noteParts.join(" · "),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `gcp has no readiness step ${step}`);
    }
    try {
      const res = await this.net.http(DESTINATION, {
        method: "GET",
        path: this.zoneBase(),
      });
      if (res.status === 401) {
        return {
          holds: false,
          detail: "Google Compute Engine rejected the OAuth bearer token (401 unauthorized)",
          fix: "Run `gcloud auth login` (or `sw admin accounts login gcloud`) to refresh host Google Cloud credentials.",
        };
      }
      if (res.status !== 200) {
        return {
          holds: false,
          detail: parseGceError(res).message,
          fix: `Verify project ${this.project} and zone ${this.zone} have Compute Engine enabled.`,
        };
      }
      return {
        holds: true,
        detail: `Google Compute Engine zone ${this.project}/${this.zone} is reachable`,
      };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof NetError || err instanceof Error ? err.message : String(err),
        fix: "Ensure forged's broker has gcp-compute granted and gcloud is authenticated on the host.",
      };
    }
  }
}

export function createGcpProvider(options?: { base?: string }): ComputeProviderApp<GcpConfig, GcpComputeInstance> {
  const base = (options?.base ?? DEFAULT_GCP_BASE).replace(/\/+$/, "");
  return defineComputeProvider<GcpConfig, GcpComputeInstance>({
    kind: "gcp",
    package: {
      bundle: "sw-kind-gcp",
      version: "0.1.0",
      publisher: "forge",
    },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      required: ["project", "zone"],
      properties: {
        project: { type: "string", minLength: 1 },
        zone: { type: "string", minLength: 1 },
        machine_type: { type: "string", minLength: 1 },
        source_image: { type: "string", minLength: 1 },
        disk_size_gb: { type: "integer", minimum: 10, maximum: 65536 },
        network: { type: "string", minLength: 1 },
        subnetwork: { type: "string", minLength: 1 },
        max_memory_mib: { type: "integer", minimum: 512, maximum: 262144 },
        state_dir: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: {
        architectures: ["amd64", "arm64"],
        isolation: "vm",
        persistence: "persistent",
        max_memory_mib: 262144,
        allocation: "allocate",
      },
      narrowing: {
        max_memory_mib: "/max_memory_mib",
      },
      destinations: [
        {
          kind: "https",
          name: DESTINATION,
          base,
          account: "gcloud",
          credential: { kind: "gcp_bearer" },
          paths: ["/compute/v1/projects/"],
        },
      ],
      ready: ["api"],
      economics: true,
      sealed: {
        pointers: ["/name"],
        pattern: "^snap-[a-z0-9-]+$",
      },
      inFlight: 4,
    },
    configure(config, setup) {
      return new GcpComputeInstance(setup.instance, config, setup.net);
    },
  });
}
