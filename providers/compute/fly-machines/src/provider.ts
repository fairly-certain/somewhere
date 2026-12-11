import {
  admitVerb,
  defineComputeProvider,
  FoundResult,
  NetError,
  OutcomeUnknown,
  parseUpstreamJson,
  Reason,
  Refusal,
  State,
  validateCloudBaseUrl,
  type Attempted,
  type ComputeInstance,
  type EffectContext,
  type Found,
  type HttpResponse,
  type InventoryPage,
  type InventoryQuery,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type PageCoverage,
  type ReadContext,
  type Resource,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

const DESTINATION = "fly-machines-api";
const APP_PATTERN = "^[a-z0-9][a-z0-9-]{0,62}$";
const ID_PATTERN = "^[a-f0-9]{14}$";
const VERSION_PATTERN = "^[0-9A-HJKMNP-TV-Z]{26}$";
const MAX_MACHINES = 16;
const LEASE_HEADER = "fly-machine-lease-nonce";
const LEASE_SECONDS = 30;
const READ_TIMEOUT_MS = 5_000;

interface Config {
  app: string;
  machines: { id: string; version: string }[];
}

interface FlyMachine {
  id: string;
  version: string;
  state: string;
  events: { timestamp: number }[];
  lease?: { expires_at: number };
  config: {
    auto_destroy?: boolean;
    restart?: { policy?: string };
    rootfs?: { persist?: string };
    schedule?: string;
    services?: unknown[] | null;
    guest?: { memory_mb?: number };
  };
}

interface FlyLease {
  nonce: string;
  version: string;
  expires_at: number;
}

function machineState(state: string): MachineState {
  switch (state) {
    case "started":
      return State.running();
    case "stopped":
      return State.stopped();
    case "suspended":
      return State.paused(state);
    case "created":
    case "starting":
    case "stopping":
    case "suspending":
    case "replacing":
    case "migrating":
    case "destroying":
      return State.moving(state);
    default:
      return State.broken(state);
  }
}

function eligible(machine: FlyMachine): boolean {
  const keepDisk = machine.config.rootfs?.persist;
  return (keepDisk === "restart" || keepDisk === "always") &&
    machine.config.auto_destroy !== true && machine.config.restart?.policy === "no" &&
    !machine.config.schedule &&
    !machine.config.services?.length;
}

function toResource(machine: FlyMachine): Resource {
  const state = machineState(machine.state);
  return {
    id: machine.id,
    name: machine.id,
    external_id: machine.id,
    generation: machine.events[0]!.timestamp,
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: machine.config.guest?.memory_mb,
    provenance: { kind: "configured_import" },
    actions: eligible(machine) && (state.kind === "running" || state.kind === "stopped")
      ? ["start", "stop"] : [],
  };
}

function httpRefusal(status: number, action: string, id: string): Refusal {
  const reason = status === 401 || status === 403
    ? Reason.SW_PROVIDER_CREDENTIALS_EXPIRED
    : action === "inventory" ? Reason.SW_PROVIDER_READ_FAILED : Reason.SW_PROVIDER_FAILED;
  return new Refusal(reason, `Fly ${action} for ${id} returned HTTP ${status}`)
    .withAction(action).withResource(id);
}

function receipt(action: LifecycleAction, machine: FlyMachine, changed: boolean): TransitionReceipt {
  return {
    action,
    resource: toResource(machine),
    changed,
    repeated: !changed,
    native: { machine_id: machine.id, version: machine.version, state: machine.state },
  };
}

class FlyMachines implements ComputeInstance {
  private readonly versions: Map<string, string>;
  private readonly appPath: string;

  constructor(private readonly config: Config, private readonly net: Net) {
    this.versions = new Map(config.machines.map(({ id, version }) => [id, version]));
    if (this.versions.size === 0 || this.versions.size > MAX_MACHINES) {
      throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `Enrol between 1 and ${MAX_MACHINES} Fly Machines`);
    }
    if (this.versions.size !== config.machines.length) {
      throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, "Fly Machine IDs must be unique");
    }
    this.appPath = `/v1/apps/${config.app}/machines/`;
  }

  private async read(id: string, signal?: AbortSignal): Promise<FlyMachine | undefined> {
    const enrolledVersion = this.versions.get(id);
    if (!enrolledVersion) return undefined;
    const response = await this.net.http(DESTINATION, {
      method: "GET",
      path: `${this.appPath}${id}?include_leases=true`,
      timeoutMs: READ_TIMEOUT_MS,
      signal,
    });
    if (response.status === 404) return undefined;
    if (response.status !== 200) throw httpRefusal(response.status, "inventory", id);
    const machine = parseUpstreamJson<FlyMachine & { instance_id?: string }>(response, {
      provider: "fly-machines",
      action: "inventory",
      resource: id,
      isWrite: false,
    });
    const version = machine?.version ?? machine?.instance_id;
    if (machine?.id !== id || !version || typeof machine.state !== "string" ||
        !machine.config || typeof machine.config !== "object" || Array.isArray(machine.config)) {
      throw new Refusal(Reason.SW_PROVIDER_READ_FAILED, `Fly returned invalid details for ${id}`);
    }
    if (machine.state === "destroyed") return undefined;
    if (version !== enrolledVersion) throw this.changed("inventory", id);
    const newest = machine.events?.[0]?.timestamp;
    if (newest === undefined || !Number.isSafeInteger(newest) || newest <= 0) {
      throw new Refusal(Reason.SW_PROVIDER_READ_FAILED, `Fly returned no current event timestamp for ${id}`);
    }
    return { ...machine, version };
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    const ids = query.names.length ? [...new Set(query.names)] : [...this.versions.keys()];
    const readings = await Promise.allSettled(ids.map((id) => this.read(id, cx.signal)));
    const resources: Resource[] = [];
    const coverage: PageCoverage[] = [];
    for (const [index, reading] of readings.entries()) {
      if (reading.status === "fulfilled") {
        if (reading.value) resources.push(toResource(reading.value));
        continue;
      }
      if (reading.reason instanceof Refusal &&
          reading.reason.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw reading.reason;
      coverage.push({ scope: { resource: ids[index]! }, status: "unavailable", complete: false });
    }
    return { resources, coverage: coverage.length ? coverage : [
      { scope: "inventory", status: "checked", complete: true },
    ] };
  }

  async checkReady(step: string) {
    if (step !== "api") return { holds: false, detail: "Unknown readiness step" };
    try {
      const ids = [...this.versions.keys()];
      const machines = await Promise.all(ids.map((id) => this.read(id)));
      for (const [index, machine] of machines.entries()) {
        if (!machine || !eligible(machine)) {
          return { holds: false, detail: `Fly Machine ${ids[index]} is missing or lacks manual lifecycle with a persistent root filesystem` };
        }
      }
      return { holds: true, detail: "Configured Fly Machines are reachable" };
    } catch (error) {
      if (error instanceof Refusal && error.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) {
        return { holds: false, detail: `Fly API credentials were rejected: ${error.message}` };
      }
      return { holds: false, detail: "Could not read the configured Fly Machines through the broker" };
    }
  }

  async economics() {
    return {
      currency: "USD",
      billing_model: "payg" as const,
      source: "provider_default" as const,
      as_of: "2026-11-28",
      tiers: [
        { size: "shared-cpu-1x", vcpu: 1, memory_mib: 256, running_usd_per_hour: 0.0027, stopped_usd_per_day: 0, available: true },
        { size: "shared-cpu-2x", vcpu: 2, memory_mib: 1024, running_usd_per_hour: 0.0091, stopped_usd_per_day: 0, available: true },
        { size: "shared-cpu-4x", vcpu: 4, memory_mib: 4096, running_usd_per_hour: 0.0323, stopped_usd_per_day: 0, available: true },
        { size: "performance-2x", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.0861, stopped_usd_per_day: 0, available: true },
        { size: "performance-4x", vcpu: 4, memory_mib: 8192, running_usd_per_hour: 0.1722, stopped_usd_per_day: 0, available: true },
      ],
      notes: "Fly bills for the enrolled Machines and any attached storage. Check your Fly account for rates and allowances.",
    };
  }

  async accountIdentity() {
    return { kind: "fly-machines", accountId: this.config.app };
  }

  start(cx: EffectContext, target: Target) {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target) {
    return this.transition("stop", cx, target);
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const id = target.resource;
    const machine = await this.read(id, cx.signal);
    if (!machine) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `No enrolled Fly Machine ${id}`)
        .withAction(action).withResource(id);
    }
    const resource = toResource(machine);
    if (target.generation !== undefined && resource.generation !== target.generation) {
      throw this.changed(action, id);
    }
    if (!eligible(machine)) {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `Fly Machine ${id} needs manual lifecycle and a persistent root filesystem`)
        .withAction(action).withResource(id).withConstraint("manual lifecycle with persistent root filesystem");
    }
    admitVerb(action, id, { kind: "listed", state: resource.state });
    const desired = action === "start" ? "started" : "stopped";
    if (machine.state === desired) return receipt(action, machine, false);

    const path = `${this.appPath}${id}`;
    const acquired = await this.net.http(DESTINATION, {
      method: "POST",
      path: `${path}/lease`,
      json: { ttl: LEASE_SECONDS, description: `Somewhere ${action} ${cx.key}` },
      timeoutMs: READ_TIMEOUT_MS,
      signal: cx.signal,
    });
    if (acquired.status !== 201) throw httpRefusal(acquired.status, action, id);
    const lease = parseUpstreamJson<{ data?: FlyLease }>(acquired, {
      provider: "fly-machines",
      action,
      resource: id,
      isWrite: true,
    }).data;
    if (!lease?.nonce || !Number.isSafeInteger(lease.expires_at)) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `Fly returned an invalid Machine lease for ${id}`)
        .withAction(action).withResource(id);
    }
    const headers = { [LEASE_HEADER]: lease.nonce };
    let release = true;
    try {
      if (lease.version !== machine.version) throw this.changed(action, id);
      const current = await this.read(id, cx.signal);
      if (!current || current.version !== lease.version || !eligible(current)) throw this.changed(action, id);
      if (current.events[0]!.timestamp !== resource.generation) throw this.changed(action, id);
      if (current.state === desired) return receipt(action, current, false);
      admitVerb(action, id, { kind: "listed", state: machineState(current.state) });
      if (Date.now() >= lease.expires_at * 1000 - READ_TIMEOUT_MS) {
        throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `Fly lease for ${id} will expire before the ${action} request can settle`)
          .withAction(action).withResource(id);
      }
      release = false;
      let response: HttpResponse;
      try {
        response = await this.net.http(DESTINATION, {
          method: "POST",
          path: `${path}/${action}`,
          headers,
          timeoutMs: READ_TIMEOUT_MS,
          signal: cx.signal,
        });
      } catch (error) {
        if (error instanceof NetError && !error.bytesSent) release = true;
        throw new OutcomeUnknown(action, `Fly ${action} reply for ${id} was lost`);
      }
      if (response.status !== 200) {
        if (response.status >= 500) throw new OutcomeUnknown(action, `Fly ${action} for ${id} returned HTTP ${response.status}`);
        release = true;
        throw httpRefusal(response.status, action, id);
      }

      try {
        const query = new URLSearchParams({ state: desired, instance_id: lease.version, timeout: "10" });
        const waited = await this.net.http(DESTINATION, {
          method: "GET",
          path: `${path}/wait?${query}`,
          headers,
          timeoutMs: 12_000,
          signal: cx.signal,
        });
        if (waited.status === 200) {
          const settled = await this.read(id, cx.signal);
          if (settled?.version === lease.version && settled.state === desired &&
              settled.events[0]!.timestamp > resource.generation) {
            release = true;
            return receipt(action, settled, true);
          }
        }
      } catch {
        // The acknowledged write must be reconciled if the state observation fails.
      }
      throw new OutcomeUnknown(action, `Fly has not confirmed ${id} reached ${desired}`);
    } finally {
      if (release) {
        await this.net.http(DESTINATION, {
          method: "DELETE", path: `${path}/lease`, headers, timeoutMs: READ_TIMEOUT_MS, signal: cx.signal,
        }).catch(() => undefined); // A lease that cannot be released expires on Fly.
      }
    }
  }

  private changed(action: LifecycleAction | "inventory", id: string) {
    return new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `The Fly Machine version or configuration changed for ${id}`)
      .withAction(action).withResource(id);
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    if (attempted.verb !== "start" && attempted.verb !== "stop") {
      return FoundResult.unknown(`${attempted.verb} is outside the Fly Machines lifecycle subset`);
    }
    const { verb: action, request: target } = attempted;
    let machine: FlyMachine | undefined;
    try {
      machine = await this.read(target.resource, cx.signal);
    } catch (error) {
      if (error instanceof Refusal && error.reason === Reason.SW_PROVIDER_TARGET_CHANGED) {
        return FoundResult.unknown("The Fly Machine no longer has its enrolled version");
      }
      throw error;
    }
    if (!machine || !eligible(machine)) return FoundResult.unknown("The enrolled Fly Machine is unavailable");
    const resource = toResource(machine);
    const desired = action === "start" ? "started" : "stopped";
    if (machine.state === desired && resource.generation >= (target.generation ?? 0)) {
      const changed = target.generation !== undefined && resource.generation > target.generation;
      return FoundResult.completedMoved(receipt(action, machine, changed));
    }
    if (resource.state.kind === "moving" || (machine.lease?.expires_at ?? 0) * 1000 > Date.now()) {
      return FoundResult.pending(1_000);
    }
    if ((target.generation === undefined || target.generation === resource.generation) &&
        (resource.state.kind === "running" || resource.state.kind === "stopped")) {
      return FoundResult.absentFromState(`Fly Machine ${machine.id} is ${machine.state} with no active lease`);
    }
    return FoundResult.unknown(`Fly Machine ${machine.id} is ${machine.state}`);
  }
}

export function createFlyMachinesProvider(base = "https://api.machines.dev") {
  const validatedBase = validateCloudBaseUrl(base, { provider: "Fly Machines" });
  return defineComputeProvider<Config, FlyMachines>({
    kind: "fly-machines",
    verbs: ["inventory", "start", "stop"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      required: ["app", "machines"],
      properties: {
        app: { type: "string", pattern: APP_PATTERN },
        machines: {
          type: "array", minItems: 1, maxItems: MAX_MACHINES, uniqueItems: true,
          items: {
            type: "object", additionalProperties: false, required: ["id", "version"],
            properties: {
              id: { type: "string", pattern: ID_PATTERN },
              version: { type: "string", pattern: VERSION_PATTERN },
            },
          },
        },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", allocation: "enroll" },
      ready: ["api"],
      economics: true,
      destinations: [{
        kind: "https", name: DESTINATION, base: validatedBase, account: "FLY_API_TOKEN",
        credential: { kind: "bearer" }, methods: ["GET", "POST", "DELETE"], paths: ["/v1/apps/"],
      }],
    },
    configure: (config, setup) => new FlyMachines(config, setup.net),
  });
}
