import {
  canonicalDigest,
  defineComputeProvider,
  FoundResult,
  OutcomeUnknown,
  parseUpstreamJson,
  ProviderFailure,
  Reason,
  Refusal,
  requireExitStatus,
  resolveGuestWorkdir,
  type AllocateContext,
  type AllocateRequest,
  type AllocationReceipt,
  type Attempted,
  type DeleteRequest,
  type EffectContext,
  type HttpRequestOptions,
  type InventoryPage,
  type InventoryQuery,
  type LookupContext,
  type Net,
  type ReadContext,
  type Resource,
  type RunOutputWriter,
  type RunRequest,
  type SetupContext,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  BOX_LIMIT,
  CPU_LIMIT,
  INPUT_BYTES,
  MAX_RUN_MS,
  MEMORY_MIB,
  type Command,
  type CommandResult,
  type Create,
  type Effect,
  type Reconciliation,
  type TargetChange,
} from "./protocol.ts";

const DESTINATION = "boxlite";
const ARCH = "amd64";

function intent(key: string, attempted: Exclude<Attempted, {verb: "run" | "capture" | "restore" | "retire"}>): Effect {
  const { verb, request } = attempted;
  const target = attempted.verb === "allocate"
    ? attempted.request.name ?? `box-${key}`
    : attempted.verb === "delete"
      ? attempted.request.id
      : attempted.request.resource;
  return {key, verb, target, fingerprint: canonicalDigest(JSON.parse(JSON.stringify({verb, request})))};
}

class BoxLiteInstance {
  constructor(private readonly setup: SetupContext) {}

  private get net(): Net {
    return this.setup.net;
  }

  private async request<T>(
    path: string,
    options: Omit<HttpRequestOptions, "path" | "headers">,
    effect?: { action: string; resource: string },
  ): Promise<T> {
    try {
      const response = await this.net.http(DESTINATION, {
        ...options,
        path: `/v1/${path}`,
        headers: {"X-Sw-BoxLite-Instance": this.setup.instance},
        timeoutMs: options.timeoutMs ?? 90_000,
        // JSON escaping can take six bytes for each output byte.
        limit: 256 * 1024,
      });
      if (response.status === 200) {
        return parseUpstreamJson<T>(response, {
          provider: "boxlite",
          action: effect?.action ?? "inventory",
          resource: effect?.resource,
          isWrite: Boolean(effect),
        });
      }
      const error = parseUpstreamJson<{ reason: string; message: string }>(response, {
        provider: "boxlite",
        action: effect?.action ?? "inventory",
        resource: effect?.resource,
        isWrite: Boolean(effect),
      });
      if (response.status >= 500) throw new Error(error.message);
      const refused = new Refusal(error.reason, error.message);
      if (effect) refused.withAction(effect.action).withResource(effect.resource);
      throw refused;
    } catch (error) {
      if (error instanceof Refusal) throw error;
      const message = error instanceof Error ? error.message : String(error);
      if (effect) throw new OutcomeUnknown(effect.action, message);
      throw new ProviderFailure(Reason.SW_PROVIDER_READ_FAILED, message);
    }
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const listed = await this.request<Resource[]>("boxes", {method: "GET", signal: cx.signal});
      return {
        resources: query.names.length ? listed.filter((r) => query.names.includes(r.name)) : listed,
        coverage: [{scope: "inventory", status: "checked", complete: true}],
      };
    } catch (error) {
      return {
        resources: [],
        coverage: [{scope: "inventory", status: "unavailable", complete: false, detail: String(error)}],
      };
    }
  }

  checkReady(step: string) {
    if (step !== "runtime") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `unknown readiness step ${step}`);
    }
    return this.request<{holds: boolean; detail: string}>("ready", {method: "GET", timeoutMs: 3000})
      .catch(() => ({holds: false, detail: "the private BoxLite bridge is unavailable"}));
  }

  async economics(cx: ReadContext) {
    return {
      currency: "USD",
      billing_model: "local_free" as const,
      source: "provider_default" as const,
      observed_at: cx.clock.now().toISOString(),
      tiers: [{size: "local", vcpu: CPU_LIMIT, memory_mib: MEMORY_MIB, running_usd_per_hour: 0}],
      data_locality: {residency: "local" as const},
      server_ttl_exempt: true,
      notes: `Dedicated local BoxLite runtime, at most ${BOX_LIMIT} boxes`,
    };
  }

  allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const {spec} = request;
    if (spec.source || spec.channel || cx.ttlSeconds) {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        "BoxLite uses the bridge's pinned image and supports neither a guest channel nor automatic TTL")
        .withAction("create");
    }
    const change: Create = {
      ...intent(cx.key, {verb: "allocate", request}),
      verb: "allocate",
      cpus: spec.cpus ?? 1,
      memory_mib: spec.memory_mib ?? 256,
      metadata: {...cx.metadata},
    };
    return this.apply(cx, change, "create");
  }

  delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    return this.apply(cx, {...intent(cx.key, {verb: "delete", request}), verb: "delete",
      generation: request.generation}, "delete");
  }

  start(cx: EffectContext, request: Target): Promise<TransitionReceipt> {
    return this.apply(cx, {...intent(cx.key, {verb: "start", request}), verb: "start",
      generation: request.generation}, "start");
  }

  stop(cx: EffectContext, request: Target): Promise<TransitionReceipt> {
    return this.apply(cx, {...intent(cx.key, {verb: "stop", request}), verb: "stop",
      generation: request.generation}, "stop");
  }

  private apply<T>(cx: EffectContext, change: Create | TargetChange, action: string): Promise<T> {
    return this.request("effects", {method: "POST", json: change, signal: cx.signal},
      {action, resource: change.target});
  }

  async lookup(cx: LookupContext, attempted: Attempted) {
    if (attempted.verb === "run" || attempted.verb === "capture" || attempted.verb === "restore" || attempted.verb === "retire") {
      return FoundResult.unknown(`BoxLite does not reconcile ${attempted.verb}`);
    }
    const found = await this.request<Reconciliation>("lookup", {
      method: "POST", json: intent(cx.key, attempted), signal: cx.signal,
    });
    if (found.kind === "unknown") return FoundResult.unknown(found.why);
    if (found.kind === "absent") return FoundResult.absent("no effect was recorded by the private BoxLite bridge");
    return "changed" in found.receipt
      ? FoundResult.completedMoved(found.receipt)
      : FoundResult.completedAllocated(found.receipt);
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter) {
    if (request.terminal || request.credentials || request.io === "stream" ||
        request.timeoutMs < 100 || request.timeoutMs > MAX_RUN_MS ||
        (request.stdin?.byteLength ?? 0) > INPUT_BYTES) {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        "BoxLite supports batch commands with bounded input and a timeout from 100 ms to 60 s")
        .withAction("exec");
    }
    const command: Command = {
      key: cx.key,
      target: request.machine,
      argv: request.argv,
      cwd: resolveGuestWorkdir(request.dir, "/root", { action: "exec", resource: request.machine }),
      env: request.env ?? {},
      stdin: request.stdin && Buffer.from(request.stdin).toString("base64"),
      timeout_ms: request.timeoutMs,
    };
    const result = await this.request<CommandResult>("run", {
      method: "POST", json: command, signal: cx.signal, timeoutMs: request.timeoutMs + 5000,
    }, {action: "exec", resource: command.target});
    if (result.kind === "not_running") return result;
    await output.stdout(result.stdout);
    await output.stderr(result.stderr);
    if (result.truncated) output.truncated();
    return {kind: "exited" as const, status: requireExitStatus(result.status, "boxlite /v1/run")};
  }
}

export const boxliteProvider = defineComputeProvider<{socket: string}, BoxLiteInstance>({
  kind: "boxlite",
  verbs: ["inventory", "allocate", "delete", "start", "stop", "run"],
  configSchema: {
    type: "object",
    required: ["socket"],
    properties: {socket: {type: "string", pattern: "^/", maxLength: 100}},
    additionalProperties: false,
  },
  describe: {
    constraints: {
      architectures: [ARCH],
      isolation: "vm",
      persistence: "persistent",
      allocation: "allocate",
      max_memory_mib: MEMORY_MIB,
    },
    destinations: [{kind: "unix", name: DESTINATION, pointer: "/socket"}],
    ready: ["runtime"],
    inFlight: 1,
    economics: true,
  },
  configure: (_config, setup) => new BoxLiteInstance(setup),
});
