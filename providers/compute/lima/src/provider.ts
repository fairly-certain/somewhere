/**
 * Somewhere compute provider for local cross-platform Lima VMs
 * (macOS `vz`, Linux `qemu` via Lima v2.3).
 *
 * Talks to the local `bridge/server.ts` daemon over a declared Unix domain socket
 * (`lima-bridge`), keeping the provider process strictly inside `swd`'s confinement box.
 */
import { join } from "node:path";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  constraintsRefuse,
  defineComputeProvider,
  FoundResult,
  invalidUpstreamEnvelope,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  ProviderFailure,
  Ran,
  readBenchmarkNote,
  Reason,
  Refusal,
  requireExitStatus,
  resolveGuestWorkdir,
  unscopeCaptureOrRefuse,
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
  type HttpRequestOptions,
  type InventoryPage,
  type InventoryQuery,
  type LookupContext,
  type MachineState,
  type Net,
  type PreviewAccess,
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

export function defaultLimaSocket(env: Record<string, string | undefined> = process.env): string {
  const runtimeDir = env.XDG_RUNTIME_DIR?.trim();
  const candidate = join(runtimeDir || "/tmp", "somewhere-lima", "bridge.sock");
  return candidate.length <= 100 ? candidate : "/tmp/somewhere-lima/bridge.sock";
}

export const DEST_LIMA_BRIDGE = "lima-bridge";
/**
 * Deterministic fallback socket path declared in the static provider manifest
 * (must not depend on caller env vars like `XDG_RUNTIME_DIR` so the manifest
 * digest is identical when `swd` spawns the provider in a sanitized environment).
 */
export const DEFAULT_LIMA_SOCKET = "/tmp/somewhere-lima/bridge.sock";
const LIMA_INSTANCE_HEADER = "X-Sw-Lima-Instance";
const DEFAULT_GUEST_HOME = "/tmp";
const MAX_MEMORY_MIB = 65536;

export interface LimaConfig {
  socket?: string;
  cpus?: number;
  memory_mib?: number;
  arch?: "amd64" | "arm64";
  vm_type?: "vz" | "qemu";
  template?: string;
  guest_home?: string;
  max_memory_mib?: number;
  max_vms?: number;
  benchmark_history_path?: string;
}

interface BridgeErrorBody {
  reason?: string;
  message?: string;
  constraint?: string;
}

class LimaInstance implements ComputeInstance {
  private readonly guestHome: string;

  constructor(
    private readonly instanceId: string,
    private readonly config: LimaConfig,
    private readonly net: Net,
  ) {
    this.guestHome = (config.guest_home?.trim() || DEFAULT_GUEST_HOME).replace(/\/+$/, "") || "/";
  }

  private effectiveMaxMemoryMiB(): number {
    if (this.config.max_memory_mib !== undefined) {
      return Math.min(MAX_MEMORY_MIB, this.config.max_memory_mib);
    }
    return MAX_MEMORY_MIB;
  }

  private supportedArchitectures(): string[] {
    return this.config.arch ? [this.config.arch] : ["amd64", "arm64"];
  }

  private async bridgeRequest<T>(
    path: string,
    options: Omit<HttpRequestOptions, "path" | "headers">,
    effect?: { action: string; resource: string },
  ): Promise<T> {
    try {
      const response = await this.net.http(DEST_LIMA_BRIDGE, {
        ...options,
        path,
        headers: { [LIMA_INSTANCE_HEADER]: this.instanceId },
        timeoutMs: options.timeoutMs ?? 90_000,
      });
      if (response.status === 200 || response.status === 201) {
        return parseUpstreamJson<T>(response, {
          provider: "lima",
          action: effect?.action ?? "inventory",
          resource: effect?.resource,
          isWrite: Boolean(effect),
        });
      }
      const errBody = parseUpstreamJson<BridgeErrorBody>(response, {
        provider: "lima",
        action: effect?.action ?? "inventory",
        resource: effect?.resource,
        isWrite: Boolean(effect),
      });
      const msg = errBody?.message ?? `Lima bridge returned HTTP ${response.status}`;
      if (response.status >= 500) {
        throw new Error(msg);
      }
      const refused = new Refusal(errBody?.reason ?? Reason.SW_PROVIDER_FAILED, msg);
      if (effect) refused.withAction(effect.action).withResource(effect.resource);
      if (errBody?.constraint) refused.withConstraint(errBody.constraint);
      throw refused;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      if (err instanceof NetError && err.kind === "timeout" && effect) {
        // Non-exec write timeouts may have committed remotely; surface OutcomeUnknown so lookup reconciles.
        if (effect.action === "exec") {
          throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `Lima exec on ${effect.resource} timed out`)
            .withAction(effect.action)
            .withResource(effect.resource);
        }
        throw new OutcomeUnknown(effect.action, `Lima ${effect.action} on ${effect.resource} timed out`);
      }
      const msg = err instanceof Error ? err.message : String(err);
      if (effect) throw new OutcomeUnknown(effect.action, msg);
      throw new ProviderFailure(Reason.SW_PROVIDER_READ_FAILED, msg);
    }
  }

  private async fetchResources(signal?: AbortSignal): Promise<Resource[]> {
    const body = await this.bridgeRequest<{ resources?: unknown }>("/v1/instances", {
      method: "GET",
      signal,
    });
    if (!body || typeof body !== "object" || !Array.isArray(body.resources)) {
      throw new ProviderFailure(
        Reason.SW_PROVIDER_READ_FAILED,
        "Lima bridge /v1/instances did not return { resources: [...] }",
      );
    }
    return body.resources as Resource[];
  }

  // ---- Inventory -----------------------------------------------------------

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const all = await this.fetchResources(cx.signal);
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const resources = wanted
        ? all.filter((r) => wanted.has(r.name) || wanted.has(r.id))
        : all;
      return {
        resources,
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
      };
    } catch (err) {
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
      request.name ?? `lima-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    const broken = constraintsRefuse(
      {
        architectures: this.supportedArchitectures(),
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

    const metadata =
      cx.metadata && Object.keys(cx.metadata).length > 0
        ? { ...cx.metadata }
        : {
            ...buildForgeMetadata({
              attemptKey: cx.key,
              instanceId: this.instanceId,
              daemon: cx.daemon,
              leaseUntil: request.lease_until,
              reapAction: request.reap_action,
              requestMetadata: request.metadata,
            }),
          };

    return this.bridgeRequest<AllocationReceipt>(
      "/v1/instances",
      {
        method: "POST",
        json: {
          key: cx.key,
          name,
          cpus: request.spec.cpus ?? this.config.cpus ?? 2,
          memory_mib: request.spec.memory_mib ?? this.config.memory_mib ?? 2048,
          arch: request.spec.arch ?? this.config.arch,
          vm_type: this.config.vm_type,
          template: this.config.template,
          metadata,
        },
        signal: cx.signal,
      },
      { action: "create", resource: name },
    );
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const resources = await orUnknown("delete", () => this.fetchResources(cx.signal));
    const found = resources.find((r) => r.id === request.id || r.name === request.id);
    if (found) {
      admitVerb("delete", found.name, { kind: "listed", state: found.state });
    }
    const query = new URLSearchParams({
      key: cx.key,
      generation: String(request.generation),
    });
    return this.bridgeRequest<AllocationReceipt>(
      `/v1/instances/${encodeURIComponent(request.id)}?${query.toString()}`,
      { method: "DELETE", signal: cx.signal },
      { action: "delete", resource: request.id },
    );
  }

  // ---- Start / stop --------------------------------------------------------

  private async transition(
    action: "start" | "stop",
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    const resources = await orUnknown(action, () => this.fetchResources(cx.signal));
    const found = resources.find((r) => r.name === target.resource || r.id === target.resource);
    if (!found) admitVerb(action, target.resource, { kind: "unlisted" });
    admitVerb(action, target.resource, { kind: "listed", state: found!.state });

    return this.bridgeRequest<TransitionReceipt>(
      `/v1/instances/${encodeURIComponent(target.resource)}/${action}`,
      {
        method: "POST",
        json: {
          key: cx.key,
          ...(target.generation !== undefined ? { expected_generation: target.generation } : {}),
        },
        signal: cx.signal,
      },
      { action, resource: target.resource },
    );
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  // ---- Run -----------------------------------------------------------------

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const cwd = resolveGuestWorkdir(request.dir, this.guestHome, {
      action: "exec",
      resource: request.machine,
    });
    const res = await this.bridgeRequest<
      | { kind: "not_running"; state: MachineState }
      | { kind: "timed_out" }
      | {
          kind: "exited";
          exit_code?: unknown;
          signal?: unknown;
          stdout_b64?: string;
          stderr_b64?: string;
          truncated?: boolean;
        }
    >(
      `/v1/instances/${encodeURIComponent(request.machine)}/exec`,
      {
        method: "POST",
        json: {
          key: cx.key,
          argv: request.argv,
          cwd,
          env: request.env ?? {},
          ...(request.stdin && request.stdin.byteLength > 0
            ? { stdin_b64: Buffer.from(request.stdin).toString("base64") }
            : {}),
          timeout_ms: request.timeoutMs,
        },
        timeoutMs: Math.max(20_000, request.timeoutMs + 10_000),
        signal: cx.signal,
      },
      { action: "exec", resource: request.machine },
    );
    if (res.kind === "not_running") {
      return Ran.notRunning(res.state);
    }
    if (res.kind === "timed_out") {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `Lima exec on ${request.machine} timed out`)
        .withAction("exec")
        .withResource(request.machine);
    }
    if (res.stdout_b64) await output.stdout(Buffer.from(res.stdout_b64, "base64"));
    if (res.stderr_b64) await output.stderr(Buffer.from(res.stderr_b64, "base64"));
    if (res.truncated) output.truncated();
    const exitCode = requireExitStatus(res.exit_code, "lima /exec", { signal: res.signal });
    return Ran.exited(exitCode);
  }

  // ---- Capture / restore / retire ------------------------------------------

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const resources = await orUnknown("checkpoint", () => this.fetchResources(cx.signal));
    const found = resources.find((r) => r.name === target.resource || r.id === target.resource);
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    admitVerb("capture", target.resource, { kind: "listed", state: found!.state });

    return this.bridgeRequest<CaptureReceipt>(
      `/v1/instances/${encodeURIComponent(target.resource)}/captures`,
      {
        method: "POST",
        json: {
          key: cx.key,
          ...(target.generation !== undefined ? { expected_generation: target.generation } : {}),
        },
        timeoutMs: 120_000,
        signal: cx.signal,
      },
      { action: "checkpoint", resource: target.resource },
    );
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    const rawCaptureId = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    const resources = await orUnknown("restore", () => this.fetchResources(cx.signal));
    const targetName =
      "in_place" in request.into ? request.into.in_place.resource : request.into.new.name;
    const expectedGeneration =
      "in_place" in request.into ? request.into.in_place.generation : undefined;
    const mode = "in_place" in request.into ? "in_place" : "new";
    const existing = resources.find((r) => r.name === targetName || r.id === targetName);
    admitRestoreInto(
      request.into,
      existing ? { kind: "listed", state: existing.state } : { kind: "unlisted" },
    );

    const metadata =
      cx.metadata && Object.keys(cx.metadata).length > 0
        ? { ...cx.metadata }
        : {
            ...buildForgeMetadata({
              attemptKey: cx.key,
              instanceId: this.instanceId,
              daemon: cx.daemon,
            }),
          };

    return this.bridgeRequest<CaptureReceipt>(
      "/v1/captures/restore",
      {
        method: "POST",
        json: {
          key: cx.key,
          capture_id: rawCaptureId,
          scoped_capture: request.capture,
          mode,
          target_name: targetName,
          ...(expectedGeneration !== undefined ? { expected_generation: expectedGeneration } : {}),
          metadata,
        },
        timeoutMs: 120_000,
        signal: cx.signal,
      },
      { action: "restore", resource: targetName },
    );
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const rawCaptureId = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const query = new URLSearchParams({
      key: cx.key,
      resource: ref.resource,
      scoped_capture: ref.capture,
    });
    return this.bridgeRequest<CaptureReceipt>(
      `/v1/captures/${encodeURIComponent(rawCaptureId)}?${query.toString()}`,
      { method: "DELETE", signal: cx.signal },
      { action: "retire", resource: ref.capture },
    );
  }

  // ---- Lookup --------------------------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    if (attempted.verb === "run") {
      return FoundResult.unknown(`Lima does not reconcile run under key ${cx.key}`);
    }
    const opKey =
      attempted.verb === "start" || attempted.verb === "stop"
        ? `${cx.key}:${attempted.verb}`
        : cx.key;
    try {
      const found = await this.bridgeRequest<
        | { kind: "absent" }
        | { kind: "completed"; receipt: AllocationReceipt | TransitionReceipt | CaptureReceipt }
      >("/v1/lookup", {
        method: "POST",
        json: { key: opKey },
        signal: cx.signal,
      });
      if (found.kind === "absent") {
        return FoundResult.absent(`Lima bridge has no recorded operation for key ${opKey}`);
      }
      if ("changed" in found.receipt) {
        return FoundResult.completedMoved(found.receipt);
      }
      if ("capture" in found.receipt) {
        return FoundResult.completedCaptured(found.receipt);
      }
      return FoundResult.completedAllocated(found.receipt);
    } catch (err) {
      return FoundResult.unknown(err instanceof Error ? err.message : String(err));
    }
  }

  // ---- Preview, economics, readiness ---------------------------------------

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const resources = await this.fetchResources(cx.signal);
    const found = resources.find((r) => r.name === machine || r.id === machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Lima VM ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    return {
      url: `http://127.0.0.1:${port}`,
      token_protected: false,
    };
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let running = 0;
    try {
      const resources = await this.fetchResources(cx.signal);
      running = resources.filter((r) => r.state.kind === "running").length;
    } catch {
      // Bridge offline fallback.
    }
    const maxVms = this.config.max_vms ?? 16;
    const notes = [
      "Local Lima v2.3 VM runtime (macOS vz, Linux qemu; host home mounts disabled)",
      `${running} VM(s) running`,
    ];
    const bench = readBenchmarkNote(this.instanceId, {
      overridePath: this.config.benchmark_history_path,
      kind: "lima",
    });
    if (bench) notes.push(bench);

    return {
      currency: "USD",
      billing_model: "local_free",
      source: "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers: [
        {
          size: "local-vm",
          vcpu: this.config.cpus ?? 2,
          memory_mib: this.config.memory_mib ?? 2048,
          running_usd_per_hour: 0,
          stopped_usd_per_day: 0,
          available: true,
        },
      ],
      data_locality: { residency: "local" },
      quotas: {
        active_sandboxes: { used: running, limit: maxVms, remaining: Math.max(0, maxVms - running) },
        can_start: running < maxVms,
      },
      server_ttl_exempt: true,
      notes: notes.join(" · "),
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "runtime") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `lima has no readiness step ${step}`,
      );
    }
    try {
      const res = await this.net.http(DEST_LIMA_BRIDGE, {
        method: "GET",
        path: "/v1/ready",
        headers: { [LIMA_INSTANCE_HEADER]: this.instanceId },
        timeoutMs: 5_000,
      });
      if (res.status !== 200) {
        return { holds: false, detail: `Lima bridge /v1/ready returned HTTP ${res.status}` };
      }
      const data = parseUpstreamJson<{ holds?: boolean; detail?: string }>(res, {
        provider: "lima",
        action: "inventory",
        isWrite: false,
      });
      if (typeof data.holds !== "boolean") {
        throw invalidUpstreamEnvelope(res, "{ holds: boolean, detail: string }", {
          provider: "lima",
          action: "inventory",
          isWrite: false,
        });
      }
      return {
        holds: data.holds,
        detail: data.detail ?? (data.holds ? "Lima bridge reachable" : "Lima runtime unavailable"),
        ...(!data.holds
          ? { fix: "Install Lima (`limactl`) and start `bun providers/compute/lima/bridge/server.ts`." }
          : {}),
      };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: `Start the Lima bridge: \`bun providers/compute/lima/bridge/server.ts ${DEFAULT_LIMA_SOCKET}\`.`,
      };
    }
  }
}

export function createLimaProvider(): ComputeProviderApp<LimaConfig, LimaInstance> {
  return defineComputeProvider<LimaConfig, LimaInstance>({
    kind: "lima",
    package: { bundle: "sw-kind-lima", version: "0.1.0", publisher: "somewhere" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        socket: { type: "string", pattern: "^/", maxLength: 100 },
        cpus: { type: "integer", minimum: 1, maximum: 64 },
        memory_mib: { type: "integer", minimum: 256, maximum: MAX_MEMORY_MIB },
        arch: { type: "string", enum: ["amd64", "arm64"] },
        vm_type: { type: "string", enum: ["vz", "qemu"] },
        template: { type: "string", pattern: "^(?:template:)?[a-zA-Z0-9][a-zA-Z0-9._-]*$" },
        guest_home: { type: "string", pattern: "^/" },
        max_memory_mib: { type: "integer", minimum: 256, maximum: MAX_MEMORY_MIB },
        max_vms: { type: "integer", minimum: 1, maximum: 256 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: {
        architectures: ["amd64", "arm64"],
        isolation: "vm",
        persistence: "persistent",
        max_memory_mib: MAX_MEMORY_MIB,
        allocation: "allocate",
      },
      narrowing: {
        architectures: "/arch",
        max_memory_mib: "/max_memory_mib",
      },
      destinations: [
        {
          kind: "unix",
          name: DEST_LIMA_BRIDGE,
          pointer: "/socket",
          default: DEFAULT_LIMA_SOCKET,
        },
      ],
      ready: ["runtime"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new LimaInstance(setup.instance, config ?? {}, setup.net);
    },
  });
}
