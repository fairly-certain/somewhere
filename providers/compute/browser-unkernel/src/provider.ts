/**
 * Experimental Somewhere compute provider for browser-tab and mobile Wasm Linux spaces (`unkernel`).
 *
 * Each connected browser tab or phone/tablet node boots Linux 7.x in WebAssembly with `/workspace`
 * mounted over 9p and connects outbound via reverse WebSocket or authenticated `/guest/*` routes
 * to the bridge (`bridge/server.ts`). This bundle talks to the bridge over a declared Unix domain
 * socket (`deps.http`), keeping the provider process strictly inside `swd`'s network-unshared
 * confinement box.
 */
import {
  admitVerb,
  buildGuestRunCommand,
  defineComputeProvider,
  FoundResult,
  invalidUpstreamEnvelope,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  Reason,
  Refusal,
  requireExitStatus,
  resolveGuestWorkdir,
  State,
  type Attempted,
  type ComputeInstance,
  type ComputeProviderApp,
  type EffectContext,
  type Found,
  type InventoryPage,
  type InventoryQuery,
  type JsonValue,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type PreviewAccess,
  type ProviderEconomics,
  type RanResult,
  type ReadContext,
  type ReadinessReading,
  type Resource,
  type RunOutputWriter,
  type RunRequest,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEST_BRIDGE = "bridge";
export const DEFAULT_SOCKET = "/tmp/sw-browser-space.sock";
export const DEFAULT_HTTP_BASE = "http://127.0.0.1:4321";

export interface BrowserUnkernelConfig {
  socket?: string;
  http_base?: string;
  max_memory_mib?: number;
}

export interface BridgeSpace {
  id: string;
  name: string;
  generation?: number;
  state: string;
  visibility?: string;
  distro?: string;
  boot_ms?: number | null;
}

export function mapSpaceState(space: BridgeSpace): MachineState {
  if (space.state === "running") return State.running();
  if (space.state === "paused") return State.paused(space.visibility || "hidden");
  if (space.state === "booting") return State.moving("booting");
  return State.stopped();
}

export function spaceToResource(space: BridgeSpace): Resource {
  return {
    id: `res_browser_${space.name}`,
    name: space.name,
    generation: space.generation ?? 1,
    state: mapSpaceState(space),
    platform: { os: "linux", arch: "arm64" },
    actions: ["start", "stop"],
  };
}

export class BrowserUnkernelInstance implements ComputeInstance {
  constructor(
    private readonly instanceId: string,
    private readonly config: BrowserUnkernelConfig,
    private readonly net: Net,
  ) {}

  private async fetchSpaces(signal?: AbortSignal): Promise<BridgeSpace[]> {
    const res = await this.net.http(DEST_BRIDGE, {
      method: "GET",
      path: "/v1/spaces",
      timeoutMs: 5_000,
      signal,
    });
    if (res.status !== 200) {
      throw new Error(`bridge /v1/spaces returned HTTP ${res.status}`);
    }
    const body = parseUpstreamJson<{ spaces?: unknown }>(res, {
      provider: "browser-unkernel",
      action: "inventory",
      isWrite: false,
    });
    if (!body || typeof body !== "object" || !Array.isArray(body.spaces)) {
      throw invalidUpstreamEnvelope(res, "{ spaces: [...] }", {
        provider: "browser-unkernel",
        action: "inventory",
        isWrite: false,
      });
    }
    return body.spaces as BridgeSpace[];
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      let spaces = await this.fetchSpaces(cx.signal);
      if (query.names && query.names.length > 0) {
        const wanted = new Set(query.names);
        spaces = spaces.filter((s) => wanted.has(s.name));
      }
      return {
        resources: spaces.map(spaceToResource),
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

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const spaces = await orUnknown(action, () => this.fetchSpaces(cx.signal));
    const found = spaces.find((s) => s.name === target.resource);
    if (!found) {
      admitVerb(action, target.resource, { kind: "unlisted" });
    }
    const curState = mapSpaceState(found!);
    admitVerb(action, target.resource, { kind: "listed", state: curState });
    const currentGen = found!.generation ?? 1;
    const desired: "running" | "stopped" = action === "start" ? "running" : "stopped";
    if (curState.kind === desired && (target.generation === undefined || currentGen === target.generation)) {
      return {
        action,
        resource: spaceToResource(found!),
        changed: false,
        repeated: false,
        native: found as unknown as JsonValue,
      };
    }

    // Send POST to bridge first even when `currentGen !== target.generation` so an idempotent
    // retry of an already-applied transition replays its recorded 200 receipt instead of failing
    // its own generation fence, while a genuinely stale generation returns 409 from the bridge.
    const res = await orUnknown(action, () =>
      this.net.http(DEST_BRIDGE, {
        method: "POST",
        path: `/v1/spaces/${encodeURIComponent(target.resource)}/${action}`,
        json: target.generation !== undefined ? { expected_generation: target.generation } : {},
        headers: { "Idempotency-Key": `${cx.key}:${action}` },
        timeoutMs: 10_000,
        signal: cx.signal,
      }),
    );
    if (res.status === 409) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} generation changed concurrently during ${action}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }
    if (res.status === 404) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `no connected browser tab named ${target.resource}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }
    if (res.status !== 200) {
      throw new OutcomeUnknown(action, `bridge /v1/spaces/${target.resource}/${action} returned HTTP ${res.status}`);
    }
    const payload = parseUpstreamJson<{ space?: BridgeSpace; changed?: boolean }>(res, {
      provider: "browser-unkernel",
      action,
      resource: target.resource,
      isWrite: true,
    });
    const updated = payload.space ?? {
      ...found!,
      state: desired,
      generation: currentGen + 1,
    };
    return {
      action,
      resource: spaceToResource(updated),
      changed: payload.changed ?? true,
      repeated: res.header("idempotent-replayed") === "true",
      native: updated as unknown as JsonValue,
    };
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    return FoundResult.unknown(
      `browser-unkernel ${attempted.verb} under key ${cx.key} on ${this.instanceId} is not replayed from lookup`,
    );
  }

  async run(
    cx: EffectContext,
    request: RunRequest,
    output: RunOutputWriter,
  ): Promise<RanResult> {
    const cwd = resolveGuestWorkdir(request.dir, "/workspace", {
      action: "exec",
      resource: request.machine,
    });
    const joined = buildGuestRunCommand(
      {
        machine: request.machine,
        argv: request.argv,
        dir: request.dir,
        env: { HOME: "/workspace", ...(request.env ?? {}) },
      },
      { home: "/workspace", cdHome: false },
    );

    let spaces: BridgeSpace[];
    try {
      spaces = await this.fetchSpaces(cx.signal);
    } catch (err) {
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    const found = spaces.find((s) => s.name === request.machine);
    if (!found) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `no connected browser tab named ${request.machine}`,
      )
        .withAction("exec")
        .withResource(request.machine);
    }
    const state = mapSpaceState(found);
    if (state.kind !== "running") {
      return Ran.notRunning(state);
    }

    let res;
    try {
      res = await this.net.http(DEST_BRIDGE, {
        method: "POST",
        path: `/v1/spaces/${encodeURIComponent(request.machine)}/exec`,
        json: {
          argv: ["sh", "-c", joined],
          cwd,
          ...(request.stdin && request.stdin.byteLength > 0
            ? { stdin_b64: Buffer.from(request.stdin).toString("base64") }
            : {}),
          timeout_ms: Math.max(15_000, request.timeoutMs),
        },
        timeoutMs: Math.max(20_000, request.timeoutMs + 5_000),
        signal: cx.signal,
      });
    } catch (err) {
      if (err instanceof NetError && err.kind === "timeout") {
        throw new Refusal(
          Reason.SW_PROVIDER_TIMEOUT,
          `command on browser tab ${request.machine} timed out`,
        )
          .withAction("exec")
          .withResource(request.machine);
      }
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }

    if (res.status !== 200) {
      throw new OutcomeUnknown(
        "exec",
        `browser bridge exec returned HTTP ${res.status}: ${res.text()}`,
      );
    }
    const ran = parseUpstreamJson<{
      exit_code?: unknown;
      signal?: unknown;
      stdout_b64?: string;
      stderr_b64?: string;
    }>(res, { provider: "browser-unkernel", action: "exec", resource: request.machine, isWrite: true });
    if (ran.stdout_b64) await output.stdout(Buffer.from(ran.stdout_b64, "base64"));
    if (ran.stderr_b64) await output.stderr(Buffer.from(ran.stderr_b64, "base64"));
    return Ran.exited(requireExitStatus(ran.exit_code, "browser-unkernel /exec", { signal: ran.signal }));
  }

  async preview(_cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const base = (this.config.http_base ?? DEFAULT_HTTP_BASE).replace(/\/+$/, "");
    return {
      url: `${base}/v1/spaces/${encodeURIComponent(machine)}/preview/${port}/`,
      token_protected: false,
    };
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let running = 0;
    try {
      const spaces = await this.fetchSpaces(cx.signal);
      running = spaces.filter((s) => s.state === "running").length;
    } catch {
      // Static fallback when bridge is not running.
    }
    return {
      currency: "USD",
      billing_model: "local_free",
      source: "provider_default",
      as_of: "2026-11-28",
      observed_at: cx.clock.now().toISOString(),
      tiers: [
        {
          size: "tab",
          vcpu: 1,
          memory_mib: 512,
          running_usd_per_hour: 0,
          stopped_usd_per_day: 0,
          available: true,
        },
      ],
      data_locality: { residency: "local" },
      quotas: {
        active_sandboxes: { used: running, limit: 16, remaining: Math.max(0, 16 - running) },
        can_start: false,
      },
      notes: `Browser-tab Wasm Linux (unkernel Alpine 3.24) · volatile foreground browser/mobile tab (OPFS + Wake Lock) · ${running} tab(s) connected`,
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "bridge") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `browser-unkernel has no readiness step ${step}`,
      );
    }
    try {
      const res = await this.net.http(DEST_BRIDGE, {
        method: "GET",
        path: "/v1/health",
        timeoutMs: 3_000,
      });
      if (res.status !== 200) {
        return { holds: false, detail: `bridge /v1/health returned HTTP ${res.status}` };
      }
      const data = parseUpstreamJson<{ spaces?: number }>(res, {
        provider: "browser-unkernel",
        action: "inventory",
        isWrite: false,
      });
      return {
        holds: true,
        detail: `unkernel browser bridge reachable (${data.spaces ?? 0} tab(s) connected)`,
      };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Start the bridge: (cd providers/compute/browser-unkernel/bridge && bun install && bun run start).",
      };
    }
  }
}

export function createBrowserUnkernelProvider(): ComputeProviderApp<
  BrowserUnkernelConfig,
  BrowserUnkernelInstance
> {
  return defineComputeProvider<BrowserUnkernelConfig, BrowserUnkernelInstance>({
    kind: "browser-unkernel",
    package: {
      bundle: "sw-kind-browser-unkernel",
      version: "0.1.0",
      publisher: "somewhere",
    },
    verbs: ["inventory", "start", "stop", "run"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        socket: { type: "string", minLength: 1 },
        http_base: { type: "string", minLength: 1 },
        max_memory_mib: { type: "integer", minimum: 128, maximum: 4096 },
      },
    },
    describe: {
      constraints: {
        architectures: ["arm64"],
        isolation: "container",
        persistence: "ephemeral",
        max_memory_mib: 1024,
        allocation: "enroll",
      },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [
        {
          kind: "unix",
          name: DEST_BRIDGE,
          pointer: "/socket",
          default: DEFAULT_SOCKET,
        },
      ],
      ready: ["bridge"],
      economics: true,
      inFlight: 4,
    },
    configure(config, setup) {
      return new BrowserUnkernelInstance(setup.instance, config ?? {}, setup.net);
    },
  });
}
