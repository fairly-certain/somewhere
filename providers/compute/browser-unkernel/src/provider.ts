/**
 * Experimental Somewhere compute provider for browser-tab Wasm Linux spaces (`unkernel`).
 *
 * Each connected browser tab boots Linux 7.x in WebAssembly with `/workspace` mounted over 9p
 * and connects outbound via reverse WebSocket to the local bridge (`bridge/server.ts`). This
 * bundle talks to the bridge over a declared Unix domain socket (`deps.http`), keeping the
 * provider process strictly inside `swd`'s network-unshared confinement box.
 */
import {
  defineComputeProvider,
  FoundResult,
  NetError,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  Reason,
  Refusal,
  shellQuote,
  State,
  type Attempted,
  type ComputeInstance,
  type ComputeProviderApp,
  type EffectContext,
  type Found,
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
  type RunOutputWriter,
  type RunRequest,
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
    generation: 1,
    state: mapSpaceState(space),
    platform: { os: "linux", arch: "arm64" },
    actions: [],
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
    const body = res.json<{ spaces?: BridgeSpace[] }>();
    return body.spaces ?? [];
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

    const cwd =
      request.dir === "home"
        ? "/workspace"
        : `/workspace/${request.dir.under_home}`;

    const envEntries: Array<[string, string]> = [
      ["HOME", "/workspace"],
      ...Object.entries(request.env ?? {}),
    ];
    const envPrefix = `env ${envEntries.map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ")} `;
    const joined = `${envPrefix}${request.argv.map(shellQuote).join(" ")}`;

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
      exit_code?: number | null;
      signal?: number | string | null;
      stdout_b64?: string;
      stderr_b64?: string;
    }>(res, { provider: "browser-unkernel", action: "exec", resource: request.machine, isWrite: true });
    if (ran.stdout_b64) await output.stdout(Buffer.from(ran.stdout_b64, "base64"));
    if (ran.stderr_b64) await output.stderr(Buffer.from(ran.stderr_b64, "base64"));
    if (typeof ran.signal === "number" && Number.isInteger(ran.signal) && ran.signal > 0) {
      return Ran.exited(128 + ran.signal);
    }
    if (typeof ran.signal === "string" && ran.signal.trim().length > 0) {
      const sigMap: Record<string, number> = {
        SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGILL: 4, SIGTRAP: 5, SIGABRT: 6,
        SIGBUS: 7, SIGFPE: 8, SIGKILL: 9, SIGSEGV: 11, SIGPIPE: 13, SIGALRM: 14, SIGTERM: 15,
      };
      const normalized = ran.signal.trim().toUpperCase();
      const sigNum = sigMap[normalized] ?? sigMap[`SIG${normalized}`];
      if (sigNum !== undefined) return Ran.exited(128 + sigNum);
      throw new OutcomeUnknown("exec", `browser tab command terminated by signal ${ran.signal}`);
    }
    if (typeof ran.exit_code === "number" && Number.isInteger(ran.exit_code)) {
      return Ran.exited(ran.exit_code);
    }
    throw new OutcomeUnknown(
      "exec",
      `browser bridge returned no exit_code (exit_code=${String(ran.exit_code)}, signal=${String(ran.signal)})`,
    );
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
      notes: `Browser-tab Wasm Linux (unkernel Alpine 3.24) · ${running} tab(s) connected`,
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
      const data = res.json<{ spaces?: number }>();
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
    verbs: ["inventory", "run"],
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
