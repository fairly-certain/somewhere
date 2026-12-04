/**
 * First-class `Forge.*` declarative resources backed by `swd` Intents:
 *   - `Somewhere.Machine`: allocate + start a machine on any configured provider
 *   - `Somewhere.Vpn`: attach a VPN profile and verify guest reachability
 *   - `Somewhere.Grant`: bind brokered, tokenless service access to a machine
 *   - `Somewhere.File`: content-hashed atomic guest file write
 *   - `Somewhere.Exec`: idempotent setup step with `check` probe
 *   - `Somewhere.Service`: background stack service with guest health readiness check
 */
import { createHash } from "node:crypto";
import {
  sleepAbortable,
  SomewhereClientError,
  type JsonValue,
  type ProviderViewRow,
} from "@somewhere/client";
import {
  estimateMachineCost,
  reconcileResource,
  registerResourceHandler,
  type ResourceHandler,
  type StateOptions,
} from "./engine.ts";

// ---------------------------------------------------------------------------
// Somewhere.Machine
// ---------------------------------------------------------------------------

export interface MachineProps {
  name?: string;
  provider?: string;
  memoryMiB?: number;
  arch?: string;
  base?: string;
  offline?: boolean;
  noCredentials?: boolean;
  noAgentCredentials?: boolean;
  /** If true, `down` stops the machine instead of deleting it. */
  retainOnDestroy?: boolean;
}

export interface MachineOutput {
  [key: string]: JsonValue;
  name: string;
  qualifiedName: string;
  provider: string;
  state: string;
  retainOnDestroy: boolean;
}

export type MachineRef = string | Pick<MachineOutput, "qualifiedName">;

function resolveMachineName(ref: MachineRef): string {
  return typeof ref === "string" ? ref : ref.qualifiedName;
}

const machineHandler: ResourceHandler<MachineProps, MachineOutput> = {
  type: "Somewhere.Machine",
  normalizeProps(props) {
    return {
      name: props.name ?? "",
      provider: props.provider ?? "auto",
      memoryMiB: props.memoryMiB ?? 4096,
      arch: props.arch ?? "amd64",
      base: props.base ?? "",
      retainOnDestroy: Boolean(props.retainOnDestroy),
    };
  },
  preview(id, props) {
    const name = props.name ?? id;
    const provider = props.provider ?? "auto";
    return {
      name,
      qualifiedName: provider !== "auto" ? `${provider}/${name}` : name,
      provider,
      state: "planned",
      retainOnDestroy: Boolean(props.retainOnDestroy),
    };
  },
  estimateCost(props, providers) {
    return estimateMachineCost(props, providers);
  },
  async create(ctx, props) {
    const name = props.name ?? ctx.id;
    const row = await ctx.client.ensureMachine({
      name,
      provider: props.provider,
      memoryMiB: props.memoryMiB,
      arch: props.arch,
      base: props.base,
      offline: props.offline,
      noCredentials: props.noCredentials,
      noAgentCredentials: props.noAgentCredentials,
    });
    return {
      name,
      qualifiedName: row.machine,
      provider: String(row.provider ?? props.provider ?? "auto"),
      state: String(row.state ?? "running"),
      retainOnDestroy: Boolean(props.retainOnDestroy),
    };
  },
  async delete(ctx, prior) {
    if (prior.retainOnDestroy) {
      await ctx.client.stopMachine(prior.qualifiedName);
    } else {
      await ctx.client.deleteMachine(prior.qualifiedName, { force: true });
    }
  },
};
registerResourceHandler(machineHandler);

// ---------------------------------------------------------------------------
// Somewhere.Vpn
// ---------------------------------------------------------------------------

export interface VpnProps {
  machine: MachineRef;
  profile: string;
  verifyHosts?: string[];
}

export interface VpnOutput {
  [key: string]: JsonValue | undefined;
  machine: string;
  profile: string;
  verifiedHosts: string[];
  mode?: string;
  attemptKey?: string;
  tailnetResource?: string;
}

export interface GuestRunner {
  runInGuest(guest: string, argv: string[]): Promise<{ status: number; stdout: string; stderr: string }>;
}

export interface NetworkServiceTarget {
  service: string;
  host: string;
  port: number;
  protocol: "https" | "http" | "tcp" | "ssh" | string;
  dns: "private" | "public" | string;
}

export interface NetworkInstance {
  describe(): { kind: string; [key: string]: unknown };
  establish(
    attemptKey: string,
    request: { guest: string; scope: string; services: NetworkServiceTarget[] },
    guest: GuestRunner,
  ): Promise<Array<{ id: string; [key: string]: unknown }>>;
  verify(
    request: { guest: string; scope: string; services: NetworkServiceTarget[] },
    guest: GuestRunner,
  ): Promise<Array<{ service: string; holds: boolean; evidence: string; [key: string]: unknown }>>;
  release(
    attemptKey: string,
    request: { guest: string; scope: string },
    guest: GuestRunner,
  ): Promise<unknown>;
}

export type VpnDriverFactory = (opts: {
  machine: string;
  profile: string;
  providerKind: string;
}) => NetworkInstance;

const vpnDrivers = new Map<string, VpnDriverFactory>();

/**
 * Registers an optional client-side `NetworkInstance` driver for a compute provider kind
 * so external network providers can plug into `Somewhere.Vpn` without `@somewhere/alchemy`
 * importing concrete provider implementations directly.
 */
export function registerVpnDriver(providerKind: string, factory: VpnDriverFactory): () => void {
  const key = providerKind.trim().toLowerCase();
  vpnDrivers.set(key, factory);
  return () => {
    if (vpnDrivers.get(key) === factory) {
      vpnDrivers.delete(key);
    }
  };
}

async function resolveProviderKind(
  client: { listProviders(): Promise<ProviderViewRow[]> },
  machine: string,
): Promise<string> {
  const slash = machine.indexOf("/");
  const prefix = slash > 0 ? machine.slice(0, slash) : "";
  if (!prefix) return "";
  try {
    const rows = await client.listProviders();
    const matched = rows.find((r) => r.instance === prefix || r.kind === prefix);
    if (matched) return matched.kind.toLowerCase();
  } catch {
    // fall back to instance prefix
  }
  return prefix.toLowerCase();
}

function makeForgedGuestRunner(
  client: { exec(machine: string, argv: string[], opts?: { timeoutSeconds?: number }): Promise<{ status: number; stdout: string; stderr: string }> },
): GuestRunner {
  return {
    async runInGuest(guest, argv) {
      const res = await client.exec(guest, argv, { timeoutSeconds: 180 });
      return { status: res.status, stdout: res.stdout, stderr: res.stderr };
    },
  };
}

const vpnHandler: ResourceHandler<VpnProps, VpnOutput> = {
  type: "Somewhere.Vpn",
  normalizeProps(props) {
    return {
      machine: resolveMachineName(props.machine),
      profile: props.profile,
      verifyHosts: [...(props.verifyHosts ?? [])].sort(),
    };
  },
  preview(_id, props) {
    return {
      machine: resolveMachineName(props.machine),
      profile: props.profile,
      verifiedHosts: [...(props.verifyHosts ?? [])],
    };
  },
  async create(ctx, props) {
    const machine = resolveMachineName(props.machine);
    const hosts = [...(props.verifyHosts ?? [])];
    const providerKind = await resolveProviderKind(ctx.client, machine);
    const driverFactory = providerKind ? vpnDrivers.get(providerKind) : undefined;
    if (driverFactory) {
      const driver = driverFactory({ machine, profile: props.profile, providerKind });
      const guestRunner = makeForgedGuestRunner(ctx.client);
      const guestName = machine.includes("/") ? machine.slice(machine.indexOf("/") + 1) : machine;
      const attemptKey = `alchemy-vpn-${ctx.id}-${guestName}-${props.profile}`;
      const services = hosts.map((host) => ({
        service: host,
        host,
        port: 443,
        protocol: "https" as const,
        dns: "private" as const,
      }));
      const owned = await driver.establish(
        attemptKey,
        { guest: machine, scope: `vpn:${props.profile}`, services },
        guestRunner,
      );
      if (services.length > 0) {
        const rows = await driver.verify(
          { guest: machine, scope: `vpn:${props.profile}`, services },
          guestRunner,
        );
        const failed = rows.filter((r) => !r.holds);
        if (failed.length > 0) {
          throw new Error(
            `${driver.describe().kind} verification failed for ${machine}: ${failed.map((f) => `${f.service} (${f.evidence})`).join("; ")}`,
          );
        }
      }
      return {
        machine,
        profile: props.profile,
        verifiedHosts: hosts,
        mode: driver.describe().kind,
        attemptKey,
        tailnetResource: owned[0]?.id ?? "",
      };
    }

    await ctx.client.vpnOn(props.profile, { machine, verifyHosts: hosts });
    return {
      machine,
      profile: props.profile,
      verifiedHosts: hosts,
      mode: "host-gateway",
    };
  },
  async delete(ctx, prior) {
    if (prior.mode && prior.mode !== "host-gateway" && prior.attemptKey) {
      const providerKind = await resolveProviderKind(ctx.client, prior.machine);
      const driverFactory = providerKind ? vpnDrivers.get(providerKind) : undefined;
      if (driverFactory) {
        const driver = driverFactory({
          machine: prior.machine,
          profile: prior.profile,
          providerKind,
        });
        const guestRunner = makeForgedGuestRunner(ctx.client);
        await driver.release(
          prior.attemptKey,
          { guest: prior.machine, scope: `vpn:${prior.profile}` },
          guestRunner,
        );
      }
    }
  },
};
registerResourceHandler(vpnHandler);

// ---------------------------------------------------------------------------
// Somewhere.Grant
// ---------------------------------------------------------------------------

export interface GrantProps {
  machine: MachineRef;
  service: string;
  scope?: string;
}

export interface GrantOutput {
  [key: string]: JsonValue;
  machine: string;
  service: string;
  scope: string;
}

const grantHandler: ResourceHandler<GrantProps, GrantOutput> = {
  type: "Somewhere.Grant",
  normalizeProps(props) {
    return {
      machine: resolveMachineName(props.machine),
      service: props.service,
      scope: props.scope ?? "default",
    };
  },
  preview(_id, props) {
    return {
      machine: resolveMachineName(props.machine),
      service: props.service,
      scope: props.scope ?? "default",
    };
  },
  async create(ctx, props) {
    const machine = resolveMachineName(props.machine);
    await ctx.client.grantAccess(machine, props.service);
    return {
      machine,
      service: props.service,
      scope: props.scope ?? "default",
    };
  },
  async delete(ctx, prior) {
    await ctx.client.revokeAccess(prior.machine, prior.service);
  },
};
registerResourceHandler(grantHandler);

// ---------------------------------------------------------------------------
// Somewhere.File
// ---------------------------------------------------------------------------

export interface FileProps {
  machine: MachineRef;
  path: string;
  content: string;
  mode?: string;
  removeOnDestroy?: boolean;
}

export interface FileOutput {
  [key: string]: JsonValue;
  machine: string;
  path: string;
  sha256: string;
  mode: string;
  removeOnDestroy: boolean;
}

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const fileHandler: ResourceHandler<FileProps, FileOutput> = {
  type: "Somewhere.File",
  normalizeProps(props) {
    return {
      machine: resolveMachineName(props.machine),
      path: props.path,
      sha256: sha256Text(props.content),
      mode: props.mode ?? "0644",
      removeOnDestroy: Boolean(props.removeOnDestroy),
    };
  },
  preview(_id, props) {
    return {
      machine: resolveMachineName(props.machine),
      path: props.path,
      sha256: sha256Text(props.content),
      mode: props.mode ?? "0644",
      removeOnDestroy: Boolean(props.removeOnDestroy),
    };
  },
  async create(ctx, props) {
    const machine = resolveMachineName(props.machine);
    const mode = props.mode ?? "0644";
    await ctx.client.writeFile(machine, props.path, props.content, { mode });
    return {
      machine,
      path: props.path,
      sha256: sha256Text(props.content),
      mode,
      removeOnDestroy: Boolean(props.removeOnDestroy),
    };
  },
  async delete(ctx, prior) {
    if (prior.removeOnDestroy) {
      await ctx.client.exec(prior.machine, ["rm", "-f", prior.path]);
    }
  },
};
registerResourceHandler(fileHandler);

// ---------------------------------------------------------------------------
// Somewhere.Exec
// ---------------------------------------------------------------------------

export interface ExecProps {
  machine: MachineRef;
  /** Reconcilable probe command: if exit status is 0, `run` is skipped. */
  check?: string[];
  run: string[];
  cwd?: string;
  env?: Record<string, string>;
  onDestroy?: string[];
  /** Optional trigger string to force re-execution when inputs outside `run` change. */
  trigger?: string;
}

export interface ExecOutput {
  [key: string]: JsonValue;
  machine: string;
  skipped: boolean;
  stdout: string;
  onDestroy: string[];
}

const execHandler: ResourceHandler<ExecProps, ExecOutput> = {
  type: "Somewhere.Exec",
  normalizeProps(props) {
    return {
      machine: resolveMachineName(props.machine),
      check: props.check ?? [],
      run: props.run,
      cwd: props.cwd ?? "",
      env: props.env ?? {},
      onDestroy: props.onDestroy ?? [],
      trigger: props.trigger ?? "",
    };
  },
  preview(_id, props) {
    return {
      machine: resolveMachineName(props.machine),
      skipped: false,
      stdout: "",
      onDestroy: props.onDestroy ?? [],
    };
  },
  async create(ctx, props) {
    const machine = resolveMachineName(props.machine);
    if (props.check && props.check.length > 0) {
      const probe = await ctx.client.exec(machine, props.check, {
        cwd: props.cwd,
        env: props.env,
      });
      if (probe.status === 0) {
        return {
          machine,
          skipped: true,
          stdout: probe.stdout.trim(),
          onDestroy: props.onDestroy ?? [],
        };
      }
    }

    const res = await ctx.client.exec(machine, props.run, {
      cwd: props.cwd,
      env: props.env,
    });
    if (res.status !== 0) {
      throw new SomewhereClientError(
        "SW_EXEC_FAILED",
        `Somewhere.Exec ${ctx.id} failed in ${machine} (exit ${res.status}): ${res.stderr.trim() || res.stdout.trim()}`,
      );
    }
    return {
      machine,
      skipped: false,
      stdout: res.stdout.trim(),
      onDestroy: props.onDestroy ?? [],
    };
  },
  async delete(ctx, prior) {
    if (prior.onDestroy.length > 0) {
      await ctx.client.exec(prior.machine, prior.onDestroy);
    }
  },
};
registerResourceHandler(execHandler);

// ---------------------------------------------------------------------------
// Somewhere.Service
// ---------------------------------------------------------------------------

export interface ServiceProps {
  machine: MachineRef;
  name?: string;
  cwd?: string;
  cmd: string[];
  port?: number;
  healthUrl?: string;
  healthCheck?: string[];
  stopCmd?: string[];
  env?: Record<string, string>;
}

export interface ServiceOutput {
  [key: string]: JsonValue;
  machine: string;
  name: string;
  port: number;
  healthy: boolean;
  pidFile: string;
  stopCmd: string[];
}

export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

export function buildServiceCheckArgv(props: ServiceProps): string[] | undefined {
  if (props.healthCheck && props.healthCheck.length > 0) {
    return [...props.healthCheck];
  }
  if (props.healthUrl) {
    return ["sh", "-lc", `curl -fsS --max-time 3 ${shellQuote(props.healthUrl)} >/dev/null`];
  }
  if (props.port) {
    return ["nc", "-z", "-w", "2", "127.0.0.1", String(props.port)];
  }
  return undefined;
}

export function buildServiceStartScript(id: string, props: ServiceProps): {
  name: string;
  pidFile: string;
  logFile: string;
  startScript: string;
} {
  const name = (props.name ?? id).replace(/[^a-zA-Z0-9._-]/g, "-");
  const pidFile = `/tmp/forge-svc-${name}.pid`;
  const logFile = `/tmp/forge-svc-${name}.log`;
  const quotedCmd = props.cmd.map(shellQuote).join(" ");
  const cdLine = props.cwd ? `cd ${shellQuote(props.cwd)}` : ":";
  const startScript = [
    "set -eu",
    cdLine,
    `nohup ${quotedCmd} >${shellQuote(logFile)} 2>&1 </dev/null &`,
    `echo $! > ${shellQuote(pidFile)}`,
  ].join("\n");
  return { name, pidFile, logFile, startScript };
}

/**
 * Polls a guest health-check command until it returns exit status 0 or exhausts `attempts`.
 * Uses portable `setTimeout`-based `sleepAbortable` so it works identically in Node.js and Bun.
 */
export async function waitForServiceHealth(
  execFn: (machine: string, argv: string[]) => Promise<{ status: number }>,
  machine: string,
  checkArgv: string[],
  opts?: { attempts?: number; intervalMs?: number; signal?: AbortSignal },
): Promise<boolean> {
  const attempts = Math.max(1, opts?.attempts ?? 15);
  const intervalMs = Math.max(0, opts?.intervalMs ?? 250);
  for (let i = 0; i < attempts; i++) {
    if (opts?.signal?.aborted) return false;
    const probe = await execFn(machine, checkArgv);
    if (probe.status === 0) {
      return true;
    }
    if (i + 1 < attempts) {
      await sleepAbortable(intervalMs, opts?.signal);
    }
  }
  return false;
}

const serviceHandler: ResourceHandler<ServiceProps, ServiceOutput> = {
  type: "Somewhere.Service",
  normalizeProps(props) {
    return {
      machine: resolveMachineName(props.machine),
      name: props.name ?? "",
      cwd: props.cwd ?? "",
      cmd: props.cmd,
      port: props.port ?? 0,
      healthUrl: props.healthUrl ?? "",
      healthCheck: props.healthCheck ?? [],
      stopCmd: props.stopCmd ?? [],
      env: props.env ?? {},
    };
  },
  preview(id, props) {
    const { name, pidFile } = buildServiceStartScript(id, props);
    return {
      machine: resolveMachineName(props.machine),
      name,
      port: props.port ?? 0,
      healthy: false,
      pidFile,
      stopCmd: props.stopCmd ?? [],
    };
  },
  async create(ctx, props) {
    const machine = resolveMachineName(props.machine);
    const { name, pidFile, startScript } = buildServiceStartScript(ctx.id, props);
    const checkArgv = buildServiceCheckArgv(props);

    // If health check already succeeds, treat service as already healthy & running.
    if (checkArgv) {
      const pre = await ctx.client.exec(machine, checkArgv);
      if (pre.status === 0) {
        return {
          machine,
          name,
          port: props.port ?? 0,
          healthy: true,
          pidFile,
          stopCmd: props.stopCmd ?? [],
        };
      }
    }

    const started = await ctx.client.exec(machine, ["sh", "-c", startScript], {
      env: props.env,
    });
    if (started.status !== 0) {
      throw new SomewhereClientError(
        "SW_SERVICE_START_FAILED",
        `Somewhere.Service ${name} failed to start in ${machine}: ${started.stderr.trim() || started.stdout.trim()}`,
      );
    }

    let healthy = true;
    if (checkArgv) {
      healthy = await waitForServiceHealth(
        (m, argv) => ctx.client.exec(m, argv),
        machine,
        checkArgv,
        { attempts: 15, intervalMs: 250 },
      );
      if (!healthy) {
        throw new SomewhereClientError(
          "SW_SERVICE_UNHEALTHY",
          `Somewhere.Service ${name} did not pass readiness check in ${machine}`,
        );
      }
    }

    return {
      machine,
      name,
      port: props.port ?? 0,
      healthy,
      pidFile,
      stopCmd: props.stopCmd ?? [],
    };
  },
  async delete(ctx, prior) {
    if (prior.stopCmd.length > 0) {
      await ctx.client.exec(prior.machine, prior.stopCmd);
      return;
    }
    await ctx.client.exec(prior.machine, [
      "sh",
      "-c",
      `if [ -r ${shellQuote(prior.pidFile)} ]; then kill "$(cat ${shellQuote(prior.pidFile)})" 2>/dev/null || true; rm -f ${shellQuote(prior.pidFile)}; fi`,
    ]);
  },
};
registerResourceHandler(serviceHandler);

// ---------------------------------------------------------------------------
// Public `Forge.*` namespace
// ---------------------------------------------------------------------------

export const Somewhere = {
  state(opts?: StateOptions): StateOptions {
    const context = opts?.context?.trim();
    return {
      ...(opts?.rootDir !== undefined ? { rootDir: opts.rootDir } : {}),
      ...(context ? { context } : {}),
    };
  },
  Machine(id: string, props: MachineProps): Promise<MachineOutput> {
    return reconcileResource(machineHandler, id, props);
  },
  Vpn(id: string, props: VpnProps): Promise<VpnOutput> {
    return reconcileResource(vpnHandler, id, props);
  },
  Grant(id: string, props: GrantProps): Promise<GrantOutput> {
    return reconcileResource(grantHandler, id, props);
  },
  File(id: string, props: FileProps): Promise<FileOutput> {
    return reconcileResource(fileHandler, id, props);
  },
  Exec(id: string, props: ExecProps): Promise<ExecOutput> {
    return reconcileResource(execHandler, id, props);
  },
  Service(id: string, props: ServiceProps): Promise<ServiceOutput> {
    return reconcileResource(serviceHandler, id, props);
  },
};
