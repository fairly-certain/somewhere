/**
 * Tailscale Serve ingress provider (`providers/ingress/tailscale-serve`).
 *
 * Exposes `swd`-guarded loopback endpoints over the host's trusted `*.ts.net` HTTPS
 * certificate on dedicated ports (`8443..=8499`) so phones, tablets, and colleagues on the
 * same Tailnet get trusted HTTPS + mobile 1Password with zero DNS-01 credentials or custom CAs.
 *
 * Every share is tagged with its `owner_attempt` in local state; `revoke` refuses to tear down
 * a port owned by a different attempt.
 */
import {
  defineIngressProvider,
  INGRESS_VERBS_ALL,
  Reason,
  Refusal,
  type IngressExposeRequest,
  type IngressExposure,
  type IngressInstance,
  type IngressLookupResult,
  type IngressProviderApp,
  type IngressRevokeRequest,
  type IngressRevokeResult,
  type IngressVerifyRequest,
  type IngressVerifyResult,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_MIN_HTTPS_PORT = 8443;
export const DEFAULT_MAX_HTTPS_PORT = 8499;

export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export type CommandRunner = (argv: string[]) => Promise<CommandResult>;

export interface TailscaleServeOptions {
  runner?: CommandRunner;
  tailscaleBin?: string;
  minHttpsPort?: number;
  maxHttpsPort?: number;
}

async function defaultCommandRunner(argv: string[]): Promise<CommandResult> {
  const proc = Bun.spawn(argv, { stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { exitCode, stdout, stderr };
}

function normalizeDnsName(raw: string): string {
  return raw.trim().replace(/\.+$/, "");
}

function parseTailnetDnsName(statusJson: string): string {
  const parsed = JSON.parse(statusJson) as {
    BackendState?: string;
    Self?: { DNSName?: string };
  };
  if (parsed.BackendState && parsed.BackendState !== "Running") {
    throw new Refusal(
      Reason.SW_PROVIDER_UNAVAILABLE,
      `tailscale backend is ${parsed.BackendState}, not Running`,
    );
  }
  const dns = normalizeDnsName(parsed.Self?.DNSName ?? "");
  if (!dns) {
    throw new Refusal(
      Reason.SW_PROVIDER_UNAVAILABLE,
      "tailscale status --json returned no Self.DNSName (enable MagicDNS / HTTPS certs on the tailnet)",
    );
  }
  return dns;
}

function parseUsedHttpsPorts(serveStatusJson: string): Set<number> {
  const used = new Set<number>();
  if (!serveStatusJson.trim()) return used;
  try {
    const parsed = JSON.parse(serveStatusJson) as {
      TCP?: Record<string, { HTTPS?: boolean }>;
      Web?: Record<string, unknown>;
    };
    if (parsed.TCP) {
      for (const portKey of Object.keys(parsed.TCP)) {
        const port = Number.parseInt(portKey, 10);
        if (Number.isInteger(port) && port > 0 && port <= 65535) {
          used.add(port);
        }
      }
    }
    if (parsed.Web) {
      for (const hostPort of Object.keys(parsed.Web)) {
        const idx = hostPort.lastIndexOf(":");
        if (idx >= 0) {
          const port = Number.parseInt(hostPort.slice(idx + 1), 10);
          if (Number.isInteger(port) && port > 0 && port <= 65535) {
            used.add(port);
          }
        }
      }
    }
  } catch {
    // Empty or non-JSON status means no active serve handlers.
  }
  return used;
}

export class TailscaleServeInstance implements IngressInstance {
  private readonly runner: CommandRunner;
  private readonly bin: string;
  private readonly minPort: number;
  private readonly maxPort: number;
  private readonly owned = new Map<string, IngressExposure>();
  private readonly revoked = new Set<string>();

  constructor(options: TailscaleServeOptions = {}) {
    this.runner = options.runner ?? defaultCommandRunner;
    this.bin = options.tailscaleBin ?? "tailscale";
    this.minPort = options.minHttpsPort ?? DEFAULT_MIN_HTTPS_PORT;
    this.maxPort = options.maxHttpsPort ?? DEFAULT_MAX_HTTPS_PORT;
  }

  async inspect(): Promise<IngressExposure[]> {
    return Array.from(this.owned.values());
  }

  async expose(attemptKey: string, request: IngressExposeRequest): Promise<IngressExposure> {
    if (request.scope !== "tailnet") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `tailscale-serve supports only scope "tailnet", got ${JSON.stringify(request.scope)}`,
      );
    }
    if (request.local_target_host !== "127.0.0.1" && request.local_target_host !== "::1") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `tailscale-serve forwards only to loopback swd listeners, got ${request.local_target_host}`,
      );
    }

    // Idempotent replay for the same share_id + attemptKey.
    const existing = this.owned.get(request.share_id);
    if (existing && existing.owner_attempt === attemptKey) {
      return existing;
    }

    const statusRes = await this.runner([this.bin, "status", "--json"]);
    if (statusRes.exitCode !== 0) {
      throw new Refusal(
        Reason.SW_PROVIDER_UNAVAILABLE,
        `tailscale status --json failed: ${statusRes.stderr.trim() || statusRes.stdout.trim()}`,
      );
    }
    const dnsName = parseTailnetDnsName(statusRes.stdout);

    const serveStatus = await this.runner([this.bin, "serve", "status", "--json"]);
    const usedPorts = serveStatus.exitCode === 0 ? parseUsedHttpsPorts(serveStatus.stdout) : new Set<number>();
    for (const exp of this.owned.values()) {
      if (exp.https_port) usedPorts.add(exp.https_port);
    }

    const httpsPort = this.selectHttpsPort(request.https_port, usedPorts);
    const target = `http://${request.local_target_host}:${request.local_target_port}`;
    const serveRes = await this.runner([
      this.bin,
      "serve",
      "--bg",
      `--https=${httpsPort}`,
      target,
    ]);
    if (serveRes.exitCode !== 0) {
      throw new Refusal(
        Reason.SW_PROVIDER_UNAVAILABLE,
        `tailscale serve --bg --https=${httpsPort} ${target} failed: ${serveRes.stderr.trim() || serveRes.stdout.trim()}`,
      );
    }

    const url = `https://${dnsName}:${httpsPort}/`;
    const exposure: IngressExposure = {
      share_id: request.share_id,
      owner_attempt: attemptKey,
      kind: "tailscale-serve",
      url,
      https_port: httpsPort,
      scope: "tailnet",
      detail: `tailscale serve --https=${httpsPort} -> ${target}`,
    };
    this.revoked.delete(request.share_id);
    this.owned.set(request.share_id, exposure);
    return exposure;
  }

  async verify(request: IngressVerifyRequest): Promise<IngressVerifyResult> {
    const exp = this.owned.get(request.share_id);
    if (!exp || exp.url !== request.url || !exp.https_port) {
      return {
        share_id: request.share_id,
        url: request.url,
        holds: false,
        evidence: "share is not registered in tailscale-serve state",
      };
    }
    const serveStatus = await this.runner([this.bin, "serve", "status", "--json"]);
    if (serveStatus.exitCode !== 0) {
      return {
        share_id: request.share_id,
        url: request.url,
        holds: false,
        evidence: `tailscale serve status failed: ${serveStatus.stderr.trim()}`,
      };
    }
    const activePorts = parseUsedHttpsPorts(serveStatus.stdout);
    const holds = activePorts.has(exp.https_port);
    return {
      share_id: request.share_id,
      url: request.url,
      holds,
      evidence: holds
        ? `tailscale serve holds HTTPS port ${exp.https_port}`
        : `HTTPS port ${exp.https_port} is not active in tailscale serve status`,
    };
  }

  async revoke(_attemptKey: string, request: IngressRevokeRequest): Promise<IngressRevokeResult> {
    const existing = this.owned.get(request.share_id);
    if (existing && existing.owner_attempt !== request.owner_attempt) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `share ${request.share_id} is owned by ${existing.owner_attempt}, not ${request.owner_attempt}`,
      );
    }
    const port = existing?.https_port ?? request.https_port;
    if (!port) {
      this.owned.delete(request.share_id);
      this.revoked.add(request.share_id);
      return { share_id: request.share_id, revoked: false, detail: "no active port to disable" };
    }
    const offRes = await this.runner([this.bin, "serve", `--https=${port}`, "off"]);
    if (offRes.exitCode !== 0) {
      throw new Refusal(
        Reason.SW_PROVIDER_UNAVAILABLE,
        `tailscale serve --https=${port} off failed: ${offRes.stderr.trim() || offRes.stdout.trim()}`,
      );
    }
    this.owned.delete(request.share_id);
    this.revoked.add(request.share_id);
    return {
      share_id: request.share_id,
      revoked: true,
      detail: `disabled tailscale serve HTTPS port ${port}`,
    };
  }

  async lookup(attemptKey: string, shareId: string): Promise<IngressLookupResult> {
    const exp = this.owned.get(shareId);
    if (exp && exp.owner_attempt === attemptKey) {
      return { state: "exposed", exposure: exp };
    }
    if (this.revoked.has(shareId)) {
      return { state: "revoked" };
    }
    return { state: "absent" };
  }

  private selectHttpsPort(requested: number | undefined, used: Set<number>): number {
    if (requested !== undefined) {
      if (requested < 1024 || requested > 65535) {
        throw new Refusal(
          Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
          `requested HTTPS port ${requested} must be between 1024 and 65535`,
        );
      }
      if (used.has(requested)) {
        throw new Refusal(
          Reason.SW_PROVIDER_UNAVAILABLE,
          `tailscale serve HTTPS port ${requested} is already in use`,
        );
      }
      return requested;
    }
    for (let p = this.minPort; p <= this.maxPort; p += 1) {
      if (!used.has(p)) return p;
    }
    throw new Refusal(
      Reason.SW_PROVIDER_UNAVAILABLE,
      `no free tailscale serve HTTPS port available in ${this.minPort}..=${this.maxPort}`,
    );
  }
}

export function createTailscaleServeProvider(options: TailscaleServeOptions = {}): IngressProviderApp {
  return defineIngressProvider({
    role: "ingress",
    kind: "tailscale-serve",
    bundleId: "sw-ingress-tailscale-serve",
    version: "0.1.0",
    verbs: [...INGRESS_VERBS_ALL],
    scopes: ["tailnet"],
    owns: ["tailscale_serve_port"],
    create: () => new TailscaleServeInstance(options),
  });
}
