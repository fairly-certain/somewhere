/**
 * Cloudflare Tunnel ingress provider (`providers/ingress/cloudflare-tunnel`).
 *
 * Exposes `swd`-guarded loopback endpoints over a temporary public HTTPS tunnel using
 * `cloudflared` (`trycloudflare.com` quick tunnels by default, or a configured named tunnel
 * hostname + token). Every spawned `cloudflared` process is owned by its `share_id` and
 * `owner_attempt`, so `revoke` refuses foreign attempts and kills the process cleanly.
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

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;
const DEFAULT_STARTUP_TIMEOUT_MS = 15_000;

export interface TunnelProcess {
  readonly alive: boolean;
  readonly stderr: ReadableStream<Uint8Array> | null;
  readonly exited: Promise<number>;
  kill(): void;
}

export type TunnelSpawner = (argv: string[]) => TunnelProcess;

export interface CloudflareTunnelOptions {
  cloudflaredBin?: string;
  tunnelToken?: string;
  publicHostname?: string;
  startupTimeoutMs?: number;
  spawner?: TunnelSpawner;
}

interface ActiveTunnel {
  exposure: IngressExposure;
  process: TunnelProcess;
}

function defaultSpawner(argv: string[]): TunnelProcess {
  let exitedFlag = false;
  const proc = Bun.spawn(argv, { stdout: "ignore", stderr: "pipe" });
  const exited = proc.exited.then((code) => {
    exitedFlag = true;
    return code;
  });
  return {
    get alive() {
      return !exitedFlag;
    },
    stderr: proc.stderr,
    exited,
    kill() {
      if (!exitedFlag) {
        try {
          proc.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
      }
    },
  };
}

async function waitForQuickTunnelUrl(proc: TunnelProcess, timeoutMs: number): Promise<string> {
  if (!proc.stderr) {
    throw new Refusal(Reason.SW_PROVIDER_FAILED, "cloudflared provided no stderr stream");
  }
  const reader = proc.stderr.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(
        new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `timed out after ${timeoutMs}ms waiting for cloudflared quick-tunnel URL`,
        ),
      );
    }, timeoutMs);
  });

  const readLoop = (async (): Promise<string> => {
    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buffer += decoder.decode(value, { stream: true });
        const match = TRY_CLOUDFLARE_URL_RE.exec(buffer);
        if (match) {
          return `${match[0].toLowerCase()}/`;
        }
      }
      if (done) {
        const code = await proc.exited;
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `cloudflared exited with code ${code} before publishing a tunnel URL: ${buffer.trim()}`,
        );
      }
    }
  })();

  try {
    return await Promise.race([readLoop, timeoutPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    reader.releaseLock();
  }
}

export class CloudflareTunnelInstance implements IngressInstance {
  private readonly bin: string;
  private readonly tunnelToken?: string;
  private readonly publicHostname?: string;
  private readonly startupTimeoutMs: number;
  private readonly spawner: TunnelSpawner;
  private readonly owned = new Map<string, ActiveTunnel>();
  private readonly revoked = new Set<string>();

  constructor(options: CloudflareTunnelOptions = {}) {
    this.bin = options.cloudflaredBin ?? process.env.SOMEWHERE_CLOUDFLARED_BIN ?? "cloudflared";
    this.tunnelToken = options.tunnelToken ?? process.env.SOMEWHERE_CLOUDFLARE_TUNNEL_TOKEN;
    this.publicHostname = options.publicHostname ?? process.env.SOMEWHERE_CLOUDFLARE_HOSTNAME;
    this.startupTimeoutMs = options.startupTimeoutMs ?? DEFAULT_STARTUP_TIMEOUT_MS;
    this.spawner = options.spawner ?? defaultSpawner;
  }

  async inspect(): Promise<IngressExposure[]> {
    return Array.from(this.owned.values(), (entry) => entry.exposure);
  }

  async expose(attemptKey: string, request: IngressExposeRequest): Promise<IngressExposure> {
    if (request.scope !== "public") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `cloudflare-tunnel exposes public URLs only (scope "public"), got ${JSON.stringify(request.scope)}; use tailscale-serve or dns01-wildcard for tailnet shares`,
      );
    }
    if (request.local_target_host !== "127.0.0.1" && request.local_target_host !== "::1") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `cloudflare-tunnel forwards only to loopback swd listeners, got ${request.local_target_host}`,
      );
    }

    const existing = this.owned.get(request.share_id);
    if (existing && existing.exposure.owner_attempt === attemptKey && existing.process.alive) {
      return existing.exposure;
    }

    const target = `http://${request.local_target_host}:${request.local_target_port}`;
    const namedMode = Boolean(this.tunnelToken?.trim() && this.publicHostname?.trim());
    const argv = namedMode
      ? [this.bin, "tunnel", "--no-autoupdate", "run", "--token", this.tunnelToken!.trim(), "--url", target]
      : [this.bin, "tunnel", "--no-autoupdate", "--url", target];

    let proc: TunnelProcess;
    try {
      proc = this.spawner(argv);
    } catch (err) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `failed to start ${this.bin}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    let url: string;
    if (namedMode) {
      const host = this.publicHostname!.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
      url = `https://${host}/`;
    } else {
      try {
        url = await waitForQuickTunnelUrl(proc, this.startupTimeoutMs);
      } catch (err) {
        proc.kill();
        throw err;
      }
    }

    const exposure: IngressExposure = {
      share_id: request.share_id,
      owner_attempt: attemptKey,
      kind: "cloudflare-tunnel",
      url,
      https_port: 443,
      scope: "public",
      detail: `cloudflared ${namedMode ? "named" : "quick"} tunnel -> ${target}`,
    };
    this.revoked.delete(request.share_id);
    this.owned.set(request.share_id, { exposure, process: proc });
    return exposure;
  }

  async verify(request: IngressVerifyRequest): Promise<IngressVerifyResult> {
    const entry = this.owned.get(request.share_id);
    if (!entry || entry.exposure.url !== request.url) {
      return {
        share_id: request.share_id,
        url: request.url,
        holds: false,
        evidence: "share is not registered in cloudflare-tunnel state",
      };
    }
    const holds = entry.process.alive;
    return {
      share_id: request.share_id,
      url: request.url,
      holds,
      evidence: holds
        ? `cloudflared process is running for ${entry.exposure.url}`
        : `cloudflared process exited for ${entry.exposure.url}`,
    };
  }

  async revoke(_attemptKey: string, request: IngressRevokeRequest): Promise<IngressRevokeResult> {
    const existing = this.owned.get(request.share_id);
    if (existing && existing.exposure.owner_attempt !== request.owner_attempt) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `share ${request.share_id} is owned by ${existing.exposure.owner_attempt}, not ${request.owner_attempt}`,
      );
    }
    if (!existing) {
      this.revoked.add(request.share_id);
      return {
        share_id: request.share_id,
        revoked: false,
        detail: "no active cloudflared process for share",
      };
    }
    existing.process.kill();
    this.owned.delete(request.share_id);
    this.revoked.add(request.share_id);
    return {
      share_id: request.share_id,
      revoked: true,
      detail: `terminated cloudflared tunnel for ${existing.exposure.url}`,
    };
  }

  async lookup(attemptKey: string, shareId: string): Promise<IngressLookupResult> {
    const entry = this.owned.get(shareId);
    if (entry && entry.exposure.owner_attempt === attemptKey && entry.process.alive) {
      return { state: "exposed", exposure: entry.exposure };
    }
    if (this.revoked.has(shareId)) {
      return { state: "revoked" };
    }
    return { state: "absent" };
  }

  /** Kills all running tunnel processes (used during shutdown or test teardown). */
  stopAll(): void {
    for (const entry of this.owned.values()) {
      entry.process.kill();
    }
    this.owned.clear();
  }
}

export function createCloudflareTunnelProvider(
  options: CloudflareTunnelOptions = {},
): IngressProviderApp {
  return defineIngressProvider({
    role: "ingress",
    kind: "cloudflare-tunnel",
    bundleId: "sw-ingress-cloudflare-tunnel",
    version: "0.1.0",
    verbs: [...INGRESS_VERBS_ALL],
    scopes: ["public"],
    owns: ["cloudflare_tunnel_process"],
    create: () => new CloudflareTunnelInstance(options),
  });
}
