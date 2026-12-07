/**
 * Wildcard DNS-01 HTTPS ingress provider (`providers/ingress/dns01-wildcard`).
 *
 * Exposes `swd`-guarded loopback endpoints at clean custom-domain wildcard HTTPS URLs
 * (`https://<machine>.<domain>[:<port>]/` or `https://<service>-<machine>.<domain>[:<port>]/`)
 * backed by an automated ACME DNS-01 wildcard certificate and an embedded Host-routed TLS
 * reverse proxy bound to the host's Tailscale IP (or configured bind address).
 *
 * Unknown `Host` headers receive `421 Misdirected Request`, and every share is tagged with its
 * `owner_attempt` so `revoke` never tears down another attempt's route.
 */
import { homedir } from "node:os";
import { join } from "node:path";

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

import {
  DEFAULT_ALERT_BEFORE_DAYS,
  DEFAULT_RENEW_BEFORE_DAYS,
  ensureWildcardCert,
  evaluateCertHealth,
  needsRenewal,
  normalizeDomain,
  type CertHealthReport,
  type Dns01Issuer,
  type TlsMaterial,
} from "./acme.ts";

export const DEFAULT_WILDCARD_HTTPS_PORT = 8443;

export interface Dns01WildcardOptions {
  /** Base wildcard domain, e.g. `dev.example.com` (cert covers `*.dev.example.com`). */
  domain?: string;
  /** Bind address for the TLS reverse proxy (defaults to Tailscale IPv4 or 127.0.0.1). */
  bindHost?: string;
  /** HTTPS port to listen on (0 for ephemeral port in tests; default 8443). */
  httpsPort?: number;
  /** Path to wildcard PEM certificate chain. */
  certPath?: string;
  /** Path to wildcard PEM private key. */
  keyPath?: string;
  /** Days before certificate expiry to trigger ACME DNS-01 renewal (default 30). */
  renewBeforeDays?: number;
  /** Days before certificate expiry to raise an expiring_soon alert (default 14). */
  alertBeforeDays?: number;
  /** Optional callback invoked on expiring_soon, expired, or renewal_failed cert health states. */
  onCertAlert?: (report: CertHealthReport) => void;
  /** Optional shell argv invoked to issue/renew the wildcard cert via DNS-01. */
  acmeCommand?: string[];
  /** Injectable ACME DNS-01 issuer for tests or programmatic integration. */
  issuer?: Dns01Issuer;
  /** Injectable clock for expiry checks. */
  now?: () => Date;
}

interface ActiveRoute {
  exposure: IngressExposure;
  hostname: string;
  upstreamBase: string;
}

function sanitizeLabel(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 63).replace(/-+$/, "");
}

const DEFAULT_PRIMARY_SERVICES = new Set(["frontend", "web", "app", "default"]);

function defaultStateDir(domain: string): string {
  const stateHome = process.env.XDG_STATE_HOME || join(homedir(), ".local", "state");
  return join(stateHome, "somewhere", "ingress", "dns01", domain);
}

function splitEnvCommand(raw: string | undefined): string[] | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  return ["sh", "-c", trimmed];
}

function parseNonNegativeInt(raw: string | undefined): number | undefined {
  if (!raw?.trim()) return undefined;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
}

function formatHttpsUrl(hostname: string, port: number): string {
  return port === 443 ? `https://${hostname}/` : `https://${hostname}:${port}/`;
}

function normalizeHostHeader(raw: string | null): string {
  if (!raw) return "";
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    return end >= 0 ? trimmed.slice(0, end + 1) : trimmed;
  }
  const colon = trimmed.indexOf(":");
  return colon >= 0 ? trimmed.slice(0, colon) : trimmed;
}

export class Dns01WildcardInstance implements IngressInstance {
  private readonly domainRaw: string;
  private readonly bindHost: string;
  private readonly configuredPort: number;
  private readonly certPathOverride?: string;
  private readonly keyPathOverride?: string;
  private readonly renewBeforeDays: number;
  private readonly alertBeforeDays: number;
  private readonly onCertAlert?: (report: CertHealthReport) => void;
  private readonly acmeCommand?: string[];
  private readonly issuer?: Dns01Issuer;
  private readonly now: () => Date;

  private readonly owned = new Map<string, ActiveRoute>();
  private readonly hostIndex = new Map<string, string>();
  private readonly revoked = new Set<string>();
  private server: ReturnType<typeof Bun.serve> | null = null;
  private boundPort: number | null = null;
  private loadedCert: TlsMaterial | null = null;
  private lastCertHealth: CertHealthReport | null = null;
  private lastAlertKey: string | null = null;

  constructor(options: Dns01WildcardOptions = {}) {
    this.domainRaw = options.domain ?? process.env.SOMEWHERE_INGRESS_DOMAIN ?? "";
    this.bindHost = options.bindHost ?? process.env.SOMEWHERE_INGRESS_BIND_HOST ?? "127.0.0.1";
    const envPort = parseNonNegativeInt(process.env.SOMEWHERE_INGRESS_HTTPS_PORT);
    this.configuredPort = options.httpsPort ?? envPort ?? DEFAULT_WILDCARD_HTTPS_PORT;
    this.certPathOverride = options.certPath ?? process.env.SOMEWHERE_INGRESS_CERT_PATH;
    this.keyPathOverride = options.keyPath ?? process.env.SOMEWHERE_INGRESS_KEY_PATH;
    const envRenew = parseNonNegativeInt(process.env.SOMEWHERE_INGRESS_RENEW_DAYS);
    this.renewBeforeDays =
      options.renewBeforeDays !== undefined && Number.isFinite(options.renewBeforeDays) && options.renewBeforeDays >= 0
        ? options.renewBeforeDays
        : (envRenew ?? DEFAULT_RENEW_BEFORE_DAYS);
    const envAlert = parseNonNegativeInt(process.env.SOMEWHERE_INGRESS_ALERT_DAYS);
    this.alertBeforeDays =
      options.alertBeforeDays !== undefined && Number.isFinite(options.alertBeforeDays) && options.alertBeforeDays >= 0
        ? options.alertBeforeDays
        : (envAlert ?? DEFAULT_ALERT_BEFORE_DAYS);
    this.onCertAlert = options.onCertAlert;
    this.acmeCommand = options.acmeCommand ?? splitEnvCommand(process.env.SOMEWHERE_INGRESS_ACME_CMD);
    this.issuer = options.issuer;
    this.now = options.now ?? (() => new Date());
  }

  private recordCertAlert(report: CertHealthReport): void {
    this.lastCertHealth = report;
    if (report.status === "ok") {
      this.lastAlertKey = null;
      return;
    }
    const key = `${report.status}|${report.notAfter?.toISOString() ?? "none"}|${report.lastError ?? ""}`;
    if (key !== this.lastAlertKey) {
      this.lastAlertKey = key;
      this.onCertAlert?.(report);
    }
  }

  /** Actual listening HTTPS port (useful when configured with port 0 in tests). */
  get listeningPort(): number | null {
    return this.boundPort;
  }

  /** Latest evaluated wildcard certificate health (expiry window & automated renewal state). */
  get certHealth(): CertHealthReport | null {
    return this.lastCertHealth;
  }

  async inspect(): Promise<IngressExposure[]> {
    return Array.from(this.owned.values(), (entry) => entry.exposure);
  }

  async expose(attemptKey: string, request: IngressExposeRequest): Promise<IngressExposure> {
    if (request.local_target_host !== "127.0.0.1" && request.local_target_host !== "::1") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `dns01-wildcard forwards only to loopback swd listeners, got ${request.local_target_host}`,
      );
    }
    if (!this.domainRaw.trim()) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        "SOMEWHERE_INGRESS_DOMAIN is not configured for dns01-wildcard",
      );
    }
    const domain = normalizeDomain(this.domainRaw);

    const existing = this.owned.get(request.share_id);
    if (existing && existing.exposure.owner_attempt === attemptKey) {
      return existing.exposure;
    }

    const stateDir = defaultStateDir(domain);
    const certPath = this.certPathOverride ?? join(stateDir, "fullchain.pem");
    const keyPath = this.keyPathOverride ?? join(stateDir, "privkey.pem");

    const { material, renewed, health } = await ensureWildcardCert({
      domain,
      certPath,
      keyPath,
      renewBeforeDays: this.renewBeforeDays,
      alertBeforeDays: this.alertBeforeDays,
      now: this.now,
      issuer: this.issuer,
      acmeCommand: this.acmeCommand,
      onAlert: (report) => this.recordCertAlert(report),
    });
    this.recordCertAlert(health);

    const requestedPort = request.https_port ?? this.configuredPort;
    if (this.server && (renewed || !this.loadedCert || this.loadedCert.certPem !== material.certPem)) {
      this.stopServer();
    }
    const listenPort = this.ensureServer(material, requestedPort);
    const hostname = this.allocateHostname(domain, request);
    const url = formatHttpsUrl(hostname, listenPort);
    const upstreamBase = `http://${request.local_target_host}:${request.local_target_port}`;

    const exposure: IngressExposure = {
      share_id: request.share_id,
      owner_attempt: attemptKey,
      kind: "dns01-wildcard",
      url,
      https_port: listenPort,
      scope: request.scope,
      detail: `wildcard TLS *.${domain} on ${this.bindHost}:${listenPort} -> ${upstreamBase} (valid until ${material.notAfter.toISOString()})`,
    };
    this.revoked.delete(request.share_id);
    this.owned.set(request.share_id, { exposure, hostname, upstreamBase });
    this.hostIndex.set(hostname, request.share_id);
    return exposure;
  }

  async verify(request: IngressVerifyRequest): Promise<IngressVerifyResult> {
    const entry = this.owned.get(request.share_id);
    if (!entry || entry.exposure.url !== request.url) {
      return {
        share_id: request.share_id,
        url: request.url,
        holds: false,
        evidence: "share is not registered in dns01-wildcard routing table",
      };
    }
    const automatedIssuerConfigured =
      this.issuer !== undefined || (this.acmeCommand !== undefined && this.acmeCommand.length > 0);
    let expiryAlert = "";
    if (this.loadedCert && this.domainRaw.trim()) {
      const domain = normalizeDomain(this.domainRaw);
      const now = this.now();
      if (automatedIssuerConfigured && needsRenewal(this.loadedCert, now, this.renewBeforeDays)) {
        const stateDir = defaultStateDir(domain);
        const certPath = this.certPathOverride ?? join(stateDir, "fullchain.pem");
        const keyPath = this.keyPathOverride ?? join(stateDir, "privkey.pem");
        try {
          const { material, renewed, health } = await ensureWildcardCert({
            domain,
            certPath,
            keyPath,
            renewBeforeDays: this.renewBeforeDays,
            alertBeforeDays: this.alertBeforeDays,
            now: this.now,
            issuer: this.issuer,
            acmeCommand: this.acmeCommand,
            onAlert: (report) => this.recordCertAlert(report),
          });
          this.recordCertAlert(health);
          if (renewed || material.certPem !== this.loadedCert.certPem) {
            const activePort = this.boundPort ?? this.configuredPort;
            this.stopServer();
            this.ensureServer(material, activePort);
          }
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          const failedHealth = evaluateCertHealth(this.loadedCert, now, {
            domain,
            renewBeforeDays: this.renewBeforeDays,
            alertBeforeDays: this.alertBeforeDays,
            automatedIssuerConfigured: true,
            lastError: detail,
          });
          this.recordCertAlert(failedHealth);
          expiryAlert = `; ALERT: ${failedHealth.message}`;
        }
      } else {
        const currentHealth = evaluateCertHealth(this.loadedCert, now, {
          domain,
          renewBeforeDays: this.renewBeforeDays,
          alertBeforeDays: this.alertBeforeDays,
          automatedIssuerConfigured,
        });
        this.recordCertAlert(currentHealth);
        if (currentHealth.status !== "ok") {
          expiryAlert = `; ALERT: ${currentHealth.message}`;
        }
      }
    }
    const certValid = this.loadedCert !== null && this.loadedCert.notAfter.getTime() > this.now().getTime();
    const serverAlive = this.server !== null && this.boundPort !== null;
    const holds = serverAlive && certValid && this.hostIndex.get(entry.hostname) === request.share_id;
    return {
      share_id: request.share_id,
      url: request.url,
      holds,
      evidence: holds
        ? `TLS reverse proxy serving ${entry.hostname} on ${this.bindHost}:${this.boundPort} (cert expires ${this.loadedCert!.notAfter.toISOString()}${expiryAlert})`
        : "TLS reverse proxy is not serving or wildcard certificate has expired",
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
        detail: "no active wildcard route for share",
      };
    }
    this.owned.delete(request.share_id);
    if (this.hostIndex.get(existing.hostname) === request.share_id) {
      this.hostIndex.delete(existing.hostname);
    }
    this.revoked.add(request.share_id);
    if (this.owned.size === 0) {
      this.stopServer();
    }
    return {
      share_id: request.share_id,
      revoked: true,
      detail: `removed wildcard HTTPS route ${existing.hostname}`,
    };
  }

  async lookup(attemptKey: string, shareId: string): Promise<IngressLookupResult> {
    const existing = this.owned.get(shareId);
    if (existing && existing.exposure.owner_attempt === attemptKey) {
      return { state: "exposed", exposure: existing.exposure };
    }
    if (this.revoked.has(shareId)) {
      return { state: "revoked" };
    }
    return { state: "absent" };
  }

  /** Stops the embedded TLS proxy immediately (used during shutdown or test teardown). */
  stopServer(): void {
    if (this.server) {
      this.server.stop(true);
      this.server = null;
      this.boundPort = null;
    }
  }

  private allocateHostname(domain: string, request: IngressExposeRequest): string {
    const machineLabel = sanitizeLabel(request.machine) || "machine";
    const serviceLabel = sanitizeLabel(request.service);
    const primaryLabel =
      !serviceLabel || DEFAULT_PRIMARY_SERVICES.has(serviceLabel)
        ? machineLabel
        : sanitizeLabel(`${serviceLabel}-${machineLabel}`);
    const primaryHost = `${primaryLabel}.${domain}`;
    if (!this.hostIndex.has(primaryHost)) {
      return primaryHost;
    }
    const shareSuffix = sanitizeLabel(request.share_id) || "share";
    const fallbackLabel = sanitizeLabel(`${primaryLabel}-${shareSuffix}`);
    return `${fallbackLabel}.${domain}`;
  }

  private ensureServer(material: TlsMaterial, port: number): number {
    if (this.server && this.boundPort !== null) {
      return this.boundPort;
    }
    const self = this;
    const srv = Bun.serve({
      hostname: this.bindHost,
      port,
      tls: {
        cert: material.certPem,
        key: material.keyPem,
      },
      async fetch(req: Request): Promise<Response> {
        const host = normalizeHostHeader(req.headers.get("host"));
        const shareId = self.hostIndex.get(host);
        if (!shareId) {
          return new Response("unknown wildcard ingress host\n", {
            status: 421,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "x-content-type-options": "nosniff",
            },
          });
        }
        const route = self.owned.get(shareId);
        if (!route) {
          return new Response("share route no longer active\n", { status: 410 });
        }
        const incomingUrl = new URL(req.url);
        const targetUrl = `${route.upstreamBase}${incomingUrl.pathname}${incomingUrl.search}`;
        const headers = new Headers(req.headers);
        headers.set("x-forwarded-host", req.headers.get("host") ?? host);
        headers.set("x-forwarded-proto", "https");
        try {
          const upstreamResp = await fetch(targetUrl, {
            method: req.method,
            headers,
            body: req.method === "GET" || req.method === "HEAD" ? undefined : req.body,
            redirect: "manual",
          });
          return new Response(upstreamResp.body, {
            status: upstreamResp.status,
            statusText: upstreamResp.statusText,
            headers: upstreamResp.headers,
          });
        } catch (err) {
          return new Response(
            `upstream swd share forwarder unavailable: ${err instanceof Error ? err.message : String(err)}\n`,
            { status: 502 },
          );
        }
      },
    });
    this.server = srv;
    this.boundPort = srv.port ?? port;
    this.loadedCert = material;
    return this.boundPort;
  }
}

export function createDns01WildcardProvider(options: Dns01WildcardOptions = {}): IngressProviderApp {
  return defineIngressProvider({
    role: "ingress",
    kind: "dns01-wildcard",
    bundleId: "sw-ingress-dns01-wildcard",
    version: "0.1.0",
    verbs: [...INGRESS_VERBS_ALL],
    scopes: ["tailnet", "public"],
    owns: ["wildcard_tls_route"],
    create: () => new Dns01WildcardInstance(options),
  });
}
