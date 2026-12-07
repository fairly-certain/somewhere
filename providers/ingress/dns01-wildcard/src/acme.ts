/**
 * Wildcard TLS certificate inspection and automated ACME DNS-01 issuance/renewal hook.
 *
 * Reads PEM certificate + key files from disk, verifies X.509 validity and wildcard SAN
 * coverage (`*.<domain>`), and invokes a pluggable DNS-01 ACME issuer (such as `lego`,
 * `acme.sh`, or a custom command) whenever the certificate is missing or within the renewal
 * window.
 */
import { X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

import { Reason, Refusal } from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_RENEW_BEFORE_DAYS = 30;
export const DEFAULT_ALERT_BEFORE_DAYS = 14;
export const DEFAULT_ACME_TIMEOUT_MS = 120_000;

export type CertHealthState = "ok" | "expiring_soon" | "expired" | "renewal_failed";

export interface CertHealthReport {
  status: CertHealthState;
  domain: string;
  notAfter: Date | null;
  daysRemaining: number | null;
  renewBeforeDays: number;
  alertBeforeDays: number;
  automatedIssuerConfigured: boolean;
  lastError?: string;
  message: string;
}

export interface TlsMaterial {
  certPem: string;
  keyPem: string;
  notBefore?: Date;
  notAfter: Date;
  subjectAltName: string;
}

export interface Dns01IssueRequest {
  domain: string;
  wildcard: string;
  certPath: string;
  keyPath: string;
}

export type Dns01Issuer = (req: Dns01IssueRequest) => Promise<void>;

export interface WildcardCertOptions {
  domain: string;
  certPath: string;
  keyPath: string;
  renewBeforeDays?: number;
  alertBeforeDays?: number;
  now?: () => Date;
  issuer?: Dns01Issuer;
  acmeCommand?: string[];
  onAlert?: (report: CertHealthReport) => void;
}

export function normalizeDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.+$/, "");
  if (!cleaned || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(cleaned)) {
    throw new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `invalid wildcard ingress domain ${JSON.stringify(raw)} (expected e.g. dev.example.com)`,
    );
  }
  return cleaned;
}

export function certCoversWildcard(subjectAltName: string, domain: string): boolean {
  const want = `dns:*.${domain.toLowerCase()}`;
  return subjectAltName
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .some((entry) => entry === want);
}

export function inspectCertFiles(certPath: string, keyPath: string, domain: string): TlsMaterial | null {
  if (!existsSync(certPath) || !existsSync(keyPath)) {
    return null;
  }
  const certPem = readFileSync(certPath, "utf8");
  const keyPem = readFileSync(keyPath, "utf8");
  if (!certPem.trim() || !keyPem.trim()) {
    return null;
  }
  let parsed: X509Certificate;
  try {
    parsed = new X509Certificate(certPem);
  } catch (err) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `cannot parse wildcard TLS certificate at ${certPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const san = parsed.subjectAltName ?? "";
  if (!certCoversWildcard(san, domain)) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `certificate at ${certPath} does not include wildcard SAN *.${domain} (found: ${san || "none"})`,
    );
  }
  return {
    certPem,
    keyPem,
    notBefore: new Date(parsed.validFrom),
    notAfter: new Date(parsed.validTo),
    subjectAltName: san,
  };
}

function sanitizeDays(raw: number | undefined, fallback: number): number {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    return fallback;
  }
  return raw;
}

export function effectiveCertThresholds(
  material: TlsMaterial | null,
  renewBeforeDays?: number,
  alertBeforeDays?: number,
): { renewDays: number; alertDays: number } {
  let renewDays = sanitizeDays(renewBeforeDays, DEFAULT_RENEW_BEFORE_DAYS);
  let alertDays = sanitizeDays(alertBeforeDays, DEFAULT_ALERT_BEFORE_DAYS);
  if (material?.notBefore) {
    const lifetimeMs = material.notAfter.getTime() - material.notBefore.getTime();
    if (Number.isFinite(lifetimeMs) && lifetimeMs > 0) {
      const lifetimeDays = lifetimeMs / (24 * 60 * 60 * 1000);
      // Cap thresholds by certificate lifetime ratio so 47d (Mar 2029) and short-lived certs
      // do not thrash renewals or trigger false alerts immediately after issuance.
      renewDays = Math.min(renewDays, lifetimeDays / 3);
      alertDays = Math.min(alertDays, lifetimeDays / 4);
    }
  }
  return { renewDays, alertDays };
}

export function needsRenewal(material: TlsMaterial, now: Date, renewBeforeDays: number): boolean {
  const { renewDays } = effectiveCertThresholds(material, renewBeforeDays, undefined);
  const thresholdMs = renewDays * 24 * 60 * 60 * 1000;
  return material.notAfter.getTime() - now.getTime() <= thresholdMs;
}

export function evaluateCertHealth(
  material: TlsMaterial | null,
  now: Date,
  opts: {
    domain: string;
    renewBeforeDays?: number;
    alertBeforeDays?: number;
    automatedIssuerConfigured: boolean;
    lastError?: string;
  },
): CertHealthReport {
  const { renewDays: renewBeforeDays, alertDays: alertBeforeDays } = effectiveCertThresholds(
    material,
    opts.renewBeforeDays,
    opts.alertBeforeDays,
  );
  const msPerDay = 24 * 60 * 60 * 1000;
  const remainingMs = material ? material.notAfter.getTime() - now.getTime() : null;
  const daysRemaining =
    remainingMs !== null ? Math.round((remainingMs / msPerDay) * 100) / 100 : null;

  if (opts.lastError) {
    return {
      status: "renewal_failed",
      domain: opts.domain,
      notAfter: material?.notAfter ?? null,
      daysRemaining,
      renewBeforeDays,
      alertBeforeDays,
      automatedIssuerConfigured: opts.automatedIssuerConfigured,
      lastError: opts.lastError,
      message: `ACME renewal failed for *.${opts.domain}: ${opts.lastError}`,
    };
  }
  if (!material || remainingMs === null || remainingMs <= 0) {
    return {
      status: "expired",
      domain: opts.domain,
      notAfter: material?.notAfter ?? null,
      daysRemaining,
      renewBeforeDays,
      alertBeforeDays,
      automatedIssuerConfigured: opts.automatedIssuerConfigured,
      message: material
        ? `wildcard certificate for *.${opts.domain} expired at ${material.notAfter.toISOString()}`
        : `wildcard certificate for *.${opts.domain} is missing`,
    };
  }
  const withinAlert = remainingMs <= alertBeforeDays * msPerDay;
  const withinRenew = remainingMs <= renewBeforeDays * msPerDay;
  if (withinAlert || withinRenew) {
    const hint = opts.automatedIssuerConfigured
      ? " (renewal overdue; verify ACME renewal hook)"
      : " (no automated ACME issuer configured; automate renewal ahead of 100d/47d cert lifetimes)";
    return {
      status: "expiring_soon",
      domain: opts.domain,
      notAfter: material.notAfter,
      daysRemaining,
      renewBeforeDays,
      alertBeforeDays,
      automatedIssuerConfigured: opts.automatedIssuerConfigured,
      message: `wildcard certificate for *.${opts.domain} expires in ${daysRemaining}d (${material.notAfter.toISOString()})${hint}`,
    };
  }
  return {
    status: "ok",
    domain: opts.domain,
    notAfter: material.notAfter,
    daysRemaining,
    renewBeforeDays,
    alertBeforeDays,
    automatedIssuerConfigured: opts.automatedIssuerConfigured,
    message: `wildcard certificate for *.${opts.domain} is healthy (${daysRemaining}d remaining until ${material.notAfter.toISOString()})`,
  };
}

export function createCommandIssuer(
  argv: string[],
  timeoutMs: number = DEFAULT_ACME_TIMEOUT_MS,
): Dns01Issuer {
  return async (req: Dns01IssueRequest): Promise<void> => {
    if (argv.length === 0) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, "ACME DNS-01 command is empty");
    }
    mkdirSync(dirname(req.certPath), { recursive: true });
    mkdirSync(dirname(req.keyPath), { recursive: true });
    const proc = Bun.spawn(argv, {
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        SOMEWHERE_DNS01_DOMAIN: req.domain,
        SOMEWHERE_DNS01_WILDCARD: req.wildcard,
        SOMEWHERE_DNS01_CERT_PATH: req.certPath,
        SOMEWHERE_DNS01_KEY_PATH: req.keyPath,
      },
    });
    let timedOut = false;
    const effectiveTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_ACME_TIMEOUT_MS;
    const timer = setTimeout(() => {
      timedOut = true;
      proc.kill();
    }, effectiveTimeout);
    try {
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      if (timedOut) {
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `ACME DNS-01 issuer timed out after ${effectiveTimeout}ms for ${req.wildcard}`,
        );
      }
      if (exitCode !== 0) {
        const detail = stderr.trim() || stdout.trim() || `exit code ${exitCode}`;
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `ACME DNS-01 issuer failed for ${req.wildcard}: ${detail}`,
        );
      }
    } finally {
      clearTimeout(timer);
    }
  };
}

/**
 * Ensures a valid, non-expired wildcard certificate covering `*.<domain>` is loaded from disk,
 * invoking the configured ACME DNS-01 issuer automatically when missing or due for renewal.
 */
export async function ensureWildcardCert(options: WildcardCertOptions): Promise<{
  material: TlsMaterial;
  renewed: boolean;
  health: CertHealthReport;
}> {
  const domain = normalizeDomain(options.domain);
  const renewDays = options.renewBeforeDays ?? DEFAULT_RENEW_BEFORE_DAYS;
  const alertDays = options.alertBeforeDays ?? DEFAULT_ALERT_BEFORE_DAYS;
  const now = (options.now ?? (() => new Date()))();
  const issuer =
    options.issuer ??
    (options.acmeCommand && options.acmeCommand.length > 0
      ? createCommandIssuer(options.acmeCommand)
      : undefined);
  const automatedIssuerConfigured = issuer !== undefined;
  const emitAlert = (report: CertHealthReport): void => {
    if (report.status !== "ok") {
      options.onAlert?.(report);
    }
  };

  const existing = inspectCertFiles(options.certPath, options.keyPath, domain);
  if (existing && !needsRenewal(existing, now, renewDays)) {
    const health = evaluateCertHealth(existing, now, {
      domain,
      renewBeforeDays: renewDays,
      alertBeforeDays: alertDays,
      automatedIssuerConfigured,
    });
    emitAlert(health);
    return { material: existing, renewed: false, health };
  }

  if (!issuer) {
    if (existing && existing.notAfter.getTime() > now.getTime()) {
      // Certificate is still valid even though within the renewal window and no automated issuer is configured.
      const health = evaluateCertHealth(existing, now, {
        domain,
        renewBeforeDays: renewDays,
        alertBeforeDays: alertDays,
        automatedIssuerConfigured: false,
      });
      emitAlert(health);
      return { material: existing, renewed: false, health };
    }
    const reason = existing
      ? `wildcard certificate at ${options.certPath} expired at ${existing.notAfter.toISOString()}`
      : `wildcard certificate not found at ${options.certPath}`;
    emitAlert(
      evaluateCertHealth(existing, now, {
        domain,
        renewBeforeDays: renewDays,
        alertBeforeDays: alertDays,
        automatedIssuerConfigured: false,
      }),
    );
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `${reason}; configure SOMEWHERE_INGRESS_ACME_CMD or provide PEM cert/key files for *.${domain}`,
    );
  }

  try {
    await issuer({
      domain,
      wildcard: `*.${domain}`,
      certPath: options.certPath,
      keyPath: options.keyPath,
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    emitAlert(
      evaluateCertHealth(existing, now, {
        domain,
        renewBeforeDays: renewDays,
        alertBeforeDays: alertDays,
        automatedIssuerConfigured: true,
        lastError: detail,
      }),
    );
    throw err;
  }

  const refreshed = inspectCertFiles(options.certPath, options.keyPath, domain);
  if (!refreshed) {
    const msg = `ACME DNS-01 issuer completed but ${options.certPath} or ${options.keyPath} is missing`;
    emitAlert(
      evaluateCertHealth(existing, now, {
        domain,
        renewBeforeDays: renewDays,
        alertBeforeDays: alertDays,
        automatedIssuerConfigured: true,
        lastError: msg,
      }),
    );
    throw new Refusal(Reason.SW_PROVIDER_FAILED, msg);
  }
  if (refreshed.notAfter.getTime() <= now.getTime()) {
    const msg = `newly issued wildcard certificate at ${options.certPath} is already expired (${refreshed.notAfter.toISOString()})`;
    emitAlert(
      evaluateCertHealth(refreshed, now, {
        domain,
        renewBeforeDays: renewDays,
        alertBeforeDays: alertDays,
        automatedIssuerConfigured: true,
        lastError: msg,
      }),
    );
    throw new Refusal(Reason.SW_PROVIDER_FAILED, msg);
  }
  const health = evaluateCertHealth(refreshed, now, {
    domain,
    renewBeforeDays: renewDays,
    alertBeforeDays: alertDays,
    automatedIssuerConfigured: true,
  });
  emitAlert(health);
  return { material: refreshed, renewed: true, health };
}
