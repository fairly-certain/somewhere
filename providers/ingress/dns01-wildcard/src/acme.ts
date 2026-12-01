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

export interface TlsMaterial {
  certPem: string;
  keyPem: string;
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
  now?: () => Date;
  issuer?: Dns01Issuer;
  acmeCommand?: string[];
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
    notAfter: new Date(parsed.validTo),
    subjectAltName: san,
  };
}

export function needsRenewal(material: TlsMaterial, now: Date, renewBeforeDays: number): boolean {
  const thresholdMs = Math.max(0, renewBeforeDays) * 24 * 60 * 60 * 1000;
  return material.notAfter.getTime() - now.getTime() <= thresholdMs;
}

export function createCommandIssuer(argv: string[]): Dns01Issuer {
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
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    if (exitCode !== 0) {
      const detail = stderr.trim() || stdout.trim() || `exit code ${exitCode}`;
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `ACME DNS-01 issuer failed for ${req.wildcard}: ${detail}`,
      );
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
}> {
  const domain = normalizeDomain(options.domain);
  const renewDays = options.renewBeforeDays ?? DEFAULT_RENEW_BEFORE_DAYS;
  const now = (options.now ?? (() => new Date()))();
  const issuer =
    options.issuer ??
    (options.acmeCommand && options.acmeCommand.length > 0
      ? createCommandIssuer(options.acmeCommand)
      : undefined);

  const existing = inspectCertFiles(options.certPath, options.keyPath, domain);
  if (existing && !needsRenewal(existing, now, renewDays)) {
    return { material: existing, renewed: false };
  }

  if (!issuer) {
    if (existing && existing.notAfter.getTime() > now.getTime()) {
      // Certificate is still valid even though within the renewal window and no automated issuer is configured.
      return { material: existing, renewed: false };
    }
    const reason = existing
      ? `wildcard certificate at ${options.certPath} expired at ${existing.notAfter.toISOString()}`
      : `wildcard certificate not found at ${options.certPath}`;
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `${reason}; configure SOMEWHERE_INGRESS_ACME_CMD or provide PEM cert/key files for *.${domain}`,
    );
  }

  await issuer({
    domain,
    wildcard: `*.${domain}`,
    certPath: options.certPath,
    keyPath: options.keyPath,
  });

  const refreshed = inspectCertFiles(options.certPath, options.keyPath, domain);
  if (!refreshed) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `ACME DNS-01 issuer completed but ${options.certPath} or ${options.keyPath} is missing`,
    );
  }
  if (refreshed.notAfter.getTime() <= now.getTime()) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `newly issued wildcard certificate at ${options.certPath} is already expired (${refreshed.notAfter.toISOString()})`,
    );
  }
  return { material: refreshed, renewed: true };
}
