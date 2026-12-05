/**
 * Portable self-signed CA + leaf TLS certificate generator for provider mock servers.
 *
 * Uses RSA-2048 keys normalized to PKCS#8 (`openssl pkcs8 -topk8 -nocrypt`) and
 * OpenSSL config/ext files instead of `-newkey ec` / `-pkeyopt ec_paramgen_curve:...`
 * or `-addext`. macOS `/usr/bin/openssl` (LibreSSL) emits explicit EC curve parameters
 * that Bun's BoringSSL rejects with `OPENSSL_internal:DECODE_ERROR` in
 * `https.createServer({ key, cert })`, and older LibreSSL rejects `-newkey ed25519`
 * and `-addext`.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface SelfSignedCertOptions {
  /** Common Name for the test CA certificate. Default `"Forge Mock CA"`. */
  caCommonName?: string;
  /** Common Name for the leaf server certificate. Default `"127.0.0.1"`. */
  leafCommonName?: string;
  /** Subject Alternative Name extension value. Default `"IP:127.0.0.1,DNS:localhost"`. */
  subjectAltName?: string;
  /** Validity period in days. Default `1`. */
  days?: number;
}

export interface SelfSignedCert {
  /** PKCS#8 PEM private key for the leaf server certificate. */
  key: string;
  /** PEM-encoded leaf server certificate signed by the generated CA. */
  cert: string;
  /** Path to the PEM-encoded CA certificate on disk (`<dir>/ca.pem`). */
  caPath: string;
  /** Path to the PKCS#8 PEM leaf private key on disk (`<dir>/server-key.pem`). */
  keyPath: string;
  /** Path to the PEM leaf certificate on disk (`<dir>/server.pem`). */
  certPath: string;
}

function assertSingleLine(name: string, value: string): void {
  if (/[\r\n]/.test(value) || value.trim().length === 0) {
    throw new RangeError(`${name} must be a non-empty single-line string`);
  }
}

/**
 * Generates an ephemeral CA and RSA-2048 PKCS#8 leaf TLS keypair in `dir`,
 * compatible with OpenSSL 1.1/3.x, macOS LibreSSL, and Bun's BoringSSL.
 */
export function generateSelfSignedCert(dir: string, options: SelfSignedCertOptions = {}): SelfSignedCert {
  const caCommonName = options.caCommonName ?? "Forge Mock CA";
  const leafCommonName = options.leafCommonName ?? "127.0.0.1";
  const subjectAltName = options.subjectAltName ?? "IP:127.0.0.1,DNS:localhost";
  const days = options.days ?? 1;

  assertSingleLine("caCommonName", caCommonName);
  assertSingleLine("leafCommonName", leafCommonName);
  assertSingleLine("subjectAltName", subjectAltName);
  if (!Number.isInteger(days) || days < 1) {
    throw new RangeError(`days must be a positive integer, got ${days}`);
  }

  mkdirSync(dir, { recursive: true });
  const caKeyPath = join(dir, "ca-key.pem");
  const caPath = join(dir, "ca.pem");
  const caConfPath = join(dir, "ca.cnf");
  const leafConfPath = join(dir, "leaf.cnf");
  const rawKeyPath = join(dir, "server-key-raw.pem");
  const keyPath = join(dir, "server-key.pem");
  const csrPath = join(dir, "server.csr");
  const certPath = join(dir, "server.pem");
  const extPath = join(dir, "leaf.ext");

  writeFileSync(
    caConfPath,
    [
      "[req]",
      "distinguished_name = dn",
      "x509_extensions = v3_ca",
      "prompt = no",
      "[dn]",
      `CN = ${caCommonName}`,
      "[v3_ca]",
      "basicConstraints = critical,CA:TRUE",
      "keyUsage = critical,keyCertSign,cRLSign",
      "",
    ].join("\n"),
  );

  writeFileSync(
    leafConfPath,
    [
      "[req]",
      "distinguished_name = dn",
      "prompt = no",
      "[dn]",
      `CN = ${leafCommonName}`,
      "",
    ].join("\n"),
  );

  writeFileSync(
    extPath,
    [
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      `subjectAltName=${subjectAltName}`,
      "",
    ].join("\n"),
  );

  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      caKeyPath,
      "-out",
      caPath,
      "-days",
      String(days),
      "-subj",
      `/CN=${caCommonName}`,
      "-config",
      caConfPath,
      "-extensions",
      "v3_ca",
    ],
    { stdio: "ignore" },
  );

  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      rawKeyPath,
      "-out",
      csrPath,
      "-subj",
      `/CN=${leafCommonName}`,
      "-config",
      leafConfPath,
    ],
    { stdio: "ignore" },
  );

  // Normalize to clean PKCS#8 so OpenSSL 1.1/3.x, macOS LibreSSL, and Bun's BoringSSL
  // all decode the leaf key identically without extra parameter blocks.
  execFileSync(
    "openssl",
    ["pkcs8", "-topk8", "-nocrypt", "-in", rawKeyPath, "-out", keyPath],
    { stdio: "ignore" },
  );
  rmSync(rawKeyPath, { force: true });

  execFileSync(
    "openssl",
    [
      "x509",
      "-req",
      "-in",
      csrPath,
      "-CA",
      caPath,
      "-CAkey",
      caKeyPath,
      "-CAcreateserial",
      "-out",
      certPath,
      "-days",
      String(days),
      "-extfile",
      extPath,
    ],
    { stdio: "ignore" },
  );

  const key = readFileSync(keyPath, "utf8");
  const cert = readFileSync(certPath, "utf8");
  return { key, cert, caPath, keyPath, certPath };
}
