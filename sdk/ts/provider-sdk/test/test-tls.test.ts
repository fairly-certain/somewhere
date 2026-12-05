import { afterEach, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { generateSelfSignedCert } from "../src/test-tls.ts";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function walkTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === "dist" || entry === "target") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkTsFiles(full, out);
    } else if (entry.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out;
}

describe("generateSelfSignedCert", () => {
  test("emits a clean PKCS#8 RSA key and serves HTTPS via https.createServer and Bun.serve", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-test-tls-"));
    tempDirs.push(dir);

    const { key, cert, caPath, keyPath, certPath } = generateSelfSignedCert(dir, {
      caCommonName: "SDK Portable TLS Test CA",
    });

    expect(existsSync(caPath)).toBe(true);
    expect(existsSync(keyPath)).toBe(true);
    expect(existsSync(certPath)).toBe(true);
    expect(key).toContain("-----BEGIN PRIVATE KEY-----");
    expect(key).toContain("-----END PRIVATE KEY-----");
    expect(key).not.toContain("EC PARAMETERS");
    expect(key).not.toContain("EC PRIVATE KEY");
    expect(cert).toContain("-----BEGIN CERTIFICATE-----");

    // Verify full CA -> leaf signature chain via openssl.
    const verified = execFileSync("openssl", ["verify", "-CAfile", caPath, certPath], {
      encoding: "utf8",
    });
    expect(verified).toContain("OK");

    // 1. node:https createServer (the exact path that failed with BoringSSL DECODE_ERROR on macOS).
    const nodeServer = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, server: "node:https" }));
    });
    await new Promise<void>((resolveListen, rejectListen) => {
      nodeServer.once("error", rejectListen);
      nodeServer.listen(0, "127.0.0.1", () => resolveListen());
    });
    try {
      const addr = nodeServer.address();
      if (!addr || typeof addr === "string") throw new Error("unexpected address");
      const caPem = readFileSync(caPath, "utf8");
      const res = await fetch(`https://127.0.0.1:${addr.port}/health`, {
        tls: { ca: caPem },
      } as RequestInit);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, server: "node:https" });
    } finally {
      await new Promise<void>((resolveClose) => nodeServer.close(() => resolveClose()));
    }

    // 2. Bun.serve TLS listener.
    const bunServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { key, cert },
      fetch() {
        return Response.json({ ok: true, server: "bun" });
      },
    });
    try {
      const caPem = readFileSync(caPath, "utf8");
      const res = await fetch(`https://127.0.0.1:${bunServer.port}/health`, {
        tls: { ca: caPem },
      } as RequestInit);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, server: "bun" });
    } finally {
      bunServer.stop(true);
    }
  });

  test("rejects invalid certificate options", () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-test-tls-bad-"));
    tempDirs.push(dir);
    expect(() => generateSelfSignedCert(dir, { caCommonName: "bad\nCN" })).toThrow(RangeError);
    expect(() => generateSelfSignedCert(dir, { days: 0 })).toThrow(RangeError);
  });

  // Structural guard against macOS LibreSSL / Bun BoringSSL OPENSSL_internal:DECODE_ERROR:
  // provider mock cert generators must use generateSelfSignedCert() from @somewhere/provider-sdk
  // instead of raw `openssl req -newkey ec -pkeyopt ec_paramgen_curve:...` or `-newkey ed25519`.
  test("provider TypeScript files do not use raw ec_paramgen_curve or non-portable openssl -newkey algorithms", () => {
    const providersRoot = resolve(import.meta.dir, "../../../../providers");
    expect(existsSync(providersRoot)).toBe(true);

    const offenders: string[] = [];
    for (const file of walkTsFiles(providersRoot)) {
      const src = readFileSync(file, "utf8");
      if (
        src.includes("ec_paramgen_curve") ||
        /"-newkey"\s*,\s*"ec"/.test(src) ||
        /"-newkey"\s*,\s*"ed25519"/.test(src)
      ) {
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });
});
