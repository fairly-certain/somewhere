import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Dns01WildcardInstance, createDns01WildcardProvider } from "../src/provider.ts";
import { type Dns01IssueRequest } from "../src/acme.ts";

const tempDirs: string[] = [];
const instances: Dns01WildcardInstance[] = [];
const servers: Array<ReturnType<typeof Bun.serve>> = [];

afterEach(() => {
  for (const inst of instances.splice(0)) inst.stopServer();
  for (const srv of servers.splice(0)) srv.stop(true);
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function generateWildcardTestCert(
  dir: string,
  domain: string,
  days = 90,
): Promise<{ certPath: string; keyPath: string }> {
  const certPath = join(dir, "fullchain.pem");
  const keyPath = join(dir, "privkey.pem");
  const proc = Bun.spawn(
    [
      "openssl",
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      String(days),
      "-subj",
      `/CN=*.${domain}`,
      "-addext",
      `subjectAltName=DNS:*.${domain},DNS:${domain}`,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  const code = await proc.exited;
  if (code !== 0) {
    const err = await new Response(proc.stderr).text();
    throw new Error(`openssl failed: ${err}`);
  }
  return { certPath, keyPath };
}

describe("providers/ingress/dns01-wildcard", () => {
  test("issues wildcard cert via DNS-01 hook, proxies HTTPS by Host, refuses unknown hosts with 421, and enforces owner_attempt on revoke", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-dns01-"));
    tempDirs.push(dir);

    // Mock swd guarded loopback forwarder.
    const upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        return new Response(
          JSON.stringify({
            path: new URL(req.url).pathname,
            xfHost: req.headers.get("x-forwarded-host"),
            xfProto: req.headers.get("x-forwarded-proto"),
          }),
          { headers: { "content-type": "application/json" } },
        );
      },
    });
    servers.push(upstream);

    const issued: Dns01IssueRequest[] = [];
    const certPath = join(dir, "fullchain.pem");
    const keyPath = join(dir, "privkey.pem");
    const inst = new Dns01WildcardInstance({
      domain: "dev.example.test",
      bindHost: "127.0.0.1",
      httpsPort: 0,
      certPath,
      keyPath,
      issuer: async (req) => {
        issued.push(req);
        await generateWildcardTestCert(dir, req.domain, 90);
      },
    });
    instances.push(inst);

    const exp = await inst.expose("attempt-1", {
      share_id: "shr_1",
      machine: "int-9709",
      service: "frontend",
      local_target_host: "127.0.0.1",
      local_target_port: upstream.port!,
      scope: "tailnet",
      ttl_seconds: 3600,
    });

    expect(issued).toHaveLength(1);
    expect(issued[0]!.wildcard).toBe("*.dev.example.test");
    expect(exp.kind).toBe("dns01-wildcard");
    expect(exp.https_port).toBe(inst.listeningPort ?? undefined);
    expect(exp.url).toBe(`https://int-9709.dev.example.test:${inst.listeningPort}/`);

    // End-to-end HTTPS round-trip to bound loopback TLS server using matching Host header.
    const okResp = await fetch(`https://127.0.0.1:${inst.listeningPort}/hello`, {
      headers: { host: `int-9709.dev.example.test:${inst.listeningPort}` },
      tls: { rejectUnauthorized: false },
    });
    expect(okResp.status).toBe(200);
    const body = (await okResp.json()) as { path: string; xfHost: string; xfProto: string };
    expect(body.path).toBe("/hello");
    expect(body.xfProto).toBe("https");
    expect(body.xfHost).toContain("int-9709.dev.example.test");

    // Unknown host is refused with 421 Misdirected Request.
    const badHostResp = await fetch(`https://127.0.0.1:${inst.listeningPort}/hello`, {
      headers: { host: `evil.dev.example.test:${inst.listeningPort}` },
      tls: { rejectUnauthorized: false },
    });
    expect(badHostResp.status).toBe(421);

    // verify() holds while active.
    const verified = await inst.verify({ share_id: "shr_1", url: exp.url });
    expect(verified.holds).toBe(true);

    // Idempotent replay with same attemptKey does not re-issue cert.
    const replayed = await inst.expose("attempt-1", {
      share_id: "shr_1",
      machine: "int-9709",
      service: "frontend",
      local_target_host: "127.0.0.1",
      local_target_port: upstream.port!,
      scope: "tailnet",
      ttl_seconds: 3600,
    });
    expect(replayed.url).toBe(exp.url);
    expect(issued).toHaveLength(1);

    // Second share for non-primary service gets <service>-<machine>.<domain>.
    const exp2 = await inst.expose("attempt-2", {
      share_id: "shr_2",
      machine: "int-9709",
      service: "storybook",
      local_target_host: "127.0.0.1",
      local_target_port: upstream.port!,
      scope: "tailnet",
      ttl_seconds: 3600,
    });
    expect(exp2.url).toBe(`https://storybook-int-9709.dev.example.test:${inst.listeningPort}/`);

    // Wrong owner_attempt is refused on revoke.
    await expect(
      inst.revoke("attempt-9", { share_id: "shr_1", owner_attempt: "attempt-9" }),
    ).rejects.toThrow("owned by attempt-1");

    // Revoking both shares tears down the TLS listener cleanly.
    const rev1 = await inst.revoke("attempt-1", { share_id: "shr_1", owner_attempt: "attempt-1" });
    expect(rev1.revoked).toBe(true);
    expect(inst.listeningPort).not.toBeNull();

    const rev2 = await inst.revoke("attempt-2", { share_id: "shr_2", owner_attempt: "attempt-2" });
    expect(rev2.revoked).toBe(true);
    expect(inst.listeningPort).toBeNull();
    expect((await inst.verify({ share_id: "shr_1", url: exp.url })).holds).toBe(false);
    expect((await inst.lookup("attempt-1", "shr_1")).state).toBe("revoked");
  });

  test("triggers automatic ACME DNS-01 renewal when cert is within renewal window and rejects non-loopback targets", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-dns01-renew-"));
    tempDirs.push(dir);
    const { certPath, keyPath } = await generateWildcardTestCert(dir, "dev.example.test", 10);

    let renewals = 0;
    const inst = new Dns01WildcardInstance({
      domain: "dev.example.test",
      bindHost: "127.0.0.1",
      httpsPort: 0,
      certPath,
      keyPath,
      renewBeforeDays: 30,
      issuer: async (req) => {
        renewals += 1;
        await generateWildcardTestCert(dir, req.domain, 90);
      },
    });
    instances.push(inst);

    await expect(
      inst.expose("attempt-bad", {
        share_id: "shr_bad",
        machine: "int-1",
        service: "web",
        local_target_host: "10.0.0.5",
        local_target_port: 3000,
        scope: "tailnet",
        ttl_seconds: 600,
      }),
    ).rejects.toThrow("loopback");

    const exp = await inst.expose("attempt-renew", {
      share_id: "shr_renew",
      machine: "int-1",
      service: "web",
      local_target_host: "127.0.0.1",
      local_target_port: 3000,
      scope: "public",
      ttl_seconds: 600,
    });
    expect(renewals).toBe(1);
    expect(exp.scope).toBe("public");

    const app = createDns01WildcardProvider();
    expect(app.describe().kind).toBe("dns01-wildcard");
    expect(app.buildManifest().bundle).toBe("sw-ingress-dns01-wildcard");
  });
});
