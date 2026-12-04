import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Net,
  NetError,
  Reason,
  RecordingGuestRunner,
  Refusal,
  runNetworkConformance,
  type HttpResponse,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  BOAT_TAG,
  buildBoatGuestEnrolScript,
  createTailscaleHostNet,
  createVpnBoatProvider,
  isBoatDevice,
  staleBoatDevices,
} from "../src/provider.ts";
import { startMockTailscaleServer, type MockTailscaleServer } from "./mock-tailscale.ts";

async function startTestBroker(
  dir: string,
  destination: string,
  targetBase: string,
  token: string,
): Promise<{ net: Net; close: () => Promise<void> }> {
  const sockPath = join(dir, "broker.sock");
  const server = http.createServer((req, res) => {
    const prefix = `/${destination}`;
    const rawUrl = req.url ?? "/";
    const upstreamPath = rawUrl.startsWith(prefix) ? rawUrl.slice(prefix.length) || "/" : rawUrl;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", async () => {
      try {
        const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
        const headers: Record<string, string> = {
          authorization: `Bearer ${token}`,
        };
        if (typeof req.headers["content-type"] === "string") {
          headers["content-type"] = req.headers["content-type"];
        }
        const upstream = await fetch(`${targetBase}${upstreamPath}`, {
          method: req.method,
          headers,
          body,
        });
        const buf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, {
          "content-type": upstream.headers.get("content-type") ?? "application/json",
        });
        res.end(buf);
      } catch (err) {
        res.writeHead(502);
        res.end(String(err));
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(sockPath, resolve));
  const net = new Net(
    [
      {
        kind: "https",
        name: destination,
        base: targetBase,
        account: "TAILSCALE_API_TOKEN",
        credential: { kind: "bearer" },
      },
    ],
    {},
    () => sockPath,
  );
  return {
    net,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/** Simulates a Boat guest running `tailscale up` (enrolling on the mock tailnet) and reachability probes. */
function makeBoatGuestRunner(mock: MockTailscaleServer): RecordingGuestRunner {
  return new RecordingGuestRunner((_guest, argv) => {
    const joined = argv.join(" ");
    if (joined.includes("tailscale up")) {
      const hostMatch = joined.match(/--hostname='([^']+)'/);
      const keyMatch = joined.match(/printf '%s' '([^']+)' > "\$KEY_FILE"/);
      if (!hostMatch || !keyMatch) {
        return { status: 1, stdout: "", stderr: "missing hostname or auth key in enrol script" };
      }
      mock.enrolDevice({ hostname: hostMatch[1]!, authKey: keyMatch[1]! });
      return { status: 0, stdout: "enrolled\n", stderr: "" };
    }
    if (argv[0] === "tailscale" && argv[1] === "status") {
      return { status: 0, stdout: '{"BackendState":"Running"}\n', stderr: "" };
    }
    return { status: 0, stdout: "ok\n", stderr: "" };
  });
}

describe("providers/network/vpn-boat", () => {
  test("passes all five F2 network conformance lines and preserves unowned & non-Boat devices", async () => {
    const mock = await startMockTailscaleServer();
    const stateDir = mkdtempSync(join(tmpdir(), "forge-vpn-boat-test-"));
    const broker = await startTestBroker(stateDir, "tailscale", mock.baseUrl, mock.token);
    try {
      // Seed a personal laptop (non-Boat device) that must NEVER be touched.
      mock.seedDevice({
        nodeId: "node-laptop",
        name: "workstation.tailnet.ts.net",
        hostname: "workstation",
        tags: [],
        connectedToControl: true,
      });

      const app = createVpnBoatProvider({ base: mock.baseUrl });
      const instance = await app.configure(
        {
          tailnet: "-",
          private_dns_suffixes: ["corp.internal", "svc.cluster.local"],
          state_dir: stateDir,
        },
        {
          instance: "vpn-boat",
          net: broker.net,
          clock: { now: () => new Date(), isManual: () => false },
        },
      );

      const runner = makeBoatGuestRunner(mock);

      // Establish a separate attempt first so `release_keeps_unowned` proves cross-attempt safety.
      const unownedRes = await instance.establish(
        "other-attempt",
        {
          guest: "bx_other",
          scope: "default",
          services: [
            { service: "git", host: "gitlab.corp.internal", port: 443, protocol: "https", dns: "private" },
          ],
        },
        runner,
      );
      expect(unownedRes.length).toBe(1);

      const report = await runNetworkConformance(instance, {
        guest: "bx_int8847",
        services: [
          {
            service: "gitlab",
            host: "gitlab.corp.internal",
            port: 443,
            protocol: "https",
            dns: "private",
          },
          {
            service: "postgres",
            host: "db.corp.internal",
            port: 5432,
            protocol: "tcp",
            dns: "private",
          },
        ],
        runner,
        unownedAttempt: "other-attempt",
      });

      expect(report.failedLines).toEqual([]);
      expect(report.passed).toBe(true);
      expect(report.lines.length).toBe(5);

      // Verify auth keys minted were strictly single-use, preauthorized `tag:forge-boat`.
      expect(mock.mintedKeys.size).toBe(2); // 1 for other-attempt, 1 for conformance-attempt-1 (idempotent!)
      for (const k of mock.mintedKeys.values()) {
        expect(k.reusable).toBe(false);
        expect(k.preauthorized).toBe(true);
        expect(k.tags).toEqual([BOAT_TAG]);
        expect(k.expirySeconds).toBe(600);
      }

      // Personal workstation and unowned Boat device MUST still exist!
      expect(mock.devices.has("node-laptop")).toBe(true);
      const remainingBoat = [...mock.devices.values()].filter(isBoatDevice);
      expect(remainingBoat.length).toBe(1);
      expect(remainingBoat[0]!.hostname).toBe("boat-other");
    } finally {
      await broker.close();
      await mock.close();
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  test("generates fork-safe BOAT_ID guard, 90-forge-guard split-DNS, and file-based authkey join", () => {
    const script = buildBoatGuestEnrolScript({
      hostname: "boat-int8847",
      authKey: "tskey-auth-secret-123",
      privateSuffixes: ["corp.internal", "aws.internal"],
    });
    expect(script).toContain("/run/ascii-secrets/env.sh");
    expect(script).toContain("rm -f /var/lib/tailscale/tailscaled.state");
    expect(script).toContain("Name=forge-guard");
    expect(script).toContain("Address=192.0.2.53/32");
    expect(script).toContain("Domains=~corp.internal ~aws.internal");
    expect(script).toContain('--auth-key="file:$KEY_FILE"');
    expect(script).not.toContain("--auth-key=tskey-auth-secret-123");
  });

  test("staleBoatDevices prunes only expired or offline-orphan tag:forge-boat devices", () => {
    const now = new Date("2026-11-22T12:00:00Z");
    const stale = staleBoatDevices(
      [
        // Online active boat device -> KEEP
        {
          nodeId: "n1",
          name: "boat-active.ts.net",
          tags: [BOAT_TAG],
          connectedToControl: true,
          lastSeen: "2026-11-22T11:59:00Z",
        },
        // Offline orphan (> 15m, sandbox gone) -> PRUNE
        {
          nodeId: "n2",
          name: "boat-orphan.ts.net",
          tags: [BOAT_TAG],
          connectedToControl: false,
          lastSeen: "2026-11-22T11:30:00Z",
        },
        // Expired boat device -> PRUNE
        {
          nodeId: "n3",
          name: "boat-expired.ts.net",
          tags: [BOAT_TAG],
          connectedToControl: true,
          expires: "2026-11-21T00:00:00Z",
        },
        // Non-boat workstation offline -> NEVER PRUNE
        {
          nodeId: "n4",
          name: "laptop.ts.net",
          tags: [],
          connectedToControl: false,
          lastSeen: "2026-11-20T00:00:00Z",
        },
      ],
      new Set(["active"]),
      now,
    );
    expect(stale.map((d) => d.nodeId)).toEqual(["n2", "n3"]);
  });

  test("emits valid network_role manifest with tailscale bearer destination", () => {
    const app = createVpnBoatProvider();
    const bundle = app.manifest();
    expect(bundle.manifest.bundle).toBe("sw-net-vpn-boat");
    const role = bundle.manifest.network_role as Record<string, unknown>;
    expect(role.kind).toBe("vpn-boat");
    expect(role.class).toBe("evidence_only");
    const dests = bundle.manifest.destinations as Array<Record<string, unknown>>;
    expect(dests).toEqual([
      {
        name: "tailscale",
        base: "https://api.tailscale.com",
        account: "TAILSCALE_API_TOKEN",
        credential: "bearer",
      },
    ]);
  });

  test("createTailscaleHostNet exchanges OAuth client credentials and caches the bearer token", async () => {
    let tokenCalls = 0;
    const seenAuth: string[] = [];
    const fakeFetch = (async (url: string | URL, init?: RequestInit) => {
      const target = String(url);
      if (target.endsWith("/api/v2/oauth/token")) {
        tokenCalls++;
        expect(String(init?.body ?? "")).toContain("grant_type=client_credentials");
        return new Response(JSON.stringify({ access_token: "ts-oauth-tok", expires_in: 3600 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      seenAuth.push((init?.headers as Record<string, string>)?.authorization ?? "");
      return new Response(JSON.stringify({ devices: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    const net = createTailscaleHostNet({
      base: "https://api.tailscale.com",
      oauthClientId: "k-test-id",
      oauthClientSecret: "tskey-client-secret",
      secretsPaths: [],
      fetchImpl: fakeFetch,
    });
    const r1 = await net.http("tailscale", { method: "GET", path: "/api/v2/tailnet/-/devices" });
    const r2 = await net.http("tailscale", { method: "GET", path: "/api/v2/tailnet/-/devices" });
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(tokenCalls).toBe(1);
    expect(seenAuth).toEqual(["Bearer ts-oauth-tok", "Bearer ts-oauth-tok"]);
  });

  /** Configures an instance over a `Net` whose every exchange is `respond`. */
  async function instanceOver(respond: () => Promise<HttpResponse>, stateDir: string) {
    return createVpnBoatProvider().configure(
      { tailnet: "-", state_dir: stateDir },
      {
        instance: "vpn-boat",
        net: { http: respond } as unknown as Net,
        clock: { now: () => new Date(), isManual: () => false },
      },
    );
  }

  async function refusalOf(run: Promise<unknown>): Promise<Refusal> {
    const err = await run.then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Refusal);
    return err as Refusal;
  }

  test("maps broker NetError and upstream HTTP failures onto declared provider reasons", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "forge-vpn-boat-test-"));
    try {
      const timedOut = await instanceOver(async () => {
        throw new NetError("timeout", "sw-broker", "broker exchange timed out", 30_000);
      }, stateDir);
      const timeout = await refusalOf(timedOut.inspect("g1"));
      expect(timeout.reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
      expect(timeout.message).toBe("broker exchange timed out");

      for (const kind of ["io", "spawn"] as const) {
        const broken = await instanceOver(async () => {
          throw new NetError(kind, "sw-broker", `broker ${kind} failure`);
        }, stateDir);
        const failed = await refusalOf(broken.inspect("g1"));
        expect(failed.reason).toBe(Reason.SW_PROVIDER_FAILED);
      }

      const body = new TextEncoder().encode(JSON.stringify({ message: "tailnet unavailable" }));
      const upstream500 = await instanceOver(
        async () => ({
          status: 500,
          headers: [],
          body,
          header: () => undefined,
          text: () => new TextDecoder().decode(body),
          json: <T = unknown>() => JSON.parse(new TextDecoder().decode(body)) as T,
        }),
        stateDir,
      );
      const upstream = await refusalOf(upstream500.inspect("g1"));
      expect(upstream.reason).toBe(Reason.SW_PROVIDER_FAILED);

      // Every reason thrown must be one the daemon's wire knows.
      const known = new Set<string>(Object.values(Reason));
      for (const r of [timeout, upstream]) expect(known.has(r.reason)).toBe(true);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  test("createTailscaleHostNet refuses missing or rejected credentials with SW_PROVIDER_CONFIGURATION", async () => {
    const names = ["TAILSCALE_API_TOKEN", "TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"];
    const saved = names.map((n) => process.env[n]);
    for (const n of names) delete process.env[n];
    try {
      const neverFetch = (async () => {
        throw new Error("no request may leave without credentials");
      }) as unknown as typeof fetch;
      const missing = await refusalOf(
        createTailscaleHostNet({ secretsPaths: [], fetchImpl: neverFetch }).http("tailscale", {
          method: "GET",
          path: "/api/v2/tailnet/-/devices",
        }),
      );
      expect(missing.reason).toBe(Reason.SW_PROVIDER_CONFIGURATION);
      expect(missing.message).toContain("Tailscale credentials missing");

      const responses = [
        new Response("denied", { status: 401 }),
        new Response(JSON.stringify({ expires_in: 3600 }), { status: 200 }),
      ];
      const oauthFetch = (async () => responses.shift()!) as unknown as typeof fetch;
      const net = createTailscaleHostNet({
        oauthClientId: "k-test-id",
        oauthClientSecret: "tskey-client-secret",
        secretsPaths: [],
        fetchImpl: oauthFetch,
      });
      const rejected = await refusalOf(net.http("tailscale", { method: "GET", path: "/x" }));
      expect(rejected.reason).toBe(Reason.SW_PROVIDER_CONFIGURATION);
      expect(rejected.message).toContain("HTTP 401");
      const omitted = await refusalOf(net.http("tailscale", { method: "GET", path: "/x" }));
      expect(omitted.reason).toBe(Reason.SW_PROVIDER_CONFIGURATION);
      expect(omitted.message).toContain("omitted access_token");
    } finally {
      names.forEach((n, i) => {
        if (saved[i] !== undefined) process.env[n] = saved[i];
      });
    }
  });
});
