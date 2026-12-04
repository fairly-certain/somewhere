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
  createVpnGcpProvider,
  DEFAULT_DISK,
  DEFAULT_FIREWALL,
  DEFAULT_INSTANCE,
  DEFAULT_NETWORK,
  DEFAULT_SUBNET,
  DEFAULT_SUBNET_CIDR,
} from "../src/provider.ts";
import { startMockGcpVpnServer } from "./mock-gcp-vpn.ts";

/** Local Unix broker proxy simulating `forge-broker` injecting `gcp_bearer` auth on `/gcp-compute/...`. */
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
        account: "GCP_ACCESS_TOKEN",
        credential: { kind: "gcp_bearer" },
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

describe("providers/network/vpn-gcp", () => {
  test("passes all five F2 network conformance lines and protects retained disk + unowned VM", async () => {
    const mock = await startMockGcpVpnServer();
    const stateDir = mkdtempSync(join(tmpdir(), "forge-vpn-gcp-test-"));
    const broker = await startTestBroker(stateDir, "gcp-compute", mock.baseUrl, mock.token);
    try {
      // Seed an unowned gateway VM owned by another attempt.
      mock.seedInstance({
        name: "forge-work-vpn-unowned",
        labels: {
          "managed-by": "forge",
          "forge-component": "work-vpn",
          "forge-attempt-key": "other-attempt",
        },
        metadata: {
          items: [{ key: "forge-owner-attempt", value: "other-attempt" }],
        },
      });

      const app = createVpnGcpProvider({ base: mock.baseUrl });
      const instance = await app.configure(
        {
          project: "forge-vpn-proj",
          zone: "europe-west1-b",
          state_dir: stateDir,
        },
        {
          instance: "vpn-gcp",
          net: broker.net,
          clock: { now: () => new Date(), isManual: () => false },
        },
      );

      const runner = RecordingGuestRunner.succeeding();
      const report = await runNetworkConformance(instance, {
        guest: "int-8847",
        services: [
          {
            service: "gitlab",
            host: "gitlab.corp.internal",
            port: 443,
            protocol: "https",
            dns: "private",
          },
          {
            service: "git-ssh",
            host: "gitlab.corp.internal",
            port: 22,
            protocol: "ssh",
            dns: "private",
          },
        ],
        runner,
        unownedAttempt: "other-attempt",
      });

      expect(report.failedLines).toEqual([]);
      expect(report.passed).toBe(true);
      expect(report.lines.length).toBe(5);

      // Verify exact GCP gateway topology was reconciled and preserved after release:
      const vpc = mock.networks.get(DEFAULT_NETWORK);
      expect(vpc).toBeDefined();
      expect(vpc!.autoCreateSubnetworks).toBe(false);

      const subnet = mock.subnetworks.get(DEFAULT_SUBNET);
      expect(subnet).toBeDefined();
      expect(subnet!.ipCidrRange).toBe(DEFAULT_SUBNET_CIDR);

      const fw = mock.firewalls.get(DEFAULT_FIREWALL);
      expect(fw).toBeDefined();
      expect(fw!.direction).toBe("INGRESS");
      expect(fw!.priority).toBe(1000);
      expect(fw!.sourceRanges).toEqual(["0.0.0.0/0"]);
      expect(fw!.targetTags).toEqual([DEFAULT_INSTANCE]);

      // Retained boot disk MUST still exist and be detached after release!
      const disk = mock.disks.get(DEFAULT_DISK);
      expect(disk).toBeDefined();
      expect(disk!.users).toEqual([]);

      // Unowned VM MUST remain untouched, while our VM was deleted cleanly!
      expect(mock.instances.has("forge-work-vpn-unowned")).toBe(true);
      expect(mock.instances.has(DEFAULT_INSTANCE)).toBe(false);
    } finally {
      await broker.close();
      await mock.close();
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  test("enforces hardened VM security posture and cleanly restarts TERMINATED VM on re-establish", async () => {
    const mock = await startMockGcpVpnServer();
    const stateDir = mkdtempSync(join(tmpdir(), "forge-vpn-gcp-sec-"));
    const broker = await startTestBroker(stateDir, "gcp-compute", mock.baseUrl, mock.token);
    try {
      const app = createVpnGcpProvider({ base: mock.baseUrl });
      const instance = await app.configure(
        {
          project: "forge-vpn-proj",
          zone: "europe-west1-b",
          state_dir: stateDir,
        },
        {
          instance: "vpn-gcp",
          net: broker.net,
          clock: { now: () => new Date(), isManual: () => false },
        },
      );
      const runner = RecordingGuestRunner.succeeding();
      const services = [
        { service: "api", host: "api.internal", port: 443, protocol: "https", dns: "private" },
      ];

      await instance.establish("att-sec", { guest: "g1", scope: "default", services }, runner);
      const vm = mock.instances.get(DEFAULT_INSTANCE)!;
      expect(vm.canIpForward).toBe(true);
      expect(vm.serviceAccounts).toEqual([]);
      expect(vm.shieldedInstanceConfig?.enableSecureBoot).toBe(true);
      expect(vm.disks[0]!.autoDelete).toBe(false);
      expect(vm.metadata.items).toContainEqual({ key: "block-project-ssh-keys", value: "TRUE" });
      expect(vm.metadata.items).toContainEqual({ key: "enable-oslogin", value: "TRUE" });

      // Simulate stopped VM + drifted autoDelete=true; re-establish must restore both!
      vm.status = "TERMINATED";
      vm.disks[0]!.autoDelete = true;
      const reestablished = await instance.establish(
        "att-sec",
        { guest: "g1", scope: "default", services },
        runner,
      );
      expect(reestablished.length).toBe(1);
      expect(vm.status as string).toBe("RUNNING");
      expect(vm.disks[0]!.autoDelete).toBe(false);
    } finally {
      await broker.close();
      await mock.close();
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  test("emits valid network_role manifest with gcp_bearer destination", () => {
    const app = createVpnGcpProvider();
    const bundle = app.manifest();
    expect(bundle.manifest.bundle).toBe("sw-net-vpn-gcp");
    const role = bundle.manifest.network_role as Record<string, unknown>;
    expect(role.kind).toBe("vpn-gcp");
    expect(role.class).toBe("evidence_only");
    const dests = bundle.manifest.destinations as Array<Record<string, unknown>>;
    expect(dests).toEqual([
      {
        name: "gcp-compute",
        base: "https://compute.googleapis.com",
        account: "gcloud",
        credential: "gcp_bearer",
      },
    ]);
  });

  test("maps broker NetError and upstream HTTP failures onto declared provider reasons", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "forge-vpn-gcp-test-"));
    const inspectOver = async (respond: () => Promise<HttpResponse>): Promise<Refusal> => {
      const instance = await createVpnGcpProvider().configure(
        { project: "test-project", zone: "europe-west1-b", state_dir: stateDir },
        {
          instance: "vpn-gcp",
          net: { http: respond } as unknown as Net,
          clock: { now: () => new Date(), isManual: () => false },
        },
      );
      const err = await instance.inspect("g1").then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(Refusal);
      return err as Refusal;
    };
    try {
      const timeout = await inspectOver(async () => {
        throw new NetError("timeout", "sw-broker", "broker exchange timed out", 30_000);
      });
      expect(timeout.reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
      expect(timeout.message).toBe("broker exchange timed out");

      for (const kind of ["io", "spawn"] as const) {
        const failed = await inspectOver(async () => {
          throw new NetError(kind, "sw-broker", `broker ${kind} failure`);
        });
        expect(failed.reason).toBe(Reason.SW_PROVIDER_FAILED);
      }

      const body = new TextEncoder().encode(JSON.stringify({ error: { message: "backend error" } }));
      const upstream = await inspectOver(async () => ({
        status: 503,
        headers: [],
        body,
        header: () => undefined,
        text: () => new TextDecoder().decode(body),
        json: <T = unknown>() => JSON.parse(new TextDecoder().decode(body)) as T,
      }));
      expect(upstream.reason).toBe(Reason.SW_PROVIDER_FAILED);

      // Every reason thrown must be one the daemon's wire knows.
      const known = new Set<string>(Object.values(Reason));
      for (const r of [timeout, upstream]) expect(known.has(r.reason)).toBe(true);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });
});
