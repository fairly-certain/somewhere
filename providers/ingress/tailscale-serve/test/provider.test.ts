import { describe, expect, test } from "bun:test";
import { createTailscaleServeProvider, type CommandResult } from "../src/provider.ts";

function fakeTailscaleRunner(activePorts: Set<number>, dnsName = "actuallymaybe-linux.taile1200.ts.net.") {
  const calls: string[][] = [];
  const runner = async (argv: string[]): Promise<CommandResult> => {
    calls.push(argv);
    if (argv[1] === "status" && argv[2] === "--json") {
      return {
        exitCode: 0,
        stdout: JSON.stringify({ BackendState: "Running", Self: { DNSName: dnsName } }),
        stderr: "",
      };
    }
    if (argv[1] === "serve" && argv[2] === "status") {
      const tcp: Record<string, { HTTPS: boolean }> = {};
      for (const p of activePorts) {
        tcp[String(p)] = { HTTPS: true };
      }
      return { exitCode: 0, stdout: JSON.stringify({ TCP: tcp }), stderr: "" };
    }
    if (argv[1] === "serve" && argv[2] === "--bg") {
      const portArg = argv.find((a) => a.startsWith("--https="));
      if (portArg) {
        activePorts.add(Number.parseInt(portArg.slice("--https=".length), 10));
      }
      return { exitCode: 0, stdout: "Available within your tailnet", stderr: "" };
    }
    if (argv[1] === "serve" && argv[3] === "off") {
      const portArg = argv[2];
      if (portArg?.startsWith("--https=")) {
        activePorts.delete(Number.parseInt(portArg.slice("--https=".length), 10));
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    }
    return { exitCode: 1, stdout: "", stderr: `unexpected argv: ${argv.join(" ")}` };
  };
  return { runner, calls };
}

describe("tailscale-serve ingress provider", () => {
  test("exposes on next free HTTPS port, verifies, looks up, enforces owner_attempt, and revokes", async () => {
    const activePorts = new Set<number>([8443]);
    const { runner, calls } = fakeTailscaleRunner(activePorts);
    const app = createTailscaleServeProvider({ runner });

    const manifest = app.buildManifest();
    expect(manifest.bundle).toBe("sw-ingress-tailscale-serve");
    expect(manifest.host).toBe("subprocess");
    expect(manifest.host_protocol).toEqual({ min: 2, max: 2 });
    expect((manifest.ingress_role as { kind: string }).kind).toBe("tailscale-serve");

    const hello = await app.handleRpc("hello", {});
    expect(hello.protocol).toBe(2);
    expect((hello.ingress_role as { kind: string }).kind).toBe("tailscale-serve");

    // 8443 is already used, so expose allocates 8444.
    const exposed = (await app.handleRpc("ingress.expose", {
      attempt_key: "op_01:0",
      request: {
        share_id: "shr_01",
        machine: "int-9709",
        machine_generation: "res_fc_int-9709:1",
        service: "frontend",
        local_target_host: "127.0.0.1",
        local_target_port: 41234,
        scope: "tailnet",
        ttl_seconds: 3600,
      },
    })) as { exposure: { url: string; https_port: number; owner_attempt: string } };

    expect(exposed.exposure.https_port).toBe(8444);
    expect(exposed.exposure.url).toBe("https://actuallymaybe-linux.taile1200.ts.net:8444/");
    expect(exposed.exposure.owner_attempt).toBe("op_01:0");
    expect(activePorts.has(8444)).toBe(true);

    // verify confirms port 8444 is live in tailscale serve status.
    const verified = (await app.handleRpc("ingress.verify", {
      request: { share_id: "shr_01", url: exposed.exposure.url },
    })) as { result: { holds: boolean } };
    expect(verified.result.holds).toBe(true);

    // lookup returns exposed for matching attempt_key.
    const looked = (await app.handleRpc("ingress.lookup", {
      attempt_key: "op_01:0",
      share_id: "shr_01",
    })) as { result: { state: string } };
    expect(looked.result.state).toBe("exposed");

    // revoke refuses mismatched owner_attempt.
    await expect(
      app.handleRpc("ingress.revoke", {
        attempt_key: "op_02:0",
        request: { share_id: "shr_01", owner_attempt: "op_99:0" },
      }),
    ).rejects.toThrow("owned by op_01:0");

    // revoke succeeds for owning attempt and disables port 8444.
    const revoked = (await app.handleRpc("ingress.revoke", {
      attempt_key: "op_03:0",
      request: { share_id: "shr_01", owner_attempt: "op_01:0" },
    })) as { result: { revoked: boolean } };
    expect(revoked.result.revoked).toBe(true);
    expect(activePorts.has(8444)).toBe(false);

    const afterRevoke = (await app.handleRpc("ingress.lookup", {
      attempt_key: "op_01:0",
      share_id: "shr_01",
    })) as { result: { state: string } };
    expect(afterRevoke.result.state).toBe("revoked");
    expect(calls.some((c) => c.includes("--https=8444") && c.includes("off"))).toBe(true);
  });

  test("rejects public scope and non-loopback local targets", async () => {
    const activePorts = new Set<number>();
    const { runner } = fakeTailscaleRunner(activePorts);
    const app = createTailscaleServeProvider({ runner });

    await expect(
      app.handleRpc("ingress.expose", {
        attempt_key: "op_01:0",
        request: {
          share_id: "shr_pub",
          machine: "int-9709",
          service: "frontend",
          local_target_host: "127.0.0.1",
          local_target_port: 41234,
          scope: "public",
          ttl_seconds: 600,
        },
      }),
    ).rejects.toThrow('scope "tailnet"');

    await expect(
      app.handleRpc("ingress.expose", {
        attempt_key: "op_02:0",
        request: {
          share_id: "shr_nonloop",
          machine: "int-9709",
          service: "frontend",
          local_target_host: "172.16.0.14",
          local_target_port: 30000,
          scope: "tailnet",
          ttl_seconds: 600,
        },
      }),
    ).rejects.toThrow("loopback");
  });
});
