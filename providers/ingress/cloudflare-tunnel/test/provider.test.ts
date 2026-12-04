import { describe, expect, test } from "bun:test";

import {
  CloudflareTunnelInstance,
  createCloudflareTunnelProvider,
  type TunnelProcess,
} from "../src/provider.ts";

function fakeTunnelProcess(stderrChunks: string[], exitAfterStream = false): {
  proc: TunnelProcess;
  killed: () => boolean;
  terminate: (code?: number) => void;
} {
  let isAlive = true;
  let wasKilled = false;
  let resolveExit!: (code: number) => void;
  const exited = new Promise<number>((resolve) => {
    resolveExit = (code) => {
      isAlive = false;
      resolve(code);
    };
  });
  const encoder = new TextEncoder();
  const stderr = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of stderrChunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      if (exitAfterStream) {
        controller.close();
        resolveExit(1);
      }
    },
  });
  const proc: TunnelProcess = {
    get alive() {
      return isAlive;
    },
    stderr,
    exited,
    kill() {
      wasKilled = true;
      resolveExit(0);
    },
  };
  return {
    proc,
    killed: () => wasKilled,
    terminate: (code = 0) => resolveExit(code),
  };
}

describe("providers/ingress/cloudflare-tunnel", () => {
  test("parses quick-tunnel URL from stderr, verifies liveness, and enforces owner_attempt on revoke", async () => {
    const spawned: string[][] = [];
    const fake = fakeTunnelProcess([
      "2026-12-02T00:00:00Z INF Requesting new quick Tunnel...\n",
      "2026-12-02T00:00:01Z INF +------------------------------------------------------------+\n",
      "2026-12-02T00:00:01Z INF |  https://crisp-fox-demo.trycloudflare.com                  |\n",
    ]);

    const inst = new CloudflareTunnelInstance({
      cloudflaredBin: "/usr/local/bin/cloudflared",
      spawner: (argv) => {
        spawned.push(argv);
        return fake.proc;
      },
    });

    const exp = await inst.expose("attempt-1", {
      share_id: "shr_cf_1",
      machine: "int-9709",
      service: "frontend",
      local_target_host: "127.0.0.1",
      local_target_port: 41234,
      scope: "public",
      ttl_seconds: 1800,
    });

    expect(spawned).toEqual([
      ["/usr/local/bin/cloudflared", "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:41234"],
    ]);
    expect(exp.url).toBe("https://crisp-fox-demo.trycloudflare.com/");
    expect(exp.kind).toBe("cloudflare-tunnel");
    expect(exp.scope).toBe("public");

    expect((await inst.verify({ share_id: "shr_cf_1", url: exp.url })).holds).toBe(true);

    // Wrong owner_attempt cannot revoke.
    await expect(
      inst.revoke("attempt-2", { share_id: "shr_cf_1", owner_attempt: "attempt-2" }),
    ).rejects.toThrow("owned by attempt-1");
    expect(fake.killed()).toBe(false);

    // Correct owner_attempt terminates cloudflared cleanly.
    const rev = await inst.revoke("attempt-1", { share_id: "shr_cf_1", owner_attempt: "attempt-1" });
    expect(rev.revoked).toBe(true);
    expect(fake.killed()).toBe(true);
    expect((await inst.verify({ share_id: "shr_cf_1", url: exp.url })).holds).toBe(false);
    expect((await inst.lookup("attempt-1", "shr_cf_1")).state).toBe("revoked");
  });

  test("rejects tailnet scope, rejects non-loopback targets, and supports named tunnel configuration", async () => {
    const fake = fakeTunnelProcess([]);
    const spawned: string[][] = [];
    const inst = new CloudflareTunnelInstance({
      tunnelToken: "tok_test_123",
      publicHostname: "preview.example.com",
      spawner: (argv) => {
        spawned.push(argv);
        return fake.proc;
      },
    });

    await expect(
      inst.expose("attempt-t", {
        share_id: "shr_tailnet",
        machine: "int-1",
        service: "web",
        local_target_host: "127.0.0.1",
        local_target_port: 3000,
        scope: "tailnet",
        ttl_seconds: 600,
      }),
    ).rejects.toThrow('scope "public"');

    await expect(
      inst.expose("attempt-ip", {
        share_id: "shr_ip",
        machine: "int-1",
        service: "web",
        local_target_host: "192.168.1.5",
        local_target_port: 3000,
        scope: "public",
        ttl_seconds: 600,
      }),
    ).rejects.toThrow("loopback");

    const named = await inst.expose("attempt-named", {
      share_id: "shr_named",
      machine: "int-1",
      service: "web",
      local_target_host: "127.0.0.1",
      local_target_port: 49999,
      scope: "public",
      ttl_seconds: 600,
    });
    expect(named.url).toBe("https://preview.example.com/");
    expect(spawned[0]).toEqual([
      "cloudflared",
      "tunnel",
      "--no-autoupdate",
      "run",
      "--token",
      "tok_test_123",
      "--url",
      "http://127.0.0.1:49999",
    ]);

    fake.terminate(1);
    expect((await inst.verify({ share_id: "shr_named", url: named.url })).holds).toBe(false);

    const app = createCloudflareTunnelProvider();
    expect(app.describe().kind).toBe("cloudflare-tunnel");
    expect(app.buildManifest().bundle).toBe("sw-ingress-cloudflare-tunnel");
  });
});
