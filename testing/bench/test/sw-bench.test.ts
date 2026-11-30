import { describe, expect, test } from "bun:test";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  countMatchingFleetMachines,
  parseProviderMeta,
  runForgeBenchmark,
  type ForgeBenchRunner,
  type ForgeCmdResult,
} from "../src/sw-bench.ts";
import { readHistory } from "../src/regression.ts";

describe("provider-agnostic forge-bench runner", () => {
  test("parseProviderMeta extracts kind, tier, vcpu, memory, and hourly rate from forged v8 rows", () => {
    const json = JSON.stringify({
      contract_version: 8,
      rows: [
        {
          current: {
            instance: "daytona",
            kind: "daytona",
            cost: { currency: "USD", per_hour: 0.0666 },
            economics: {
              tiers: [{ size: "small", vcpu: 1, memory_mib: 1024, running_usd_per_hour: 0.0666, available: true }],
            },
          },
        },
      ],
    });
    const meta = parseProviderMeta(json, "daytona");
    expect(meta.kind).toBe("daytona");
    expect(meta.tier).toBe("small");
    expect(meta.vcpu).toBe(1);
    expect(meta.memoryGB).toBe(1);
    expect(meta.usdPerHour).toBeCloseTo(0.0666, 4);
  });

  test("countMatchingFleetMachines detects remaining benchmark sandboxes across hosts[].machines[]", () => {
    const fleetJson = JSON.stringify({
      contract_version: 8,
      hosts: [
        {
          backend: "e2b",
          machines: [
            { name: "e2b/b-e2b-abc-1", provider: "e2b", state: "running" },
            { name: "firecracker/unrelated-vm", provider: "firecracker", state: "running" },
          ],
        },
      ],
    });
    expect(countMatchingFleetMachines(fleetJson, new Set(["b-e2b-abc-1", "b-e2b-abc-2"]))).toBe(1);
    expect(countMatchingFleetMachines(fleetJson, new Set(["b-e2b-xyz-1"]))).toBe(0);
  });

  test("runs parallel boot, isolation, exec RTT, cp SHA-256, preview probe, stop/start, and zero-leak cleanup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-bench-unit-"));
    try {
      const historyPath = join(dir, "daytona.jsonl");
      const files = new Map<string, string>();
      const nonces = new Map<string, string>();
      const live = new Set<string>();
      const destroyed: string[] = [];

      const runner: ForgeBenchRunner = {
        async execForge(args: string[]): Promise<ForgeCmdResult> {
          const [cmd, sub] = args;
          if (cmd === "provider" && sub === "list") {
            return {
              code: 0,
              stdout: JSON.stringify({
                providers: [
                  {
                    instance: "daytona",
                    kind: "daytona",
                    economics: {
                      tiers: [{ size: "small", vcpu: 1, memory_mib: 1024, running_usd_per_hour: 0.0666, available: true }],
                    },
                  },
                ],
              }),
              stderr: "",
              elapsedMs: 12,
            };
          }
          if (cmd === "machine" && sub === "create") {
            const name = args[2]!;
            live.add(name);
            return { code: 0, stdout: `created daytona/${name}\n`, stderr: "", elapsedMs: 1800 };
          }
          if (cmd === "exec") {
            const ref = args[1]!;
            const shCmd = args[args.length - 1] ?? "";
            if (shCmd.includes("> /tmp/bench-id")) {
              const m = /'%s' '([^']+)'/.exec(shCmd);
              if (m?.[1]) nonces.set(ref, m[1]);
              return { code: 0, stdout: "", stderr: "", elapsedMs: 110 };
            }
            if (shCmd.includes("cat /tmp/bench-id")) {
              return { code: 0, stdout: `${nonces.get(ref) ?? "GONE"}\n`, stderr: "BENCH_ERR\n", elapsedMs: 125 };
            }
            if (shCmd === "true") {
              return { code: 0, stdout: "", stderr: "", elapsedMs: 130 };
            }
            return { code: 0, stdout: "", stderr: "", elapsedMs: 140 };
          }
          if (cmd === "machine" && sub === "cp") {
            const src = args[2]!;
            const dst = args[3]!;
            if (dst.includes(":")) {
              files.set(dst, src);
            } else if (src.includes(":")) {
              const orig = files.get(src);
              if (!orig) return { code: 1, stdout: "", stderr: "missing", elapsedMs: 50 };
              copyFileSync(orig, dst);
            }
            return { code: 0, stdout: "ok\n", stderr: "", elapsedMs: 220 };
          }
          if (cmd === "machine" && sub === "url") {
            return {
              code: 0,
              stdout: JSON.stringify({ url: "https://30000-mock.example.test", token_protected: false }),
              stderr: "",
              elapsedMs: 30,
            };
          }
          if (cmd === "machine" && (sub === "stop" || sub === "start")) {
            return { code: 0, stdout: "ok\n", stderr: "", elapsedMs: 400 };
          }
          if (cmd === "machine" && sub === "destroy") {
            const ref = args[2]!;
            const name = ref.split("/").pop()!;
            live.delete(name);
            destroyed.push(name);
            return { code: 0, stdout: `deleted ${name}\n`, stderr: "", elapsedMs: 300 };
          }
          if (cmd === "fleet") {
            return {
              code: 0,
              stdout: JSON.stringify({ machines: [...live].map((n) => ({ name: n, machine: `daytona/${n}` })) }),
              stderr: "",
              elapsedMs: 15,
            };
          }
          return { code: 0, stdout: "", stderr: "", elapsedMs: 10 };
        },
        async fetchUrl() {
          return { status: 200, wallMs: 210, wireKB: 4.1, decodedKB: 4.1, protocol: "https" };
        },
      };

      const record = await runForgeBenchmark({
        instance: "daytona",
        parallel: 2,
        execSamples: 3,
        historyPath,
        quiet: true,
        runner,
      });

      expect(record.pass).toBe(true);
      expect(record.kind).toBe("daytona");
      expect(record.bootP50Ms).toBe(1800);
      expect(record.execRttP50Ms).toBe(130);
      expect(record.coldLoadMs).toBe(210);
      expect(record.leakedSandboxes).toBe(0);
      expect(record.tiers).toHaveLength(2);
      expect(record.tiers[0]!.diskPersisted).toBe(true);
      expect(record.tiers[0]!.parallelIndependenceOk).toBe(true);
      expect(destroyed).toHaveLength(2);
      expect(readHistory(historyPath)).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("retries machine destroy once after non-zero exit or throw and refreshes view machines before fleet leak check", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-bench-retry-"));
    try {
      const historyPath = join(dir, "boat.jsonl");
      const files = new Map<string, string>();
      const nonces = new Map<string, string>();
      const live = new Set<string>();
      const destroyAttempts = new Map<string, number>();
      const postCleanupCalls: string[][] = [];
      let machinesViewRefreshed = false;

      const runner: ForgeBenchRunner = {
        async execForge(args: string[]): Promise<ForgeCmdResult> {
          const [cmd, sub] = args;
          if (cmd === "provider" && sub === "list") {
            if (args.includes("--refresh")) {
              postCleanupCalls.push(args);
            }
            return {
              code: 0,
              stdout: JSON.stringify({
                providers: [
                  {
                    instance: "boat",
                    kind: "boat",
                    economics: {
                      tiers: [{ size: "default", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.036, available: true }],
                    },
                  },
                ],
              }),
              stderr: "",
              elapsedMs: 10,
            };
          }
          if (cmd === "machine" && sub === "create") {
            const name = args[2]!;
            live.add(name);
            return { code: 0, stdout: `created boat/${name}\n`, stderr: "", elapsedMs: 1200 };
          }
          if (cmd === "exec") {
            const ref = args[1]!;
            const shCmd = args[args.length - 1] ?? "";
            if (shCmd.includes("> /tmp/bench-id")) {
              const m = /'%s' '([^']+)'/.exec(shCmd);
              if (m?.[1]) nonces.set(ref, m[1]);
              return { code: 0, stdout: "", stderr: "", elapsedMs: 50 };
            }
            if (shCmd.includes("cat /tmp/bench-id")) {
              return { code: 0, stdout: `${nonces.get(ref) ?? "GONE"}\n`, stderr: "BENCH_ERR\n", elapsedMs: 55 };
            }
            return { code: 0, stdout: "", stderr: "", elapsedMs: 60 };
          }
          if (cmd === "machine" && sub === "cp") {
            const src = args[2]!;
            const dst = args[3]!;
            if (dst.includes(":")) {
              files.set(dst, src);
            } else if (src.includes(":")) {
              const orig = files.get(src);
              if (!orig) return { code: 1, stdout: "", stderr: "missing", elapsedMs: 20 };
              copyFileSync(orig, dst);
            }
            return { code: 0, stdout: "ok\n", stderr: "", elapsedMs: 100 };
          }
          if (cmd === "machine" && (sub === "stop" || sub === "start")) {
            return { code: 0, stdout: "ok\n", stderr: "", elapsedMs: 100 };
          }
          if (cmd === "machine" && sub === "destroy") {
            const ref = args[2]!;
            const name = ref.split("/").pop()!;
            const attempt = (destroyAttempts.get(name) ?? 0) + 1;
            destroyAttempts.set(name, attempt);
            // First sandbox returns non-zero on attempt 1 (e.g. Boat archiving race);
            // second sandbox throws on attempt 1; both succeed on retry.
            if (attempt === 1) {
              if (name.endsWith("-1")) {
                return { code: 1, stdout: "", stderr: "sandbox is currently archiving", elapsedMs: 40 };
              }
              throw new Error("transient RPC error during destroy");
            }
            live.delete(name);
            return { code: 0, stdout: `deleted ${name}\n`, stderr: "", elapsedMs: 120 };
          }
          if (cmd === "view" && sub === "machines") {
            postCleanupCalls.push(args);
            if (args.includes("--refresh")) {
              machinesViewRefreshed = true;
            }
            return { code: 0, stdout: JSON.stringify({ rows: [] }), stderr: "", elapsedMs: 15 };
          }
          if (cmd === "fleet") {
            postCleanupCalls.push(args);
            // Simulate stale cache returning leaked machines if `view machines --refresh` was not called first.
            const reported = machinesViewRefreshed ? [...live] : ["stale-would-fail", ...destroyAttempts.keys()];
            return {
              code: 0,
              stdout: JSON.stringify({ machines: reported.map((n) => ({ name: n, machine: `boat/${n}` })) }),
              stderr: "",
              elapsedMs: 12,
            };
          }
          return { code: 0, stdout: "", stderr: "", elapsedMs: 10 };
        },
      };

      const record = await runForgeBenchmark({
        instance: "boat",
        parallel: 2,
        execSamples: 2,
        skipHttpProbe: true,
        skipStopStart: true,
        destroyRetryDelayMs: 5,
        historyPath,
        quiet: true,
        runner,
      });

      expect(record.pass).toBe(true);
      expect(record.leakedSandboxes).toBe(0);
      expect([...destroyAttempts.values()]).toEqual([2, 2]);
      expect(postCleanupCalls).toEqual([
        ["provider", "list", "--refresh", "-o", "json"],
        ["view", "machines", "--refresh", "-o", "json"],
        ["fleet", "-o", "json"],
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
