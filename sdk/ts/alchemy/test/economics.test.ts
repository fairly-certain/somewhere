import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  estimateMachineCost,
  Somewhere,
  SomewhereClient,
  Stack,
  type MachineRef,
  type ProviderViewRow,
} from "../src/index.ts";

async function acmeWorkload(machine: MachineRef) {
  await Somewhere.Vpn("corp-vpn", {
    machine,
    profile: "work",
    verifyHosts: ["git.example.test"],
  });
  await Somewhere.Grant("grant-git", { machine, service: "gitlab" });
  return { machine: typeof machine === "string" ? machine : machine.qualifiedName };
}

const sampleBoatRow: ProviderViewRow = {
  instance: "boat",
  kind: "boat",
  health: "ok",
  cost: { per_hour: 0.036, currency: "USD" },
  economics: {
    currency: "USD",
    billing_model: "included_pool",
    source: "api",
    tiers: [
      { size: "small", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.018, available: true },
      { size: "default", vcpu: 4, memory_mib: 8192, running_usd_per_hour: 0.036, available: true },
      { size: "large", vcpu: 8, memory_mib: 16384, running_usd_per_hour: 0.072, available: true },
    ],
    allowance: { included_remaining_usd: 19.98, included_total_usd: 20, wallet_usd: 0 },
    quotas: {
      active_sandboxes: { used: 0, limit: 100, remaining: 100 },
      saved_snapshots: { used: 10, limit: 10, remaining: 0, overage_usd_per_unit: 0.056 },
      starts_hour: { used: 57, limit: 60, remaining: 3 },
      can_start: true,
    },
  },
};

describe("@somewhere/alchemy economics & budget guards", () => {
  test("estimateMachineCost picks tier by memory and surfaces snapshot + hourly quota warnings", () => {
    const est = estimateMachineCost({ provider: "boat", memoryMiB: 8192 }, [sampleBoatRow]);
    expect(est).toBeDefined();
    expect(est!.perHourUsd).toBe(0.036);
    expect(est!.billingModel).toBe("included_pool");
    expect(est!.summary).toContain("default ($0.036/h)");
    expect(est!.warnings?.some((w) => w.includes("saved snapshots full"))).toBe(true);
    expect(est!.warnings?.some((w) => w.includes("low hourly start quota"))).toBe(true);
  });

  test("Stack diff reports estimated cost and Stack up enforces budget.maxUsdPerHour before create", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "forge-econ-test-"));
    try {
      let createCalled = false;
      const fakeClient = {
        async listProviders() {
          return [sampleBoatRow];
        },
        async ensureMachine() {
          createCalled = true;
          return { machine: "boat/app", provider: "boat", state: "running" };
        },
      } as unknown as SomewhereClient;

      const bp = Stack("cost-guarded", { state: { rootDir: stateDir }, budget: { maxUsdPerHour: 0.05 } }, async () => {
        const vm = await Somewhere.Machine("big", { provider: "boat", memoryMiB: 16384 });
        return { vm };
      });

      const diffReport = await bp.diff({ client: fakeClient });
      expect(diffReport.costSummary?.estimatedPerHourUsd).toBe(0.072);
      expect(diffReport.entries[0]?.estimatedCost?.summary).toContain("large ($0.072/h)");

      await expect(bp.up({ client: fakeClient })).rejects.toThrow("SW_BUDGET_EXCEEDED");
      expect(createCalled).toBe(false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  test("workload helper composes with any MachineRef and honors maxUsdPerHour", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "forge-compose-test-"));
    try {
      const fakeClient = {
        async listProviders() {
          return [sampleBoatRow];
        },
      } as unknown as SomewhereClient;

      const composed = Stack("custom-composed", { state: { rootDir: stateDir } }, async () => {
        const vm = await Somewhere.Machine("custom-vm", { provider: "boat", memoryMiB: 8192 });
        return acmeWorkload(vm);
      });
      const diff = await composed.diff({ client: fakeClient });
      expect(diff.entries.some((e) => e.id === "custom-vm" && e.type === "Somewhere.Machine")).toBe(true);
      expect(diff.entries.some((e) => e.id === "corp-vpn" && e.type === "Somewhere.Vpn")).toBe(true);
      expect(diff.costSummary?.estimatedPerHourUsd).toBe(0.036);

      const guarded = Stack(
        "guarded-composed",
        { state: { rootDir: stateDir }, budget: { maxUsdPerHour: 0.05 } },
        async () => {
          const vm = await Somewhere.Machine("big-vm", { provider: "boat", memoryMiB: 16384 });
          return acmeWorkload(vm);
        },
      );
      await expect(guarded.up({ client: fakeClient })).rejects.toThrow("SW_BUDGET_EXCEEDED");
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });
});
