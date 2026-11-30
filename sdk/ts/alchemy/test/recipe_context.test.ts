import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createStarterViteBlueprint } from "../../../../blueprints/starter-vite.env.ts";
import {
  compileRecipe,
  Somewhere,
  SomewhereClient,
  resolveStateRoot,
  Stack,
} from "../src/index.ts";
import { startMockForged } from "./mock-swd.ts";

describe("context-scoped state and compileRecipe", () => {
  test("Somewhere.state({ rootDir, context }) scopes state under <rootDir>/contexts/<context>/ and keeps legacy path when omitted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-ctx-state-"));
    const swd = await startMockForged(dir);
    try {
      const rootDir = join(dir, "state");
      expect(resolveStateRoot(Somewhere.state({ rootDir }))).toBe(rootDir);
      expect(resolveStateRoot(Somewhere.state({ rootDir, context: "personal" }))).toBe(
        join(rootDir, "contexts", "personal"),
      );
      expect(resolveStateRoot(Somewhere.state({ rootDir, context: "acme" }))).toBe(
        join(rootDir, "contexts", "acme"),
      );

      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const personalStack = Stack(
        "shared-stack",
        { state: Somewhere.state({ rootDir, context: "personal" }) },
        async () => {
          const vm = await Somewhere.Machine("vm", { name: "personal-box", provider: "docker" });
          await Somewhere.File("env", { machine: vm, path: "/tmp/ctx", content: "personal\n" });
          return { context: "personal" };
        },
      );
      const acmeStack = Stack(
        "shared-stack",
        { state: Somewhere.state({ rootDir, context: "acme" }) },
        async () => {
          const vm = await Somewhere.Machine("vm", { name: "acme-box", provider: "firecracker" });
          await Somewhere.File("env", { machine: vm, path: "/tmp/ctx", content: "acme\n" });
          return { context: "acme" };
        },
      );

      await personalStack.up({ client });
      await acmeStack.up({ client });

      // State files live in isolated context directories with zero cross-talk.
      expect(existsSync(join(rootDir, "contexts", "personal", "stacks_shared-stack"))).toBe(true);
      expect(existsSync(join(rootDir, "contexts", "acme", "stacks_shared-stack"))).toBe(true);
      expect(existsSync(join(rootDir, "stacks_shared-stack"))).toBe(false);

      // Tearing down personal does not touch acme state or machine.
      await personalStack.down({ client });
      expect(swd.machines.has("docker/personal-box")).toBe(false);
      expect(swd.machines.has("firecracker/acme-box")).toBe(true);

      const acmeDiff = await acmeStack.diff({ client });
      expect(acmeDiff.entries.every((e) => e.action === "noop")).toBe(true);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("starter-vite.env.ts compiles cleanly under context 'personal' with vpn: none", async () => {
    const bp = createStarterViteBlueprint({
      machineName: "vite-personal",
      provider: "docker",
      memoryMiB: 2048,
      port: 5173,
    });
    const recipe = await compileRecipe(bp, {
      context: "personal",
      vpnMode: "none",
    });

    expect(recipe.recipe).toBe("starter-vite-vite-personal");
    expect(recipe.version).toBe(1);
    expect(recipe.scope).toBe("personal");
    expect(recipe.capture).toBe(false);
    expect(recipe.needs.compute).toEqual({
      architecture: "amd64",
      memory_mib: 2048,
      isolation: "vm",
    });
    expect(recipe.needs.services).toEqual([]);
    expect(recipe.needs.destinations).toEqual([]);

    // 4 File steps + 1 Exec (reconcilable_write) + 1 Service (reconcilable_write)
    expect(recipe.steps.length).toBe(6);
    const installDeps = recipe.steps.find((s) => s.name === "install-deps");
    expect(installDeps?.class).toBe("reconcilable_write");
    expect(installDeps?.lookup?.argv).toEqual([
      "sh",
      "-lc",
      "cd '/tmp/vite-starter' && exec 'test' '-d' '/tmp/vite-starter/node_modules/vite'",
    ]);

    const pkgJson = recipe.steps.find((s) => s.name === "package-json");
    expect(pkgJson?.class).toBe("idempotent_write");
    expect(pkgJson?.run.stdin).toContain("forge-vite-starter");

    expect(recipe.ready).toEqual([
      {
        name: "vite-dev",
        run: {
          argv: ["sh", "-lc", "curl -fsS --max-time 3 'http://127.0.0.1:5173/' >/dev/null"],
        },
      },
    ]);
  });

  test("corporate blueprint compiles cleanly under context 'work' with vpn: work and isolates from personal", async () => {
    const bp = Stack("work-acme-42", {}, async () => {
      const vm = await Somewhere.Machine("vm", {
        name: "acme-42",
        provider: "firecracker",
        memoryMiB: 8192,
      });
      await Somewhere.Vpn("corp-vpn", {
        machine: vm,
        profile: "work",
        verifyHosts: ["git.example.test"],
      });
      await Somewhere.Grant("grant-git", { machine: vm, service: "gitlab" });
      await Somewhere.Grant("grant-pkg", { machine: vm, service: "packages" });
      await Somewhere.Service("mailpit", {
        machine: vm,
        cmd: ["mailpit"],
        port: 8025,
        healthUrl: "http://127.0.0.1:8025/api/v1/info",
      });
      return { machine: vm.qualifiedName };
    });
    const recipe = await compileRecipe(bp, {
      context: "work",
      vpnMode: "managed",
      vpnProfile: "work",
    });

    expect(recipe.recipe).toBe("work-acme-42");
    expect(recipe.version).toBe(1);
    expect(recipe.scope).toBe("work");
    expect(recipe.needs.compute).toEqual({
      architecture: "amd64",
      memory_mib: 8192,
      isolation: "vm",
    });
    expect(recipe.needs.services).toEqual([
      { service: "git.example.test", protocols: ["https"], dns: "private" },
    ]);
    expect(recipe.needs.destinations).toEqual(["gitlab", "packages"]);

    // Every reconcilable_write step must carry a lookup command.
    for (const step of recipe.steps) {
      expect(step.run.argv.length).toBeGreaterThan(0);
      if (step.class === "reconcilable_write") {
        expect(step.lookup?.argv.length).toBeGreaterThan(0);
      }
    }
    expect(recipe.ready.map((r) => r.name)).toEqual(["mailpit"]);

    // Attempting to compile corporate blueprint under personal (vpn: none) is refused.
    await expect(
      compileRecipe(bp, { context: "personal", vpnMode: "none" }),
    ).rejects.toThrow("SW_CONTEXT_BOUNDARY_VIOLATION");
  });
});
