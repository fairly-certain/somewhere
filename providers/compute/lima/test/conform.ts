/**
 * Self-contained `sw-conform` harness for the Lima compute provider using the local
 * Unix-socket bridge and deterministic fake `LimaRunner`.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { startLimaBridge } from "../bridge/server.ts";
import { createFakeLimaRunner } from "./mock-lima.ts";

if (process.argv.includes("--bridge-only")) {
  const dir = mkdtempSync("/tmp/sw-lima-conform-");
  const unixSocket = process.env.SW_LIMA_SOCKET ?? join(dir, "lima-bridge.sock");
  const fake = createFakeLimaRunner(dir);
  const bridge = await startLimaBridge({ unixSocket, runner: fake.runner });
  console.log(`Lima mock conformance bridge listening on ${bridge.unixSocket}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.once(sig, async () => {
      await bridge.close();
      rmSync(dir, { recursive: true, force: true });
      process.exit(0);
    });
  }
} else {
  const dir = mkdtempSync("/tmp/sw-lima-conform-");
  const unixSocket = join(dir, "bridge.sock");
  const stateFile = join(dir, "state.json");
  const executable = join(dir, "sw-kind-lima");
  const bundle = join(dir, "bundle");
  const report = join(dir, "report.json");
  const plan = join(dir, "plan.json");
  const fake = createFakeLimaRunner(dir);
  const bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });

  const run = (argv: string[]) => {
    const res = Bun.spawnSync(argv, { cwd: dir, stdout: "inherit", stderr: "inherit" });
    if (res.exitCode !== 0) throw new Error(`${argv[0]} exited ${res.exitCode}`);
  };

  try {
    // Seed one stopped VM under the `conform` instance so sw-conform skips op_id=1 auto-seed.
    const seedRes = await fetch("http://localhost/v1/instances", {
      unix: unixSocket,
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Sw-Lima-Instance": "conform",
      },
      body: JSON.stringify({
        key: "lima-conform-seed-key",
        name: "conform-seed",
        cpus: 2,
        memory_mib: 2048,
        metadata: {
          "sw.managed": "true",
          "sw.instance": "conform",
          "sw.name": "conform-seed",
        },
      }),
    } as RequestInit);
    if (seedRes.status !== 200) {
      throw new Error(`failed to seed Lima VM: HTTP ${seedRes.status} ${await seedRes.text()}`);
    }

    run([
      process.execPath,
      "build",
      "--compile",
      "--outfile",
      executable,
      join(import.meta.dir, "..", "src", "index.ts"),
    ]);
    run([executable, "manifest", bundle]);
    await Bun.write(
      plan,
      JSON.stringify({
        bundle,
        executable,
        report,
        seeded: "conform-seed",
        configuration: { socket: unixSocket, cpus: 2, memory_mib: 2048 },
        no_partial: "Lima bridge lists all owned VMs for an instance in one read",
        ...(process.env.SOMEWHERE_BROKER ? { broker: process.env.SOMEWHERE_BROKER } : {}),
      }),
    );

    const child = Bun.spawn([process.env.SOMEWHERE_CONFORM ?? "sw-conform", plan], {
      stdin: new Blob(["{}"]),
      stdout: "inherit",
      stderr: "inherit",
    });
    const status = await child.exited;
    const result = (await Bun.file(report).json()) as {
      lines: Array<{ line: string; parts: Array<{ part: string; outcome: string; detail?: string }> }>;
    };

    const failures = result.lines.flatMap((row) =>
      row.parts
        .filter((p) => p.outcome === "fail")
        .map((p) => `${row.line}/${p.part}: ${p.outcome}${p.detail ? ` (${p.detail})` : ""}`),
    );
    const passedCount = result.lines.flatMap((r) => r.parts).filter((p) => p.outcome === "pass").length;
    console.log(`Lima sw-conform finished: exit=${status}, passed=${passedCount}, failures=${failures.length}`);
    if (failures.length > 0 || status !== 0) {
      throw new Error(`Lima sw-conform failed (exit ${status}): ${failures.join("; ")}`);
    }
    const activeVms = [...fake.vms.keys()].filter((name) => !name.startsWith("sw-cap-"));
    if (activeVms.length !== 1) {
      throw new Error(`Lima sw-conform leaked VM(s): ${activeVms.join(", ")}`);
    }
  } finally {
    await bridge.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
