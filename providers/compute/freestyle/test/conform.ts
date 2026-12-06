import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { startMockFreestyle } from "./mock-freestyle.ts";

const pkgRoot = join(import.meta.dir, "..");
const dir = mkdtempSync("/tmp/sw-freestyle-conform-");
const entry = join(dir, "entry.ts");
const executable = join(dir, "sw-kind-freestyle");
const bundle = join(dir, "bundle");
const report = join(dir, "report.json");
const plan = join(dir, "plan.json");

function run(argv: string[]) {
  const proc = Bun.spawnSync(argv, { cwd: pkgRoot, stdout: "inherit", stderr: "inherit" });
  if (proc.exitCode !== 0) throw new Error(`${argv.join(" ")} exited ${proc.exitCode}`);
}

const mock = await startMockFreestyle(dir);
try {
  mock.seedVm({
    id: "vm-seed",
    name: "conform-seed",
    state: "paused",
    metadata: { "sw.managed": "true", "sw.instance": "conform", "sw.name": "conform-seed" },
  });
  const providerPath = join(import.meta.dir, "../src/provider.ts");
  writeFileSync(
    entry,
    `import { createFreestyleProvider } from ${JSON.stringify(providerPath)};\nawait createFreestyleProvider({ base: ${JSON.stringify(mock.baseUrl)}, pollIntervalMs: 10, guestExecReadyPollMs: 10 }).runMain();\n`,
  );
  run([process.execPath, "build", "--compile", "--outfile", executable, entry]);
  run([executable, "manifest", bundle]);
  await Bun.write(
    plan,
    JSON.stringify({
      bundle,
      executable,
      report,
      roots: mock.caPath,
      seeded: "conform-seed",
      configuration: { plan: "free", vcpus: 2, memory_mib: 4096, max_concurrent_vms: 20 },
      ...(process.env.SOMEWHERE_BROKER ? { broker: process.env.SOMEWHERE_BROKER } : {}),
    }),
  );

  const child = Bun.spawn([process.env.SOMEWHERE_CONFORM ?? "sw-conform", plan], {
    stdin: new Blob([JSON.stringify({ "freestyle-api": mock.token })]),
    stdout: "inherit",
    stderr: "inherit",
  });
  const status = await child.exited;
  const result = (await Bun.file(report).json()) as {
    lines: Array<{ line: string; parts: Array<{ part: string; outcome: string; detail?: string }> }>;
  };
  const failures = result.lines.flatMap((row) =>
    row.parts
      .filter((part) => part.outcome !== "pass" && part.outcome !== "not declared")
      .map((part) => `${row.line}/${part.part}: ${part.outcome}${part.detail ? ` (${part.detail})` : ""}`),
  );
  if (status !== 0 || failures.length > 0) {
    throw new Error(`sw-conform exited ${status}: ${failures.join("; ")}`);
  }
  const leaked = mock.listVms().filter((vm) => vm.displayName !== "conform-seed");
  if (leaked.length > 0) {
    throw new Error(`sw-conform leaked ${leaked.length} Freestyle VM(s)`);
  }
} finally {
  await mock.close();
  rmSync(dir, { recursive: true, force: true });
}
