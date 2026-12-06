/**
 * Self-contained `sw-conform` harness for the Blaxel compute provider against `mock-blaxel.ts`.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { startMockBlaxel } from "./mock-blaxel.ts";

const dir = mkdtempSync("/tmp/sw-blaxel-conform-");
const executable = join(dir, "sw-kind-blaxel");
const bundle = join(dir, "bundle");
const report = join(dir, "report.json");
const plan = join(dir, "plan.json");

function run(argv: string[]) {
  const res = Bun.spawnSync(argv, { cwd: dir, stdout: "inherit", stderr: "inherit" });
  if (res.exitCode !== 0) throw new Error(`${argv[0]} exited ${res.exitCode}`);
}

const mock = await startMockBlaxel(dir, 0, { workspace: "conform-ws" });
mock.seedSandbox({
  metadata: {
    name: "conform-seed",
    workspace: "conform-ws",
    url: "https://conform-seed-conform-ws.blaxel.run",
    labels: {
      "sw.managed": "true",
      "sw.instance": "conform",
      "sw.name": "conform-seed",
      "sw.resource_id": "conform-seed",
      "sw.generation": "1",
    },
  },
  spec: {
    runtime: {
      image: "blaxel/base-image:latest",
      memory: 4096,
      generation: "mk3",
    },
  },
  status: "ARCHIVED",
});
try {
  run([
    process.execPath,
    "build",
    "--compile",
    "--outfile",
    executable,
    "--define",
    `SW_BLAXEL_MOCK_API_BASE=${JSON.stringify(mock.apiBase)}`,
    "--define",
    `SW_BLAXEL_MOCK_RUN_BASE=${JSON.stringify(mock.runBase)}`,
    join(import.meta.dir, "conform-entry.ts"),
  ]);
  run([executable, "manifest", bundle]);
  await Bun.write(
    plan,
    JSON.stringify({
      bundle,
      executable,
      report,
      roots: mock.caPath,
      seeded: "conform-seed",
      configuration: { workspace: "conform-ws", memory_mib: 4096 },
      no_partial: "Blaxel /sandboxes returns the full workspace inventory in one read",
      ...(process.env.SOMEWHERE_BROKER ? { broker: process.env.SOMEWHERE_BROKER } : {}),
    }),
  );

  const child = Bun.spawn([process.env.SOMEWHERE_CONFORM ?? "sw-conform", plan], {
    stdin: new Blob([JSON.stringify({ "blaxel-api": mock.token, "blaxel-run": mock.token })]),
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
  console.log(`Blaxel sw-conform finished: exit=${status}, passed=${passedCount}, failures=${failures.length}`);
  if (failures.length > 0 || status !== 0) {
    throw new Error(`Blaxel sw-conform failed (exit ${status}): ${failures.join("; ")}`);
  }
  if (mock.sandboxes.size !== 1 || !mock.sandboxes.has("conform-seed")) {
    throw new Error(`Blaxel sw-conform leaked sandbox(es): ${[...mock.sandboxes.keys()].join(", ")}`);
  }
} finally {
  await mock.close();
  rmSync(dir, { recursive: true, force: true });
}
