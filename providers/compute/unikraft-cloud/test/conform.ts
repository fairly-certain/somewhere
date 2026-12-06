/**
 * Self-contained `sw-conform` harness for the Unikraft Cloud compute provider against
 * `mock-unikraft-cloud.ts`.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { startMockUnikraftCloud } from "./mock-unikraft-cloud.ts";

const dir = mkdtempSync("/tmp/sw-ukc-conform-");
const executable = join(dir, "sw-kind-unikraft-cloud");
const bundle = join(dir, "bundle");
const report = join(dir, "report.json");
const plan = join(dir, "plan.json");

function run(argv: string[]) {
  const res = Bun.spawnSync(argv, { cwd: dir, stdout: "inherit", stderr: "inherit" });
  if (res.exitCode !== 0) throw new Error(`${argv[0]} exited ${res.exitCode}`);
}

const mock = await startMockUnikraftCloud(dir, 0, { metro: "fra" });
mock.seedInstance({
  status: "success",
  uuid: "ukc-seed-uuid",
  name: "conform-seed",
  state: "stopped",
  image: "debian-slim:latest",
  memory_mb: 2048,
  vcpus: 1,
  plugins: [{ name: "sandbox", image: "plugins/sandbox:latest" }],
  annotations: {
    "sw.managed": "true",
    "sw.instance": "conform",
    "sw.name": "conform-seed",
    "sw.resource_id": "ukc-seed-uuid",
    "sw.generation": "1",
  },
  service_group: {
    uuid: "sg-seed",
    name: "conform-seed-sg",
    domains: [{ fqdn: "conform-seed.fra.kraft.host" }],
  },
});

try {
  run([
    process.execPath,
    "build",
    "--compile",
    "--outfile",
    executable,
    "--define",
    `SW_UNIKRAFT_MOCK_BASE=${JSON.stringify(mock.baseUrl)}`,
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
      configuration: { metro: "fra", memory_mib: 2048, expose_ports: [8080] },
      no_partial: "Unikraft Cloud GET /v1/instances?details=true returns the full metro inventory in one read",
      ...(process.env.SOMEWHERE_BROKER ? { broker: process.env.SOMEWHERE_BROKER } : {}),
    }),
  );

  const child = Bun.spawn([process.env.SOMEWHERE_CONFORM ?? "sw-conform", plan], {
    stdin: new Blob([JSON.stringify({ "unikraft-api": mock.token })]),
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
  console.log(`Unikraft Cloud sw-conform finished: exit=${status}, passed=${passedCount}, failures=${failures.length}`);
  if (failures.length > 0 || status !== 0) {
    throw new Error(`Unikraft Cloud sw-conform failed (exit ${status}): ${failures.join("; ")}`);
  }
  if (mock.instances.size !== 1 || !mock.instances.has("ukc-seed-uuid")) {
    throw new Error(`Unikraft Cloud sw-conform leaked instance(s): ${[...mock.instances.keys()].join(", ")}`);
  }
} finally {
  await mock.close();
  rmSync(dir, { recursive: true, force: true });
}
