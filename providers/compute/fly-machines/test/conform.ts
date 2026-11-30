import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { APP, IDS, mockFly, TOKEN, VERSION } from "./mock-fly.ts";

const dir = mkdtempSync("/tmp/sw-fly-test-");
const ca = join(dir, "ca.pem");
const key = join(dir, "server-key.pem");
const cert = join(dir, "server.pem");
const csr = join(dir, "server.csr");
const extension = join(dir, "server.ext");
const executable = join(dir, "sw-kind-fly-machines");
const bundle = join(dir, "bundle");
const report = join(dir, "report.json");
const plan = join(dir, "plan.json");
const api = mockFly();

function run(argv: string[]) {
  const command = Bun.spawnSync(argv, { cwd: dir, stdout: "inherit", stderr: "inherit" });
  if (command.exitCode !== 0) throw new Error(`${argv[0]} exited ${command.exitCode}`);
}

let server: ReturnType<typeof Bun.serve> | undefined;
try {
  const caKey = join(dir, "ca-key.pem");
  run(["openssl", "req", "-quiet", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
    "-keyout", caKey, "-out", ca, "-subj", "/CN=Fly Machines Fixture CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  run(["openssl", "req", "-quiet", "-newkey", "ed25519", "-nodes", "-keyout", key,
    "-out", csr, "-subj", "/CN=127.0.0.1"]);
  await Bun.write(extension, "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
  run(["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey,
    "-CAcreateserial", "-out", cert, "-days", "1", "-extfile", extension]);
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    tls: { key: Bun.file(key), cert: Bun.file(cert) },
    fetch: api.fetch,
  });
  run([process.execPath, "build", "--compile", "--outfile", executable, "--define",
    `SW_FLY_MOCK_BASE=${JSON.stringify(server.url.origin)}`, join(import.meta.dir, "conform-entry.ts")]);
  run([executable, "manifest", bundle]);
  await Bun.write(plan, JSON.stringify({
    bundle, executable, report, roots: ca, seeded: IDS[0],
    configuration: { app: APP, machines: IDS.slice(0, 2).map((id) => ({ id, version: VERSION })) },
    ...(process.env.SOMEWHERE_BROKER ? { broker: process.env.SOMEWHERE_BROKER } : {}),
  }));
  const child = Bun.spawn([process.env.SOMEWHERE_CONFORM ?? "sw-conform", plan], {
    stdin: new Blob([JSON.stringify({ "fly-machines-api": TOKEN })]), stdout: "inherit", stderr: "inherit",
  });
  const status = await child.exited;
  const result = await Bun.file(report).json() as {
    lines: { line: string; parts: { part: string; outcome: string }[] }[];
  };
  // The generic runner exits 1 for the allocator-only leak skip. Require the lifecycle cases.
  const required = [
    ["inventory_identity", "stable_across_reads"],
    ["timeout", "transition_hang_before"],
    ["timeout", "transition_hang_after"],
    ["cancellation", "transition_hang_before"],
    ["cancellation", "transition_hang_after"],
    ["duplicate_intent", "transition_once"],
    ["ambiguous_remote_outcome", "transition_lost"],
    ["lookup_after_restart", "start"],
    ["lookup_after_restart", "stop"],
    ["credentials_expired", "read"],
  ];
  for (const [line, part] of required) {
    const outcome = result.lines.find((row) => row.line === line)?.parts.find((row) => row.part === part)?.outcome;
    if (outcome !== "pass") throw new Error(`Required conformance part ${line}/${part} ended ${outcome}`);
  }
  const unexpected = result.lines.flatMap((row) => row.parts
    .filter((part) => part.outcome === "fail" || (part.outcome === "skip" && row.line !== "resource_leaks"))
    .map((part) => `${row.line}/${part.part}: ${part.outcome}`));
  if (status > 1 || unexpected.length) {
    throw new Error(`sw-conform exited ${status}: ${unexpected.join(", ")}`);
  }
  const expected = new Set(IDS.slice(0, 2).flatMap((id) => {
    const path = `/v1/apps/${APP}/machines/${id}`;
    return [`GET ${path}`, `GET ${path}/wait`, `POST ${path}/lease`, `DELETE ${path}/lease`, `POST ${path}/start`, `POST ${path}/stop`];
  }));
  if (api.requests.some((request) => !expected.has(request)) ||
      api.leases.size || [...api.machines.values()].some((machine) => machine.state !== "stopped")) {
    throw new Error("Conformance touched an out-of-scope endpoint or left an active Machine or lease");
  }
} finally {
  await server?.stop(true);
  rmSync(dir, { recursive: true, force: true });
}
