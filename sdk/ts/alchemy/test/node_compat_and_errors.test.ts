import { describe, expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONTRACT_VERSION,
  SW_API_HEADER,
  Somewhere,
  SomewhereClientError,
  Stack,
  canonicalDigest,
  estimateMachineCost,
  formatCliError,
  waitForServiceHealth,
  type ProviderViewRow,
} from "../src/index.ts";
import { startMockForged } from "./mock-swd.ts";

function findNode22Plus(): string | undefined {
  const probe = spawnSync("node", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) return undefined;
  const major = Number((probe.stdout.trim().match(/^v(\d+)/) ?? [])[1] ?? 0);
  return major >= 22 ? "node" : undefined;
}

function runChild(
  command: string,
  args: string[],
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => stdoutChunks.push(c));
    child.stderr.on("data", (c: Buffer) => stderrChunks.push(c));
    child.once("error", reject);
    child.once("close", (code) => {
      resolvePromise({
        status: code,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
      });
    });
  });
}

function startCustomUnixServer(
  dir: string,
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ socketPath: string; close: () => Promise<void> }> {
  const socketPath = join(dir, "custom-swd.sock");
  const server = http.createServer(handler);
  return new Promise((resolvePromise, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      resolvePromise({
        socketPath,
        close: () => new Promise<void>((resClose) => server.close(() => resClose())),
      });
    });
  });
}

describe("@somewhere/alchemy unreachable daemon, first-diff cost refresh, and clean CLI errors", () => {
  test("env diff fails cleanly with an actionable error when swd is unreachable", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alchemy-offline-"));
    const missingSocket = join(dir, "missing-swd.sock");
    try {
      const bp = Stack(
        "offline-check",
        { state: Somewhere.state({ rootDir: join(dir, "state") }) },
        async () => {
          const vm = await Somewhere.Machine("vm", { name: "dev", provider: "boat" });
          return { machine: vm.qualifiedName };
        },
      );

      let caught: unknown;
      try {
        await bp.diff({ socketPath: missingSocket });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(SomewhereClientError);
      const clientErr = caught as SomewhereClientError;
      expect(["SW_DAEMON_NOT_INSTALLED", "SW_DAEMON_UNAVAILABLE"]).toContain(clientErr.code);
      expect(clientErr.message).toContain(missingSocket);
      expect(clientErr.hint).toContain("sw daemon start");

      // runCli must also emit a clean error without a stack trace and set exitCode = 1.
      const prevExitCode = process.exitCode;
      let errText = "";
      let errJson = "";
      try {
        process.exitCode = 0;
        const textRes = await bp.runCli(["--action", "diff", "--socket", missingSocket], {
          stdout: { write: () => true },
          stderr: {
            write: (chunk: string | Uint8Array) => {
              errText += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
              return true;
            },
          },
        });
        expect(textRes).toBeUndefined();
        expect(process.exitCode).toBe(1);
        expect(errText).toMatch(/^error \[SW_DAEMON_(NOT_INSTALLED|UNAVAILABLE)\]:/);
        expect(errText).toContain("hint:");
        expect(errText).not.toContain("    at ");

        process.exitCode = 0;
        await bp.runCli(["--action", "diff", "--json", "--socket", missingSocket], {
          stdout: { write: () => true },
          stderr: {
            write: (chunk: string | Uint8Array) => {
              errJson += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
              return true;
            },
          },
        });
        expect(process.exitCode).toBe(1);
        const parsed = JSON.parse(errJson) as { error: { code: string; message: string; hint?: string } };
        expect(["SW_DAEMON_NOT_INSTALLED", "SW_DAEMON_UNAVAILABLE"]).toContain(parsed.error.code);
        expect(parsed.error.hint).toContain("sw daemon start");
      } finally {
        process.exitCode = prevExitCode ?? 0;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("first diff for a newly added provider instance refreshes providers View and populates estimatedCost", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alchemy-first-diff-"));
    const providerQueries: string[] = [];
    const srv = await startCustomUnixServer(dir, (req, res) => {
      const url = new URL(req.url ?? "/", "http://swd");
      res.writeHead(200, { "content-type": "application/json" });
      if (url.pathname === "/v1/views/providers") {
        providerQueries.push(url.search);
        const isRefresh = url.searchParams.has("max_age");
        const rows = isRefresh
          ? [
              {
                current: {
                  instance: "local",
                  kind: "firecracker",
                  primary: true,
                  health: "ok",
                  economics: {
                    currency: "USD",
                    billing_model: "local_free",
                    source: "provider_default",
                  },
                },
              },
              {
                current: {
                  instance: "boat-new",
                  kind: "boat",
                  health: "ok",
                  cost: { per_hour: 0.036, currency: "USD" },
                  economics: {
                    currency: "USD",
                    billing_model: "included_pool",
                    source: "api",
                    tiers: [
                      { size: "small", vcpu: 2, memory_mib: 4096, running_usd_per_hour: 0.018 },
                      { size: "default", vcpu: 4, memory_mib: 8192, running_usd_per_hour: 0.036 },
                    ],
                  },
                },
              },
            ]
          : [
              // Stale cache before the newly added `boat-new` instance was observed
              {
                current: {
                  instance: "local",
                  kind: "firecracker",
                  primary: true,
                  health: "ok",
                },
              },
            ];
        res.end(JSON.stringify({ cursor: "dmn_1:1:5", rows }));
        return;
      }
      res.end("{}");
    });

    try {
      const bp = Stack(
        "new-provider-diff",
        { state: Somewhere.state({ rootDir: join(dir, "state") }) },
        async () => {
          const vm = await Somewhere.Machine("vm", {
            name: "first-box",
            provider: "boat-new",
            memoryMiB: 8192,
          });
          return { machine: vm.qualifiedName };
        },
      );

      const report = await bp.diff({ socketPath: srv.socketPath });
      expect(providerQueries.length).toBe(2);
      expect(providerQueries[1]).toContain("max_age=0");
      expect(report.entries[0]?.estimatedCost?.perHourUsd).toBe(0.036);
      expect(report.entries[0]?.estimatedCost?.summary).toContain("default ($0.036/h)");
      expect(report.costSummary?.estimatedPerHourUsd).toBe(0.036);
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("estimateMachineCost prefers exact instance match over kind match and tolerates omitted tiers", () => {
    const rows: ProviderViewRow[] = [
      {
        instance: "boat-warm",
        kind: "boat",
        cost: { per_hour: 0.072, currency: "USD" },
      },
      {
        instance: "boat",
        kind: "boat",
        cost: { per_hour: 0.018, currency: "USD" },
      },
      {
        instance: "local",
        kind: "firecracker",
        primary: true,
        economics: {
          currency: "USD",
          billing_model: "local_free",
          source: "provider_default",
        },
      },
    ];
    expect(estimateMachineCost({ provider: "boat" }, rows)?.perHourUsd).toBe(0.018);
    expect(estimateMachineCost({ provider: "boat-warm" }, rows)?.perHourUsd).toBe(0.072);
    expect(estimateMachineCost({ provider: "local" }, rows)).toEqual({
      perHourUsd: 0,
      currency: "USD",
      billingModel: "local_free",
      summary: "local ($0/h)",
    });
  });

  test("blueprint up with unknown provider exits cleanly with no raw stack trace in both Bun and Node", async () => {
    const dir = mkdtempSync(join(tmpdir(), "alchemy-unknown-prov-"));
    const srv = await startCustomUnixServer(dir, (req, res) => {
      const url = new URL(req.url ?? "/", "http://swd");
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        if (req.headers[SW_API_HEADER.toLowerCase()] !== "1") {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: { code: "forbidden", message: "missing header" } }));
          return;
        }
        if (url.pathname === "/v1/daemon") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ arguments: { daemon: "dmn_u1" } }));
          return;
        }
        if (url.pathname === "/v1/views/providers") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_u1:1:1",
              rows: [{ current: { instance: "local", kind: "firecracker", primary: true, health: "ok" } }],
            }),
          );
          return;
        }
        if (url.pathname === "/v1/views/machines") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ cursor: "dmn_u1:1:1", rows: [] }));
          return;
        }
        if (url.pathname === "/v1/views/registry") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              cursor: "dmn_u1:1:1",
              rows: [
                {
                  capability: "machine.create.v1",
                  schema_in: canonicalDigest({ type: "object", title: "machine.create.v1" }),
                },
              ],
            }),
          );
          return;
        }
        if (url.pathname === "/v1/intents") {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            contract_version: number;
            arguments: { instance?: string };
          };
          if (parsed.contract_version !== CONTRACT_VERSION) {
            res.writeHead(400, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: { code: "SW_CONTRACT_VERSION", message: "bad version" } }));
            return;
          }
          res.writeHead(400, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: {
                reason: "SW_MACHINE_INSTANCE_UNKNOWN",
                message: `unknown provider instance ${JSON.stringify(parsed.arguments.instance ?? "")}`,
                hint: "Run `sw provider list` to see configured provider instances.",
              },
            }),
          );
          return;
        }
        res.writeHead(404, { "content-type": "application/json" });
        res.end("{}");
      });
    });

    try {
      const alchemyEntry = resolve(dirname(fileURLToPath(import.meta.url)), "../src/index.ts");
      const bpFile = join(dir, "unknown-provider.env.ts");
      writeFileSync(
        bpFile,
        [
          `import { Somewhere, Stack } from ${JSON.stringify(alchemyEntry)};`,
          `const bp = Stack("unknown-prov", { state: Somewhere.state({ rootDir: ${JSON.stringify(join(dir, "state"))} }) }, async () => {`,
          `  const vm = await Somewhere.Machine("dev", { name: "box", provider: "nonexistent-cloud" });`,
          `  return { machine: vm.qualifiedName };`,
          `});`,
          `await bp.runCli();`,
          "",
        ].join("\n"),
      );

      // 1. Run with Bun
      const bunRun = await runChild("bun", [
        "run",
        bpFile,
        "--action",
        "up",
        "--socket",
        srv.socketPath,
      ]);
      expect(bunRun.status).toBe(1);
      expect(bunRun.stderr).toContain("error [SW_MACHINE_INSTANCE_UNKNOWN]:");
      expect(bunRun.stderr).toContain("sw provider list");
      expect(bunRun.stderr).not.toContain("    at ");
      expect(bunRun.stderr).not.toContain("Bun v");

      // 2. Run with plain Node 22+/26 (if installed)
      const nodeBin = findNode22Plus();
      if (nodeBin) {
        const nodeRun = await runChild(nodeBin, [
          bpFile,
          "--action",
          "up",
          "--socket",
          srv.socketPath,
        ]);
        expect(nodeRun.status).toBe(1);
        expect(nodeRun.stderr).toContain("error [SW_MACHINE_INSTANCE_UNKNOWN]:");
        expect(nodeRun.stderr).toContain("sw provider list");
        expect(nodeRun.stderr).not.toContain("    at ");
      }

      // 3. formatCliError extracts SW_* code prefixes from standard Errors too.
      expect(formatCliError(new Error("SW_BUDGET_EXCEEDED: over cap"), false)).toBe(
        "error [SW_BUDGET_EXCEEDED]: over cap\n",
      );
    } finally {
      await srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Somewhere.Service health-check retry uses portable sleep and runs in plain Node.js without Bun global", async () => {
    // 1. Direct helper test in Bun
    let calls = 0;
    const healthy = await waitForServiceHealth(
      async () => {
        calls += 1;
        return { status: calls < 3 ? 1 : 0 };
      },
      "boat/dev",
      ["curl", "-fsS", "http://127.0.0.1:8080/health"],
      { attempts: 5, intervalMs: 5 },
    );
    expect(healthy).toBe(true);
    expect(calls).toBe(3);

    // 2. Full Somewhere.Service retry through Stack.up() executed directly under plain Node 22+/26
    const nodeBin = findNode22Plus();
    if (!nodeBin) return;

    const dir = mkdtempSync(join(tmpdir(), "alchemy-node-svc-"));
    const swd = await startMockForged(dir);
    let probeCount = 0;
    const origExec = swd.execHandler;
    swd.execHandler = (machine, argv, stdin) => {
      const joined = argv.join(" ");
      if (joined.includes("curl -fsS --max-time")) {
        probeCount += 1;
        // Probe 1 is the pre-start check (must fail so service starts);
        // Probe 2 is first post-start check (fail -> triggers retry sleep in Node!);
        // Probe 3 succeeds!
        return { status: probeCount >= 3 ? 0 : 1, stdout: probeCount >= 3 ? "ok\n" : "", stderr: "" };
      }
      return origExec(machine, argv, stdin);
    };

    try {
      const alchemyEntry = resolve(dirname(fileURLToPath(import.meta.url)), "../src/index.ts");
      const nodeScript = `
        if (typeof globalThis.Bun !== "undefined") {
          throw new Error("expected plain Node runtime without Bun global");
        }
        import { Somewhere, Stack, waitForServiceHealth } from ${JSON.stringify(alchemyEntry)};

        let helperCalls = 0;
        const ok = await waitForServiceHealth(
          async () => ({ status: ++helperCalls >= 2 ? 0 : 1 }),
          "firecracker/node-box",
          ["true"],
          { attempts: 4, intervalMs: 5 },
        );
        if (!ok || helperCalls !== 2) throw new Error("waitForServiceHealth failed in Node");

        const bp = Stack("node-svc", { state: Somewhere.state({ rootDir: ${JSON.stringify(join(dir, "state"))} }) }, async () => {
          const vm = await Somewhere.Machine("vm", { name: "node-box", provider: "firecracker" });
          const svc = await Somewhere.Service("api", {
            machine: vm,
            cmd: ["node", "server.js"],
            port: 8080,
            healthUrl: "http://127.0.0.1:8080/health",
          });
          return { machine: vm.qualifiedName, healthy: svc.healthy };
        });
        const res = await bp.up({ socketPath: ${JSON.stringify(swd.socketPath)} });
        console.log(JSON.stringify(res.outputs));
      `;
      const run = await runChild(nodeBin, ["--input-type=module", "-e", nodeScript]);
      if (run.status !== 0) {
        throw new Error(`Node Somewhere.Service test failed (exit ${run.status}):\n${run.stderr}\n${run.stdout}`);
      }
      const outputs = JSON.parse(run.stdout.trim()) as { machine: string; healthy: boolean };
      expect(outputs).toEqual({ machine: "firecracker/node-box", healthy: true });
      expect(probeCount).toBeGreaterThanOrEqual(3);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
