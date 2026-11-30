#!/usr/bin/env bun
/**
 * CLI entrypoint for `forge provider bench` (`testing/bench`).
 *
 * Subcommands:
 *   run     [--instance boat] [--mode generic|fullstack] [--tiers small,default,large] [--parallel 2] [--history <path>] [--json]
 *   history [--instance boat] [--history <path>] [--limit 10] [--json]
 */
import { homedir } from "node:os";
import { join } from "node:path";
import { runBoatBenchmark } from "./boat-bench.ts";
import { runForgeBenchmark } from "./sw-bench.ts";
import { readHistory } from "./regression.ts";
import type { BenchMode, BenchmarkRunRecord } from "./types.ts";

function defaultHistoryPath(instance: string): string {
  const slug = instance.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "boat";
  return join(homedir(), ".local", "state", "somewhere", "benchmarks", `${slug}.jsonl`);
}

function parseFlags(argv: string[]): { subcmd: string; flags: Record<string, string | boolean> } {
  let subcmd = "run";
  let start = 0;
  if (argv[0] && !argv[0].startsWith("-")) {
    subcmd = argv[0];
    start = 1;
  }
  const flags: Record<string, string | boolean> = {};
  for (let i = start; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) continue;
    const eq = arg.indexOf("=");
    if (eq !== -1) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (argv[i + 1] && !argv[i + 1]!.startsWith("--")) {
      flags[arg.slice(2)] = argv[++i]!;
    } else {
      flags[arg.slice(2)] = true;
    }
  }
  return { subcmd, flags };
}

function formatTable(records: readonly BenchmarkRunRecord[]): string {
  if (records.length === 0) return "No benchmark runs recorded yet.\n";
  const lines = [
    "TIMESTAMP             MODE     BOOT    EXEC    COLD    WARM    WIRE/DEC  COST     PASS",
  ];
  for (const r of records) {
    const ts = r.timestamp.replace("T", " ").slice(0, 19);
    const boot = `${(r.bootP50Ms / 1000).toFixed(1)}s`.padEnd(7);
    const ex = (r.execRttP50Ms !== undefined ? `${r.execRttP50Ms}ms` : "-").padEnd(7);
    const cold = (r.coldLoadMs !== undefined ? `${(r.coldLoadMs / 1000).toFixed(2)}s` : "-").padEnd(7);
    const warm = (r.warmLoadMs !== undefined ? `${(r.warmLoadMs / 1000).toFixed(2)}s` : "-").padEnd(7);
    const wr = (r.wireRatio !== undefined ? `${r.wireRatio.toFixed(2)}` : "-").padEnd(9);
    const cost = `$${r.estimatedCostUsd.toFixed(4)}`.padEnd(8);
    const pass = r.pass ? "ok" : `FAIL(${r.regressions.length})`;
    lines.push(`${ts}  ${r.mode.padEnd(7)}  ${boot} ${ex} ${cold} ${warm} ${wr} ${cost} ${pass}`);
  }
  return lines.join("\n") + "\n";
}

async function main() {
  const { subcmd, flags } = parseFlags(process.argv.slice(2));
  const instance = String(flags.instance ?? "boat");
  const historyPath = String(flags.history ?? defaultHistoryPath(instance));
  const asJson = Boolean(flags.json);

  if (subcmd === "history") {
    const limit = Math.max(1, Number(flags.limit ?? 15));
    const history = readHistory(historyPath).slice(-limit);
    if (asJson) {
      process.stdout.write(JSON.stringify(history, null, 2) + "\n");
    } else {
      process.stdout.write(formatTable(history));
    }
    return;
  }

  if (subcmd !== "run") {
    process.stderr.write(`unknown subcommand: ${subcmd} (expected run or history)\n`);
    process.exit(2);
  }

  const mode = (String(flags.mode ?? "generic") === "fullstack" ? "fullstack" : "generic") as BenchMode;
  const tiersRaw = String(flags.tiers ?? (mode === "fullstack" ? "small,default,large" : "default"));
  const tiers = tiersRaw.split(",").map((s) => s.trim()).filter(Boolean);
  const parallel = Math.max(1, Number(flags.parallel ?? (mode === "generic" ? 2 : tiers.length)));
  const runnerFlag = typeof flags.runner === "string" ? flags.runner : undefined;
  const isBoatInstance = instance === "boat" || instance.toLowerCase().startsWith("boat-");
  const useForgeRunner = runnerFlag === "forge" || (!isBoatInstance && runnerFlag !== "boat");

  if (useForgeRunner && mode === "fullstack") {
    process.stderr.write(`mode=fullstack is currently implemented only for Boat instances; use --mode generic for ${instance}\n`);
    process.exit(2);
  }

  const record = useForgeRunner
    ? await runForgeBenchmark({
        instance,
        parallel,
        historyPath,
        recordHistory: flags["no-record"] !== true,
        quiet: asJson,
        maxExecRttP50Ms: typeof flags["max-exec-rtt-ms"] === "string" ? Number(flags["max-exec-rtt-ms"]) : undefined,
        skipHttpProbe: flags["skip-http"] === true,
        skipStopStart: flags["skip-stop-start"] === true,
      })
    : await runBoatBenchmark({
        instance,
        mode,
        tiers,
        parallel,
        historyPath,
        coreSnapshot: typeof flags["core-snapshot"] === "string" ? flags["core-snapshot"] : undefined,
        fullSnapshot: typeof flags["full-snapshot"] === "string" ? flags["full-snapshot"] : undefined,
        recordHistory: flags["no-record"] !== true,
        quiet: asJson,
      });

  if (asJson) {
    process.stdout.write(JSON.stringify(record, null, 2) + "\n");
  } else {
    process.stdout.write(formatTable([record]));
    for (const f of record.regressions) {
      process.stdout.write(`  [${f.severity.toUpperCase()}] ${f.metric}: ${f.message}\n`);
    }
  }
  if (!record.pass) {
    process.exit(1);
  }
}

await main();
