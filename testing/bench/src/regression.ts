/**
 * Rolling-window baseline calculation, regression gates, and JSONL persistence
 * for daily `forge provider bench` runs.
 */
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_REGRESSION_POLICY,
  type BenchmarkRunRecord,
  type RegressionFinding,
  type RegressionPolicy,
} from "./types.ts";

export function median(values: readonly number[]): number | undefined {
  const valid = values.filter((v) => Number.isFinite(v)).sort((a, b) => a - b);
  if (valid.length === 0) return undefined;
  const mid = Math.floor(valid.length / 2);
  return valid.length % 2 === 1 ? valid[mid]! : (valid[mid - 1]! + valid[mid]!) / 2;
}

export function percentile(values: readonly number[], p: number): number | undefined {
  const valid = values.filter((v) => Number.isFinite(v)).sort((a, b) => a - b);
  if (valid.length === 0) return undefined;
  const idx = Math.min(valid.length - 1, Math.max(0, Math.ceil((p / 100) * valid.length) - 1));
  return valid[idx]!;
}

export function readHistory(path: string): BenchmarkRunRecord[] {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  const out: BenchmarkRunRecord[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as BenchmarkRunRecord;
      if (parsed && typeof parsed === "object" && typeof parsed.timestamp === "string") {
        out.push(parsed);
      }
    } catch {
      // Skip corrupted lines rather than breaking history reads.
    }
  }
  return out;
}

export function appendHistory(path: string, record: BenchmarkRunRecord): void {
  mkdirSync(dirname(path), { recursive: true });
  appendFileSync(path, JSON.stringify(record) + "\n", "utf8");
}

export interface RollingBaseline {
  sampleCount: number;
  bootP50Ms?: number;
  execRttP50Ms?: number;
  coldLoadMs?: number;
  warmLoadMs?: number;
  wireRatio?: number;
}

export function computeRollingBaseline(
  history: readonly BenchmarkRunRecord[],
  nowMs: number,
  mode: string,
  windowDays = DEFAULT_REGRESSION_POLICY.windowDays,
): RollingBaseline {
  const cutoff = nowMs - windowDays * 24 * 3600 * 1000;
  const passing = history.filter((r) => {
    if (!r.pass || r.mode !== mode) return false;
    const ts = Date.parse(r.timestamp);
    return Number.isFinite(ts) && ts >= cutoff && ts <= nowMs;
  });
  return {
    sampleCount: passing.length,
    bootP50Ms: median(passing.map((r) => r.bootP50Ms).filter((v): v is number => typeof v === "number")),
    execRttP50Ms: median(passing.map((r) => r.execRttP50Ms).filter((v): v is number => typeof v === "number")),
    coldLoadMs: median(passing.map((r) => r.coldLoadMs).filter((v): v is number => typeof v === "number")),
    warmLoadMs: median(passing.map((r) => r.warmLoadMs).filter((v): v is number => typeof v === "number")),
    wireRatio: median(passing.map((r) => r.wireRatio).filter((v): v is number => typeof v === "number")),
  };
}

export function evaluateRegressions(
  current: BenchmarkRunRecord,
  history: readonly BenchmarkRunRecord[],
  policy: RegressionPolicy = DEFAULT_REGRESSION_POLICY,
): { baseline: RollingBaseline; findings: RegressionFinding[] } {
  const nowMs = Date.parse(current.timestamp) || Date.now();
  const baseline = computeRollingBaseline(history, nowMs, current.mode, policy.windowDays);
  const findings: RegressionFinding[] = [];

  // Hard correctness & hygiene gates (always enforced, even with no prior baseline).
  if (current.leakedSandboxes > 0) {
    findings.push({
      metric: "leakedSandboxes",
      severity: "fail",
      observed: current.leakedSandboxes,
      threshold: "0",
      message: `${current.leakedSandboxes} benchmark sandbox(es) remained active after teardown`,
    });
  }
  if (typeof current.execRttP50Ms === "number" && current.execRttP50Ms > policy.maxExecRttP50Ms) {
    findings.push({
      metric: "execRttP50Ms",
      severity: "fail",
      observed: current.execRttP50Ms,
      threshold: `<=${policy.maxExecRttP50Ms}ms`,
      message: `exec RTT p50 ${Math.round(current.execRttP50Ms)}ms exceeded ${policy.maxExecRttP50Ms}ms ceiling`,
    });
  }
  for (const t of current.tiers) {
    if ((t.consoleErrors ?? 0) > 0) {
      findings.push({
        metric: `${t.tier}.consoleErrors`,
        severity: "fail",
        observed: t.consoleErrors ?? 0,
        threshold: "0",
        message: `${t.tier} reported ${t.consoleErrors} browser console error(s)`,
      });
    }
    if ((t.failedRequests ?? 0) > 0) {
      findings.push({
        metric: `${t.tier}.failedRequests`,
        severity: "fail",
        observed: t.failedRequests ?? 0,
        threshold: "0",
        message: `${t.tier} had ${t.failedRequests} failed HTTP request(s)`,
      });
    }
    if (t.parallelIndependenceOk === false) {
      findings.push({
        metric: `${t.tier}.parallelIndependence`,
        severity: "fail",
        observed: 0,
        threshold: "1",
        message: `${t.tier} parallel clones did not resolve independently`,
      });
    }
  }

  // Rolling baseline regression checks.
  if (baseline.sampleCount >= policy.minBaselineRuns) {
    if (baseline.bootP50Ms && current.bootP50Ms > baseline.bootP50Ms * (1 + policy.maxBootRegressionRatio)) {
      const pct = Math.round(((current.bootP50Ms - baseline.bootP50Ms) / baseline.bootP50Ms) * 100);
      findings.push({
        metric: "bootP50Ms",
        severity: "fail",
        observed: current.bootP50Ms,
        baseline: baseline.bootP50Ms,
        threshold: `+${Math.round(policy.maxBootRegressionRatio * 100)}%`,
        message: `boot p50 regressed +${pct}% (${(current.bootP50Ms / 1000).toFixed(1)}s vs ${(baseline.bootP50Ms / 1000).toFixed(1)}s 7d median)`,
      });
    }
    if (
      baseline.coldLoadMs &&
      typeof current.coldLoadMs === "number" &&
      current.coldLoadMs > baseline.coldLoadMs * (1 + policy.maxLoadRegressionRatio)
    ) {
      const pct = Math.round(((current.coldLoadMs - baseline.coldLoadMs) / baseline.coldLoadMs) * 100);
      findings.push({
        metric: "coldLoadMs",
        severity: "fail",
        observed: current.coldLoadMs,
        baseline: baseline.coldLoadMs,
        threshold: `+${Math.round(policy.maxLoadRegressionRatio * 100)}%`,
        message: `cold load regressed +${pct}% (${(current.coldLoadMs / 1000).toFixed(2)}s vs ${(baseline.coldLoadMs / 1000).toFixed(2)}s 7d median)`,
      });
    }
    if (
      baseline.warmLoadMs &&
      typeof current.warmLoadMs === "number" &&
      current.warmLoadMs > baseline.warmLoadMs * (1 + policy.maxLoadRegressionRatio)
    ) {
      const pct = Math.round(((current.warmLoadMs - baseline.warmLoadMs) / baseline.warmLoadMs) * 100);
      findings.push({
        metric: "warmLoadMs",
        severity: "fail",
        observed: current.warmLoadMs,
        baseline: baseline.warmLoadMs,
        threshold: `+${Math.round(policy.maxLoadRegressionRatio * 100)}%`,
        message: `warm load regressed +${pct}% (${(current.warmLoadMs / 1000).toFixed(2)}s vs ${(baseline.warmLoadMs / 1000).toFixed(2)}s 7d median)`,
      });
    }
    if (
      baseline.wireRatio &&
      typeof current.wireRatio === "number" &&
      current.wireRatio > baseline.wireRatio * policy.maxWireRatioMultiplier
    ) {
      findings.push({
        metric: "wireRatio",
        severity: "fail",
        observed: current.wireRatio,
        baseline: baseline.wireRatio,
        threshold: `<=${policy.maxWireRatioMultiplier}x`,
        message: `wire/decoded ratio jumped to ${current.wireRatio.toFixed(2)} vs ${baseline.wireRatio.toFixed(2)} (compression regression)`,
      });
    }
  }

  return { baseline, findings };
}
