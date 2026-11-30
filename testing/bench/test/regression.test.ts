import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  appendHistory,
  computeRollingBaseline,
  evaluateRegressions,
  median,
  percentile,
  readHistory,
} from "../src/regression.ts";
import type { BenchmarkRunRecord } from "../src/types.ts";

function sampleRun(overrides: Partial<BenchmarkRunRecord> = {}): BenchmarkRunRecord {
  return {
    schemaVersion: 1,
    timestamp: "2026-11-23T12:00:00.000Z",
    instance: "boat",
    kind: "boat",
    mode: "fullstack",
    bootP50Ms: 7500,
    execRttP50Ms: 75,
    coldLoadMs: 1470,
    warmLoadMs: 480,
    wireRatio: 0.22,
    httpProtocol: "h2",
    estimatedCostUsd: 0.015,
    totalElapsedSec: 180,
    leakedSandboxes: 0,
    pass: true,
    tiers: [
      {
        tier: "default",
        usdPerHour: 0.036,
        bootMs: 7500,
        execRttP50Ms: 75,
        coldLoadMs: 1470,
        warmLoadMs: 480,
        wireRatio: 0.22,
        httpProtocol: "h2",
        consoleErrors: 0,
        failedRequests: 0,
        parallelIndependenceOk: true,
        pass: true,
      },
    ],
    regressions: [],
    ...overrides,
  };
}

describe("testing/bench rolling baseline and regression gates", () => {
  test("median and percentile compute deterministic summaries", () => {
    expect(median([10, 30, 20])).toBe(20);
    expect(median([10, 20, 30, 40])).toBe(25);
    expect(median([])).toBeUndefined();
    expect(percentile([10, 20, 30, 40, 100], 95)).toBe(100);
    expect(percentile([10, 20, 30, 40, 100], 50)).toBe(30);
  });

  test("appends and reads JSONL history cleanly", () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-bench-hist-"));
    try {
      const path = join(dir, "boat.jsonl");
      expect(readHistory(path)).toEqual([]);
      const r1 = sampleRun({ timestamp: "2026-11-21T10:00:00.000Z", bootP50Ms: 7200 });
      const r2 = sampleRun({ timestamp: "2026-11-22T10:00:00.000Z", bootP50Ms: 7800 });
      appendHistory(path, r1);
      appendHistory(path, r2);
      const loaded = readHistory(path);
      expect(loaded).toHaveLength(2);
      expect(loaded[0]!.bootP50Ms).toBe(7200);
      expect(loaded[1]!.bootP50Ms).toBe(7800);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("computeRollingBaseline filters by mode, pass, and 7-day window", () => {
    const history = [
      sampleRun({ timestamp: "2026-11-01T10:00:00.000Z", bootP50Ms: 50000 }), // too old
      sampleRun({ timestamp: "2026-11-22T10:00:00.000Z", mode: "generic", bootP50Ms: 99999 }), // wrong mode
      sampleRun({ timestamp: "2026-11-22T11:00:00.000Z", pass: false, bootP50Ms: 88888 }), // failed
      sampleRun({ timestamp: "2026-11-21T12:00:00.000Z", bootP50Ms: 7000, coldLoadMs: 1400 }),
      sampleRun({ timestamp: "2026-11-22T12:00:00.000Z", bootP50Ms: 8000, coldLoadMs: 1600 }),
    ];
    const base = computeRollingBaseline(history, Date.parse("2026-11-23T12:00:00.000Z"), "fullstack", 7);
    expect(base.sampleCount).toBe(2);
    expect(base.bootP50Ms).toBe(7500);
    expect(base.coldLoadMs).toBe(1500);
  });

  test("evaluateRegressions passes steady runs and flags boot, compression, exec RTT, and leak regressions", () => {
    const history = [
      sampleRun({ timestamp: "2026-11-22T12:00:00.000Z", bootP50Ms: 7500, coldLoadMs: 1470, warmLoadMs: 480, wireRatio: 0.22 }),
    ];
    const steady = evaluateRegressions(sampleRun(), history);
    expect(steady.findings).toEqual([]);

    const regressed = evaluateRegressions(
      sampleRun({
        bootP50Ms: 12000, // +60% > +30%
        execRttP50Ms: 320, // > 250ms ceiling
        coldLoadMs: 2500, // +70% > +25%
        wireRatio: 0.99, // uncompressed (4.5x > 1.5x)
        leakedSandboxes: 1,
      }),
      history,
    );
    const metrics = regressed.findings.map((f) => f.metric);
    expect(metrics).toContain("leakedSandboxes");
    expect(metrics).toContain("execRttP50Ms");
    expect(metrics).toContain("bootP50Ms");
    expect(metrics).toContain("coldLoadMs");
    expect(metrics).toContain("wireRatio");
  });
});
