/**
 * Machine-readable schema for repeatable Forge provider benchmarks (`testing/bench`)
 * and rolling baseline regression evaluation.
 */

export type BenchMode = "generic" | "fullstack";

export interface BrowserPassMetrics {
  pass: string;
  wallMs: number;
  ttfbMs?: number | null;
  domContentLoadedMs?: number | null;
  loadMs?: number | null;
  fcpMs?: number | null;
  requestCount: number;
  cachedCount?: number;
  failedCount: number;
  wireKB: number;
  decodedKB: number;
  protocols: Record<string, number>;
  encodings: Record<string, number>;
  consoleErrorCount: number;
  title?: string;
  hasLoginInput?: boolean;
  navError?: string | null;
}

export interface TierBenchmarkResult {
  tier: string;
  fromSnapshot?: string;
  vcpu?: number;
  memoryGB?: number;
  usdPerHour: number;
  bootMs: number;
  readyMs?: number;
  execRttP50Ms?: number;
  execRttP95Ms?: number;
  memUsedMB?: number;
  memAvailMB?: number;
  memTotalMB?: number;
  coldLoadMs?: number;
  warmLoadMs?: number;
  coldFcpMs?: number;
  warmFcpMs?: number;
  wireKB?: number;
  decodedKB?: number;
  wireRatio?: number;
  httpProtocol?: string;
  consoleErrors?: number;
  failedRequests?: number;
  hostedUrlOk?: boolean;
  parallelIndependenceOk?: boolean;
  cpRoundTripMs?: number;
  stopStartMs?: number;
  diskPersisted?: boolean;
  pass: boolean;
  notes?: string;
}

export interface RegressionFinding {
  metric: string;
  severity: "warn" | "fail";
  observed: number;
  baseline?: number;
  threshold: string;
  message: string;
}

export interface BenchmarkRunRecord {
  schemaVersion: 1;
  timestamp: string;
  instance: string;
  kind: string;
  mode: BenchMode;
  providerSha?: string;
  snapshots?: Record<string, string>;
  /** Top-level summary fields read by `provider-boat`'s `economics()` telemetry hook. */
  bootP50Ms: number;
  execRttP50Ms?: number;
  coldLoadMs?: number;
  warmLoadMs?: number;
  wireRatio?: number;
  httpProtocol?: string;
  estimatedCostUsd: number;
  totalElapsedSec: number;
  leakedSandboxes: number;
  pass: boolean;
  tiers: TierBenchmarkResult[];
  regressions: RegressionFinding[];
}

export interface RegressionPolicy {
  /** Max allowed relative slowdown vs 7-day rolling median boot time (default 0.30 = +30%). */
  maxBootRegressionRatio: number;
  /** Max allowed relative slowdown vs 7-day rolling median cold/warm load (default 0.25 = +25%). */
  maxLoadRegressionRatio: number;
  /** Max allowed wire/decoded compression ratio jump vs baseline (default 1.5 = +50%). */
  maxWireRatioMultiplier: number;
  /** Hard ceiling for median exec RTT in milliseconds (default 250ms). */
  maxExecRttP50Ms: number;
  /** Minimum baseline window count before relative regression checks trigger. */
  minBaselineRuns: number;
  /** Window size in days for rolling baseline (default 7). */
  windowDays: number;
}

export const DEFAULT_REGRESSION_POLICY: RegressionPolicy = {
  maxBootRegressionRatio: 0.3,
  maxLoadRegressionRatio: 0.25,
  maxWireRatioMultiplier: 1.5,
  maxExecRttP50Ms: 250,
  minBaselineRuns: 1,
  windowDays: 7,
};
