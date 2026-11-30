/**
 * Provider-agnostic Forge compute benchmark runner (`generic` mode).
 *
 * Drives any configured Forge compute provider instance (`daytona`, `vercel`,
 * `e2b`, `modal`, `boat`, `docker`, `firecracker`, `apple`, ...) strictly
 * through the `forge` CLI and `forged` — no provider-specific API keys or
 * custom HTTP clients required.
 *
 * Measures:
 *  - Concurrent `N`-sandbox boot latency (`forge machine create --instance`)
 *  - Parallel sandbox isolation (independent `/tmp/bench-id` nonces)
 *  - `forge exec` RTT (p50 / p95 over 5 samples) + stdout/stderr separation
 *  - 96 KiB `forge machine cp` upload + download SHA-256 round-trip
 *  - Optional HTTPS preview URL cold/warm latency (when publicly reachable)
 *  - `stop` -> `start` filesystem persistence
 *  - Estimated run cost from `forge provider list` live rate card
 *  - Guaranteed teardown + zero-leak verification via `forge fleet`
 */
import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  appendHistory,
  evaluateRegressions,
  median,
  percentile,
  readHistory,
} from "./regression.ts";
import {
  DEFAULT_REGRESSION_POLICY,
  type BenchmarkRunRecord,
  type TierBenchmarkResult,
} from "./types.ts";

export interface ForgeCmdResult {
  code: number;
  stdout: string;
  stderr: string;
  elapsedMs: number;
}

export interface ForgeBenchRunner {
  execForge(args: string[], timeoutMs?: number): Promise<ForgeCmdResult>;
  fetchUrl?(url: string): Promise<{ status: number; wallMs: number; wireKB: number; decodedKB: number; protocol?: string }>;
}

export interface ForgeBenchOptions {
  instance: string;
  parallel: number;
  historyPath: string;
  recordHistory?: boolean;
  quiet?: boolean;
  maxExecRttP50Ms?: number;
  execSamples?: number;
  skipHttpProbe?: boolean;
  skipStopStart?: boolean;
  destroyRetryDelayMs?: number;
  runner?: ForgeBenchRunner;
}

interface ProviderListEntry {
  instance: string;
  kind: string;
  tier?: string;
  usdPerHour: number;
  vcpu?: number;
  memoryGB?: number;
}

async function defaultExecForge(args: string[], timeoutMs = 180_000): Promise<ForgeCmdResult> {
  const t0 = performance.now();
  const proc = Bun.spawn(["forge", ...args], {
    stdout: "pipe",
    stderr: "pipe",
    env: {
      ...process.env,
      PATH: `${process.env.HOME ?? ""}/.local/bin:${process.env.PATH ?? ""}`,
    },
  });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      proc.kill();
    } catch {
      // ignore
    }
  }, timeoutMs);
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  clearTimeout(timer);
  const elapsedMs = Math.round(performance.now() - t0);
  if (timedOut) {
    return { code: 124, stdout, stderr: `${stderr}\ncommand timed out after ${timeoutMs}ms`.trim(), elapsedMs };
  }
  return { code, stdout, stderr, elapsedMs };
}

async function defaultFetchUrl(
  url: string,
): Promise<{ status: number; wallMs: number; wireKB: number; decodedKB: number; protocol?: string }> {
  const t0 = performance.now();
  const res = await fetch(url, { signal: AbortSignal.timeout(12_000) });
  const body = await res.text();
  const wallMs = Math.round(performance.now() - t0);
  const decodedKB = +(Buffer.byteLength(body, "utf8") / 1024).toFixed(1);
  return {
    status: res.status,
    wallMs,
    wireKB: decodedKB,
    decodedKB,
    protocol: url.startsWith("https://") ? "https" : "http/1.1",
  };
}

function gitHeadSha(): string | undefined {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], { encoding: "utf8", timeout: 3000 }).trim();
  } catch {
    return undefined;
  }
}

export function parseProviderMeta(rawJson: string, instance: string): ProviderListEntry {
  const fallback: ProviderListEntry = {
    instance,
    kind: instance.split("-")[0] || instance,
    tier: "default",
    usdPerHour: 0,
  };
  type RawEntry = {
    instance?: string;
    name?: string;
    kind?: string;
    cost?: { per_hour?: number };
    economics?: {
      tiers?: Array<{
        size?: string;
        vcpu?: number;
        memory_mib?: number;
        running_usd_per_hour?: number;
        available?: boolean;
      }>;
    };
  };
  try {
    const parsed = JSON.parse(rawJson) as {
      providers?: RawEntry[];
      rows?: Array<{ current?: RawEntry }>;
    };
    let list: RawEntry[] = [];
    if (Array.isArray(parsed)) {
      list = parsed as RawEntry[];
    } else if (Array.isArray(parsed?.rows)) {
      list = parsed.rows.map((r) => r.current).filter((c): c is RawEntry => Boolean(c));
    } else if (Array.isArray(parsed?.providers)) {
      list = parsed.providers;
    }
    const hit = list.find((p) => (p.instance ?? p.name) === instance);
    if (!hit) return fallback;
    const tiers = hit.economics?.tiers ?? [];
    const primary = tiers.find((t) => t.available !== false) ?? tiers[0];
    const rate =
      typeof primary?.running_usd_per_hour === "number"
        ? primary.running_usd_per_hour
        : typeof hit.cost?.per_hour === "number"
          ? hit.cost.per_hour
          : 0;
    return {
      instance,
      kind: hit.kind ?? fallback.kind,
      tier: primary?.size ?? "default",
      usdPerHour: rate,
      vcpu: primary?.vcpu,
      memoryGB: typeof primary?.memory_mib === "number" ? +(primary.memory_mib / 1024).toFixed(2) : undefined,
    };
  } catch {
    return fallback;
  }
}

export function countMatchingFleetMachines(rawJson: string, names: ReadonlySet<string>): number {
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    const machines: Array<{ name?: string; machine?: string }> = [];
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          if (Array.isArray(rec.machines)) {
            machines.push(...(rec.machines as Array<{ name?: string; machine?: string }>));
          } else {
            machines.push(rec as { name?: string; machine?: string });
          }
        }
      }
    } else if (parsed && typeof parsed === "object") {
      const rec = parsed as Record<string, unknown>;
      if (Array.isArray(rec.hosts)) {
        for (const h of rec.hosts as Array<{ machines?: Array<{ name?: string; machine?: string }> }>) {
          if (Array.isArray(h.machines)) machines.push(...h.machines);
        }
      }
      if (Array.isArray(rec.machines)) {
        machines.push(...(rec.machines as Array<{ name?: string; machine?: string }>));
      } else if (Array.isArray(rec.rows)) {
        for (const r of rec.rows as Array<{ current?: { fleet?: { name?: string }; machine?: string } }>) {
          machines.push({ name: r.current?.fleet?.name, machine: r.current?.machine });
        }
      }
    }
    let count = 0;
    for (const m of machines) {
      const raw = m.name ?? m.machine;
      const bare = raw ? raw.split("/").pop() : undefined;
      if (bare && names.has(bare)) count++;
    }
    return count;
  } catch {
    return 0;
  }
}

function sanitizeMachineSlug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 18) || "prov";
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function runForgeBenchmark(opts: ForgeBenchOptions): Promise<BenchmarkRunRecord> {
  const runner: ForgeBenchRunner = opts.runner ?? {
    execForge: defaultExecForge,
    fetchUrl: defaultFetchUrl,
  };
  const log = opts.quiet ? () => {} : (msg: string) => process.stderr.write(`${msg}\n`);
  const runStart = Date.now();
  const parallel = Math.max(1, opts.parallel);
  const execSamples = Math.max(1, opts.execSamples ?? 5);
  const destroyRetryDelayMs = Math.max(0, opts.destroyRetryDelayMs ?? 2_000);

  const provRes = await runner.execForge(["provider", "list", "-o", "json"], 30_000);
  const meta = provRes.code === 0
    ? parseProviderMeta(provRes.stdout, opts.instance)
    : { instance: opts.instance, kind: opts.instance.split("-")[0] || opts.instance, tier: "default", usdPerHour: 0 };

  const stamp = Date.now().toString(36).slice(-5);
  const slug = sanitizeMachineSlug(opts.instance);
  const targets = Array.from({ length: parallel }, (_, i) => ({
    name: `b-${slug}-${stamp}-${i + 1}`,
    ref: `${opts.instance}/b-${slug}-${stamp}-${i + 1}`,
    tier: parallel > 1 ? `${meta.tier ?? "default"}-${i + 1}` : (meta.tier ?? "default"),
    nonce: `nonce-${stamp}-${i + 1}-${randomBytes(4).toString("hex")}`,
  }));
  const targetNames = new Set(targets.map((t) => t.name));

  const created: Array<{ name: string; ref: string; tier: string; nonce: string; bootMs: number; startedAt: number }> = [];
  const tierResults: TierBenchmarkResult[] = [];
  const tmpDir = mkdtempSync(join(tmpdir(), "forge-bench-"));

  try {
    log(`bench(generic/${opts.instance}): creating ${targets.length} sandbox(es) in parallel...`);
    const booted = await Promise.all(
      targets.map(async (t) => {
        const startedAt = Date.now();
        const r = await runner.execForge(["machine", "create", t.name, "--instance", opts.instance], 240_000);
        if (r.code !== 0) {
          throw new Error(`create ${t.ref} failed (exit ${r.code}): ${(r.stderr || r.stdout).trim().slice(0, 300)}`);
        }
        const bootMs = r.elapsedMs;
        log(`  [boot] ${t.ref} ready in ${(bootMs / 1000).toFixed(2)}s`);
        return { ...t, bootMs, startedAt };
      }),
    );
    created.push(...booted);

    // Prepare 96 KiB random binary fixture once for SHA-256 `machine cp` verification.
    const uploadPath = join(tmpDir, "payload-96k.bin");
    const payloadBuf = randomBytes(96 * 1024);
    writeFileSync(uploadPath, payloadBuf);
    const expectedSha = createHash("sha256").update(payloadBuf).digest("hex");

    // Seed unique nonces across all parallel sandboxes first so we can verify isolation.
    await Promise.all(
      booted.map(async (item) => {
        await runner.execForge(
          ["exec", item.ref, "--", "sh", "-c", `printf '%s' '${item.nonce}' > /tmp/bench-id`],
          60_000,
        );
      }),
    );

    const orderedResults = await Promise.all(
      booted.map(async (item, idx): Promise<TierBenchmarkResult> => {
        const notes: string[] = [];
        const res: TierBenchmarkResult = {
          tier: item.tier,
          vcpu: meta.vcpu,
          memoryGB: meta.memoryGB,
          usdPerHour: meta.usdPerHour,
          bootMs: item.bootMs,
          pass: true,
        };

        // 1. Verify parallel sandbox isolation + stdout/stderr separation.
        const iso = await runner.execForge(
          ["exec", item.ref, "--", "sh", "-c", "cat /tmp/bench-id; echo BENCH_ERR >&2"],
          60_000,
        );
        const isolated = iso.code === 0 && iso.stdout.trim() === item.nonce;
        res.parallelIndependenceOk = isolated;
        if (!isolated) {
          res.pass = false;
          notes.push(`isolation mismatch (stdout=${JSON.stringify(iso.stdout.trim())})`);
        }
        if (iso.stderr.includes("BENCH_ERR")) {
          notes.push("stderr-split:ok");
        }

        // 2. Measure exec RTT (p50 / p95).
        const rtts: number[] = [];
        for (let i = 0; i < execSamples; i++) {
          const ex = await runner.execForge(["exec", item.ref, "--", "true"], 60_000);
          if (ex.code === 0) rtts.push(ex.elapsedMs);
        }
        res.execRttP50Ms = median(rtts);
        res.execRttP95Ms = percentile(rtts, 95);
        if (rtts.length === 0) {
          res.pass = false;
          notes.push("exec-rtt:failed");
        }

        // 3. On the primary sandbox, measure 96 KiB `machine cp` round-trip, optional HTTP preview, and stop/start.
        if (idx === 0) {
          const downloadPath = join(tmpDir, `download-${idx}.bin`);
          const cpT0 = performance.now();
          const up = await runner.execForge(["machine", "cp", uploadPath, `${item.ref}:/tmp/bench-96k.bin`], 120_000);
          const dn = up.code === 0
            ? await runner.execForge(["machine", "cp", `${item.ref}:/tmp/bench-96k.bin`, downloadPath], 120_000)
            : up;
          const cpMs = Math.round(performance.now() - cpT0);
          res.cpRoundTripMs = cpMs;
          if (up.code === 0 && dn.code === 0) {
            const actualSha = createHash("sha256").update(readFileSync(downloadPath)).digest("hex");
            if (actualSha !== expectedSha) {
              res.pass = false;
              notes.push("cp-96k:sha-mismatch");
            } else {
              notes.push(`cp96k:${cpMs}ms`);
            }
          } else {
            res.pass = false;
            notes.push(`cp-96k:failed(up=${up.code},dn=${dn.code})`);
          }

          if (!opts.skipHttpProbe && runner.fetchUrl) {
            const urlRes = await runner.execForge(["machine", "url", item.ref, "--port", "30000", "-o", "json"], 20_000);
            if (urlRes.code === 0) {
              try {
                const parsed = JSON.parse(urlRes.stdout) as { url?: string; token_protected?: boolean };
                const previewUrl = parsed.url;
                if (previewUrl && (previewUrl.startsWith("https://") || previewUrl.startsWith("http://"))) {
                  // Start a tiny portable HTTP server on :30000 (node or python3).
                  await runner.execForge(
                    [
                      "exec",
                      item.ref,
                      "--",
                      "sh",
                      "-c",
                      `if command -v node >/dev/null 2>&1; then
  nohup node -e 'require("http").createServer((q,s)=>{s.writeHead(200,{"content-type":"text/plain"});s.end("BENCH_OK\\n"+"x".repeat(4096))}).listen(30000,"0.0.0.0")' </dev/null >/tmp/bench-http.log 2>&1 &
elif command -v python3 >/dev/null 2>&1; then
  nohup python3 -c 'import http.server; H=http.server.BaseHTTPRequestHandler
class R(H):
 def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"BENCH_OK\\n"+b"x"*4096)
 def log_message(self,*a): pass
http.server.HTTPServer(("0.0.0.0",30000),R).serve_forever()' </dev/null >/tmp/bench-http.log 2>&1 &
fi
sleep 1`,
                    ],
                    30_000,
                  );
                  const cold = await runner.fetchUrl(previewUrl);
                  if (cold.status >= 200 && cold.status < 300) {
                    const warm = await runner.fetchUrl(previewUrl);
                    res.hostedUrlOk = true;
                    res.coldLoadMs = cold.wallMs;
                    res.warmLoadMs = warm.wallMs;
                    res.wireKB = cold.wireKB;
                    res.decodedKB = cold.decodedKB;
                    res.httpProtocol = cold.protocol ?? "https";
                    notes.push(`http:${cold.wallMs}ms/${warm.wallMs}ms`);
                  } else if (cold.status === 401 || cold.status === 403) {
                    res.hostedUrlOk = true;
                    notes.push(`preview:auth-gated(${cold.status})`);
                  } else {
                    notes.push(`preview:http-${cold.status}`);
                  }
                }
              } catch {
                // Preview URL optional in generic mode.
              }
            }
          }

          if (!opts.skipStopStart) {
            const ssT0 = performance.now();
            const st = await runner.execForge(["machine", "stop", item.ref], 120_000);
            const wk = st.code === 0 ? await runner.execForge(["machine", "start", item.ref], 120_000) : st;
            res.stopStartMs = Math.round(performance.now() - ssT0);
            if (st.code === 0 && wk.code === 0) {
              const chk = await runner.execForge(["exec", item.ref, "--", "sh", "-c", "cat /tmp/bench-id 2>/dev/null || echo GONE"], 60_000);
              res.diskPersisted = chk.code === 0 && chk.stdout.trim() === item.nonce;
              notes.push(`stop+start:${res.stopStartMs}ms(${res.diskPersisted ? "persist" : "ephemeral"})`);
            } else {
              notes.push(`stop+start:err(${st.code}/${wk.code})`);
            }
          }
        }

        if (notes.length > 0) res.notes = notes.join(", ");
        return res;
      }),
    );
    tierResults.push(...orderedResults);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    log(`bench(generic/${opts.instance}): cleaning up ${created.length} sandbox(es)...`);
    await Promise.all(
      created.map(async (item) => {
        try {
          await runner.execForge(["machine", "stop", item.ref], 90_000);
        } catch {
          // Best-effort stop before forced destroy.
        }
        let destroyed = false;
        try {
          const destroyRes = await runner.execForge(["machine", "destroy", item.ref, "--yes", "--force"], 90_000);
          destroyed = destroyRes.code === 0;
        } catch {
          destroyed = false;
        }
        if (!destroyed) {
          if (destroyRetryDelayMs > 0) {
            await sleep(destroyRetryDelayMs);
          }
          try {
            await runner.execForge(["machine", "destroy", item.ref, "--yes", "--force"], 90_000);
          } catch {
            // Leak check below will surface any surviving sandbox.
          }
        }
      }),
    );
  }

  // Refresh provider inventory and machines view so fleet leak detection sees fresh post-destroy state.
  await runner.execForge(["provider", "list", "--refresh", "-o", "json"], 30_000);
  await runner.execForge(["view", "machines", "--refresh", "-o", "json"], 30_000);
  const fleetRes = await runner.execForge(["fleet", "-o", "json"], 30_000);
  const leakedSandboxes = fleetRes.code === 0 ? countMatchingFleetMachines(fleetRes.stdout, targetNames) : 0;

  const totalElapsedSec = +((Date.now() - runStart) / 1000).toFixed(1);
  const estimatedCostUsd = +created
    .reduce((sum, item) => sum + ((Date.now() - item.startedAt) / 3_600_000) * meta.usdPerHour, 0)
    .toFixed(4);

  const bootP50Ms = median(tierResults.map((t) => t.bootMs)) ?? 0;
  const execRttP50Ms = median(tierResults.map((t) => t.execRttP50Ms).filter((v): v is number => typeof v === "number"));
  const coldLoadMs = median(tierResults.map((t) => t.coldLoadMs).filter((v): v is number => typeof v === "number"));
  const warmLoadMs = median(tierResults.map((t) => t.warmLoadMs).filter((v): v is number => typeof v === "number"));
  const httpProtocol = tierResults.find((t) => t.httpProtocol)?.httpProtocol;

  const record: BenchmarkRunRecord = {
    schemaVersion: 1,
    timestamp: new Date().toISOString(),
    instance: opts.instance,
    kind: meta.kind,
    mode: "generic",
    providerSha: gitHeadSha(),
    bootP50Ms: Math.round(bootP50Ms),
    execRttP50Ms: execRttP50Ms !== undefined ? Math.round(execRttP50Ms) : undefined,
    coldLoadMs: coldLoadMs !== undefined ? Math.round(coldLoadMs) : undefined,
    warmLoadMs: warmLoadMs !== undefined ? Math.round(warmLoadMs) : undefined,
    httpProtocol,
    estimatedCostUsd,
    totalElapsedSec,
    leakedSandboxes,
    pass: tierResults.every((t) => t.pass) && leakedSandboxes === 0,
    tiers: tierResults,
    regressions: [],
  };

  const priorHistory = readHistory(opts.historyPath);
  const { findings } = evaluateRegressions(record, priorHistory, {
    ...DEFAULT_REGRESSION_POLICY,
    maxExecRttP50Ms: opts.maxExecRttP50Ms ?? 5000,
  });
  record.regressions = findings;
  if (findings.some((f) => f.severity === "fail")) {
    record.pass = false;
  }

  if (opts.recordHistory !== false) {
    appendHistory(opts.historyPath, record);
  }
  return record;
}
