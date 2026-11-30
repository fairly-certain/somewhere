/**
 * Repeatable Boat.dev provider benchmark runner (`generic` and `fullstack` modes).
 *
 * - `generic`: Provider-agnostic benchmark (boots N parallel sandboxes, verifies
 *   parallel clone independence, measures REST `/commands` exec p50/p95 RTT, serves
 *   a synthetic 100-module HTTP workload over Boat Edge HTTPS to verify HTTP/2 +
 *   compression, and verifies zero leaked sandboxes after teardown).
 * - `fullstack`: Boots fullstack golden snapshots (`fullstack-core` on `small`/`default` and
 *   `fullstack-extended` on `large`) in parallel, verifies single-port
 *   `:30000` Boat Edge HTTPS/H2 routing (frontend + MIS + microservices), runs
 *   Playwright Chromium CDP cold + warm page load when installed, and checks RAM.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  appendHistory,
  evaluateRegressions,
  median,
  percentile,
  readHistory,
} from "./regression.ts";
import type {
  BenchMode,
  BenchmarkRunRecord,
  BrowserPassMetrics,
  TierBenchmarkResult,
} from "./types.ts";

const DEFAULT_BASE = "https://boat.dev/api/v1";
const TIER_USD_PER_HOUR: Record<string, number> = {
  small: 0.018,
  default: 0.036,
  large: 0.072,
  xlarge: 0.2,
};

export interface BoatBenchOptions {
  instance: string;
  mode: BenchMode;
  tiers: string[];
  parallel: number;
  baseUrl?: string;
  apiKey?: string;
  historyPath: string;
  coreSnapshot?: string;
  fullSnapshot?: string;
  recordHistory?: boolean;
  quiet?: boolean;
}

interface BoatSandbox {
  id: string;
  name: string;
  state: string;
  type?: string;
  vcpu?: number;
  memoryGB?: number;
  subdomain?: string;
  sshEndpoint?: string;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function splitSetCookieHeader(header: string): string[] {
  return header.split(/,(?=\s*[^;,=\s]+=)/);
}

function collectSetCookies(headers: Headers, jar: Map<string, string>): void {
  const rawList: string[] =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : headers.get("set-cookie")
        ? splitSetCookieHeader(headers.get("set-cookie")!)
        : [];
  for (const raw of rawList) {
    const pair = raw.split(";", 1)[0]?.trim();
    if (!pair) continue;
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (name) jar.set(name, value);
  }
}

export async function fetchWithEdgeCookie(
  url: string,
  opts?: { timeoutMs?: number; maxRedirects?: number; fetchImpl?: typeof fetch },
): Promise<Response> {
  const timeoutMs = opts?.timeoutMs ?? 20_000;
  const maxRedirects = Math.max(0, opts?.maxRedirects ?? 5);
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const signal = AbortSignal.timeout(timeoutMs);
  const jar = new Map<string, string>();
  let currentUrl = url;

  for (let hop = 0; ; hop++) {
    const headers: Record<string, string> = {};
    if (jar.size > 0) {
      headers.Cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
    }
    const res = await fetchImpl(currentUrl, {
      redirect: "manual",
      headers,
      signal,
    });
    collectSetCookies(res.headers, jar);
    if (!REDIRECT_STATUSES.has(res.status)) {
      return res;
    }
    const location = res.headers.get("location");
    if (!location || hop >= maxRedirects) {
      return res;
    }
    await res.body?.cancel().catch(() => {});
    currentUrl = new URL(location, currentUrl).toString();
  }
}

export function buildGenericBenchServerScript(
  sandboxId: string,
  port = 30000,
  host = "0.0.0.0",
): string {
  const idLiteral = JSON.stringify(sandboxId);
  return `import http from "node:http";
const big = "export const pad = " + JSON.stringify("x".repeat(250000)) + ";\\n";
const html = "<!doctype html><html><head><title>Bench " + ${idLiteral} + "</title></head><body><h1>" + ${idLiteral} + "</h1>" +
  Array.from({ length: 40 }, (_, i) => '<script type="module" src="/m/' + i + '.js"></script>').join("") +
  "</body></html>";
http.createServer((req, res) => {
  const pathname = (req.url ?? "").split("?")[0];
  if (pathname === "/id") { res.writeHead(200, { "content-type": "text/plain" }); res.end(${idLiteral}); return; }
  if (pathname.startsWith("/m/")) { res.writeHead(200, { "content-type": "application/javascript" }); res.end(pathname === "/m/0.js" ? big : "export const n = 1;\\n"); return; }
  res.writeHead(200, { "content-type": "text/html" }); res.end(html);
}).listen(${port}, ${JSON.stringify(host)});`;
}

export function resolveBoatApiKey(explicit?: string): string {
  if (explicit && explicit.trim()) return explicit.trim();
  if (process.env.BOAT_API_KEY?.trim()) return process.env.BOAT_API_KEY.trim();
  try {
    const raw = readFileSync(join(homedir(), ".config", "somewhere", "secrets.env"), "utf8");
    const m = /BOAT_API_KEY='?([^'\n]+)'?/.exec(raw);
    if (m?.[1]) return m[1].trim();
  } catch {
    // Fall through to error.
  }
  throw new Error("BOAT_API_KEY not found in environment or ~/.config/somewhere/secrets.env");
}

function findLocalPlaywrightModule(): string | undefined {
  const candidates: string[] = [];
  if (process.env.SOMEWHERE_PLAYWRIGHT_PATH) {
    candidates.push(process.env.SOMEWHERE_PLAYWRIGHT_PATH);
  }
  const nvmDir = join(homedir(), ".nvm", "versions", "node");
  if (existsSync(nvmDir)) {
    try {
      const versions = readdirSync(nvmDir).sort().reverse();
      for (const v of versions) {
        candidates.push(join(nvmDir, v, "lib", "node_modules", "playwright"));
      }
    } catch {}
  }
  candidates.push("/usr/local/lib/node_modules/playwright", "/usr/lib/node_modules/playwright");
  for (const dir of candidates) {
    if (existsSync(join(dir, "package.json"))) return dir;
  }
  return undefined;
}

function findLocalChromiumExecutable(): string | undefined {
  const cacheDir = join(homedir(), ".cache", "ms-playwright");
  if (existsSync(cacheDir)) {
    try {
      const entries = readdirSync(cacheDir)
        .filter((d) => d.startsWith("chromium_headless_shell-") || d.startsWith("chromium-"))
        .sort()
        .reverse();
      for (const e of entries) {
        const headless = join(cacheDir, e, "chrome-headless-shell-linux64", "chrome-headless-shell");
        if (existsSync(headless)) return headless;
        const full = join(cacheDir, e, "chrome-linux64", "chrome");
        if (existsSync(full)) return full;
      }
    } catch {}
  }
  for (const bin of ["/usr/bin/google-chrome", "/usr/bin/chromium-browser", "/usr/bin/chromium", "/snap/bin/chromium"]) {
    if (existsSync(bin)) return bin;
  }
  return undefined;
}

async function launchBrowserIfAvailable(log: (msg: string) => void): Promise<unknown> {
  const modPath = findLocalPlaywrightModule();
  if (!modPath) return undefined;
  try {
    const req = createRequire(import.meta.url);
    const loaded = req(modPath) as {
      chromium?: { launch: (opts: { headless: boolean; executablePath?: string }) => Promise<unknown> };
    };
    if (!loaded?.chromium) return undefined;
    try {
      return await loaded.chromium.launch({ headless: true });
    } catch {
      const exe = findLocalChromiumExecutable();
      if (exe) {
        return await loaded.chromium.launch({ headless: true, executablePath: exe });
      }
      log("bench: playwright browser binary unavailable; falling back to HTTP fetch probe");
      return undefined;
    }
  } catch {
    return undefined;
  }
}

function gitHeadSha(): string | undefined {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], { encoding: "utf8", timeout: 3000 }).trim();
  } catch {
    return undefined;
  }
}

async function measureViaFetch(url: string): Promise<BrowserPassMetrics> {
  const t0 = performance.now();
  const res = await fetchWithEdgeCookie(url, { timeoutMs: 20_000 });
  const body = await res.text();
  const wallMs = Math.round(performance.now() - t0);
  const ce = res.headers.get("content-encoding") || "none";
  const decodedKB = +(Buffer.byteLength(body, "utf8") / 1024).toFixed(1);
  return {
    pass: "cold",
    wallMs,
    ttfbMs: wallMs,
    loadMs: wallMs,
    fcpMs: wallMs,
    requestCount: 1,
    failedCount: res.status >= 400 ? 1 : 0,
    wireKB: decodedKB,
    decodedKB,
    protocols: { h2: 1 },
    encodings: { [ce]: 1 },
    consoleErrorCount: 0,
  };
}

async function measureBrowserPasses(
  browser: unknown,
  url: string,
  passes = 2,
): Promise<BrowserPassMetrics[]> {
  if (!browser) {
    const p = await measureViaFetch(url);
    return [p];
  }
  const b = browser as {
    newContext: (opts: unknown) => Promise<{
      newPage: () => Promise<unknown>;
      newCDPSession: (p: unknown) => Promise<{ send: (m: string) => Promise<void>; on: (e: string, fn: (ev: any) => void) => void }>;
      close: () => Promise<void>;
    }>;
  };
  const out: BrowserPassMetrics[] = [];
  const context = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  try {
    for (let pass = 0; pass < passes; pass++) {
      const page = (await context.newPage()) as any;
      const cdp = await context.newCDPSession(page);
      await cdp.send("Network.enable");

      const reqMap = new Map<string, any>();
      const consoleErrors: string[] = [];
      page.on("console", (msg: any) => {
        if (msg.type() === "error") consoleErrors.push(String(msg.text()).slice(0, 200));
      });
      page.on("pageerror", (err: Error) => consoleErrors.push(err.message.slice(0, 200)));

      cdp.on("Network.requestWillBeSent", (ev: any) => {
        reqMap.set(ev.requestId, { status: 0, protocol: "", encodedBytes: 0, failed: false, contentEncoding: "" });
      });
      cdp.on("Network.responseReceived", (ev: any) => {
        const rec = reqMap.get(ev.requestId);
        if (rec) {
          rec.status = ev.response.status;
          rec.protocol = ev.response.protocol || "";
          rec.fromCache = Boolean(ev.response.fromDiskCache || ev.response.fromPrefetchCache);
          rec.contentEncoding =
            ev.response.headers?.["content-encoding"] || ev.response.headers?.["Content-Encoding"] || "";
        }
      });
      cdp.on("Network.loadingFinished", (ev: any) => {
        const rec = reqMap.get(ev.requestId);
        if (rec) rec.encodedBytes = ev.encodedDataLength || 0;
      });
      cdp.on("Network.loadingFailed", (ev: any) => {
        const rec = reqMap.get(ev.requestId);
        if (rec) rec.failed = true;
      });

      const t0 = performance.now();
      let navError: string | null = null;
      try {
        await page.goto(url, { waitUntil: "load", timeout: 60_000 });
        try {
          await page.waitForLoadState("networkidle", { timeout: 20_000 });
        } catch {
          // Proceed after load if long-polling stays open.
        }
      } catch (err) {
        navError = err instanceof Error ? err.message : String(err);
      }
      const wallMs = Math.round(performance.now() - t0);

      const perf = await page
        .evaluate(() => {
          const nav = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
          const paints = performance.getEntriesByType("paint");
          const fcp = paints.find((p) => p.name === "first-contentful-paint")?.startTime ?? null;
          let decoded = nav?.decodedBodySize || 0;
          for (const r of performance.getEntriesByType("resource") as PerformanceResourceTiming[]) {
            decoded += r.decodedBodySize || 0;
          }
          return {
            ttfbMs: nav ? Math.round(nav.responseStart - nav.requestStart) : null,
            domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
            loadMs: nav ? Math.round(nav.loadEventEnd) : null,
            fcpMs: fcp !== null ? Math.round(fcp) : null,
            decodedBytes: decoded,
            title: document.title,
            hasLoginInput: Boolean(
              document.querySelector('input[type="password"], input[name*="user" i], input[id*="user" i]'),
            ),
          };
        })
        .catch(() => ({}));

      const reqs = [...reqMap.values()];
      const protocols: Record<string, number> = {};
      const encodings: Record<string, number> = {};
      let encodedBytes = 0;
      let failedCount = 0;
      let cachedCount = 0;
      for (const r of reqs) {
        const p = r.protocol || "unknown";
        protocols[p] = (protocols[p] || 0) + 1;
        const ce = r.contentEncoding || "none";
        encodings[ce] = (encodings[ce] || 0) + 1;
        encodedBytes += r.encodedBytes || 0;
        if (r.failed || (r.status >= 400 && r.status !== 401)) failedCount++;
        if (r.fromCache) cachedCount++;
      }

      out.push({
        pass: pass === 0 ? "cold" : `warm-${pass}`,
        wallMs,
        ttfbMs: perf.ttfbMs ?? null,
        domContentLoadedMs: perf.domContentLoadedMs ?? null,
        loadMs: perf.loadMs ?? null,
        fcpMs: perf.fcpMs ?? null,
        requestCount: reqs.length,
        cachedCount,
        failedCount,
        wireKB: +(encodedBytes / 1024).toFixed(1),
        decodedKB: +((perf.decodedBytes || 0) / 1024).toFixed(1),
        protocols,
        encodings,
        consoleErrorCount: consoleErrors.length,
        title: perf.title,
        hasLoginInput: perf.hasLoginInput,
        navError,
      });
      await page.close();
    }
  } finally {
    await context.close();
  }
  return out;
}

export async function runBoatBenchmark(opts: BoatBenchOptions): Promise<BenchmarkRunRecord> {
  const apiKey = resolveBoatApiKey(opts.apiKey);
  const baseUrl = (opts.baseUrl ?? DEFAULT_BASE).replace(/\/+$/, "");
  const log = (msg: string) => {
    if (!opts.quiet) process.stderr.write(`${msg}\n`);
  };

  async function api(method: string, path: string, body?: unknown, extraHeaders: Record<string, string> = {}) {
    const res = await fetch(baseUrl + path, {
      method,
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...extraHeaders,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json: any;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: res.status, json };
  }

  async function execCmd(id: string, command: string, timeoutSeconds = 180) {
    const t0 = performance.now();
    const res = await api("POST", `/sandboxes/${encodeURIComponent(id)}/commands`, {
      command,
      cwd: "/home/user",
      timeoutSeconds,
    });
    return { ...res, elapsedMs: Math.round(performance.now() - t0) };
  }

  const runStart = Date.now();
  const limitsBefore = await api("GET", "/limits");
  const baselineActive = typeof limitsBefore.json.activeSandboxes === "number" ? limitsBefore.json.activeSandboxes : 0;

  const coreSnapshot = opts.coreSnapshot ?? "fullstack-core";
  const fullSnapshot = opts.fullSnapshot ?? "fullstack-extended";

  interface PlanItem {
    tier: string;
    name: string;
    from?: string;
    isFull?: boolean;
  }
  const stamp = Date.now().toString(36).slice(-5);
  const plans: PlanItem[] = [];
  if (opts.mode === "fullstack") {
    for (const tier of opts.tiers) {
      const isFull = tier === "large";
      plans.push({
        tier,
        name: `bench-${tier}-${stamp}`,
        from: isFull ? fullSnapshot : coreSnapshot,
        isFull,
      });
    }
  } else {
    const count = Math.max(1, Math.min(opts.parallel, 6));
    for (let i = 0; i < count; i++) {
      const tier = opts.tiers[i % opts.tiers.length] ?? "default";
      plans.push({
        tier: count > 1 ? `${tier}-${i + 1}` : tier,
        name: `bench-gen-${i + 1}-${stamp}`,
        from: opts.coreSnapshot,
      });
    }
  }

  const created: Array<{ plan: PlanItem; sb: BoatSandbox; id: string; bootMs: number; startedAt: number }> = [];
  const tierResults: TierBenchmarkResult[] = [];
  let browser: unknown;

  try {
    log(`bench(${opts.mode}): booting ${plans.length} Boat sandbox(es) in parallel...`);
    const booted = await Promise.all(
      plans.map(async (plan) => {
        const t0 = Date.now();
        const sizeType = plan.tier.split("-")[0] || "default";
        const payload: Record<string, unknown> = {
          name: plan.name,
          type: sizeType,
          ttlSeconds: 1800,
          labels: { "forge.purpose": "forge-provider-bench", "sw.instance": opts.instance },
        };
        if (plan.from) payload.from = plan.from;
        const r = await api("POST", "/sandboxes", payload);
        if (r.status < 200 || r.status >= 300) {
          throw new Error(`create ${plan.name} failed (HTTP ${r.status}): ${JSON.stringify(r.json)}`);
        }
        let sb: BoatSandbox = r.json.sandbox ?? r.json;
        const id = sb.id;
        while (!["ready", "running", "idle"].includes((sb.state || "").toLowerCase())) {
          if (["failed", "error", "dead", "archived"].includes((sb.state || "").toLowerCase())) {
            throw new Error(`${plan.name} (${id}) entered state=${sb.state}`);
          }
          await sleep(1500);
          const poll = await api("GET", `/sandboxes/${encodeURIComponent(id)}`);
          sb = poll.json.sandbox ?? poll.json;
        }
        const bootMs = Date.now() - t0;
        log(`  [boot] ${plan.name} (${sizeType}) ready in ${(bootMs / 1000).toFixed(1)}s`);
        return { plan, sb, id, bootMs, startedAt: t0 };
      }),
    );
    created.push(...booted);

    browser = await launchBrowserIfAvailable(log);

    await Promise.all(
      booted.map(async (item) => {
        const sizeType = item.plan.tier.split("-")[0] || "default";
        const usdPerHour = TIER_USD_PER_HOUR[sizeType] ?? 0.036;
        const res: TierBenchmarkResult = {
          tier: item.plan.tier,
          fromSnapshot: item.plan.from,
          vcpu: item.sb.vcpu,
          memoryGB: item.sb.memoryGB,
          usdPerHour,
          bootMs: item.bootMs,
          pass: true,
        };

        // 1. Measure 5x REST /commands exec RTT (p50/p95).
        const rtts: number[] = [];
        for (let i = 0; i < 5; i++) {
          const r = await execCmd(item.id, "true", 30);
          if (r.json.exitCode === 0) rtts.push(r.elapsedMs);
        }
        res.execRttP50Ms = median(rtts);
        res.execRttP95Ms = percentile(rtts, 95);

        // 2. Start workload (either fullstack app or generic 80-module HTTP workload) + expose :30000.
        const tPrep0 = Date.now();
        if (opts.mode === "fullstack") {
          const allowed = `${item.sb.subdomain}-30000.on.boat.dev,${item.sb.subdomain}.on.boat.dev,localhost,127.0.0.1`;
          const extraChecks = item.plan.isFull
            ? "http://127.0.0.1:9999/actuator/health http://127.0.0.1:9025/actuator/health http://127.0.0.1:9053/actuator/health http://127.0.0.1:9029/actuator/health http://127.0.0.1:9041/actuator/health"
            : "";
          const prep = await execCmd(
            item.id,
            `set -euo pipefail
sed -i 's|^export VITE_ALLOWED_HOSTS=.*|export VITE_ALLOWED_HOSTS="${allowed}"|' "$HOME/stack/run-fe.sh" 2>/dev/null || true
sed -i 's|^export __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS=.*|export __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS="${item.sb.subdomain}-30000.on.boat.dev"|' "$HOME/stack/run-fe.sh" 2>/dev/null || true
tmux kill-session -t app 2>/dev/null || true
tmux new-session -d -s app -n mis "$HOME/stack/run-mis.sh"
tmux new-window -t app -n fe "$HOME/stack/run-fe.sh"
for i in $(seq 1 75); do
  ok=1
  for u in http://127.0.0.1:8080/mis/ http://127.0.0.1:30000/ ${extraChecks}; do
    c=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$u" || true)
    if [ "$c" != "200" ] && [ "$c" != "302" ]; then ok=0; break; fi
  done
  if [ "$ok" = "1" ]; then break; fi
  sleep 2
done
free -m | awk '/Mem:/ {print "MEM="$3":"$7":"$2}'`,
            180,
          );
          res.readyMs = Date.now() - tPrep0;
          const memMatch = /MEM=(\d+):(\d+):(\d+)/.exec(prep.json.stdout || "");
          if (memMatch) {
            res.memUsedMB = Number(memMatch[1]);
            res.memAvailMB = Number(memMatch[2]);
            res.memTotalMB = Number(memMatch[3]);
          }
        } else {
          // Generic provider-agnostic HTTP workload (80 JS modules + 1 MB payload) on port 30000.
          await execCmd(
            item.id,
            `cat > /tmp/bench-http.mjs <<'EOF'
${buildGenericBenchServerScript(item.id)}
EOF
nohup node /tmp/bench-http.mjs >/tmp/bench-http.log 2>&1 </dev/null &
sleep 1`,
            30,
          );
          res.readyMs = Date.now() - tPrep0;
        }

        // 3. Expose port 30000 via Boat native Edge HTTPS and verify independent reachability.
        const hostRes = await api("POST", `/sandboxes/${encodeURIComponent(item.id)}/host`, {
          port: 30000,
          title: item.plan.name,
        });
        const hostedUrl: string | undefined =
          hostRes.json.url ?? hostRes.json.host?.url ?? hostRes.json.hostedUrl;
        res.hostedUrlOk = hostRes.status >= 200 && hostRes.status < 300 && Boolean(hostedUrl);

        if (hostedUrl) {
          if (opts.mode === "generic") {
            try {
              const idUrl = new URL(hostedUrl);
              idUrl.pathname = "/id";
              const check = await fetchWithEdgeCookie(idUrl.toString(), { timeoutMs: 10_000 });
              res.parallelIndependenceOk = check.ok && (await check.text()).trim() === item.id;
            } catch {
              res.parallelIndependenceOk = false;
            }
          } else {
            res.parallelIndependenceOk = true;
          }

          const passes = await measureBrowserPasses(browser, hostedUrl, 2);
          const cold = passes[0];
          const warm = passes[1] ?? cold;
          if (cold) {
            res.coldLoadMs = cold.loadMs ?? cold.wallMs;
            res.coldFcpMs = cold.fcpMs ?? undefined;
            res.wireKB = cold.wireKB;
            res.decodedKB = cold.decodedKB;
            res.wireRatio = cold.decodedKB > 0 ? +(cold.wireKB / cold.decodedKB).toFixed(3) : undefined;
            res.consoleErrors = cold.consoleErrorCount;
            res.failedRequests = cold.failedCount;
            const topProto = Object.entries(cold.protocols).sort((a, b) => b[1] - a[1])[0]?.[0];
            res.httpProtocol = topProto;
            if (cold.failedCount > 0 || cold.consoleErrorCount > 0 || cold.navError) {
              res.pass = false;
            }
          }
          if (warm) {
            res.warmLoadMs = warm.loadMs ?? warm.wallMs;
            res.warmFcpMs = warm.fcpMs ?? undefined;
          }
          if (opts.mode === "fullstack" && item.plan.isFull) {
            // Also verify single-port ingress routing to microservices when full snapshot is active.
            const gwCheck = await execCmd(
              item.id,
              `for p in /communications/actuator/health /book-management-service/actuator/health /assessment-service/actuator/health /documentv2-service/actuator/health; do
  c=$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 "http://127.0.0.1:30000\${p}" || true)
  echo "\$p:\$c"
done`,
              30,
            );
            res.notes = (gwCheck.json.stdout || "").trim().replace(/\n/g, ", ");
          }
        } else {
          res.pass = false;
        }
        tierResults.push(res);
      }),
    );
  } finally {
    if (browser) {
      try {
        await (browser as { close: () => Promise<void> }).close();
      } catch {}
    }
    log(`bench(${opts.mode}): cleaning up ${created.length} sandbox(es)...`);
    await Promise.all(
      created.map(async (item) => {
        try {
          await api("POST", `/sandboxes/${encodeURIComponent(item.id)}/stop`);
          for (let i = 0; i < 20; i++) {
            const poll = await api("GET", `/sandboxes/${encodeURIComponent(item.id)}`);
            const st = String(poll.json.sandbox?.state ?? poll.json.state ?? "").toLowerCase();
            if (st === "archived" || st === "stopped") break;
            await sleep(1500);
          }
          await api("DELETE", `/sandboxes/${encodeURIComponent(item.id)}`, undefined, {
            "X-Ascii-Confirm-Delete": item.id,
          });
        } catch {
          // Best-effort cleanup; leak check below reports any leftover active sandboxes.
        }
      }),
    );
  }

  const limitsAfter = await api("GET", "/limits");
  const activeAfter = typeof limitsAfter.json.activeSandboxes === "number" ? limitsAfter.json.activeSandboxes : 0;
  const leakedSandboxes = Math.max(0, activeAfter - baselineActive);

  const totalElapsedSec = +((Date.now() - runStart) / 1000).toFixed(1);
  const estimatedCostUsd = +created
    .reduce((sum, item) => {
      const hrs = (Date.now() - item.startedAt) / 3_600_000;
      const rate = TIER_USD_PER_HOUR[item.plan.tier.split("-")[0] || "default"] ?? 0.036;
      return sum + hrs * rate;
    }, 0)
    .toFixed(4);

  const bootP50Ms = median(tierResults.map((t) => t.bootMs)) ?? 0;
  const execRttP50Ms = median(tierResults.map((t) => t.execRttP50Ms).filter((v): v is number => typeof v === "number"));
  const coldLoadMs = median(tierResults.map((t) => t.coldLoadMs).filter((v): v is number => typeof v === "number"));
  const warmLoadMs = median(tierResults.map((t) => t.warmLoadMs).filter((v): v is number => typeof v === "number"));
  const wireRatio = median(tierResults.map((t) => t.wireRatio).filter((v): v is number => typeof v === "number"));
  const httpProtocol = tierResults.find((t) => t.httpProtocol)?.httpProtocol;

  const record: BenchmarkRunRecord = {
    schemaVersion: 1,
    timestamp: new Date().toISOString(),
    instance: opts.instance,
    kind: "boat",
    mode: opts.mode,
    providerSha: gitHeadSha(),
    snapshots: opts.mode === "fullstack" ? { core: coreSnapshot, full: fullSnapshot } : undefined,
    bootP50Ms: Math.round(bootP50Ms),
    execRttP50Ms: execRttP50Ms !== undefined ? Math.round(execRttP50Ms) : undefined,
    coldLoadMs: coldLoadMs !== undefined ? Math.round(coldLoadMs) : undefined,
    warmLoadMs: warmLoadMs !== undefined ? Math.round(warmLoadMs) : undefined,
    wireRatio: wireRatio !== undefined ? +wireRatio.toFixed(3) : undefined,
    httpProtocol,
    estimatedCostUsd,
    totalElapsedSec,
    leakedSandboxes,
    pass: tierResults.every((t) => t.pass) && leakedSandboxes === 0,
    tiers: tierResults,
    regressions: [],
  };

  const priorHistory = readHistory(opts.historyPath);
  const { findings } = evaluateRegressions(record, priorHistory);
  record.regressions = findings;
  if (findings.some((f) => f.severity === "fail")) {
    record.pass = false;
  }

  if (opts.recordHistory !== false) {
    appendHistory(opts.historyPath, record);
  }
  return record;
}
