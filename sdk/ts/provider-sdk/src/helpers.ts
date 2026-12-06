/**
 * Shared provider utilities eliminating boilerplate across compute providers:
 * POSIX shell quoting, abortable sleep, instance-scoped capture IDs, benchmark note
 * formatting/reading, and idempotent pre-flight operation lookup.
 */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { HttpResponse, Net } from "./broker.ts";
import { ProviderFailure, Reason, Refusal } from "./errors.ts";
import { SW_META_ATTEMPT, readForgeMeta } from "./ownership.ts";
import type { Action, Clock, ComputeInstance, Resource, RunDir, RunRequest } from "./types.ts";

/** Quotes one argument safely for POSIX `/bin/sh` using single quotes. */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

/** Longest `under_home` path swd sends (`GuestPath` in `core/compute/src/run.rs`). */
const MAX_UNDER_HOME_LEN = 256;

/**
 * True when `underHome` is a clean relative path under the guest user's home, by the rule of
 * swd's `GuestPath` (`core/compute/src/run.rs`): at most 256 bytes, no leading or trailing `/`,
 * and each part non-empty, not `.` or `..`, and made only of letters, digits, `-`, `_` and `.`.
 * Such a path cannot escape the home directory and needs no shell quoting to stay one word.
 */
export function isAllowedUnderHome(underHome: string): boolean {
  if (typeof underHome !== "string" || underHome.length === 0 || underHome.length > MAX_UNDER_HOME_LEN) return false;
  return underHome
    .split("/")
    .every((part) => part.length > 0 && part !== "." && part !== ".." && /^[A-Za-z0-9._-]+$/.test(part));
}

/**
 * Resolves a run's working directory to an absolute guest path under `home` (`home` itself for
 * `"home"`), refusing with `SW_PROVIDER_ACTION_UNSUPPORTED` an `under_home` that
 * {@link isAllowedUnderHome} rejects. Call it before sending anything upstream.
 */
export function resolveGuestWorkdir(
  dir: RunDir,
  home: string,
  context: { action?: Action; resource?: string } = {},
): string {
  const base = home.length > 1 ? home.replace(/\/+$/, "") : home;
  if (dir === "home") return base;
  if (!isAllowedUnderHome(dir.under_home)) {
    const refusal = new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `invalid working directory under_home: ${JSON.stringify(dir.under_home)} is not a relative path under the guest home`,
    ).withAction(context.action ?? "exec");
    throw context.resource ? refusal.withResource(context.resource) : refusal;
  }
  return base === "/" ? `/${dir.under_home}` : `${base}/${dir.under_home}`;
}

export interface GuestRunCommandOptions {
  /** Shell expression for the guest home, expanded inside double quotes (default `${HOME:-.}`). */
  home?: string;
  /** False to skip the `cd` for a run in the home directory, when the exec already starts there. */
  cdHome?: boolean;
  /** Action a refused `under_home` is reported against (default `exec`). */
  action?: Action;
}

/**
 * Builds the guest shell line for a run: `cd` into its working directory, then the quoted argv
 * behind `env K='v' ...`. Refuses an `under_home` that {@link isAllowedUnderHome} rejects before
 * anything is sent, so the path needs no quoting of its own inside the double-quoted `cd`.
 */
export function buildGuestRunCommand(
  request: Pick<RunRequest, "machine" | "argv" | "dir" | "env">,
  options: GuestRunCommandOptions = {},
): string {
  const workdir = resolveGuestWorkdir(request.dir, options.home ?? "${HOME:-.}", {
    action: options.action ?? "exec",
    resource: request.machine,
  });
  const env = Object.entries(request.env ?? {});
  const envPrefix = env.length > 0 ? `env ${env.map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ")} ` : "";
  const command = `${envPrefix}${request.argv.map(shellQuote).join(" ")}`;
  return request.dir === "home" && options.cdHome === false ? command : `cd "${workdir}" && ${command}`;
}

/** Sleeps for `ms` milliseconds unless `signal` aborts first. */
export async function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
  }
  if (ms <= 0) return;
  await new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason instanceof Error ? signal.reason : new Error("aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** Prefixes a provider-native capture/snapshot ID with its owning Forge instance ID. */
export function scopeCapture(instance: string, name: string): string {
  return `${instance}::${name}`;
}

/**
 * Unwraps an instance-scoped capture ID (`<instance>::<raw>`).
 * Returns `undefined` when the capture belongs to a different instance or is empty;
 * preserves unscoped legacy capture IDs unchanged.
 */
export function unscopeCapture(instance: string, raw: string): string | undefined {
  if (!raw) return undefined;
  const idx = raw.indexOf("::");
  if (idx >= 0) {
    const owner = raw.slice(0, idx);
    if (owner !== instance) return undefined;
    const inner = raw.slice(idx + 2);
    return inner.length > 0 ? inner : undefined;
  }
  return raw;
}

/**
 * Like `unscopeCapture`, but throws a typed `SW_PROVIDER_TARGET_ABSENT` refusal
 * when the capture belongs to another instance or is empty.
 */
export function unscopeCaptureOrRefuse(
  instance: string,
  raw: string,
  action: "restore" | "retire",
): string {
  const unscoped = unscopeCapture(instance, raw);
  if (unscoped === undefined) {
    throw new Refusal(
      Reason.SW_PROVIDER_TARGET_ABSENT,
      `instance ${instance} holds no capture ${raw}`,
    )
      .withAction(action)
      .withResource(raw);
  }
  return unscoped;
}

export interface BenchmarkSummaryRecord {
  timestamp?: string;
  bootP50Ms?: number;
  execRttP50Ms?: number;
  coldLoadMs?: number;
  warmLoadMs?: number;
  httpProtocol?: string;
  pass?: boolean;
}

export interface ReadBenchmarkNoteOptions {
  /** Explicit JSONL file path overriding default search locations. */
  overridePath?: string;
  /** Provider kind fallback filename stem (e.g. `"boat"`, `"exe"`, `"vercel"`). */
  kind?: string;
  /** Override base directory containing `<instance>.jsonl` files (defaults to `~/.local/state/somewhere/benchmarks`). */
  baseDir?: string;
}

/** Formats one compact observed-performance note from a benchmark JSONL record. */
export function formatBenchmarkNote(record: unknown): string | undefined {
  if (!record || typeof record !== "object") return undefined;
  const r = record as BenchmarkSummaryRecord;
  const parts: string[] = [];
  if (typeof r.bootP50Ms === "number" && r.bootP50Ms > 0) {
    parts.push(`boot ${(r.bootP50Ms / 1000).toFixed(1)}s`);
  }
  if (typeof r.execRttP50Ms === "number" && r.execRttP50Ms > 0) {
    parts.push(`exec ${Math.round(r.execRttP50Ms)}ms`);
  }
  if (typeof r.coldLoadMs === "number" && r.coldLoadMs > 0) {
    const proto = r.httpProtocol ? `${r.httpProtocol} ` : "";
    const warm =
      typeof r.warmLoadMs === "number" && r.warmLoadMs > 0
        ? ` / warm ${(r.warmLoadMs / 1000).toFixed(2)}s`
        : "";
    parts.push(`${proto}cold ${(r.coldLoadMs / 1000).toFixed(2)}s${warm}`);
  }
  if (parts.length === 0) return undefined;
  const date = typeof r.timestamp === "string" ? r.timestamp.slice(0, 10) : "recent";
  return `bench ${date}: ${parts.join(", ")}`;
}

function slugifyBenchmarkStem(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

/**
 * Reads the newest formatted benchmark note for a provider instance from local JSONL
 * telemetry files (best-effort; never throws on missing or malformed files).
 */
export function readBenchmarkNote(
  instanceId: string,
  overrideOrOptions?: string | ReadBenchmarkNoteOptions,
): string | undefined {
  const opts: ReadBenchmarkNoteOptions =
    typeof overrideOrOptions === "string"
      ? { overridePath: overrideOrOptions }
      : (overrideOrOptions ?? {});

  const candidates: string[] = [];
  if (opts.overridePath) {
    candidates.push(opts.overridePath);
  } else {
    let baseDir = opts.baseDir;
    if (!baseDir) {
      try {
        baseDir = join(homedir(), ".local", "state", "somewhere", "benchmarks");
      } catch {
        return undefined;
      }
    }
    const pushUnique = (stem: string | undefined) => {
      if (!stem) return;
      const full = join(baseDir!, `${stem}.jsonl`);
      if (!candidates.includes(full)) candidates.push(full);
    };
    pushUnique(instanceId.trim());
    pushUnique(slugifyBenchmarkStem(instanceId));
    if (opts.kind) {
      pushUnique(slugifyBenchmarkStem(opts.kind));
    }
  }

  for (const filePath of candidates) {
    try {
      const raw = readFileSync(filePath, "utf8").trim();
      if (!raw) continue;
      const lines = raw.split("\n").filter((l) => l.trim().length > 0);
      for (let i = lines.length - 1; i >= 0; i--) {
        try {
          const parsed = JSON.parse(lines[i]!) as unknown;
          const note = formatBenchmarkNote(parsed);
          if (note) return note;
        } catch {
          // Skip malformed lines and keep scanning backward.
        }
      }
    } catch {
      // Optional local telemetry file.
    }
  }

  return undefined;
}

export type OperationStateResult<TOp = unknown> =
  | { found: true; source: "endpoint"; operation: TOp }
  | { found: true; source: "inventory"; resource: Resource }
  | { found: false; source: "endpoint" | "inventory"; revision?: number };

export interface FetchOperationHttpOptions<TOp = unknown> {
  net: Pick<Net, "http">;
  destination: string;
  /** Relative path to GET (e.g. `/operations/${encodeURIComponent(key)}`). */
  path: string;
  /**
   * Set to `false` to skip speculative `/operations/:key` HTTP lookups (for cloud providers
   * whose real upstream API has no `/operations` endpoint). Defaults to `true`.
   */
  enabled?: boolean;
  headers?: Array<[string, string]> | Record<string, string>;
  /** Extra HTTP status codes treated as not-found besides 404 (e.g. `[403]`). */
  notFoundStatuses?: readonly number[];
  /** Custom refusal message when the upstream responds with HTTP 401. */
  unauthorizedMessage?: string;
  /** Optional parser for HTTP 200 bodies (defaults to `res.json<TOp>()`). */
  parseOperation?: (res: HttpResponse) => TOp;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface OperationsLedgerOptions {
  /** Explicitly opt in to speculative `/operations/:key` lookups (and mock `preserveId` hints). */
  enableOperationsLedger?: boolean;
  /** Explicitly opt out of speculative `/operations/:key` lookups; takes precedence over opt-in and loopback. */
  disableOperationsLedger?: boolean;
}

/**
 * Formats a hostname or IP literal for URL construction, bracketing bare IPv6 literals.
 */
export function formatUrlHost(host: string): string {
  const trimmed = host.trim();
  if (trimmed.includes(":") && !trimmed.startsWith("[")) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

/**
 * True when `rawUrl` targets a loopback address (`127.0.0.0/8`, `localhost`, `*.localhost`, or `::1`).
 */
export function isLoopbackUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (host === "localhost" || host === "::1" || host.endsWith(".localhost")) {
      return true;
    }
    if (/^127(?:\.\d{1,3}){3}$/.test(host)) {
      return host.split(".").every((octet) => Number(octet) <= 255);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Decides whether a cloud provider without a native upstream `/operations/:key` endpoint should
 * issue synthetic operation-ledger probes (and send mock-only `preserveId` hints):
 *
 * 1. `options.disableOperationsLedger === true` -> `false`
 * 2. `typeof options.enableOperationsLedger === "boolean"` -> that value
 * 3. `SW_PROVIDER_OPERATIONS_LEDGER` env (`"1"`/`"true"` -> `true`, `"0"`/`"false"` -> `false`)
 * 4. `isLoopbackUrl(baseUrl)` -> `true` for local mock/`sw-conform` servers, `false` in production.
 */
export function shouldUseOperationsLedger(
  baseUrl: string | undefined,
  options?: OperationsLedgerOptions,
  env: Record<string, string | undefined> = process.env,
): boolean {
  if (options?.disableOperationsLedger === true) return false;
  if (typeof options?.enableOperationsLedger === "boolean") return options.enableOperationsLedger;
  const rawEnv = env.SW_PROVIDER_OPERATIONS_LEDGER?.trim().toLowerCase();
  if (rawEnv === "1" || rawEnv === "true") return true;
  if (rawEnv === "0" || rawEnv === "false") return false;
  return isLoopbackUrl(baseUrl);
}

export interface FetchOperationInventoryOptions {
  instance: Pick<ComputeInstance, "list">;
  instanceId: string;
  clock?: Clock;
  /** Optional machine name hint to try a filtered inventory query first. */
  name?: string;
  /** Optional custom attempt matcher (defaults to `resource.metadata["sw.attempt"] === key`). */
  matchAttempt?: (resource: Resource, attemptKey: string) => boolean;
  signal?: AbortSignal;
}

export interface FetchOperationStateOptions<TOp = unknown> {
  /** Native `/operations` HTTP endpoint lookup (used when provided). */
  http?: FetchOperationHttpOptions<TOp>;
  /** Inventory fallback lookup matching `forge.attempt` (for providers without `/operations`). */
  inventory?: FetchOperationInventoryOptions;
  /** When both `http` and `inventory` are supplied, fall back to inventory on HTTP not-found (default `false`). */
  fallbackToInventory?: boolean;
}

const DEFAULT_CLOCK: Clock = {
  now: () => new Date(),
  isManual: () => false,
};

function parseRevisionFromBody(res: HttpResponse): number | undefined {
  try {
    const body = res.json<{ revision?: unknown }>();
    return typeof body.revision === "number" ? body.revision : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Shared idempotent pre-flight lookup helper for both providers with native `/operations`
 * HTTP endpoints and stateless providers that match `forge.attempt` via `inventory()`.
 */
export async function fetchOperationState<TOp = unknown>(
  key: string,
  options: FetchOperationStateOptions<TOp>,
): Promise<OperationStateResult<TOp>> {
  let httpRevision: number | undefined;

  if (options.http) {
    const h = options.http;
    if (h.enabled === false) {
      if (!options.inventory || !options.fallbackToInventory) {
        return { found: false, source: "endpoint" };
      }
    } else {
      const res = await h.net.http(h.destination, {
        method: "GET",
        path: h.path,
        headers: h.headers,
        signal: h.signal,
        timeoutMs: h.timeoutMs,
      });
      if (res.status === 401) {
        throw new Refusal(
          Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
          h.unauthorizedMessage ?? `${h.destination} rejected credentials (HTTP 401)`,
        );
      }
      if (res.status === 200) {
        const operation = h.parseOperation ? h.parseOperation(res) : res.json<TOp>();
        return { found: true, source: "endpoint", operation };
      }
      const notFound = res.status === 404 || Boolean(h.notFoundStatuses?.includes(res.status));
      if (notFound) {
        httpRevision = parseRevisionFromBody(res);
        if (!options.inventory || !options.fallbackToInventory) {
          return { found: false, source: "endpoint", revision: httpRevision };
        }
      } else {
        throw new Error(`GET ${h.path} returned HTTP ${res.status}`);
      }
    }
  }

  if (options.inventory) {
    const inv = options.inventory;
    const readCtx = {
      instance: inv.instanceId,
      clock: inv.clock ?? DEFAULT_CLOCK,
      signal: inv.signal ?? new AbortController().signal,
    };
    let page = inv.name
      ? await inv.instance.list(readCtx, { names: [inv.name] })
      : await inv.instance.list(readCtx, { names: [] });
    if (inv.name && page.resources.length === 0) {
      page = await inv.instance.list(readCtx, { names: [] });
    }
    const matched = page.resources.find((r) => {
      if (readForgeMeta(r.metadata, SW_META_ATTEMPT) === key) return true;
      return inv.matchAttempt ? inv.matchAttempt(r, key) : false;
    });
    if (matched) {
      return { found: true, source: "inventory", resource: matched };
    }
    return { found: false, source: "inventory", revision: httpRevision };
  }

  throw new Error("fetchOperationState requires either http or inventory options");
}

export type PollStepResult<T> =
  | { readonly done: true; readonly value: T }
  | { readonly done: false };

export interface PollOperationOptions<T> {
  /** Human-readable operation description used in timeout errors. */
  readonly label?: string;
  /** Single poll probe returning `{ done: true, value }` or `{ done: false }`. */
  readonly check: (attempt: number) => Promise<PollStepResult<T>>;
  /** Total polling deadline in milliseconds (default 60_000). */
  readonly timeoutMs?: number;
  /** Initial sleep between polls in milliseconds (default 250). */
  readonly intervalMs?: number;
  /** Maximum sleep between polls when `backoff` is enabled (default 5_000). */
  readonly maxIntervalMs?: number;
  /** Enable full-jitter exponential backoff between poll attempts (default `false` -> fixed `intervalMs`). */
  readonly jitterBackoff?: boolean;
  /** Injectable RNG for deterministic tests when `jitterBackoff` is enabled. */
  readonly rng?: () => number;
  readonly signal?: AbortSignal;
}

/**
 * Shared non-distilled polling helper with deadline enforcement, `AbortSignal` cancellation,
 * and optional full-jitter exponential backoff.
 */
export async function pollOperation<T>(opts: PollOperationOptions<T>): Promise<T> {
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const intervalMs = opts.intervalMs ?? 250;
  const maxIntervalMs = opts.maxIntervalMs ?? 5_000;
  const deadline = Date.now() + timeoutMs;
  const rng = opts.rng ?? Math.random;

  for (let attempt = 0; ; attempt++) {
    if (opts.signal?.aborted) {
      throw opts.signal.reason instanceof Error
        ? opts.signal.reason
        : new ProviderFailure(Reason.SW_PROVIDER_FAILED, "polling was cancelled");
    }
    const step = await opts.check(attempt);
    if (step.done) return step.value;

    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new ProviderFailure(
        Reason.SW_PROVIDER_TIMEOUT,
        `${opts.label ?? "operation"} did not complete within ${timeoutMs}ms after ${attempt + 1} polls`,
      ).withHint("Check provider inventory or increase the poll timeout.");
    }

    const baseDelay = opts.jitterBackoff
      ? Math.floor(
          Math.min(1, Math.max(0, rng())) *
            Math.min(maxIntervalMs, intervalMs * 2 ** Math.min(attempt, 20)),
        )
      : intervalMs;
    await sleepAbortable(Math.min(remaining, Math.max(1, baseDelay)), opts.signal);
  }
}
