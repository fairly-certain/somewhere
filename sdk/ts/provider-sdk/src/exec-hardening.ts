/**
 * Exec hardening primitives shared by cloud compute providers.
 *
 * Lifted from the boat.dev provider (bulk exec concurrency, guest exec readiness,
 * verified stdin staging, detached draining) and the Daytona provider (name -> id +
 * labels cache with a direct `GET /{id}` fallback for eventually consistent lists).
 *
 * Every primitive is transport-agnostic: a provider passes a {@link GuestExec}
 * callback that runs one shell command in the guest over its own upstream wire
 * contract, so adopting a primitive never changes what a provider sends upstream
 * beyond the extra guest commands the primitive documents.
 */
import { createHash, randomBytes } from "node:crypto";
import { OutcomeUnknown, Reason, Refusal, requireExitStatus } from "./errors.ts";
import { shellQuote, sleepAbortable } from "./helpers.ts";
import { Ran, type Action, type MachineState, type RanResult, type RunOutputWriter } from "./types.ts";

/** Refusal reason for a provider-side or upstream exec concurrency / rate limit. */
export const SW_PROVIDER_RATE_LIMITED = "SW_PROVIDER_RATE_LIMITED";

export const DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL = 12;
export const DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX = 3;
export const DEFAULT_EXEC_SEMAPHORE_WAIT_MS = 30_000;
export const DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS = 15_000;
export const DEFAULT_GUEST_EXEC_READY_POLL_MS = 500;
export const DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS = 5;
export const DEFAULT_STAGE_STDIN_CHUNK_BYTES = 48 * 1024;
export const DEFAULT_STAGE_STDIN_CONCURRENCY = 2;
/** Longest wait between two polls of a detached command; the first waits are shorter. */
export const DEFAULT_DETACHED_POLL_INTERVAL_MS = 1500;
/** Wait before the second poll of a detached command. */
export const DETACHED_POLL_START_MS = 100;
/** Each wait is this many times the one before it, up to the interval. */
export const DETACHED_POLL_GROWTH = 1.5;
export const DEFAULT_DETACHED_READ_SLICE_BYTES = 64 * 1024;
export const DEFAULT_DETACHED_MAX_DRAIN_POLLS = 256;
export const DEFAULT_EVENTUAL_CONSISTENCY_CACHE_MAX_ENTRIES = 4096;
/** Guest directory staged stdin and detached job state live in by default. */
export const DEFAULT_GUEST_TMP_DIR = "/tmp";
/** The guest command {@link waitForExecReady} probes with by default. */
export const EXEC_READY_PROBE_COMMAND = "/bin/true";

function abortReason(signal: AbortSignal | undefined): Error {
  return signal?.reason instanceof Error ? signal.reason : new Error("aborted");
}

function guestTmpDir(tmpDir: string): string {
  if (!tmpDir.startsWith("/")) {
    throw new RangeError(`guest tmpDir must be an absolute path, got ${JSON.stringify(tmpDir)}`);
  }
  return tmpDir.replace(/\/+$/, "");
}

function requirePositiveInteger(value: number, what: string): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`${what} must be a positive integer, got ${value}`);
  }
  return value;
}

// ---------------------------------------------------------------------------
// AsyncSemaphore
// ---------------------------------------------------------------------------

export interface SemaphoreAcquireOptions {
  /** Longest time to queue for a permit. `0` (or less) fails at once when saturated. */
  timeoutMs?: number;
  /** Aborting rejects a queued acquire with the signal's reason and frees its queue slot. */
  signal?: AbortSignal;
  /** Builds the error thrown on a wait timeout; defaults to a plain `Error`. */
  onTimeout?: () => Error;
}

/**
 * Lightweight FIFO async semaphore with a bounded wait timeout and AbortSignal support.
 *
 * A released permit is handed directly to the oldest waiter, so a late arrival can
 * never overtake the queue. `acquire` resolves to a one-shot idempotent releaser, so
 * a permit is returned exactly once however often `finally` blocks call it.
 */
export class AsyncSemaphore {
  private inFlight = 0;
  private readonly waiters: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
    cleanup: () => void;
  }> = [];

  constructor(readonly limit: number) {
    requirePositiveInteger(limit, "AsyncSemaphore limit");
  }

  /** Permits currently held. */
  get active(): number {
    return this.inFlight;
  }

  /** Acquires currently waiting for a permit. */
  get queued(): number {
    return this.waiters.length;
  }

  isIdle(): boolean {
    return this.inFlight === 0 && this.waiters.length === 0;
  }

  async acquire(options?: SemaphoreAcquireOptions): Promise<() => void> {
    if (options?.signal?.aborted) {
      throw abortReason(options.signal);
    }
    if (this.inFlight < this.limit) {
      this.inFlight++;
      return this.makeReleaser();
    }
    const timeoutMs = options?.timeoutMs;
    if (timeoutMs !== undefined && timeoutMs <= 0) {
      throw options?.onTimeout?.() ?? new Error("semaphore acquire timed out");
    }

    await new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const onAbort = () => {
        removeWaiter();
        cleanup();
        reject(abortReason(options?.signal));
      };
      const cleanup = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        options?.signal?.removeEventListener("abort", onAbort);
      };
      const waiter = { resolve, reject, cleanup };
      const removeWaiter = () => {
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) this.waiters.splice(idx, 1);
      };

      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          removeWaiter();
          cleanup();
          reject(options?.onTimeout?.() ?? new Error(`semaphore acquire timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }
      options?.signal?.addEventListener("abort", onAbort, { once: true });
      this.waiters.push(waiter);
    });

    return this.makeReleaser();
  }

  /** Runs `fn` while holding one permit, releasing it however `fn` settles. */
  async run<T>(fn: () => Promise<T>, options?: SemaphoreAcquireOptions): Promise<T> {
    const release = await this.acquire(options);
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private makeReleaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiters.shift();
      if (next) {
        // Direct handoff: the permit passes to the oldest waiter without being freed.
        next.cleanup();
        next.resolve();
      } else {
        this.inFlight = Math.max(0, this.inFlight - 1);
      }
    };
  }
}

// ---------------------------------------------------------------------------
// ExecConcurrencyGuard
// ---------------------------------------------------------------------------

/** Builds the `SW_PROVIDER_RATE_LIMITED` refusal used for exec saturation and upstream 429s. */
export function rateLimitedRefusal(message: string, opts?: { action?: Action; resource?: string }): Refusal {
  const refusal = new Refusal(SW_PROVIDER_RATE_LIMITED, message).withAction(opts?.action ?? "exec");
  if (opts?.resource) refusal.withResource(opts.resource);
  return refusal;
}

export interface ExecConcurrencyGuardOptions {
  /** Human name of the upstream for refusal messages, e.g. `boat.dev`. */
  provider: string;
  /** Provider instance the global bound applies to, named in the global refusal. */
  instanceId?: string;
  /** In-flight guest execs allowed across the whole instance. */
  maxGlobal?: number;
  /** In-flight guest execs allowed against one sandbox. */
  maxPerSandbox?: number;
  /** Longest time one exec queues for both permits before `SW_PROVIDER_RATE_LIMITED`. */
  waitMs?: number;
}

export interface ExecPermitOptions {
  signal?: AbortSignal;
  /** Label for the sandbox in refusals (usually the machine name); defaults to the sandbox id. */
  resource?: string;
  action?: Action;
}

/**
 * Bounds guest exec concurrency per sandbox and across the provider instance.
 *
 * An exec takes its per-sandbox permit first and the global permit second, both
 * against one shared deadline, and fails with `SW_PROVIDER_RATE_LIMITED` rather than
 * queueing without bound. Wrap only the leaf upstream call: never hold a permit while
 * acquiring another for the same sandbox, or a bulk helper will starve itself.
 */
export class ExecConcurrencyGuard {
  readonly provider: string;
  readonly instanceId: string | undefined;
  readonly maxGlobal: number;
  readonly maxPerSandbox: number;
  readonly waitMs: number;
  private readonly global: AsyncSemaphore;
  private readonly perSandbox = new Map<string, AsyncSemaphore>();

  constructor(options: ExecConcurrencyGuardOptions) {
    this.provider = options.provider;
    this.instanceId = options.instanceId;
    this.maxGlobal = requirePositiveInteger(options.maxGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL, "maxGlobal");
    this.maxPerSandbox = requirePositiveInteger(
      options.maxPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      "maxPerSandbox",
    );
    const waitMs = options.waitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS;
    if (!Number.isFinite(waitMs) || waitMs < 0) {
      throw new RangeError(`waitMs must be a non-negative number, got ${waitMs}`);
    }
    this.waitMs = waitMs;
    this.global = new AsyncSemaphore(this.maxGlobal);
  }

  /** Execs in flight across the instance. */
  get globalActive(): number {
    return this.global.active;
  }

  /** Execs queued for the global permit. */
  get globalQueued(): number {
    return this.global.queued;
  }

  /** Execs in flight against one sandbox. */
  sandboxActive(sandboxId: string): number {
    return this.perSandbox.get(sandboxId)?.active ?? 0;
  }

  /**
   * Most execs one caller can have in flight against one sandbox: the smaller of the two
   * bounds. Cap fan-out (stdin chunk uploads) at this, or the surplus workers only queue on
   * the guard and can time out into `SW_PROVIDER_RATE_LIMITED` with nothing else running.
   */
  get maxParallelPerSandbox(): number {
    return Math.min(this.maxPerSandbox, this.maxGlobal);
  }

  /** Sandboxes with a live per-sandbox semaphore; idle ones are dropped. */
  get trackedSandboxes(): number {
    return this.perSandbox.size;
  }

  private semaphoreFor(sandboxId: string): AsyncSemaphore {
    let sem = this.perSandbox.get(sandboxId);
    if (!sem) {
      sem = new AsyncSemaphore(this.maxPerSandbox);
      this.perSandbox.set(sandboxId, sem);
    }
    return sem;
  }

  private prune(sandboxId: string, sem: AsyncSemaphore): void {
    if (sem.isIdle() && this.perSandbox.get(sandboxId) === sem) {
      this.perSandbox.delete(sandboxId);
    }
  }

  /** Takes both permits; the returned one-shot releaser gives them back. */
  async acquire(sandboxId: string, options?: ExecPermitOptions): Promise<() => void> {
    const resource = options?.resource ?? sandboxId;
    const action = options?.action ?? "exec";
    const signal = options?.signal;
    const deadline = Date.now() + this.waitMs;
    const sem = this.semaphoreFor(sandboxId);
    let releaseSandbox: (() => void) | undefined;
    let releaseGlobal: (() => void) | undefined;
    try {
      releaseSandbox = await sem.acquire({
        timeoutMs: Math.max(0, deadline - Date.now()),
        signal,
        onTimeout: () =>
          rateLimitedRefusal(
            `${this.provider} exec concurrency limit reached for ${resource} (${this.maxPerSandbox} in-flight per sandbox) after waiting ${this.waitMs}ms; retry once active commands finish or reduce parallel execs`,
            { action, resource },
          ),
      });
      releaseGlobal = await this.global.acquire({
        timeoutMs: Math.max(0, deadline - Date.now()),
        signal,
        onTimeout: () =>
          rateLimitedRefusal(
            `${this.provider} global exec concurrency limit reached (${this.maxGlobal} in-flight across instance ${this.instanceId ?? "unknown"}) after waiting ${this.waitMs}ms; retry once active commands finish or reduce parallel execs`,
            { action, resource },
          ),
      });
    } catch (err) {
      releaseSandbox?.();
      this.prune(sandboxId, sem);
      throw err;
    }
    const heldSandbox = releaseSandbox;
    const heldGlobal = releaseGlobal;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      heldGlobal();
      heldSandbox();
      this.prune(sandboxId, sem);
    };
  }

  /** Runs `fn` while holding both permits, releasing them however `fn` settles. */
  async run<T>(sandboxId: string, fn: () => Promise<T>, options?: ExecPermitOptions): Promise<T> {
    const release = await this.acquire(sandboxId, options);
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

// ---------------------------------------------------------------------------
// Guest exec callback
// ---------------------------------------------------------------------------

/** What one guest command did: it ran to an exit status, or the sandbox was not running. */
export type GuestExecResult =
  | { kind: "ran"; exitCode: number; stdout: string; stderr: string }
  | { kind: "not_running"; state: MachineState };

export interface GuestExecOptions {
  /**
   * Stable per-step suffix (`stdin-prep`, `exec-ready-0`, `poll-3`, ...). A provider
   * with idempotency keys derives the step key from it, e.g. `${cx.key}-${tag}`.
   */
  tag: string;
  /** Guest-side timeout for the command. */
  timeoutSeconds: number;
  /** Absent when the step must run even after the caller aborted (cleanup, kill). */
  signal?: AbortSignal;
  /** Transport timeout hint; set only by {@link waitForExecReady} to bound a probe. */
  httpTimeoutMs?: number;
  /**
   * Text for the command's standard input, sent beside the command and not inside it. Set only
   * by {@link stageStdinVerified} under `chunksOnStdin`, for providers whose exec call takes it.
   */
  stdin?: string;
}

/**
 * Runs one `/bin/sh` command in the guest. Implementations return `not_running`
 * when the upstream says the sandbox is not running and throw `Refusal` /
 * `OutcomeUnknown` for everything else.
 */
export type GuestExec = (command: string, options: GuestExecOptions) => Promise<GuestExecResult>;

/**
 * Writes `bytes` to an absolute guest path over the provider's own file API, and throws when it
 * did not. {@link stageStdinVerified} checks what was written, so an implementation need not.
 */
export type GuestUpload = (path: string, bytes: Uint8Array, signal?: AbortSignal) => Promise<void>;

// ---------------------------------------------------------------------------
// waitForExecReady
// ---------------------------------------------------------------------------

export interface WaitForExecReadyOptions {
  exec: GuestExec;
  /** Label for the sandbox in errors (usually the machine name). */
  resource: string;
  /** The verb being settled; names the `OutcomeUnknown` on failure. Default `start`. */
  action?: Action;
  signal?: AbortSignal;
  /** Total budget for the probe loop. */
  timeoutMs?: number;
  /** Delay before the second probe. */
  pollMs?: number;
  /** Multiplier applied to the delay after each failed probe; `1` keeps it fixed. */
  backoffFactor?: number;
  /** Ceiling for the backed-off delay. Defaults to `pollMs` times 8. */
  maxPollMs?: number;
  /** Guest-side timeout of one probe, shortened as the budget runs out. */
  probeTimeoutSeconds?: number;
  /** Probe command; must exit 0 when the guest exec channel works. */
  command?: string;
  /**
   * Whether a thrown error ends the wait at once instead of being retried. Defaults
   * to refusals that a retry cannot cure: expired credentials, an absent target and
   * an idempotency key conflict.
   */
  isFatal?: (err: unknown) => boolean;
}

export interface ExecReadyReport {
  /** Probes sent, including the successful one. */
  attempts: number;
  elapsedMs: number;
}

/**
 * The default {@link WaitForExecReadyOptions.isFatal}: refusals a retry cannot cure. Exported
 * so a provider can add its own permanent failures, e.g. `(e) => isFatalExecProbeError(e) || ...`.
 */
export function isFatalExecProbeError(err: unknown): boolean {
  return (
    err instanceof Refusal &&
    (err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED ||
      err.reason === Reason.SW_PROVIDER_TARGET_ABSENT ||
      err.reason === Reason.SW_PROVIDER_KEY_CONFLICT)
  );
}

/**
 * Probes the guest exec channel with a bounded `/bin/true` retry loop.
 *
 * A control plane can report `running` before the in-guest exec agent accepts
 * commands. Call this before reporting `state=running` from create, start or
 * restore, so the first real exec does not race the agent. It resolves once a
 * probe exits 0 and throws `OutcomeUnknown` when the budget runs out or the caller
 * aborts, because the machine exists but its readiness is unproven.
 */
export async function waitForExecReady(options: WaitForExecReadyOptions): Promise<ExecReadyReport> {
  const action = options.action ?? "start";
  const resource = options.resource;
  const signal = options.signal;
  const timeoutMs = options.timeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
  const basePollMs = Math.max(0, options.pollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS);
  const backoffFactor = Math.max(1, options.backoffFactor ?? 1);
  const maxPollMs = Math.max(basePollMs, options.maxPollMs ?? basePollMs * 8);
  const probeSeconds = Math.max(1, options.probeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS);
  const command = options.command ?? EXEC_READY_PROBE_COMMAND;
  const isFatal = options.isFatal ?? isFatalExecProbeError;

  const startedAt = Date.now();
  const deadline = startedAt + timeoutMs;
  let attempt = 0;
  let pollMs = basePollMs;
  let lastError = "guest exec channel did not answer";

  while (true) {
    if (signal?.aborted) {
      throw new OutcomeUnknown(action, `guest exec readiness probe aborted on ${resource}`);
    }
    const remainingMs = deadline - Date.now();
    const timeoutSeconds = Math.max(1, Math.min(probeSeconds, Math.ceil(Math.max(1_000, remainingMs) / 1000)));
    const httpTimeoutMs = Math.max(1_000, Math.min(timeoutSeconds * 1000 + 2_000, Math.max(1_000, remainingMs)));
    try {
      const res = await options.exec(command, {
        tag: `exec-ready-${attempt++}`,
        timeoutSeconds,
        signal,
        httpTimeoutMs,
      });
      if (res.kind === "ran" && res.exitCode === 0) {
        return { attempts: attempt, elapsedMs: Date.now() - startedAt };
      }
      if (res.kind === "not_running") {
        lastError = `sandbox exec not ready yet (state=${res.state.kind})`;
      } else {
        lastError = `${command} exited ${res.exitCode}${res.stderr.trim() ? `: ${res.stderr.trim()}` : ""}`;
      }
    } catch (err) {
      if (signal?.aborted) {
        throw new OutcomeUnknown(action, `guest exec readiness probe aborted on ${resource}`);
      }
      if (isFatal(err)) throw err;
      lastError = err instanceof Error ? err.message : String(err);
    }

    const leftMs = deadline - Date.now();
    if (leftMs <= 0) {
      throw new OutcomeUnknown(
        action,
        `guest exec channel on ${resource} did not become ready within ${Math.ceil(timeoutMs / 1000)}s after ${attempt} probe(s): ${lastError}`,
      );
    }
    await sleepAbortable(Math.min(pollMs, leftMs), signal).catch(() => {});
    pollMs = Math.min(maxPollMs, pollMs * backoffFactor);
  }
}

// ---------------------------------------------------------------------------
// Verified stdin staging
// ---------------------------------------------------------------------------

/** Lowercase hex SHA-256 of `bytes`. */
export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export interface StagedStdinPaths {
  /** The assembled stdin file. */
  remotePath: string;
  /** Directory the chunk parts are written to before assembly. */
  stagedDir: string;
}

/**
 * Derives guest paths for one staging attempt. The nonce keeps two attempts under
 * one idempotency key (a retry racing its predecessor) from sharing files.
 */
export function stagedStdinPaths(
  instanceId: string,
  key: string,
  nonce?: string,
  tmpDir: string = DEFAULT_GUEST_TMP_DIR,
): StagedStdinPaths {
  const salt = nonce ?? randomBytes(4).toString("hex");
  const keyHash = createHash("sha256").update(`${instanceId}\0${key}\0${salt}`).digest("hex").slice(0, 16);
  const remotePath = `${guestTmpDir(tmpDir)}/forge-stdin-${keyHash}`;
  return { remotePath, stagedDir: `${remotePath}.d` };
}

/**
 * File name of one staged chunk. Names are zero-padded to one width (at least six digits):
 * the guest assembles parts in `LC_ALL=C` glob order, which is numeric order only while
 * every name has the same length.
 */
export function stagedPartName(part: number, partCount: number): string {
  const digits = Math.max(6, String(Math.max(0, partCount - 1)).length);
  return `p${String(part).padStart(digits, "0")}`;
}

export interface StagedFileExpectation {
  /** Guest path of the staged file. */
  remotePath: string;
  expectedBytes: number;
  /** Lowercase hex SHA-256 the file must have. */
  expectedSha256: string;
  /** Prefix of guest-side diagnostics, e.g. `forge-boat`. */
  label: string;
  /**
   * Directory of `p<part>` chunk files. When set the command first concatenates
   * them (in `LC_ALL=C` glob order) into `remotePath`, and removes the directory
   * afterwards whatever the verdict.
   */
  stagedDir?: string;
  /** Tighten `remotePath` to `0600` before reading it (guards against unlink+rename uploads). */
  ownerOnly?: boolean;
}

function assertSha256Hex(value: string): void {
  if (!/^[0-9a-f]{64}$/.test(value)) {
    throw new RangeError(`expected a lowercase 64-hex SHA-256 digest, got ${JSON.stringify(value)}`);
  }
}

function assertByteCount(value: number): void {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`expected a non-negative integer byte count, got ${value}`);
  }
}

function assertShellSafeLabel(label: string): void {
  if (!/^[A-Za-z0-9._-]+$/.test(label)) {
    throw new RangeError(`label must match [A-Za-z0-9._-]+, got ${JSON.stringify(label)}`);
  }
}

/**
 * Builds the guest command that checks a staged file's size (`wc -c`) and SHA-256
 * (`sha256sum`, else `shasum -a 256`), and deletes it on a mismatch.
 *
 * Exit status: 0 with `BYTES=<n>` and `SHA=<hex>` on stdout when the file matches,
 * 125 on a mismatch (file removed), 127 when the guest has neither digest tool
 * (file removed).
 */
export function buildStagedFileVerifyCommand(expect: StagedFileExpectation): string {
  assertSha256Hex(expect.expectedSha256);
  assertByteCount(expect.expectedBytes);
  assertShellSafeLabel(expect.label);
  const dir = expect.stagedDir === undefined ? undefined : shellQuote(expect.stagedDir);
  const discard = dir === undefined ? `rm -f "$t"` : `rm -rf ${dir} "$t"`;
  return (
    `t=${shellQuote(expect.remotePath)}; ` +
    (dir === undefined ? "" : `LC_ALL=C cat ${dir}/p* > "$t" || exit $?; `) +
    (expect.ownerOnly ? `chmod 600 "$t" || exit $?; ` : "") +
    `sz=$(wc -c < "$t" | tr -d ' \\t\\r\\n'); ` +
    `if command -v sha256sum >/dev/null 2>&1; then sha=$(sha256sum "$t" | awk '{print $1}'); ` +
    `elif command -v shasum >/dev/null 2>&1; then sha=$(shasum -a 256 "$t" | awk '{print $1}'); ` +
    `else ${discard}; echo "${expect.label}: neither sha256sum nor shasum available" >&2; exit 127; fi; ` +
    `if [ "$sz" != '${expect.expectedBytes}' ] || [ "$sha" != '${expect.expectedSha256}' ]; then ` +
    `${discard}; ` +
    `echo "${expect.label}: staged stdin integrity mismatch: bytes=$sz (expected ${expect.expectedBytes}), sha256=$sha (expected ${expect.expectedSha256})" >&2; ` +
    `exit 125; fi; ` +
    (dir === undefined ? "" : `rm -rf ${dir}; `) +
    `printf 'BYTES=%s\\nSHA=%s\\n' "$sz" "$sha"`
  );
}

/** Reads the `BYTES=` / `SHA=` lines printed by {@link buildStagedFileVerifyCommand}. */
export function parseStagedFileVerification(stdout: string): { bytes?: number; sha256?: string } {
  let bytes: number | undefined;
  let sha256: string | undefined;
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.startsWith("BYTES=")) {
      const raw = trimmed.slice(6).trim();
      if (/^\d+$/.test(raw)) bytes = Number.parseInt(raw, 10);
    } else if (trimmed.startsWith("SHA=")) {
      sha256 = trimmed.slice(4).trim().toLowerCase();
    }
  }
  return { bytes, sha256 };
}

export interface VerifyStagedFileOptions extends StagedFileExpectation {
  exec: GuestExec;
  /** Label for the sandbox in errors (usually the machine name). */
  resource: string;
  signal?: AbortSignal;
  /** Step tag for the verify command. Default `stdin-cat`. */
  tag?: string;
  timeoutSeconds?: number;
}

export type StagedFileVerdict =
  | { kind: "verified"; bytes: number; sha256: string }
  | { kind: "not_running"; state: MachineState };

/**
 * Verifies a staged file in the guest and refuses with `SW_PROVIDER_FAILED` when
 * its size or digest differs, so a truncated or corrupted upload never reaches
 * the command's stdin. The guest command removes the file itself on a mismatch;
 * the host re-checks the reported values rather than trusting the exit status alone.
 */
export async function verifyStagedFile(options: VerifyStagedFileOptions): Promise<StagedFileVerdict> {
  const ran = await options.exec(buildStagedFileVerifyCommand(options), {
    tag: options.tag ?? "stdin-cat",
    timeoutSeconds: options.timeoutSeconds ?? 60,
    signal: options.signal,
  });
  if (ran.kind === "not_running") return ran;
  if (ran.exitCode !== 0) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `failed to assemble and verify staged stdin on ${options.resource} (exit ${ran.exitCode}): ${ran.stderr.trim() || "unknown error"}`,
    )
      .withAction("exec")
      .withResource(options.resource);
  }
  const got = parseStagedFileVerification(ran.stdout);
  if (got.bytes !== options.expectedBytes || got.sha256 !== options.expectedSha256) {
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      `staged stdin verification mismatch on ${options.resource}: got ${got.bytes ?? "missing"} bytes / sha256=${got.sha256 ?? "missing"}, expected ${options.expectedBytes} bytes / sha256=${options.expectedSha256}`,
    )
      .withAction("exec")
      .withResource(options.resource);
  }
  return { kind: "verified", bytes: got.bytes, sha256: got.sha256 };
}

export interface StageStdinVerifiedOptions {
  exec: GuestExec;
  stdin: Uint8Array;
  /** Provider instance id; salts the guest paths. */
  instanceId: string;
  /** Idempotency key of the run; salts the guest paths. */
  key: string;
  /** Label for the sandbox in errors (usually the machine name). */
  resource: string;
  /** Prefix of guest-side diagnostics, e.g. `forge-boat`. */
  label: string;
  signal?: AbortSignal;
  /** Raw bytes per chunk before base64. */
  chunkBytes?: number;
  /** Chunk uploads in flight at once. Keep at or below the per-sandbox exec bound. */
  concurrency?: number;
  /**
   * Sends each chunk as the upload command's standard input ({@link GuestExecOptions.stdin})
   * instead of as text inside the command. A command is one guest argument, which Linux caps at
   * 128 KiB, so this is what lets a chunk be megabytes. The `exec` given must honour `stdin`.
   */
  chunksOnStdin?: boolean;
  /**
   * The provider's own file API. One request then carries all of the stdin, where chunks in
   * commands of 32 KiB take tens of execs a megabyte. When it fails, the chunks are sent instead.
   */
  upload?: GuestUpload;
  /** Fixes the path nonce; for tests. */
  nonce?: string;
  /** Absolute guest directory to stage under. Default `/tmp`. */
  tmpDir?: string;
}

export type StagedStdin =
  | { kind: "staged"; remotePath: string; digest: string; bytes: number }
  | { kind: "not_running"; state: MachineState };

/**
 * Stages large stdin in the guest and verifies the result with {@link verifyStagedFile}. It goes
 * in one request over `upload` when the provider has one, else as base64 chunks that are
 * assembled in the guest. On any failure the staged directory and
 * file are removed (best effort, without the caller's signal) before the error
 * propagates.
 *
 * Step tags: `stdin-file` before an upload and `stdin-check` after it; `stdin-prep`, `stdin-<part>`, `stdin-cat`,
 * `stdin-clean` for chunks.
 * Feed the staged file to the command with {@link buildStagedStdinRunCommand}.
 */
export async function stageStdinVerified(options: StageStdinVerifiedOptions): Promise<StagedStdin> {
  const { exec, stdin, resource, signal } = options;
  const chunkBytes = requirePositiveInteger(options.chunkBytes ?? DEFAULT_STAGE_STDIN_CHUNK_BYTES, "chunkBytes");
  const concurrency = requirePositiveInteger(options.concurrency ?? DEFAULT_STAGE_STDIN_CONCURRENCY, "concurrency");
  assertShellSafeLabel(options.label);
  const { remotePath, stagedDir } = stagedStdinPaths(options.instanceId, options.key, options.nonce, options.tmpDir);
  const digest = sha256Hex(stdin);

  // A name of its own: an upload that is given up on may still arrive, and must not touch the
  // file the chunks are assembled into.
  const uploadPath = `${remotePath}.up`;
  if (options.upload) {
    let uploadTouched = false;
    try {
      // The file is made first, for its owner alone: a file API may store what it makes readable
      // to every user of the guest.
      const made = await exec(`umask 077; : > ${shellQuote(uploadPath)}`, { tag: "stdin-file", timeoutSeconds: 15, signal });
      if (made.kind === "not_running") return made;
      if (made.exitCode !== 0) throw new Error(`cannot make ${uploadPath}: ${made.stderr.trim()}`);
      uploadTouched = true;
      await options.upload(uploadPath, stdin, signal);
      const verdict = await verifyStagedFile({
        exec,
        resource,
        signal,
        remotePath: uploadPath,
        expectedBytes: stdin.byteLength,
        expectedSha256: digest,
        label: options.label,
        tag: "stdin-check",
        ownerOnly: true,
      });
      if (verdict.kind === "not_running") return verdict;
      return { kind: "staged", remotePath: uploadPath, digest, bytes: stdin.byteLength };
    } catch (err) {
      // Tens of chunks would only meet the same refusal.
      const refused =
        err instanceof Refusal &&
        (err.reason === SW_PROVIDER_RATE_LIMITED ||
          err.reason === Reason.SW_PROVIDER_TARGET_ABSENT ||
          err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
      if (signal?.aborted || refused) {
        if (uploadTouched) {
          await exec(`rm -f ${shellQuote(uploadPath)}`, { tag: "stdin-clean", timeoutSeconds: 15 }).catch(() => {});
        }
        throw err;
      }
      // Chunks need nothing but exec, and say what is wrong when that fails too.
    }
  }

  // Empty stdin still stages one (empty) part, so the assembly glob always matches a file.
  const partCount = Math.max(1, Math.ceil(stdin.byteLength / chunkBytes));
  const chunks: Array<{ part: number; partPath: string; b64: string }> = [];
  for (let part = 0; part < partCount; part++) {
    const offset = part * chunkBytes;
    const slice = stdin.subarray(offset, Math.min(stdin.byteLength, offset + chunkBytes));
    chunks.push({
      part,
      partPath: `${stagedDir}/${stagedPartName(part, partCount)}`,
      b64: Buffer.from(slice).toString("base64"),
    });
  }

  const prep = await exec(
    `rm -rf ${shellQuote(stagedDir)} ${shellQuote(remotePath)}${options.upload ? ` ${shellQuote(uploadPath)}` : ""} && mkdir -p ${shellQuote(stagedDir)}`,
    { tag: "stdin-prep", timeoutSeconds: 30, signal },
  );
  if (prep.kind === "not_running") return prep;
  if (prep.exitCode !== 0) {
    throw new OutcomeUnknown(
      "exec",
      `failed to prepare stdin staging dir on ${resource} (exit ${prep.exitCode}): ${prep.stderr.trim()}`,
    );
  }

  try {
    let next = 0;
    let notRunning: { kind: "not_running"; state: MachineState } | undefined;
    // The first failure stops every worker from taking another chunk.
    let failure: { error: unknown } | undefined;
    const uploadChunks = async (): Promise<void> => {
      while (true) {
        if (notRunning || failure) return;
        if (signal?.aborted) {
          throw new OutcomeUnknown("exec", `stdin staging aborted on ${resource}`);
        }
        const cur = next++;
        if (cur >= chunks.length) return;
        const item = chunks[cur]!;
        const decode = `base64 -d > ${shellQuote(item.partPath)}`;
        const upload = { tag: `stdin-${item.part}`, timeoutSeconds: 60, signal };
        const res = options.chunksOnStdin
          ? await exec(decode, { ...upload, stdin: item.b64 })
          : await exec(`printf '%s' '${item.b64}' | ${decode}`, upload);
        if (res.kind === "not_running") {
          notRunning = res;
          return;
        }
        if (res.exitCode !== 0) {
          throw new OutcomeUnknown(
            "exec",
            `failed to stage stdin chunk ${item.part} on ${resource} (exit ${res.exitCode}): ${res.stderr.trim()}`,
          );
        }
      }
    };
    // Wait for every worker to settle, not just the first to fail: cleanup must not run while a
    // sibling still has an upload in flight, or it would write into the removed directory.
    await Promise.all(
      Array.from({ length: Math.min(concurrency, chunks.length) }, () =>
        uploadChunks().catch((error: unknown) => {
          failure ??= { error };
        }),
      ),
    );
    if (failure) throw failure.error;
    if (notRunning) return notRunning;

    const verdict = await verifyStagedFile({
      exec,
      resource,
      signal,
      remotePath,
      stagedDir,
      expectedBytes: stdin.byteLength,
      expectedSha256: digest,
      label: options.label,
    });
    if (verdict.kind === "not_running") return verdict;
  } catch (err) {
    await exec(`rm -rf ${shellQuote(stagedDir)} ${shellQuote(remotePath)}`, {
      tag: "stdin-clean",
      timeoutSeconds: 15,
    }).catch(() => {});
    throw err;
  }
  return { kind: "staged", remotePath, digest, bytes: stdin.byteLength };
}

export interface StagedStdinRunCommandOptions {
  /** Guest path of the verified staged file. */
  remotePath: string;
  /** Lowercase hex SHA-256 the file had when staged. */
  sha256: string;
  /** The shell command to feed the file to on stdin. */
  command: string;
  /** Prefix of guest-side diagnostics, e.g. `forge-boat`. */
  label: string;
  /** Text after the label on a mismatch. Default `staged stdin checksum mismatch`. */
  mismatchText?: string;
}

/**
 * Wraps `command` so it reads the staged file on stdin. The wrapper re-checks the
 * digest at run time (exit 125 and removal on a mismatch), since the file sat in
 * `/tmp` between staging and running, and removes the file once the command exits.
 */
export function buildStagedStdinRunCommand(options: StagedStdinRunCommandOptions): string {
  assertSha256Hex(options.sha256);
  assertShellSafeLabel(options.label);
  const text = options.mismatchText ?? "staged stdin checksum mismatch";
  if (!/^[A-Za-z0-9 ._-]+$/.test(text)) {
    throw new RangeError(`mismatchText must match [A-Za-z0-9 ._-]+, got ${JSON.stringify(text)}`);
  }
  return (
    `t=${shellQuote(options.remotePath)}; ` +
    `if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$t" | awk '{print $1}'); ` +
    `else got=$(shasum -a 256 "$t" | awk '{print $1}'); fi; ` +
    `if [ "$got" != '${options.sha256}' ]; then rm -f "$t"; echo "${options.label}: ${text}" >&2; exit 125; fi; ` +
    // `( command` and a newline before `)`: a command starting with `(` (such as
    // `buildStagedScriptRunCommand`) must not make `((` in bash, one ending in a `#` comment
    // must not swallow `)`, and an inline `exit` must not skip `rm -f "$t"`.
    `( ${options.command}\n) < "$t"; rc=$?; rm -f "$t"; exit $rc`
  );
}

export interface StagedScriptRunCommandOptions {
  /** Guest path of the verified staged script. */
  remotePath: string;
  /** Lowercase hex SHA-256 the script had when staged. */
  sha256: string;
  /** Prefix of guest-side diagnostics, e.g. `forge-boat`. */
  label: string;
}

/**
 * Builds the short command that runs a shell command staged as a file, for a command too
 * large to send in one request. Stage the command text with {@link stageStdinVerified}.
 *
 * The launcher re-checks the digest (exit 125 and removal on a mismatch), reads the script,
 * removes the file and then `eval`s the text, so no file is left behind however the command
 * ends. It runs in a subshell of the shell that would have run the command inline: the
 * command behaves the same, and neither its `exit` nor the launcher's ends a wrapper around
 * it (such as {@link buildStagedStdinRunCommand}) before that wrapper's own cleanup.
 *
 * The text is run byte for byte: a sentinel keeps the trailing newlines `$(...)` would strip,
 * and a leading space keeps a text that starts with `-` from being read as an `eval` option.
 * The launcher starts with `(`. A caller that puts it in a subshell of its own must write
 * `( launcher )`, with the space: bash reads `((` as the start of an arithmetic command.
 */
export function buildStagedScriptRunCommand(options: StagedScriptRunCommandOptions): string {
  assertSha256Hex(options.sha256);
  assertShellSafeLabel(options.label);
  return (
    `(__sw_t=${shellQuote(options.remotePath)}; ` +
    `if command -v sha256sum >/dev/null 2>&1; then __sw_got=$(sha256sum "$__sw_t" | awk '{print $1}'); ` +
    `else __sw_got=$(shasum -a 256 "$__sw_t" | awk '{print $1}'); fi; ` +
    `if [ "$__sw_got" != '${options.sha256}' ]; then rm -f "$__sw_t"; echo "${options.label}: staged command checksum mismatch" >&2; exit 125; fi; ` +
    `__sw_c=$(cat "$__sw_t" && printf x) || { rm -f "$__sw_t"; echo "${options.label}: staged command unreadable" >&2; exit 125; }; ` +
    `rm -f "$__sw_t"; eval " \${__sw_c%x}")`
  );
}

// ---------------------------------------------------------------------------
// Detached exec with output draining
// ---------------------------------------------------------------------------

export interface RunDetachedWithDrainOptions {
  exec: GuestExec;
  /** The shell command to run detached. */
  command: string;
  /** Provider instance id; salts the guest job directory. */
  instanceId: string;
  /** Idempotency key of the run; salts the guest job directory. */
  key: string;
  /** Label for the sandbox in errors (usually the machine name). */
  resource: string;
  /** Wall-clock budget of the command. */
  timeoutMs: number;
  output: RunOutputWriter;
  signal?: AbortSignal;
  /** Extra guest files removed with the job directory (a staged stdin file). */
  cleanupPaths?: readonly string[];
  /**
   * Longest wait between two polls. The waits start at {@link DETACHED_POLL_START_MS} and grow
   * to it, so a short command ends soon after it is done and a long one costs few polls.
   */
  pollIntervalMs?: number;
  /** Bytes of each stream read per poll. */
  readSliceBytes?: number;
  /** Ceiling on the extra polls that drain output after the command exits. */
  maxDrainPolls?: number;
  /** Names the exit status source in errors. Default `detached exec`. */
  exitContext?: string;
  /** Fixes the job directory nonce; for tests. */
  nonce?: string;
  /** Absolute guest directory the job directory is created under. Default `/tmp`. */
  tmpDir?: string;
}

function detachedJobDir(keyHash: string, tmpDir: string = DEFAULT_GUEST_TMP_DIR): string {
  return `${guestTmpDir(tmpDir)}/forge-job-${keyHash}`;
}

/** The launch step of {@link runDetachedWithDrain}; `qDir` is the shell-quoted job directory. */
function buildDetachedLaunchCommand(qDir: string, command: string): string {
  // The runner records its own pid with an atomic rename. A plain `>pid` redirect truncates
  // the file first, and a poll that read it in that window saw an empty pid, failed
  // `kill -0 ""` and reported a live job as dead.
  // `( command` and a newline before `)`: a command that itself starts with `(` must not make
  // `((`, which bash reads as arithmetic, and one that ends in a comment must not swallow `)`.
  const runnerScript = `printf '%s' "$$" >${qDir}/pid.tmp && mv ${qDir}/pid.tmp ${qDir}/pid; set +e; ( ${command}\n) >${qDir}/out 2>${qDir}/err; rc=$?; printf '%s' "$rc" >${qDir}/rc.tmp && mv ${qDir}/rc.tmp ${qDir}/rc`;
  // The runner is written to a file once, by the `printf` builtin, and run from there. It was
  // once passed as a `sh -c` argument in both setsid branches, so the launch carried the
  // command twice: a command over about 64 KiB then overflowed the 128 KiB Linux allows one
  // exec argument, on a provider that runs the launch itself as a single `sh -c` argument.
  //
  // The runner must start in its own process group (`PGID == PID`) so `kill -SIG -"$p"` on
  // timeout, abort or death reaches the entire command tree rather than killing only the outer
  // runner shell and leaving its children running without SIGTERM. macOS and some minimal
  // environments lack `setsid(1)`, so fall back through `perl -MPOSIX` (always present on
  // macOS without Xcode CLT), `python3`, and shell job control (`set -m`, which puts `&` in
  // its own process group under bash even without a controlling tty).
  return (
    `set -e; rm -rf ${qDir}; mkdir -p ${qDir}; : >${qDir}/out; : >${qDir}/err; ` +
    `printf '%s' ${shellQuote(runnerScript)} >${qDir}/run; ` +
    `if command -v setsid >/dev/null 2>&1; then nohup setsid sh ${qDir}/run </dev/null >/dev/null 2>&1 & echo $! >${qDir}/pid; ` +
    `elif command -v perl >/dev/null 2>&1 && perl -MPOSIX -e 1 >/dev/null 2>&1; then nohup perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' -- sh ${qDir}/run </dev/null >/dev/null 2>&1 & echo $! >${qDir}/pid; ` +
    `elif command -v python3 >/dev/null 2>&1 && python3 -c 'import os' >/dev/null 2>&1; then nohup python3 -c 'import os,sys; (os.setsid() if os.getpgrp()!=os.getpid() else None); os.execvp(sys.argv[1], sys.argv[1:])' sh ${qDir}/run </dev/null >/dev/null 2>&1 & echo $! >${qDir}/pid; ` +
    `elif command -v bash >/dev/null 2>&1; then bash -c 'set -m; nohup sh "$1" </dev/null >/dev/null 2>&1 & printf "%s\\n" "$!" >"$2"' _ ${qDir}/run ${qDir}/pid; ` +
    // Never call `set -m` directly in POSIX `sh`: under dash in a non-foreground process group
    // with a controlling tty, `set -m` calls `tcsetpgrp` and stops the shell with SIGTTOU.
    // `signalGroup` walks `pgrep -P` / `pkill -P` when `kill -SIG -"$p"` fails with ESRCH.
    `else nohup sh ${qDir}/run </dev/null >/dev/null 2>&1 & echo $! >${qDir}/pid; fi`
  );
}

/**
 * UTF-8 bytes of the launch command {@link runDetachedWithDrain} sends for `command`: the
 * largest single command of a detached run. A provider with a ceiling on one command
 * compares this with it before choosing the detached path.
 */
export function detachedLaunchCommandBytes(command: string, tmpDir?: string): number {
  return Buffer.byteLength(buildDetachedLaunchCommand(shellQuote(detachedJobDir("0".repeat(16), tmpDir)), command));
}

/**
 * Runs a command detached in the guest (`nohup` + `setsid`) and streams its output
 * by polling, for execs that outlive one upstream request.
 *
 * It drains what remains after the command exits before reporting the status, and
 * on a timeout it kills the process group, drains the final output, then refuses
 * with `SW_PROVIDER_TIMEOUT`. An abort kills and cleans up without the caller's
 * signal, so no job is left running.
 *
 * `cleanupPaths` are removed with the job directory. When nothing was launched (the run was
 * already cancelled, or the launch step was refused) they are removed on their own, since no
 * job is left to remove them.
 *
 * Step tags: `start`, `poll-<n>`, `abort`, `clean`, `clean-died`, `clean-unlaunched`,
 * `timeout-kill`, `timeout-drain`, `timeout-clean`.
 */
export async function runDetachedWithDrain(options: RunDetachedWithDrainOptions): Promise<RanResult> {
  const { exec, command, resource, timeoutMs, output, signal } = options;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_DETACHED_POLL_INTERVAL_MS;
  const readSliceBytes = requirePositiveInteger(
    options.readSliceBytes ?? DEFAULT_DETACHED_READ_SLICE_BYTES,
    "readSliceBytes",
  );
  const maxDrainPolls = options.maxDrainPolls ?? DEFAULT_DETACHED_MAX_DRAIN_POLLS;
  const nonce = options.nonce ?? randomBytes(4).toString("hex");
  const keyHash = createHash("sha256")
    .update(`${options.instanceId}\0${options.key}\0${nonce}`)
    .digest("hex")
    .slice(0, 16);
  const qDir = shellQuote(detachedJobDir(keyHash, options.tmpDir));
  const cleanupExtra = (options.cleanupPaths ?? []).map((p) => ` rm -f ${shellQuote(p)};`).join("");
  const startCmd = buildDetachedLaunchCommand(qDir, command);

  // Nothing was launched, so no job directory exists: remove only what the caller staged for
  // the command. Without the caller's signal, like every other cleanup step.
  const cleanupUnlaunched = async (): Promise<void> => {
    if (cleanupExtra === "") return;
    await exec(cleanupExtra.trimStart(), { tag: "clean-unlaunched", timeoutSeconds: 15 }).catch(() => {});
  };

  // Already cancelled: launch nothing.
  if (signal?.aborted) {
    await cleanupUnlaunched();
    throw new OutcomeUnknown("exec", `command cancelled on ${resource} before it was launched`);
  }

  let outOffset = 0;
  let errOffset = 0;
  let pollIdx = 0;
  const deadline = Date.now() + timeoutMs;
  // Signal the whole process group. `kill -SIG -"$p"` is the form dash, bash and busybox ash
  // all accept; dash rejects `kill -SIG -- -"$p"` ("Illegal number: -"), which would leave
  // only the runner shell signalled and orphan the command's process tree.
  const signalGroup = (sig: "TERM" | "KILL"): string =>
    `case "$p" in ''|*[!0-9]*) ;; *) if [ "$p" -gt 1 ]; then ` +
    `if ! kill -${sig} -"$p" 2>/dev/null && ! kill -${sig} -- -"$p" 2>/dev/null; then ` +
    `for c1 in $(pgrep -P "$p" 2>/dev/null || true); do ` +
    `for c2 in $(pgrep -P "$c1" 2>/dev/null || true); do kill -${sig} "$c2" 2>/dev/null || true; done; ` +
    `kill -${sig} "$c1" 2>/dev/null || true; done; ` +
    `pkill -${sig} -P "$p" 2>/dev/null || true; ` +
    `kill -${sig} "$p" 2>/dev/null || true; ` +
    `fi; fi ;; esac`;
  const stopScript =
    `if [ -s ${qDir}/pid ]; then p=$(cat ${qDir}/pid); ${signalGroup("TERM")}; ` +
    `sleep 0.5; ${signalGroup("KILL")}; fi`;

  // Kill and cleanup steps run without the caller's signal: they must land after an abort.
  const killDetached = async (tag: string): Promise<void> => {
    await exec(stopScript, { tag, timeoutSeconds: 15 }).catch(() => {});
  };
  const cleanupDetached = async (tag: string): Promise<void> => {
    await exec(`rm -rf ${qDir};${cleanupExtra}`, { tag, timeoutSeconds: 15 }).catch(() => {});
  };
  const killAndCleanup = async (tag: string): Promise<void> => {
    await exec(`${stopScript}; rm -rf ${qDir};${cleanupExtra}`, { tag, timeoutSeconds: 15 }).catch(() => {});
  };

  const pollOnce = async (opts?: { signal?: AbortSignal; tag?: string; timeoutSeconds?: number }) => {
    const pollCmd =
      `if [ -f ${qDir}/rc ]; then r=$(cat ${qDir}/rc); ` +
      `elif [ -f ${qDir}/pid ]; then p=$(cat ${qDir}/pid); if [ -z "$p" ]; then r=""; elif ! kill -0 "$p" 2>/dev/null; then if [ -f ${qDir}/rc ]; then r=$(cat ${qDir}/rc); else r="DIED"; fi; else r=""; fi; ` +
      `else r=""; fi; ` +
      `o=$(tail -c +${outOffset + 1} ${qDir}/out 2>/dev/null | head -c ${readSliceBytes} | base64 2>/dev/null | tr -d '\\n' || true); ` +
      `e=$(tail -c +${errOffset + 1} ${qDir}/err 2>/dev/null | head -c ${readSliceBytes} | base64 2>/dev/null | tr -d '\\n' || true); ` +
      `printf 'RC=%s\\nOUT=%s\\nERR=%s\\n' "$r" "$o" "$e"`;
    const tag = opts?.tag ?? `poll-${pollIdx++}`;
    // An explicit `signal: undefined` detaches the poll from the caller's signal.
    const pollSignal = opts && "signal" in opts ? opts.signal : signal;
    const res = await exec(pollCmd, { tag, timeoutSeconds: opts?.timeoutSeconds ?? 30, signal: pollSignal });
    if (res.kind === "not_running") {
      throw new OutcomeUnknown("exec", `${resource} stopped while detached command was running`);
    }
    if (res.exitCode !== 0) {
      throw new OutcomeUnknown("exec", `detached command poll failed (exit ${res.exitCode}): ${res.stderr.trim()}`);
    }
    let rcRaw = "";
    let outB64 = "";
    let errB64 = "";
    for (const line of res.stdout.split("\n")) {
      if (line.startsWith("RC=")) rcRaw = line.slice(3).trim();
      else if (line.startsWith("OUT=")) outB64 = line.slice(4).trim();
      else if (line.startsWith("ERR=")) errB64 = line.slice(4).trim();
    }
    const outBytes = outB64 ? Buffer.from(outB64, "base64") : new Uint8Array(0);
    const errBytes = errB64 ? Buffer.from(errB64, "base64") : new Uint8Array(0);
    const died = rcRaw === "DIED";
    const done = rcRaw !== "" && !died;
    const rc = done && /^-?\d+$/.test(rcRaw) ? Number.parseInt(rcRaw, 10) : undefined;
    return { done, died, rc, outBytes, errBytes };
  };

  const forward = async (snap: { outBytes: Uint8Array; errBytes: Uint8Array }): Promise<number> => {
    if (snap.outBytes.byteLength > 0) {
      outOffset += snap.outBytes.byteLength;
      await output.stdout(snap.outBytes);
    }
    if (snap.errBytes.byteLength > 0) {
      errOffset += snap.errBytes.byteLength;
      await output.stderr(snap.errBytes);
    }
    return snap.outBytes.byteLength + snap.errBytes.byteLength;
  };

  // Set once any branch has removed the job dir, so the abort path never cleans up twice.
  let cleaned = false;
  try {
    // The launch runs inside the try: an abort that lands while it is in flight may already
    // have started the job, so it must reach the kill-and-cleanup below like any later abort.
    let started: GuestExecResult;
    try {
      started = await exec(startCmd, { tag: "start", timeoutSeconds: 30, signal });
    } catch (err) {
      // A refusal means the launch never ran. An abort is left to the catch below, which
      // kills and cleans up in case the job did start.
      if (err instanceof Refusal && !signal?.aborted) await cleanupUnlaunched();
      throw err;
    }
    if (started.kind === "not_running") return Ran.notRunning(started.state);
    if (started.exitCode !== 0) {
      throw new OutcomeUnknown(
        "exec",
        `failed to launch detached command on ${resource} (exit ${started.exitCode}): ${started.stderr.trim()}`,
      );
    }
    let waitMs = DETACHED_POLL_START_MS;
    while (true) {
      // The catch below owns the abort path: it kills and cleans up exactly once.
      if (signal?.aborted) throw new OutcomeUnknown("exec", `command cancelled on ${resource}`);
      const snap = await pollOnce();
      await forward(snap);
      if (snap.died) {
        // "Died" means the runner shell is gone without an exit status. Its children may
        // outlive it, so signal the group before removing the job dir; a no-op if all are gone.
        await killAndCleanup("clean-died");
        cleaned = true;
        throw new OutcomeUnknown(
          "exec",
          `detached command on ${resource} terminated unexpectedly without recording an exit status`,
        );
      }
      if (snap.done) {
        for (let drain = 0; drain < maxDrainPolls; drain++) {
          if ((await forward(await pollOnce())) === 0) break;
        }
        await cleanupDetached("clean");
        cleaned = true;
        return Ran.exited(requireExitStatus(snap.rc, options.exitContext ?? "detached exec"));
      }
      if (Date.now() >= deadline) {
        await killDetached("timeout-kill");
        try {
          await forward(await pollOnce({ signal: undefined, tag: "timeout-drain", timeoutSeconds: 15 }));
        } catch {
          // Best-effort final drain before surfacing SW_PROVIDER_TIMEOUT.
        }
        await cleanupDetached("timeout-clean");
        cleaned = true;
        throw new Refusal(
          Reason.SW_PROVIDER_TIMEOUT,
          `command on ${resource} exceeded timeout of ${Math.ceil(timeoutMs / 1000)}s`,
        )
          .withAction("exec")
          .withResource(resource);
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs > 0) {
        // Spread a little, so commands that started together do not go on polling together.
        const spread = 0.85 + 0.3 * Math.random();
        await sleepAbortable(Math.min(Math.min(waitMs, pollIntervalMs) * spread, pollIntervalMs, remainingMs), signal);
        waitMs = Math.min(waitMs * DETACHED_POLL_GROWTH, pollIntervalMs);
      }
    }
  } catch (err) {
    if (!signal?.aborted) throw err;
    if (!cleaned) await killAndCleanup("abort");
    // An abort surfaces from wherever it lands (a poll, the sleep between polls) as the raw
    // signal reason. The job was started, so the caller must see an unknown outcome, not a
    // generic failure.
    if (err instanceof OutcomeUnknown || err instanceof Refusal) throw err;
    throw new OutcomeUnknown("exec", `command cancelled on ${resource}`);
  }
}

// ---------------------------------------------------------------------------
// EventualConsistencyCache
// ---------------------------------------------------------------------------

export interface EventualConsistencyCacheOptions<T, C = void> {
  /** Upstream id of a resource. */
  idOf: (resource: T) => string;
  /** Somewhere machine name of a resource. */
  nameOf: (resource: T) => string;
  /** Labels the upstream returned for a resource, if any. */
  labelsOf: (resource: T) => Record<string, string> | undefined;
  /** Stores merged labels on a resource; may mutate and return the same object. */
  withLabels: (resource: T, labels: Record<string, string>) => T;
  /**
   * Direct `GET /{id}` read. Resolve `undefined` for a 404; throw for anything the
   * caller should see (the cache never swallows errors).
   */
  fetchById: (id: string, context: C) => Promise<T | undefined>;
  /** Whether a resource is destroyed and must be forgotten rather than cached. */
  isGone?: (resource: T) => boolean;
  /** Extra admission check on a hydrated direct read, e.g. ownership. */
  accept?: (resource: T) => boolean;
  /** Label that carries the machine name; filled from the looked-up name when absent. */
  nameLabel?: string;
  /** Names kept before the oldest is evicted. */
  maxEntries?: number;
  /**
   * How long after it was last remembered a name may still be read directly. Past
   * it the list is trusted and the entry is dropped without an upstream call.
   * Unset means entries live until a direct read reports them gone.
   */
  ttlMs?: number;
  /** Clock for `ttlMs`; defaults to `Date.now`. */
  now?: () => number;
}

/**
 * Name -> id and id -> labels cache for upstreams whose list endpoint lags behind
 * their writes.
 *
 * A sandbox a provider has just created (or just transitioned) can be missing from
 * `GET /list`, or be listed without its labels, for a short while. Remember every
 * sandbox a write returns; when a later list misses a name, {@link resolveByName}
 * reads it directly by its cached id and re-applies the cached labels, so the
 * provider neither reports a live machine as absent nor loses ownership labels.
 */
export class EventualConsistencyCache<T, C = void> {
  private readonly idByName = new Map<string, string>();
  private readonly rememberedAt = new Map<string, number>();
  private readonly labelsById = new Map<string, Record<string, string>>();
  private readonly maxEntries: number;
  private readonly ttlMs: number | undefined;
  private readonly now: () => number;

  constructor(private readonly options: EventualConsistencyCacheOptions<T, C>) {
    this.maxEntries = requirePositiveInteger(
      options.maxEntries ?? DEFAULT_EVENTUAL_CONSISTENCY_CACHE_MAX_ENTRIES,
      "maxEntries",
    );
    if (options.ttlMs !== undefined && (!Number.isFinite(options.ttlMs) || options.ttlMs <= 0)) {
      throw new RangeError(`ttlMs must be a positive number, got ${options.ttlMs}`);
    }
    this.ttlMs = options.ttlMs;
    this.now = options.now ?? Date.now;
  }

  /** Names currently cached. */
  get size(): number {
    return this.idByName.size;
  }

  /** The cached upstream id for a name. */
  idForName(name: string): string | undefined {
    return this.idByName.get(name);
  }

  /** A copy of the cached labels for an upstream id. */
  labelsForId(id: string): Record<string, string> | undefined {
    const labels = this.labelsById.get(id);
    return labels ? { ...labels } : undefined;
  }

  /** Records a resource a write or read returned; a destroyed one is forgotten instead. */
  remember(resource: T): void {
    const id = this.options.idOf(resource);
    const name = this.options.nameOf(resource);
    if (this.options.isGone?.(resource)) {
      this.forget(name, id);
      return;
    }
    // Re-insert so the map's insertion order tracks recency for eviction.
    const previousId = this.idByName.get(name);
    this.idByName.delete(name);
    this.idByName.set(name, id);
    this.rememberedAt.set(name, this.now());
    // The name moved to a new upstream id (delete + recreate): drop the orphaned labels.
    if (previousId !== undefined && previousId !== id) this.dropOrphanLabels(previousId);
    const labels = this.options.labelsOf(resource);
    if (labels && Object.keys(labels).length > 0) {
      this.labelsById.set(id, { ...labels });
    }
    while (this.idByName.size > this.maxEntries) {
      const oldest = this.idByName.keys().next();
      if (oldest.done) break;
      this.dropName(oldest.value);
    }
  }

  /** Drops one name, and its id's labels once no other name points at that id. */
  private dropName(name: string): void {
    const id = this.idByName.get(name);
    this.idByName.delete(name);
    this.rememberedAt.delete(name);
    if (id !== undefined) this.dropOrphanLabels(id);
  }

  private dropOrphanLabels(id: string): void {
    if (!this.hasNameFor(id)) this.labelsById.delete(id);
  }

  private hasNameFor(id: string): boolean {
    for (const cached of this.idByName.values()) {
      if (cached === id) return true;
    }
    return false;
  }

  /** Drops a name, an id (with every name that points at it), or both. */
  forget(name?: string, id?: string): void {
    if (name !== undefined) this.dropName(name);
    if (id !== undefined) {
      this.labelsById.delete(id);
      for (const [cachedName, cachedId] of this.idByName) {
        if (cachedId === id) {
          this.idByName.delete(cachedName);
          this.rememberedAt.delete(cachedName);
        }
      }
    }
  }

  clear(): void {
    this.idByName.clear();
    this.rememberedAt.clear();
    this.labelsById.clear();
  }

  /**
   * Fills in what an eventually consistent read left out: cached labels sit under
   * the labels the read returned, and the name label falls back to `fallbackName`.
   */
  hydrate(resource: T, fallbackName?: string): T {
    let current = resource;
    const cached = this.labelsById.get(this.options.idOf(current));
    if (cached) {
      current = this.options.withLabels(current, { ...cached, ...(this.options.labelsOf(current) ?? {}) });
    }
    const nameLabel = this.options.nameLabel;
    if (fallbackName !== undefined && nameLabel !== undefined && !this.options.labelsOf(current)?.[nameLabel]) {
      current = this.options.withLabels(current, {
        ...(this.options.labelsOf(current) ?? {}),
        [nameLabel]: fallbackName,
      });
    }
    return current;
  }

  /**
   * Direct-read fallback for a name the list did not return. Resolves the hydrated
   * resource, or `undefined` (after forgetting the stale entry) when the id is
   * unknown, gone, not accepted, or now belongs to another name.
   */
  async resolveByName(name: string, context: C): Promise<T | undefined> {
    const cachedId = this.idByName.get(name);
    if (cachedId === undefined) return undefined;
    if (this.ttlMs !== undefined && this.now() - (this.rememberedAt.get(name) ?? 0) > this.ttlMs) {
      this.dropName(name);
      return undefined;
    }
    const direct = await this.options.fetchById(cachedId, context);
    if (direct === undefined || this.options.isGone?.(direct)) {
      this.forget(name, cachedId);
      return undefined;
    }
    const hydrated = this.hydrate(direct, name);
    if (this.options.accept && !this.options.accept(hydrated)) {
      this.forget(name, cachedId);
      return undefined;
    }
    if (this.options.nameOf(hydrated) !== name) {
      // The id now carries another name: drop the stale one (and the labels, unless another
      // cached name still points at this id).
      this.dropName(name);
      return undefined;
    }
    return hydrated;
  }

  /** Finds `name` in a fresh list, falling back to {@link resolveByName} on a miss. */
  async findByName(listed: readonly T[], name: string, context: C): Promise<T | undefined> {
    const hit = listed.find((resource) => this.options.nameOf(resource) === name);
    if (hit !== undefined) return hit;
    return this.resolveByName(name, context);
  }
}

export interface WrapCommandWithStdinOptions {
  readonly command: string;
  readonly stdin?: Uint8Array;
  /** Maximum bytes carried inline as base64 before staging via {@link stageStdinVerified} (default 32 KiB). */
  readonly inlineMaxBytes?: number;
  readonly exec: GuestExec;
  readonly instanceId: string;
  readonly key: string;
  readonly resource: string;
  readonly label: string;
  readonly signal?: AbortSignal;
  readonly chunkBytes?: number;
  readonly concurrency?: number;
  /** See {@link StageStdinVerifiedOptions.upload}. */
  readonly upload?: GuestUpload;
  readonly tmpDir?: string;
  readonly mismatchText?: string;
}

export type WrapCommandWithStdinResult =
  | { readonly kind: "command"; readonly command: string }
  | { readonly kind: "not_running"; readonly state: MachineState };

/**
 * Wraps a guest shell command with binary-safe stdin: inlines small payloads (`<= inlineMaxBytes`)
 * via base64 pipe, and stages larger payloads with SHA-256 verification via
 * {@link stageStdinVerified} + {@link buildStagedStdinRunCommand}.
 */
export async function wrapCommandWithStdin(
  opts: WrapCommandWithStdinOptions,
): Promise<WrapCommandWithStdinResult> {
  if (!opts.stdin || opts.stdin.byteLength === 0) {
    return { kind: "command", command: opts.command };
  }
  const inlineMax = opts.inlineMaxBytes ?? 32 * 1024;
  if (opts.stdin.byteLength <= inlineMax) {
    const b64 = Buffer.from(opts.stdin).toString("base64");
    return { kind: "command", command: `printf '%s' '${b64}' | base64 -d | { ${opts.command}; }` };
  }
  const staged = await stageStdinVerified({
    exec: opts.exec,
    stdin: opts.stdin,
    instanceId: opts.instanceId,
    key: opts.key,
    resource: opts.resource,
    label: opts.label,
    signal: opts.signal,
    chunkBytes: opts.chunkBytes,
    concurrency: opts.concurrency,
    upload: opts.upload,
    tmpDir: opts.tmpDir,
  });
  if (staged.kind === "not_running") {
    return { kind: "not_running", state: staged.state };
  }
  return {
    kind: "command",
    command: buildStagedStdinRunCommand({
      remotePath: staged.remotePath,
      sha256: staged.digest,
      command: opts.command,
      label: opts.label,
      mismatchText: opts.mismatchText ?? "stdin checksum mismatch",
    }),
  };
}

// ---------------------------------------------------------------------------
// Lossless binary stdout/stderr framing for JSON-string exec transports
// ---------------------------------------------------------------------------

const BINARY_OUTPUT_ENVELOPE_RE =
  /(?:^|\r?\n)SWBIN1:(\d+):([A-Za-z0-9+/=]*):([A-Za-z0-9+/=]*):END\r?\n?$/;

export interface DecodedBinaryOutput {
  readonly exitCode: number;
  readonly stdoutBytes: Uint8Array;
  readonly stderrBytes: Uint8Array;
}

/**
 * Wraps a POSIX shell command so raw binary `stdout` and `stderr` bytes survive JSON-string
 * exec transports losslessly. Captures both streams to a temporary directory, emits a single
 * pure-ASCII `SWBIN1:<rc>:<base64_stdout>:<base64_stderr>:END` line on stdout, cleans up the
 * temporary directory, and exits with the inner command's exit status.
 */
export function wrapBinaryOutputCommand(shellCommand: string): string {
  return (
    `__sw_bd=$(mktemp -d 2>/dev/null || mktemp -d /tmp/swbin.XXXXXX) || exit 1; ` +
    `set +e; ( ${shellCommand}\n) >"$__sw_bd/o" 2>"$__sw_bd/e"; __sw_rc=$?; ` +
    `printf 'SWBIN1:%s:' "$__sw_rc"; ` +
    `base64 < "$__sw_bd/o" | tr -d '\\r\\n'; ` +
    `printf ':'; ` +
    `base64 < "$__sw_bd/e" | tr -d '\\r\\n'; ` +
    `printf ':END\\n'; ` +
    `rm -rf "$__sw_bd"; exit "$__sw_rc"`
  );
}

/**
 * Decodes the `SWBIN1:<rc>:<base64_stdout>:<base64_stderr>:END` envelope emitted by
 * {@link wrapBinaryOutputCommand} back into exact `Uint8Array` byte buffers and exit code.
 *
 * When the marker is absent (for example, plain mock responses or a command killed before
 * writing the envelope), falls back cleanly to UTF-8 encoding of `rawStdout`/`rawStderr`
 * and `fallbackExitCode`.
 */
export function decodeBinaryOutputEnvelope(
  rawStdout: string,
  rawStderr: string,
  fallbackExitCode: number,
): DecodedBinaryOutput {
  const match = BINARY_OUTPUT_ENVELOPE_RE.exec(rawStdout);
  if (!match) {
    return {
      exitCode: fallbackExitCode,
      stdoutBytes: rawStdout.length > 0 ? new Uint8Array(Buffer.from(rawStdout, "utf8")) : new Uint8Array(0),
      stderrBytes: rawStderr.length > 0 ? new Uint8Array(Buffer.from(rawStderr, "utf8")) : new Uint8Array(0),
    };
  }
  const parsedExit = Number.parseInt(match[1]!, 10);
  const exitCode = Number.isInteger(parsedExit) ? parsedExit : fallbackExitCode;
  const b64Out = match[2] ?? "";
  const b64Err = match[3] ?? "";
  return {
    exitCode,
    stdoutBytes: b64Out.length > 0 ? new Uint8Array(Buffer.from(b64Out, "base64")) : new Uint8Array(0),
    stderrBytes: b64Err.length > 0 ? new Uint8Array(Buffer.from(b64Err, "base64")) : new Uint8Array(0),
  };
}
